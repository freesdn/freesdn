# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - PoE Management API
=================================

Dedicated PoE-centric views: per-switch PoE budgets, per-port PoE
status, bulk PoE control, and PoE scheduling.

Frontend expects these routes under ``/poe/``.
"""

from __future__ import annotations

import logging
from datetime import UTC
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.adapters.io_policy import time_left
from app.api.v1.endpoints.unifi_deps import session_at_turn
from app.core.adapter_result import controller_error, raise_for_adapter_result
from app.core.dependencies import (
    get_current_active_user,
    require_permissions,
)
from app.core.site_access import assert_can_access_site
from app.core.tenancy import tenant_filter
from app.core.url_secrets import reply_text
from app.db import get_session
from app.models.core import Site
from app.models.devices import (
    Device,
    DevicePort,
    DeviceType,
)
from app.services.adapter_factory import build_adapter_for_controller
from app.services.device_writes import (
    SWITCH_TURN_SECONDS,
    device_action,
    limit_page_writes,
    mark_port_uncertain,
    refuse_without_port_writes,
    within,
    write_device_config,
    write_switch_ports,
)
from app.services.poe_metadata import (
    is_poe_port,
    poe_power_draw,
    poe_power_used,
    poe_value,
    refuse_unwritable_poe,
)
from app.services.poe_schedules import may_hold_ports_off, notice_a_killed_pass, owe_the_power_on

logger = logging.getLogger(__name__)
router = APIRouter()


# =====================================================================
# Schemas
# =====================================================================


class PoESwitchSummaryOut(BaseModel):
    device_id: str
    device_name: str
    model: str | None = None
    #: Null for what the switch did not say (E643); ``power_used`` is the sum of the ports
    #: whose draw was read.
    power_budget: float | None = None
    power_used: float | None = None
    power_available: float | None = None
    power_percentage: float | None = None
    total_poe_ports: int = 0
    active_poe_ports: int = 0
    disabled_poe_ports: int = 0
    fault_poe_ports: int = 0
    near_budget: bool = False
    over_budget: bool = False


class PoEPortStatusOut(BaseModel):
    port_id: str
    port_index: int
    port_name: str
    device_id: str
    device_name: str
    poe_enabled: bool = False
    #: Mode, draw and limit are null when the switch did not say (E643).
    poe_mode: str | None = None
    poe_status: str = "disabled"
    power_draw: float | None = None
    power_limit: float | None = None
    power_class: int | None = None
    voltage: float | None = None
    current: float | None = None
    pd_type: str | None = None


class PoEPortUpdateIn(BaseModel):
    poe_enabled: bool | None = None
    poe_mode: str | None = None
    power_limit: float | None = None
    priority: int | None = None


class PoEBulkUpdateIn(BaseModel):
    port_ids: list[str] = Field(..., max_length=500)
    poe_enabled: bool | None = None
    poe_mode: str | None = None
    power_limit: float | None = None


class PoEScheduleOut(BaseModel):
    id: str
    name: str
    description: str | None = None
    port_ids: list[str] = Field(default_factory=list)
    schedule_type: str = "daily"
    days_of_week: list[int] = Field(default_factory=list)
    start_time: str = "00:00"
    end_time: str = "23:59"
    action: str = "disable"
    is_enabled: bool = True
    affected_ports: int = 0
    next_trigger: str | None = None


# =====================================================================
# Helpers
# =====================================================================


def _org_id(user: Any) -> UUID:
    """Extract organization_id, raising 400 if missing."""
    oid = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(400, detail="Organization context required")
    return oid


def _require_admin(user: Any) -> None:
    from app.models.core import UserRole

    # The schedules only: they may name ports of every site. A port itself asks for
    # network:write, as the switch page does: a site administrator switches PoE in the own
    # site (the project's word, E658), and was refused here (E1632).
    # Scope ceiling: not reachable by a deliberately read-only scoped key via its owner's
    # raw role. Matches firmware/ztp/radius.
    if getattr(user, "is_scoped", False):
        raise HTTPException(
            status_code=403, detail="Scoped API keys cannot satisfy role-based gates"
        )
    if getattr(user, "role", None) not in (UserRole.ORG_ADMIN, UserRole.SUPER_ADMIN):
        raise HTTPException(status_code=403, detail="Admin access required")


def _org_site_filter(organization_id: UUID) -> Any:
    """Subquery of site IDs for the given organization."""
    return (
        select(Site.id)
        .where(
            Site.organization_id == organization_id,
            Site.deleted_at.is_(None),
        )
        .scalar_subquery()
    )


#: What the PoE lists read of a port. Whole ports with their whole device took a second for
#: 12,000 ports, most of it for JSON that no list shows (E1896).
_PORT_COLUMNS = (
    DevicePort.id,
    DevicePort.device_id,
    DevicePort.port_number,
    DevicePort.name,
    DevicePort.is_poe_enabled,
    DevicePort.poe_power_watts,
    DevicePort.poe_class,
    DevicePort.port_metadata,
)


def _switch_summary(d: Any, poe_ports: list[Any]) -> PoESwitchSummaryOut:
    """The PoE budget of a switch and what its ports take of it."""
    budget = poe_value(d.device_metadata, "budget")
    used = poe_power_used(poe_ports)
    known = budget is not None and used is not None
    pct = used / budget * 100 if known else None

    return PoESwitchSummaryOut(
        device_id=str(d.id),
        device_name=d.name,
        model=d.model,
        power_budget=budget,
        power_used=used,
        power_available=max(0, budget - used) if known else None,
        power_percentage=round(pct, 1) if pct is not None else None,
        total_poe_ports=len(poe_ports),
        active_poe_ports=sum(
            1 for p in poe_ports if p.is_poe_enabled and (p.poe_power_watts or 0) > 0
        ),
        disabled_poe_ports=sum(1 for p in poe_ports if not p.is_poe_enabled),
        fault_poe_ports=sum(1 for p in poe_ports if poe_value(p.port_metadata, "fault")),
        near_budget=pct is not None and 80 <= pct < 100,
        over_budget=pct is not None and pct >= 100,
    )


def _build_port_status(port: Any, device_name: str) -> PoEPortStatusOut:
    meta = port.port_metadata or {}
    is_active = port.is_poe_enabled and (port.poe_power_watts or 0) > 0

    poe_status = "disabled"
    if port.is_poe_enabled:
        poe_status = "delivering" if is_active else "searching"
        if poe_value(meta, "fault"):
            poe_status = "fault"

    return PoEPortStatusOut(
        port_id=str(port.id),
        port_index=port.port_number,
        port_name=port.name or f"Port {port.port_number}",
        device_id=str(port.device_id),
        device_name=device_name,
        poe_enabled=port.is_poe_enabled,
        poe_mode=poe_value(meta, "mode"),
        poe_status=poe_status,
        power_draw=poe_power_draw(port),
        power_limit=poe_value(meta, "power_limit"),
        power_class=port.poe_class,
        voltage=poe_value(meta, "voltage"),
        current=poe_value(meta, "current"),
        pd_type=meta.get("pdType"),
    )


async def _get_adapter_for_device(device: Device) -> Any:
    ctrl = device.controller
    if not ctrl:
        raise HTTPException(404, detail="Device has no controller")

    # A page's live read waits briefly for the controller's turn, or is answered
    # with its last response (app/services/device_live_read.py).
    from app.core.device_slot import controller_slot_key
    from app.services.device_live_read import take_device_turn

    await take_device_turn(controller_slot_key(ctrl))
    if (shared := session_at_turn(ctrl)) is not None:
        return shared

    # The shared builder: a copy of it here left out the site a UniFi controller is
    # configured for, and Omada's site of this device.
    return build_adapter_for_controller(ctrl, device)


# =====================================================================
# Routes
# =====================================================================


@router.get("/devices", response_model=list[PoESwitchSummaryOut])
async def list_poe_switches(
    site_id: str | None = Query(None),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> Any:
    """List switches / gateways with PoE budget summaries."""
    shown = [
        Device.device_type.in_([DeviceType.SWITCH, DeviceType.GATEWAY]),
        Device.deleted_at.is_(None),
        tenant_filter(Device, _user),
    ]
    if site_id:
        shown.append(Device.site_id == site_id)

    devices = await session.execute(
        select(Device.id, Device.name, Device.model, Device.device_metadata).where(*shown)
    )
    ports = await session.execute(
        select(*_PORT_COLUMNS).join(Device, DevicePort.device_id == Device.id).where(*shown)
    )
    poe_ports: dict[UUID, list[Any]] = {}
    for port in ports:
        if is_poe_port(port):
            poe_ports.setdefault(port.device_id, []).append(port)

    return [_switch_summary(d, poe_ports[d.id]) for d in devices if d.id in poe_ports]


@router.get("/devices/{device_id}", response_model=PoESwitchSummaryOut)
async def get_poe_switch(
    device_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> Any:
    org_id = _org_id(_user)
    result = await session.execute(
        select(Device)
        .options(selectinload(Device.ports))
        .where(
            Device.id == device_id,
            Device.deleted_at.is_(None),
            Device.site_id.in_(_org_site_filter(org_id)),
        )
    )
    d = result.scalar_one_or_none()
    if not d:
        raise HTTPException(404, detail="Device not found")
    # Per-user site grant: site-limited callers may not read sibling-site devices.
    assert_can_access_site(_user, d.site_id, detail="Device not found")

    ports = d.ports or []
    poe_ports = [p for p in ports if is_poe_port(p)]
    return _switch_summary(d, poe_ports)


@router.get("/devices/{device_id}/ports", response_model=list[PoEPortStatusOut])
async def get_poe_device_ports(
    device_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> Any:
    """Get PoE status for all ports on a device."""
    org_id = _org_id(_user)
    dev_result = await session.execute(
        select(Device).where(
            Device.id == device_id,
            Device.deleted_at.is_(None),
            Device.site_id.in_(_org_site_filter(org_id)),
        )
    )
    device = dev_result.scalar_one_or_none()
    if not device:
        raise HTTPException(404, detail="Device not found")
    # Per-user site grant: site-limited callers may not read sibling-site devices.
    assert_can_access_site(_user, device.site_id, detail="Device not found")

    result = await session.execute(
        select(DevicePort).where(DevicePort.device_id == device_id).order_by(DevicePort.port_number)
    )
    ports = result.scalars().all()
    return [_build_port_status(p, device.name) for p in ports if is_poe_port(p)]


@router.get("/ports", response_model=list[PoEPortStatusOut])
async def list_poe_ports(
    site_id: str | None = Query(None),
    device_id: str | None = Query(None),
    status: str | None = Query(None),
    enabled: bool | None = Query(None),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> Any:
    """List all PoE ports with optional filtering."""
    q = (
        select(*_PORT_COLUMNS, Device.name.label("device_name"))
        .join(Device, DevicePort.device_id == Device.id)
        .where(
            Device.deleted_at.is_(None),
            tenant_filter(Device, _user),
        )
    )
    if device_id:
        q = q.where(DevicePort.device_id == device_id)
    if site_id:
        q = q.where(Device.site_id == site_id)
    if enabled is not None:
        q = q.where(DevicePort.is_poe_enabled == enabled)

    q = q.order_by(Device.name, DevicePort.port_number)
    result = await session.execute(q)

    out = []
    for port in result:
        if not is_poe_port(port):
            continue
        ps = _build_port_status(port, port.device_name)
        if status and ps.poe_status != status:
            continue
        out.append(ps)

    return out


@router.patch("/ports/{port_id}", dependencies=[Depends(limit_page_writes)])
async def update_poe_port(
    port_id: str,
    data: PoEPortUpdateIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Update PoE settings for a port — pushes to controller then updates DB."""
    org_id = _org_id(_user)
    result = await session.execute(
        select(DevicePort)
        .options(selectinload(DevicePort.device).selectinload(Device.controller))
        .where(DevicePort.id == port_id)
    )
    port = result.scalar_one_or_none()
    if not port:
        raise HTTPException(404, detail="Port not found")

    device = port.device
    if not device:
        raise HTTPException(404, detail="Port has no parent device")

    # Verify device belongs to user's org and is not deleted
    if device.deleted_at is not None:
        raise HTTPException(404, detail="Port not found")
    site_check = await session.execute(
        select(Site.id).where(
            Site.id == device.site_id, Site.organization_id == org_id, Site.deleted_at.is_(None)
        )
    )
    if not site_check.scalar_one_or_none():
        raise HTTPException(404, detail="Port not found")
    # Per-user site grant: site-limited callers may not mutate sibling-site ports.
    assert_can_access_site(_user, device.site_id, detail="Port not found")

    refuse_unwritable_poe(
        port, mode=data.poe_mode, power_limit=data.power_limit, priority=data.priority
    )

    # Push to controller first
    if data.poe_enabled is not None:
        adapter = await _get_adapter_for_device(device)
        refuse_without_port_writes(adapter, "the PoE of a port")
        change = {"poe_enabled": data.poe_enabled}
        try:
            poe_result = await write_device_config(
                session,
                device,
                actor_id=_user.id,
                feature="switch.port.poe",
                operation="update",
                payload={"port": port.port_number, "config": change},
                perform=lambda: within(
                    adapter,
                    lambda: adapter.change_switch_port(
                        device.mac_address, port.port_number, change
                    ),
                ),
            )
        except HTTPException:
            raise
        except Exception as e:
            logger.error("Failed to push PoE config to controller: %s", e, exc_info=True)
            mark_port_uncertain(port, e)
            await session.commit()
            raise controller_error(e) from e
        if not poe_result.success:
            mark_port_uncertain(port, poe_result)
            await session.commit()
        # CONV2-001: a non-throwing AdapterResult(success=False) must not pass as a
        # successful PoE write (raise 502 before the DB is updated below).
        raise_for_adapter_result(poe_result)

    # Update DB after successful push
    if data.poe_enabled is not None:
        port.is_poe_enabled = data.poe_enabled

    await session.commit()
    return {"success": True}


@router.post("/ports/{port_id}/reset")
async def cycle_poe_port(
    port_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Cycle PoE on a port (disable → wait → re-enable)."""
    org_id = _org_id(_user)
    result = await session.execute(
        select(DevicePort)
        .options(selectinload(DevicePort.device).selectinload(Device.controller))
        .where(DevicePort.id == port_id)
    )
    port = result.scalar_one_or_none()
    if not port or not port.device:
        raise HTTPException(404, detail="Port not found")

    device = port.device
    # Verify device belongs to user's org and is not deleted
    if device.deleted_at is not None:
        raise HTTPException(404, detail="Port not found")
    site_check = await session.execute(
        select(Site.id).where(
            Site.id == device.site_id, Site.organization_id == org_id, Site.deleted_at.is_(None)
        )
    )
    if not site_check.scalar_one_or_none():
        raise HTTPException(404, detail="Port not found")
    # Per-user site grant: site-limited callers may not cycle sibling-site ports.
    assert_can_access_site(_user, device.site_id, detail="Port not found")
    adapter = await _get_adapter_for_device(device)
    try:
        cycle_result = await device_action(
            session,
            device,
            actor_id=_user.id,
            action="cycle_poe_port",
            parameters={"port": port.port_number},
            perform=lambda: within(
                adapter, lambda: adapter.cycle_poe_port(device.mac_address, port.port_number)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Failed to cycle PoE port: %s", e, exc_info=True)
        mark_port_uncertain(port, e)
        await session.commit()
        raise controller_error(e) from e
    if not cycle_result.success:
        mark_port_uncertain(port, cycle_result)
        await session.commit()
    # CONV2-001: surface a non-throwing AdapterResult(success=False).
    raise_for_adapter_result(cycle_result)

    return {"success": True}


@router.post("/ports/bulk", dependencies=[Depends(limit_page_writes)])
async def bulk_update_poe(
    data: PoEBulkUpdateIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Bulk update PoE settings on multiple ports — pushes to controller."""
    result = await session.execute(
        select(DevicePort)
        .options(selectinload(DevicePort.device).selectinload(Device.controller))
        .join(Device, DevicePort.device_id == Device.id)
        .where(
            DevicePort.id.in_(data.port_ids),
            tenant_filter(Device, _user),
        )
        .order_by(Device.name, DevicePort.port_number)
    )
    ports = result.scalars().all()
    if not ports:
        raise HTTPException(404, detail="No matching ports found")
    for port in ports:
        refuse_unwritable_poe(port, mode=data.poe_mode, power_limit=data.power_limit)
    if data.poe_enabled is None:
        return {"success": True, "ports_updated": 0}

    # Group ports by device for batch push
    from collections import defaultdict

    device_ports: dict[str, list[DevicePort]] = defaultdict(list)
    for port in ports:
        device_ports[str(port.device_id)].append(port)

    results: list[dict[str, Any]] = []
    change = {"poe_enabled": data.poe_enabled}
    for device_port_list in device_ports.values():
        device = device_port_list[0].device
        if not device:
            continue
        rows: list[dict[str, Any]] = [
            {"port_id": str(port.id), "device": device.name, "port": port.port_number}
            for port in device_port_list
        ]
        numbers = {port.port_number: port for port in device_port_list}
        if (left := time_left()) is not None and left < SWITCH_TURN_SECONDS:
            late = "The time for one request was over before its turn. Nothing was sent to it."
            results += [row | {"success": False, "error": late} for row in rows]
            continue
        try:
            adapter = await _get_adapter_for_device(device)
            refuse_without_port_writes(adapter, "the PoE of a port")
            async with adapter:
                # A port that is refused stops neither the others, nor the record of those
                # the switch has (E468).
                done = await write_switch_ports(
                    session,
                    device,
                    adapter,
                    dict.fromkeys(numbers, change),
                    actor_id=_user.id,
                    feature="switch.port.poe.bulk",
                    records=numbers,
                )
            for row in rows:
                result = done[row["port"]]
                row["success"] = result.success
                if result.success:
                    numbers[row["port"]].is_poe_enabled = data.poe_enabled
                else:
                    row["error"] = reply_text(str(result.error or result.message))
        except Exception as e:
            # Read-only mode is the answer of the whole request, not of one switch.
            if isinstance(e, HTTPException) and e.status_code == 403:
                raise
            logger.warning("Bulk PoE push failed for device %s: %s", device.name, e)
            reason = e.detail if isinstance(e, HTTPException) else e
            for row in rows:
                row |= {"success": False, "error": reply_text(reason)}
        await session.commit()
        results += rows

    failed = [row for row in results if not row["success"]]
    resp: dict[str, Any] = {
        "success": not failed,
        "ports_updated": len(results) - len(failed),
        "results": results,
    }
    if failed:
        resp["warnings"] = [
            f"Device {row['device']}, port {row['port']}: {row['error']}" for row in failed
        ]
    return resp


# =====================================================================
# Schedule Schemas
# =====================================================================

# ``PoESchedule`` carries a CHECK constraint requiring exactly one target -- either
# ``device_id`` or ``device_group_id``, never both and never neither (see
# ``app/models/poe.py`` and alembic 010, which back-fills it onto upgraded
# appliances). ``app/tasks/poe.py`` resolves the port list from one of the two and
# does ``if not device_ids: continue``, so a targetless row is a schedule the UI
# shows as enabled and that never switches anything.
#
# Until 010 the constraint existed only where ``create_all`` built the table, so a
# targetless POST returned 201 and the operator got a silently inert schedule. With
# the constraint present the same POST becomes an unhandled CheckViolation -- a 500.
# The validators below are what make the refusal well-formed: a 422 naming the field,
# on every deployment, before the row is built.


def _blank_to_none(value: Any) -> Any:
    """Treat an empty target field as "not supplied".

    An HTML form that clears its device picker submits ``""``, not ``null``. Left
    alone it is falsy for the XOR check but not-None for the handler's ``is not
    None`` ownership branch, so the two disagree: the schedule passes validation
    with no target and then the handler runs ``Device.id == ""`` against a uuid
    column. Normalise once, here, so every later test of these two fields agrees.
    """
    if isinstance(value, str) and not value.strip():
        return None
    return value


class PoEScheduleCreateIn(BaseModel):
    name: str = Field(..., max_length=255)
    enabled: bool = True
    device_id: str | None = None
    device_group_id: str | None = None
    port_numbers: list[int] = Field(default_factory=list, max_length=128)
    power_off_time: str = Field(..., pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    power_on_time: str = Field(..., pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    days_of_week: list[int] = Field(default_factory=list)
    timezone: str = "UTC"

    @field_validator("port_numbers", mode="before")
    @classmethod
    def validate_port_numbers(cls, v: Any) -> Any:
        if v:
            for port in v:
                if not isinstance(port, int) or port < 1 or port > 256:
                    raise ValueError(f"port_numbers values must be integers 1-256, got {port}")
        return v

    @field_validator("days_of_week", mode="before")
    @classmethod
    def validate_days_of_week(cls, v: Any) -> Any:
        if v:
            for day in v:
                if not isinstance(day, int) or day < 0 or day > 6:
                    raise ValueError(f"days_of_week values must be integers 0-6, got {day}")
        return v

    @field_validator("timezone", mode="before")
    @classmethod
    def validate_timezone(cls, v: Any) -> Any:
        import zoneinfo

        if v and v not in zoneinfo.available_timezones():
            raise ValueError(f"Invalid timezone: {v}")
        return v

    @field_validator("device_id", "device_group_id", mode="before")
    @classmethod
    def normalize_blank_target(cls, v: Any) -> Any:
        return _blank_to_none(v)

    @model_validator(mode="after")
    def validate_exactly_one_target(self) -> PoEScheduleCreateIn:
        """Mirror the DB CHECK constraint: exactly one target, at create time."""
        if bool(self.device_id) == bool(self.device_group_id):
            raise ValueError(
                "supply exactly one of device_id or device_group_id "
                "(a schedule with neither can never fire)"
            )
        return self

    @model_validator(mode="after")
    def validate_times_differ(self) -> PoEScheduleCreateIn:
        if self.power_off_time == self.power_on_time:
            raise ValueError("power_off_time and power_on_time must be different")
        return self


class PoEScheduleUpdateIn(BaseModel):
    name: str | None = None
    enabled: bool | None = None
    device_id: str | None = None
    device_group_id: str | None = None
    port_numbers: list[int] | None = None
    power_off_time: str | None = Field(None, pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    power_on_time: str | None = Field(None, pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    days_of_week: list[int] | None = None
    timezone: str | None = None

    @field_validator("port_numbers", mode="before")
    @classmethod
    def validate_port_numbers(cls, v: Any) -> Any:
        if v:
            for port in v:
                if not isinstance(port, int) or port < 1 or port > 256:
                    raise ValueError(f"port_numbers values must be integers 1-256, got {port}")
        return v

    @field_validator("days_of_week", mode="before")
    @classmethod
    def validate_days_of_week(cls, v: Any) -> Any:
        if v:
            for day in v:
                if not isinstance(day, int) or day < 0 or day > 6:
                    raise ValueError(f"days_of_week values must be integers 0-6, got {day}")
        return v

    @field_validator("timezone", mode="before")
    @classmethod
    def validate_timezone(cls, v: Any) -> Any:
        import zoneinfo

        if v and v not in zoneinfo.available_timezones():
            raise ValueError(f"Invalid timezone: {v}")
        return v

    @field_validator("device_id", "device_group_id", mode="before")
    @classmethod
    def normalize_blank_target(cls, v: Any) -> Any:
        return _blank_to_none(v)

    @model_validator(mode="after")
    def validate_at_most_one_target(self) -> PoEScheduleUpdateIn:
        """At MOST one, not exactly one: this is a partial update.

        ``None`` here means "field not supplied", so the create schema's
        exactly-one rule would reject every ordinary rename. Both-supplied is the
        only XOR violation visible from the payload alone; the other half -- the
        row's resulting target state -- needs the stored row and is checked in
        ``update_poe_schedule``.
        """
        if self.device_id is not None and self.device_group_id is not None:
            raise ValueError(
                "supply at most one of device_id or device_group_id; setting one clears it"
            )
        return self

    @model_validator(mode="after")
    def validate_times_differ(self) -> PoEScheduleUpdateIn:
        if self.power_off_time is not None and self.power_on_time is not None:
            if self.power_off_time == self.power_on_time:
                raise ValueError("power_off_time and power_on_time must be different")
        return self


class PoEScheduleDetailOut(BaseModel):
    id: str
    name: str
    enabled: bool = True
    device_id: str | None = None
    device_group_id: str | None = None
    port_numbers: list[int] = Field(default_factory=list)
    power_off_time: str
    power_on_time: str
    days_of_week: list[int] = Field(default_factory=list)
    timezone: str = "UTC"
    last_action: str | None = None
    last_action_at: str | None = None
    created_at: str | None = None
    updated_at: str | None = None


# =====================================================================
# Schedule Routes
# =====================================================================


@router.get("/schedules", response_model=list[PoEScheduleDetailOut])
async def list_poe_schedules(
    site_id: str | None = Query(None),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> Any:
    """List all PoE schedules for the user's organization."""
    from sqlalchemy import or_

    from app.models.poe import PoESchedule

    org_id = _org_id(_user)
    q = (
        select(PoESchedule)
        .where(
            PoESchedule.organization_id == org_id,
            PoESchedule.deleted_at.is_(None),
        )
        .order_by(PoESchedule.name)
    )
    # Per-user site grant: a PoE schedule has a site dimension only
    # through its target device. A site-limited operator may only see schedules
    # whose target device lives in a site they are granted. Org-wide /
    # device-group schedules (no single device_id) carry no site binding and
    # are reserved for non-site-limited admins — fail them closed here so a
    # site-limited operator cannot enumerate sibling-site device schedules.
    if getattr(_user, "is_site_limited", False):
        granted = list(getattr(_user, "accessible_site_ids", None) or [])
        granted_devices = (
            select(Device.id).where(Device.site_id.in_(granted)).scalar_subquery()
            if granted
            else select(Device.id).where(Device.id.is_(None)).scalar_subquery()
        )
        q = q.where(PoESchedule.device_id.in_(granted_devices))
    if site_id:
        # A schedule has a site dimension only through its target device.
        # Keep device-targeted schedules for this site, plus org-wide /
        # device-group schedules (no single device_id) which aren't site-bound.
        site_devices = select(Device.id).where(Device.site_id == site_id).scalar_subquery()
        q = q.where(
            or_(
                PoESchedule.device_id.in_(site_devices),
                PoESchedule.device_id.is_(None),
            )
        )
    result = await session.execute(q)
    schedules = result.scalars().all()

    return [
        PoEScheduleDetailOut(
            id=str(s.id),
            name=s.name,
            enabled=s.enabled,
            device_id=str(s.device_id) if s.device_id else None,
            device_group_id=str(s.device_group_id) if s.device_group_id else None,
            port_numbers=s.port_numbers or [],
            power_off_time=s.power_off_time,
            power_on_time=s.power_on_time,
            days_of_week=s.days_of_week or [],
            timezone=s.timezone or "UTC",
            last_action=s.last_action,
            last_action_at=s.last_action_at.isoformat() if s.last_action_at else None,
            created_at=s.created_at.isoformat() if s.created_at else None,
            updated_at=s.updated_at.isoformat() if s.updated_at else None,
        )
        for s in schedules
    ]


@router.post("/schedules", response_model=PoEScheduleDetailOut, status_code=201)
async def create_poe_schedule(
    data: PoEScheduleCreateIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> Any:
    """Create a new PoE schedule."""
    _require_admin(_user)
    from app.models.enterprise import DeviceGroup
    from app.models.poe import PoESchedule

    org_id = _org_id(_user)

    # Validate device ownership
    if data.device_id:
        dev_check = await session.execute(
            select(Device.id)
            .join(Site, Device.site_id == Site.id)
            .where(Device.id == data.device_id, Site.organization_id == org_id)
        )
        if not dev_check.scalar_one_or_none():
            raise HTTPException(404, detail="Device not found")

    # Validate device group ownership
    if data.device_group_id:
        group_check = await session.execute(
            select(DeviceGroup.id).where(
                DeviceGroup.id == data.device_group_id,
                DeviceGroup.organization_id == org_id,
            )
        )
        if not group_check.scalar_one_or_none():
            raise HTTPException(404, detail="Device group not found")

    schedule = PoESchedule(
        organization_id=org_id,
        name=data.name,
        enabled=data.enabled,
        device_id=data.device_id,
        device_group_id=data.device_group_id,
        port_numbers=data.port_numbers,
        power_off_time=data.power_off_time,
        power_on_time=data.power_on_time,
        days_of_week=data.days_of_week,
        timezone=data.timezone,
    )
    session.add(schedule)
    await session.commit()

    return PoEScheduleDetailOut(
        id=str(schedule.id),
        name=schedule.name,
        enabled=schedule.enabled,
        device_id=str(schedule.device_id) if schedule.device_id else None,
        device_group_id=str(schedule.device_group_id) if schedule.device_group_id else None,
        port_numbers=schedule.port_numbers or [],
        power_off_time=schedule.power_off_time,
        power_on_time=schedule.power_on_time,
        days_of_week=schedule.days_of_week or [],
        timezone=schedule.timezone or "UTC",
        last_action=schedule.last_action,
        last_action_at=None,
        created_at=schedule.created_at.isoformat() if schedule.created_at else None,
        updated_at=schedule.updated_at.isoformat() if schedule.updated_at else None,
    )


def _switch_on_what_an_edit_left(
    session: AsyncSession,
    schedule: Any,
    *,
    device_id: Any,
    device_group_id: Any,
    port_numbers: list[int],
) -> None:
    """After an edit made while the ports are off: nothing stays off by accident.

    ``device_id``, ``device_group_id`` and ``port_numbers`` are what the schedule
    covered before the edit. The evaluator only looks at what a schedule covers now,
    so ports the edit dropped would never be switched on again. They go into a
    deleted copy of the schedule, which the evaluator switches on, also when a switch
    can only be reached later (``last_action_at`` empty, see app/tasks/poe.py).
    """
    same_target = (str(device_id or ""), str(device_group_id or "")) == (
        str(schedule.device_id or ""),
        str(schedule.device_group_id or ""),
    )
    covered = schedule.port_numbers if same_target else []
    dropped = [port for port in port_numbers if port not in covered]
    if dropped:
        owe_the_power_on(
            session, schedule, dropped, device_id=device_id, device_group_id=device_group_id
        )
    if not same_target:
        # It has not acted on its new target yet: it starts over, like a new one. What the
        # ledger has of it is older than this, also when this waited for a pass to end.
        schedule.last_action = None
        schedule.last_action_at = None
        schedule.updated_at = func.clock_timestamp()
    elif not schedule.enabled or sorted(covered) != sorted(port_numbers):
        # Switched off: the evaluator switches its ports on. Ports added: they owe
        # the action the others have taken.
        schedule.last_action_at = None


@router.put("/schedules/{schedule_id}", response_model=PoEScheduleDetailOut)
async def update_poe_schedule(
    schedule_id: str,
    data: PoEScheduleUpdateIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> Any:
    """Update an existing PoE schedule."""
    _require_admin(_user)
    from app.models.enterprise import DeviceGroup
    from app.models.poe import PoESchedule

    org_id = _org_id(_user)

    result = await session.execute(
        select(PoESchedule)
        .where(
            PoESchedule.id == schedule_id,
            PoESchedule.organization_id == org_id,
            PoESchedule.deleted_at.is_(None),
        )
        # An evaluation may be switching its ports right now: wait for what it did.
        .with_for_update()
    )
    schedule = result.scalar_one_or_none()
    if not schedule:
        raise HTTPException(404, detail="Schedule not found")

    # Validate device ownership if being updated
    if data.device_id is not None:
        dev_check = await session.execute(
            select(Device.id)
            .join(Site, Device.site_id == Site.id)
            .where(Device.id == data.device_id, Site.organization_id == org_id)
        )
        if not dev_check.scalar_one_or_none():
            raise HTTPException(404, detail="Device not found")

    # Validate device group ownership if being updated
    if data.device_group_id is not None:
        group_check = await session.execute(
            select(DeviceGroup.id).where(
                DeviceGroup.id == data.device_group_id,
                DeviceGroup.organization_id == org_id,
            )
        )
        if not group_check.scalar_one_or_none():
            raise HTTPException(404, detail="Device group not found")

    await notice_a_killed_pass(session, [schedule])
    held_off = may_hold_ports_off(schedule)
    before = {
        "device_id": schedule.device_id,
        "device_group_id": schedule.device_group_id,
        "port_numbers": list(schedule.port_numbers or []),
    }

    # Apply updates
    if data.name is not None:
        schedule.name = data.name
    if data.enabled is not None:
        schedule.enabled = data.enabled
    # Retargeting: setting one target CLEARS the other. Assigning without clearing
    # left the row with both set, which the XOR CHECK constraint rejects at COMMIT
    # as an unhandled CheckViolation -- a 500 -- and, on an appliance old enough to
    # predate the constraint, silently produced exactly the double-target rows
    # alembic 010 has to repair. The update schema has no way to spell "clear this
    # field" (``None`` means "not supplied"), so implying the clear is also the only
    # way retargeting a schedule can succeed at all.
    if data.device_id is not None:
        schedule.device_id = data.device_id
        schedule.device_group_id = None
    elif data.device_group_id is not None:
        schedule.device_group_id = data.device_group_id
        schedule.device_id = None
    elif not schedule.device_id and not schedule.device_group_id:
        # A row that predates the constraint and has no target at all. PostgreSQL
        # re-checks a NOT VALID constraint on every UPDATE, so even a plain rename
        # would 500 here. Say what is actually wrong instead.
        raise HTTPException(
            422,
            detail=(
                "this schedule has no target and can never fire; "
                "supply device_id or device_group_id to repair it"
            ),
        )
    if data.port_numbers is not None:
        schedule.port_numbers = data.port_numbers
    if data.power_off_time is not None:
        schedule.power_off_time = data.power_off_time
    if data.power_on_time is not None:
        schedule.power_on_time = data.power_on_time
    if data.days_of_week is not None:
        schedule.days_of_week = data.days_of_week
    if data.timezone is not None:
        schedule.timezone = data.timezone
    if held_off:
        _switch_on_what_an_edit_left(session, schedule, **before)

    await session.commit()
    # The database sets updated_at on an update, so the reply has to read it back: without
    # this every edit was saved and answered with a 500.
    await session.refresh(schedule)

    return PoEScheduleDetailOut(
        id=str(schedule.id),
        name=schedule.name,
        enabled=schedule.enabled,
        device_id=str(schedule.device_id) if schedule.device_id else None,
        device_group_id=str(schedule.device_group_id) if schedule.device_group_id else None,
        port_numbers=schedule.port_numbers or [],
        power_off_time=schedule.power_off_time,
        power_on_time=schedule.power_on_time,
        days_of_week=schedule.days_of_week or [],
        timezone=schedule.timezone or "UTC",
        last_action=schedule.last_action,
        last_action_at=schedule.last_action_at.isoformat() if schedule.last_action_at else None,
        created_at=schedule.created_at.isoformat() if schedule.created_at else None,
        updated_at=schedule.updated_at.isoformat() if schedule.updated_at else None,
    )


@router.delete("/schedules/{schedule_id}", status_code=204)
async def delete_poe_schedule(
    schedule_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> None:
    """Soft-delete a PoE schedule."""
    _require_admin(_user)
    from datetime import datetime

    from app.models.poe import PoESchedule

    org_id = _org_id(_user)

    result = await session.execute(
        select(PoESchedule)
        .where(
            PoESchedule.id == schedule_id,
            PoESchedule.organization_id == org_id,
            PoESchedule.deleted_at.is_(None),
        )
        # An evaluation may be switching its ports right now: wait for what it did.
        .with_for_update()
    )
    schedule = result.scalar_one_or_none()
    if not schedule:
        raise HTTPException(404, detail="Schedule not found")

    await notice_a_killed_pass(session, [schedule])
    if may_hold_ports_off(schedule):
        # Deleted while its ports are off: the evaluator switches them on first
        # (app/tasks/poe.py). Without this they stayed off for good.
        schedule.last_action_at = None
    schedule.deleted_at = datetime.now(UTC)
    await session.commit()

    return None
