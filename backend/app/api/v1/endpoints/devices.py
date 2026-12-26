# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Device Endpoints
==============================

Read, update, and query operations for devices.
Devices are created via controller sync, not directly.
"""

import logging
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.adapters.exceptions import AdapterError
from app.api.v1.endpoints.unifi_deps import session_at_turn
from app.core.adapter_result import raise_for_adapter_result
from app.core.dependencies import (
    CurrentUser,
    is_unscoped_superuser,
    removes_a_record,
    require_permissions,
)
from app.core.redaction import redact_secrets
from app.core.security_utils import escape_like
from app.core.site_access import assert_can_access_site, can_reach_site, site_scope_filter
from app.core.tenancy import tenant_filter
from app.db import get_session
from app.models import (
    Device,
    DeviceClient,
    DevicePort,
    DeviceStatus,
    PortStatus,
    Site,
)
from app.schemas import (
    DeviceResponse,
    DeviceStats,
    DeviceUpdate,
    DeviceWithStats,
    PaginatedResponse,
)
from app.services.adapter_factory import (
    DEVICE_ID_KIND,
    adapter_device_id,
    build_adapter_for_controller,
    choose_site_to_adopt,
)
from app.services.adapter_opnsense_firewall import refuse_a_held_restart
from app.services.device_writes import (
    device_action,
    within,
    write_device_config,
    yes_answers,
)
from app.services.discovered_hosts import free_hosts_of, hold_device, move_device
from app.services.managed_devices import restart_permission
from app.services.site_contents import hold_live_sites
from app.services.ztp import (
    NOT_ADOPTED_AGAIN,
    adoptable,
    hold_for_adoption,
    hold_where_it_is,
    note_adopted,
    note_forgotten,
    refuse_second_adoption,
)

logger = logging.getLogger(__name__)

router = APIRouter()


# ===========================================
# List Devices
# ===========================================


@router.get("/", response_model=PaginatedResponse[DeviceWithStats])
async def list_devices(
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    site_id: UUID | None = None,
    controller_id: UUID | None = None,
    device_type: str | None = None,
    status: str | None = None,
    is_active: bool | None = None,
    search: str | None = Query(None, max_length=256),
    page: int = Query(1, ge=1),
    per_page: int = Query(25, ge=1, le=500),
) -> Any:
    """
    List devices with filtering and pagination.

    Filters:
    - site_id: Filter by site
    - controller_id: Filter by controller
    - device_type: Filter by type (switch, camera, etc.)
    - status: Filter by status (online, offline, etc.)
    - is_active: Filter by active status
    - search: Search by name, IP, or MAC address
    """
    # Build base query
    query = select(Device).where(Device.deleted_at.is_(None))

    # Tenant scoping (app.core.tenancy): the org filter (reached via
    # Site for this via-site model) AND the per-user site grant, in ONE canonical
    # helper instead of the hand-rolled block this replaces. Behavior-preserving:
    # an unscoped super sees all; org users see their org; a site-limited caller
    # sees only granted sites (and nothing if grant-less, fail-closed).
    query = query.where(tenant_filter(Device, current_user))

    # Apply filters
    if site_id:
        query = query.where(Device.site_id == site_id)

    if controller_id:
        query = query.where(Device.controller_id == controller_id)

    if device_type:
        query = query.where(Device.device_type == device_type)

    if status:
        query = query.where(Device.status == status)

    if is_active is not None:
        query = query.where(Device.is_active == is_active)

    if search:
        escaped = escape_like(search)
        search_pattern = f"%{escaped}%"
        query = query.where(
            (Device.name.ilike(search_pattern, escape="\\"))
            | (Device.ip_address.ilike(search_pattern, escape="\\"))
            | (Device.mac_address.ilike(search_pattern, escape="\\"))
        )

    # Get total count
    count_query = select(func.count()).select_from(query.subquery())
    total = await session.scalar(count_query) or 0

    # Apply pagination and eager loading to prevent N+1 queries
    query = (
        query.options(
            selectinload(Device.site),
            selectinload(Device.controller),
        )
        .offset((page - 1) * per_page)
        .limit(per_page)
    )
    query = query.order_by(Device.name, Device.id)

    result = await session.execute(query)
    devices = result.scalars().all()

    # Port / client counts for the Ports column + CSV export.
    # Two set-based grouped queries over JUST this page's device IDs
    # (not an N+1 loop) — constant query count regardless of page size.
    device_ids = [d.id for d in devices]
    port_counts: dict[UUID, tuple[int, int]] = {}
    client_counts: dict[UUID, int] = {}
    if device_ids:
        port_rows = await session.execute(
            select(
                DevicePort.device_id,
                func.count().label("total"),
                func.count(case((DevicePort.status == PortStatus.UP.value, 1))).label("active"),
            )
            .where(DevicePort.device_id.in_(device_ids))
            .group_by(DevicePort.device_id)
        )
        for did, total_ports, active_ports in port_rows.all():
            port_counts[did] = (int(total_ports), int(active_ports))

        client_rows = await session.execute(
            select(
                DeviceClient.device_id,
                func.count(case((DeviceClient.is_online.is_(True), 1))).label("online"),
            )
            .where(DeviceClient.device_id.in_(device_ids))
            .group_by(DeviceClient.device_id)
        )
        for did, online_clients in client_rows.all():
            client_counts[did] = int(online_clients)
    to_adopt = await adoptable(session, devices)

    items: list[DeviceWithStats] = []
    for device in devices:
        total_ports, active_ports = port_counts.get(device.id, (0, 0))
        base = DeviceResponse.model_validate(device, from_attributes=True)
        items.append(
            DeviceWithStats(
                **base.model_dump(),
                port_count=total_ports,
                active_port_count=active_ports,
                client_count=client_counts.get(device.id, 0),
                # What a controller reported may hold a login; every other way out hides it.
                metadata=redact_secrets(device.device_metadata or {}),
                capabilities=device.capabilities or {},
                can_be_adopted=device.id in to_adopt,
            )
        )

    return PaginatedResponse(
        items=items,
        total=total,
        page=page,
        per_page=per_page,
        pages=(total + per_page - 1) // per_page,
    )


# ===========================================
# Get Single Device
# ===========================================


@router.get("/{device_id}", response_model=DeviceWithStats)
async def get_device(
    device_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get a single device by ID with detailed stats."""
    result = await session.execute(
        select(Device)
        .options(
            selectinload(Device.site),
            selectinload(Device.controller),
            selectinload(Device.ports),
        )
        .where(Device.id == device_id, Device.deleted_at.is_(None))
    )
    device = result.scalar_one_or_none()

    if not device:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Device not found",
        )

    # Check organization access
    if not is_unscoped_superuser(current_user):
        if device.site.organization_id != current_user.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this device",
            )
        # Site-access enforcement: a site-limited user
        # can only see devices in their granted sites.
        if not current_user.can_access_site(device.site_id):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Device not found",
            )

    # Calculate stats
    port_count = len(device.ports) if device.ports else 0
    active_port_count = sum(1 for p in device.ports if p.status == "up") if device.ports else 0
    # Counted as in the list: the device page always showed 0 clients and no details (E419).
    client_count = await session.scalar(
        select(func.count())
        .select_from(DeviceClient)
        .where(DeviceClient.device_id == device.id, DeviceClient.is_online.is_(True))
    )

    # Build response from ORM model
    base = DeviceResponse.model_validate(device, from_attributes=True)
    return DeviceWithStats(
        **base.model_dump(),
        port_count=port_count,
        active_port_count=active_port_count,
        client_count=int(client_count or 0),
        metadata=redact_secrets(device.device_metadata or {}),
        capabilities=device.capabilities or {},
        can_be_adopted=device.id in await adoptable(session, [device]),
    )


# ===========================================
# Update Device
# ===========================================


@router.patch("/{device_id}", response_model=DeviceResponse)
async def update_device(
    device_id: UUID,
    device_data: DeviceUpdate,
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:update"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """
    Update device properties.

    Note: Core device data (MAC, IP, etc.) is managed by controller sync.
    This endpoint allows updating user-editable fields like name, location, notes, and the
    IP address of a device that has no controller and no module to name it.
    """
    result = await session.execute(
        select(Device)
        .options(selectinload(Device.site))
        .where(Device.id == device_id, Device.deleted_at.is_(None))
    )
    device = result.scalar_one_or_none()

    if not device:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Device not found",
        )

    # Check organization access
    if not is_unscoped_superuser(current_user):
        if device.site.organization_id != current_user.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this device",
            )
        # Site-access enforcement: a site-limited user cannot modify a device
        # outside their granted sites, nor where the grant only reads (S3).
        assert_can_access_site(current_user, device.site_id, detail="Device not found")

    # The route permission is only the role/API-key ceiling. Enforce the
    # resolved device site's read/write cap before applying any field changes.
    if not current_user.has_site_permission("device:update", device.site_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient site access for device update",
        )

    # Update fields
    update_data = device_data.model_dump(exclude_unset=True)

    # IDOR guard: a caller can only attach a credential that belongs to
    # their own organization. Without this an org_admin could point a
    # device at another tenant's credential by guessing its UUID.
    if "credential_id" in update_data and update_data["credential_id"] is not None:
        from app.models.core import Credential

        cred = (
            await session.execute(
                select(Credential).where(
                    Credential.id == update_data["credential_id"],
                    Credential.deleted_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        cred_org = getattr(cred, "organization_id", None) if cred else None
        if cred is None or (
            not is_unscoped_superuser(current_user) and cred_org != current_user.organization_id
        ):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Credential not found",
            )
        # Attaching a secret reference must respect the same site visibility
        # as credential reads. Organization-wide credentials remain usable.
        assert_can_access_site(current_user, cred.site_id, detail="Credential not found")

    ip_address = update_data.pop("ip_address", None)
    if ip_address is not None and ip_address != device.ip_address:
        await _correct_address(session, current_user, device, ip_address)

    for field, value in update_data.items():
        setattr(device, field, value)

    await session.commit()
    await session.refresh(device)

    return device


async def _correct_address(
    session: AsyncSession, current_user: CurrentUser, device: Device, ip_address: str
) -> None:
    """The user says that the device has another IP address now. No scan changes it."""
    from app.services.audit import AuditAction, AuditService, ResourceType

    # The site first, as an adoption holds it, but not shared: two corrections, or one and an
    # adoption, would both find the address free.
    held = await hold_live_sites(session, [device.site_id], changes=True)
    if not held or not await hold_device(session, device, ip_address):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    if device.controller_id is not None or device.external_id is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"{device.name} gets its IP address from its controller or its module",
        )
    before = device.ip_address
    names = await move_device(session, device, ip_address)
    if names:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Device with IP {ip_address} already exists in this site: "
            f"{' and '.join(names)}. If a scan has found {device.name} there, adopt that host "
            f"with the device_id {device.id}",
        )
    await AuditService(db=session).log(
        action=AuditAction.UPDATE,
        resource_type=ResourceType.DEVICE,
        resource_id=device.id,
        resource_name=device.name,
        organization_id=device.site.organization_id,
        site_id=device.site_id,
        actor_id=current_user.id,
        previous_state={"ip_address": before},
        new_state={"ip_address": ip_address},
    )


# ===========================================
# Delete Device
# ===========================================


@router.delete(
    "/{device_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(removes_a_record)],
)
async def delete_device(
    device_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:delete"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> None:
    """
    Soft-delete a device.

    Note: Device may be re-created on next controller sync. No auto-adoption rule adopts
    it then: a user does.
    """
    result = await session.execute(
        select(Device)
        .options(selectinload(Device.site))
        .where(Device.id == device_id, Device.deleted_at.is_(None))
    )
    device = result.scalar_one_or_none()

    if not device:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Device not found",
        )

    # Check organization access
    if not is_unscoped_superuser(current_user):
        if device.site.organization_id != current_user.organization_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied to this device",
            )
        # Site-access enforcement: removing a device needs a grant that removes
        # (an admin grant; S3).
        assert_can_access_site(current_user, device.site_id, detail="Device not found")

    if not current_user.has_site_permission("device:delete", device.site_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient site access for device deletion",
        )

    # Soft delete. The site is held as a correction of the address holds it: that one may be
    # giving the device a new host, which would stay adopted.
    await hold_live_sites(session, [device.site_id])
    await free_hosts_of(session, device.id)
    device.deleted_at = datetime.now(UTC)

    return None


# ===========================================
# Helpers
# ===========================================

# A module device's external_id prefix (DeviceSource.external_id_prefix) and the page
# that reads it live.
_MODULE_DEVICE_PAGES = {
    "gateway": "gateway",
    "firewall": "firewall",
    "nvr": "camera recorder",
    "pve": "hypervisor",
    "voip_phone": "phone",
}


async def _get_adapter_for_device(device: Device) -> Any:
    """Build with the shared controller authentication and TLS configuration."""
    ctrl = device.controller
    if not ctrl:
        # A module's device (a gateway, recorder, Proxmox node or phone) has no controller
        # here: its live reads are on its module's pages. "Device has no controller" read
        # as a broken device (the lab gateways, 2026-12-10).
        prefix, _, source_id = str(getattr(device, "external_id", None) or "").partition(":")
        where = _MODULE_DEVICE_PAGES.get(prefix) if source_id else None
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"This device is managed on its {where} page, not through a controller: "
                "its live reads are there"
                if where
                else "Device has no controller"
            ),
        )
    # A page's live read waits briefly for the controller's turn, or is answered
    # with its last response (app/services/device_live_read.py).
    from app.core.device_slot import controller_slot_key
    from app.services.device_live_read import take_device_turn

    await take_device_turn(controller_slot_key(ctrl))
    try:
        return session_at_turn(ctrl) or build_adapter_for_controller(ctrl, device)
    except AdapterError:
        # Preserve established adapter policy/error handling at the app boundary.
        raise
    except Exception:
        # Stored-secret getters and constructor validation can fail before an
        # adapter exists. Never expose their raw diagnostics or use ciphertext
        # as an authentication fallback. Cancellation is not caught here.
        logger.warning("Device controller adapter construction failed")
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Controller adapter unavailable",
        ) from None


async def _load_device(
    device_id: UUID,
    current_user: CurrentUser,
    session: AsyncSession,
    *,
    permission: str | None = None,
) -> Device:
    """Load device with controller + site, checking access."""
    result = await session.execute(
        select(Device)
        .options(selectinload(Device.site), selectinload(Device.controller))
        .where(Device.id == device_id, Device.deleted_at.is_(None))
    )
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    if not is_unscoped_superuser(current_user):
        if device.site.organization_id != current_user.organization_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")
        # a site-limited user (>=1 UserSiteAccess grant, not org_admin+)
        # may only touch devices in their granted sites. The read/CRUD handlers
        # (get/update/delete) enforce this, but the privileged ACTION handlers
        # (reboot/locate/led/adopt/forget/upgrade) + batch reached the device only
        # through _load_device, which checked org but NOT site — letting a
        # site-limited operator control out-of-scope devices. Enforce
        # it here so every action path inherits the boundary.
        # A grant that only reads acts on nothing (S3).
        assert_can_access_site(current_user, device.site_id, detail="Device not found")
    if permission is not None and not current_user.has_site_permission(permission, device.site_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient site access for device action",
        )
    return device


# ===========================================
# Device Actions
# ===========================================


class LEDSettingIn(BaseModel):
    setting: int = Field(..., ge=0, le=2, description="0=off, 1=on, 2=site_settings")


class BatchActionIn(BaseModel):
    # Cap to keep the IN(...) build bounded and prevent a 100k-UUID
    # batch from monopolizing adapter connections / worker time.
    # Real-world batch ops are tens of devices, not thousands.
    device_ids: list[UUID] = Field(..., min_length=1, max_length=500)


# ===========================================
# Batch Actions — MUST be registered BEFORE /{device_id}/... routes
# so FastAPI doesn't match "batch" as a UUID-shaped device_id and
# blackhole the request into the per-device handler with a 422.
# ===========================================


@router.post("/batch/reboot")
async def batch_reboot_devices(
    data: BatchActionIn,
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:admin"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    confirm: bool = Query(False, description="Must be true — rebooting a fleet disrupts the site."),
) -> dict[str, Any]:
    """Batch reboot multiple devices."""
    # FSDN-DW-BULK-REBOOT: fleet reboot is a site-wide outage; require confirmation.
    if not confirm:
        raise HTTPException(
            400, detail="Bulk reboot disrupts the fleet; pass confirm=true to proceed."
        )
    return await _batch_action(
        data.device_ids, "reboot_device", current_user, session, permission="device:admin"
    )


@router.post("/batch/upgrade")
async def batch_upgrade_firmware(
    data: BatchActionIn,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firmware:upgrade"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    confirm: bool = Query(False, description="Must be true — a bad fleet flash can brick devices."),
) -> dict[str, Any]:
    """Batch firmware upgrade for multiple devices.

    Gated on the ``firmware:upgrade`` permission, which an organization administrator
    holds and a site administrator does not (a bad fleet flash can brick devices),
    matching controllers.batch_firmware_upgrade and the modern firmware paths.
    ``device:admin`` is held by site admins, so the prior gate let them batch-flash.
    """
    # a fleet firmware flash is irreversible — require explicit
    # confirmation, matching the batch-reboot sibling.
    if not confirm:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Batch firmware flash can brick devices. Re-issue with confirm=true.",
        )
    return await _batch_action(
        data.device_ids, "upgrade_firmware", current_user, session, permission="firmware:upgrade"
    )


async def _batch_device_write(
    session: AsyncSession,
    device: Device,
    action: str,
    adapter: Any,
    method: Any,
    actor_id: UUID,
) -> Any:
    """One device of a batch: a reboot is audited, a firmware upgrade is staged.

    The staged write is refused with an HTTPException while read-only mode is
    on, which the batch reports as "rejected" for that device.
    """
    if action == "reboot_device":

        async def _reboot() -> Any:
            await refuse_a_held_restart(session, device.controller_id, adapter)
            return await method(device.mac_address)

        return await device_action(
            session,
            device,
            actor_id=actor_id,
            action="reboot_device",
            parameters={"batch": True},
            perform=_reboot,
        )
    from app.services.box_row import refuse_another_box

    await refuse_another_box(session, device, actor_id=actor_id)
    return await write_device_config(
        session,
        device,
        actor_id=actor_id,
        feature=f"device.batch.{action}",
        operation="update",
        payload={"batch": True},
        perform=lambda: method(device.mac_address),
    )


async def _batch_action(
    device_ids: list[UUID],
    action: str,
    current_user: CurrentUser,
    session: AsyncSession,
    *,
    permission: str,
) -> dict[str, Any]:
    """
    Execute a batch device action efficiently.

    Loads all devices in one query, groups by controller, and reuses
    a single adapter connection per controller instead of N separate ones.
    """
    from app.adapters.base import AdapterResult
    from app.adapters.exceptions import (
        AdapterConfirmationRequiredError,
        AdapterReadOnlyError,
        CapabilityNotSupportedError,
    )
    from app.services.box_row import NotTheBoxError, RestartHeldError

    # A duplicate identifier must never dispatch the same command twice.
    device_ids = list(dict.fromkeys(device_ids))

    # Single query to load all requested devices with controller + site
    result = await session.execute(
        select(Device)
        .options(selectinload(Device.site), selectinload(Device.controller))
        .where(
            Device.id.in_(device_ids),
            Device.deleted_at.is_(None),
        )
    )
    devices_by_id = {d.id: d for d in result.scalars().all()}

    # Access checks + group by controller
    from collections import defaultdict

    ctrl_groups: dict[UUID | None, list[Device]] = defaultdict(list)
    results: list[dict[str, Any]] = []

    for did in device_ids:
        device = devices_by_id.get(did)
        if not device:
            results.append(
                {
                    "device_id": str(did),
                    "success": False,
                    "outcome": "not_attempted",
                    "message": "Device not found",
                }
            )
            continue
        if not is_unscoped_superuser(current_user):
            if device.site.organization_id != current_user.organization_id:
                results.append(
                    {
                        "device_id": str(did),
                        "success": False,
                        "outcome": "not_attempted",
                        "message": "Access denied",
                    }
                )
                continue
            # site boundary on batch actions too.
            if not can_reach_site(current_user, device.site_id):
                results.append(
                    {
                        "device_id": str(did),
                        "success": False,
                        "outcome": "not_attempted",
                        "message": "Access denied",
                    }
                )
                continue
        if not current_user.has_site_permission(permission, device.site_id):
            results.append(
                {
                    "device_id": str(did),
                    "success": False,
                    "outcome": "not_attempted",
                    "message": "Insufficient site access",
                }
            )
            continue
        if not device.controller_id:
            results.append(
                {
                    "device_id": str(did),
                    "success": False,
                    "outcome": "not_attempted",
                    "message": "Device not managed by a controller",
                }
            )
            continue
        ctrl_groups[device.controller_id].append(device)

    def outcome(device: Device, kind: str, message: str) -> dict[str, Any]:
        return {
            "device_id": str(device.id),
            "success": kind == "accepted",
            "outcome": kind,
            "message": message,
        }

    def own_site(device: Device) -> str | None:
        """The Omada controller's own site of a device; None for another vendor's."""
        return (device.device_metadata or {}).get("_omada_site_id")

    unknown_message = "Command outcome is unknown; verify device state before retrying."
    rejected_codes = {
        "READ_ONLY",
        "CONFIRMATION_REQUIRED",
        "CONFIRM",
        "CONFLICT",
        "NO_SITE",
        "RATE_LIMITED",
        "NOT_SUPPORTED",
        "NOT_IMPLEMENTED",
        "INVALID_CONFIG",
        "SERVICE_NOT_ALLOWED",
    }

    # Keep one outcome per device even when connection cleanup fails after an
    # acknowledged command. Provider diagnostics are not public response text.
    for _ctrl_id, group in ctrl_groups.items():
        group_results: dict[UUID, dict[str, Any]] = {}
        adapter = None
        entered = False
        interrupted: BaseException | None = None
        cleanup_failed = False
        try:
            adapter = await _get_adapter_for_device(group[0])
            active_site = own_site(group[0])
            async with adapter:
                entered = True
                try:
                    for device in group:
                        invoked = False
                        try:
                            if own_site(device) != active_site:
                                # One login for all of them, and each in its own site.
                                active_site = own_site(device)
                                adapter.set_active_site(active_site)
                            method = getattr(adapter, action)
                            invoked = True
                            result = await _batch_device_write(
                                session, device, action, adapter, method, current_user.id
                            )
                            if isinstance(result, AdapterResult) and result.success is True:
                                item = outcome(
                                    device, "accepted", "Command accepted by controller."
                                )
                            elif (
                                isinstance(result, AdapterResult)
                                and result.success is False
                                and isinstance(result.error_code, str)
                                and result.error_code in rejected_codes
                            ):
                                item = outcome(
                                    device,
                                    "rejected",
                                    "Command refused by controller policy or capability.",
                                )
                            else:
                                item = outcome(device, "unknown", unknown_message)
                        except (NotTheBoxError, RestartHeldError) as exc:
                            item = outcome(device, "rejected", str(exc.detail))
                        except (
                            AdapterReadOnlyError,
                            AdapterConfirmationRequiredError,
                            CapabilityNotSupportedError,
                            HTTPException,
                        ):
                            item = outcome(
                                device,
                                "rejected",
                                "Command refused by controller policy or capability.",
                            )
                        except Exception:
                            item = (
                                outcome(device, "unknown", unknown_message)
                                if invoked
                                else outcome(
                                    device,
                                    "not_attempted",
                                    "Command not attempted; adapter operation unavailable.",
                                )
                            )
                        group_results[device.id] = item
                except BaseException as exc:
                    # Preserve cancellation even if __aexit__ raises or suppresses
                    # it. Returning failure here could invite a dangerous retry.
                    interrupted = exc
                    raise
        except BaseException as exc:
            if not isinstance(exc, Exception):
                interrupted = interrupted if interrupted is not None else exc
            elif entered:
                cleanup_failed = True
            logger.warning("Device batch controller session did not complete normally")
        finally:
            if adapter is not None and not entered:
                # __aexit__ is not invoked when __aenter__ fails.
                try:
                    await adapter.disconnect()
                except BaseException as exc:
                    if not isinstance(exc, Exception) and interrupted is None:
                        interrupted = exc
                    cleanup_failed = True
                    logger.warning("Device batch controller cleanup failed")
        if interrupted is not None:
            raise interrupted
        for device in group:
            item = group_results.get(device.id) or outcome(
                device, "not_attempted", "Command not attempted; controller session unavailable."
            )
            if cleanup_failed:
                item["warning"] = (
                    "Controller cleanup failed; accepted commands must not be replayed."
                )
            results.append(item)

    return {"results": results}


@router.post("/{device_id}/reboot")
async def reboot_device(
    device_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:reboot"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    confirm: bool = False,
) -> dict[str, Any]:
    """Reboot a device via its controller."""
    # rebooting disrupts the device/site — require an explicit
    # confirm (matching the batch-reboot gate). A default operator holds
    # device:reboot, so this is the destructive-action acknowledgement.
    if not confirm:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Rebooting disrupts the device; pass confirm=true to proceed.",
        )
    device = await _load_device(device_id, current_user, session, permission="device:reboot")
    if not current_user.has_site_permission(restart_permission(device), device.site_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Restarting a firewall takes its site off the network: it needs an "
            "administrator",
        )

    if not device.controller_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Device not managed by a controller"
        )

    adapter = await _get_adapter_for_device(device)

    async def _reboot() -> Any:
        async with adapter:
            await refuse_a_held_restart(session, device.controller_id, adapter)
            return await adapter.reboot_device(device.mac_address)

    try:
        result = await device_action(
            session,
            device,
            actor_id=current_user.id,
            action="reboot_device",
            parameters={},
            perform=_reboot,
        )
    except HTTPException:
        raise
    except AdapterError:
        raise  # middleware maps AdapterReadOnlyError->403, ConfirmationRequired->409, conn/auth->502/503
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Controller error")

    if not result.success:
        logger.error("Device reboot failed: %s", result.message)
        raise_for_adapter_result(result)

    # log user_id + device_id instead of email + device name.
    _uid = str(current_user.user.id) if hasattr(current_user, "user") else None
    logger.warning(
        "Device reboot executed",
        extra={"user_id": _uid, "device_id": str(device.id)},
    )
    return {"success": True, "message": "Reboot command sent", "device_id": str(device_id)}


@router.post("/{device_id}/locate")
async def locate_device(
    device_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:action"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    duration: int = Query(30, ge=5, le=120),
) -> dict[str, Any]:
    """Let a device's LED blink, to find it (APs only). No controller takes a
    ``duration``: it blinks until Locate is ended on the controller."""
    device = await _load_device(device_id, current_user, session, permission="device:action")
    adapter = await _get_adapter_for_device(device)
    # A locate is a write to the controller: its gate acts on read-only mode as it is
    # now, Postgres included, in every process (RO-1),
    # with the switch held until the request ends, so read-only mode turned on after
    # the check waits for the locate (RO-2, SORT row 73).
    from app.core.controller_reach import hold_switch_for_live_action
    from app.core.runtime_flags import refresh_adapter_read_only

    await hold_switch_for_live_action()
    await refresh_adapter_read_only()

    try:
        async with adapter:
            result = await adapter.locate_device(device.mac_address, duration)
    except AdapterError:
        raise  # middleware maps AdapterReadOnlyError->403, ConfirmationRequired->409, conn/auth->502/503
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Controller error")

    if not result.success:
        logger.error("Device locate failed: %s", result.message)
        raise_for_adapter_result(result)
    return {"success": True, "device_id": str(device_id)}


@router.patch("/{device_id}/led")
async def set_device_led(
    device_id: UUID,
    data: LEDSettingIn,
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:action"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """Set device LED mode (0=off, 1=on, 2=site_settings)."""
    device = await _load_device(device_id, current_user, session, permission="device:action")
    adapter = await _get_adapter_for_device(device)

    try:
        result = await write_device_config(
            session,
            device,
            actor_id=current_user.id,
            feature="device.led",
            operation="update",
            payload={"setting": data.setting},
            perform=lambda: within(
                adapter, lambda: adapter.set_device_led(device.mac_address, data.setting)
            ),
        )
    except HTTPException:
        raise
    except AdapterError:
        raise  # middleware maps AdapterReadOnlyError->403, ConfirmationRequired->409, conn/auth->502/503
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Controller error")

    if not result.success:
        logger.error("Device LED update failed: %s", result.message)
        raise_for_adapter_result(result)
    return {"success": True, "device_id": str(device_id), "led_setting": data.setting}


@router.post("/{device_id}/adopt")
async def adopt_device(
    device_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:admin"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """Adopt a pending device into the controller."""
    device = await _load_device(device_id, current_user, session, permission="device:admin")
    await refuse_second_adoption(session, device)
    adapter = await _get_adapter_for_device(device)
    choose_site_to_adopt(adapter, device.controller, device, device.site_id)

    async def adopt() -> Any:
        await hold_for_adoption(session, device)
        return await within(adapter, lambda: adapter.adopt_device(device.mac_address))

    try:
        result = await write_device_config(
            session,
            device,
            actor_id=current_user.id,
            feature="device.adopt",
            operation="create",
            payload={},
            perform=adopt,
        )
    except HTTPException:
        raise
    except AdapterError:
        raise  # middleware maps AdapterReadOnlyError->403, ConfirmationRequired->409, conn/auth->502/503
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Controller error")

    if not result.success:
        logger.error("Device adoption failed: %s", result.message)
        raise_for_adapter_result(result)

    await note_adopted(session, Device.id == device.id)
    await session.commit()

    return {
        "success": True,
        "message": f"Adoption initiated for {device.name}",
        "device_id": str(device_id),
    }


@router.post("/{device_id}/forget", dependencies=[Depends(removes_a_record)])
async def forget_device(
    device_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:admin"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    confirm: bool = False,
) -> dict[str, Any]:
    """Forget (remove) device from the controller."""
    # forgetting/unadopting a device is irreversible — require an explicit
    # confirm, matching the access_points forget_ap (confirmed=true) gate.
    if not confirm:
        raise HTTPException(
            status_code=400,
            detail="Forgetting a device unadopts it (irreversible); pass confirm=true to proceed.",
        )
    device = await _load_device(device_id, current_user, session, permission="device:admin")
    adapter = await _get_adapter_for_device(device)

    async def forget() -> Any:
        await hold_where_it_is(session, device)
        return await within(adapter, lambda: adapter.forget_device(device.mac_address))

    try:
        result = await write_device_config(
            session,
            device,
            actor_id=current_user.id,
            feature="device.forget",
            operation="delete",
            payload={},
            answers=yes_answers(confirmed=confirm),
            perform=forget,
        )
    except HTTPException:
        raise
    except AdapterError:
        raise  # middleware maps AdapterReadOnlyError->403, ConfirmationRequired->409, conn/auth->502/503
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Controller error")

    if not result.success:
        logger.error("Device forget failed: %s", result.message)
        raise_for_adapter_result(result)

    await note_forgotten(session, Device.id == device.id)
    await session.commit()

    return {
        "success": True,
        "message": f"Device {device.name} forgotten. {NOT_ADOPTED_AGAIN}",
        "device_id": str(device_id),
    }


@router.post("/{device_id}/upgrade")
async def upgrade_device_firmware(
    device_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("firmware:upgrade"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    confirm: bool = Query(
        False, description="Must be true — firmware flashing can brick the device."
    ),
) -> dict[str, Any]:
    """Trigger firmware upgrade for a device (needs ``firmware:upgrade``)."""
    # firmware flashing reboots the device and is irreversible —
    # require an explicit confirmation, matching the AP-upgrade + batch-reboot
    # sibling gates (the upgrade paths were the only destructive ops missing it).
    if not confirm:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Firmware flash reboots the device and can brick it. Re-issue with confirm=true.",
        )
    device = await _load_device(device_id, current_user, session, permission="firmware:upgrade")
    adapter = await _get_adapter_for_device(device)

    try:
        result = await write_device_config(
            session,
            device,
            actor_id=current_user.id,
            feature="device.firmware_upgrade",
            operation="update",
            payload={},
            answers=yes_answers(confirmed=confirm),
            perform=lambda: within(adapter, lambda: adapter.upgrade_firmware(device.mac_address)),
        )
    except HTTPException:
        raise
    except AdapterError:
        raise  # middleware maps AdapterReadOnlyError->403, ConfirmationRequired->409, conn/auth->502/503
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Controller error")

    if not result.success:
        logger.error("Device firmware upgrade failed: %s", result.message)
        raise_for_adapter_result(result)
    return {
        "success": True,
        "message": f"Firmware upgrade initiated for {device.name}",
        "device_id": str(device_id),
    }


def _device_read_reply(result: Any) -> dict[str, Any]:
    """A per-device read's answer as this route's dict.

    Only Omada has per-device firmware and metrics reads. Every other adapter
    answers with the base adapter's NOT_SUPPORTED stub, an AdapterResult, which
    the dict return type turned into a 500 (the Proxmox nodes on the lab,
    2026-12-10). A failed result raises its own status (501 when not supported);
    called outside the routes' ``except Exception`` so that is not made a 502.
    """
    from app.adapters.base import AdapterResult

    if isinstance(result, AdapterResult):
        raise_for_adapter_result(result)
        data = result.data
        return data if isinstance(data, dict) else {"data": data}
    if not isinstance(result, dict):
        return {"data": result}
    return result


@router.get("/{device_id}/firmware")
async def get_device_firmware_info(
    device_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """Get firmware update availability for a device."""
    device = await _load_device(device_id, current_user, session)
    adapter = await _get_adapter_for_device(device)
    controller_type = str(device.controller.controller_type or "").lower()

    try:
        async with adapter:
            if DEVICE_ID_KIND.get(controller_type) == "ignored":
                # A single-box adapter (OPNsense, pfSense, OpenWrt, MikroTik) reads
                # its own box and takes no device id: passing the MAC was a
                # TypeError, answered "Controller error" (502).
                info = await adapter.get_firmware_info()
            else:
                info = await adapter.get_firmware_info(
                    adapter_device_id(device, controller_type) or ""
                )
    except AdapterError:
        raise  # middleware maps AdapterReadOnlyError->403, ConfirmationRequired->409, conn/auth->502/503
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Controller error")
    return _device_read_reply(info)


@router.get("/{device_id}/metrics")
async def get_device_metrics(
    device_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """Get real-time device metrics (CPU, memory, traffic)."""
    device = await _load_device(device_id, current_user, session)
    adapter = await _get_adapter_for_device(device)

    try:
        async with adapter:
            metrics = await adapter.get_device_metrics(
                adapter_device_id(device, device.controller.controller_type) or ""
            )
    except AdapterError:
        raise  # middleware maps AdapterReadOnlyError->403, ConfirmationRequired->409, conn/auth->502/503
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="Controller error")
    return _device_read_reply(metrics)


# ===========================================
# Device Capabilities
# ===========================================

# Default capabilities by device type
_TYPE_CAPS: dict[str, dict[str, bool]] = {
    "switch": {
        "can_poe_control": True,
        "can_poe_status": True,
        "can_port_control": True,
        "can_port_status": True,
        "can_port_config": True,
        "can_vlan_config": True,
        "can_ssid_control": False,
        "can_client_list": True,
        "can_firmware_update": True,
        "can_backup": True,
        "can_reboot": True,
    },
    "access_point": {
        "can_poe_control": False,
        "can_poe_status": False,
        "can_port_control": False,
        "can_port_status": False,
        "can_port_config": False,
        "can_vlan_config": False,
        "can_ssid_control": True,
        "can_client_list": True,
        "can_firmware_update": True,
        "can_backup": True,
        "can_reboot": True,
    },
    "gateway": {
        "can_poe_control": False,
        "can_poe_status": False,
        "can_port_control": True,
        "can_port_status": True,
        "can_port_config": True,
        "can_vlan_config": True,
        "can_ssid_control": False,
        "can_client_list": True,
        "can_firmware_update": True,
        "can_backup": True,
        "can_reboot": True,
    },
    "router": {
        "can_poe_control": False,
        "can_poe_status": False,
        "can_port_control": True,
        "can_port_status": True,
        "can_port_config": True,
        "can_vlan_config": True,
        "can_ssid_control": False,
        "can_client_list": True,
        "can_firmware_update": True,
        "can_backup": True,
        "can_reboot": True,
    },
}

# Fallback (all false)
_DEFAULT_CAPS: dict[str, bool] = {
    "can_poe_control": False,
    "can_poe_status": False,
    "can_port_control": False,
    "can_port_status": False,
    "can_port_config": False,
    "can_vlan_config": False,
    "can_ssid_control": False,
    "can_client_list": False,
    "can_firmware_update": False,
    "can_backup": False,
    "can_reboot": True,
}


# Maps the legacy ``can_*`` booleans this endpoint returns onto the typed
# Capability codes an adapter manifest actually declares. Only entries listed
# here are resolved from the manifest; anything absent keeps the device-type
# default, so an unmapped key degrades to today's behaviour rather than
# silently reporting False.
_CAP_CODE_BY_FLAG: dict[str, tuple[str, ...]] = {
    "can_poe_control": ("switch.poe.control",),
    "can_poe_status": ("switch.poe.status",),
    "can_port_control": ("switch.port.enable",),
    "can_port_status": ("switch.port.status",),
    "can_port_config": ("switch.port.config",),
    "can_vlan_config": ("switch.vlan.management", "switch.vlan.create"),
    "can_ssid_control": ("wifi.ssid.management", "wifi.ssid.create"),
    "can_client_list": ("wifi.client.list",),
    "can_firmware_update": ("device.firmware.upgrade",),
    "can_backup": ("device.backup",),
    "can_reboot": ("device.reboot",),
}


#: The pages' own names of what they switch off, under which they look for the reason.
_PAGE_NAME_BY_FLAG = {
    "can_poe_control": "port.poe_control",
    "can_port_control": "port.admin_control",
    "can_vlan_config": "port.vlan_config",
}


async def _manifest_caps_for_device(device: Any, session: AsyncSession) -> dict[str, bool] | None:
    """
    Resolve a device's real capabilities from its controller's adapter manifest.

    Returns None when there is no controller, no registered adapter, or the
    manifest declares nothing for this device type -- callers then fall back to
    the device-type table.

    Without this the endpoint answered purely from ``_TYPE_CAPS``, so EVERY row
    with device_type == "switch" was advertised can_poe_control=True regardless
    of vendor, and the UI (PoEPage, SwitchesPage gate on this) offered PoE
    controls on hardware that has none. Adapters never populated the override
    path either: they emit typed Capability enums, not ``can_*`` keys, so
    ``stored`` was empty in practice.
    """
    controller_id = getattr(device, "controller_id", None)
    if not controller_id:
        return None
    try:
        from app.adapters.registry import get_adapter_registry
        from app.models.core import Controller

        ctrl = (
            await session.execute(
                select(Controller).where(
                    Controller.id == controller_id, Controller.deleted_at.is_(None)
                )
            )
        ).scalar_one_or_none()
        if ctrl is None:
            return None
        registry = get_adapter_registry()
        if not registry.has_adapter(ctrl.controller_type):
            return None
        manifest = registry.get_manifest(ctrl.controller_type)
        dtcap = (manifest.device_types or {}).get(device.device_type)
        if dtcap is None:
            return None
        declared = {str(c) for c in (dtcap.capabilities or [])}
        if not declared:
            return None
        return {
            flag: any(code in declared for code in codes)
            for flag, codes in _CAP_CODE_BY_FLAG.items()
        }
    except Exception:  # pragma: no cover - never fail a read on capability lookup
        logger.exception("capability manifest lookup failed for device %s", device.id)
        return None


@router.get("/{device_id}/capabilities")
async def get_device_capabilities(
    device_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> dict[str, Any]:
    """
    Return device capabilities for feature-gating in the UI.

    Merges default type-based capabilities with any stored overrides
    in the device's ``capabilities`` JSONB column.
    """
    device = await _load_device(device_id, current_user, session)

    stored: dict[str, Any] = device.capabilities or {}
    type_caps = dict(_TYPE_CAPS.get(device.device_type, _DEFAULT_CAPS))

    # Prefer what the backing adapter actually declares over the device-type
    # guess. Stored per-device overrides still win over both (applied below).
    manifest_caps = await _manifest_caps_for_device(device, session)
    if manifest_caps:
        type_caps.update({k: v for k, v in manifest_caps.items() if k in type_caps})

    # Build per-capability detail dicts
    driver_base_caps: dict[str, dict[str, Any]] = {}
    effective_caps: dict[str, dict[str, Any]] = {}
    for key, default_val in type_caps.items():
        cap_key = key.replace("can_", "")
        supported = stored.get(key, default_val)
        detail = {
            "supported": bool(supported),
            "can_write": bool(supported),
        }
        driver_base_caps[cap_key] = detail
        effective_caps[cap_key] = detail

    # Merge any extra keys from stored capabilities
    for key, val in stored.items():
        cap_key = key.replace("can_", "") if key.startswith("can_") else key
        if cap_key not in effective_caps:
            detail = {
                "supported": bool(val),
                "can_write": bool(val),
            }
            driver_base_caps[cap_key] = detail
            effective_caps[cap_key] = detail

    # Build boolean convenience fields
    booleans = {k: stored.get(k, type_caps.get(k, v)) for k, v in _DEFAULT_CAPS.items()}

    # Why the pages switch something off. This was empty, and the server's names of the
    # capabilities are not the pages', so no reason was ever shown (E860).
    restrictions: dict[str, str] = {}
    for key, name in _PAGE_NAME_BY_FLAG.items():
        if booleans[key]:
            continue
        if key in stored:
            restrictions[name] = "It is switched off in FreeSDN's record of this device"
        elif manifest_caps:
            restrictions[name] = "FreeSDN cannot do this through the controller of this device"
        else:
            restrictions[name] = "A device of this type does not have it"

    supported_count = sum(1 for d in effective_caps.values() if d["supported"])

    return {
        "device_id": str(device.id),
        "model": device.model or "",
        "vendor": device.manufacturer or "",
        "firmware_version": device.firmware_version,
        "driver_base_caps": driver_base_caps,
        "profile_restrictions": restrictions,
        "effective_caps": effective_caps,
        **booleans,
        "total_capabilities": len(effective_caps),
        "supported_capabilities": supported_count,
        "restricted_capabilities": len(restrictions),
    }


# ===========================================
# Device Statistics
# ===========================================


@router.get("/stats/summary", response_model=DeviceStats)
async def get_device_stats(
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:read"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    site_id: UUID | None = None,
) -> Any:
    """Get device statistics summary."""
    # a site-limited user (>=1 explicit grant) must only
    # see aggregates over their granted sites — the list/get/action handlers
    # already enforce this, but this stat endpoint previously scoped by
    # organization_id ONLY, leaking org-wide device counts to a site-limited
    # operator. Assert any explicit site_id and AND in the per-user grant filter.
    assert_can_access_site(current_user, site_id, detail="Not found")

    # Build base filter
    base_filter = [Device.deleted_at.is_(None), site_scope_filter(current_user, Device.site_id)]

    if not is_unscoped_superuser(current_user):
        base_filter.append(
            Device.site_id.in_(
                select(Site.id).where(
                    Site.organization_id == current_user.organization_id,
                    Site.deleted_at.is_(None),
                )
            )
        )

    if site_id:
        base_filter.append(Device.site_id == site_id)

    # Single aggregation query — counts by (device_type, status)
    agg_q = (
        select(
            Device.device_type,
            Device.status,
            func.count().label("cnt"),
        )
        .where(*base_filter)
        .group_by(Device.device_type, Device.status)
    )
    rows = (await session.execute(agg_q)).all()

    total = 0
    online = 0
    offline = 0
    by_type: dict[str, int] = {}
    by_status: dict[str, int] = {}

    for device_type, device_status, cnt in rows:
        total += cnt
        if device_status == DeviceStatus.ONLINE.value:
            online += cnt
        elif device_status == DeviceStatus.OFFLINE.value:
            offline += cnt
        by_type[device_type] = by_type.get(device_type, 0) + cnt
        by_status[device_status] = by_status.get(device_status, 0) + cnt

    return DeviceStats(
        total_devices=total,
        online_devices=online,
        offline_devices=offline,
        by_type=by_type,
        by_status=by_status,
    )
