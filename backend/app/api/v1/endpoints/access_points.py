# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Access Points Management API
============================================

Full AP control: listing, detail, radio config, SSID overrides,
mesh, LED, LAN port, RF scan, clients, adopt, locate, reboot.

Frontend expects these routes under ``/access-points/``.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.adapters.exceptions import AdapterError
from app.adapters.omada.client import RADIO_WIDTHS, radio_channel, radio_width
from app.api.v1.endpoints.unifi_deps import session_at_turn
from app.core.adapter_result import (
    adapter_read_data,
    controller_error,
    raise_for_adapter_result,
)
from app.core.dependencies import (
    removes_a_record,
    require_permissions,
)
from app.core.site_access import assert_can_access_site
from app.core.tenancy import tenant_filter
from app.db import get_session
from app.models.core import Site
from app.models.devices import (
    Device,
    DeviceType,
)
from app.services.adapter_factory import build_adapter_for_controller, choose_site_to_adopt
from app.services.adapter_preflight_common import confirmation_required
from app.services.device_metadata import firmware_update_known
from app.services.device_writes import (
    device_action,
    within,
    write_device_config,
    yes_answers,
)
from app.services.ztp import (
    NOT_ADOPTED_AGAIN,
    adoptable,
    hold_for_adoption,
    hold_where_it_is,
    may_not_be_there,
    note_adopted,
    note_forgotten,
    refuse_second_adoption,
)

logger = logging.getLogger(__name__)
router = APIRouter()


# =====================================================================
# Schemas
# =====================================================================


class RadioOut(BaseModel):
    band: str | None = None
    channel: int | None = None
    channel_width: int | None = None
    tx_power: int | None = None
    tx_power_mode: str | None = None
    clients: int | None = None


class APSummaryOut(BaseModel):
    id: str
    name: str
    model: str | None = None
    vendor: str | None = None
    mac_address: str | None = None
    ip_address: str | None = None
    site_id: str | None = None
    site_name: str | None = None
    controller_id: str | None = None
    status: str = "unknown"
    firmware_version: str | None = None
    #: These four are null when neither the sync nor a live read learned them (E643).
    clients: int | None = None
    uptime: int | None = None
    cpu_usage: float | None = None
    memory_usage: float | None = None
    mesh_enabled: bool = False
    led_enabled: bool | None = None
    radios: list[RadioOut] = Field(default_factory=list)
    update_available: bool = False


class APDetailOut(BaseModel):
    id: str
    name: str
    model: str | None = None
    vendor: str | None = None
    mac_address: str | None = None
    ip_address: str | None = None
    serial_number: str | None = None
    site_id: str | None = None
    controller_id: str | None = None
    status: str = "unknown"
    firmware_version: str | None = None
    #: These four are null when neither the sync nor a live read learned them (E643).
    clients: int | None = None
    uptime: int | None = None
    cpu_usage: float | None = None
    memory_usage: float | None = None
    mesh_enabled: bool = False
    led_enabled: bool | None = None
    radios: list[RadioOut] = Field(default_factory=list)
    lan_port_vlan_enabled: bool = False
    lan_port_vlan_id: int | None = None
    lan_port_poe_enabled: bool | None = None
    #: Null when they were not read; an access point without any has an empty list (E812).
    ssid_overrides: list[dict[str, Any]] | None
    location: dict[str, Any] | None = None
    #: As in the device's own detail (E773).
    can_be_adopted: bool
    #: Whether the controller answered for this access point just now. The values are those
    #: that were stored before when it did not (E812).
    is_live: bool


class APClientOut(BaseModel):
    mac_address: str
    name: str | None = None
    ip_address: str | None = None
    ssid: str | None = None
    band: str | None = None
    signal: int | None = None
    rx_rate: float | None = None
    tx_rate: float | None = None
    download: int | None = None
    upload: int | None = None
    vlan_id: int | None = None
    uptime: int | None = None


class RadioUpdateIn(BaseModel):
    channel: int | None = None
    channel_width: int | None = None
    tx_power: int | None = None
    tx_power_mode: str | None = None


class LanPortUpdateIn(BaseModel):
    vlan_enable: bool | None = None
    vlan_id: int | None = None
    poe_enable: bool | None = None


class SSIDOverrideIn(BaseModel):
    ssid_id: str
    enabled: bool


class MeshUpdateIn(BaseModel):
    enabled: bool


class LEDUpdateIn(BaseModel):
    setting: int = Field(..., ge=0, le=2, description="0=off, 1=on, 2=site_settings")


class LocationUpdateIn(BaseModel):
    latitude: float
    longitude: float


class APNameUpdateIn(BaseModel):
    name: str

    @field_validator("name")
    @classmethod
    def _named(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("An access point needs a name")
        return value.strip()


# =====================================================================
# Helpers
# =====================================================================


def _org_id(user: Any) -> Any:
    """Extract organization_id, raising 400 if missing."""
    oid = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(400, detail="Organization context required")
    return oid


def _org_site_filter(organization_id: UUID) -> Any:
    """Subquery of site IDs for the given organization."""
    return (
        select(Site.id)
        .where(Site.organization_id == organization_id, Site.deleted_at.is_(None))
        .scalar_subquery()
    )


async def _get_adapter_for_device(device: Device) -> Any:
    """Create adapter from device's controller credentials."""
    from app.services.adapter_base import GatewayServiceBase

    ctrl = device.controller
    if not ctrl:
        raise HTTPException(404, detail="Device has no controller")

    # SSRF gate — mirrors GatewayServiceBase enforcement so direct
    # adapter callers reject loopback / metadata hosts even on the
    # legacy switch/AP path.
    await GatewayServiceBase.allowed_addresses(ctrl.host)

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


async def _get_ap(session: AsyncSession, ap_id: str, current_user: Any) -> Device:
    """Load AP device with controller eagerly loaded, scoped to org + site grant."""
    result = await session.execute(
        select(Device)
        .options(selectinload(Device.controller), selectinload(Device.site))
        .where(
            Device.id == ap_id,
            Device.device_type == DeviceType.ACCESS_POINT,
            Device.deleted_at.is_(None),
            Device.site_id.in_(_org_site_filter(_org_id(current_user))),
        )
    )
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(404, detail="Access point not found")
    # a site-limited user may only touch APs in granted sites.
    assert_can_access_site(current_user, device.site_id, detail="Access point not found")
    return device


async def _live_read(device: Device, read: Callable[[Any], Awaitable[Any]]) -> Any:
    """What the controller says about an access point now, or None when there is nothing
    to ask: no controller, or a vendor without this read. Its page then shows what
    FreeSDN has on record.

    A read that failed is an error. Answered as an empty one, it said that the access
    point has no SSIDs of its own and uses no CPU or memory (E461).
    """
    if device.controller is None:
        return None
    try:
        adapter = await _get_adapter_for_device(device)
        async with adapter:
            answer = await read(adapter)
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise HTTPException(502, detail="Controller error")
    try:
        return adapter_read_data(answer)
    except HTTPException as e:
        if e.status_code == 501:
            return None
        raise


def _first_read(*values: Any) -> Any:
    """The first of ``values`` that was read, a 0 too; None when none of them was."""
    return next((value for value in values if value is not None), None)


def _width_mhz(measured: Any, radio: dict[str, Any]) -> int | None:
    """How wide a radio's channel is in MHz, or None when that is not known.

    What the radio really uses is in ``measured`` as ``bandWidth``, in MHz. Without that it
    is what the radio is set to: Omada's ``channelWidth`` is a code, which the server and
    the page read with two tables of their own (E472). Set to choose a width by itself, it
    has none here.
    """
    used = measured.get("bandWidth") if isinstance(measured, dict) else None
    for value in (used, radio.get("bandWidth"), radio.get("channel_width")):
        digits = str(value or "").upper().replace("MHZ", "").strip()
        if digits.isdecimal() and int(digits) in RADIO_WIDTHS:
            return int(digits)
    return radio_width(radio.get("channelWidth"))


def _radio_out(radio: dict[str, Any], meta: dict[str, Any]) -> RadioOut:
    """A radio as a controller's read gives it. ``meta`` is the access point's metadata:
    Omada's inventory keeps each band's measured state there (``wp2g``, ``wp5g``)."""
    measured = meta.get(f"wp{str(radio.get('band') or '').replace('-', '')}")
    return RadioOut(
        band=radio.get("band"),
        channel=radio.get("channel"),
        channel_width=_width_mhz(measured, radio),
        tx_power=radio.get("txPower") or radio.get("tx_power"),
        tx_power_mode=radio.get("txPowerMode") or radio.get("tx_power_mode"),
        clients=radio.get("clients"),
    )


def _device_to_summary(d: Device) -> APSummaryOut:
    """Convert a Device ORM record to APSummaryOut."""
    meta = d.device_metadata or {}
    radios_raw = meta.get("radios") or meta.get("radioConfig") or []
    radios = []
    if isinstance(radios_raw, list):
        radios = [_radio_out(r, meta) for r in radios_raw]

    # Build radios from per-band Omada fields when radioConfig / radios is absent
    if not radios:
        for band_suffix, band_label in [
            ("2g", "2.4 GHz"),
            ("5g", "5 GHz"),
            ("5g2", "5 GHz-2"),
            ("6g", "6 GHz"),
        ]:
            rs = meta.get(f"radioSetting{band_suffix}")
            wp = meta.get(f"wp{band_suffix}")
            if not rs:
                continue
            if not rs.get("radioEnable", True):
                continue
            # 0 is the controller's word for "chosen automatically", so a channel that
            # cannot be read is unknown, not 0 (E469).
            channel_int: int | None = None
            if wp and wp.get("actualChannel"):
                actual_ch = str(wp["actualChannel"]).strip()
                try:
                    channel_int = int(actual_ch.split()[0])
                except (ValueError, IndexError):
                    channel_int = None
            else:
                try:
                    channel_int = int(radio_channel(rs))
                except (ValueError, TypeError):
                    channel_int = None
            radios.append(
                RadioOut(
                    band=band_label,
                    channel=channel_int,
                    channel_width=_width_mhz(wp, rs),
                    tx_power=rs.get("txPower"),
                    tx_power_mode=None,
                    clients=meta.get(f"clientNum{band_suffix}"),
                )
            )

    return APSummaryOut(
        id=str(d.id),
        name=d.name,
        model=d.model,
        vendor=d.manufacturer,
        mac_address=d.mac_address,
        ip_address=d.ip_address,
        site_id=str(d.site_id) if d.site_id else None,
        site_name=d.site.name if d.site else None,
        controller_id=str(d.controller_id) if d.controller_id else None,
        status=d.status or "unknown",
        firmware_version=d.firmware_version,
        clients=_first_read(meta.get("clientNum"), meta.get("clients")),
        uptime=_first_read(d.uptime_seconds, meta.get("uptimeLong")),
        cpu_usage=_first_read(d.cpu_usage_percent, meta.get("cpuUtil")),
        memory_usage=_first_read(d.memory_usage_percent, meta.get("memUtil")),
        mesh_enabled=meta.get("meshEnabled", False),
        led_enabled=meta.get("ledSetting") == 1 if meta.get("ledSetting") is not None else None,
        radios=radios,
        update_available=firmware_update_known(meta),
    )


# =====================================================================
# Routes — List & Detail
# =====================================================================


class PaginatedAPResponse(BaseModel):
    items: list[APSummaryOut]
    total: int
    page: int
    per_page: int


@router.get("/", response_model=PaginatedAPResponse)
async def list_access_points(
    site_id: str | None = Query(None),
    status: str | None = Query(None),
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """List all access points with radio/client summary (paginated)."""
    base = select(Device).where(
        Device.device_type == DeviceType.ACCESS_POINT,
        Device.deleted_at.is_(None),
        tenant_filter(Device, _user),  # org + per-user site grant
    )
    if site_id:
        base = base.where(Device.site_id == site_id)
    if status:
        base = base.where(Device.status == status)

    # Total count
    count_result = await session.execute(select(func.count()).select_from(base.subquery()))
    total = count_result.scalar() or 0

    # Paginated query with eager loading
    q = (
        base.options(
            selectinload(Device.site),
            selectinload(Device.controller),
        )
        .order_by(Device.name, Device.id)
        .offset((page - 1) * per_page)
        .limit(per_page)
    )
    result = await session.execute(q)
    devices = result.scalars().all()

    return PaginatedAPResponse(
        items=[_device_to_summary(d) for d in devices],
        total=total,
        page=page,
        per_page=per_page,
    )


@router.get("/{ap_id}", response_model=APDetailOut)
async def get_access_point(
    ap_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get detailed AP info including live data from controller."""
    device = await _get_ap(session, ap_id, _user)
    meta = device.device_metadata or {}

    mac = device.mac_address
    live_detail: dict[str, Any] = {}
    ssid_overrides: list[dict[str, Any]] | None = None
    try:
        live_detail = await _live_read(device, lambda a: a.get_ap_detail(mac)) or {}
        ssid_overrides = await _live_read(device, lambda a: a.get_ap_ssid_overrides(mac))
    except HTTPException as e:
        if e.status_code != 502 or not may_not_be_there(device):
            raise

    # Merge live data with DB data
    radios_raw = live_detail.get("radios") or meta.get("radios") or meta.get("radioConfig") or []
    radios = []
    if isinstance(radios_raw, list):
        radios = [_radio_out(r, meta) for r in radios_raw]

    return APDetailOut(
        id=str(device.id),
        name=device.name,
        model=device.model,
        vendor=device.manufacturer,
        mac_address=device.mac_address,
        ip_address=device.ip_address,
        serial_number=device.serial_number,
        site_id=str(device.site_id) if device.site_id else None,
        controller_id=str(device.controller_id) if device.controller_id else None,
        status=live_detail.get("status") or device.status or "unknown",
        firmware_version=live_detail.get("firmware_version") or device.firmware_version,
        clients=_first_read(live_detail.get("clients"), meta.get("clientNum")),
        uptime=_first_read(live_detail.get("uptime"), device.uptime_seconds),
        cpu_usage=_first_read(live_detail.get("cpu_usage"), device.cpu_usage_percent),
        memory_usage=_first_read(live_detail.get("memory_usage"), device.memory_usage_percent),
        mesh_enabled=live_detail.get("mesh_enabled", meta.get("meshEnabled", False)),
        led_enabled=live_detail.get("led_enabled"),
        radios=radios,
        lan_port_vlan_enabled=live_detail.get("lan_port_vlan_enabled", False),
        lan_port_vlan_id=live_detail.get("lan_port_vlan_id"),
        lan_port_poe_enabled=live_detail.get("lan_port_poe_enabled"),
        ssid_overrides=ssid_overrides,
        location=meta.get("location"),
        can_be_adopted=device.id in await adoptable(session, [device]),
        is_live=bool(live_detail),
    )


# =====================================================================
# Routes — Clients
# =====================================================================


@router.get("/{ap_id}/clients", response_model=list[APClientOut])
async def get_ap_clients(
    ap_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get clients currently connected to this AP."""
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    try:
        async with adapter:
            clients = await adapter.get_ap_clients(device.mac_address)
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    return [
        APClientOut(
            mac_address=c.get("mac_address") or c.get("mac", ""),
            name=c.get("name") or c.get("hostname"),
            ip_address=c.get("ip_address") or c.get("ip"),
            ssid=c.get("ssid"),
            band=c.get("band"),
            signal=c.get("signal") or c.get("rssi"),
            rx_rate=c.get("rx_rate") or c.get("rxRate"),
            tx_rate=c.get("tx_rate") or c.get("txRate"),
            download=c.get("download"),
            upload=c.get("upload"),
            vlan_id=c.get("vlan_id") or c.get("vid"),
            uptime=c.get("uptime"),
        )
        for c in adapter_read_data(clients) or []
    ]


# =====================================================================
# Routes — Radio Config
# =====================================================================


@router.get("/{ap_id}/radios", response_model=list[RadioOut])
async def get_ap_radios(
    ap_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get radio configuration for all bands on this AP."""
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    try:
        async with adapter:
            radios = await adapter.get_ap_radios(device.mac_address)
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    return [_radio_out(r, device.device_metadata or {}) for r in adapter_read_data(radios) or []]


@router.patch("/{ap_id}/radios/{band}")
async def update_ap_radio(
    ap_id: str,
    band: str,
    data: RadioUpdateIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Update radio settings for a specific band (2g, 5g, 5g2, 6g)."""
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    config: dict[str, Any] = {}
    if data.channel is not None:
        config["channel"] = data.channel
    if data.channel_width is not None:
        config["channelWidth"] = data.channel_width
    if data.tx_power is not None:
        config["txPower"] = data.tx_power
    if data.tx_power_mode is not None:
        config["txPowerMode"] = data.tx_power_mode

    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="ap.radio",
            operation="update",
            payload={"band": band, **config},
            perform=lambda: within(
                adapter, lambda: adapter.update_ap_radio(device.mac_address, band, config)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    if not result.success:
        logger.error("Radio update failed: %s", result.message)
        raise_for_adapter_result(result)
    return {"success": True, "band": band}


# =====================================================================
# Routes — SSID Overrides
# =====================================================================


@router.get("/{ap_id}/ssid-overrides")
async def get_ap_ssid_overrides(
    ap_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get per-AP SSID overrides (which WLANs are enabled/disabled on this AP)."""
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    try:
        async with adapter:
            overrides = await adapter.get_ap_ssid_overrides(device.mac_address)
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    return adapter_read_data(overrides)


@router.put("/{ap_id}/ssid-overrides")
async def update_ap_ssid_overrides(
    ap_id: str,
    overrides: list[SSIDOverrideIn],
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Set per-AP SSID overrides."""
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    payload = [{"ssidId": o.ssid_id, "enabled": o.enabled} for o in overrides]

    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="ap.ssid_override",
            operation="update",
            payload={"overrides": payload},
            perform=lambda: within(
                adapter, lambda: adapter.update_ap_ssid_override(device.mac_address, payload)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    if not result.success:
        logger.error("SSID override update failed: %s", result.message)
        raise_for_adapter_result(result)
    return {"success": True}


# =====================================================================
# Routes — LAN Port
# =====================================================================


@router.get("/{ap_id}/lan-port")
async def get_ap_lan_port(
    ap_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get AP LAN port settings (VLAN, PoE passthrough)."""
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    try:
        async with adapter:
            lan_port = await adapter.get_ap_lan_port(device.mac_address)
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    return adapter_read_data(lan_port)


@router.patch("/{ap_id}/lan-port")
async def update_ap_lan_port(
    ap_id: str,
    data: LanPortUpdateIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Update AP LAN port settings (VLAN tagging, PoE passthrough)."""
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    config: dict[str, Any] = {}
    if data.vlan_enable is not None:
        config["localVlanEnable"] = data.vlan_enable
    if data.vlan_id is not None:
        config["localVlanId"] = data.vlan_id
    if data.poe_enable is not None:
        config["poeEnable"] = data.poe_enable

    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="ap.lan_port",
            operation="update",
            payload=dict(config),
            perform=lambda: within(
                adapter, lambda: adapter.configure_ap_lan_port(device.mac_address, config)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    if not result.success:
        logger.error("LAN port update failed: %s", result.message)
        raise_for_adapter_result(result)
    return {"success": True}


# =====================================================================
# Routes — Mesh
# =====================================================================


@router.patch("/{ap_id}/mesh")
async def update_ap_mesh(
    ap_id: str,
    data: MeshUpdateIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Enable/disable mesh networking on this AP."""
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="ap.mesh",
            operation="update",
            payload={"enabled": data.enabled},
            perform=lambda: within(
                adapter, lambda: adapter.set_ap_mesh(device.mac_address, data.enabled)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    if not result.success:
        logger.error("Mesh update failed: %s", result.message)
        raise_for_adapter_result(result)
    return {"success": True, "mesh_enabled": data.enabled}


# =====================================================================
# Routes — LED
# =====================================================================


@router.patch("/{ap_id}/led")
async def update_ap_led(
    ap_id: str,
    data: LEDUpdateIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Set AP LED mode (0=off, 1=on, 2=site_settings)."""
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="ap.led",
            operation="update",
            payload={"setting": data.setting},
            perform=lambda: within(
                adapter, lambda: adapter.set_device_led(device.mac_address, data.setting)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    if not result.success:
        logger.error("LED update failed: %s", result.message)
        raise_for_adapter_result(result)
    return {"success": True, "led_setting": data.setting}


# =====================================================================
# Routes — Location
# =====================================================================


@router.patch("/{ap_id}/location")
async def update_ap_location(
    ap_id: str,
    data: LocationUpdateIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Set AP geographical location."""
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="ap.location",
            operation="update",
            payload={"latitude": data.latitude, "longitude": data.longitude},
            perform=lambda: within(
                adapter,
                lambda: adapter.set_ap_location(device.mac_address, data.latitude, data.longitude),
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    if not result.success:
        logger.error("Location update failed: %s", result.message)
        raise_for_adapter_result(result)

    # Update DB metadata, as it is stored now: this copy was read before the controller
    # was contacted, and a sync may have written since (E396).
    await session.refresh(device, ["device_metadata"], with_for_update={"key_share": True})
    meta = dict(device.device_metadata or {})
    meta["location"] = {"latitude": data.latitude, "longitude": data.longitude}
    device.device_metadata = meta
    await session.commit()

    return {"success": True}


# =====================================================================
# Routes — RF Scan
# =====================================================================


@router.get("/{ap_id}/rf-scan")
async def get_ap_rf_scan(
    ap_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get RF scan results for this AP."""
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    try:
        async with adapter:
            scan = await adapter.get_ap_rf_scan(device.mac_address)
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    return adapter_read_data(scan)


# =====================================================================
# Routes — Device Actions
# =====================================================================


@router.post("/{ap_id}/reboot")
async def reboot_ap(
    ap_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
    confirm: bool = False,
) -> Any:
    """Reboot this access point."""
    # rebooting disrupts the AP/site — require explicit confirm, matching
    # the device-reboot / forget_ap / upgrade-firmware gates.
    if not confirm:
        raise HTTPException(
            status_code=400,
            detail="Rebooting disrupts the AP; pass confirm=true to proceed.",
        )
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    try:
        result = await device_action(
            session,
            device,
            actor_id=_user.id,
            action="reboot_device",
            parameters={},
            perform=lambda: within(adapter, lambda: adapter.reboot_device(device.mac_address)),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    if not result.success:
        logger.error("AP reboot failed: %s", result.message)
        raise_for_adapter_result(result)
    return {"success": True, "message": f"Reboot initiated for {device.name}"}


@router.post("/{ap_id}/locate")
async def locate_ap(
    ap_id: str,
    duration: int = Query(30, ge=5, le=120),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Let the AP's LED blink, to find it. No controller takes a ``duration``: it blinks
    until Locate is ended on the controller."""
    device = await _get_ap(session, ap_id, _user)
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
        raise  # read-only mode's refusal is 403, as on /devices/{id}/locate
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise HTTPException(502, detail="Controller error")

    if not result.success:
        logger.error("AP locate failed: %s", result.message)
        raise_for_adapter_result(result)
    return {"success": True}


@router.post("/{ap_id}/adopt")
async def adopt_ap(
    ap_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Adopt a pending AP into the controller."""
    device = await _get_ap(session, ap_id, _user)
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
            actor_id=_user.id,
            feature="device.adopt",
            operation="create",
            payload={},
            perform=adopt,
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    if not result.success:
        logger.error("AP adoption failed: %s", result.message)
        raise_for_adapter_result(result)

    await note_adopted(session, Device.id == device.id)
    await session.commit()

    return {"success": True, "message": f"Adoption initiated for {device.name}"}


@router.post("/{ap_id}/forget", dependencies=[Depends(removes_a_record)])
async def forget_ap(
    ap_id: str,
    confirmed: bool = Query(
        False,
        description="Must be true: forgetting an AP unadopts it and drops its config (irreversible).",
    ),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Forget (remove) this AP from the controller."""
    device = await _get_ap(session, ap_id, _user)
    # Catastrophic-op preflight: unadopting drops the AP's config and requires
    # re-adoption. Mirror the staged Omada preflight (bulk.device.forget is
    # CATASTROPHIC) — block on a single network:write toggle unless the caller
    # supplies an explicit second-factor confirmation.
    if not confirmed:
        raise confirmation_required(
            "Forgetting an access point is irreversible (it is unadopted and its "
            "config is dropped; the device must be re-adopted). Re-issue with "
            "confirmed=true to proceed.",
            confirm_with="confirmed",
        )
    adapter = await _get_adapter_for_device(device)

    async def forget() -> Any:
        await hold_where_it_is(session, device)
        return await within(adapter, lambda: adapter.forget_device(device.mac_address))

    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="device.forget",
            operation="delete",
            payload={},
            answers=yes_answers(confirmed=confirmed),
            perform=forget,
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    if not result.success:
        logger.error("AP forget failed: %s", result.message)
        raise_for_adapter_result(result)

    await note_forgotten(session, Device.id == device.id)
    await session.commit()

    return {
        "success": True,
        "message": f"Device {device.name} forgotten. {NOT_ADOPTED_AGAIN}",
    }


@router.post("/{ap_id}/upgrade")
async def upgrade_ap_firmware(
    ap_id: str,
    confirmed: bool = Query(
        False,
        description="Must be true: flashing firmware reboots the AP and risks bricking it.",
    ),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("firmware:upgrade")),
) -> Any:
    """Trigger firmware upgrade on this AP."""
    device = await _get_ap(session, ap_id, _user)
    # Catastrophic-op preflight: a firmware flash reboots the AP and can brick it,
    # and is not undoable. Mirror the staged Omada preflight (firmware.upgrade is
    # CATASTROPHIC) — block unless the caller supplies an explicit confirmation.
    if not confirmed:
        raise confirmation_required(
            "Flashing AP firmware reboots the device and can brick it (not undoable). "
            "Re-issue with confirmed=true to proceed.",
            confirm_with="confirmed",
        )
    adapter = await _get_adapter_for_device(device)

    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="device.firmware_upgrade",
            operation="update",
            payload={},
            answers=yes_answers(confirmed=confirmed),
            perform=lambda: within(adapter, lambda: adapter.upgrade_firmware(device.mac_address)),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e

    if not result.success:
        logger.error("AP firmware upgrade failed: %s", result.message)
        raise_for_adapter_result(result)
    return {"success": True, "message": f"Firmware upgrade initiated for {device.name}"}


@router.get("/{ap_id}/firmware")
async def get_ap_firmware_info(
    ap_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get firmware update status for this AP."""
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    try:
        async with adapter:
            info = await adapter.get_firmware_info(device.mac_address)
    except AdapterError:
        raise  # answered by its kind: a controller without this read is a 501
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise HTTPException(502, detail="Controller error")

    return adapter_read_data(info)


@router.patch("/{ap_id}/name")
async def update_ap_name(
    ap_id: str,
    data: APNameUpdateIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Rename the AP on its controller, then here.

    The name is saved only once the controller took it: a failed write, read-only
    mode or a vendor without this write (501) answers its error and changes nothing.
    """
    device = await _get_ap(session, ap_id, _user)
    adapter = await _get_adapter_for_device(device)

    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="ap.name",
            operation="update",
            payload={"name": data.name},
            perform=lambda: within(
                adapter, lambda: adapter.update_ap_name(device.mac_address, data.name)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        raise controller_error(e) from e
    raise_for_adapter_result(result)

    device.name = data.name
    await session.commit()
    return {
        "success": True,
        "name": data.name,
        "controller_synced": True,
        "controller_warning": None,
    }
