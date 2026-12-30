# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Network Management API
=====================================

VLAN / Network CRUD, WiFi / SSID CRUD, client management,
topology map, and network summary.

Frontend expects these routes under ``/network/``.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Collection
from datetime import UTC
from typing import Any, NamedTuple
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.v1.endpoints.unifi_deps import session_at_turn
from app.core.adapter_result import raise_for_adapter_result
from app.core.changed_values import (
    bad_address,
    bad_name,
    bad_netmask,
    bad_range,
    refuse_bad_values,
)
from app.core.crypto import decrypt_credential, is_encrypted
from app.core.dependencies import (
    CurrentUser,
    get_current_active_user,
    require_permissions,
)
from app.core.security_utils import escape_like
from app.core.site_access import assert_can_access_site
from app.core.tenancy import tenant_filter
from app.core.tls_errors import failure_name
from app.core.url_secrets import exception_text, reply_text
from app.db import get_session
from app.models.core import Controller, Site
from app.models.devices import (
    Device,
    DeviceClient,
    DevicePort,
    DeviceStatus,
    DeviceType,
)
from app.modules.network.models import (
    Network,
    TopologyLink,
    WifiNetwork,
)
from app.modules.network.service import client_is_listed
from app.services import vlan_records
from app.services.adapter_factory import enter_record_site, get_adapter, sites_of_records
from app.services.controller_records import of_live_controller
from app.services.device_writes import (
    adapter_implements,
    controller_scope,
    those_that_take,
    write_through_staging,
    yes_answers,
)

logger = logging.getLogger(__name__)
router = APIRouter()


# =====================================================================
# Tenant-isolation helpers
# =====================================================================


def _org_id(user: Any) -> UUID:
    """Extract organization_id from the authenticated user or raise."""
    oid = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(400, detail="Organization context required")
    return oid


def _org_site_filter(organization_id: UUID) -> dict[str, Any]:
    """Return a scalar sub-query of site IDs belonging to *organization_id*."""
    return (
        select(Site.id)
        .where(Site.organization_id == organization_id, Site.deleted_at.is_(None))
        .scalar_subquery()
    )


def _verify_site_grant(current_user: Any, site_id: Any, *, detail: str = "Not found") -> None:
    """Per-user site-grant gate for single-resource reads / writes / actions.

    Thin wrapper over :func:`app.core.site_access.assert_can_access_site` so every
    object-by-id endpoint in this module enforces the grant the same way after the
    org-level lookup. No-op for super_admin / org_admin and grant-less users.
    """
    assert_can_access_site(current_user, site_id, detail=detail)


# =====================================================================
# Pydantic schemas
# =====================================================================

# --- VLAN / Network ---


class VlanOut(BaseModel):
    id: str
    vlan_id: int
    name: str
    description: str | None = None
    site_id: str | None = None
    dhcp_enabled: bool = False
    dhcp_start: str | None = None
    dhcp_end: str | None = None
    gateway: str | None = None
    subnet_mask: str | None = None
    # Controller-sync envelope — present only when the local DB commit
    # succeeded but the downstream controller write did not.  Callers
    # that do not check these fields are unaffected (both default to the
    # happy-path values). A read answers what the record still says of it.
    controller_synced: bool = True
    controller_warning: str | None = None
    #: A stable name for the warning's case, for a client to act on rather than the
    #: English text: ``not_created_by_freesdn`` (the step "manage this VLAN" applies).
    controller_warning_code: str | None = None


class VlanCreate(BaseModel):
    # 802.1Q VLAN IDs are 1-4094. 0 and 4095 are reserved.
    vlan_id: int = Field(..., ge=1, le=4094)
    name: str = Field(..., min_length=1, max_length=128)
    description: str | None = Field(None, max_length=1000)
    site_id: str | None = Field(None, max_length=64)
    dhcp_enabled: bool = False
    dhcp_start: str | None = Field(None, max_length=45)
    dhcp_end: str | None = Field(None, max_length=45)
    gateway: str | None = Field(None, max_length=45)
    subnet_mask: str | None = Field(None, max_length=45)


class VlanUpdate(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=128)
    description: str | None = Field(None, max_length=1000)
    dhcp_enabled: bool | None = None
    dhcp_start: str | None = Field(None, max_length=45)
    dhcp_end: str | None = Field(None, max_length=45)
    gateway: str | None = Field(None, max_length=45)
    subnet_mask: str | None = Field(None, max_length=45)


class VlanListResponse(BaseModel):
    items: list[VlanOut]
    total: int
    skip: int
    limit: int


# --- VLAN Alignment ---


class ControllerVlanStatus(BaseModel):
    controller_id: str
    controller_name: str
    present: bool = False
    dhcp_enabled: bool = False
    gateway: str | None = None
    subnet: str | None = None
    network_id: str | None = None
    differs: bool = False  # True when present but config diverges from majority


class VlanAlignmentItem(BaseModel):
    vlan_id: int
    name: str
    controllers: list[ControllerVlanStatus]
    all_aligned: bool = False
    present_count: int = 0
    total_controllers: int = 0


class VlanAlignmentResponse(BaseModel):
    site_id: str
    site_name: str
    items: list[VlanAlignmentItem]
    total_vlans: int = 0
    total_controllers: int = 0
    alignment_score: float = 0.0


# --- VLAN Distribute ---


class VlanDistributeIn(BaseModel):
    source_network_id: str = Field(..., description="Network record to copy from")
    target_controller_ids: list[str] = Field(
        ..., min_length=1, description="Controllers to copy to"
    )


class VlanDistributeResult(BaseModel):
    controller_id: str
    controller_name: str
    success: bool
    message: str | None = None
    network_id: str | None = None


class VlanDistributeResponse(BaseModel):
    vlan_id: int
    vlan_name: str
    results: list[VlanDistributeResult]
    succeeded: int = 0
    failed: int = 0


# --- WiFi ---


class WifiNetworkOut(BaseModel):
    id: str
    ssid: str
    security: str = "wpa2_personal"
    vlan_id: int | None = None
    vlan_in_force: str | None = Field(
        None,
        description=(
            "The VLANs of a network that vlan_id cannot say as one number, in the "
            'controller\'s own text: several ("10,20"), a range ("10-12") or those of a '
            "network chosen on the controller. Null when vlan_id has the VLAN, when there is "
            "none, and when the controller gives no such text. Beside a vlan_id, the "
            "controller has not taken that one, and these are still in force; an empty text "
            "there means that FreeSDN knew of no VLAN before it. Read-only."
        ),
    )
    site_id: str | None = None
    hidden: bool = False
    enabled: bool = True
    band: str = Field(
        "both",
        description=(
            'The bands: "2.4ghz", "5ghz", "6ghz", "both" (2.4 and 5 GHz), "all", or '
            '"unknown" for a setting of the controller FreeSDN has no name for.'
        ),
    )
    client_isolation: bool = False
    band_steering: bool = False
    fast_roaming: bool = False
    rate_limit_enabled: bool = False
    rate_limit_up: int | None = None
    rate_limit_down: int | None = None
    guest_network: bool = False
    wlan_group_name: str | None = None
    wlan_group_id: str | None = None
    external_id: str | None = None
    controller_id: str | None = None
    schedule_enabled: bool = False
    mac_filter_enabled: bool = False
    portal_enabled: bool = False
    # Controller-sync envelope — present only when the local DB commit
    # succeeded but the downstream controller write did not.
    controller_synced: bool = True
    controller_warning: str | None = None


# 802.11 SSID max is 32 chars; WPA2 PSK is 8-63 ASCII chars. WPA3 SAE
# allows up to 256 but vendor implementations cap at 63 for compat.
# Without these caps a 100 KB SSID/password was accepted and forwarded
# to the upstream controller adapter.
_WIFI_SECURITY = {
    "open",
    "wep",
    "wpa_personal",
    "wpa2_personal",
    "wpa3_personal",
    "wpa_wpa2_personal",
    "wpa2_wpa3_personal",
    "wpa2_enterprise",
    "wpa3_enterprise",
    # Omada's private keys per client (SORT row 60): read from the controller, sent back
    # unchanged by the edit form, and never written to a controller (refused below).
    "ppsk",
}
_WIFI_BAND = {"2.4ghz", "5ghz", "6ghz", "both", "all"}


def _validate_wifi_security(v: str | None) -> str | None:
    if v is None:
        return v
    if v not in _WIFI_SECURITY:
        raise ValueError(f"security must be one of: {sorted(_WIFI_SECURITY)}")
    return v


def _validate_wifi_band(v: str | None) -> str | None:
    if v is None:
        return v
    if v not in _WIFI_BAND:
        raise ValueError(f"band must be one of: {sorted(_WIFI_BAND)}")
    return v


class WifiNetworkCreate(BaseModel):
    ssid: str = Field(..., min_length=1, max_length=32)
    # WPA2 spec: 8-63 ASCII; allow shorter for open networks (handled
    # at security check). 63 is the WPA standard upper bound.
    password: str | None = Field(None, max_length=63)
    security: str = Field(default="wpa2_personal", max_length=32)
    vlan_id: int | None = Field(None, ge=1, le=4094)
    site_id: str | None = Field(None, max_length=64)
    hidden: bool = False
    enabled: bool = True
    band: str = Field(default="both", max_length=16)
    client_isolation: bool = False
    band_steering: bool = False
    fast_roaming: bool = False
    rate_limit_enabled: bool = False
    rate_limit_up: int | None = Field(None, ge=0, le=10_000_000)
    rate_limit_down: int | None = Field(None, ge=0, le=10_000_000)

    _v_security = field_validator("security")(
        classmethod(lambda _cls, v: _validate_wifi_security(v))
    )  # type: ignore[arg-type]
    _v_band = field_validator("band")(classmethod(lambda _cls, v: _validate_wifi_band(v)))  # type: ignore[arg-type]


class WifiNetworkUpdate(BaseModel):
    ssid: str | None = Field(None, min_length=1, max_length=32)
    password: str | None = Field(None, max_length=63)
    security: str | None = Field(None, max_length=32)
    vlan_id: int | None = Field(None, ge=1, le=4094)
    hidden: bool | None = None
    enabled: bool | None = None
    band: str | None = Field(None, max_length=16)
    client_isolation: bool | None = None
    band_steering: bool | None = None
    fast_roaming: bool | None = None
    rate_limit_enabled: bool | None = None
    rate_limit_up: int | None = Field(None, ge=0, le=10_000_000)
    rate_limit_down: int | None = Field(None, ge=0, le=10_000_000)

    _v_security = field_validator("security")(
        classmethod(lambda _cls, v: _validate_wifi_security(v))
    )  # type: ignore[arg-type]
    # "unknown" is what FreeSDN answered; a form sends it back unchanged.
    _v_band = field_validator("band")(
        classmethod(lambda _cls, v: v if v == "unknown" else _validate_wifi_band(v))
    )  # type: ignore[arg-type]


class WifiListResponse(BaseModel):
    items: list[WifiNetworkOut]
    total: int
    skip: int
    limit: int


class WifiToggleIn(BaseModel):
    enabled: bool


# --- Clients ---


class NetworkClientOut(BaseModel):
    id: str
    mac_address: str
    ip_address: str | None = None
    hostname: str | None = None
    display_name: str | None = None
    connection_type: str = "unknown"
    status: str = "unknown"
    blocked: bool = False
    connected_device_id: str | None = None
    ssid: str | None = None
    signal_strength: int | None = None
    #: None: the controller did not say. It was shown as 0 (E1521).
    rx_bytes: int | None = None
    tx_bytes: int | None = None
    first_seen: str | None = None
    last_seen: str | None = None


class NetworkClientListResponse(BaseModel):
    items: list[NetworkClientOut]
    total: int
    skip: int
    limit: int


# --- Topology ---


class TopologyNodeOut(BaseModel):
    id: str
    name: str
    device_type: str
    ip_address: str | None = None
    status: str = "unknown"
    model: str | None = None
    vendor: str | None = None


class TopologyLinkOut(BaseModel):
    source: str
    target: str
    source_port: str | None = None
    target_port: str | None = None
    speed: str | None = None
    status: str = "up"


class NetworkTopologyOut(BaseModel):
    nodes: list[TopologyNodeOut]
    links: list[TopologyLinkOut]


# --- Summary ---


class DeviceSummary(BaseModel):
    total: int = 0
    online: int = 0
    offline: int = 0
    by_type: dict[str, int] = Field(default_factory=dict)


class ClientSummary(BaseModel):
    total: int = 0
    online: int = 0
    wired: int = 0
    wireless: int = 0
    blocked: int = 0


class NetworkSummaryOut(BaseModel):
    devices: DeviceSummary = Field(default_factory=DeviceSummary)
    clients: ClientSummary = Field(default_factory=ClientSummary)
    total_vlans: int = 0
    total_wifi_networks: int = 0


# --- Network Devices ---


class NetworkDeviceOut(BaseModel):
    id: str
    name: str
    device_type: str
    model: str | None = None
    vendor: str | None = None
    firmware_version: str | None = None
    ip_address: str | None = None
    mac_address: str | None = None
    status: str = "unknown"
    uptime: int | None = None
    site_id: str | None = None
    capabilities: dict[str, bool] | None = None


class NetworkDeviceListResponse(BaseModel):
    items: list[NetworkDeviceOut]
    total: int
    skip: int
    limit: int


# --- Switch Port Config (for /network/devices/{id}/ports) ---


class SwitchPortConfigOut(BaseModel):
    id: str
    device_id: str
    port_number: int
    name: str | None = None
    enabled: bool = True
    poe_enabled: bool = False
    native_vlan: int = 1
    tagged_vlans: list[int] = Field(default_factory=list)
    status: str = "unknown"
    speed: str | None = None
    duplex: str | None = None
    poe_power_draw: float | None = None
    rx_bytes: int = 0
    tx_bytes: int = 0


class SwitchPortUpdate(BaseModel):
    # name capped to DB column width; tagged_vlans capped because a
    # 4094-element list (entire 802.1Q range) is unrealistic and a
    # 100k garbage list would otherwise reach the DB write.
    name: str | None = Field(None, max_length=128)
    enabled: bool | None = None
    poe_enabled: bool | None = None
    native_vlan: int | None = Field(None, ge=1, le=4094)
    tagged_vlans: list[int] | None = Field(None, max_length=64)


class PortVlanIn(BaseModel):
    """Body for /devices/{id}/ports/{n}/vlan — was bare ``dict``.

    Bare ``dict`` bypasses pydantic constraint enforcement entirely;
    a 100 KB ``data`` body would reach the setattr loop unchecked.
    Wrap with the same caps as ``SwitchPortUpdate``.
    """

    native_vlan: int | None = Field(None, ge=1, le=4094)
    tagged_vlans: list[int] | None = Field(None, max_length=64)


# =====================================================================
# Helper: build adapter for a controller
# =====================================================================


def _decrypt_if_needed(value: str | None) -> str:
    """Return plaintext value for encrypted controller secrets."""
    if not value:
        return ""
    if not is_encrypted(value):
        return value
    try:
        return decrypt_credential(value)
    except ValueError:
        raise ValueError("Stored controller credential could not be decrypted") from None


async def _get_adapter_for_controller(ctrl: Controller) -> Any:
    # A page's live read waits briefly for the controller's turn, or is answered
    # with its last response (app/services/device_live_read.py).
    from app.core.device_slot import controller_slot_key
    from app.services.adapter_factory import unifi_settings
    from app.services.device_live_read import take_device_turn

    await take_device_turn(controller_slot_key(ctrl))
    if (shared := session_at_turn(ctrl)) is not None:
        return shared

    cloud_kwargs: dict[str, Any] = {}
    if ctrl.connection_mode == "cloud":
        cloud_kwargs = {
            "client_id": ctrl.client_id or "",
            "client_secret": _decrypt_if_needed(ctrl.client_secret),
            "omada_id": ctrl.omada_id or "",
            "cloud_region": ctrl.cloud_region or "us",
        }
    return get_adapter(
        controller_type=ctrl.controller_type,
        host=ctrl.host,
        username=ctrl.username or "",
        password=_decrypt_if_needed(ctrl.password),
        port=ctrl.port,
        use_ssl=ctrl.use_ssl,
        verify_ssl=ctrl.verify_ssl,
        mode=ctrl.connection_mode or "local",
        **cloud_kwargs,
        **unifi_settings(ctrl),
    )


# =====================================================================
# VLAN / Network routes
# =====================================================================


@router.get("/vlans", response_model=VlanListResponse)
async def list_vlans(
    site_id: str | None = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    q = select(Network).where(
        Network.deleted_at.is_(None),
        of_live_controller(Network.controller_id),
        tenant_filter(Network, _user),
    )
    if site_id:
        q = q.where(Network.site_id == site_id)

    total_q = select(func.count()).select_from(q.subquery())
    total = (await session.execute(total_q)).scalar() or 0

    q = q.offset(skip).limit(limit).order_by(Network.vlan_id)
    result = await session.execute(q)
    items = [_vlan_to_out(n, _recorded_sync(n)) for n in result.scalars().all()]
    return VlanListResponse(items=items, total=total, skip=skip, limit=limit)


@router.get("/vlans/alignment", response_model=VlanAlignmentResponse)
async def get_vlan_alignment(
    site_id: str = Query(..., description="Site to check alignment for"),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    """Check VLAN alignment across controllers at a site.

    Groups all Network records by vlan_id for the given site,
    then shows which controllers have/lack each VLAN.
    Only useful when a site has 2+ controllers.
    """
    org_id = _org_id(_user)

    # Verify site belongs to org
    site_result = await session.execute(
        select(Site).where(
            Site.id == site_id, Site.organization_id == org_id, Site.deleted_at.is_(None)
        )
    )
    site = site_result.scalar_one_or_none()
    if not site:
        raise HTTPException(404, detail="Site not found")
    _verify_site_grant(_user, site.id, detail="Site not found")

    # Get all controllers at this site
    ctrl_result = await session.execute(
        select(Controller).where(
            Controller.site_id == site_id,
            Controller.deleted_at.is_(None),
            Controller.no_pbx_pair(),
        )
    )
    at_site = ctrl_result.scalars().all()

    # Get all VLANs at this site
    vlan_result = await session.execute(
        select(Network)
        .where(
            Network.site_id == site_id,
            Network.deleted_at.is_(None),
            of_live_controller(Network.controller_id),
        )
        .order_by(Network.vlan_id)
    )
    vlans = vlan_result.scalars().all()

    # One that takes no VLAN and has none was "missing" every VLAN, so no site with a
    # Proxmox host or a storage box was ever aligned (E1519).
    counted = {c.id for c in those_that_take(at_site, _TAKEN_WITH["VLAN"])}
    counted |= {v.controller_id for v in vlans}
    controllers = [c for c in at_site if c.id in counted]

    # Group VLANs by vlan_id
    vlan_map: dict[int, dict] = {}
    for v in vlans:
        if v.vlan_id not in vlan_map:
            vlan_map[v.vlan_id] = {"name": v.name, "controllers": {}}
        if v.controller_id:
            vlan_map[v.vlan_id]["controllers"][str(v.controller_id)] = v

    # Build alignment items
    items = []
    total_cells = 0
    aligned_cells = 0
    for vid in sorted(vlan_map.keys()):
        info = vlan_map[vid]

        # Collect config fingerprints to detect differences among present VLANs
        present_configs: list[tuple[bool, str | None, str | None]] = []
        for ctrl in controllers:
            net = info["controllers"].get(str(ctrl.id))
            if net is not None:
                present_configs.append((net.dhcp_enabled, net.gateway, net.subnet))

        # Majority config (most common tuple) — used to flag outliers
        majority_config = None
        if present_configs:
            from collections import Counter

            majority_config = Counter(present_configs).most_common(1)[0][0]

        ctrl_statuses = []
        has_difference = False
        for ctrl in controllers:
            net = info["controllers"].get(str(ctrl.id))
            differs = False
            if net is not None and majority_config is not None:
                this_config = (net.dhcp_enabled, net.gateway, net.subnet)
                differs = this_config != majority_config
                if differs:
                    has_difference = True
            ctrl_statuses.append(
                ControllerVlanStatus(
                    controller_id=str(ctrl.id),
                    controller_name=ctrl.name,
                    present=net is not None,
                    dhcp_enabled=net.dhcp_enabled if net else False,
                    gateway=net.gateway if net else None,
                    subnet=net.subnet if net else None,
                    network_id=str(net.id) if net else None,
                    differs=differs,
                )
            )
            total_cells += 1
            if net is not None and not differs:
                aligned_cells += 1

        present = sum(1 for s in ctrl_statuses if s.present)
        items.append(
            VlanAlignmentItem(
                vlan_id=vid,
                name=info["name"],
                controllers=ctrl_statuses,
                all_aligned=present == len(controllers) and not has_difference,
                present_count=present,
                total_controllers=len(controllers),
            )
        )

    return VlanAlignmentResponse(
        site_id=str(site.id),
        site_name=site.name,
        items=items,
        total_vlans=len(items),
        total_controllers=len(controllers),
        alignment_score=aligned_cells / total_cells if total_cells > 0 else 1.0,
    )


@router.post("/vlans/distribute", response_model=VlanDistributeResponse)
async def distribute_vlan(
    data: VlanDistributeIn,
    session: AsyncSession = Depends(get_session),
    _user: CurrentUser = Depends(require_permissions("config:write")),
) -> dict[str, Any]:
    """Copy a VLAN from one controller to other controllers at the same site.

    Creates the VLAN on each target controller via the adapter, then
    creates matching Network records in the database.
    """
    org_id = _org_id(_user)

    # Load source network
    source_result = await session.execute(
        select(Network).where(
            Network.id == data.source_network_id,
            Network.deleted_at.is_(None),
            Network.site_id.in_(_org_site_filter(org_id)),
        )
    )
    source = source_result.scalar_one_or_none()
    if not source:
        raise HTTPException(404, detail="Source VLAN not found")
    _verify_site_grant(_user, source.site_id, detail="Source VLAN not found")

    # Load target controllers (must be same site AND same org as source)
    ctrl_result = await session.execute(
        select(Controller).where(
            Controller.id.in_(data.target_controller_ids),
            Controller.site_id == source.site_id,
            Controller.site_id.in_(_org_site_filter(org_id)),
            Controller.deleted_at.is_(None),
            Controller.no_pbx_pair(),
        )
    )
    targets = ctrl_result.scalars().all()
    if not targets:
        raise HTTPException(400, detail="No valid target controllers found at the same site")

    # One change group for the whole distribution: a staged row per target
    # controller, every controller preflighted before any VLAN is created, and
    # a result per controller. A controller that refuses gets no VLAN and does
    # not keep the others from theirs: those it held up go on in a group of
    # their own. One whose answer was lost stops the rest. The
    # VLANs already applied stay and are reported: nothing is deleted again
    # automatically, because FreeSDN cannot tell a VLAN it created from one the
    # controller already had (OpenWrt updates an existing vlan<id> interface
    # and answers "Created", Omada answers "already exists" as a success, and
    # MikroTik's delete takes the first bridge entry with the tag on any bridge).
    from app.services.adapter_staging import GroupMember, MemberOutcome
    from app.services.device_writes import apply_group_through_staging

    members: list[GroupMember] = []
    #: The controllers whose preflight refused.
    refused: set[str] = set()
    # The controller's own id of each VLAN Distribute creates (``vlan_records.listed_vlan_id``).
    listed_ids: dict[str, str | None] = {}
    for ctrl in targets:
        key = str(ctrl.id)
        read_from = await sites_of_records(session, ctrl)
        adapter: Any = None
        build_error: str | None = None
        try:
            adapter = await _get_adapter_for_controller(ctrl)
        except Exception as exc:  # noqa: BLE001 - reported by the preflight
            build_error = failure_name(exc)

        # Every adapter gets (vlan_id, name) and creates a layer-2 VLAN. Omada was
        # sent FreeSDN's own field names for the subnet, gateway and DHCP, which it
        # does not know and drops, and the record and the message claimed them; with
        # no purpose of its own the VLAN was even asked for as a routed interface.
        # So the record and the message claim no layer-3 settings anywhere.
        async def _may_go(
            adapter: Any = adapter,
            build_error: str | None = build_error,
            ctrl: Any = ctrl,
            read_from: set[str] = read_from,
        ) -> Any:
            if adapter is None:
                return f"the controller could not be reached ({build_error})"
            if not adapter_implements(adapter, "create_vlan"):
                return "this controller's adapter cannot create a VLAN"
            try:
                async with adapter:
                    # The adapter keeps the site for ``_create``.
                    await enter_record_site(adapter, ctrl, source.site_id, read_from=read_from)
            except HTTPException as exc:
                return reply_text(str(exc.detail))
            except Exception as exc:  # noqa: BLE001 - the reason is the answer
                return reply_text(f"the controller did not answer ({failure_name(exc)})")
            return None

        async def _preflight(may_go: Any = _may_go, key: str = key) -> Any:
            reason = await may_go()
            if reason:
                refused.add(key)
            return reason

        async def _create(adapter: Any = adapter, key: str = key) -> Any:
            async with adapter:
                created = await adapter.create_vlan(source.vlan_id, source.name)
                listed_ids[key] = await vlan_records.listed_vlan_id(
                    adapter, source.vlan_id, created
                )
                return created

        member = GroupMember(
            key=key,
            organization_id=org_id,
            controller_id=ctrl.id,
            site_id=source.site_id,
            feature="network.vlan.distribute",
            operation="create",
            target_id=str(source.vlan_id),
            payload={
                "vlan_id": source.vlan_id,
                "name": source.name,
                "layer3": False,
                "source_network_id": str(source.id),
            },
            perform=_create,
            preflight=_preflight,
        )
        members.append(member)

    by_key: dict[str, MemberOutcome] = {}
    going = members
    while going:
        try:
            outcome = await apply_group_through_staging(
                session,
                going,
                # The VLAN routes have never taken a force flag; unchanged.
                force=True,
                actor_id=_user.id,
                notes=f"VLAN {source.vlan_id} distributed to {len(members)} controllers",
            )
        except HTTPException as exc:
            # Read-only mode: refused before any of these controllers was contacted.
            why = reply_text(str(exc.detail))
            by_key.update((m.key, MemberOutcome(m.key, None, "not_applied", why)) for m in going)
            break
        by_key.update((m.key, m) for m in outcome.members)
        if outcome.taken_over or not (
            outcome.preflight_refused or any(m.status == "failed" for m in outcome.members)
        ):
            break
        held_up = [
            m for m in going if by_key[m.key].status == "not_applied" and m.key not in refused
        ]
        going = held_up if len(held_up) < len(going) else []
    stopped = any(m.status != "applied" for m in by_key.values())
    results: list[VlanDistributeResult] = []
    #: The records made here whose VLAN the controller had not had (D4).
    made: list[tuple[Controller, Network]] = []
    # No sync, "manage this VLAN" step or second distribution gives these VLANs a record
    # between the look for one and the save. Controllers in one order, so two
    # distributions never wait on each other.
    for key in sorted(key for key, member in by_key.items() if member.status == "applied"):
        await vlan_records.lock_controller(session, key)
    for ctrl in targets:
        member_outcome = by_key.get(str(ctrl.id))
        if member_outcome is None or member_outcome.status != "applied":
            reason = (member_outcome.reason if member_outcome else None) or "not applied"
            results.append(
                VlanDistributeResult(
                    controller_id=str(ctrl.id),
                    controller_name=ctrl.name,
                    success=False,
                    message=reason,
                )
            )
            continue
        adapter_result = member_outcome.result
        # Create DB record. AdapterResult carries its payload in ``data``;
        # this read ``value``, so the external id was never stored.
        ext_id = None
        val = getattr(adapter_result, "data", None)
        if isinstance(val, dict):
            # OPNsense answers its uuid, not an id: keep it, so a delete
            # addresses that VLAN rather than any VLAN with the tag.
            ext_id = val.get("id") or _device_uuid(adapter_result)
        ext_id = ext_id or listed_ids.get(str(ctrl.id))

        existed = vlan_records.was_there_before(adapter_result)
        new_net = await vlan_records.record_on(
            session, ctrl.id, source.site_id, source.vlan_id, ext_id
        )
        if new_net is None:
            new_net = Network(
                controller_id=ctrl.id,
                site_id=source.site_id,
                external_id=ext_id,
                name=source.name,
                vlan_id=source.vlan_id,
                description=source.description,
                purpose=source.purpose,
                dhcp_enabled=False,
            )
            session.add(new_net)
            if existed:
                vlan_records.mark(new_net, vlan_records.NOT_CREATED)
        elif not existed:
            # Its VLAN was gone from the controller, or never made there: from now on the
            # record stands for the one just made, which has its name and tag alone.
            new_net.name, new_net.purpose = source.name, source.purpose
            new_net.external_id = ext_id
            vlan_records.manage(new_net)
            vlan_records.note_name(new_net, waits=False)
            vlan_records.note_fields(new_net, dict.fromkeys(_VLAN_FIELDS_NOT_SENT), afresh=True)
        # What a record already says of a VLAN that was there stays: that FreeSDN made it
        # is no less true for a second distribution (E1707).
        if not existed:
            vlan_records.mark(new_net, vlan_records.CREATED)
        await session.flush()
        if not existed:
            made.append((ctrl, new_net))

        message = (
            "VLAN created as layer 2 only; subnet, gateway and DHCP were not "
            "configured on this controller"
        )
        if existed:
            message = f"VLAN {source.vlan_id} was already on this controller; nothing changed"
        elif stopped:
            message += (
                ". Another controller did not take it; this VLAN stays "
                "here: remove it on this controller if it is not wanted"
            )
        results.append(
            VlanDistributeResult(
                controller_id=str(ctrl.id),
                controller_name=ctrl.name,
                success=True,
                message=message,
                network_id=str(new_net.id),
            )
        )

    # A "manage this VLAN" step that confirmed another record for a VLAN made here
    # keeps it: one record changes it (D4).
    for made_ctrl, made_net in made:
        if await vlan_records.writer_elsewhere(session, made_net, made_ctrl, made_net.external_id):
            vlan_records.mark(made_net, vlan_records.NOT_CREATED)
    await session.commit()

    return VlanDistributeResponse(
        vlan_id=source.vlan_id,
        vlan_name=source.name,
        results=results,
        succeeded=sum(1 for r in results if r.success),
        failed=sum(1 for r in results if not r.success),
    )


@router.get("/vlans/{vlan_id}", response_model=VlanOut)
async def get_vlan(
    vlan_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    org_id = _org_id(_user)
    result = await session.execute(
        select(Network).where(
            Network.id == vlan_id,
            Network.deleted_at.is_(None),
            Network.site_id.in_(_org_site_filter(org_id)),
        )
    )
    net = result.scalar_one_or_none()
    if not net:
        raise HTTPException(404, detail="VLAN not found")
    _verify_site_grant(_user, net.site_id, detail="VLAN not found")
    gone = await _controller_gone(session, net.controller_id)
    return _vlan_to_out(net, _recorded_sync(net, gone=gone))


def _vlan_to_out(net: Network, sync: dict[str, Any]) -> VlanOut:
    return VlanOut(
        id=str(net.id),
        vlan_id=net.vlan_id,
        name=net.name,
        description=net.description,
        site_id=str(net.site_id) if net.site_id else None,
        dhcp_enabled=net.dhcp_enabled,
        dhcp_start=net.dhcp_start,
        dhcp_end=net.dhcp_end,
        gateway=net.gateway,
        subnet_mask=net.subnet_mask,
        **sync,
    )


async def _controller_gone(session: AsyncSession, controller_id: Any) -> bool:
    """Whether the controller of a record was removed from FreeSDN."""
    if controller_id is None:
        return False
    found = await session.execute(
        select(Controller.id).where(
            Controller.id == controller_id, Controller.deleted_at.is_not(None)
        )
    )
    return found.first() is not None


def _recorded_sync(net: Network, *, gone: bool = False) -> dict[str, Any]:
    """The controller fields of a VLAN that is only read, from what its record says. They
    said "synced" for every VLAN, also right after an edit whose answer said that it was not
    sent (E1706). A VLAN without a controller has nothing to send."""
    warning = code = None
    if gone:
        warning = _CONTROLLER_REMOVED_READ
    elif vlan_records.not_created(net) or (
        net.controller_id and not vlan_records.reaches_controller(net)
    ):
        warning, code = _NOT_CREATED_READ, NOT_CREATED_CODE
    elif vlan_records.name_waits(net):
        warning = _NAME_WAITS_READ
    sync = {"controller_synced": warning is None, "controller_warning": warning}
    fields = [
        field for field in _VLAN_FIELDS_NOT_SENT if field in vlan_records.fields_not_sent(net)
    ]
    return {**_name_what_was_not_sent(sync, net, fields), "controller_warning_code": code}


async def _hold_the_site(session: AsyncSession, site_id: Any) -> None:
    """Lock the site's row until the request commits (FOR NO KEY UPDATE): two creates at
    one site sent at once (a double submit) are taken one after the other, and the
    second reads the record the first saved. Rows that only refer to the site (their
    foreign key check) are not held up."""
    await session.execute(
        select(Site.id)
        .where(Site.id == site_id, Site.deleted_at.is_(None))
        .with_for_update(key_share=True)
    )


async def _refuse_a_second_vlan(session: AsyncSession, site_id: Any, vlan_id: int) -> None:
    """A VLAN create at a site that already has a VLAN record of its tag is refused (409)
    before anything is saved or sent. It saved a second record and sent the VLAN to the
    controller again: a retry after a lost controller answer (the 502 outcome_unknown)
    made one (F22)."""
    await _hold_the_site(session, site_id)
    existing = (
        (
            await session.execute(
                select(Network)
                .where(
                    Network.site_id == site_id,
                    Network.vlan_id == vlan_id,
                    Network.deleted_at.is_(None),
                    of_live_controller(Network.controller_id),
                )
                .limit(1)
            )
        )
        .scalars()
        .first()
    )
    if existing is not None:
        named = f" ({existing.name})" if existing.name else ""
        raise HTTPException(
            409,
            detail=(
                f"This site already has VLAN {vlan_id}{named}; nothing was saved or sent "
                "to a controller. Edit that VLAN instead."
            ),
        )


async def _refuse_a_second_ssid(
    session: AsyncSession, site_id: Any, ssid: str, *, renaming: Any = None
) -> None:
    """An SSID create at a site that already has an SSID record of its name is refused
    (409) before anything is saved or sent, as a VLAN of a tag is (F22). So is a rename
    to such a name (``renaming``: the id of the SSID renamed, which does not count): it
    saved, and sent the controller a second SSID of that name (R9)."""
    await _hold_the_site(session, site_id)
    others = [] if renaming is None else [WifiNetwork.id != renaming]
    existing = (
        (
            await session.execute(
                select(WifiNetwork)
                .where(
                    WifiNetwork.site_id == site_id,
                    WifiNetwork.ssid == ssid,
                    WifiNetwork.deleted_at.is_(None),
                    of_live_controller(WifiNetwork.controller_id),
                    *others,
                )
                .limit(1)
            )
        )
        .scalars()
        .first()
    )
    if existing is not None and renaming is not None:
        raise HTTPException(
            409,
            detail=(
                f'This site already has an SSID named "{ssid}"; nothing was changed or '
                "sent to a controller. Choose another name."
            ),
        )
    if existing is not None:
        raise HTTPException(
            409,
            detail=(
                f'This site already has an SSID named "{ssid}"; nothing was saved or sent '
                "to a controller. Edit that SSID instead."
            ),
        )


#: Fields of a VLAN and an SSID that always hold a value; null in an update leaves them.
_NEVER_EMPTY = {
    "name",
    "dhcp_enabled",
    "ssid",
    "security",
    "band",
    "hidden",
    "enabled",
    "client_isolation",
    "band_steering",
    "fast_roaming",
    "rate_limit_enabled",
}


#: VLAN form fields FreeSDN keeps in its own record: an edit sends the name. The description
#: is FreeSDN's own as well, but says nothing about how the VLAN works.
_VLAN_FIELDS_NOT_SENT = {
    "gateway": "gateway",
    "subnet_mask": "subnet mask",
    "dhcp_enabled": "DHCP server",
    "dhcp_start": "DHCP range",
    "dhcp_end": "DHCP range",
}


#: Judged where an edit changes them, never on the row it leaves alone (E1706).
_VLAN_CHECKS = {
    "name": bad_name,
    "gateway": bad_address,
    "subnet_mask": bad_netmask,
    "dhcp_start": bad_address,
    "dhcp_end": bad_address,
}


def _refuse_a_bad_vlan(values: dict[str, Any], stored: Network | None = None) -> None:
    """422 for a VLAN's blank name, for what is no address, and for a DHCP range that runs
    backwards. ``stored``: the record that ``values`` change."""
    refuse_bad_values(_VLAN_CHECKS, values, stored)
    before = [getattr(stored, field, None) for field in ("dhcp_start", "dhcp_end")]
    after = [values.get("dhcp_start", before[0]), values.get("dhcp_end", before[1])]
    if after != before and (fault := bad_range(*after)):
        raise HTTPException(422, detail=f"dhcp_end {fault}")


#: The same of a new SSID (an edit of them is refused, ``_WIFI_FIELDS_NOT_SENT``).
_NEW_SSID_FIELDS_NOT_SENT = {
    "client_isolation": "client isolation",
    "band_steering": "band steering",
    "fast_roaming": "fast roaming",
    "rate_limit_enabled": "rate limit",
}


def _name_what_was_not_sent(
    sync: dict[str, Any],
    record: Network | WifiNetwork,
    fields: list[str],
    *,
    words: dict[str, str] = _VLAN_FIELDS_NOT_SENT,
    what: str = "VLAN",
) -> dict[str, Any]:
    """The answer of a pushed write whose ``fields`` stayed in FreeSDN's record.

    The controller took the VLAN itself, and the answer said it was synced: an operator
    who set a DHCP range there believed the controller hands out addresses. A new SSID
    was "synced" with a client isolation that nothing had sent (E1541).
    """
    names = list(dict.fromkeys(words[f] for f in fields))
    if not names or not sync["controller_synced"] or record.controller_id is None:
        return sync
    listed = " and ".join([", ".join(names[:-1]), names[-1]] if names[1:] else names)
    return {
        **sync,
        "controller_synced": False,
        "controller_warning": (
            f"The controller has the {what}, but not its {listed}: FreeSDN does not send "
            "that to a controller. Set it on the controller; the next sync shows what "
            "the controller has."
        ),
    }


@router.post("/vlans", response_model=VlanOut, status_code=201)
async def create_vlan(
    data: VlanCreate,
    session: AsyncSession = Depends(get_session),
    _user: CurrentUser = Depends(require_permissions("config:write")),
) -> dict[str, Any]:
    """Create a VLAN. If a controller is associated, push to the controller too."""
    org_id = _org_id(_user)
    if not data.site_id:
        # As for an SSID: every other route finds a VLAN by its site, so one without a
        # site was saved, answered as done and never seen again (E394).
        raise HTTPException(422, detail="site_id is required")
    site_check = await session.execute(
        select(Site.id).where(
            Site.id == data.site_id, Site.organization_id == org_id, Site.deleted_at.is_(None)
        )
    )
    if not site_check.scalar_one_or_none():
        raise HTTPException(403, detail="Site does not belong to your organization")
    _verify_site_grant(_user, data.site_id, detail="Site does not belong to your organization")
    _refuse_a_bad_vlan(data.model_dump())
    await _refuse_a_second_vlan(session, data.site_id, data.vlan_id)
    net = Network(
        name=data.name,
        vlan_id=data.vlan_id,
        description=data.description,
        site_id=data.site_id,
        dhcp_enabled=data.dhcp_enabled,
        dhcp_start=data.dhcp_start,
        dhcp_end=data.dhcp_end,
        gateway=data.gateway,
        subnet_mask=data.subnet_mask,
    )
    vlan_records.note_fields(net, dict.fromkeys(_VLAN_FIELDS_NOT_SENT))
    session.add(net)
    await session.commit()
    await session.refresh(net)

    # Try pushing to controller if there's a site with a controller.
    # The helper returns a sync-status dict; a failed controller write is
    # surfaced in the response instead of being silently swallowed.
    sync = await _push_vlan_to_controller(session, net, action="create", actor_id=_user.id)
    if not sync["controller_synced"]:
        # The controller did not take this VLAN from FreeSDN (it refused, was
        # read-only or did not answer): a later edit or delete of this record
        # must not reach a VLAN of the same tag the controller already has.
        vlan_records.mark(net, vlan_records.NOT_CREATED)
    if net.network_metadata and sync.get("controller_warning_code") != OUTCOME_UNKNOWN_CODE:
        # Whether the controller took it (vlan_records) decides where this
        # record's later edits and delete go. With the answer lost the outcome
        # helper commits it, and a commit that fails there is still answered as an
        # unknown outcome; committed here first, its failure escaped as a database
        # error (SORT F71).
        await session.commit()
    # Saved, and marked as not made by FreeSDN: the controller may have made it.
    await _answer_outcome_unknown(session, sync)
    sync = _name_what_was_not_sent(
        sync, net, [field for field in _VLAN_FIELDS_NOT_SENT if getattr(data, field)]
    )

    return _vlan_to_out(net, sync)


@router.patch("/vlans/{vlan_id}", response_model=VlanOut)
async def update_vlan(
    vlan_id: str,
    data: VlanUpdate,
    session: AsyncSession = Depends(get_session),
    _user: CurrentUser = Depends(require_permissions("config:write")),
) -> dict[str, Any]:
    org_id = _org_id(_user)
    result = await session.execute(
        select(Network)
        .where(
            Network.id == vlan_id,
            Network.deleted_at.is_(None),
            Network.site_id.in_(_org_site_filter(org_id)),
        )
        .with_for_update()  # until the save below, as in update_wifi
    )
    net = result.scalar_one_or_none()
    if not net:
        raise HTTPException(404, detail="VLAN not found")
    _verify_site_grant(_user, net.site_id, detail="VLAN not found")

    # A null means no change where a value is always kept: it failed the save with a 500 (E394).
    changes = {
        field: value
        for field, value in data.model_dump(exclude_unset=True).items()
        if value is not None or field not in _NEVER_EMPTY
    }
    _refuse_a_bad_vlan(changes, net)
    # The form sends every field back, an empty one as "": only a real change counts.
    not_sent = [
        field
        for field in _VLAN_FIELDS_NOT_SENT
        if field in changes and (changes[field] or None) != (getattr(net, field) or None)
    ]
    # The name goes out with an edit that is about it, and again after one that did not reach
    # the controller. Sent with every edit, a new description gave the VLAN back the name it
    # had before it was renamed on the controller (E1217). The form of 27.01.0-beta.3 and
    # before sends every field on each save; there only a changed name is a new one.
    is_the_form = data.model_fields_set >= VlanUpdate.model_fields.keys()
    send_name = vlan_records.name_waits(net) or (
        "name" in changes and not (is_the_form and changes["name"] == net.name)
    )
    before = {field: getattr(net, field) for field in not_sent}
    for field, value in changes.items():
        setattr(net, field, value)
    if before:
        vlan_records.note_fields(net, before)
    if send_name and vlan_records.reaches_controller(net):
        vlan_records.note_name(net, waits=True)

    await session.commit()
    await session.refresh(net)

    # Push update to controller; surface any failure in the response.
    sync = await _push_vlan_to_controller(
        session, net, action="update", send_name=send_name, actor_id=_user.id
    )
    sent = net.name  # as the push read it when its turn came
    await _answer_outcome_unknown(session, sync)
    if send_name and sync["controller_synced"]:
        # Another edit, or a sync, can have written the row while this one was on its way.
        await session.refresh(net, with_for_update=True)
        if net.name == sent:
            vlan_records.note_name(net, waits=False)
        await session.commit()
        await session.refresh(net)
    sync = _name_what_was_not_sent(sync, net, not_sent)

    return _vlan_to_out(net, sync)


@router.delete("/vlans/{vlan_id}")
async def delete_vlan(
    vlan_id: str,
    local_only: bool = Query(
        False,
        description="Remove only FreeSDN's record and leave the controller unchanged "
        "(for a VLAN the controller refuses to delete or no longer manages).",
    ),
    confirmed: bool = Query(
        False,
        description="The answer to the 409 of type confirmation_required: the delete may cut "
        "FreeSDN off from the router (MikroTik) and is made all the same.",
    ),
    session: AsyncSession = Depends(get_session),
    _user: CurrentUser = Depends(require_permissions("config:write")),
) -> dict[str, Any]:
    org_id = _org_id(_user)
    result = await session.execute(
        select(Network).where(
            Network.id == vlan_id,
            Network.deleted_at.is_(None),
            Network.site_id.in_(_org_site_filter(org_id)),
        )
    )
    net = result.scalar_one_or_none()
    if not net:
        raise HTTPException(404, detail="VLAN not found")
    _verify_site_grant(_user, net.site_id, detail="VLAN not found")

    # Delete on the controller first; a refusal keeps the record and says why.
    # A record with no proof that the controller's VLAN is its own
    # (vlan_records) is removed only in FreeSDN.
    deleted, body = await _delete_on_controller(
        lambda: _push_vlan_to_controller(
            session,
            net,
            action="delete",
            actor_id=_user.id,
            raise_refusal=True,
            confirmed=confirmed,
        ),
        "VLAN",
        local_only,
    )
    if not deleted:
        return body

    from datetime import datetime

    net.deleted_at = datetime.now(UTC)
    await session.commit()
    return body


class ControllerRefusedError(Exception):
    """A controller write that did not happen, with the HTTP status that says why."""

    def __init__(
        self,
        status_code: int,
        reason: str,
        *,
        raised: bool = False,
        record_only: bool = False,
        code: str | None = None,
    ) -> None:
        super().__init__(reason)
        self.status_code = status_code
        self.reason = reason
        #: A stable name for the case (``controller_warning_code``), or None.
        self.code = code
        #: The write raised (rather than the controller answering "no").
        self.raised = raised
        #: Nothing was sent to the controller, and a delete removes only
        #: FreeSDN's record (a VLAN with no proof FreeSDN created it there).
        self.record_only = record_only


#: What a vendor must have for a record of this kind to belong to its controller.
_TAKEN_WITH = {"VLAN": vlan_records.TAKEN_WITH, "SSID": "get_ssids"}


async def _site_controller(session: AsyncSession, site_id: Any, what: str) -> Controller | None:
    """The one controller at ``site_id`` that takes a ``what`` ("VLAN", "SSID"), or None when
    it has none: its own, or else the one of another site that has a site of its own mapped
    to this one.

    A site with two or more of them is refused: FreeSDN cannot tell which
    one the record belongs to. This was ``scalar_one_or_none()`` outside the
    caller's ``try``, so such a site answered 500 on every VLAN/WiFi write.
    The row that ties a PBX's changes to it is none: once a change of the site's PBX
    had been staged, every VLAN and WiFi write there was refused (E1514).
    """
    controllers = list(
        (
            await session.execute(
                select(Controller)
                .join(Site, Controller.site_id == Site.id)
                .where(
                    Site.id == site_id,
                    Controller.deleted_at.is_(None),
                    Controller.no_pbx_pair(),
                )
            )
        ).scalars()
    )
    controllers = those_that_take(controllers, _TAKEN_WITH[what])
    of_site = select(Site.organization_id).where(Site.id == site_id)
    if not controllers and (organization_id := await session.scalar(of_site)):
        # Not found, the write went nowhere and was answered as synced.
        mapping = await session.execute(
            select(Controller).where(
                Controller.site_id.in_(_org_site_filter(organization_id)),
                Controller.deleted_at.is_(None),
            )
        )
        controllers = [
            ctrl
            for ctrl in those_that_take(mapping.scalars(), _TAKEN_WITH[what])
            if str(site_id) in map(str, ctrl.site_mappings.values())
        ]
    if len(controllers) > 1:
        raise ControllerRefusedError(
            409,
            f"This site has {len(controllers)} controllers that take a {what}, so FreeSDN "
            f"cannot tell which one this {what} belongs to; nothing was sent to a controller",
        )
    return controllers[0] if controllers else None


def _refusal_of(exc: Exception, action: str, what: str) -> ControllerRefusedError:
    """The refusal a controller write that raised stands for."""
    from app.adapters.exceptions import AdapterNotFoundError, leaves_outcome_unknown

    if isinstance(exc, ControllerRefusedError):
        return exc
    if leaves_outcome_unknown(exc):
        # Not a refusal: the controller may have made it (12-18 recheck of row 109).
        return ControllerRefusedError(
            502,
            f"the controller's answer to the {what} {action} was lost, so it may have "
            "made it: check the controller before trying again",
            raised=True,
            code=OUTCOME_UNKNOWN_CODE,
        )
    if isinstance(exc, HTTPException):
        # Read-only mode (403), device busy (503): refused before the controller
        # was contacted, and the detail says so.
        return ControllerRefusedError(exc.status_code, str(exc.detail))
    if isinstance(exc, AdapterNotFoundError):
        return ControllerRefusedError(404, f"the controller has no such {what}")
    return ControllerRefusedError(
        502, f"controller write failed ({action}): {exception_text(exc)}", raised=True
    )


def _result_refusal(result: Any, action: str, what: str) -> ControllerRefusedError | None:
    """The refusal in a failed AdapterResult (Omada/base adapters return, not raise)."""
    if result is None or getattr(result, "success", True):
        return None
    if getattr(result, "error_code", None) == "NOT_SUPPORTED":
        # It read "UniFiAdapter does not support 'create_ssid'" (E1630).
        return ControllerRefusedError(409, _type_takes_none(what))
    reason = (
        getattr(result, "error", None)
        or getattr(result, "message", None)
        or f"controller rejected the {what} {action}"
    )
    status = 404 if getattr(result, "error_code", None) == "NOT_FOUND" else 502
    return ControllerRefusedError(status, str(reason))


def _type_takes_none(what: str) -> str:
    return (
        f"FreeSDN cannot make this change to a {what} on this type of controller from here, so "
        "nothing was sent to it. Make it on the controller's own page in FreeSDN, if that "
        "has it, or on the controller itself"
    )


#: A WiFi record of a controller without the id the SSID has there: it was never made on it,
#: or the answer to its create was lost, and then it may be on the air (E1630).
_WIFI_NOT_FOUND_THERE = (
    "FreeSDN does not know this WiFi network on its controller: it was not created there, or "
    "the controller's answer was lost. Nothing was sent. Synchronize the controller; when it "
    "has the network, FreeSDN can change it"
)
_WIFI_RECORD_ONLY = (
    "FreeSDN did not know this WiFi network on its controller, so only FreeSDN's record was "
    "removed. Look on the controller whether it is there"
)

#: A VLAN record with no proof that the controller's VLAN of its tag is its
#: own (vlan_records) is changed only in FreeSDN.
NOT_CREATED_EDIT = (
    "FreeSDN has no record of creating this VLAN on the controller, so the change was "
    "not sent there"
)
#: The same of a VLAN that is only read, and the other reasons its record gives (E1706).
_NOT_CREATED_READ = (
    "FreeSDN has no record of creating this VLAN on the controller, so changes made here are "
    "not sent there"
)
_NAME_WAITS_READ = (
    "The controller has not taken this VLAN's name from FreeSDN yet; the next edit sends it again"
)
_CONTROLLER_REMOVED_READ = (
    "Its controller was removed from FreeSDN, so changes made here are not sent to it"
)
#: ``controller_warning_code`` of NOT_CREATED_EDIT and NOT_CREATED_DELETE.
NOT_CREATED_CODE = "not_created_by_freesdn"
#: ``controller_warning_code`` of a write whose answer was lost: it may have been made.
OUTCOME_UNKNOWN_CODE = "outcome_unknown"
NOT_CREATED_DELETE = (
    "FreeSDN has no record of creating this VLAN on the controller, so only FreeSDN's "
    "record was removed; the controller was not changed"
)

#: A write whose controller was removed from FreeSDN: its login is still stored, and was
#: used (E395).
_CONTROLLER_REMOVED = "Its controller was removed from FreeSDN; nothing was changed or sent"
#: Of a client on a device without a controller, which nothing can be sent to (E1520).
_CLIENT_NOT_BLOCKED = (
    "No controller manages the device this client is connected to, so nothing was sent and "
    "the client was not blocked"
)
_CLIENT_NOT_UNBLOCKED = (
    "No controller manages the device this client is connected to, so nothing was sent and "
    "nothing changed for the client"
)

#: The same for a VLAN or SSID, whose record in FreeSDN is saved first (E394).
_CONTROLLER_REMOVED_RECORD_ONLY = (
    "Its controller was removed from FreeSDN, so only FreeSDN's record was changed; "
    "nothing was sent to a controller"
)

#: A record of an earlier sync that is the controller's uplink or VPN, not a VLAN.
NOT_A_VLAN_DELETE = (
    "This is a WAN or VPN network of the controller, not a VLAN, so only FreeSDN's "
    "record was removed; the controller was not changed"
)


def _device_uuid(result: Any) -> str | None:
    """The uuid a device gave the VLAN it just created (OPNsense), if any.

    Kept as the record's ``external_id``, a later delete addresses that VLAN
    rather than whichever VLAN carries the tag by then.
    """
    data = getattr(result, "data", None)
    uuid = data.get("uuid") if isinstance(data, dict) else None
    return uuid if isinstance(uuid, str) and uuid else None


def _sync_envelope(refused: ControllerRefusedError | None) -> dict[str, Any]:
    """``{controller_synced, controller_warning}`` for a create/update/toggle.

    Those routes have already saved FreeSDN's record, so a failed push is a
    warning on the saved record rather than an error.
    """
    if refused is None:
        return {"controller_synced": True, "controller_warning": None}
    warning = reply_text(
        f"Local DB updated but {refused.reason}" if refused.raised else refused.reason
    )
    envelope: dict[str, Any] = {"controller_synced": False, "controller_warning": warning}
    if refused.code:
        envelope["controller_warning_code"] = refused.code
    return envelope


async def _answer_outcome_unknown(session: AsyncSession, sync: dict[str, Any]) -> None:
    """Raise the 502 (type outcome_unknown) of a create or update whose answer was lost.

        FreeSDN's record is saved before the push, and the controller may have made the
        change too. Answered 201 or 200 with a warning, it read as done (12-18);
        it is answered as every write whose outcome is unknown, its reason saying that
        FreeSDN's record was saved.

        What the push wrote to the record is committed first: the request's session rolls
        back on the 502, and that undid the controller the push had tied a record without
        one to, so its next edit could go to another controller with the first one's id
    .

        A commit that fails is rolled back and the answer is still this 502: the database
        error escaped instead, a generic failure an operator could take as "not made" and
        repeat."""
    if sync.get("controller_warning_code") != OUTCOME_UNKNOWN_CODE:
        return
    from app.adapters.exceptions import mark_outcome_unknown

    detail = str(sync["controller_warning"])
    try:
        await session.commit()
    except Exception:  # noqa: BLE001 - the write's outcome is the answer either way
        logger.warning(
            "A controller write's answer was lost and its record could not be saved",
            exc_info=True,
        )
        try:
            await session.rollback()
        except Exception:  # noqa: BLE001 - the session is discarded with the request
            logger.debug("Rollback after a failed commit failed", exc_info=True)
        detail += (
            "; FreeSDN could not save which controller holds the record either, so "
            "check that controller before editing it again"
        )
    answer = HTTPException(502, detail=detail)
    mark_outcome_unknown(answer)
    raise answer


async def _delete_on_controller(
    push: Any, what: str, local_only: bool
) -> tuple[bool, dict[str, Any]]:
    """Delete a VLAN/SSID on its controller first; keep FreeSDN's record if it refuses.

    Returns (delete FreeSDN's record?, response body). The record used to be
    dropped whatever the controller answered, with ``controller_synced: false``
    in a response the UI did not read, so a VLAN or SSID the controller kept
    became an orphan nobody could see. Now a refusal (read-only mode, a site with
    several controllers, a busy or refusing controller) keeps the record and
    answers ``success: false, record_kept: true`` with the reason. An object
    the controller no longer has is not a refusal: it is already gone, and the
    record goes too. ``local_only`` removes only FreeSDN's record.
    """
    if local_only:
        return True, {
            "success": True,
            "controller_synced": False,
            "controller_warning": f"Removed from FreeSDN only; the {what} was not changed "
            "on the controller.",
        }
    try:
        await push()
    except ControllerRefusedError as refused:
        if refused.record_only:
            body: dict[str, Any] = {
                "success": True,
                "controller_synced": False,
                "controller_warning": refused.reason,
            }
            if refused.code:
                body["controller_warning_code"] = refused.code
            return True, reply_text(body)
        if refused.status_code == 404:
            return True, {
                "success": True,
                "controller_synced": True,
                "controller_warning": f"The controller no longer had this {what}.",
            }
        if refused.code == OUTCOME_UNKNOWN_CODE:
            return False, {
                "success": False,
                "record_kept": True,
                "controller_synced": False,
                "controller_warning": reply_text(refused.reason),
                "controller_warning_code": OUTCOME_UNKNOWN_CODE,
                "reason": (
                    f"The controller may have deleted this {what}, but its answer was "
                    "lost, so FreeSDN kept its record. Check the controller; to remove "
                    "only FreeSDN's record, delete again with local_only=true."
                ),
            }
        return False, {
            "success": False,
            "record_kept": True,
            "controller_synced": False,
            "controller_warning": reply_text(refused.reason),
            "reason": (
                reply_text(
                    f"The controller did not delete this {what}, so FreeSDN kept it: "
                    f"{refused.reason}. To remove only FreeSDN's record, delete again "
                    "with local_only=true."
                )
            ),
        }
    return True, {"success": True, "controller_synced": True, "controller_warning": None}


async def _ask_before_a_vlan_goes(
    session: AsyncSession, adapter: Any, ctrl: Controller, tag: Any, *, confirmed: bool
) -> None:
    """The check a MikroTik's own pages make, for the VLAN page's delete: without an entry
    in a bridge's VLAN table it takes the VLAN interface with that tag and its addresses,
    and FreeSDN may come in by either (E258). Refused (409) when it surely cuts FreeSDN off
    from the router, asked about (409, ``confirmed=true``) when it may."""
    from app.adapters.vlan_tag import vlan_tag
    from app.core.url_secrets import JudgedText
    from app.services.adapter_mikrotik_reach import (
        in_one_text,
        vlan_delete_writes,
        what_writing_could_cut,
    )
    from app.services.adapter_preflight_common import confirmation_required

    wanted = vlan_tag(tag)
    if str(ctrl.controller_type) != "mikrotik" or wanted is None:
        return  # the adapter refuses what is no tag
    client = adapter._api
    unread = ""
    try:
        writes = await vlan_delete_writes(client, ctrl.id, wanted)
    except Exception as exc:  # noqa: BLE001 - unread is not "it does not"
        unread = failure_name(exc)
    if unread:
        # Raised here, not above: with the timeout as its context it reads as a write whose
        # answer was lost, and none was sent (E690).
        raise HTTPException(
            502,
            detail=f"FreeSDN could not read the router's VLANs ({unread}), so it cannot tell "
            "whether it comes in by this one. Nothing was sent; try again",
        )
    if doubts := await what_writing_could_cut(session, client, writes, confirmed=confirmed):
        raise confirmation_required(
            JudgedText(
                f"This could cut FreeSDN off from the router {reply_text(ctrl.name)}: "
                f"{in_one_text(doubts)}. Nothing was changed; send it again with "
                "confirmed=true to proceed"
            ),
            confirm_with="confirmed",
        )


async def _push_vlan_to_controller(
    session: AsyncSession,
    net: Network,
    action: str,
    *,
    send_name: bool = True,
    actor_id: UUID | None = None,
    raise_refusal: bool = False,
    confirmed: bool = False,
) -> dict[str, Any]:
    """Push a VLAN change to the controller. An update sends the name, and nothing without
    ``send_name``: no vendor whose VLANs FreeSDN edits has a description of its own.

    Returns a dict with ``controller_synced`` (bool) and
    ``controller_warning`` (str | None).  When there is no controller
    configured the call is a no-op and ``controller_synced`` is True
    (nothing to sync).  On adapter failure the warning message is set so
    callers can surface it to the client without raising; with
    ``raise_refusal`` (the delete route) it raises ControllerRefusedError.
    A delete that may cut FreeSDN off from a MikroTik raises the question about it,
    unless ``confirmed``.
    """
    from app.services.adapter_preflight_common import ConfirmationRequiredError

    refused: ControllerRefusedError | None = None
    try:
        ctrl_id = net.controller_id
        # Resolve the controller from the site when it is not set directly.
        # create_vlan never sets controller_id (VlanCreate has no such field), so
        # without this the guard below short-circuited on EVERY create/update/
        # delete and reported controller_synced=True having never opened an
        # adapter. The WiFi twin below has always done this.
        if not ctrl_id and net.site_id:
            resolved = await _site_controller(session, net.site_id, "VLAN")
            if resolved:
                ctrl_id = resolved.id
                net.controller_id = ctrl_id
                await session.flush()
        if not ctrl_id:
            return {"controller_synced": True, "controller_warning": None}
        # A soft-deleted controller is not written to; FreeSDN no longer manages it.
        ctrl_result = await session.execute(
            select(Controller).where(Controller.id == ctrl_id, Controller.deleted_at.is_(None))
        )
        ctrl = ctrl_result.scalar_one_or_none()
        if not ctrl:
            # It was "synced", with nothing sent; a delete removes FreeSDN's record.
            raise ControllerRefusedError(409, _CONTROLLER_REMOVED_RECORD_ONLY, record_only=True)
        if action != "create" and not vlan_records.reaches_controller(net):
            # No proof that the controller's VLAN of this tag is this record's
            # (vlan_records): nothing is sent, and the delete route removes
            # only the record.
            if action == "delete":
                raise ControllerRefusedError(
                    409, NOT_CREATED_DELETE, record_only=True, code=NOT_CREATED_CODE
                )
            raise ControllerRefusedError(409, NOT_CREATED_EDIT, code=NOT_CREATED_CODE)
        if action == "update" and not send_name:
            return {"controller_synced": True, "controller_warning": None}
        if action == "delete" and str(ctrl.controller_type) == "unifi":
            from app.adapters.unifi.validators import is_wan_or_vpn

            if is_wan_or_vpn(net.purpose):
                # Imported as a VLAN by an earlier version (E383): the uplink or the VPN
                # it names stays, only the record goes.
                raise ControllerRefusedError(409, NOT_A_VLAN_DELETE, record_only=True)

        adapter = await _get_adapter_for_controller(ctrl)
        listed_id: dict[str, str | None] = {}
        read_from = await sites_of_records(session, ctrl)

        async def _write_vlan() -> Any:
            async with adapter:
                await enter_record_site(
                    adapter,
                    ctrl,
                    net.site_id,
                    meta=net.network_metadata,
                    read_from=read_from,
                    lists="get_vlans",
                    ref=net.external_id,
                )
                if action == "create":
                    created = await adapter.create_vlan(
                        net.vlan_id, net.name, description=net.description
                    )
                    listed_id["id"] = await vlan_records.listed_vlan_id(
                        adapter, net.vlan_id, created
                    )
                    return created
                if action == "update":
                    # The name as it is saved now: with another edit saved while this one
                    # waited for its turn, this one's name went over the newer one.
                    await session.refresh(net, attribute_names=["name"])
                    return await adapter.update_vlan(
                        net.external_id or str(net.vlan_id), {"name": net.name}
                    )
                if action == "delete":
                    ref = net.external_id or str(net.vlan_id)
                    await _ask_before_a_vlan_goes(session, adapter, ctrl, ref, confirmed=confirmed)
                    return await adapter.delete_vlan(ref)
            return None

        organization_id, ctrl_site_id = await controller_scope(session, ctrl.id)
        result = await write_through_staging(
            session,
            organization_id=organization_id,
            controller_id=ctrl.id,
            site_id=net.site_id or ctrl_site_id,
            feature="network.vlan",
            operation=action,
            target_id=net.external_id or str(net.vlan_id),
            payload={
                "vlan_id": net.vlan_id,
                "name": net.name,
                **({} if action == "update" else {"description": net.description}),
            },
            perform=_write_vlan,
            # The VLAN routes have never taken a force flag; unchanged.
            force=True,
            actor_id=actor_id,
            return_failed_result=True,
            answers=yes_answers(confirmed=confirmed),
        )
        # CONV-001: Omada/base adapters return AdapterResult(success=False) WITHOUT
        # raising (controller rejection / read-only refusal), so inspect the result
        # — not just exceptions — before claiming controller_synced=True.
        refused = _result_refusal(result, action, "VLAN")
        if action == "create" and refused is None:
            existed = vlan_records.was_there_before(result)
            vlan_records.mark(net, vlan_records.NOT_CREATED if existed else vlan_records.CREATED)
            if not existed and not net.external_id:
                net.external_id = _device_uuid(result) or listed_id.get("id")
            if not existed:
                # A "manage this VLAN" step that confirmed another record for this VLAN
                # while it was being made keeps it: one record changes it (D4).
                await vlan_records.lock_controller(session, ctrl.id)
                if await vlan_records.writer_elsewhere(session, net, ctrl, net.external_id):
                    vlan_records.mark(net, vlan_records.NOT_CREATED)
    except ConfirmationRequiredError:
        raise
    except Exception as e:
        logger.warning("Could not push VLAN %s to controller: %s", action, e)
        refused = _refusal_of(e, action, "VLAN")
    if refused is not None:
        logger.warning("VLAN %s not synced to controller: %s", action, refused.reason)
        if raise_refusal:
            raise refused
    return _sync_envelope(refused)


# =====================================================================
# The step "manage this VLAN" (D4)
# =====================================================================


class ControllerVlanRow(BaseModel):
    id: str
    name: str | None = None
    vlan_id: int


class VlanManagePreview(BaseModel):
    """What the step "manage this VLAN" would take over."""

    id: str
    vlan_id: int
    #: Whether an edit of this record is sent to its controller already.
    managed: bool
    controller_id: str | None = None
    controller_name: str | None = None
    #: The controller's ``reach_revision`` when its list was read: the confirmation
    #: repeats it, and a controller pointed elsewhere since is refused.
    controller_revision: int | None = None
    #: The controller's VLANs with this record's tag, as it lists them now.
    controller_vlans: list[ControllerVlanRow] = Field(default_factory=list)
    #: Why none can be taken over, when that is so (English).
    reason: str | None = None
    #: The same, as a stable name for a client to act on: no_controller,
    #: controller_unreachable, type_not_managed, type_not_listing, list_unreadable,
    #: controller_listed_none or no_matching_vlan.
    reason_code: str | None = None


class VlanManageRequest(BaseModel):
    #: The controller the preview showed: another one is never taken instead.
    controller_id: str = Field(..., min_length=1, max_length=64)
    #: The preview's ``controller_revision``.
    controller_revision: int
    controller_vlan_id: str = Field(..., min_length=1, max_length=255)


def _open_again(what: str) -> HTTPException:
    return HTTPException(409, detail=f"{what} since the step was opened; open it again")


async def _vlan_for_manage(session: AsyncSession, vlan_id: str, user: Any) -> Network:
    result = await session.execute(
        select(Network).where(
            Network.id == vlan_id,
            Network.deleted_at.is_(None),
            Network.site_id.in_(_org_site_filter(_org_id(user))),
        )
    )
    net = result.scalar_one_or_none()
    if not net:
        raise HTTPException(404, detail="VLAN not found")
    _verify_site_grant(user, net.site_id, detail="VLAN not found")
    return net


async def _manage_controller(session: AsyncSession, net: Network) -> Controller | None:
    """The controller the record's edits would go to, as ``_push_vlan_to_controller``
    finds it."""
    if net.controller_id is None:
        if not net.site_id:
            return None
        try:
            return await _site_controller(session, net.site_id, "VLAN")
        except ControllerRefusedError as exc:
            raise HTTPException(exc.status_code, detail=reply_text(exc.reason)) from None
    result = await session.execute(
        select(Controller).where(
            Controller.id == net.controller_id, Controller.deleted_at.is_(None)
        )
    )
    return result.scalar_one_or_none()


class _NoneToManage(NamedTuple):
    code: str
    reason: str


async def _controller_vlans_with_tag(
    ctrl: Controller, tag: int, site_id: Any, read_from: set[str]
) -> tuple[list[ControllerVlanRow], _NoneToManage | None]:
    """The controller's VLANs with ``tag`` in its own site that is ``site_id`` here
    (``read_from``: ``enter_record_site``), by the id a sync imports them by, or why they
    cannot be listed."""
    try:
        adapter = await _get_adapter_for_controller(ctrl)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 - the step says it could not reach it
        logger.warning("No adapter for controller %s in the manage step: %s", ctrl.id, exc)
        return [], _NoneToManage(
            "controller_unreachable", "FreeSDN could not open this controller; check its settings"
        )
    if not all(adapter_implements(adapter, name) for name in ("update_vlan", "delete_vlan")):
        # UniFi changes networks another way: a managed record's edits would still fail.
        return [], _NoneToManage(
            "type_not_managed", "FreeSDN does not send VLAN edits to this controller type"
        )
    if not adapter_implements(adapter, "get_vlans"):
        return [], _NoneToManage(
            "type_not_listing",
            "This controller type does not list its VLANs, so FreeSDN cannot show "
            "which one it would take over",
        )
    try:
        async with adapter:
            await enter_record_site(adapter, ctrl, site_id, read_from=read_from)
            listed = await adapter.get_vlans()
    except HTTPException as exc:
        return [], _NoneToManage("list_unreadable", reply_text(str(exc.detail)))
    except Exception as exc:  # noqa: BLE001 - the step says it could not read
        logger.warning("VLAN list of controller %s not read for the manage step: %s", ctrl.id, exc)
        listed = None
    if hasattr(listed, "success") and hasattr(listed, "data"):
        listed = listed.data if listed.success else None
    if not isinstance(listed, list):
        return [], _NoneToManage(
            "list_unreadable", "The controller's VLAN list could not be read; try again"
        )
    if not listed:
        # Omada answers a failed read with an empty list.
        return [], _NoneToManage(
            "controller_listed_none",
            "The controller listed no VLANs; if it has some, its list could not be read",
        )
    found: list[ControllerVlanRow] = []
    for row in listed:
        if not isinstance(row, dict) or vlan_records.listed_tag(row) != tag:
            continue
        key = str(row.get("id") or row.get("networkId") or "")
        if key:
            name = row.get("name")
            found.append(ControllerVlanRow(id=key, name=str(name) if name else None, vlan_id=tag))
    if not found:
        return [], _NoneToManage("no_matching_vlan", f"The controller has no VLAN {tag}")
    return found, None


@router.get("/vlans/{vlan_id}/manage", response_model=VlanManagePreview)
async def preview_manage_vlan(
    vlan_id: str,
    session: AsyncSession = Depends(get_session),
    _user: CurrentUser = Depends(require_permissions("config:write")),
) -> VlanManagePreview:
    """What the step "manage this VLAN" would take over.

    A record FreeSDN has no proof of creating on its controller (``vlan_records``)
    changes only in FreeSDN. This lists the controller's VLANs with the record's tag,
    as the controller lists them now, for someone to confirm which one it stands for.
    """
    net = await _vlan_for_manage(session, vlan_id, _user)
    preview = VlanManagePreview(
        id=str(net.id), vlan_id=net.vlan_id, managed=vlan_records.reaches_controller(net)
    )
    ctrl = await _manage_controller(session, net)
    if ctrl is None:
        preview.reason_code = "no_controller"
        preview.reason = "No controller manages this VLAN's site"
        return preview
    preview.controller_id = str(ctrl.id)
    preview.controller_name = ctrl.name
    preview.controller_revision = ctrl.reach_revision
    preview.controller_vlans, none = await _controller_vlans_with_tag(
        ctrl, net.vlan_id, net.site_id, await sites_of_records(session, ctrl)
    )
    if none is not None:
        preview.reason_code, preview.reason = none.code, none.reason
    return preview


@router.post("/vlans/{vlan_id}/manage", response_model=VlanOut)
async def manage_vlan(
    vlan_id: str,
    data: VlanManageRequest,
    session: AsyncSession = Depends(get_session),
    _user: CurrentUser = Depends(require_permissions("config:write")),
) -> VlanOut:
    """Let FreeSDN change the controller's VLAN this record stands for.

    ``controller_id`` is the controller the preview showed and ``controller_vlan_id`` one
    of the ids it listed. The controller's list
    is read again: the VLAN must still be there with the record's tag. Another record
    that already changes that VLAN keeps it (409). Nothing is sent to the controller;
    the record's next edit is.
    """
    net = await _vlan_for_manage(session, vlan_id, _user)
    ctrl = await _manage_controller(session, net)
    if ctrl is None:
        raise HTTPException(409, detail="No controller manages this VLAN's site")
    if str(ctrl.id) != data.controller_id:
        raise _open_again("The VLAN's controller changed")
    if ctrl.reach_revision != data.controller_revision:
        raise _open_again("The controller's settings changed")
    tag, site_id, revision = net.vlan_id, net.site_id, ctrl.reach_revision
    read_from = await sites_of_records(session, ctrl)
    from app.core.device_slot import acquire_write_turn, controller_slot_key

    turn = await acquire_write_turn(controller_slot_key(ctrl), "vlan manage step")
    try:
        found, none = await _controller_vlans_with_tag(ctrl, tag, site_id, read_from)
    finally:
        await turn.release()
    if not any(row.id == data.controller_vlan_id for row in found):
        raise HTTPException(
            409,
            detail=(none.reason if none else None)
            or f"The controller has no VLAN {tag} with that id now; open the step again",
        )
    # A sync's import takes this lock too: from here to the commit, no other record
    # is given this VLAN. The record and its controller are read again under it.
    # The controller's row (shared) and then the record's are held to the commit: a
    # save of the controller's address or a delete of the record waits (one order,
    # as a controller delete takes them).
    await vlan_records.lock_controller(session, ctrl.id)
    fresh = (
        await session.execute(
            select(Controller)
            .where(Controller.id == ctrl.id, Controller.deleted_at.is_(None))
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if fresh is None or fresh.reach_revision != revision:
        raise _open_again("The controller's settings changed")
    net = (
        await session.execute(
            select(Network)
            .where(Network.id == net.id, Network.deleted_at.is_(None))
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()
    if net is None or net.vlan_id != tag or net.site_id != site_id:
        raise _open_again("The VLAN record changed")
    if net.controller_id not in (None, ctrl.id):
        raise _open_again("The VLAN's controller changed")
    if net.controller_id is None:
        try:
            again = await _site_controller(session, site_id, "VLAN")
        except ControllerRefusedError:
            again = None
        if again is None or again.id != fresh.id:
            raise _open_again("The VLAN's controller changed")
    if await vlan_records.writer_elsewhere(session, net, fresh, data.controller_vlan_id):
        raise HTTPException(
            409,
            detail=(
                "Another FreeSDN record already changes this VLAN on the controller; edit that one"
            ),
        )
    net.controller_id = ctrl.id
    net.external_id = data.controller_vlan_id
    vlan_records.manage(net)
    await session.commit()
    await session.refresh(net)
    logger.info(
        "VLAN record %s now manages controller %s VLAN %s (by user %s)",
        net.id,
        ctrl.id,
        net.vlan_id,
        _user.id,
    )
    return _vlan_to_out(net, _recorded_sync(net))


# =====================================================================
# WiFi / SSID routes
# =====================================================================


@router.get("/wifi", response_model=WifiListResponse)
async def list_wifi(
    site_id: str | None = Query(None),
    enabled: bool | None = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    q = select(WifiNetwork).where(
        WifiNetwork.deleted_at.is_(None),
        of_live_controller(WifiNetwork.controller_id),
        tenant_filter(WifiNetwork, _user),
    )
    if site_id:
        q = q.where(WifiNetwork.site_id == site_id)
    if enabled is not None:
        q = q.where(WifiNetwork.enabled == enabled)

    total_q = select(func.count()).select_from(q.subquery())
    total = (await session.execute(total_q)).scalar() or 0

    q = q.offset(skip).limit(limit).order_by(WifiNetwork.ssid)
    result = await session.execute(q)
    items = [_wifi_to_out(w) for w in result.scalars().all()]
    return WifiListResponse(items=items, total=total, skip=skip, limit=limit)


@router.get("/wifi/{wifi_id}", response_model=WifiNetworkOut)
async def get_wifi(
    wifi_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    org_id = _org_id(_user)
    result = await session.execute(
        select(WifiNetwork).where(
            WifiNetwork.id == wifi_id,
            WifiNetwork.deleted_at.is_(None),
            WifiNetwork.site_id.in_(_org_site_filter(org_id)),
        )
    )
    wifi = result.scalar_one_or_none()
    if not wifi:
        raise HTTPException(404, detail="WiFi network not found")
    _verify_site_grant(_user, wifi.site_id, detail="WiFi network not found")
    out = _wifi_to_out(wifi)
    if await _controller_gone(session, wifi.controller_id):
        out.controller_synced, out.controller_warning = False, _CONTROLLER_REMOVED_READ
    return out


@router.post("/wifi", response_model=WifiNetworkOut, status_code=201)
async def create_wifi(
    data: WifiNetworkCreate,
    session: AsyncSession = Depends(get_session),
    _user: CurrentUser = Depends(require_permissions("config:write")),
) -> dict[str, Any]:
    org_id = _org_id(_user)
    if not data.site_id:
        raise HTTPException(422, detail="site_id is required")
    site_check = await session.execute(
        select(Site.id).where(
            Site.id == data.site_id, Site.organization_id == org_id, Site.deleted_at.is_(None)
        )
    )
    if not site_check.scalar_one_or_none():
        raise HTTPException(403, detail="Site does not belong to your organization")
    _verify_site_grant(_user, data.site_id, detail="Site does not belong to your organization")
    _refuse_a_bad_ssid(data.ssid, data.security, data.password)
    await _refuse_a_second_ssid(session, data.site_id, data.ssid)
    wifi = WifiNetwork(
        ssid=data.ssid,
        security=data.security,
        band=data.band,
        vlan_id=data.vlan_id,
        site_id=data.site_id,
        hidden=data.hidden,
        enabled=data.enabled,
        client_isolation=data.client_isolation,
        band_steering=data.band_steering,
        fast_roaming=data.fast_roaming,
        rate_limit_enabled=data.rate_limit_enabled,
        rate_limit_up=data.rate_limit_up,
        rate_limit_down=data.rate_limit_down,
    )
    if await _wifi_goes_to_a_controller(session, wifi):
        # Refused before the row is saved: a create the controller cannot be sent
        # answered with a saved row and a sync warning.
        _refuse_unsendable_wifi(wifi.security, needs_key=not data.password, band=wifi.band)
        if not wifi.enabled:
            raise HTTPException(
                422,
                detail=(
                    "A new SSID cannot be made turned off on the controller from FreeSDN "
                    "(the controller turns SSIDs on and off per access point); nothing "
                    "was changed. Make it on, then turn it off on the controller."
                ),
            )
    session.add(wifi)
    await session.commit()
    await session.refresh(wifi)

    # Push to controller (honest sync envelope: local row is already committed)
    sync = await _push_wifi_to_controller(
        session, wifi, action="create", password=data.password, actor_id=_user.id
    )
    await _answer_outcome_unknown(session, sync)
    asked = [field for field in _NEW_SSID_FIELDS_NOT_SENT if getattr(data, field)]
    if asked and wifi.controller_id is not None:
        wifi.wifi_metadata = {**(wifi.wifi_metadata or {}), _WIFI_NEW_UNSENT: asked}
        await session.commit()
        await session.refresh(wifi)
    sync = _name_what_was_not_sent(sync, wifi, asked, words=_NEW_SSID_FIELDS_NOT_SENT, what="SSID")
    sync = _say_the_key_was_not_kept(sync, wifi, data.password)
    out = _wifi_to_out(wifi)
    out.controller_synced = sync["controller_synced"]
    out.controller_warning = sync["controller_warning"]
    return out


@router.patch("/wifi/{wifi_id}", response_model=WifiNetworkOut)
async def update_wifi(
    wifi_id: str,
    data: WifiNetworkUpdate,
    session: AsyncSession = Depends(get_session),
    _user: CurrentUser = Depends(require_permissions("config:write")),
) -> dict[str, Any]:
    org_id = _org_id(_user)
    result = await session.execute(
        select(WifiNetwork)
        .where(
            WifiNetwork.id == wifi_id,
            WifiNetwork.deleted_at.is_(None),
            WifiNetwork.site_id.in_(_org_site_filter(org_id)),
        )
        # Until the save below: of two edits at once, the later one wrote its note of what
        # is unsent over the other's.
        .with_for_update()
    )
    wifi = result.scalar_one_or_none()
    if not wifi:
        raise HTTPException(404, detail="WiFi network not found")
    _verify_site_grant(_user, wifi.site_id, detail="WiFi network not found")

    update_data = {
        field: value
        for field, value in data.model_dump(exclude_unset=True).items()
        if value is not None or field not in _NEVER_EMPTY
    }
    password = update_data.pop("password", None)
    renamed = update_data.get("ssid") if update_data.get("ssid") != wifi.ssid else None
    _refuse_a_bad_ssid(renamed, update_data.get("security", wifi.security), password)
    # The edit form of 27.01.0-beta.3 and before, still open in a browser, sends every field
    # on each save; only a changed one is a change. A request that names some of them asks
    # for those, whatever FreeSDN's record says: it can be older than the controller, and
    # "synced" was answered with nothing sent. A null VLAN then means none, also where the
    # record has null for several VLANs. Of that old form, a value that a sync or another
    # person changed after the page was opened still counts as an edit and goes back to
    # what the page showed: the request does not say which record it was made from.
    changed = {field for field, value in update_data.items() if getattr(wifi, field) != value}
    is_the_form = data.model_fields_set >= _WIFI_FIELDS_SENT.union(_WIFI_FIELDS_NOT_SENT)
    if is_the_form and wifi.band == "unknown" and update_data.get("band") == "both":
        # Up to 27.01.0-beta.3 a band FreeSDN has no name for was shown as "both", so that
        # form does not ask for it: a rename put the SSID on 2.4 and 5 GHz (E1273).
        del update_data["band"]
        changed.discard("band")
    if "band" in changed and update_data["band"] == "unknown":
        # What a read answers, taken back unchanged only. A network without a controller
        # was saved with it (E1273).
        raise HTTPException(422, detail=f"band must be one of: {sorted(_WIFI_BAND)}")
    about = changed if is_the_form else set(update_data)
    new_ssid = update_data.get("ssid")
    if "ssid" in changed and new_ssid and wifi.site_id is not None:
        # A rename to a name the site already has is refused before anything is saved,
        # as a create of it is (R9; F22 covered creates).
        await _refuse_a_second_ssid(session, wifi.site_id, new_ssid, renaming=wifi.id)
    # Before anything is saved: a site with several controllers answers its 409 here,
    # for a rename too, not after the save.
    goes_to_a_controller = await _wifi_goes_to_a_controller(session, wifi)
    unsent = sorted(changed & set(_WIFI_FIELDS_NOT_SENT))
    if unsent and goes_to_a_controller:
        # Saved here and never sent, these answered controller_synced: true while the
        # controller kept its own settings (D2 review, 2026-12-12). Refused before
        # anything is saved, as every service refuses what it cannot apply.
        raise HTTPException(
            422,
            detail=(
                f"{', '.join(unsent)} cannot be set on the controller from FreeSDN yet; "
                "nothing was changed. Change them on the controller itself."
            ),
        )
    if goes_to_a_controller:
        # The SSID's security as it will be saved, changed or not: the controller takes an
        # SSID only whole, so an edit of an enterprise or PPSK SSID would send its own
        # settings back in a form no recording holds. Refused before anything is saved. A
        # change to a personal security from one without a key needs a key with it.
        security = update_data.get("security", wifi.security)
        _refuse_unsendable_wifi(
            security,
            needs_key="security" in changed
            and wifi.security not in _OMADA_KEY_VERSIONS
            and not password,
            band=update_data["band"] if "band" in about else None,
        )
        if "enabled" in changed:
            # The controller turns an SSID on or off per access point, not in the SSID's
            # settings (6.3): saved here, it showed off while the SSID kept broadcasting.
            raise HTTPException(422, detail=_SSID_ON_OFF_REASON)
    vlan_before = wifi.vlan_id
    for field, value in update_data.items():
        setattr(wifi, field, value)
    # A field goes out with an edit that is about it, and again after one that did not
    # reach the controller. FreeSDN's record can be older than the controller's settings:
    # sent whole with every edit, a rename gave an SSID its old security, band or VLAN back.
    # What an edit is about is noted as unsent until the controller has taken it.
    waiting = set((wifi.wifi_metadata or {}).get(_WIFI_UNSENT, ()))
    asked = (about | waiting) & _WIFI_FIELDS_SENT
    if goes_to_a_controller:
        _note_unsent_wifi(wifi, asked)
        if vlan_before and "vlan_id" in asked - waiting:
            # In force until the controller takes the new one. After a refusal the record
            # has the new number, and nothing else said what the network still uses (E1272).
            wifi.wifi_metadata = {**wifi.wifi_metadata, "vlan_in_force": str(vlan_before)}

    await session.commit()
    await session.refresh(wifi)

    sync = await _push_wifi_to_controller(
        session,
        wifi,
        action="update",
        password=password,
        asked=asked,
        actor_id=_user.id,
    )
    await _answer_outcome_unknown(session, sync)
    if asked and goes_to_a_controller and sync["controller_synced"]:
        sent = {field: getattr(wifi, field) for field in asked}
        # A sync, or another edit, can have written the row while the change waited.
        await session.refresh(wifi, with_for_update=True)
        meta = wifi.wifi_metadata or {}
        taken, taken_at = dict(meta.get(_WIFI_TAKEN) or {}), sync.get("taken_at", 0.0)
        now = time.time()

        def order(at: float) -> tuple[bool, float]:
            # A time that is still to come is from before the clock was set back (E1583).
            return at <= now, at

        # Of several edits at once, the one the controller took last is in force, whichever
        # was saved first and whichever comes to write here first (E1557). What an older one
        # would say here, also that nothing is unsent, is no longer so.
        in_force = {f for f in sent if order(taken.get(f, 0.0)) <= order(taken_at)}
        for field in in_force:
            taken[field] = taken_at
            setattr(wifi, field, sent[field])
        wifi.wifi_metadata = {**meta, _WIFI_TAKEN: taken}
        _note_unsent_wifi(wifi, set(meta.get(_WIFI_UNSENT, ())) - in_force)
        if "vlan_id" in in_force:  # the VLANs before are no longer in force
            wifi.wifi_metadata = {
                k: v for k, v in wifi.wifi_metadata.items() if k != "vlan_in_force"
            }
        await session.commit()
        await session.refresh(wifi)
    sync = _say_the_key_was_not_kept(sync, wifi, password)
    out = _wifi_to_out(wifi)
    out.controller_synced = sync["controller_synced"]
    out.controller_warning = sync["controller_warning"]
    return out


@router.delete("/wifi/{wifi_id}")
async def delete_wifi(
    wifi_id: str,
    local_only: bool = Query(
        False,
        description="Remove only FreeSDN's record and leave the controller unchanged "
        "(for an SSID the controller refuses to delete or no longer manages).",
    ),
    session: AsyncSession = Depends(get_session),
    _user: CurrentUser = Depends(require_permissions("config:write")),
) -> dict[str, Any]:
    org_id = _org_id(_user)
    result = await session.execute(
        select(WifiNetwork).where(
            WifiNetwork.id == wifi_id,
            WifiNetwork.deleted_at.is_(None),
            WifiNetwork.site_id.in_(_org_site_filter(org_id)),
        )
    )
    wifi = result.scalar_one_or_none()
    if not wifi:
        raise HTTPException(404, detail="WiFi network not found")
    _verify_site_grant(_user, wifi.site_id, detail="WiFi network not found")

    # Delete on the controller first; a refusal keeps the record and says why.
    deleted, body = await _delete_on_controller(
        lambda: _push_wifi_to_controller(
            session, wifi, action="delete", actor_id=_user.id, raise_refusal=True
        ),
        "SSID",
        local_only,
    )
    if not deleted:
        return body

    from datetime import datetime

    wifi.deleted_at = datetime.now(UTC)
    await session.commit()
    return body


@router.post("/wifi/{wifi_id}/toggle", response_model=WifiNetworkOut)
async def toggle_wifi(
    wifi_id: str,
    data: WifiToggleIn,
    session: AsyncSession = Depends(get_session),
    _user: CurrentUser = Depends(require_permissions("config:write")),
) -> dict[str, Any]:
    org_id = _org_id(_user)
    result = await session.execute(
        select(WifiNetwork).where(
            WifiNetwork.id == wifi_id,
            WifiNetwork.deleted_at.is_(None),
            WifiNetwork.site_id.in_(_org_site_filter(org_id)),
        )
    )
    wifi = result.scalar_one_or_none()
    if not wifi:
        raise HTTPException(404, detail="WiFi network not found")
    _verify_site_grant(_user, wifi.site_id, detail="WiFi network not found")

    # Push the toggle to the controller BEFORE committing locally so that
    # a controller failure is surfaced rather than silently swallowed with
    # local state already diverged.
    ctrl_synced = True
    ctrl_warning: str | None = None
    if wifi.controller_id and not wifi.external_id:
        # "Off, and synchronized" was said of a network nothing was sent for (E1630).
        ctrl_synced, ctrl_warning = False, _WIFI_NOT_FOUND_THERE
    elif wifi.controller_id:
        try:
            ctrl_result = await session.execute(
                select(Controller).where(
                    Controller.id == wifi.controller_id, Controller.deleted_at.is_(None)
                )
            )
            ctrl = ctrl_result.scalar_one_or_none()
            if ctrl is None:
                ctrl_synced, ctrl_warning = False, _CONTROLLER_REMOVED
            else:
                adapter = await _get_adapter_for_controller(ctrl)
                external_id = wifi.external_id
                organization_id, ctrl_site_id = await controller_scope(session, ctrl.id)
                read_from = await sites_of_records(session, ctrl)

                async def _toggle() -> Any:
                    async with adapter:
                        await enter_record_site(
                            adapter,
                            ctrl,
                            wifi.site_id,
                            read_from=read_from,
                            lists="get_ssids",
                            ref=external_id,
                        )
                        return await adapter.toggle_ssid(external_id, data.enabled)

                toggle_result = await write_through_staging(
                    session,
                    organization_id=organization_id,
                    controller_id=ctrl.id,
                    site_id=wifi.site_id or ctrl_site_id,
                    feature="network.wifi.toggle",
                    operation="update",
                    target_id=external_id,
                    payload={"ssid": wifi.ssid, "enabled": data.enabled},
                    perform=_toggle,
                    force=True,
                    actor_id=_user.id,
                    return_failed_result=True,
                )
                # CONV-001: AdapterResult(success=False) is returned non-throwing.
                if toggle_result is not None and not getattr(toggle_result, "success", True):
                    ctrl_synced = False
                    refusal = _result_refusal(toggle_result, "toggle", "WiFi network")
                    ctrl_warning = refusal.reason if refusal else None
                    logger.warning("SSID toggle not synced to controller: %s", ctrl_warning)
        except Exception as e:
            from app.adapters.exceptions import leaves_outcome_unknown

            if leaves_outcome_unknown(e):
                # The SSID may be switched on the controller, and FreeSDN's record is not
                # changed: answered as unknown (502, type outcome_unknown), never as a
                # toggle that failed (12-18 recheck of row 109).
                raise
            ctrl_synced = False
            ctrl_warning = (
                reply_text(str(e.detail))
                if isinstance(e, HTTPException)
                else f"Local DB updated but controller toggle failed: {exception_text(e)}"
            )
            logger.warning("Could not toggle SSID on controller: %s", e)

    # Saved only when the controller took it (or there is none): a refused toggle was
    # saved anyway, so FreeSDN showed the SSID off while it kept broadcasting.
    if ctrl_synced:
        wifi.enabled = data.enabled
        await session.commit()
        await session.refresh(wifi)

    out = _wifi_to_out(wifi)
    out.controller_synced = ctrl_synced
    out.controller_warning = reply_text(ctrl_warning)
    return out


def _refuse_a_bad_ssid(ssid: str | None, security: str, password: str | None) -> None:
    """422 for a blank name, and for a password that no WiFi network takes. A site without a
    controller took one of 3 characters, as nothing there refused it (E1706)."""
    refuse_bad_values({"ssid": bad_name}, {"ssid": ssid})
    # A WEP key has 5 or 13 characters.
    if password and len(password) < 8 and security != "wep":
        raise HTTPException(422, detail="password must have 8 to 63 characters")


def _say_the_key_was_not_kept(
    sync: dict[str, Any], wifi: WifiNetwork, password: str | None
) -> dict[str, Any]:
    """The answer to a write with a password at a site without a controller for it: FreeSDN
    keeps no password, and nothing said so (E1706)."""
    if not password or wifi.controller_id is not None:
        return sync
    return {
        **sync,
        "controller_synced": False,
        "controller_warning": (
            "No controller at this site takes a WiFi network, so only FreeSDN's record was "
            "saved. The password was not sent or kept: set it where the network is made."
        ),
    }


def _wifi_to_out(w: WifiNetwork) -> WifiNetworkOut:
    meta = w.wifi_metadata or {}
    vlan_in_force = meta.get("vlan_in_force")
    if w.vlan_id:
        refused = "vlan_id" in meta.get(_WIFI_UNSENT, ())
        vlan_in_force = (vlan_in_force or "") if refused else None
    # What a read answers; a write puts its own answer over it (E1706).
    warning = None
    if w.controller_id and not w.external_id:
        warning = _WIFI_NOT_FOUND_THERE
    elif unsent := meta.get(_WIFI_UNSENT):
        warning = (
            f"The controller has not taken the last change of this WiFi network "
            f"({', '.join(unsent)}) yet; the next edit sends it again"
        )
    sync = _name_what_was_not_sent(
        {"controller_synced": warning is None, "controller_warning": warning},
        w,
        list(meta.get(_WIFI_NEW_UNSENT, ())),
        words=_NEW_SSID_FIELDS_NOT_SENT,
        what="SSID",
    )
    return WifiNetworkOut(
        id=str(w.id),
        ssid=w.ssid,
        security=w.security,
        vlan_id=w.vlan_id,
        vlan_in_force=vlan_in_force,
        site_id=str(w.site_id) if w.site_id else None,
        hidden=w.hidden,
        enabled=w.enabled,
        band=w.band,
        client_isolation=w.client_isolation,
        band_steering=w.band_steering,
        fast_roaming=w.fast_roaming,
        rate_limit_enabled=w.rate_limit_enabled,
        rate_limit_up=w.rate_limit_up,
        rate_limit_down=w.rate_limit_down,
        guest_network=bool(meta.get("guest_network", False)),
        wlan_group_name=meta.get("wlan_group_name"),
        wlan_group_id=meta.get("wlan_group_id"),
        external_id=w.external_id,
        controller_id=str(w.controller_id) if w.controller_id else None,
        schedule_enabled=bool(meta.get("schedule_enabled", False)),
        mac_filter_enabled=bool(meta.get("mac_filter_enabled", False)),
        portal_enabled=bool(meta.get("portal_enabled", False)),
        **sync,
    )


# WiFi fields an update cannot send to the controller (no key for them in the SSID
# update yet). ``enabled`` is sent, with the key the toggle route sends.
_WIFI_FIELDS_NOT_SENT = (
    "client_isolation",
    "band_steering",
    "fast_roaming",
    "rate_limit_enabled",
    "rate_limit_up",
    "rate_limit_down",
)


# The WiFi fields an update sends, each only with an edit that is about it.
_WIFI_FIELDS_SENT = frozenset({"ssid", "security", "band", "hidden", "vlan_id"})

#: In ``wifi_metadata``: the fields of an edit that the controller has not taken yet, for the
#: next edit to send again. A sync writes the record and its metadata as the controller has
#: them, which ends the wait too.
_WIFI_UNSENT = "freesdn_not_sent"


#: In ``wifi_metadata``: what a new SSID was asked to have and FreeSDN did not send
#: (``_NEW_SSID_FIELDS_NOT_SENT``). A sync ends this note too.
_WIFI_NEW_UNSENT = "freesdn_new_not_sent"

#: In ``wifi_metadata``, by field (``_WIFI_FIELDS_SENT``): when the controller took the last
#: edit of it. A sync ends this note too.
_WIFI_TAKEN = "freesdn_taken_at"


def _note_unsent_wifi(wifi: WifiNetwork, fields: set[str]) -> None:
    """Note ``fields`` as the ones the controller still has to take (none: no note)."""
    meta = {k: v for k, v in (wifi.wifi_metadata or {}).items() if k != _WIFI_UNSENT}
    wifi.wifi_metadata = {**meta, _WIFI_UNSENT: sorted(fields)} if fields else meta


async def _wifi_goes_to_a_controller(session: AsyncSession, wifi: WifiNetwork) -> bool:
    """Whether ``_push_wifi_to_controller`` would send an update of ``wifi`` anywhere.

    A site with several controllers raises the push's own refusal (409), so the PATCH
    answers why nothing can be sent before it saves anything.
    """
    if wifi.controller_id:
        found = await session.execute(
            select(Controller.id).where(
                Controller.id == wifi.controller_id, Controller.deleted_at.is_(None)
            )
        )
        return found.first() is not None
    if not wifi.site_id:
        return False
    try:
        return await _site_controller(session, wifi.site_id, "SSID") is not None
    except ControllerRefusedError as refused:
        raise HTTPException(refused.status_code, detail=reply_text(refused.reason)) from refused


async def _push_wifi_to_controller(
    session: AsyncSession,
    wifi: WifiNetwork,
    action: str,
    password: str | None = None,
    *,
    asked: Collection[str] = _WIFI_FIELDS_SENT,
    actor_id: UUID | None = None,
    raise_refusal: bool = False,
) -> dict[str, Any]:
    """``asked``: the fields an update is about; the controller keeps its own others."""
    refused: ControllerRefusedError | None = None
    taken_at: float | None = None
    try:
        ctrl_id = wifi.controller_id
        # Resolve controller from site if not set directly
        if not ctrl_id and wifi.site_id:
            resolved = await _site_controller(session, wifi.site_id, "SSID")
            if resolved:
                ctrl_id = resolved.id
                wifi.controller_id = ctrl_id
                await session.flush()
        if not ctrl_id:
            return {"controller_synced": True, "controller_warning": None}
        # A soft-deleted controller is not written to; FreeSDN no longer manages it.
        ctrl_result = await session.execute(
            select(Controller).where(Controller.id == ctrl_id, Controller.deleted_at.is_(None))
        )
        ctrl = ctrl_result.scalar_one_or_none()
        if not ctrl:
            # It was "synced", with nothing sent; a delete removes FreeSDN's record.
            raise ControllerRefusedError(409, _CONTROLLER_REMOVED_RECORD_ONLY, record_only=True)
        if action == "update" and not asked and not password:
            # The form saved as it was: there is nothing to send.
            return {"controller_synced": True, "controller_warning": None}
        if action != "create" and not wifi.external_id:
            # Sent without an id, the delete of a network that may be on the air was
            # answered "already gone" by one vendor, and refused for good by another.
            gone = action == "delete"
            raise ControllerRefusedError(
                409, _WIFI_RECORD_ONLY if gone else _WIFI_NOT_FOUND_THERE, record_only=gone
            )

        adapter = await _get_adapter_for_controller(ctrl)
        wlan_group_id = (wifi.wifi_metadata or {}).get("wlan_group_id")
        read_from = await sites_of_records(session, ctrl)

        async def _write_wifi() -> Any:
            nonlocal taken_at
            async with adapter:
                await enter_record_site(
                    adapter,
                    ctrl,
                    wifi.site_id,
                    read_from=read_from,
                    lists="get_ssids",
                    ref=wifi.external_id,
                )
                if action == "create":
                    config: dict[str, Any] = {
                        "name": wifi.ssid,
                        "security": _map_security_to_omada(wifi.security),
                        "band": _map_band_to_omada(wifi.band),
                        "broadcast": not wifi.hidden,
                    }
                    if wifi.vlan_id:
                        config["vlanEnable"] = True
                        config["vlanId"] = wifi.vlan_id
                    config.update(_omada_key_settings(wifi.security, password))
                    if wlan_group_id:
                        config["wlan_group_id"] = wlan_group_id
                    created = await adapter.create_ssid(config)
                    # Store external_id from controller response
                    if created.success and created.data and isinstance(created.data, dict):
                        wifi.external_id = created.data.get("id")
                        await session.flush()
                    return created
                elif action == "update":
                    config = {}
                    if "ssid" in asked:
                        config["name"] = wifi.ssid
                    if "security" in asked:
                        config.update(_omada_key_settings(wifi.security, password))
                        config["security"] = _map_security_to_omada(wifi.security)
                    elif password:
                        # The WPA version stays the controller's. A key is in force only on
                        # a personal SSID, so one the record calls personal is sent as one.
                        config["pskSetting"] = {"securityKey": password}
                        if wifi.security in _OMADA_KEY_VERSIONS:
                            config["security"] = _map_security_to_omada(wifi.security)
                    if "hidden" in asked:
                        config["broadcast"] = not wifi.hidden
                    if "band" in asked:
                        config["band"] = _map_band_to_omada(wifi.band)
                    # VLAN was sent on CREATE and silently dropped on UPDATE, so
                    # changing an existing SSID's VLAN saved the new id in FreeSDN,
                    # returned ``controller_synced: true``, and left the controller
                    # on the old VLAN. That is a segmentation failure, not a display
                    # one: an operator moving a guest SSID onto the guest VLAN got a
                    # success message while guests kept landing wherever they were
                    # before -- possibly the corporate VLAN.
                    #
                    # Clearing the VLAN has to be sent too. Omitting the keys when
                    # vlan_id is empty would make "remove the VLAN tag" the one edit
                    # that still silently does nothing.
                    if "vlan_id" in asked and wifi.vlan_id:
                        config["vlanEnable"] = True
                        config["vlanId"] = wifi.vlan_id
                    elif "vlan_id" in asked:
                        config["vlanEnable"] = False
                    # ``enabled`` is not sent: the controller turns an SSID on or off
                    # per access point (6.3), so update_wifi refuses a change of it
                    # before saving (it was saved and never sent, D2 review), and a
                    # stale one must not make every rename fail.
                    if wlan_group_id:
                        config["wlan_group_id"] = wlan_group_id
                    updated = await adapter.update_ssid(wifi.external_id or "", config)
                    taken_at = time.time()
                    return updated
                elif action == "delete":
                    return await adapter.delete_ssid(
                        wifi.external_id or "",
                        wlan_id=wlan_group_id,
                    )
            return None

        organization_id, ctrl_site_id = await controller_scope(session, ctrl.id)
        result = await write_through_staging(
            session,
            organization_id=organization_id,
            controller_id=ctrl.id,
            site_id=wifi.site_id or ctrl_site_id,
            feature="network.wifi",
            operation=action,
            target_id=wifi.external_id or str(wifi.id),
            # What is sent, and the SSID's name. The ledger keeps whether a key was sent,
            # never the key.
            payload={
                "ssid": wifi.ssid,
                **{field: getattr(wifi, field) for field in sorted(asked)},
                "password": password,
            },
            perform=_write_wifi,
            # The WiFi routes have never taken a force flag; unchanged.
            force=True,
            actor_id=actor_id,
            return_failed_result=True,
        )
        # CONV-001: adapters return AdapterResult(success=False) WITHOUT raising;
        # surface a failed controller write (incl. failed create) honestly instead
        # of reporting controller_synced=True.
        refused = _result_refusal(result, action, "WiFi network")
    except Exception as e:
        # Mirror _push_vlan_to_controller: the local DB row is already committed,
        # so surface the controller failure honestly (controller_synced=False)
        # instead of silently swallowing it and reporting an unqualified success.
        logger.warning("Could not push WiFi %s to controller: %s", action, e)
        refused = _refusal_of(e, action, "SSID")
    if refused is not None:
        logger.warning("WiFi %s not synced to controller: %s", action, refused.reason)
        if raise_refusal:
            raise refused
    envelope = _sync_envelope(refused)
    return envelope if taken_at is None else {**envelope, "taken_at": taken_at}


def _map_security_to_omada(security: str) -> int:
    """Map FreeSDN security string → Omada security enum."""
    _map = {
        "open": 0,
        "wep": 1,
        "wpa_wpa2_personal": 3,
        "wpa2_personal": 3,
        "wpa2_wpa3_personal": 3,
        "wpa3_personal": 3,
        "wpa2_enterprise": 4,
        "wpa3_enterprise": 4,
    }
    return _map.get(security, 3)


#: An Omada personal SSID's key version (``pskSetting.versionPsk``), as the 6.3 web UI
#: names them for a 2.4/5 GHz SSID (lab 6.3.0.111, 2026-12-15): 1 WPA-PSK, 2 WPA2-PSK,
#: 3 WPA/WPA2-PSK, 4 WPA2-PSK/WPA3-SAE (it needs PMF on: the client turns PMF off into
#: "capable"). The reader (``OmadaAdapter._OMADA_PSK_VERSION_MAP``) names them the same.
#: Without a version the controller's default (WPA2) applies.
_OMADA_KEY_VERSIONS = {
    "wpa_personal": 1,
    "wpa2_personal": 2,
    "wpa_wpa2_personal": 3,
    "wpa2_wpa3_personal": 4,
}

#: Security FreeSDN cannot send to an Omada SSID as asked, with why: refused before
#: anything is saved, never made as something weaker (WPA3 went out as WPA2 before).
_OMADA_UNSENDABLE_SECURITY = {
    "wpa3_personal": (
        "WPA3-only (SAE) is offered by the controller only for an SSID with a 6 GHz band, "
        "and its form there is not recorded"
    ),
    "wpa2_enterprise": (
        "an enterprise SSID needs a RADIUS profile on the controller, which FreeSDN does not send"
    ),
    "wpa3_enterprise": (
        "an enterprise SSID needs a RADIUS profile on the controller, which FreeSDN does not send"
    ),
    "ppsk": (
        "a PPSK SSID keeps a key for each client on the controller, which FreeSDN does not send"
    ),
}


def _unsendable_security_reason(security: str) -> str:
    return (
        f"{security} cannot be set on the controller from FreeSDN: "
        f"{_OMADA_UNSENDABLE_SECURITY[security]}. Nothing was changed; set it on the "
        "controller itself."
    )


#: Why a change of an SSID's on/off goes to the controller itself.
_SSID_ON_OFF_REASON = (
    "The controller turns an SSID on or off per access point, not in the SSID's settings; "
    "nothing was changed. Turn it on or off on the controller."
)


def _refuse_unsendable_wifi(
    security: str, *, needs_key: bool = False, band: str | None = None
) -> None:
    """A 422 before anything is saved, for a security an Omada SSID write cannot carry,
    or a personal one with no key to send (the controller refuses a key version alone).
    ``band``: the one to send, refused when its number is not known."""
    if security in _OMADA_UNSENDABLE_SECURITY:
        raise HTTPException(422, detail=_unsendable_security_reason(security))
    if band is not None and band not in _OMADA_BANDS:
        raise HTTPException(422, detail=_unsendable_band_reason(band))
    if needs_key and security in _OMADA_KEY_VERSIONS:
        raise HTTPException(
            422,
            detail=(
                f"A {security} SSID needs a password on the controller; nothing was "
                "changed. Send the password with it."
            ),
        )


def _omada_key_settings(security: str, password: str | None) -> dict[str, Any]:
    """The key fields of an Omada SSID write: a personal SSID's key version, with the key
    when one is given; otherwise the key alone."""
    if security in _OMADA_UNSENDABLE_SECURITY:
        raise ControllerRefusedError(422, _unsendable_security_reason(security))
    version = _OMADA_KEY_VERSIONS.get(security)
    psk: dict[str, Any] = {} if version is None else {"versionPsk": version}
    if password:
        psk["securityKey"] = password
    return {"pskSetting": psk} if psk else {}


#: An Omada SSID's bands as numbers. 6 GHz alone is not here: no recording holds its
#: number, and it was sent as 7, which put the SSID on 2.4 and 5 GHz too.
_OMADA_BANDS = {"2.4ghz": 1, "5ghz": 2, "both": 3, "all": 7}


def _unsendable_band_reason(band: str) -> str:
    return (
        f"The band {band} cannot be set on the controller from FreeSDN: the controller's "
        "number for it is not known. Nothing was changed; set it on the controller itself."
    )


def _map_band_to_omada(band: str) -> int:
    """Map FreeSDN band string → Omada band enum. A band without a known number is refused,
    never sent as 2.4 and 5 GHz."""
    if band not in _OMADA_BANDS:
        raise ControllerRefusedError(422, _unsendable_band_reason(band))
    return _OMADA_BANDS[band]


# =====================================================================
# Client routes
# =====================================================================


@router.get("/clients", response_model=NetworkClientListResponse)
async def list_clients(
    site_id: str | None = Query(None, max_length=64),
    connection_type: str | None = Query(None, max_length=16),
    status: str | None = Query(None, max_length=16),
    blocked: bool | None = Query(None),
    search: str | None = Query(None, max_length=256),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    # Which clients of a deleted device are left out: ``client_is_listed``.
    # freesdn:include-deleted
    dev_q = select(Device.id).where(
        tenant_filter(Device, _user),
    )
    # the ``site_id`` query param was declared but never used,
    # so the global site selector had no effect — the list always returned the
    # whole org's clients. Narrow to the selected site when supplied (an
    # out-of-org site UUID is still excluded by the org subquery above).
    if site_id:
        try:
            dev_q = dev_q.where(Device.site_id == UUID(site_id))
        except (ValueError, TypeError):
            pass
    org_devices = dev_q.scalar_subquery()
    q = select(DeviceClient).where(DeviceClient.device_id.in_(org_devices), client_is_listed())
    if search:
        escaped_search = escape_like(search)
        q = q.where(
            DeviceClient.hostname.ilike(f"%{escaped_search}%", escape="\\")
            | DeviceClient.mac_address.ilike(f"%{escaped_search}%", escape="\\")
            | DeviceClient.ip_address.ilike(f"%{escaped_search}%", escape="\\")
        )
    if status == "online":
        q = q.where(DeviceClient.is_online.is_(True))
    elif status == "offline":
        q = q.where(DeviceClient.is_online.is_(False))
    if connection_type == "wireless":
        q = q.where(DeviceClient.ssid.isnot(None))
    elif connection_type == "wired":
        q = q.where(DeviceClient.ssid.is_(None))
    if blocked is not None:
        # ``blocked`` was declared as a query param, used in the RESPONSE, and
        # never applied to the query. Every sibling filter here is applied, so
        # the Clients page's Blocked filter looked implemented and silently
        # returned the whole list either way.
        #
        # The NULL case matters: ``blocked`` only exists in client_metadata
        # once the block endpoint has written it, so a client that was never
        # blocked has no key at all. ``is_(False)`` would miss all of them and
        # "not blocked" would return almost nothing.
        blocked_flag = DeviceClient.client_metadata["blocked"].as_boolean()
        q = q.where(
            blocked_flag.is_(True)
            if blocked
            else or_(blocked_flag.is_(False), blocked_flag.is_(None))
        )

    total_q = select(func.count()).select_from(q.subquery())
    total = (await session.execute(total_q)).scalar() or 0

    q = q.offset(skip).limit(limit).order_by(DeviceClient.last_seen.desc(), DeviceClient.id)
    result = await session.execute(q)
    items = [
        NetworkClientOut(
            id=str(c.id),
            mac_address=c.mac_address,
            ip_address=c.ip_address,
            hostname=c.hostname,
            display_name=c.hostname,
            connection_type="wireless" if c.ssid else "wired",
            status="online" if c.is_online else "offline",
            blocked=bool((c.client_metadata or {}).get("blocked")),
            connected_device_id=str(c.device_id),
            ssid=c.ssid,
            signal_strength=c.signal_dbm,
            rx_bytes=c.rx_bytes,
            tx_bytes=c.tx_bytes,
            first_seen=c.connected_at.isoformat() if c.connected_at else None,
            last_seen=c.last_seen.isoformat() if c.last_seen else None,
        )
        for c in result.scalars().all()
    ]
    return NetworkClientListResponse(items=items, total=total, skip=skip, limit=limit)


@router.get("/clients/{client_id}", response_model=NetworkClientOut)
async def get_client(
    client_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    # freesdn:include-deleted
    org_devices = (
        select(Device.id)
        .where(
            tenant_filter(Device, _user),
        )
        .scalar_subquery()
    )
    result = await session.execute(
        select(DeviceClient).where(
            DeviceClient.id == client_id,
            DeviceClient.device_id.in_(org_devices),
            client_is_listed(),
        )
    )
    c = result.scalar_one_or_none()
    if not c:
        raise HTTPException(404, detail="Client not found")
    return NetworkClientOut(
        id=str(c.id),
        mac_address=c.mac_address,
        ip_address=c.ip_address,
        hostname=c.hostname,
        display_name=c.hostname,
        connection_type="wireless" if c.ssid else "wired",
        status="online" if c.is_online else "offline",
        blocked=bool((c.client_metadata or {}).get("blocked")),
        connected_device_id=str(c.device_id),
        ssid=c.ssid,
        signal_strength=c.signal_dbm,
        rx_bytes=c.rx_bytes,
        tx_bytes=c.tx_bytes,
        first_seen=c.connected_at.isoformat() if c.connected_at else None,
        last_seen=c.last_seen.isoformat() if c.last_seen else None,
    )


@router.post("/clients/{client_id}/block")
async def block_client(
    client_id: str,
    session: AsyncSession = Depends(get_session),
    _user: CurrentUser = Depends(require_permissions("device:update")),
) -> dict[str, Any]:
    org_id = _org_id(_user)
    org_devices = (
        select(Device.id).where(Device.site_id.in_(_org_site_filter(org_id))).scalar_subquery()
    )
    result = await session.execute(
        select(DeviceClient)
        .options(selectinload(DeviceClient.device))
        .where(
            DeviceClient.id == client_id,
            DeviceClient.device_id.in_(org_devices),
        )
    )
    client = result.scalar_one_or_none()
    if not client:
        raise HTTPException(404, detail="Client not found")
    _verify_site_grant(
        _user,
        client.device.site_id if client.device else None,
        detail="Client not found",
    )

    # Push to controller
    device = client.device
    block_result = None
    if device and device.controller_id:
        ctrl_result = await session.execute(
            select(Controller).where(
                Controller.id == device.controller_id, Controller.deleted_at.is_(None)
            )
        )
        ctrl = ctrl_result.scalar_one_or_none()
        if ctrl is None:
            raise HTTPException(409, detail=_CONTROLLER_REMOVED)
        else:
            try:
                adapter = await _get_adapter_for_controller(ctrl)
                organization_id, ctrl_site_id = await controller_scope(session, ctrl.id)
                read_from = await sites_of_records(session, ctrl)

                async def _block() -> Any:
                    async with adapter:
                        await enter_record_site(
                            adapter,
                            ctrl,
                            device.site_id,
                            device=device,
                            read_from=read_from,
                        )
                        return await adapter.block_client(client.mac_address)

                block_result = await write_through_staging(
                    session,
                    organization_id=organization_id,
                    controller_id=ctrl.id,
                    site_id=device.site_id or ctrl_site_id,
                    feature="network.client.block",
                    operation="update",
                    target_id=client.mac_address,
                    payload={"mac": client.mac_address},
                    perform=_block,
                    force=True,
                    actor_id=_user.id,
                    return_failed_result=True,
                )
            except HTTPException:
                raise
            except Exception as e:
                # block is an ENFORCEMENT action: if the controller write was
                # attempted and failed, do NOT record a false "blocked" state or
                # report success — the client would stay reachable on the live
                # network while the UI claimed it was blocked. Surface the failure.
                logger.warning("Could not block client on controller: %s", e)
                raise HTTPException(
                    status_code=502,
                    detail="Could not block client on the controller; the client was NOT blocked",
                ) from e
    else:
        # Nothing can carry it out, and it was stored and answered as done (E1520).
        raise HTTPException(409, detail=_CLIENT_NOT_BLOCKED)
    # CONV2-001: adapters also return AdapterResult(success=False) WITHOUT raising;
    # surface that before recording the blocked state (no-op when result is None).
    raise_for_adapter_result(block_result)

    # A copy: the same dict put back is no change to the database, and is not saved.
    meta = dict(client.client_metadata or {})
    meta["blocked"] = True
    client.client_metadata = meta
    await session.commit()
    return {"success": True}


@router.post("/clients/{client_id}/unblock")
async def unblock_client(
    client_id: str,
    session: AsyncSession = Depends(get_session),
    _user: CurrentUser = Depends(require_permissions("device:update")),
) -> dict[str, Any]:
    org_id = _org_id(_user)
    org_devices = (
        select(Device.id).where(Device.site_id.in_(_org_site_filter(org_id))).scalar_subquery()
    )
    result = await session.execute(
        select(DeviceClient)
        .options(selectinload(DeviceClient.device))
        .where(
            DeviceClient.id == client_id,
            DeviceClient.device_id.in_(org_devices),
        )
    )
    client = result.scalar_one_or_none()
    if not client:
        raise HTTPException(404, detail="Client not found")
    _verify_site_grant(
        _user,
        client.device.site_id if client.device else None,
        detail="Client not found",
    )

    device = client.device
    unblock_result = None
    if device and device.controller_id:
        ctrl_result = await session.execute(
            select(Controller).where(
                Controller.id == device.controller_id, Controller.deleted_at.is_(None)
            )
        )
        ctrl = ctrl_result.scalar_one_or_none()
        if ctrl is None:
            raise HTTPException(409, detail=_CONTROLLER_REMOVED)
        else:
            try:
                adapter = await _get_adapter_for_controller(ctrl)
                organization_id, ctrl_site_id = await controller_scope(session, ctrl.id)
                read_from = await sites_of_records(session, ctrl)

                async def _unblock() -> Any:
                    async with adapter:
                        await enter_record_site(
                            adapter,
                            ctrl,
                            device.site_id,
                            device=device,
                            read_from=read_from,
                        )
                        return await adapter.unblock_client(client.mac_address)

                unblock_result = await write_through_staging(
                    session,
                    organization_id=organization_id,
                    controller_id=ctrl.id,
                    site_id=device.site_id or ctrl_site_id,
                    feature="network.client.unblock",
                    operation="update",
                    target_id=client.mac_address,
                    payload={"mac": client.mac_address},
                    perform=_unblock,
                    force=True,
                    actor_id=_user.id,
                    return_failed_result=True,
                )
            except HTTPException:
                raise
            except Exception as e:
                # Symmetric to block: if the controller write was attempted and
                # failed, don't clear the "blocked" state or report success — the
                # client would stay blocked on the live network while the UI said
                # otherwise.
                logger.warning("Could not unblock client on controller: %s", e)
                raise HTTPException(
                    status_code=502,
                    detail="Could not unblock client on the controller; the client is still blocked",
                ) from e
    else:
        # Nothing can carry it out, and it was stored and answered as done (E1520).
        raise HTTPException(409, detail=_CLIENT_NOT_UNBLOCKED)
    # CONV2-001: surface a non-throwing AdapterResult(success=False) too.
    raise_for_adapter_result(unblock_result)

    # A copy: the same dict put back is no change to the database, and is not saved.
    meta = dict(client.client_metadata or {})
    meta["blocked"] = False
    client.client_metadata = meta
    await session.commit()
    return {"success": True}


# =====================================================================
# Network Devices
# =====================================================================


@router.get("/devices", response_model=NetworkDeviceListResponse)
async def list_network_devices(
    site_id: str | None = Query(None),
    device_type: str | None = Query(None),
    status: str | None = Query(None),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    network_types = [
        DeviceType.SWITCH,
        DeviceType.ROUTER,
        DeviceType.ACCESS_POINT,
        DeviceType.GATEWAY,
        DeviceType.FIREWALL,
    ]
    q = select(Device).where(
        Device.device_type.in_(network_types),
        Device.deleted_at.is_(None),
        tenant_filter(Device, _user),
    )
    if site_id:
        q = q.where(Device.site_id == site_id)
    if device_type:
        q = q.where(Device.device_type == device_type)
    if status:
        q = q.where(Device.status == status)

    total_q = select(func.count()).select_from(q.subquery())
    total = (await session.execute(total_q)).scalar() or 0

    q = q.offset(skip).limit(limit).order_by(Device.name, Device.id)
    result = await session.execute(q)
    items = [
        NetworkDeviceOut(
            id=str(d.id),
            name=d.name,
            device_type=d.device_type,
            model=d.model,
            vendor=d.manufacturer,
            firmware_version=d.firmware_version,
            ip_address=d.ip_address,
            mac_address=d.mac_address,
            status=d.status or "unknown",
            uptime=d.uptime_seconds,
            site_id=str(d.site_id) if d.site_id else None,
            capabilities=d.capabilities,
        )
        for d in result.scalars().all()
    ]
    return NetworkDeviceListResponse(items=items, total=total, skip=skip, limit=limit)


# =====================================================================
# Switch Ports (under /network/devices/{id}/ports)
# =====================================================================


@router.get("/devices/{device_id}/ports", response_model=list[SwitchPortConfigOut])
async def list_device_ports(
    device_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    # Verify the device belongs to the user's organization
    dev_check = await session.execute(
        select(Device.id).where(
            Device.id == device_id,
            Device.deleted_at.is_(None),
            tenant_filter(Device, _user),
        )
    )
    if not dev_check.scalar_one_or_none():
        raise HTTPException(404, detail="Device not found")
    result = await session.execute(
        select(DevicePort).where(DevicePort.device_id == device_id).order_by(DevicePort.port_number)
    )
    ports = result.scalars().all()
    return [
        SwitchPortConfigOut(
            id=str(p.id),
            device_id=str(p.device_id),
            port_number=p.port_number,
            name=p.name,
            enabled=p.is_enabled,
            poe_enabled=p.is_poe_enabled,
            native_vlan=p.vlan_id or 1,
            tagged_vlans=(p.port_metadata or {}).get("tagged_vlans")
            or (p.port_metadata or {}).get("taggedVlans")
            or [],
            status=p.status or "unknown",
            speed=f"{p.speed_mbps}Mbps" if p.speed_mbps else None,
            duplex=p.duplex,
            poe_power_draw=p.poe_power_watts,
            rx_bytes=p.rx_bytes or 0,
            tx_bytes=p.tx_bytes or 0,
        )
        for p in ports
    ]


#: These three routes changed only FreeSDN's record and answered as done (E392).
_PORT_NOT_SENT = (
    "This route cannot change the switch, and nothing was changed. "
    "Use PATCH /api/v1/switches/{device_id}/ports/{port_number}."
)


@router.patch("/devices/{device_id}/ports/{port_number}", response_model=SwitchPortConfigOut)
async def update_device_port(
    device_id: str,
    port_number: int,
    data: SwitchPortUpdate,
    session: AsyncSession = Depends(get_session),
    # The port's PoE is among its settings (E658).
    _user: CurrentUser = Depends(require_permissions("network:write")),
) -> dict[str, Any]:
    # Verify the device belongs to the user's organization
    dev_check = await session.execute(
        select(Device.id).where(
            Device.id == device_id,
            Device.deleted_at.is_(None),
            tenant_filter(Device, _user),
        )
    )
    if not dev_check.scalar_one_or_none():
        raise HTTPException(404, detail="Device not found")
    result = await session.execute(
        select(DevicePort).where(
            DevicePort.device_id == device_id,
            DevicePort.port_number == port_number,
        )
    )
    port = result.scalar_one_or_none()
    if not port:
        raise HTTPException(404, detail="Port not found")

    raise HTTPException(501, detail=_PORT_NOT_SENT)


@router.post("/devices/{device_id}/ports/{port_number}/poe")
async def set_device_port_poe(
    device_id: str,
    port_number: int,
    data: WifiToggleIn,  # reuse enabled field
    session: AsyncSession = Depends(get_session),
    # As the same switch under /switches: an operator changes no PoE (E658).
    _user: CurrentUser = Depends(require_permissions("network:write")),
) -> dict[str, Any]:
    dev_check = await session.execute(
        select(Device.id).where(
            Device.id == device_id,
            Device.deleted_at.is_(None),
            tenant_filter(Device, _user),
        )
    )
    if not dev_check.scalar_one_or_none():
        raise HTTPException(404, detail="Device not found")
    result = await session.execute(
        select(DevicePort).where(
            DevicePort.device_id == device_id,
            DevicePort.port_number == port_number,
        )
    )
    port = result.scalar_one_or_none()
    if not port:
        raise HTTPException(404, detail="Port not found")

    raise HTTPException(501, detail=_PORT_NOT_SENT)


@router.post("/devices/{device_id}/ports/{port_number}/vlan")
async def set_device_port_vlan(
    device_id: str,
    port_number: int,
    data: PortVlanIn,
    session: AsyncSession = Depends(get_session),
    _user: CurrentUser = Depends(require_permissions("config:write")),
) -> dict[str, Any]:
    dev_check = await session.execute(
        select(Device.id).where(
            Device.id == device_id,
            Device.deleted_at.is_(None),
            tenant_filter(Device, _user),
        )
    )
    if not dev_check.scalar_one_or_none():
        raise HTTPException(404, detail="Device not found")
    result = await session.execute(
        select(DevicePort).where(
            DevicePort.device_id == device_id,
            DevicePort.port_number == port_number,
        )
    )
    port = result.scalar_one_or_none()
    if not port:
        raise HTTPException(404, detail="Port not found")

    raise HTTPException(501, detail=_PORT_NOT_SENT)


# =====================================================================
# Topology
# =====================================================================


@router.get("/topology", response_model=NetworkTopologyOut)
async def get_topology(
    site_id: str | None = Query(None),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    # Get all network devices
    network_types = [
        DeviceType.SWITCH,
        DeviceType.ROUTER,
        DeviceType.ACCESS_POINT,
        DeviceType.GATEWAY,
        DeviceType.FIREWALL,
    ]
    q = select(Device).where(
        Device.device_type.in_(network_types),
        Device.deleted_at.is_(None),
        tenant_filter(Device, _user),
    )
    if site_id:
        q = q.where(Device.site_id == site_id)
    result = await session.execute(q)
    devices = result.scalars().all()
    device_ids = [d.id for d in devices]

    nodes = [
        TopologyNodeOut(
            id=str(d.id),
            name=d.name,
            device_type=d.device_type,
            ip_address=d.ip_address,
            status=d.status or "unknown",
            model=d.model,
            vendor=d.manufacturer,
        )
        for d in devices
    ]

    # Get links: those between two of the nodes. One with an end that is deleted, or that
    # this caller or the site filter leaves out, was counted and could not be drawn (E1106).
    links_result = await session.execute(
        select(TopologyLink).where(
            TopologyLink.source_device_id.in_(device_ids),
            TopologyLink.target_device_id.in_(device_ids),
        )
    )
    topo_links = links_result.scalars().all()
    links = [
        TopologyLinkOut(
            source=str(l.source_device_id),
            target=str(l.target_device_id),
            source_port=l.source_port,
            target_port=l.target_port,
            speed=l.speed,
            status=l.status,
        )
        for l in topo_links
    ]

    return NetworkTopologyOut(nodes=nodes, links=links)


# =====================================================================
# Network Summary
# =====================================================================


@router.get("/summary", response_model=NetworkSummaryOut)
async def get_network_summary(
    site_id: str | None = Query(None),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    # Device counts
    device_q = select(Device).where(
        Device.deleted_at.is_(None),
        tenant_filter(Device, _user),
    )
    if site_id:
        device_q = device_q.where(Device.site_id == site_id)
    device_result = await session.execute(device_q)
    all_devices = device_result.scalars().all()

    by_type: dict[str, int] = {}
    online = 0
    offline = 0
    for d in all_devices:
        by_type[d.device_type] = by_type.get(d.device_type, 0) + 1
        if d.status == DeviceStatus.ONLINE:
            online += 1
        elif d.status == DeviceStatus.OFFLINE:
            offline += 1

    # Client counts, of the same devices as counted above (E385)
    org_devices = select(Device.id).where(
        Device.deleted_at.is_(None),
        tenant_filter(Device, _user),
    )
    if site_id:
        org_devices = org_devices.where(Device.site_id == site_id)
    client_q = select(DeviceClient).where(DeviceClient.device_id.in_(org_devices.scalar_subquery()))
    client_result = await session.execute(client_q)
    clients = client_result.scalars().all()
    online_clients = sum(1 for c in clients if c.is_online)
    wired = sum(1 for c in clients if not c.ssid)
    wireless = sum(1 for c in clients if c.ssid)
    blocked = sum(1 for c in clients if (c.client_metadata or {}).get("blocked"))

    # VLAN count
    vlan_q = (
        select(func.count())
        .select_from(Network)
        .where(
            Network.deleted_at.is_(None),
            of_live_controller(Network.controller_id),
            tenant_filter(Network, _user),
        )
    )
    if site_id:
        vlan_q = vlan_q.where(Network.site_id == site_id)
    total_vlans = (await session.execute(vlan_q)).scalar() or 0

    # WiFi count
    wifi_q = (
        select(func.count())
        .select_from(WifiNetwork)
        .where(
            WifiNetwork.deleted_at.is_(None),
            of_live_controller(WifiNetwork.controller_id),
            tenant_filter(WifiNetwork, _user),
        )
    )
    if site_id:
        wifi_q = wifi_q.where(WifiNetwork.site_id == site_id)
    total_wifi = (await session.execute(wifi_q)).scalar() or 0

    return NetworkSummaryOut(
        devices=DeviceSummary(
            total=len(all_devices),
            online=online,
            offline=offline,
            by_type=by_type,
        ),
        clients=ClientSummary(
            total=len(clients),
            online=online_clients,
            wired=wired,
            wireless=wireless,
            blocked=blocked,
        ),
        total_vlans=total_vlans,
        total_wifi_networks=total_wifi,
    )
