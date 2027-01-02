# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Switch Management API
====================================

Full switch control: port listing, port configuration, PoE, STP,
speed/duplex, LAG groups, port profiles, and bulk operations.

Frontend expects these routes under ``/switches/``.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from collections import Counter
from collections.abc import Sequence
from datetime import UTC
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    field_validator,
    model_validator,
)
from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.adapters.base import OUTCOME_UNKNOWN, UNSETTLED_RESULT_CODES, AdapterResult
from app.adapters.exceptions import AdapterError, AdapterOutcomeUnknownError
from app.api.v1.endpoints.unifi_deps import session_at_turn
from app.core.adapter_result import (
    adapter_read_data,
    controller_error,
    controller_unread,
    raise_for_adapter_result,
)
from app.core.dependencies import (
    CurrentUser,
    require_permissions,
)
from app.core.query import MAX_PAGE
from app.core.required_fields import refuse_null
from app.core.security_utils import escape_like
from app.core.site_access import assert_can_access_site, site_scope_filter
from app.core.tenancy import tenant_filter
from app.core.url_secrets import reply_text
from app.db import get_session
from app.models.core import Site
from app.models.devices import (
    Device,
    DeviceClient,
    DevicePort,
    DeviceType,
    PortStatus,
)
from app.modules.network.models import LinkAggregationGroup, Network, PortProfile
from app.services.adapter_factory import (
    AdapterNotFoundError,
    build_adapter_for_controller,
    get_adapter_class,
)
from app.services.controller_records import of_live_controller
from app.services.controller_sync import APPLIED_PROFILE, client_mac_key
from app.services.device_metadata import firmware_update_known
from app.services.device_writes import (
    adapter_implements,
    device_action,
    limit_page_writes,
    mark_port_uncertain,
    refuse_without_port_writes,
    why_ports_failed,
    within,
    write_device_config,
    write_switch_ports,
)
from app.services.poe_metadata import (
    is_poe_port,
    poe_power_used,
    poe_value,
    refuse_unwritable_poe,
)

logger = logging.getLogger(__name__)
router = APIRouter()


# =====================================================================
# Pydantic schemas
# =====================================================================


class SwitchSummaryOut(BaseModel):
    id: str
    name: str
    model: str | None = None
    model_version: str | None = None
    vendor: str | None = None
    serial_number: str | None = None
    mac_address: str | None = None
    ip_address: str | None = None
    ipv6_address: str | None = None
    controller_connection_ip: str | None = None
    site_id: str | None = None
    site_name: str | None = None
    total_ports: int = 0
    poe_ports: int = 0
    sfp_ports: int = 0
    status: str = "unknown"
    #: These, and the PoE watts below, are None when the switch did not say. They were
    #: shown as 0 (E1521).
    uptime: int | None = None
    cpu_usage: float | None = None
    memory_usage: float | None = None
    temperature: float | None = None
    fan_status: str | None = None
    ports_up: int = 0
    ports_down: int = 0
    ports_disabled: int = 0
    poe_budget: float | None = None
    poe_used: float | None = None
    firmware_version: str | None = None
    hardware_version: str | None = None
    update_available: bool = False
    vlans_configured: int = 0
    connected_clients: int = 0


class AdapterActionResponse(BaseModel):
    """Shared response shape for adapter passthrough action endpoints.

    Used by every action that fires a write at the controller and
    returns a small ack-shaped dict (toggle port, PoE control, port
    profile apply, LAG CRUD, etc.). The shape mirrors the
    ``AdapterResult`` dataclass returned by the adapter layer:

    - ``success``: True when the adapter accepted the write
    - ``message``: human-readable description (e.g. ``"PoE enabled"``)
    - ``data``: free-form passthrough from the adapter for the
      specific operation (keys vary by vendor and operation)
    - ``error``: present only when ``success=False`` — vendor error text

    This is INTENTIONALLY a thin envelope. We don't try to lock down
    the vendor-specific ``data`` keys here because each adapter
    returns different fields per operation, and forcing a schema
    would force every vendor to a lowest-common-denominator dict.
    The envelope gives the OpenAPI generator (and TypeScript
    consumers) something to bind against while keeping the
    per-vendor flexibility we need.
    """

    success: bool = True
    message: str | None = None
    data: dict[str, Any] | None = None
    error: str | None = None


class VlanConfig(BaseModel):
    """Per-port VLAN settings as the port dialog shows them.

    ``voice_vlan`` and ``guest_vlan`` used to live here. Both were collected by
    the dialog, accepted here, echoed back in the response -- and never added
    to the config pushed to the controller. Omada models voice VLAN as
    ``voiceNetworkEnable`` plus a network reference rather than a bare id, and
    no write mapping for either has been validated against real hardware, so
    they are not offered rather than accepted and dropped. Port PROFILES keep
    their own voice_vlan field, which ``apply_profile`` writes as a network.
    """

    mode: str = "access"
    #: Null when the last sync did not learn it: VLAN 1 is a VLAN like another (E639).
    #: Without the range of ``VlanChangeIn``: one port with another number (4095 is every
    #: VLAN on some switches) took the whole list away (E1081).
    native_vlan: int | None = None
    tagged_vlans: list[int] = Field(default_factory=list)
    #: "all" for a port that carries every VLAN of the controller tagged, "none", "list"
    #: for those of ``tagged_vlans``; null when that is not known.
    tagged_mode: Literal["all", "none", "list"] | None = None


#: The tagged VLANs of a write: "all" is every VLAN of the controller.
_Tagged = list[int] | Literal["all"]


class VlanChangeIn(BaseModel):
    """The VLANs a request gives a port. Only the fields it carries are written."""

    mode: str = "access"
    native_vlan: int = Field(default=1, ge=1, le=4094)
    tagged_vlans: _Tagged = Field(default_factory=list)


class PoeConfigOut(BaseModel):
    """A port's PoE settings as the switch has them; ``PoeConfig`` has the limits of a write."""

    enabled: bool = False
    mode: Literal["auto", "manual", "fixed"] = "auto"
    power_limit: float | None = None


class PoeConfig(PoeConfigOut):
    """PoE settings for one port.

    ``priority`` used to live here. The dialog collected it, this schema
    accepted it, and no code ever put it in the config dict -- there is no
    validated controller key for per-port PoE priority. Removed from both
    rather than kept as a control that does nothing.
    """

    power_limit: float | None = Field(default=None, ge=0.0, le=95.0)


class StpConfig(BaseModel):
    enabled: bool = True
    mode: Literal["rstp", "stp", "mstp"] = "rstp"
    guard: str | None = None
    bpdu_filter: bool = False
    bpdu_guard: bool = False


class StpConfigOut(BaseModel):
    """A port's spanning tree as it was read; null for what the read did not say (E643)."""

    enabled: bool = True
    mode: Literal["rstp", "stp", "mstp"] | None = None
    guard: str | None = None
    bpdu_filter: bool | None = None
    bpdu_guard: bool | None = None


class SecurityConfigOut(BaseModel):
    #: Master toggle. False means "FreeSDN is not managing port security here",
    #: NOT "actively disable whatever the switch has". The two are very
    #: different on a port someone configured by hand.
    enabled: bool = False
    mac_limit: int | None = None
    violation_action: Literal["restrict", "shutdown", "drop"] = "restrict"
    #: OPTIONAL on purpose. This was ``bool = False``, and the port dialog has
    #: no 802.1X control at all, so every save arrived with the DEFAULT and the
    #: endpoint pushed ``dot1x=0`` off the back of it. None means "the caller
    #: said nothing about 802.1X", which is what the UI actually means.
    dot1x_enabled: bool | None = None
    dot1x_mode: Literal["auto", "force_auth", "force_unauth", "disable"] = "auto"


class SecurityConfig(SecurityConfigOut):
    mac_limit: int | None = Field(default=None, ge=1, le=4092)


class PortStatusOut(BaseModel):
    link_status: str = "down"
    link_speed: int | None = None
    link_duplex: str | None = None
    tx_bytes: int = 0
    rx_bytes: int = 0
    tx_packets: int = 0
    rx_packets: int = 0
    tx_errors: int = 0
    rx_errors: int = 0
    tx_utilization: float = 0.0
    rx_utilization: float = 0.0
    poe_status: str | None = None
    poe_power_draw: float | None = None
    poe_class: int | None = None
    stp_state: str | None = None
    stp_role: str | None = None
    neighbor_device: str | None = None
    neighbor_port: str | None = None
    neighbor_ip: str | None = None
    sfp_vendor: str | None = None
    sfp_part_number: str | None = None
    sfp_serial: str | None = None
    sfp_type: str | None = None
    sfp_temperature: float | None = None
    sfp_tx_power: float | None = None
    sfp_rx_power: float | None = None
    sfp_wavelength: int | None = None


class SwitchPortOut(BaseModel):
    id: str
    device_id: str
    port_index: int
    port_type: str = "ethernet"
    name: str = ""
    description: str | None = None
    enabled: bool = True
    speed: str | None = None
    duplex: str | None = None
    auto_negotiation: bool = True
    #: These two are null when the switch's read did not say (E639, E643).
    mtu: int | None = None
    flow_control: bool | None = None
    vlan_config: VlanConfig | None = None
    poe_config: PoeConfigOut | None = None
    stp_config: StpConfigOut | None = None
    security_config: SecurityConfigOut | None = None
    status: PortStatusOut = Field(default_factory=PortStatusOut)
    last_status_change: str | None = None
    #: A write failed half way, so the switch can differ from this until the next sync.
    uncertain: bool = False


class SwitchPortProfileOut(BaseModel):
    id: str
    name: str
    description: str | None = None
    profile_type: str = "custom"
    site_id: str | None = None
    controller_id: str | None = None
    native_vlan: int | None = None
    tagged_vlans: list[int] | None = None
    #: As on a port: "all" has no list, and null is not known (E640).
    tagged_mode: Literal["all", "none", "list"] | None = None
    voice_vlan: int | None = None
    poe_enabled: bool | None = None
    stp_enabled: bool | None = None
    ports_using: int = 0
    created_at: str | None = None
    updated_at: str | None = None


class SwitchPortProfileCreate(BaseModel):
    """Create body for a DB-backed switch port profile."""

    name: str = Field(..., min_length=1, max_length=255)
    description: str | None = Field(None, max_length=2000)
    profile_type: str = Field("custom", max_length=50)
    site_id: str | None = None
    controller_id: str | None = None
    native_vlan: int | None = Field(None, ge=1, le=4094)
    tagged_vlans: list[int] | None = None
    voice_vlan: int | None = Field(None, ge=1, le=4094)
    poe_enabled: bool | None = None
    stp_enabled: bool | None = None

    @field_validator("tagged_vlans")
    @classmethod
    def _validate_tagged(cls, v: list[int] | None) -> list[int] | None:
        if v is None:
            return v
        for vid in v:
            if vid < 1 or vid > 4094:
                raise ValueError("tagged_vlans entries must be 1-4094")
        return v


class SwitchPortProfileUpdate(BaseModel):
    """Partial update body for a switch port profile."""

    name: str | None = Field(None, min_length=1, max_length=255)
    description: str | None = Field(None, max_length=2000)
    profile_type: str | None = Field(None, max_length=50)
    site_id: str | None = None
    controller_id: str | None = None
    native_vlan: int | None = Field(None, ge=1, le=4094)
    tagged_vlans: list[int] | None = None
    voice_vlan: int | None = Field(None, ge=1, le=4094)
    poe_enabled: bool | None = None
    stp_enabled: bool | None = None

    @field_validator("tagged_vlans")
    @classmethod
    def _validate_tagged(cls, v: list[int] | None) -> list[int] | None:
        if v is None:
            return v
        for vid in v:
            if vid < 1 or vid > 4094:
                raise ValueError("tagged_vlans entries must be 1-4094")
        return v


class SwitchLAGOut(BaseModel):
    id: str
    device_id: str
    name: str
    lag_id: int
    mode: str = "lacp"
    member_ports: list[int] = Field(default_factory=list)
    lacp_mode: str = "active"
    lacp_timeout: str = "long"
    status: str = "up"
    active_ports: int = 0
    aggregate_speed: int = 0


class LAGCreateIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    mode: str = Field(default="lacp", pattern=r"^(lacp|static)$")
    # (sibling): cap the member list for input hygiene/parity.
    member_ports: list[int] = Field(..., min_length=1, max_length=500)
    lacp_mode: str = Field(default="active", pattern=r"^(active|passive)$")
    lacp_timeout: str = Field(default="long", pattern=r"^(long|short)$")


class LAGUpdateIn(BaseModel):
    name: str | None = Field(default=None, max_length=64)
    mode: str | None = Field(default=None, pattern=r"^(lacp|static)$")
    member_ports: list[int] | None = Field(default=None, max_length=500)
    lacp_mode: str | None = Field(default=None, pattern=r"^(active|passive)$")
    lacp_timeout: str | None = Field(default=None, pattern=r"^(long|short)$")


def _named_fields_are_there(names: list[Any] | None, sent: set[str]) -> None:
    """A field that is named as changed and not sent would be answered as written."""
    if missing := [name for name in names or () if name not in sent]:
        raise ValueError(f"changed_fields names {', '.join(missing)}, which was not sent")


class VlanPortAssignment(BaseModel):
    port_index: int = Field(..., ge=0, le=127)
    native_vlan: int | None = Field(default=None, ge=1, le=4094)
    tagged_vlans: _Tagged = Field(default_factory=list)
    #: Which of the two the caller changed: exactly these are written. A row without it is
    #: of a page from before the upgrade, and refused.
    changed_fields: list[Literal["native_vlan", "tagged_vlans"]] | None = Field(
        default=None, max_length=2
    )

    @model_validator(mode="after")
    def _names(self) -> VlanPortAssignment:
        _named_fields_are_there(self.changed_fields, self.model_fields_set)
        return self


class BulkVlanAssignmentIn(BaseModel):
    # (sibling): this list fans out one live controller PATCH per
    # assignment (see bulk_assign_vlans), so bound it like the cli-profile batch.
    assignments: list[VlanPortAssignment] = Field(..., min_length=1, max_length=500)


_PortField = Literal[
    "name",
    "enabled",
    "speed",
    "duplex",
    "mtu",
    "flow_control",
    "vlan_config",
    "poe_config",
    "stp_config",
    "security_config",
    "loopback_detection",
    "port_isolation",
    "rate_limit",
    "storm_control",
]


class BandwidthControlIn(BaseModel):
    """Per-port bandwidth/rate limiting."""

    bandwidth_ctrl_type: int = Field(0, description="0=off, 1=rate_limit")
    ingress_rate: int | None = Field(None, description="Ingress limit in kbps, 0 for none")
    egress_rate: int | None = Field(None, description="Egress limit in kbps, 0 for none")
    confirm_switch_off: bool = Field(False, description="Needed with type 0, else 409")


class StormControlIn(BaseModel):
    """Per-port storm control thresholds."""

    broadcast_enabled: bool = False
    broadcast_rate: int | None = Field(None, description="Broadcast rate threshold (pps)")
    multicast_enabled: bool = False
    multicast_rate: int | None = Field(None, description="Multicast rate threshold (pps)")
    unknown_unicast_enabled: bool = False
    unknown_unicast_rate: int | None = Field(
        None, description="Unknown unicast rate threshold (pps)"
    )
    confirm_switch_off: bool = Field(False, description="Needed with all three off, else 409")


class PortUpdateIn(BaseModel):
    name: str | None = None
    enabled: bool | None = None
    speed: str | None = None
    duplex: str | None = None
    mtu: int | None = Field(default=None, ge=576, le=9216)
    flow_control: bool | None = None
    vlan_config: VlanChangeIn | None = None
    poe_config: PoeConfig | None = None
    stp_config: StpConfig | None = None
    security_config: SecurityConfig | None = None
    #: A switch does not take spanning tree beside loopback detection: one goes off in the
    #: request that puts the other on.
    loopback_detection: bool | None = None
    port_isolation: bool | None = None
    #: These two are in no answer: a switch-off says that it is meant (``confirm_switch_off``).
    rate_limit: BandwidthControlIn | None = None
    storm_control: StormControlIn | None = None
    #: The fields of this body that the caller changed: exactly these are written. Without
    #: it, those the body carries are, unless it is a whole form (``_WHOLE_FORM``).
    changed_fields: list[_PortField] | None = Field(default=None, max_length=14)

    @field_validator(
        "vlan_config", "poe_config", "stp_config", "rate_limit", "storm_control", mode="before"
    )
    @classmethod
    def _unknown_is_unchanged(cls, sent: Any) -> Any:
        """A page can send back the null it was shown for a value that is not known: like
        a value it does not send, that changes nothing (E639)."""
        if isinstance(sent, dict):
            return {name: value for name, value in sent.items() if value is not None}
        return sent

    @model_validator(mode="after")
    def _names(self) -> PortUpdateIn:
        sent = {name for name in self.model_fields_set if getattr(self, name) is not None}
        _named_fields_are_there(self.changed_fields, sent)
        return self


#: What every port dialog up to 27.01.0-beta.2 sent with each save, touched or not.
_WHOLE_FORM = frozenset({"enabled", "vlan_config", "poe_config", "stp_config"})
#: The answer to such a request. Its values are as old as the browser tab: a new name
#: switched a port on again that was shut on purpose.
_OLD_PAGE = "This page was loaded before the update. Reload it and try again."


class BulkPortUpdateIn(BaseModel):
    port_ids: list[str] = Field(min_length=1, max_length=500)
    updates: PortUpdateIn


class ApplyProfileIn(BaseModel):
    profile_id: str
    port_ids: list[str]
    #: Needed for a profile that switches PoE or spanning tree off.
    confirm_switch_off: bool = False
    #: Written with the profile. Off, it lets a profile with spanning tree on a port that
    #: has loopback detection: a switch does not take both.
    loopback_detection: bool | None = None


class ToggleIn(BaseModel):
    enabled: bool


class PortToggleIn(ToggleIn):
    """Explicit apply intent for the synchronous, staged port-state API."""

    force: StrictBool = False


class PortBounceIn(BaseModel):
    """The same intent for a port that is switched off and on again."""

    model_config = ConfigDict(extra="forbid")

    force: StrictBool = False


# =====================================================================
# Helpers
# =====================================================================


def _org_id(user: CurrentUser) -> UUID:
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


def _tagged_mode(port: DevicePort) -> Literal["all", "none", "list"] | None:
    """What a port tags in FreeSDN's record: "all" VLANs of the controller, "none", or
    those on its "list"; None when the last sync did not learn it."""
    mode = (port.port_metadata or {}).get("tagged_mode")
    return mode if mode in ("all", "none", "list") else None


async def _online_clients(session: AsyncSession, device_ids: list[UUID]) -> dict[UUID, int]:
    """The clients online on each switch, not every one it ever had (E1183). A switch with
    no client record is not in the answer: only there the number its controller reports
    stands in."""
    counts = await session.execute(
        select(
            DeviceClient.device_id,
            func.count(DeviceClient.id).filter(DeviceClient.is_online.is_(True)),
        )
        .where(DeviceClient.device_id.in_(device_ids))
        .group_by(DeviceClient.device_id)
    )
    return dict(counts.tuples().all())


async def _listed_ports(session: AsyncSession, device_ids: list[UUID]) -> dict[UUID, list[Any]]:
    """What the switch list counts of the ports of each switch. Whole ports took a second for
    200 switches, most of it for JSON that the list does not show (E1896)."""
    rows = await session.execute(
        select(
            DevicePort.device_id,
            DevicePort.port_type,
            DevicePort.status,
            DevicePort.vlan_id,
            DevicePort.is_poe_enabled,
            DevicePort.poe_power_watts,
            DevicePort.port_metadata,
        ).where(DevicePort.device_id.in_(device_ids))
    )
    ports: dict[UUID, list[Any]] = {}
    for port in rows:
        ports.setdefault(port.device_id, []).append(port)
    return ports


def _reported_clients(meta: dict[str, Any]) -> int:
    """The controller's own count from the last sync: normalized, or as Omada names it."""
    return meta.get("client_count") or meta.get("clientNum") or 0


def _recorded_vlans(port: DevicePort) -> tuple[int | None, list[int], str]:
    """A port's native VLAN (None: not known), tagged VLANs and mode in FreeSDN's record."""
    meta = port.port_metadata or {}
    native = port.vlan_id or meta.get("pvid") or meta.get("native_vlan")
    tagged = meta.get("tagged_vlans") or meta.get("taggedVlans") or []
    tagged = tagged if isinstance(tagged, list) else []
    # What the port tags says it, when it is known: not the name of its profile (a profile
    # "All" can be on a port that has VLANs of its own).
    match _tagged_mode(port):
        case "all":
            mode = "trunk"
        case "none":
            mode = "access"
        case "list":
            mode = "trunk" if tagged or meta.get("tagged_network_ids") else "access"
        case _:
            mode = meta.get("vlan_mode") or ("trunk" if tagged else "access")
    return native, tagged, mode


def _port_to_out(port: DevicePort) -> SwitchPortOut:
    """Convert a DevicePort ORM record to the SwitchPortOut shape."""
    meta = port.port_metadata or {}

    # No VLAN config when the switch's read said nothing about it (E469).
    vlan_config = None
    native, tagged, vlan_mode = _recorded_vlans(port)
    if native or tagged or vlan_mode == "trunk":
        vlan_config = VlanConfig(
            mode=vlan_mode,
            native_vlan=native or None,
            tagged_vlans=tagged,
            tagged_mode=_tagged_mode(port),
            voice_vlan=meta.get("voice_vlan_id") or meta.get("voiceVlan"),
        )

    # PoE config
    poe_config = None
    if is_poe_port(port):
        mode = poe_value(meta, "mode")
        poe_config = PoeConfigOut(
            enabled=port.is_poe_enabled,
            # The PoE page stored other words here ("poe+"), and one such port made the
            # whole list a 500 (E460).
            mode=mode if mode in ("auto", "manual", "fixed") else "auto",
            power_limit=poe_value(meta, "power_limit"),
            priority=meta.get("poePriority", 0),
        )

    # STP config
    stp_config = None
    if meta.get("stp_enabled") is not None or meta.get("stpEnabled") is not None:
        stp_config = StpConfigOut(
            enabled=meta.get("stp_enabled")
            if meta.get("stp_enabled") is not None
            else meta.get("stpEnabled", True),
            mode=meta.get("stpMode"),
            guard=meta.get("stpGuard"),
            bpdu_filter=meta.get("bpduFilter"),
            bpdu_guard=meta.get("bpduGuard"),
        )

    flow_control = meta.get("flow_control_enabled")
    if flow_control is None:
        flow_control = meta.get("flowControl")

    return SwitchPortOut(
        id=str(port.id),
        device_id=str(port.device_id),
        port_index=port.port_number,
        port_type=port.port_type or "ethernet",
        name=port.name or f"Port {port.port_number}",
        description=meta.get("description"),
        enabled=port.is_enabled,
        speed=f"{port.speed_mbps}Mbps"
        if port.speed_mbps
        else str(meta.get("speed", "auto"))
        if meta.get("speed") is not None
        else None,
        duplex=str(port.duplex) if port.duplex else None,
        auto_negotiation=meta.get("autoNegotiation", True),
        mtu=meta.get("mtu"),
        flow_control=flow_control,
        vlan_config=vlan_config,
        poe_config=poe_config,
        stp_config=stp_config,
        status=PortStatusOut(
            link_status="up" if port.status == PortStatus.UP else "down",
            link_speed=port.speed_mbps,
            link_duplex=port.duplex,
            tx_bytes=port.tx_bytes or 0,
            rx_bytes=port.rx_bytes or 0,
            tx_packets=port.tx_packets or 0,
            rx_packets=port.rx_packets or 0,
            tx_errors=meta.get("txErrors", 0),
            rx_errors=meta.get("rxErrors", 0),
            poe_status="delivering"
            if port.is_poe_enabled and (port.poe_power_watts or meta.get("poe_power"))
            else ("enabled" if port.is_poe_enabled else None),
            poe_power_draw=port.poe_power_watts or meta.get("poe_power"),
            poe_class=port.poe_class,
            stp_state=meta.get("stpState"),
            stp_role=meta.get("stpRole"),
            neighbor_device=meta.get("lldpNeighborDevice") or port.connected_mac,
            neighbor_port=meta.get("lldpNeighborPort"),
            neighbor_ip=meta.get("lldpNeighborIp"),
            sfp_vendor=meta.get("sfp_vendor") or meta.get("sfpVendor"),
            sfp_part_number=meta.get("sfp_part_number") or meta.get("sfpPartNumber"),
            sfp_serial=meta.get("sfp_serial") or meta.get("sfpSerialNumber"),
            sfp_type=meta.get("sfp_type") or meta.get("sfpType"),
            sfp_temperature=meta.get("sfp_temperature") or meta.get("sfpTemperature"),
            sfp_tx_power=meta.get("sfp_tx_power") or meta.get("sfpTxPower"),
            sfp_rx_power=meta.get("sfp_rx_power") or meta.get("sfpRxPower"),
            sfp_wavelength=meta.get("sfp_wavelength") or meta.get("sfpWavelength"),
        ),
        uncertain=bool(meta.get("uncertain")),
    )


# Upper bound on free-form passthrough config dicts forwarded verbatim to a
# live controller (STP/ACL/IGMP/QoS/DHCP-snooping/PoE-schedule/port-
# profile). These bodies are intentionally unschematized so each vendor adapter
# keeps its own keys, but an *unbounded* dict is a DoS vector (the whole body is
# relayed to the device). The caps below are generous — orders of magnitude
# above any real vendor config — so every legitimate operator request passes,
# while a pathologically large/deep payload is rejected with 422 instead of
# being streamed at the controller.
_MAX_CONFIG_KEYS = 200
_MAX_CONFIG_DEPTH = 8


def _validate_passthrough_config(config: Any, _depth: int = 0) -> dict[str, Any]:
    """Bound a free-form adapter config body before relaying it to a device.

    Caps total key count and nesting depth (recursively). Returns the dict
    unchanged when within bounds; raises ``HTTPException(422)`` otherwise.
    Does not constrain *which* keys/values are allowed — that stays per-vendor.
    """
    if _depth > _MAX_CONFIG_DEPTH:
        raise HTTPException(422, detail="Config payload nested too deeply")
    if not isinstance(config, dict):
        # Adapter passthrough bodies are objects; reject non-dict roots early.
        if _depth == 0:
            raise HTTPException(422, detail="Config payload must be an object")
        return config  # nested non-dict leaf — nothing to bound
    if len(config) > _MAX_CONFIG_KEYS:
        raise HTTPException(422, detail="Config payload has too many keys")
    for value in config.values():
        if isinstance(value, dict):
            _validate_passthrough_config(value, _depth + 1)
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    _validate_passthrough_config(item, _depth + 1)
    return config


def _mac_key(value: Any) -> str:
    """A MAC address without separators or case, to compare two spellings of one."""
    return re.sub(r"[^0-9A-F]", "", str(value or "").upper())


#: How many rows of the site's log are read to find those of one switch: the most that a
#: request could ask for before.
_LOG_ROWS = 500


#: A MAC address in a text, with any of the usual separators.
_A_MAC = re.compile(
    r"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b|\b(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\b"
)


def _of_this_switch(rows: list[dict[str, Any]], device: Device, limit: int) -> list[dict[str, Any]]:
    """The rows of a controller's log that name this switch, and no others: an empty list is
    an answer. The controller spells a MAC its own way (Omada with dashes), so none matched,
    and then the log of the whole site was shown as this switch's (E855). A row without a
    device of its own counts when its text names the switch's MAC."""
    own = _mac_key(device.mac_address)
    if not own:
        return []

    def names_it(row: dict[str, Any]) -> bool:
        if row.get("device_mac"):
            return _mac_key(row["device_mac"]) == own
        return any(_mac_key(mac) == own for mac in _A_MAC.findall(str(row.get("message") or "")))

    return [row for row in rows if names_it(row)][:limit]


async def _has_several_sites(session: AsyncSession, device: Device) -> bool:
    """Whether FreeSDN knows of more than one site on the switch's controller: from what it
    read of it, or from the controller's site mapping."""
    known = set(device.controller.site_mappings or {}) if device.controller else set()
    for model, meta in ((Device, Device.device_metadata), (Network, Network.network_metadata)):
        site = meta["_omada_site_id"].astext
        rows = await session.execute(
            select(site)
            .where(
                model.controller_id == device.controller_id,
                model.deleted_at.is_(None),
                site.is_not(None),
            )
            .distinct()
        )
        known |= set(rows.scalars())
    return len(known) > 1


async def _network_ids(session: AsyncSession, device: Device, vlans: set[int]) -> dict[int, str]:
    """The controller's network id for each VLAN number in ``vlans``.

    A switch port names its networks by that id, not by the VLAN number (E378). A
    VLAN the controller is not known to have, or has twice, is refused here, before
    anything is sent.

    Looked up by the controller, as the VLAN matrix is: a site mapping can put the
    switch in another FreeSDN site than the networks. Of a controller with several
    sites of its own, a network read from another one is not this switch's, and one without
    the site it was read from (kept since 27.01) can be another's; of two that are left,
    the one in the switch's FreeSDN site is.
    """
    if not vlans:
        return {}
    rows = await session.execute(
        select(
            Network.vlan_id, Network.external_id, Network.site_id, Network.network_metadata
        ).where(
            Network.controller_id == device.controller_id,
            Network.vlan_id.in_(vlans),
            Network.external_id.is_not(None),
            Network.deleted_at.is_(None),
        )
    )
    vendor_site = (device.device_metadata or {}).get("_omada_site_id")
    here: dict[int, set[str]] = {}
    elsewhere: dict[int, set[str]] = {}
    several: bool | None = None
    for vlan_id, external_id, site_id, meta in rows.all():
        read_from = (meta or {}).get("_omada_site_id")
        if vendor_site and read_from and read_from != vendor_site:
            continue
        if not read_from:
            if several is None:
                several = await _has_several_sites(session, device)
            if several:
                continue
        side = here if site_id in (None, device.site_id) else elsewhere
        side.setdefault(vlan_id, set()).add(external_id)
    found = {**elsewhere, **here}
    missing = sorted(vlans - found.keys())
    if missing:
        raise HTTPException(
            422,
            detail=(
                f"The controller has no network for VLAN {', '.join(map(str, missing))}. "
                "Create it there or run a sync first. Nothing was sent."
            ),
        )
    twice = sorted(vlan for vlan, ids in found.items() if len(ids) > 1)
    if twice:
        raise HTTPException(
            409,
            detail=(
                f"The controller has several networks for VLAN {', '.join(map(str, twice))}, "
                "so FreeSDN cannot tell which one to use. Nothing was sent."
            ),
        )
    return {vlan: ids.pop() for vlan, ids in found.items()}


def _numbers(native_vlan: int | None, tagged_vlans: _Tagged | None) -> set[int]:
    """The VLANs of a write whose network ids it needs."""
    tagged = tagged_vlans if isinstance(tagged_vlans, list) else []
    return {*tagged, *(() if native_vlan is None else (native_vlan,))}


def _port_vlans(
    ids: dict[int, str], native_vlan: int | None, tagged_vlans: _Tagged | None
) -> dict[str, Any]:
    """A port's VLANs as ``change_switch_port`` takes them; None leaves a setting alone."""
    change: dict[str, Any] = {}
    if native_vlan is not None:
        change["native_network_id"] = ids[native_vlan]
    if isinstance(tagged_vlans, list):
        change["tagged_network_ids"] = [ids[vlan] for vlan in tagged_vlans]
    elif tagged_vlans is not None:
        change["tagged_network_ids"] = tagged_vlans
    return change


#: Omada's numbers for a port's 802.1X. "Force authorized" is 802.1X off, a port open to
#: all. 0, which went out for "off", is a port nobody gets through.
_DOT1X = {"force_unauth": 0, "force_auth": 1, "disable": 1, "auto": 2}
#: Omada's numbers for a port's duplex, and for its speed by Mbit/s.
_DUPLEX = {"auto": 0, "half": 1, "full": 2}
_LINK_SPEEDS = {
    10: 1,
    100: 2,
    1000: 3,
    2500: 4,
    10000: 5,
    5000: 6,
    25000: 7,
    100000: 8,
    40000: 9,
}


def _link_speed(speed: str) -> int:
    """Omada's number for a speed written as the pages show it ("1000Mbps") or as "1G"."""
    text = speed.strip().lower()
    if text == "auto":
        return 0
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*([mg]?)(?:bps)?", text)
    mbps = float(match[1]) * (1000 if match[2] == "g" else 1) if match else 0
    if mbps not in _LINK_SPEEDS:
        raise HTTPException(
            422,
            detail=(
                "A port's speed can be auto, 10M, 100M, 1G, 2.5G, 5G, 10G, 25G, 40G or 100G. "
                "Nothing was sent."
            ),
        )
    return _LINK_SPEEDS[mbps]


def _refuse_unwritable_settings(port: DevicePort, data: PortUpdateIn) -> None:
    """501 when a request changes a port setting that no write exists for.

    An Omada port has no such field: the controller dropped them and answered "Success",
    and they were shown as saved (E571). Some are parts of an object with a setting that
    can be written, so there what the dialog starts with, or was shown, is not a change.
    """
    shown = _port_to_out(port)
    stp, shown_stp = data.stp_config or StpConfig(), shown.stp_config or StpConfig()
    security = data.security_config or SecurityConfig()
    asked = {
        "MTU": data.mtu is not None,
        "spanning tree mode": stp.mode not in ("rstp", shown_stp.mode),
        "spanning tree guard": stp.guard not in (None, shown_stp.guard),
        "BPDU filter": stp.bpdu_filter not in (False, shown_stp.bpdu_filter),
        "BPDU guard": stp.bpdu_guard not in (False, shown_stp.bpdu_guard),
        "MAC limit": security.enabled and security.mac_limit is not None,
        "violation action": security.enabled and security.violation_action != "restrict",
    }
    if names := [name for name, changed in asked.items() if changed]:
        raise HTTPException(
            501,
            detail=(
                f"FreeSDN cannot write the {' or '.join(names)} of a switch port. "
                "Nothing was sent. Set it on the controller."
            ),
        )


def _port_change(port: DevicePort, data: PortUpdateIn) -> dict[str, Any]:
    """What a request changes of a port, its VLANs and limits aside, as ``change_switch_port``
    takes it.

    A setting the request does not carry is never written (E376): the defaults of the
    models are not what the port has, so each one looks at what was sent.
    """
    _refuse_unwritable_settings(port, data)
    change: dict[str, Any] = {}
    if data.name is not None:
        change["name"] = data.name
    if data.enabled is not None:
        change["enabled"] = data.enabled
    if data.speed is not None:
        change["link_speed"] = _link_speed(data.speed)
    if data.duplex is not None:
        if data.duplex not in _DUPLEX:
            raise HTTPException(
                422, detail="A port's duplex can be auto, half or full. Nothing was sent."
            )
        change["duplex"] = _DUPLEX[data.duplex]
    if data.flow_control is not None:
        change["flow_control"] = data.flow_control
    if data.poe_config is not None:
        refuse_unwritable_poe(
            port, mode=data.poe_config.mode, power_limit=data.poe_config.power_limit
        )
        # A whole form has "off" for a port without PoE too, which has no such setting. One
        # that names the field means it, also where FreeSDN does not know the port's PoE.
        if "enabled" in data.poe_config.model_fields_set and (
            data.poe_config.enabled
            or is_poe_port(port)
            or "poe_config" in (data.changed_fields or ())
        ):
            change["poe_enabled"] = data.poe_config.enabled
    if data.stp_config is not None and "enabled" in data.stp_config.model_fields_set:
        change["spanning_tree"] = data.stp_config.enabled
    if data.loopback_detection is not None:
        change["loopback_detection"] = data.loopback_detection
    if data.port_isolation is not None:
        change["port_isolation"] = data.port_isolation
    # 802.1X is written only while the dialog's "Port Security" is on, and only when the
    # caller says something about it: the dialog has no control for it, and with a default
    # sent along, a new name for a port switched off what someone had set on the switch.
    security = data.security_config
    if security is not None and security.enabled and security.dot1x_enabled is not None:
        change["dot1x"] = _DOT1X[security.dot1x_mode if security.dot1x_enabled else "disable"]
    return change


def _refuse_unconfirmed_off(what: str) -> None:
    """409 for a request that switches ``what`` off without ``confirm_switch_off``.

    The port dialog sent it after every save up to 27.01.0-beta.2.
    """
    raise HTTPException(
        409,
        detail=(
            f"This would switch {what} off on the port, and does not say that this is meant. "
            "Nothing was sent. Reload the page, or send confirm_switch_off."
        ),
    )


def _bandwidth_config(data: BandwidthControlIn) -> dict[str, Any]:
    """A rate limit as the adapter's ``port_rate_limit`` takes it; empty when none is given."""
    # The type's default is "off": sent only when the caller gave it (E376).
    config: dict[str, Any] = {}
    if "bandwidth_ctrl_type" in data.model_fields_set:
        config["bandWidthCtrlType"] = data.bandwidth_ctrl_type
    if data.ingress_rate is not None or data.egress_rate is not None:
        config["bandCtrl"] = {}
        if data.ingress_rate is not None:
            config["bandCtrl"]["ingressRate"] = data.ingress_rate
        if data.egress_rate is not None:
            config["bandCtrl"]["egressRate"] = data.egress_rate
    if config.get("bandWidthCtrlType") == 0 and not data.confirm_switch_off:
        _refuse_unconfirmed_off("the rate limit")
    return config


def _storm_config(data: StormControlIn) -> dict[str, Any]:
    """Storm control as the adapter's ``port_storm_control`` takes it; empty when none is given."""
    # The switches default to "off": sent only when the caller gave them (E376).
    config: dict[str, Any] = {}
    if "broadcast_enabled" in data.model_fields_set:
        config["broadcastEnable"] = data.broadcast_enabled
    if "multicast_enabled" in data.model_fields_set:
        config["multicastEnable"] = data.multicast_enabled
    if "unknown_unicast_enabled" in data.model_fields_set:
        config["unknownUnicastEnable"] = data.unknown_unicast_enabled
    if data.broadcast_rate is not None:
        config["broadcastRate"] = data.broadcast_rate
    if data.multicast_rate is not None:
        config["multicastRate"] = data.multicast_rate
    if data.unknown_unicast_rate is not None:
        config["unknownUnicastRate"] = data.unknown_unicast_rate
    switches = ("broadcastEnable", "multicastEnable", "unknownUnicastEnable")
    if config and not any(config.get(key, True) for key in switches):
        if not data.confirm_switch_off:
            _refuse_unconfirmed_off("storm control")
    return config


def _port_limits(adapter: Any, data: PortUpdateIn) -> dict[str, Any]:
    """The limits of a port request as ``change_switch_port`` takes them, by the conversion
    of the routes that write one of them alone."""
    change: dict[str, Any] = {}
    if data.rate_limit is not None and (config := _bandwidth_config(data.rate_limit)):
        refuse_without_port_writes(adapter, "a rate limit", "port_rate_limit")
        limit = adapter.port_rate_limit(config)
        raise_for_adapter_result(limit)
        change |= limit.data
    if data.storm_control is not None and (config := _storm_config(data.storm_control)):
        refuse_without_port_writes(adapter, "storm control", "port_storm_control")
        storm = adapter.port_storm_control(config)
        raise_for_adapter_result(storm)
        change |= storm.data
    return change


def _refuse_short_list(port: DevicePort, tagged_vlans: _Tagged | None) -> None:
    """409 for a list of tagged VLANs on a port that can have others than FreeSDN knows.

    The list replaces what the port has. The pages make it from FreeSDN's record, and that
    has none of them for a port that allows all, fewer when an id could not be given its
    VLAN number, and says nothing when the last sync did not learn it: one VLAN more took
    every other one off a trunk (E378).
    """
    if not isinstance(tagged_vlans, list):
        return
    meta = port.port_metadata or {}
    mode, tagged = _tagged_mode(port), _recorded_vlans(port)[1]
    if mode == "none" or (
        mode == "list" and len(meta.get("tagged_network_ids") or tagged) == len(tagged)
    ):
        return
    if mode == "all":
        why = (
            f"Port {port.port_number} carries all VLANs tagged, and a list would take off every "
            "VLAN that is not on it. Nothing was sent for it. Give the port its list on the "
            "controller, then run a sync."
        )
    else:
        why = (
            f"FreeSDN does not know all tagged VLANs of port {port.port_number}, and this "
            "change would remove the others. Nothing was sent for it. Run a sync; if that "
            "does not help, change its tagged VLANs on the controller."
        )
    raise HTTPException(409, detail=why)


def _dialog_vlans(port: DevicePort, wanted: VlanChangeIn) -> tuple[int | None, _Tagged | None]:
    """The native and tagged VLANs a port request writes; None for one it does not carry.

    What it carries is sent, also when FreeSDN has it on record: after a write that failed
    half way the switch can have something else, and putting the old VLAN back was
    answered as done with nothing sent.
    """
    sent = wanted.model_fields_set
    native = wanted.native_vlan if "native_vlan" in sent else None
    tagged = wanted.tagged_vlans if "tagged_vlans" in sent else None
    if "mode" in sent:
        # The controller has no mode: an access port is one without tagged VLANs.
        trunk = _recorded_vlans(port)[2] == "trunk"
        if wanted.mode == "access":
            if trunk:
                return native, []  # asked for: all the trunk has is to go
            tagged = []
        elif tagged is None and not trunk:
            raise HTTPException(
                422,
                detail=(
                    f"Port {port.port_number} becomes a trunk by its tagged VLANs: a list of "
                    'them, or "all". Nothing was sent.'
                ),
            )
    _refuse_short_list(port, tagged)
    return native, tagged


def _matrix_change(
    port: DevicePort | None, wanted: VlanPortAssignment
) -> tuple[int | None, _Tagged | None]:
    """The native and tagged VLANs to write for one row of the matrix; 409 for none.

    A row with nothing to write got an empty change and counted as done (E378).
    """
    if port is None:
        raise HTTPException(
            409, detail=f"FreeSDN has no port {wanted.port_index} of this switch; run a sync first"
        )
    named = wanted.changed_fields or []
    if "native_vlan" in named and wanted.native_vlan is None:
        # The matrix sends this when the port's native VLAN is taken off, or made a tagged one.
        raise HTTPException(
            409,
            detail=(
                f"Port {port.port_number} keeps its native VLAN until it is given another "
                "one, so choose that instead. Nothing was sent for it."
            ),
        )
    if not named:
        raise HTTPException(
            409, detail=f"No VLAN was given for port {port.port_number}, so nothing was sent"
        )
    native = wanted.native_vlan if "native_vlan" in named else None
    tagged = wanted.tagged_vlans if "tagged_vlans" in named else None
    _refuse_short_list(port, tagged)
    return native, tagged


def _profile_tagged(profile: PortProfile) -> _Tagged | None:
    """The tagged VLANs a profile gives a port; None when it says nothing about them.

    A profile of the controller that allows all VLANs has no list. Applied with an empty
    one, or without a word about it, it was answered as applied. One FreeSDN does not know
    this of is refused; so is one imported before the sync asked.
    """
    imported = profile.profile_metadata or {}
    tagged: list[int] | None = profile.tagged_vlans
    if profile.external_id is None or (tagged is not None and "tagged_mode" in imported):
        return tagged
    if imported.get("tagged_mode") == "all":
        return "all"
    raise HTTPException(
        422,
        detail=(
            "FreeSDN does not know which tagged VLANs this profile has on the controller, so it "
            "cannot write all of it. Nothing was sent. Run a sync first, or apply the profile on "
            "the controller."
        ),
    )


def _record_port(
    port: DevicePort,
    ids: dict[int, str],
    native_vlan: int | None = None,
    tagged_vlans: _Tagged | None = None,
    **settings: Any,
) -> None:
    """Keep what the switch took: VLANs, and ``settings`` as the sync names them; None is
    no change. Call it only after the write.

    The matrix sends a port's whole state from this record, so with the old VLANs still
    in it a second edit before the next sync put them back (E378).
    """
    # A new dict: a change inside the old one is not saved.
    meta = {**(port.port_metadata or {}), **{k: v for k, v in settings.items() if v is not None}}
    if APPLIED_PROFILE not in settings and not (
        native_vlan is None and tagged_vlans is None and settings.get("stp_enabled") is None
    ):
        meta.pop(APPLIED_PROFILE, None)  # its settings are not the profile's any more
    if native_vlan is not None:
        port.vlan_id = native_vlan
        meta.pop("pvid", None)
        meta["native_vlan"], meta["native_network_id"] = native_vlan, ids[native_vlan]
    if tagged_vlans is not None:
        listed = tagged_vlans if isinstance(tagged_vlans, list) else []
        meta.pop("taggedVlans", None)
        meta["tagged_vlans"] = list(listed)
        meta["tagged_network_ids"] = [ids[vlan] for vlan in listed]
        meta["tagged_mode"] = "list" if listed else "none" if tagged_vlans == [] else "all"
        meta["vlan_mode"] = "access" if tagged_vlans == [] else "trunk"
    port.port_metadata = meta


async def _ports_by_number(session: AsyncSession, device: Device) -> dict[int, DevicePort]:
    ports = await session.execute(select(DevicePort).where(DevicePort.device_id == device.id))
    return {port.port_number: port for port in ports.scalars()}


async def _mark_uncertain(
    session: AsyncSession, device: Device, port_index: int, failure: Any
) -> None:
    """:func:`mark_port_uncertain` for a route that writes one setting without the record."""
    mark_port_uncertain((await _ports_by_number(session, device)).get(port_index), failure)
    await session.commit()


async def _write_ports(
    session: AsyncSession,
    device: Device,
    adapter: Any,
    changes: dict[int, dict[str, Any]],
    *,
    actor_id: UUID,
    feature: str,
    records: dict[int, DevicePort],
) -> dict[int, AdapterResult]:
    """:func:`write_switch_ports` for a route that answers with a row per port: an answer
    for the whole switch is each port's, but for read-only mode's, the whole request's."""
    try:
        return await write_switch_ports(
            session,
            device,
            adapter,
            changes,
            actor_id=actor_id,
            feature=feature,
            records=records,
        )
    except AdapterOutcomeUnknownError as e:
        failed = AdapterResult.fail(reply_text(e), error_code=OUTCOME_UNKNOWN)
    except AdapterError as e:
        failed = AdapterResult.fail(reply_text(e))
    except HTTPException as e:
        if e.status_code == 403:
            raise
        failed = AdapterResult.fail(reply_text(str(e.detail)))
    logger.warning("Ports of switch %s were not written: %s", device.id, failed.error)
    return dict.fromkeys(changes, failed)


def _port_row(port: int, result: AdapterResult) -> dict[str, Any]:
    row: dict[str, Any] = {"port": port, "success": result.success}
    if not result.success:
        row["error"] = reply_text(str(result.error or result.message))
    return row


def _refuse_when_nothing_written(done: list[AdapterResult]) -> None:
    """Raise when no port of a batch was written: a 200 was read as done (E378).

    The answer is that of a port that may have been written after all, if there is one,
    else of the last one, with its own status (501 for a vendor without the write).
    """
    if done and not any(result.success for result in done):
        unknown = [result for result in done if result.error_code in UNSETTLED_RESULT_CODES]
        raise_for_adapter_result((unknown or done)[-1])


async def _get_adapter_for_device(device: Device) -> Any:
    """Create a connected adapter for a device's controller."""
    from app.services.adapter_base import GatewayServiceBase

    ctrl = device.controller
    if not ctrl:
        raise HTTPException(404, detail="Device has no controller")

    # SSRF gate — refuse hosts pointing at FreeSDN's loopback or
    # cloud metadata endpoints. Mirrors the central enforcement in
    # GatewayServiceBase so direct adapter callers stay consistent
    # with the gateway-feature path.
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


# =====================================================================
# Routes
# =====================================================================


class PaginatedSwitchResponse(BaseModel):
    items: list[SwitchSummaryOut]
    total: int
    page: int
    per_page: int


@router.get("/", response_model=PaginatedSwitchResponse)
async def list_switches(
    site_id: str | None = Query(None),
    status: str | None = Query(None),
    vendor: str | None = Query(None),
    # ``le=MAX_PAGE``: (page - 1) * per_page is bound into SQL as
    # ``OFFSET $n::BIGINT`` and asyncpg raises DataError while ENCODING
    # anything past int64, so an unbounded page reached the driver and
    # relied on the shared DBAPIError->400 floor in app/core/middleware.py
    # to avoid a 500. Bounding it here rejects at the edge with a 422 that
    # names the field, and costs no round-trip.
    page: int = Query(1, ge=1, le=MAX_PAGE),
    per_page: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """List all switches with aggregated port/PoE stats (paginated)."""
    # Tenant scoping (app.core.tenancy): the org filter (reached via
    # Site for this via-site model) AND the per-user site grant, in ONE canonical
    # helper instead of the hand-rolled block this replaces. Behavior-preserving:
    # an unscoped super sees all; org users see their org; a site-limited caller
    # sees only granted sites (and nothing if grant-less, fail-closed).
    base = select(Device).where(
        Device.device_type == DeviceType.SWITCH,
        Device.deleted_at.is_(None),
        tenant_filter(Device, _user),
    )
    if site_id:
        base = base.where(Device.site_id == site_id)
    if status:
        base = base.where(Device.status == status)
    if vendor:
        base = base.where(Device.manufacturer.ilike(f"%{escape_like(vendor)}%", escape="\\"))

    # Total count
    count_result = await session.execute(select(func.count()).select_from(base.subquery()))
    total = count_result.scalar() or 0

    # Paginated query with eager loading
    q = (
        base.options(selectinload(Device.site))
        .order_by(Device.name, Device.id)
        .offset((page - 1) * per_page)
        .limit(per_page)
    )
    result = await session.execute(q)
    devices = result.scalars().all()

    # Batch: count clients per device (single query, avoids N+1)
    clients_counts = await _online_clients(session, [d.id for d in devices])
    ports_of = await _listed_ports(session, [d.id for d in devices])

    # Batch: count VLANs per controller (single query, avoids N+1)
    ctrl_ids = list({d.controller_id for d in devices if d.controller_id})
    vlans_by_ctrl: dict[str, int] = {}
    if ctrl_ids:
        vc_result = await session.execute(
            select(Network.controller_id, func.count(Network.id))
            .where(Network.controller_id.in_(ctrl_ids), Network.deleted_at.is_(None))
            .group_by(Network.controller_id)
        )
        vlans_by_ctrl = {str(row[0]): row[1] for row in vc_result.all()}

    out: list[SwitchSummaryOut] = []
    for d in devices:
        ports = ports_of.get(d.id, [])
        poe_ports = [p for p in ports if is_poe_port(p)]
        sfp_ports = [p for p in ports if p.port_type in ("sfp", "sfp+", "qsfp")]
        meta = d.device_metadata or {}
        vlans_count = vlans_by_ctrl.get(str(d.controller_id), 0) if d.controller_id else 0
        if not vlans_count:
            vlans_count = len({p.vlan_id for p in ports if p.vlan_id})

        out.append(
            SwitchSummaryOut(
                id=str(d.id),
                name=d.name,
                model=d.model,
                model_version=meta.get("model_version") or meta.get("hardware_version"),
                vendor=d.manufacturer,
                serial_number=d.serial_number or meta.get("serial_number"),
                mac_address=d.mac_address,
                ip_address=d.ip_address,
                ipv6_address=meta.get("ipv6_address"),
                controller_connection_ip=meta.get("controller_connection_ip"),
                site_id=str(d.site_id) if d.site_id else None,
                site_name=d.site.name if d.site else None,
                total_ports=len(ports),
                poe_ports=len(poe_ports),
                sfp_ports=len(sfp_ports),
                status=d.status or "unknown",
                uptime=d.uptime_seconds,
                cpu_usage=d.cpu_usage_percent,
                memory_usage=d.memory_usage_percent,
                temperature=d.temperature_celsius,
                ports_up=sum(1 for p in ports if p.status == PortStatus.UP),
                ports_down=sum(1 for p in ports if p.status == PortStatus.DOWN),
                ports_disabled=sum(1 for p in ports if p.status == PortStatus.DISABLED),
                poe_budget=poe_value(meta, "budget"),
                poe_used=poe_power_used(poe_ports),
                firmware_version=d.firmware_version,
                hardware_version=meta.get("hardware_version"),
                update_available=firmware_update_known(meta),
                vlans_configured=vlans_count,
                connected_clients=clients_counts.get(d.id, _reported_clients(meta)),
            )
        )

    return PaginatedSwitchResponse(
        items=out,
        total=total,
        page=page,
        per_page=per_page,
    )


# ---------- Profiles ----------


def _profile_tagged_mode(p: PortProfile) -> Literal["all", "none", "list"] | None:
    """What an imported profile tags; None when the last sync did not learn it, and for a
    profile made in FreeSDN. Its list wins: that can be newer than the sync."""
    mode = (p.profile_metadata or {}).get("tagged_mode")
    if mode not in ("all", "none", "list"):
        return None
    if p.tagged_vlans is not None:
        return "list" if p.tagged_vlans else "none"
    return mode


async def _ports_using(session: AsyncSession, profiles: Sequence[PortProfile]) -> Counter[str]:
    """How many ports have each profile (by its id): those FreeSDN wrote it to last, and
    of an imported one those its controller has it on.

    The stored number was that of the last time it was applied, whatever had it already
    or got something else since (E1185). Which ports those were is not recorded, so for a
    profile that was last applied before 27.01.0-beta.5 the number stands in: 0 looked as
    if no port had it (E1258).
    """
    written = DevicePort.port_metadata[APPLIED_PROFILE].astext
    assigned = DevicePort.port_metadata["profile_id"].astext
    imported = {(p.controller_id, p.external_id): str(p.id) for p in profiles if p.external_id}
    ports = await session.execute(
        select(Device.controller_id, written, assigned)
        .join(DevicePort, DevicePort.device_id == Device.id)
        .where(
            Device.deleted_at.is_(None),
            or_(
                written.in_([str(p.id) for p in profiles]),
                assigned.in_([external_id for _, external_id in imported]),
            ),
        )
    )
    # What FreeSDN wrote to a port counts before the profile it overrides there.
    using = Counter(
        mine or imported.get((controller_id, theirs), "") for controller_id, mine, theirs in ports
    )
    return using | Counter({str(p.id): p.ports_using for p in profiles if not using[str(p.id)]})


def _profile_to_out(p: PortProfile, ports_using: int = 0) -> SwitchPortProfileOut:
    """Serialize a PortProfile ORM record to the API shape."""
    return SwitchPortProfileOut(
        id=str(p.id),
        name=p.name,
        description=p.description,
        profile_type=p.profile_type,
        site_id=str(p.site_id) if p.site_id else None,
        controller_id=str(p.controller_id) if p.controller_id else None,
        native_vlan=p.native_vlan,
        tagged_vlans=list(p.tagged_vlans) if p.tagged_vlans else None,
        tagged_mode=_profile_tagged_mode(p),
        voice_vlan=p.voice_vlan,
        poe_enabled=p.poe_enabled,
        stp_enabled=p.stp_enabled,
        ports_using=ports_using,
        created_at=p.created_at.isoformat() if p.created_at else None,
        updated_at=p.updated_at.isoformat() if p.updated_at else None,
    )


async def _assert_site_in_org(session: AsyncSession, site_id: str, org_id: UUID) -> None:
    """Verify a site_id belongs to the caller's org. Raises 404 otherwise."""
    res = await session.execute(
        select(Site.id).where(
            Site.id == site_id, Site.organization_id == org_id, Site.deleted_at.is_(None)
        )
    )
    if res.scalar_one_or_none() is None:
        raise HTTPException(404, detail="Site not found")


async def _assert_controller_in_org(
    session: AsyncSession, controller_id: str, org_id: UUID
) -> UUID | None:
    """Verify a controller_id belongs to the caller's org via its site.

    Returns the controller's ``site_id`` so callers can additionally enforce
    the per-user site grant on the referenced controller.
    """
    from app.models.core import Controller

    res = await session.execute(
        select(Controller.site_id)
        .join(Site, Controller.site_id == Site.id)
        .where(
            Controller.id == controller_id,
            Controller.deleted_at.is_(None),
            Site.organization_id == org_id,
            Site.deleted_at.is_(None),
        )
    )
    row = res.first()
    if row is None:
        raise HTTPException(404, detail="Controller not found")
    return row[0]


def _profile_org_scope(org_id: UUID) -> Any:
    """Visibility predicate for port profiles scoped to an org.

    A profile is visible to the org if it is attached to one of the org's
    sites, OR it is a site-less profile created by a user belonging to the
    org (so a "minimal body" profile with no ``site_id`` is not orphaned
    from its creator). super_admin scoping is handled by callers.
    """
    from app.models.core import User

    # Whoever made it may be deleted since; the profile stays (freesdn:include-deleted).
    org_user_ids = select(User.id).where(User.organization_id == org_id).scalar_subquery()
    return or_(
        PortProfile.site_id.in_(_org_site_filter(org_id)),
        and_(PortProfile.site_id.is_(None), PortProfile.created_by.in_(org_user_ids)),
    )


async def _get_profile_for_org(
    session: AsyncSession, profile_id: str, org_id: UUID, user: Any = None
) -> PortProfile:
    """Fetch a non-deleted PortProfile scoped to the caller's org.

        When ``user`` is supplied, additionally enforce the per-user site grant
    : a site-limited operator may neither read nor mutate a
        sibling-site profile, nor an org-wide (site-less) profile reserved for
        non-site-limited admins. 404 (no existence oracle).
    """
    res = await session.execute(
        select(PortProfile).where(
            PortProfile.id == profile_id,
            PortProfile.deleted_at.is_(None),
            _profile_org_scope(org_id),
        )
    )
    profile = res.scalar_one_or_none()
    if profile is None:
        raise HTTPException(404, detail="Profile not found")
    if user is not None and getattr(user, "is_site_limited", False):
        # Org-wide (site-less) profiles are admin-only for site-limited callers.
        if profile.site_id is None:
            raise HTTPException(404, detail="Profile not found")
        assert_can_access_site(user, profile.site_id, detail="Profile not found")
    return profile


def _refuse_imported(profile: PortProfile) -> None:
    """409 for a profile the sync reads from its controller: a change here was undone by
    the next sync, and a deleted one came back (E1182)."""
    if profile.external_id is not None and profile.controller_id is not None:
        raise HTTPException(
            409,
            detail=(
                "This port profile belongs to its controller, and every sync reads it from "
                "there again. Nothing was changed; change or delete it on the controller."
            ),
        )


async def _is_synced(session: AsyncSession, profile: PortProfile) -> bool:
    """Whether the sync still reads an imported profile's site from its controller. When it
    does not, it does not remove the profile either, and nobody could. With mappings it reads
    the mapped sites, and the controller's own for a first site that is not mapped."""
    from app.models.core import Controller

    controller = await session.scalar(
        select(Controller).where(
            Controller.id == profile.controller_id,
            Controller.deleted_at.is_(None),
            Controller.is_active.is_(True),
            Controller.sync_enabled.is_(True),
        )
    )
    if controller is None:
        return False
    mapped = {site_id.lower() for site_id in controller.site_mappings.values()}
    return not mapped or str(profile.site_id) in {str(controller.site_id), *mapped}


@router.get("/profiles", response_model=list[SwitchPortProfileOut])
async def list_profiles(
    site_id: str | None = Query(None),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """List port profiles."""
    org_id = _org_id(_user)
    q = select(PortProfile).where(
        PortProfile.deleted_at.is_(None),
        of_live_controller(PortProfile.controller_id),
        _profile_org_scope(org_id),
        # Per-user site grant: a site-limited operator only sees
        # profiles attached to a site they are granted. ``site_scope_filter``
        # yields ``site_id IN (granted)`` for site-limited users — which also
        # excludes org-wide / site-less profiles (``site_id IS NULL``), keeping
        # those visible only to non-site-limited admins. No-op otherwise.
        site_scope_filter(_user, PortProfile.site_id),
    )
    if site_id:
        q = q.where(PortProfile.site_id == site_id)
    result = await session.execute(q)
    profiles = result.scalars().all()
    using = await _ports_using(session, profiles)
    return [_profile_to_out(p, using[str(p.id)]) for p in profiles]


@router.post("/profiles", response_model=SwitchPortProfileOut, status_code=201)
async def create_profile(
    data: SwitchPortProfileCreate,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Create a DB-backed switch port profile.

    Profiles are stored in ``network.port_profiles`` (not controller-backed):
    a reusable bag of VLAN/PoE/STP settings that the UI can apply to ports
    via the existing bulk/CLI-profile apply paths. Org-scoped through the
    referenced ``site_id``.
    """
    org_id = _org_id(_user)
    # Per-user site grant: a site-limited operator may only create
    # profiles attached to a site/controller they are granted, and may NOT
    # create an org-wide (site-less) profile — those are reserved for
    # non-site-limited admins, so a missing site_id must fail closed.
    if getattr(_user, "is_site_limited", False) and not data.site_id:
        raise HTTPException(404, detail="Site not found")
    if data.site_id:
        await _assert_site_in_org(session, data.site_id, org_id)
        assert_can_access_site(_user, UUID(data.site_id), detail="Site not found")
    if data.controller_id:
        ctrl_site_id = await _assert_controller_in_org(session, data.controller_id, org_id)
        assert_can_access_site(_user, ctrl_site_id, detail="Controller not found")

    profile = PortProfile(
        name=data.name,
        description=data.description,
        profile_type=data.profile_type or "custom",
        site_id=UUID(data.site_id) if data.site_id else None,
        controller_id=UUID(data.controller_id) if data.controller_id else None,
        native_vlan=data.native_vlan,
        tagged_vlans=data.tagged_vlans,
        voice_vlan=data.voice_vlan,
        poe_enabled=data.poe_enabled,
        stp_enabled=data.stp_enabled,
        ports_using=0,
        created_by=getattr(_user, "id", None),
        updated_by=getattr(_user, "id", None),
    )
    session.add(profile)
    await session.commit()
    await session.refresh(profile)
    return _profile_to_out(profile)


@router.put("/profiles/{profile_id}", response_model=SwitchPortProfileOut)
@router.patch("/profiles/{profile_id}", response_model=SwitchPortProfileOut)
async def update_profile(
    profile_id: str,
    data: SwitchPortProfileUpdate,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Update a DB-backed switch port profile (partial)."""
    org_id = _org_id(_user)
    profile = await _get_profile_for_org(session, profile_id, org_id, _user)
    _refuse_imported(profile)

    site_limited = getattr(_user, "is_site_limited", False)
    fields = data.model_dump(exclude_unset=True)
    refuse_null(fields, PortProfile)
    if "site_id" in fields and fields["site_id"]:
        await _assert_site_in_org(session, fields["site_id"], org_id)
        # Per-user site grant: can't re-target a profile onto a
        # sibling site the caller cannot access.
        assert_can_access_site(_user, UUID(fields["site_id"]), detail="Site not found")
        profile.site_id = UUID(fields["site_id"])
        fields.pop("site_id")
    elif "site_id" in fields:
        # Pattern-completion (META-LESSON #3): a site-limited caller must not
        # promote a site-scoped profile to org-wide (site-less) to escape the
        # grant; explicit null/empty fails closed for them.
        if site_limited:
            raise HTTPException(404, detail="Site not found")
        profile.site_id = None
        if profile.created_by is None:
            # One without a site is found by who made it (``_profile_org_scope``).
            profile.created_by = getattr(_user, "id", None)
        fields.pop("site_id")
    if "controller_id" in fields and fields["controller_id"]:
        ctrl_site_id = await _assert_controller_in_org(session, fields["controller_id"], org_id)
        assert_can_access_site(_user, ctrl_site_id, detail="Controller not found")
        profile.controller_id = UUID(fields["controller_id"])
        fields.pop("controller_id")
    elif "controller_id" in fields:
        profile.controller_id = None
        fields.pop("controller_id")

    for key, value in fields.items():
        setattr(profile, key, value)
    profile.updated_by = getattr(_user, "id", None)

    await session.commit()
    await session.refresh(profile)
    return _profile_to_out(profile, (await _ports_using(session, [profile]))[str(profile.id)])


@router.delete("/profiles/{profile_id}")
async def delete_profile(
    profile_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Soft-delete a DB-backed switch port profile."""
    from datetime import datetime

    org_id = _org_id(_user)
    profile = await _get_profile_for_org(session, profile_id, org_id, _user)
    if profile.external_id is not None and await _is_synced(session, profile):
        _refuse_imported(profile)
    profile.deleted_at = datetime.now(UTC)
    profile.updated_by = getattr(_user, "id", None)
    await session.commit()
    return {"success": True, "id": profile_id}


@router.get("/{switch_id}", response_model=SwitchSummaryOut)
async def get_switch(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get detailed info for a single switch."""
    org_id = _org_id(_user)
    result = await session.execute(
        select(Device)
        .options(selectinload(Device.site), selectinload(Device.ports))
        .where(
            Device.id == switch_id,
            Device.deleted_at.is_(None),
            Device.site_id.in_(_org_site_filter(org_id)),
        )
    )
    device = result.scalar_one_or_none()
    if not device or device.device_type != DeviceType.SWITCH:
        raise HTTPException(404, detail="Switch not found")
    # Per-user site grant: site-limited callers may not read sibling-site switches.
    assert_can_access_site(_user, device.site_id, detail="Switch not found")

    ports = device.ports or []
    poe_ports = [p for p in ports if is_poe_port(p)]
    sfp_ports = [p for p in ports if p.port_type in ("sfp", "sfp+", "qsfp")]
    meta = device.device_metadata or {}

    # Count VLANs: prefer network table count (from controller sync), fallback to port-based
    vlans_count = 0
    if device.controller_id:
        vlans_result = await session.execute(
            select(func.count(Network.id)).where(
                Network.controller_id == device.controller_id,
                Network.deleted_at.is_(None),
            )
        )
        vlans_count = vlans_result.scalar() or 0
    if not vlans_count:
        vlans_count = len({p.vlan_id for p in ports if p.vlan_id})

    # Count connected clients — DB first, fallback to controller-reported count
    clients_count = (await _online_clients(session, [device.id])).get(
        device.id, _reported_clients(meta)
    )

    # Determine fan status
    fan_info = meta.get("fan_status", [])
    if isinstance(fan_info, list) and fan_info:
        fan_status = (
            "Normal"
            if all(
                (
                    f.get("status", "").lower() in ("normal", "ok", "good")
                    if isinstance(f, dict)
                    else str(f).lower() in ("normal", "ok", "good")
                )
                for f in fan_info
            )
            else "Warning"
        )
    elif isinstance(fan_info, str):
        fan_status = fan_info
    else:
        fan_status = None

    return SwitchSummaryOut(
        id=str(device.id),
        name=device.name,
        model=device.model,
        model_version=meta.get("model_version") or meta.get("hardware_version"),
        vendor=device.manufacturer,
        serial_number=device.serial_number or meta.get("serial_number"),
        mac_address=device.mac_address,
        ip_address=device.ip_address,
        ipv6_address=meta.get("ipv6_address"),
        controller_connection_ip=meta.get("controller_connection_ip"),
        site_id=str(device.site_id) if device.site_id else None,
        site_name=device.site.name if device.site else None,
        total_ports=len(ports),
        poe_ports=len(poe_ports),
        sfp_ports=len(sfp_ports),
        status=device.status or "unknown",
        uptime=device.uptime_seconds,
        cpu_usage=device.cpu_usage_percent,
        memory_usage=device.memory_usage_percent,
        temperature=device.temperature_celsius,
        fan_status=fan_status,
        ports_up=sum(1 for p in ports if p.status == PortStatus.UP),
        ports_down=sum(1 for p in ports if p.status == PortStatus.DOWN),
        ports_disabled=sum(1 for p in ports if p.status == PortStatus.DISABLED),
        poe_budget=poe_value(meta, "budget"),
        poe_used=poe_power_used(poe_ports),
        firmware_version=device.firmware_version,
        hardware_version=meta.get("hardware_version"),
        update_available=firmware_update_known(meta),
        vlans_configured=vlans_count,
        connected_clients=clients_count,
    )


@router.post("/{switch_id}/refresh")
async def refresh_switch(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Refresh switch data by pulling live info from the controller.

    Syncs connected clients (from /clients API and MAC table) into the DB. When nothing
    could be read the answer is the failure; it was "success" (E462).
    """
    from datetime import datetime

    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)

    raw_clients: list[dict[str, Any]] = []
    mac_table_entries: list[dict[str, Any]] = []
    switch_detail: dict[str, Any] = {}
    answered = False
    failure: Exception | None = None

    def _not_read(what: str, e: Exception) -> None:
        # "Not supported" is the answer only when no read says more.
        nonlocal failure
        logger.error("Refresh: %s failed: %s", what, e)
        if failure is None or getattr(failure, "status_code", None) == 501:
            failure = e

    def _data(result: Any) -> Any:
        # An adapter may answer a failed read with an empty list or dict, so only an
        # answer with something in it, or one that says it succeeded, is an answer.
        nonlocal answered
        data = adapter_read_data(result)
        answered = answered or bool(data) or isinstance(result, AdapterResult)
        return data

    try:
        async with adapter:
            # Fetch switch detail, clients, and MAC table in one session
            try:
                switch_detail = _data(await adapter.get_switch_detail(device.mac_address)) or {}
            except Exception as e:
                _not_read("get_switch_detail", e)

            try:
                raw_clients = _data(await adapter.get_clients()) or []
            except Exception as e:
                _not_read("get_clients", e)

            try:
                mac_table_entries = (
                    _data(await adapter.get_switch_mac_table(device.mac_address)) or []
                )
            except Exception as e:
                _not_read("get_switch_mac_table", e)
    except Exception as e:
        _not_read("the adapter session", e)

    if not answered:
        if isinstance(failure, (AdapterError, HTTPException)):
            raise failure
        raise HTTPException(
            502, detail="The controller could not be read, so nothing was refreshed"
        )

    # Update device metadata with fresh detail data, as it is stored now: this copy was
    # read before the controller was contacted, and a sync may have written since (E396).
    if switch_detail:
        await session.refresh(device, ["device_metadata"], with_for_update={"key_share": True})
        meta = dict(device.device_metadata or {})
        for key in (
            "cpu_usage",
            "memory_usage",
            "uptime",
            "firmware_version",
            "hardware_version",
            "serial_number",
            "client_count",
            "poe_budget_watts",
            "poe_consumed_watts",
            "poe_remaining_watts",
            "ipv6_address",
            "controller_connection_ip",
            "model_version",
            "fan_status",
            "poe_total_power",
        ):
            if switch_detail.get(key) is not None:
                meta[key] = switch_detail[key]
        device.device_metadata = meta

    dev_mac = (device.mac_address or "").upper().replace("-", ":").replace(".", ":")
    logger.info(
        "Refresh: device=%s dev_mac=%s clients_api=%d mac_table=%d",
        device.name,
        dev_mac,
        len(raw_clients),
        len(mac_table_entries),
    )

    # Load existing DeviceClient records for this device
    existing_result = await session.execute(
        select(DeviceClient).where(DeviceClient.device_id == device.id)
    )
    # By MAC in one form: the client list writes it with dashes, the MAC table with colons.
    # Of two records of one client the one a sync filled in is kept in use.
    mac_map: dict[str, DeviceClient] = {}
    for known in existing_result.scalars().all():
        held = mac_map.get(client_mac_key(known.mac_address))
        if held is None or not held.client_metadata:
            mac_map[client_mac_key(known.mac_address)] = known

    synced = 0

    # 1. Sync from /clients API (wired clients with switchMac matching this device)
    if raw_clients and dev_mac:
        for c in raw_clients:
            connected_dev = (
                (
                    c.get("ap_mac")
                    or c.get("apMac")
                    or c.get("switch_mac")
                    or c.get("switchMac")
                    or c.get("connectDevMac")
                    or ""
                )
                .upper()
                .replace("-", ":")
                .replace(".", ":")
            )
            if connected_dev != dev_mac:
                continue

            client_mac = client_mac_key(c.get("mac") or c.get("mac_address"))
            if not client_mac:
                continue

            if client_mac in mac_map:
                dc = mac_map[client_mac]
            else:
                dc = DeviceClient(
                    device_id=device.id, mac_address=client_mac, connected_at=datetime.now(UTC)
                )
                session.add(dc)
                mac_map[client_mac] = dc

            dc.mac_address = client_mac
            dc.device_id = device.id
            dc.hostname = c.get("hostname") or c.get("name")
            dc.ip_address = c.get("ip") or c.get("ip_address")
            dc.ssid = c.get("ssid")
            dc.is_online = True
            dc.last_seen = datetime.now(UTC)
            synced += 1

    # 2. Sync from MAC table (covers all devices learned on switch ports,
    #    including wireless clients behind APs connected to this switch)
    if mac_table_entries:
        for entry in mac_table_entries:
            client_mac = client_mac_key(entry.get("mac_address") or entry.get("mac"))
            if not client_mac or client_mac == dev_mac:
                continue  # Skip the switch's own MAC

            if client_mac in mac_map:
                # Synced from /clients API above, or on a port now, whatever a sync said
                # whose client list left it out.
                mac_map[client_mac].is_online = True
                mac_map[client_mac].last_seen = datetime.now(UTC)
                continue

            dc = DeviceClient(
                device_id=device.id, mac_address=client_mac, connected_at=datetime.now(UTC)
            )
            session.add(dc)
            mac_map[client_mac] = dc
            dc.is_online = True
            dc.last_seen = datetime.now(UTC)
            synced += 1

    await session.flush()

    # Use controller-reported count as fallback (more accurate for switches
    # since it counts all devices passing through, not just directly-connected)
    controller_clients = switch_detail.get("client_count", 0) if switch_detail else 0
    clients_count = (await _online_clients(session, [device.id])).get(device.id, controller_clients)

    return {
        "success": True,
        "clients_synced": synced,
        "connected_clients": clients_count,
        "mac_table_entries": len(mac_table_entries),
        "controller_reported_clients": controller_clients,
    }


# ---------- Ports ----------


@router.get("/{switch_id}/ports", response_model=list[SwitchPortOut])
async def list_switch_ports(
    switch_id: str,
    status: str | None = Query(None),
    vlan_id: int | None = Query(None),
    poe_enabled: bool | None = Query(None),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """List all ports on a switch."""
    # Verify the switch belongs to the user's org + per-user site grant.
    await _get_switch(session, switch_id, _org_id(_user), _user)
    q = select(DevicePort).where(DevicePort.device_id == switch_id)
    if status:
        q = q.where(DevicePort.status == status)
    if vlan_id is not None:
        q = q.where(DevicePort.vlan_id == vlan_id)
    if poe_enabled is not None:
        q = q.where(DevicePort.is_poe_enabled == poe_enabled)

    q = q.order_by(DevicePort.port_number)
    result = await session.execute(q)
    ports = result.scalars().all()
    return [_port_to_out(p) for p in ports]


@router.get("/{switch_id}/ports/{port_index}", response_model=SwitchPortOut)
async def get_switch_port(
    switch_id: str,
    port_index: int,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get a single port on a switch."""
    # Verify switch belongs to user's org + per-user site grant.
    await _get_switch(session, switch_id, _org_id(_user), _user)
    result = await session.execute(
        select(DevicePort).where(
            DevicePort.device_id == switch_id,
            DevicePort.port_number == port_index,
        )
    )
    port = result.scalar_one_or_none()
    if not port:
        raise HTTPException(404, detail="Port not found")
    return _port_to_out(port)


@router.patch(
    "/{switch_id}/ports/{port_index}",
    response_model=SwitchPortOut,
    dependencies=[Depends(limit_page_writes)],
)
async def update_switch_port(
    switch_id: str,
    port_index: int = Path(..., ge=0, le=127),
    data: PortUpdateIn = ...,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """
    Update port configuration.

    Pushes changes to the controller then updates the DB record.
    """
    # Verify switch belongs to user's org + per-user site grant
    # (returns the device with its controller eager-loaded).
    device = await _get_switch(session, switch_id, _org_id(_user), _user)

    port_result = await session.execute(
        select(DevicePort).where(
            DevicePort.device_id == switch_id,
            DevicePort.port_number == port_index,
        )
    )
    port = port_result.scalar_one_or_none()
    if not port:
        raise HTTPException(404, detail="Port not found")

    if data.changed_fields is not None:
        named = {*data.changed_fields}
        data = PortUpdateIn(
            **data.model_dump(include=named, exclude_unset=True), changed_fields=[*named]
        )
    elif data.model_fields_set >= _WHOLE_FORM:
        raise HTTPException(409, detail=_OLD_PAGE)
    # Push to controller
    adapter = await _get_adapter_for_device(device)
    if data.model_fields_set - {"changed_fields"}:
        refuse_without_port_writes(adapter, "the settings of a port")
    change = _port_change(port, data) | _port_limits(adapter, data)
    native: int | None = None
    tagged: _Tagged | None = None
    if data.vlan_config:
        native, tagged = _dialog_vlans(port, data.vlan_config)
    if not change and native is None and tagged is None:
        # Nothing for the controller: do not send it an empty change.
        return _port_to_out(port)
    ids = await _network_ids(session, device, _numbers(native, tagged))
    # One write with all of it: the controller replaces the whole port each time (E571).
    change |= _port_vlans(ids, native, tagged)
    ask_poe = (
        change.get("poe_enabled") is False
        and "poe_config" in (data.changed_fields or ())
        and adapter_implements(adapter, "port_without_poe")
    )

    async def write() -> AdapterResult:
        async def write_port() -> AdapterResult:
            # FreeSDN's record of the port's PoE can be old: the port itself is asked, before
            # anything is sent.
            if ask_poe and (none := await adapter.port_without_poe(device.mac_address, port_index)):
                return none
            return await adapter.change_switch_port(device.mac_address, port_index, change)

        return await within(adapter, write_port)

    try:
        cfg_result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.port.config",
            operation="update",
            payload={"port_index": port_index, "config": change},
            perform=write,
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Failed to push port config to controller: %s", e, exc_info=True)
        mark_port_uncertain(port, e)
        await session.commit()
        raise controller_error(e) from e
    # CONV2-001: a non-throwing AdapterResult(success=False) must not be committed
    # as a successful port write.
    if not cfg_result.success:
        mark_port_uncertain(port, cfg_result)
        await session.commit()
    raise_for_adapter_result(cfg_result)
    port.name = change.get("name", port.name)
    if "enabled" in change:
        port.is_enabled = change["enabled"]
        # That a port is on does not say that it has a link.
        port.status = PortStatus.UNKNOWN if port.is_enabled else PortStatus.DISABLED
    port.is_poe_enabled = change.get("poe_enabled", port.is_poe_enabled)
    _record_port(
        port,
        ids,
        native,
        tagged,
        stp_enabled=change.get("spanning_tree"),
        flow_control_enabled=change.get("flow_control"),
        loopback_detect_enabled=change.get("loopback_detection"),
    )

    await session.commit()
    await session.refresh(port)
    return _port_to_out(port)


@router.post("/{switch_id}/ports/bulk", response_model=list[SwitchPortOut])
async def bulk_update_ports(
    switch_id: str,
    data: BulkPortUpdateIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Bulk-update multiple ports on a switch."""
    # Verify switch belongs to user's org + per-user site grant.
    await _get_switch(session, switch_id, _org_id(_user), _user)
    # This endpoint supports inventory labels only. Hardware changes must use
    # the controller-backed port operation; never acknowledge a DB-only write.
    hardware_fields = data.updates.model_fields_set - {"name"}
    if hardware_fields:
        raise HTTPException(
            422,
            detail=(
                f"Bulk port updates support name only, not {', '.join(sorted(hardware_fields))}; "
                "use controller-backed port operations"
            ),
        )
    result = await session.execute(
        select(DevicePort).where(
            DevicePort.device_id == switch_id,
            DevicePort.id.in_(data.port_ids),
        )
    )
    ports = result.scalars().all()
    if not ports:
        raise HTTPException(404, detail="No matching ports found")

    for port in ports:
        if data.updates.name is not None:
            port.name = data.updates.name

    await session.commit()
    return [_port_to_out(p) for p in ports]


# ---------- Port Actions ----------


async def _apply_port_state(
    switch_id: str,
    port_index: int,
    data: PortToggleIn | PortBounceIn,
    session: AsyncSession,
    user: Any,
    kind: Literal["enabled", "poe", "bounce"],
) -> AdapterActionResponse:
    from app.services.adapter_omada_switch_ports import GatewaySwitchPortsService

    device = await _get_switch(session, switch_id, _org_id(user), user)
    svc = GatewaySwitchPortsService(session)
    if svc.staging.is_read_only():
        raise HTTPException(403, detail="ADAPTER_READ_ONLY is enabled; port changes are blocked")
    if data.force is not True:
        raise HTTPException(403, detail="force=true is required to apply a port state change")
    enabled = data.enabled if isinstance(data, PortToggleIn) else None
    change = await svc.stage_state(device, port_index, enabled, kind, _org_id(user), user.id)
    try:
        applied = await svc.staging.apply_change(
            change.id,
            force=data.force,
            actor_id=user.id,
            applier=svc.build_applier(change),
        )
    except HTTPException as exc:
        if exc.status_code == 502:
            raise HTTPException(
                502, detail=reply_text(f"{exc.detail} (staged change {change.id})")
            ) from exc
        raise
    label = "PoE" if kind == "poe" else "Port"
    done = "enabled" if enabled else "disabled"
    if kind == "bounce":
        done = "switched off and on again"
    return AdapterActionResponse(
        success=True,
        message=f"{label} {port_index} {done} (readback verified)",
        data={**(applied.applied_response or {}), "change_id": str(applied.id)},
    )


@router.post(
    "/{switch_id}/ports/{port_index}/toggle",
    response_model=AdapterActionResponse,
)
async def toggle_port(
    switch_id: str,
    port_index: int = Path(..., ge=0, le=127),
    data: PortToggleIn = ...,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> AdapterActionResponse:
    """Stage and apply an explicit port-state request; succeed only after readback."""
    return await _apply_port_state(switch_id, port_index, data, session, _user, "enabled")


@router.post(
    "/{switch_id}/ports/{port_index}/bounce",
    response_model=AdapterActionResponse,
    dependencies=[Depends(limit_page_writes)],
)
async def bounce_port(
    switch_id: str,
    port_index: int = Path(..., ge=0, le=127),
    data: PortBounceIn = ...,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> AdapterActionResponse:
    """Switch a port off and on again as one staged change; a port that is off is refused."""
    return await _apply_port_state(switch_id, port_index, data, session, _user, "bounce")


@router.post(
    "/{switch_id}/ports/{port_index}/poe",
    response_model=AdapterActionResponse,
)
async def toggle_port_poe(
    switch_id: str,
    port_index: int = Path(..., ge=0, le=127),
    data: PortToggleIn = ...,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> AdapterActionResponse:
    """Stage and apply an explicit PoE-state request; succeed only after readback."""
    return await _apply_port_state(switch_id, port_index, data, session, _user, "poe")


@router.post(
    "/{switch_id}/ports/{port_index}/poe/cycle",
    response_model=AdapterActionResponse,
)
async def cycle_port_poe(
    switch_id: str,
    port_index: int,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> AdapterActionResponse:
    """Cycle PoE (disable → wait → re-enable)."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        cycle_result = await device_action(
            session,
            device,
            actor_id=_user.id,
            action="cycle_poe_port",
            parameters={"port_index": port_index},
            perform=lambda: within(
                adapter, lambda: adapter.cycle_poe_port(device.mac_address, port_index)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Controller communication error: %s", e, exc_info=True)
        await _mark_uncertain(session, device, port_index, e)
        raise controller_error(e) from e
    if not cycle_result.success:
        await _mark_uncertain(session, device, port_index, cycle_result)
    raise_for_adapter_result(cycle_result)  # CONV2-001
    message = f"PoE cycled on port {port_index}"
    if (cycle_result.data or {}).get("own_settings"):
        message = f"{message}. {cycle_result.message}"
    return AdapterActionResponse(
        success=True,
        message=message,
        data={"port_index": port_index},
    )


@router.post("/{switch_id}/apply-profile", dependencies=[Depends(limit_page_writes)])
async def apply_profile(
    switch_id: str,
    data: ApplyProfileIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Write a port profile's settings to the selected ports of the switch.

    The database alone was changed before, and the page said "applied" (E377). A
    profile this switch cannot take whole is refused before anything is sent.
    """
    org_id = _org_id(_user)
    # Verify switch belongs to user's org + per-user site grant (404 otherwise).
    device = await _get_switch(session, switch_id, org_id, _user)
    # Per-user site grant: site-limited callers may not apply a sibling-site profile.
    profile = await _get_profile_for_org(session, data.profile_id, org_id, _user)

    ports_result = await session.execute(
        select(DevicePort)
        .where(
            DevicePort.device_id == switch_id,
            DevicePort.id.in_(data.port_ids),
        )
        .order_by(DevicePort.port_number)
    )
    ports = ports_result.scalars().all()
    if not ports:
        raise HTTPException(404, detail="No matching ports found")

    adapter = await _get_adapter_for_device(device)
    refuse_without_port_writes(adapter, "a port profile")

    imported = profile.profile_metadata or {}
    if any(
        imported.get(network) and vlan is None
        for network, vlan in (
            ("native_network_id", profile.native_vlan),
            ("tagged_network_ids", profile.tagged_vlans),
            ("voice_network_id", profile.voice_vlan),
        )
    ):
        raise HTTPException(
            422,
            detail=(
                "This profile names a network of the controller whose VLAN FreeSDN does not "
                "know, so it cannot write all of it. Nothing was sent. Run a sync first, or "
                "apply the profile on the controller."
            ),
        )
    voice = profile.voice_vlan
    tagged = _profile_tagged(profile)
    vlans = _numbers(profile.native_vlan, tagged) | _numbers(voice, None)
    ids = await _network_ids(session, device, vlans)
    settings = _port_vlans(ids, profile.native_vlan, tagged)
    if voice is not None:
        # A firmware whose ports have none refuses it, with the reason (Omada 5.15).
        settings["voice_network_id"] = ids[voice]
    if profile.stp_enabled is not None:
        settings["spanning_tree"] = profile.stp_enabled
    if data.loopback_detection is not None:
        settings["loopback_detection"] = data.loopback_detection
    if not settings and (
        profile.poe_enabled is None or not any(is_poe_port(port) for port in ports)
    ):
        raise HTTPException(422, detail="This profile has no setting to write to these ports")

    # A stored "off" is often nobody's choice: the profile dialog starts with both off and
    # always stores them. Every port that would get it is named, one recorded as off too:
    # the record is as old as the last sync. A profile that says nothing (null) is no "off".
    off = [
        f"{what} off on port {', '.join(numbers)}"
        for what, value, numbers in (
            ("PoE", profile.poe_enabled, [str(p.port_number) for p in ports if is_poe_port(p)]),
            ("spanning tree", profile.stp_enabled, [str(p.port_number) for p in ports]),
        )
        if value is False and numbers
    ]
    if off and not data.confirm_switch_off:
        raise HTTPException(
            409,
            detail=(
                f"This profile switches {' and '.join(off)}. Nothing was sent. Change the "
                "profile, or confirm that these are to be switched off (confirm_switch_off)."
            ),
        )

    changes: dict[int, dict[str, Any]] = {}
    for port in ports:
        change = dict(settings)
        # A port without PoE has no PoE setting to write.
        if profile.poe_enabled is not None and is_poe_port(port):
            change["poe_enabled"] = profile.poe_enabled
        if change:  # none: a profile of PoE alone
            changes[port.port_number] = change
    try:
        async with adapter:
            results = await write_switch_ports(
                session,
                device,
                adapter,
                changes,
                actor_id=_user.id,
                feature="switch.port.profile",
                described={"profile_id": str(profile.id)},
                records={port.port_number: port for port in ports},
            )
    except Exception as e:
        logger.error("Port profile write failed: %s", e, exc_info=True)
        await session.commit()
        if isinstance(e, (AdapterError, HTTPException)):
            raise
        raise controller_unread(e) from e
    done: list[int] = []
    for port in ports:
        if port.port_number in results and results[port.port_number].success:
            port.is_poe_enabled = changes[port.port_number].get("poe_enabled", port.is_poe_enabled)
            _record_port(
                port,
                ids,
                profile.native_vlan,
                tagged,
                stp_enabled=profile.stp_enabled,
                loopback_detect_enabled=data.loopback_detection,
                voice_vlan_enabled=None if voice is None else True,
                voice_vlan_id=None if voice is None else ids[voice],
                **{APPLIED_PROFILE: str(profile.id)},
            )
            done.append(port.port_number)
    if done:
        profile.ports_using = 0  # its ports are on record now (``_ports_using``)
    # What did reach the switch is kept, and the answer says how far it got.
    await session.commit()
    if failed := [result for result in results.values() if not result.success]:
        # One that may have been made after all says so for the whole answer.
        failed.sort(key=lambda result: result.error_code not in UNSETTLED_RESULT_CODES)
        try:
            raise_for_adapter_result(failed[0])
        except (AdapterError, HTTPException) as e:
            if not done:
                raise
            raise HTTPException(
                502,
                detail=reply_text(
                    f"The profile was written to port {', '.join(map(str, done))}, "
                    f"and {why_ports_failed(results)}"
                ),
            ) from e

    return {"success": True, "ports_updated": len(done)}


# ---------- LAGs ----------


@router.get("/{switch_id}/lags", response_model=list[SwitchLAGOut])
async def list_lags(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """List LAG groups on a switch."""
    # Verify switch belongs to user's org + per-user site grant.
    await _get_switch(session, switch_id, _org_id(_user), _user)
    result = await session.execute(
        select(LinkAggregationGroup).where(
            LinkAggregationGroup.device_id == switch_id,
        )
    )
    lags = result.scalars().all()
    return [
        SwitchLAGOut(
            id=str(lg.id),
            device_id=str(lg.device_id),
            name=lg.name,
            lag_id=lg.lag_id,
            mode=lg.mode,
            member_ports=lg.member_ports or [],
            lacp_mode=lg.lacp_mode,
            lacp_timeout=lg.lacp_timeout,
            status=lg.status,
            active_ports=lg.active_ports,
            aggregate_speed=lg.aggregate_speed,
        )
        for lg in lags
    ]


@router.post("/{switch_id}/lags")
async def create_lag(
    switch_id: str,
    data: LAGCreateIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Create a LAG group on a switch."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    config = data.model_dump(exclude_none=True)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.lag",
            operation="create",
            payload={"config": config},
            perform=lambda: within(
                adapter, lambda: adapter.create_switch_lag(device.mac_address, config)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("LAG create error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    if not result.success:
        raise_for_adapter_result(result)
    return {
        "success": True,
        "data": getattr(result, "value", None) or getattr(result, "data", None),
    }


@router.put("/{switch_id}/lags/{lag_id}")
async def update_lag(
    switch_id: str,
    lag_id: int,
    data: LAGUpdateIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Update a LAG group on a switch."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    config = data.model_dump(exclude_none=True)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.lag",
            operation="update",
            payload={"lag_id": lag_id, "config": config},
            perform=lambda: within(
                adapter, lambda: adapter.update_switch_lag(device.mac_address, lag_id, config)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("LAG update error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    if not result.success:
        raise_for_adapter_result(result)
    return {
        "success": True,
        "data": getattr(result, "value", None) or getattr(result, "data", None),
    }


@router.delete(
    "/{switch_id}/lags/{lag_id}",
    response_model=AdapterActionResponse,
)
async def delete_lag(
    switch_id: str,
    lag_id: int,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> AdapterActionResponse:
    """Delete a LAG group from a switch."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.lag",
            operation="delete",
            payload={"lag_id": lag_id},
            perform=lambda: within(
                adapter, lambda: adapter.delete_switch_lag(device.mac_address, lag_id)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("LAG delete error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    if not result.success:
        raise_for_adapter_result(result)
    await session.execute(
        delete(LinkAggregationGroup).where(
            LinkAggregationGroup.device_id == device.id, LinkAggregationGroup.lag_id == lag_id
        )
    )
    await session.commit()
    return AdapterActionResponse(
        success=True,
        message=f"LAG {lag_id} deleted",
        data={"lag_id": lag_id},
    )


# ---------- Utility ----------


async def _get_device(
    session: AsyncSession,
    device_id: str,
    organization_id: UUID | None = None,
    current_user: Any = None,
) -> Device:
    conditions = [Device.id == device_id, Device.deleted_at.is_(None)]
    if organization_id:
        conditions.append(Device.site_id.in_(_org_site_filter(organization_id)))
    result = await session.execute(
        select(Device).options(selectinload(Device.controller)).where(*conditions)
    )
    device = result.scalar_one_or_none()
    if not device:
        raise HTTPException(404, detail="Device not found")
    # Per-user site-grant: a site-limited caller may not reach sibling-site
    # devices in the same org. No-op for super_admin / org_admin.
    if current_user is not None:
        assert_can_access_site(current_user, device.site_id, detail="Device not found")
    return device


async def _get_switch(
    session: AsyncSession,
    device_id: str,
    organization_id: UUID | None = None,
    current_user: Any = None,
) -> Device:
    """Get device and verify it is a switch. Raises 404 otherwise."""
    device = await _get_device(session, device_id, organization_id, current_user)
    if device.device_type != DeviceType.SWITCH:
        raise HTTPException(404, detail="Device is not a switch")
    return device


# =====================================================================
# Network View & Config Endpoints
# =====================================================================


# ---------- VLANs / Networks ----------


@router.get("/{switch_id}/vlans")
async def get_switch_vlans(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get VLANs/networks configured on this switch's controller.

    Returns VLAN definitions with port membership counts computed from
    the switch's port data: null where that says nothing of its ports' VLANs, as with
    UniFi, for which 0 was answered (E864).
    """
    device = await _get_switch(session, switch_id, _org_id(_user), _user)

    # Get networks from the DB (synced from controller)
    networks_result = await session.execute(
        select(Network)
        .where(
            Network.controller_id == device.controller_id,
            Network.deleted_at.is_(None),
        )
        .order_by(Network.vlan_id)
    )
    networks = networks_result.scalars().all()

    # Get port data for counting membership
    ports_result = await session.execute(
        select(DevicePort).where(DevicePort.device_id == device.id)
    )
    ports = ports_result.scalars().all()

    recorded = [(*_recorded_vlans(p)[:2], _tagged_mode(p)) for p in ports]
    natives_known = any(native for native, _, _ in recorded)
    tags_known = any(tags or mode for _, tags, mode in recorded)

    vlans_out = []
    for net in networks:
        untagged = sum(native == net.vlan_id for native, _, _ in recorded)
        # A port that tags "all" has no list: it tags each VLAN but its own native one.
        tagged = sum(
            native != net.vlan_id if mode == "all" else net.vlan_id in tags
            for native, tags, mode in recorded
        )
        vlans_out.append(
            {
                "id": str(net.id),
                "vlan_id": net.vlan_id,
                "name": net.name,
                "description": net.description,
                "purpose": net.purpose,
                "gateway": net.gateway,
                "subnet": net.subnet,
                "cidr": net.cidr,
                "dhcp_enabled": net.dhcp_enabled,
                "untagged_ports": untagged if natives_known else None,
                "tagged_ports": tagged if tags_known else None,
            }
        )

    return vlans_out


@router.put("/{switch_id}/vlans/port-assignments", dependencies=[Depends(limit_page_writes)])
async def bulk_vlan_port_assignment(
    switch_id: str,
    data: BulkVlanAssignmentIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Bulk assign VLAN memberships to ports.

    Each assignment specifies a port_index and what changes on it: native_vlan (untagged),
    tagged_vlans, or both, named in changed_fields. tagged_vlans is the port's whole new
    list, or "all"; an empty one takes every tagged VLAN off the port.
    ``success`` is false when any port failed; ``results`` says which and why.
    """
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    refuse_without_port_writes(adapter, "the VLANs of a port")
    if any(a.changed_fields is None for a in data.assignments):
        raise HTTPException(409, detail=_OLD_PAGE)

    ports = await _ports_by_number(session, device)
    results: list[dict[str, Any]] = []
    wanted: list[tuple[int, int | None, _Tagged | None]] = []
    for a in data.assignments:
        try:
            wanted.append((a.port_index, *_matrix_change(ports.get(a.port_index), a)))
        except HTTPException as e:
            error = reply_text(str(e.detail))
            results.append({"port": a.port_index, "success": False, "error": error})
    if not wanted:
        raise HTTPException(409, detail="; ".join(row["error"] for row in results))
    ids = await _network_ids(
        session,
        device,
        {vlan for _port, native, tagged in wanted for vlan in _numbers(native, tagged)},
    )

    try:
        async with adapter:
            changes: dict[int, dict[str, Any]] = {}
            for number, native, tagged in wanted:
                changes.setdefault(number, {}).update(_port_vlans(ids, native, tagged))
            done = await _write_ports(
                session,
                device,
                adapter,
                changes,
                actor_id=_user.id,
                feature="switch.port.vlan.bulk",
                records=ports,
            )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Bulk VLAN assignment error: %s", e, exc_info=True)
        raise controller_error(e) from e

    for number, native, tagged in wanted:
        if done[number].success:
            _record_port(ports[number], ids, native, tagged)
        results.append(_port_row(number, done[number]))
    await session.commit()
    _refuse_when_nothing_written([*done.values()])
    succeeded = sum(1 for r in results if r["success"])
    return {
        "success": succeeded == len(data.assignments),
        "total_ports": len(data.assignments),
        "succeeded": succeeded,
        "failed": len(data.assignments) - succeeded,
        "results": results,
    }


# ---------- STP / RSTP ----------


@router.get("/{switch_id}/stp")
async def get_stp_config(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get STP/RSTP global config for the site."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            data = await adapter.get_switch_stp_config()
    except NotImplementedError:
        raise HTTPException(501, detail="This controller does not serve this read")
    except Exception as e:
        logger.error("STP config fetch error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    return adapter_read_data(data)


@router.put("/{switch_id}/stp")
async def update_stp_config(
    switch_id: str,
    config: dict[str, Any],
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Update STP/RSTP global config (mode, priority, hello, max_age)."""
    config = _validate_passthrough_config(config)
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.stp",
            operation="update",
            payload={"config": config},
            perform=lambda: within(adapter, lambda: adapter.update_switch_stp_config(config)),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("STP config update error: %s", e, exc_info=True)
        raise controller_error(e) from e
    raise_for_adapter_result(result)
    return {"success": result.success, "message": reply_text(result.message)}


# ---------- ACL Rules ----------


@router.get("/{switch_id}/acl")
async def get_acl_rules(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get ACL rules for a switch."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            rules = await adapter.get_switch_acl_rules(device.mac_address)
    except Exception as e:
        logger.error("ACL rules fetch error: %s", e, exc_info=True)
        raise controller_error(e) from e
    return adapter_read_data(rules)


@router.post("/{switch_id}/acl")
async def create_acl_rule(
    switch_id: str,
    config: dict[str, Any],
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Create an ACL rule on a switch."""
    config = _validate_passthrough_config(config)
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.acl_rule",
            operation="create",
            payload={"config": config},
            perform=lambda: within(
                adapter, lambda: adapter.create_switch_acl_rule(device.mac_address, config)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("ACL rule create error: %s", e, exc_info=True)
        raise controller_error(e) from e
    raise_for_adapter_result(result)
    return {"success": result.success, "message": reply_text(result.message), "data": result.data}


@router.put("/{switch_id}/acl/{rule_id}")
async def update_acl_rule(
    switch_id: str,
    rule_id: str,
    config: dict[str, Any],
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Update an ACL rule on a switch."""
    config = _validate_passthrough_config(config)
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.acl_rule",
            operation="update",
            payload={"rule_id": rule_id, "config": config},
            perform=lambda: within(
                adapter, lambda: adapter.update_switch_acl_rule(device.mac_address, rule_id, config)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("ACL rule update error: %s", e, exc_info=True)
        raise controller_error(e) from e
    raise_for_adapter_result(result)
    return {"success": result.success, "message": reply_text(result.message)}


@router.delete("/{switch_id}/acl/{rule_id}")
async def delete_acl_rule(
    switch_id: str,
    rule_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Delete an ACL rule from a switch."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.acl_rule",
            operation="delete",
            payload={"rule_id": rule_id},
            perform=lambda: within(
                adapter, lambda: adapter.delete_switch_acl_rule(device.mac_address, rule_id)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("ACL rule delete error: %s", e, exc_info=True)
        raise controller_error(e) from e
    raise_for_adapter_result(result)
    return {"success": result.success, "message": reply_text(result.message)}


# ---------- IGMP Snooping ----------


@router.get("/{switch_id}/igmp")
async def get_igmp_config(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get IGMP snooping config for a switch."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            data = await adapter.get_switch_igmp_config(device.mac_address)
    except NotImplementedError:
        raise HTTPException(501, detail="This controller does not serve this read")
    except Exception as e:
        logger.error("IGMP config fetch error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    return adapter_read_data(data)


@router.put("/{switch_id}/igmp")
async def update_igmp_config(
    switch_id: str,
    config: dict[str, Any],
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Update IGMP snooping config for a switch."""
    config = _validate_passthrough_config(config)
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.igmp",
            operation="update",
            payload={"config": config},
            perform=lambda: within(
                adapter, lambda: adapter.update_switch_igmp_config(device.mac_address, config)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("IGMP config update error: %s", e, exc_info=True)
        raise controller_error(e) from e
    raise_for_adapter_result(result)
    return {"success": result.success, "message": reply_text(result.message)}


# ---------- Port Isolation ----------


@router.post("/{switch_id}/ports/{port_index}/isolation")
async def set_port_isolation(
    switch_id: str,
    port_index: int,
    data: ToggleIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Enable/disable port isolation on a switch port."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    refuse_without_port_writes(adapter, "port isolation", "set_switch_port_isolation")
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.port.isolation",
            operation="update",
            payload={"port_index": port_index, "enabled": data.enabled},
            perform=lambda: within(
                adapter,
                lambda: adapter.set_switch_port_isolation(
                    device.mac_address, port_index, data.enabled
                ),
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Port isolation error: %s", e, exc_info=True)
        await _mark_uncertain(session, device, port_index, e)
        raise controller_error(e) from e
    if not result.success:
        await _mark_uncertain(session, device, port_index, result)
    raise_for_adapter_result(result)
    return {"success": result.success, "enabled": data.enabled}


# ---------- Static Routes ----------


@router.get("/{switch_id}/routes")
async def get_static_routes(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get static routes (site-level, read-only from device perspective)."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            routes = await adapter.get_static_routes()
    except NotImplementedError:
        raise HTTPException(501, detail="This controller does not serve this read")
    except Exception as e:
        logger.error("Static routes fetch error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    return adapter_read_data(routes)


# ---------- DHCP ----------


@router.get("/{switch_id}/dhcp")
async def get_dhcp_config(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get DHCP configuration for the site."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            data = await adapter.get_dhcp_config()
    except Exception as e:
        logger.error("DHCP config fetch error: %s", e, exc_info=True)
        raise controller_error(e) from e
    return adapter_read_data(data)


@router.get("/{switch_id}/dhcp/snooping")
async def get_dhcp_snooping_config(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get DHCP snooping configuration."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            data = await adapter.get_dhcp_snooping_config()
    except NotImplementedError:
        raise HTTPException(501, detail="This controller does not serve this read")
    except Exception as e:
        logger.error("DHCP snooping config fetch error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    return adapter_read_data(data)


@router.put("/{switch_id}/dhcp/snooping")
async def update_dhcp_snooping_config(
    switch_id: str,
    config: dict[str, Any],
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Update DHCP snooping configuration."""
    config = _validate_passthrough_config(config)
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.dhcp_snooping",
            operation="update",
            payload={"config": config},
            perform=lambda: within(adapter, lambda: adapter.update_dhcp_snooping_config(config)),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("DHCP snooping update error: %s", e, exc_info=True)
        raise controller_error(e) from e
    raise_for_adapter_result(result)
    return {"success": result.success, "message": reply_text(result.message)}


# ---------- QoS ----------


@router.get("/{switch_id}/qos")
async def get_qos_config(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get site-level QoS configuration."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            data = await adapter.get_qos_config()
    except NotImplementedError:
        raise HTTPException(501, detail="This controller does not serve this read")
    except Exception as e:
        logger.error("QoS config fetch error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    return adapter_read_data(data)


@router.put("/{switch_id}/qos")
async def update_qos_config(
    switch_id: str,
    config: dict[str, Any],
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Update site-level QoS configuration."""
    config = _validate_passthrough_config(config)
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.qos",
            operation="update",
            payload={"config": config},
            perform=lambda: within(adapter, lambda: adapter.update_qos_config(config)),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("QoS config update error: %s", e, exc_info=True)
        raise controller_error(e) from e
    raise_for_adapter_result(result)
    return {"success": result.success, "message": reply_text(result.message)}


# ---------- MAC Address Table ----------


@router.get("/{switch_id}/mac-table")
async def get_mac_table(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get MAC address table from a switch."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            entries = await adapter.get_switch_mac_table(device.mac_address)
    except NotImplementedError:
        raise HTTPException(501, detail="This controller does not serve this read")
    except Exception as e:
        logger.error("MAC table fetch error: %s", e, exc_info=True)
        raise controller_error(e) from e
    entries = adapter_read_data(entries) or []
    logger.info("MAC table for %s returned %d entries", device.name, len(entries))
    return entries


# ---------- LLDP Neighbors ----------


@router.get("/{switch_id}/lldp")
async def get_lldp_neighbors(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get LLDP neighbor table from switch port metadata."""
    await _get_switch(session, switch_id, _org_id(_user), _user)
    # Pull LLDP data from stored port metadata
    port_result = await session.execute(select(DevicePort).where(DevicePort.device_id == switch_id))
    ports = port_result.scalars().all()
    neighbors = []
    for port in ports:
        meta = port.port_metadata or {}
        neighbor_device = meta.get("lldpNeighborDevice") or port.connected_mac
        if neighbor_device:
            neighbors.append(
                {
                    "port_index": port.port_number,
                    # DevicePort's label is ``name`` (there is no port_name).
                    "port_name": port.name or f"Port {port.port_number}",
                    "neighbor_device": neighbor_device,
                    "neighbor_port": meta.get("lldpNeighborPort"),
                    "neighbor_ip": meta.get("lldpNeighborIp"),
                    "neighbor_mac": port.connected_mac,
                    "chassis_id": meta.get("lldpChassisId"),
                    "system_name": meta.get("lldpSystemName"),
                    "system_description": meta.get("lldpSystemDesc"),
                }
            )
    return neighbors


# ---------- Port LLDP Toggle ----------


@router.post("/{switch_id}/ports/{port_index}/lldp")
async def set_port_lldp(
    switch_id: str,
    port_index: int,
    data: ToggleIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Enable/disable LLDP-MED on a switch port."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    refuse_without_port_writes(adapter, "LLDP-MED", "set_switch_port_lldp")
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.port.lldp",
            operation="update",
            payload={"port_index": port_index, "enabled": data.enabled},
            perform=lambda: within(
                adapter,
                lambda: adapter.set_switch_port_lldp(device.mac_address, port_index, data.enabled),
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Port LLDP toggle error: %s", e, exc_info=True)
        await _mark_uncertain(session, device, port_index, e)
        raise controller_error(e) from e
    if not result.success:
        await _mark_uncertain(session, device, port_index, result)
    raise_for_adapter_result(result)
    return {"success": result.success, "enabled": data.enabled}


# ---------- Port Flow Control ----------


class FlowControlIn(ToggleIn):
    #: Without it, switching flow control off is refused (409).
    confirm_switch_off: bool = False


@router.post("/{switch_id}/ports/{port_index}/flow-control")
async def set_port_flow_control(
    switch_id: str,
    port_index: int,
    data: FlowControlIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Enable/disable 802.3x flow control on a switch port."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    refuse_without_port_writes(adapter, "flow control", "set_switch_port_flow_control")
    if not data.enabled and not data.confirm_switch_off:
        _refuse_unconfirmed_off("flow control")
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.port.flow_control",
            operation="update",
            payload={"port_index": port_index, "enabled": data.enabled},
            perform=lambda: within(
                adapter,
                lambda: adapter.set_switch_port_flow_control(
                    device.mac_address, port_index, data.enabled
                ),
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Port flow control error: %s", e, exc_info=True)
        await _mark_uncertain(session, device, port_index, e)
        raise controller_error(e) from e
    if not result.success:
        await _mark_uncertain(session, device, port_index, result)
    raise_for_adapter_result(result)
    return {"success": result.success, "enabled": data.enabled}


# ---------- Port Speed/Duplex ----------


class SpeedDuplexIn(BaseModel):
    speed: str = "auto"
    duplex: str = "auto"


@router.post("/{switch_id}/ports/{port_index}/speed")
async def set_port_speed_duplex(
    switch_id: str,
    port_index: int,
    data: SpeedDuplexIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Set link speed/duplex on a switch port."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    refuse_without_port_writes(adapter, "a port's speed", "set_switch_port_speed_duplex")
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.port.speed_duplex",
            operation="update",
            payload={"port_index": port_index, "speed": data.speed, "duplex": data.duplex},
            perform=lambda: within(
                adapter,
                lambda: adapter.set_switch_port_speed_duplex(
                    device.mac_address, port_index, data.speed, data.duplex
                ),
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Port speed/duplex error: %s", e, exc_info=True)
        await _mark_uncertain(session, device, port_index, e)
        raise controller_error(e) from e
    if not result.success:
        await _mark_uncertain(session, device, port_index, result)
    raise_for_adapter_result(result)
    return {"success": result.success, "speed": data.speed, "duplex": data.duplex}


# ---------- Port Loopback Detection ----------


@router.post("/{switch_id}/ports/{port_index}/loopback-detect")
async def set_port_loopback_detect(
    switch_id: str,
    port_index: int,
    data: ToggleIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Enable/disable loopback detection on a switch port."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    refuse_without_port_writes(adapter, "loopback detection", "set_switch_port_loopback_detect")
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.port.loopback_detect",
            operation="update",
            payload={"port_index": port_index, "enabled": data.enabled},
            perform=lambda: within(
                adapter,
                lambda: adapter.set_switch_port_loopback_detect(
                    device.mac_address, port_index, data.enabled
                ),
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Port loopback detect error: %s", e, exc_info=True)
        await _mark_uncertain(session, device, port_index, e)
        raise controller_error(e) from e
    if not result.success:
        await _mark_uncertain(session, device, port_index, result)
    raise_for_adapter_result(result)
    return {"success": result.success, "enabled": data.enabled}


# ---------- Device Events / Alerts ----------


@router.get("/{switch_id}/events")
async def get_device_events(
    switch_id: str,
    limit: int = Query(100, ge=1, le=500),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get recent events from the controller, filtered to this device."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            all_events = await adapter.get_events(limit=_LOG_ROWS)
    except NotImplementedError:
        raise HTTPException(501, detail="This controller does not serve this read")
    except Exception as e:
        logger.error("Events fetch error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    return _of_this_switch(adapter_read_data(all_events) or [], device, limit)


@router.get("/{switch_id}/alerts")
async def get_device_alerts(
    switch_id: str,
    limit: int = Query(100, ge=1, le=500),
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get active alerts from the controller, filtered to this device."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            alerts = await adapter.get_alerts(limit=_LOG_ROWS)
    except NotImplementedError:
        raise HTTPException(501, detail="This controller does not serve this read")
    except Exception as e:
        logger.error("Alerts fetch error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    return _of_this_switch(adapter_read_data(alerts) or [], device, limit)


# ---------- Connected Clients ----------


def _reads_clients(device: Device) -> bool:
    """Whether there is a controller to ask for a switch's clients. Asked of the adapter's
    class, so a UniFi controller, which has no such read, need not be there: while it was
    offline, or busy, the page got an error in place of the stored rows, its only source."""
    if device.controller is None:
        return False
    try:
        adapter_class = get_adapter_class(device.controller.controller_type)
    except AdapterNotFoundError:
        return False
    return adapter_implements(adapter_class, "get_switch_clients")


@router.get("/{switch_id}/clients")
async def get_switch_clients(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get connected clients for a switch.

    Tries the adapter's switch-specific client method which attempts:
    1. Omada ``/switches/{mac}/clients`` endpoint (switch-scoped)
    2. Full client list filtered by switchMac + clients on downstream APs

    What FreeSDN has on record answers only where there is nothing to ask: no controller,
    or a vendor without this read. A read that failed is an error, and one that found nobody
    an empty list: both were answered with the clients of the last sync as if they were
    connected now (E856).
    """
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    raw_mac = (device.mac_address or "").upper().replace("-", ":").replace(".", ":")

    if _reads_clients(device):
        try:
            adapter = await _get_adapter_for_device(device)
            async with adapter:
                answer = await adapter.get_switch_clients(raw_mac)
        except HTTPException:
            raise
        except Exception as e:
            logger.error("Switch clients fetch error: %s", e, exc_info=True)
            raise controller_error(e) from e
        try:
            return adapter_read_data(answer) or []
        except HTTPException as e:
            if e.status_code != 501:
                raise

    db_result = await session.execute(
        select(DeviceClient).where(
            DeviceClient.device_id == device.id,
            DeviceClient.is_online.is_(True),
        )
    )
    db_clients = db_result.scalars().all()
    if db_clients:
        return [
            {
                "mac_address": dc.mac_address,
                "name": dc.hostname,
                "hostname": dc.hostname,
                "ip_address": dc.ip_address,
                "connection_type": "wireless" if dc.ssid else "wired",
                # A rate, which FreeSDN does not have: the bytes since the client connected
                # were shown as one (E856).
                "activity": None,
                "last_seen": dc.last_seen.isoformat() if dc.last_seen else None,
            }
            for dc in db_clients
        ]

    return []


# =====================================================================
# Advanced Port Features
# =====================================================================


#: The answer to a request that carries no setting: nothing goes to the switch.
_NOTHING_SENT = "No setting was given, so nothing was sent to the switch"


@router.post("/{switch_id}/ports/{port_index}/bandwidth")
async def set_port_bandwidth(
    switch_id: str,
    port_index: int,
    data: BandwidthControlIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Set bandwidth control (rate limiting) on a switch port."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    refuse_without_port_writes(adapter, "a rate limit", "set_switch_port_bandwidth")
    config = _bandwidth_config(data)
    if not config:
        return {"success": True, "message": _NOTHING_SENT}
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.port.bandwidth",
            operation="update",
            payload={"port_index": port_index, "config": config},
            perform=lambda: within(
                adapter,
                lambda: adapter.set_switch_port_bandwidth(device.mac_address, port_index, config),
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Bandwidth control error: %s", e, exc_info=True)
        await _mark_uncertain(session, device, port_index, e)
        raise controller_error(e) from e
    if not result.success:
        await _mark_uncertain(session, device, port_index, result)
    raise_for_adapter_result(result)
    return {"success": result.success, "message": reply_text(result.message)}


@router.post("/{switch_id}/ports/{port_index}/storm-control")
async def set_port_storm_control(
    switch_id: str,
    port_index: int,
    data: StormControlIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Set storm control thresholds on a switch port."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    refuse_without_port_writes(adapter, "storm control", "set_switch_port_storm_control")
    config = _storm_config(data)
    if not config:
        return {"success": True, "message": _NOTHING_SENT}
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.port.storm_control",
            operation="update",
            payload={"port_index": port_index, "config": config},
            perform=lambda: within(
                adapter,
                lambda: adapter.set_switch_port_storm_control(
                    device.mac_address, port_index, config
                ),
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("Storm control error: %s", e, exc_info=True)
        await _mark_uncertain(session, device, port_index, e)
        raise controller_error(e) from e
    if not result.success:
        await _mark_uncertain(session, device, port_index, result)
    raise_for_adapter_result(result)
    return {"success": result.success, "message": reply_text(result.message)}


# ---------- PoE Schedules (via adapter) ----------


@router.get("/{switch_id}/poe-schedules")
async def get_switch_poe_schedules(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get PoE schedules from the controller for this switch's site."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            schedules = await adapter.get_poe_schedules()
    except (AdapterError, HTTPException):
        raise
    except Exception as e:
        logger.error("PoE schedules fetch error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    return adapter_read_data(schedules)


@router.post("/{switch_id}/poe-schedules")
async def create_switch_poe_schedule(
    switch_id: str,
    config: dict[str, Any],
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Create a PoE schedule on the controller."""
    config = _validate_passthrough_config(config)
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.poe_schedule",
            operation="create",
            payload={"config": config},
            perform=lambda: within(adapter, lambda: adapter.create_poe_schedule(config)),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("PoE schedule create error: %s", e, exc_info=True)
        raise controller_error(e) from e
    raise_for_adapter_result(result)
    return {"success": result.success, "message": reply_text(result.message), "data": result.data}


@router.put("/{switch_id}/poe-schedules/{schedule_id}")
async def update_switch_poe_schedule(
    switch_id: str,
    schedule_id: str,
    config: dict[str, Any],
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Update a PoE schedule on the controller."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.poe_schedule",
            operation="update",
            payload={"schedule_id": schedule_id, "config": config},
            perform=lambda: within(
                adapter, lambda: adapter.update_poe_schedule(schedule_id, config)
            ),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("PoE schedule update error: %s", e, exc_info=True)
        raise controller_error(e) from e
    raise_for_adapter_result(result)
    return {"success": result.success, "message": reply_text(result.message)}


@router.delete("/{switch_id}/poe-schedules/{schedule_id}")
async def delete_switch_poe_schedule(
    switch_id: str,
    schedule_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Delete a PoE schedule."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.poe_schedule",
            operation="delete",
            payload={"schedule_id": schedule_id},
            perform=lambda: within(adapter, lambda: adapter.delete_poe_schedule(schedule_id)),
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("PoE schedule delete error: %s", e, exc_info=True)
        raise controller_error(e) from e
    raise_for_adapter_result(result)
    return {"success": result.success, "message": reply_text(result.message)}


# =====================================================================
# Diagnostics Tools
# =====================================================================


class CableTestIn(BaseModel):
    port: int = Field(..., description="Port number to test")


@router.post("/{switch_id}/diagnostics/cable-test")
async def run_cable_test(
    switch_id: str,
    data: CableTestIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Run cable diagnostic test on a switch port."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            result = await adapter.run_cable_test(device.mac_address, data.port)
    except Exception as e:
        logger.error("Cable test error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    return {
        "success": result.success,
        "message": reply_text(result.message),
        "data": result.data,
    }


_HOSTNAME_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*$")


def _validate_diag_target(v: str) -> str:
    """Validate that target is a safe IP address or hostname (no SSRF)."""
    v = v.strip()
    if not v:
        raise ValueError("Target cannot be empty")
    if len(v) > 253:
        raise ValueError("Target too long")
    # Try parsing as IP first
    try:
        addr = ipaddress.ip_address(v)
        # Block loopback, link-local, and multicast — these are SSRF vectors
        if addr.is_loopback or addr.is_link_local or addr.is_multicast:
            raise ValueError(f"Target address {v} is not allowed")
        return v
    except ValueError as ip_err:
        if "not allowed" in str(ip_err):
            raise
        pass  # Not an IP — try hostname
    # Validate as hostname
    if not _HOSTNAME_RE.match(v):
        raise ValueError("Target must be a valid IP address or hostname")
    # Block obvious internal hostnames
    lower = v.lower()
    if lower in ("localhost", "localhost.localdomain"):
        raise ValueError("Target 'localhost' is not allowed")
    return v


class PingIn(BaseModel):
    target: str = Field(..., description="Target IP or hostname")
    count: int = Field(5, ge=1, le=20, description="Number of pings")

    @field_validator("target")
    @classmethod
    def validate_target(cls, v: str) -> str:
        return _validate_diag_target(v)


@router.post("/{switch_id}/diagnostics/ping")
async def run_ping_test(
    switch_id: str,
    data: PingIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Run ping from a device to a target host."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            result = await adapter.run_ping(device.mac_address, data.target, data.count)
    except Exception as e:
        logger.error("Ping test error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    return {
        "success": result.success,
        "message": reply_text(result.message),
        "data": result.data,
    }


class TracerouteIn(BaseModel):
    target: str = Field(..., description="Target IP or hostname")
    max_hops: int = Field(30, ge=1, le=64, description="Maximum number of hops")

    @field_validator("target")
    @classmethod
    def validate_target(cls, v: str) -> str:
        return _validate_diag_target(v)


@router.post("/{switch_id}/diagnostics/traceroute")
async def run_traceroute_test(
    switch_id: str,
    data: TracerouteIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Run traceroute from a device to a target host."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            result = await adapter.run_traceroute(device.mac_address, data.target, data.max_hops)
    except Exception as e:
        logger.error("Traceroute error: %s", e, exc_info=True)
        raise controller_unread(e) from e
    return {
        "success": result.success,
        "message": reply_text(result.message),
        "data": result.data,
    }


# =====================================================================
# Advanced Config (OUI VLAN, CLI Profiles)
# =====================================================================


_OUI_RE = re.compile(r"^[0-9A-Fa-f]{2}([:\-]?[0-9A-Fa-f]{2}){2}$")


class OUIVlanMappingIn(BaseModel):
    """OUI-to-VLAN mapping rule."""

    oui_prefix: str = Field(
        ..., min_length=6, max_length=8, description="OUI prefix (e.g. 'AA:BB:CC' or 'AABBCC')"
    )
    vlan_id: int = Field(..., ge=1, le=4094)
    description: str | None = None

    @field_validator("oui_prefix")
    @classmethod
    def validate_oui(cls, v: str) -> str:
        if not _OUI_RE.match(v):
            raise ValueError(
                "OUI prefix must be 6 hex characters, optionally separated by ':' or '-' (e.g. 'AA:BB:CC')"
            )
        return v


class OUIVlanApplyIn(BaseModel):
    """Apply OUI-based VLAN assignment to connected clients."""

    mappings: list[OUIVlanMappingIn]
    dry_run: bool = Field(False, description="Preview changes without applying")


@router.post("/{switch_id}/oui-vlan/apply", dependencies=[Depends(limit_page_writes)])
async def apply_oui_vlan_assignment(
    switch_id: str,
    data: OUIVlanApplyIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Apply OUI-based VLAN assignment to switch ports based on connected client MAC addresses.

    For each connected client, check MAC against OUI mappings and configure
    the port's native VLAN accordingly.
    """
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    if not data.dry_run:
        refuse_without_port_writes(adapter, "the VLAN of a port")

    # Normalize OUI prefixes
    normalized_mappings: list[dict[str, Any]] = []
    for m in data.mappings:
        oui = m.oui_prefix.upper().replace(":", "").replace("-", "")[:6]
        normalized_mappings.append({"oui": oui, "vlan_id": m.vlan_id, "description": m.description})

    try:
        async with adapter:
            # Get connected clients
            all_clients = adapter_read_data(await adapter.get_clients()) or []
            mac = _mac_key(device.mac_address)
            switch_clients = [
                c
                for c in all_clients
                if mac and isinstance(c, dict) and _mac_key(c.get("switch_mac")) == mac
            ]

            # Match clients to OUI mappings
            changes: list[dict[str, Any]] = []
            for client in switch_clients:
                client_mac = (
                    (client.get("mac_address") or client.get("mac", ""))
                    .upper()
                    .replace(":", "")
                    .replace("-", "")
                )
                client_oui = client_mac[:6]
                for mapping in normalized_mappings:
                    if client_oui == mapping["oui"]:
                        port = client.get("switch_port")
                        if port is not None:
                            changes.append(
                                {
                                    "port": port,
                                    "mac": client.get("mac_address") or client.get("mac"),
                                    "name": client.get("name") or client.get("hostname"),
                                    "oui": mapping["oui"],
                                    "vlan_id": mapping["vlan_id"],
                                    "description": mapping["description"],
                                }
                            )
                        break

            # One write for a port, however many clients behind it match. Two that belong in
            # different VLANs: neither is right for the other, and the last one won.
            wanted: dict[int, int] = {c["port"]: c["vlan_id"] for c in changes}
            refused: list[AdapterResult] = []
            results: list[dict[str, Any]] = []
            for number in list(wanted):
                there = [c for c in changes if c["port"] == number]
                if len({c["vlan_id"] for c in there}) == 1:
                    continue
                names = ", ".join(
                    f"{c['name'] or c['mac']} ({c['mac']}, VLAN {c['vlan_id']})" for c in there
                )
                error = reply_text(
                    f"The clients on port {number} belong in different VLANs: {names}. "
                    "Nothing was sent for it."
                )
                refused.append(AdapterResult.fail(error, error_code="CONFLICT"))
                results.append({"port": number, "success": False, "error": error})
                del wanted[number]

            if data.dry_run:
                return {
                    "success": True,
                    "dry_run": True,
                    "changes": [c for c in changes if c["port"] in wanted],
                    "results": results,
                }

            # Apply VLAN changes via adapter method (no direct _client access)
            ids = await _network_ids(session, device, set(wanted.values()))
            ports = await _ports_by_number(session, device)
            done = await _write_ports(
                session,
                device,
                adapter,
                {number: _port_vlans(ids, vlan, None) for number, vlan in wanted.items()},
                actor_id=_user.id,
                feature="switch.port.vlan.mapping",
                records=ports,
            )
            for number, vlan in wanted.items():
                if done[number].success and (port := ports.get(number)):
                    _record_port(port, ids, vlan)
                results.append(_port_row(number, done[number]))
            await session.commit()

    except (AdapterError, HTTPException):
        raise
    except Exception as e:
        logger.error("OUI VLAN assignment error: %s", e, exc_info=True)
        raise controller_error(e) from e

    _refuse_when_nothing_written([*refused, *done.values()])
    applied = {r["port"] for r in results if r["success"]}
    return {
        "success": len(applied) == len(results),
        "changes": [c for c in changes if c["port"] in applied],
        "applied": len(applied),
        "results": results,
    }


# =====================================================================
# Running Config
# =====================================================================


@router.get("/{switch_id}/running-config")
async def get_running_config(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """Get the running configuration of a switch for backup/diff purposes."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            result = await adapter.get_running_config(device.mac_address)
        result = adapter_read_data(result)
        # FSDN-M1: redact secret-bearing sections (dot1x/RADIUS, hotspot/captive-
        # portal, raw detail) before returning to a network:read caller — matching
        # the gateway get_controller_config _scrub path. And, as in the stored
        # configurations, any text that may hold a login (E1684).
        from app.core.redaction import mask_shown_config

        return mask_shown_config(result or {})
    except (AdapterError, HTTPException):
        raise
    except Exception as e:
        logger.error("get_running_config error for %s: %s", switch_id, e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


# =====================================================================
# Port Profiles CRUD
# =====================================================================


@router.get("/{switch_id}/port-profiles")
async def get_port_profiles(
    switch_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:read")),
) -> Any:
    """List all port profiles available on this switch's controller."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        async with adapter:
            result = await adapter.get_port_profiles()
        return adapter_read_data(result) or []
    except NotImplementedError:
        return []  # this controller has no such list
    except (AdapterError, HTTPException):
        raise
    except Exception as e:
        logger.error("get_port_profiles error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


def _refuse_failed_profile(result: Any) -> None:
    """501 for a vendor without this write, which was a 502 as a controller that failed is
    (E1522); a 502 with the controller's reason for any other failure."""
    if getattr(result, "success", True):
        return
    if getattr(result, "error_code", None) == "NOT_SUPPORTED":
        raise_for_adapter_result(result)
    raise HTTPException(502, detail=reply_text(getattr(result, "message", "Adapter error")))


@router.post("/{switch_id}/port-profiles", status_code=201)
async def create_port_profile(
    switch_id: str,
    config: dict[str, Any],
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Create a new port profile on the controller."""
    config = _validate_passthrough_config(config)
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.port_profile",
            operation="create",
            payload={"config": config},
            perform=lambda: within(adapter, lambda: adapter.create_port_profile(config)),
        )
        _refuse_failed_profile(result)
        return getattr(result, "value", result) or {"success": True}
    except HTTPException:
        raise
    except Exception as e:
        logger.error("create_port_profile error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.put("/{switch_id}/port-profiles/{profile_id}")
async def update_port_profile(
    switch_id: str,
    profile_id: str,
    config: dict[str, Any],
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Update an existing port profile."""
    config = _validate_passthrough_config(config)
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.port_profile",
            operation="update",
            payload={"profile_id": profile_id, "config": config},
            perform=lambda: within(
                adapter, lambda: adapter.update_port_profile(profile_id, config)
            ),
        )
        _refuse_failed_profile(result)
        return getattr(result, "value", result) or {"success": True}
    except HTTPException:
        raise
    except Exception as e:
        logger.error("update_port_profile error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


@router.delete("/{switch_id}/port-profiles/{profile_id}")
async def delete_port_profile(
    switch_id: str,
    profile_id: str,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Delete a port profile."""
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    try:
        result = await write_device_config(
            session,
            device,
            actor_id=_user.id,
            feature="switch.port_profile",
            operation="delete",
            payload={"profile_id": profile_id},
            perform=lambda: within(adapter, lambda: adapter.delete_port_profile(profile_id)),
        )
        _refuse_failed_profile(result)
        return {"success": True}
    except HTTPException:
        raise
    except Exception as e:
        logger.error("delete_port_profile error: %s", e, exc_info=True)
        raise controller_unread(e, "Controller communication error") from e


# =====================================================================
# CLI Profile Apply
# =====================================================================


class CLIProfileIn(BaseModel):
    """CLI configuration profile to apply to switch ports."""

    name: str = Field(..., description="Profile name")
    # bound the batch — matches the established sibling caps
    # (devices.py device_ids / poe.py port_ids both use max_length=500) so a
    # stray or hostile network:write caller cannot fan out unbounded live
    # controller PATCH calls. Items are non-negative and de-duplicated below.
    port_indices: list[int] = Field(
        ..., min_length=1, max_length=500, description="Target port numbers"
    )
    config: dict[str, Any] = Field(..., description="Port configuration to apply")

    @field_validator("port_indices")
    @classmethod
    def _bound_port_indices(cls, v: list[int]) -> list[int]:
        if any(p < 0 for p in v):
            raise ValueError("port_indices must be non-negative")
        # de-dup preserving order so duplicate elements don't multiply PATCH calls
        return list(dict.fromkeys(v))


#: The settings a CLI profile can hold, as its page names them, and the names of
#: ``change_switch_port``. All are on or off.
_CLI_SETTINGS = {
    "spanningTreeEnable": "spanning_tree",
    "lldpMedEnable": "lldp_med",
    "portIsolationEnable": "port_isolation",
    "loopbackDetectEnable": "loopback_detection",
    "flowControlEnable": "flow_control",
}


def _cli_change(config: dict[str, Any]) -> dict[str, bool]:
    """A CLI profile as ``change_switch_port`` takes it; 422 for what it cannot hold.

    The controller drops a name it does not know and answers "Success" (E571).
    """
    wrong = [
        key for key, on in config.items() if key not in _CLI_SETTINGS or not isinstance(on, bool)
    ]
    if wrong or not config:
        raise HTTPException(
            422,
            detail=(
                f"A profile can set {', '.join(_CLI_SETTINGS)}, each to true or false. Nothing "
                f"was sent. Not usable: {', '.join(wrong) or 'an empty profile'}."
            ),
        )
    return {_CLI_SETTINGS[key]: on for key, on in config.items()}


@router.post("/{switch_id}/cli-profile/apply", dependencies=[Depends(limit_page_writes)])
async def apply_cli_profile(
    switch_id: str,
    data: CLIProfileIn,
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("network:write")),
) -> Any:
    """Apply a batch CLI configuration profile to multiple switch ports.

    ``success`` is false when any port failed; ``results`` says which and why.
    """
    # bound the free-form CLI config payload (key-count + nesting depth)
    # before relaying it to the switch — parity with the other passthrough sinks
    # (raises 422 if oversized). Operator-gated + staged downstream, so this is a
    # self-DoS-bound parity fix, not an injection gate.
    _validate_passthrough_config(data.config)
    change = _cli_change(data.config)
    device = await _get_switch(session, switch_id, _org_id(_user), _user)
    adapter = await _get_adapter_for_device(device)
    refuse_without_port_writes(adapter, "the settings of a port")

    try:
        async with adapter:
            done = await _write_ports(
                session,
                device,
                adapter,
                dict.fromkeys(data.port_indices, change),
                actor_id=_user.id,
                feature="switch.port.profile.cli",
                records=await _ports_by_number(session, device),
            )
    except HTTPException:
        raise
    except Exception as e:
        logger.error("CLI profile apply error: %s", e, exc_info=True)
        raise controller_error(e) from e

    await session.commit()
    results = [_port_row(number, result) for number, result in done.items()]
    _refuse_when_nothing_written([*done.values()])
    succeeded = sum(1 for r in results if r["success"])
    return {
        "success": succeeded == len(data.port_indices),
        "profile_name": data.name,
        "total_ports": len(data.port_indices),
        "succeeded": succeeded,
        "failed": len(data.port_indices) - succeeded,
        "results": results,
    }
