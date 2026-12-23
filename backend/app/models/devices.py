# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Device Models
===========================

Models for network devices discovered from controllers.
"""

import logging
import re
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    event,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import AuditMixin, Base, SoftDeleteMixin, UUIDMixin

logger = logging.getLogger(__name__)

if TYPE_CHECKING:
    from app.models.core import Controller, Site


class DeviceType(StrEnum):
    """Device type enumeration."""

    # Network Devices
    SWITCH = "switch"
    ROUTER = "router"
    ACCESS_POINT = "access_point"
    GATEWAY = "gateway"
    FIREWALL = "firewall"

    # Security Devices
    CAMERA = "camera"
    NVR = "nvr"
    DVR = "dvr"
    ACCESS_CONTROL = "access_control"
    INTERCOM = "intercom"

    # VoIP / Telephony
    VOIP_PHONE = "voip_phone"
    PBX = "pbx"

    # Infrastructure
    SERVER = "server"
    HYPERVISOR = "hypervisor"
    IOT = "iot"
    SENSOR = "sensor"
    OTHER = "other"
    # "we could not determine the type", as distinct from OTHER ("a type we
    # recognise but do not model"). Its absence was a live bug: discovery.py
    # referenced DeviceType.UNKNOWN, which raised AttributeError for any device
    # an adapter reported without a type, and several import paths persisted the
    # literal string "unknown" into the column. DeviceStatus has always had this
    # member; DeviceType simply never grew one.
    UNKNOWN = "unknown"


# Vendor / adapter strings that are NOT DeviceType members but arrive at the
# persist boundary anyway. This is by design at the adapter layer: the adapter
# contract declares ``DiscoveredDevice.device_type: str  # ap, switch, router,
# camera, nvr, phone, etc.`` -- a deliberately loose string. The defect was that
# NOTHING translated it before it reached a column whose readers demand the
# strict enum.
_DEVICE_TYPE_ALIASES: dict[str, DeviceType] = {
    # UniFi maps both uap (access point) and ubb (building bridge) to "ap".
    "ap": DeviceType.ACCESS_POINT,
    "accesspoint": DeviceType.ACCESS_POINT,
    "wireless": DeviceType.ACCESS_POINT,
    # FreePBX / Grandstream report handsets as "phone".
    "phone": DeviceType.VOIP_PHONE,
    "voip": DeviceType.VOIP_PHONE,
    "sip_phone": DeviceType.VOIP_PHONE,
    # Hikvision / ONVIF distinguish a PTZ camera; for inventory it is a camera.
    "camera_ptz": DeviceType.CAMERA,
    "ptz": DeviceType.CAMERA,
    "ipcamera": DeviceType.CAMERA,
    # TrueNAS. There is no STORAGE member; a NAS appliance is closest to SERVER.
    "storage": DeviceType.SERVER,
    "nas": DeviceType.SERVER,
    # Controllers discovered as devices.
    "unifi_controller": DeviceType.GATEWAY,
    "omada_controller": DeviceType.GATEWAY,
    "controller": DeviceType.GATEWAY,
    # Common spellings of the real members.
    "access-point": DeviceType.ACCESS_POINT,
    "voip-phone": DeviceType.VOIP_PHONE,
    "access-control": DeviceType.ACCESS_CONTROL,
    # The edge agent's scanners say "iot_device" (E344).
    "iot_device": DeviceType.IOT,
}


def known_device_type(value: object) -> DeviceType | None:
    """``value`` as the device type it names (a type's value or one of its aliases,
    case and spaces aside), or None when it names none."""
    if isinstance(value, DeviceType):
        return value
    raw = str(value).strip().lower().replace(" ", "_") if value is not None else ""
    if not raw:
        return None
    try:
        return DeviceType(raw)
    except ValueError:
        return _DEVICE_TYPE_ALIASES.get(raw)


def normalize_device_type(value: object) -> DeviceType:
    """
    Coerce anything an adapter, import file or agent reports into a DeviceType.

    NEVER raises. That is the point: ``Device.device_type`` is a plain
    ``String(50)`` column, so an unrecognised value is written happily and only
    explodes much later, when a response model declared ``device_type:
    DeviceType`` tries to serialise the row. Before this existed, the two
    failure modes were:

      * ``DeviceType(data.device_type)`` -> ValueError on "ap" / "phone" /
        "storage" / "camera_ptz", which the sync loop caught and turned into a
        silently skipped device. A UniFi access point -- the single most common
        UniFi device -- never appeared in inventory, and the only trace was one
        line in ``stats["errors"]``.
      * arbitrary strings ("unknown", or anything in an import file) written
        straight through, poisoning the row for every later read.

    Unrecognised values fall back to ``OTHER`` and are logged, so a new vendor
    string shows up in the logs as something to add above rather than as a
    missing device nobody can explain.
    """
    if value is None:
        return DeviceType.UNKNOWN
    if isinstance(value, DeviceType):
        return value

    raw = str(value).strip().lower().replace(" ", "_")
    if not raw:
        return DeviceType.UNKNOWN

    try:
        return DeviceType(raw)
    except ValueError:
        pass

    alias = _DEVICE_TYPE_ALIASES.get(raw)
    if alias is not None:
        return alias

    logger.warning(
        "Unrecognised device_type %r; storing as %s. Add an alias in "
        "_DEVICE_TYPE_ALIASES if this is a real vendor type.",
        raw,
        DeviceType.OTHER.value,
    )
    return DeviceType.OTHER


_DEVICE_STATUS_ALIASES: dict[str, str] = {
    # Health rollups. Adapters answer get_device_status() with a HEALTH word,
    # not a reachability word: TrueNAS rolls pool health up to ok/warning/error,
    # and other adapters use up/down/connected. The appliance was reached in
    # order to learn any of these, so "error" is DEGRADED (unhealthy but
    # present), never OFFLINE.
    "ok": "online",
    "up": "online",
    "connected": "online",
    "active": "online",
    "running": "online",
    "warning": "degraded",
    "warn": "degraded",
    "error": "degraded",
    "faulted": "degraded",
    "critical": "degraded",
    # Reachability failures.
    "down": "offline",
    "disconnected": "offline",
    "unreachable": "offline",
    "inactive": "offline",
    # We could not determine the state -- distinct from "it is down".
    "auth_failed": "unknown",
    "pending": "unknown",
}


def normalize_device_status(value: object) -> "DeviceStatus":
    """Coerce an adapter's status word into a DeviceStatus. NEVER raises.

    ``Device.status`` is a plain string column, so an adapter's health word is
    written happily and only misleads later -- "ok" is not DeviceStatus.ONLINE,
    so a healthy device counts as offline in every per-controller total.
    """
    if value is None:
        return DeviceStatus.UNKNOWN
    if isinstance(value, DeviceStatus):
        return value

    raw = str(value).strip().lower().replace(" ", "_")
    if not raw:
        return DeviceStatus.UNKNOWN
    try:
        return DeviceStatus(raw)
    except ValueError:
        pass

    alias = _DEVICE_STATUS_ALIASES.get(raw)
    if alias is not None:
        return DeviceStatus(alias)

    logger.warning(
        "Unrecognised device status %r; storing as unknown. Add an alias in "
        "_DEVICE_STATUS_ALIASES if this is a real adapter value.",
        raw,
    )
    return DeviceStatus.UNKNOWN


class DeviceStatus(StrEnum):
    """Device online status."""

    ONLINE = "online"
    OFFLINE = "offline"
    DEGRADED = "degraded"
    UNKNOWN = "unknown"
    ADOPTING = "adopting"
    PROVISIONING = "provisioning"
    ADOPTION_FAILED = "adoption_failed"


#: How a device's row says that nobody could tell its state: neither online nor offline.
STATE_NOT_KNOWN = (DeviceStatus.UNKNOWN.value, "")


def device_was_seen(status: object) -> bool:
    """Whether a status its controller gave means the device answered, so its
    ``last_seen`` moves: not one reported offline or unknown."""
    return normalize_device_status(status) not in (DeviceStatus.OFFLINE, DeviceStatus.UNKNOWN)


def device_status_after(old: object, new: Any) -> Any:
    """The status to store after a read: ``new``, but a device already offline stays
    offline when the read could not tell (unknown). The stale sweep marks a device not
    seen for 30 minutes offline; writing unknown over it changed it back at every read."""
    unread = normalize_device_status(new) is DeviceStatus.UNKNOWN
    return DeviceStatus.OFFLINE if unread and str(old) == DeviceStatus.OFFLINE else new


_NOT_HEX = re.compile(r"[^0-9A-Fa-f]")
_MAC_SHAPE = re.compile(
    r"[0-9A-Fa-f]{2}([:-]?[0-9A-Fa-f]{2}){5}|([0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}"
)


def device_mac(value: str | None) -> str | None:
    """The one spelling of a MAC on a core device: upper case, with colons.

    ``uq_devices_mac_alive`` compares the text, so a phone imported in lower case and the
    same phone found by a controller made two devices. What is no MAC (a hypervisor's
    name) is kept as it is; an empty value is None."""
    text_value = (value or "").strip()
    if not _MAC_SHAPE.fullmatch(text_value):
        return text_value or None
    digits = _NOT_HEX.sub("", text_value).upper()
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def device_mac_column() -> Any:
    """``Device.mac_address`` in the spelling of :func:`device_mac`, for a comparison: rows
    from before 27.01 may hold lower case or dashes."""
    return func.upper(func.replace(Device.mac_address, "-", ":"))


class ConnectionType(StrEnum):
    """Device connection type."""

    WIRED = "wired"
    WIRELESS = "wireless"
    POE = "poe"
    FIBER = "fiber"


# ===========================================
# Device Model
# ===========================================


class Device(Base, UUIDMixin, AuditMixin, SoftDeleteMixin):
    """
    Device - A network or security device discovered from a controller.

    Devices are synced from external controllers and represent the
    actual hardware in the network.
    """

    __tablename__ = "devices"
    __table_args__ = (
        Index("ix_devices_controller_id", "controller_id"),
        Index("ix_devices_site_id", "site_id"),
        Index("ix_devices_mac", "mac_address"),
        # One ALIVE device per real MAC. The discovery dedup is app-level and
        # races (overlapping syncs miss each other's locked rows) — this is the
        # DB backstop that makes ``discovery._discover_devices_for_controller_impl``'s
        # IntegrityError handler real. Excludes NULL *and* empty-string MACs:
        # adapters that surface a MAC-less "self" device (firewall/gateway) write
        # mac="" and are deduped by the app-level MAC-less fallback, not here.
        # Mirrors the migration's uq_devices_mac_alive so create_all() (tests,
        # dev bootstrap) and alembic agree.
        Index(
            "uq_devices_mac_alive",
            "mac_address",
            unique=True,
            postgresql_where=text(
                "mac_address IS NOT NULL AND mac_address <> '' AND deleted_at IS NULL"
            ),
        ),
        Index("ix_devices_status", "status"),
        Index("ix_devices_type", "device_type"),
        # Mirror the migration's PERF_INDEXES that aren't otherwise on the model,
        # so a create_all() fresh-install (scripts/migrate.py) gets them too —
        # the same model-vs-migration drift class that left uq_devices_mac_alive
        # uncreated on the live DB. (is_active/status/device_type are already
        # indexed via index=True / named indexes above; FKs are NOT auto-indexed
        # by Postgres, and the composite is create_all-invisible without this.)
        Index("ix_devices_type_site_deleted", "device_type", "site_id", "deleted_at"),
        Index("ix_devices_credential_id", "credential_id"),
        Index(
            "ix_devices_external_id",
            "external_id",
            unique=True,
            postgresql_where=text("external_id IS NOT NULL"),
        ),
        {"schema": "devices"},
    )

    # Foreign Keys
    controller_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.controllers.id", ondelete="SET NULL"),
        nullable=True,
    )
    site_id: Mapped[UUID] = mapped_column(
        ForeignKey("core.sites.id", ondelete="CASCADE"),
        nullable=False,
    )

    # Identity
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    mac_address: Mapped[str] = mapped_column(String(17), nullable=True)  # XX:XX:XX:XX:XX:XX
    serial_number: Mapped[str | None] = mapped_column(String(100), nullable=True)
    external_id: Mapped[str | None] = mapped_column(String(255), nullable=True)  # ID in controller

    # Classification
    device_type: Mapped[DeviceType] = mapped_column(String(50), nullable=False)
    model: Mapped[str | None] = mapped_column(String(100), nullable=True)
    manufacturer: Mapped[str | None] = mapped_column(String(100), nullable=True)
    firmware_version: Mapped[str | None] = mapped_column(String(50), nullable=True)

    # Network
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)  # IPv4 or IPv6
    connection_type: Mapped[ConnectionType | None] = mapped_column(String(20), nullable=True)
    vlan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Location
    location: Mapped[str | None] = mapped_column(String(255), nullable=True)
    floor: Mapped[str | None] = mapped_column(String(50), nullable=True)
    room: Mapped[str | None] = mapped_column(String(100), nullable=True)

    # Status
    status: Mapped[DeviceStatus] = mapped_column(
        String(20),
        default=DeviceStatus.UNKNOWN,
        nullable=False,
    )
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    uptime_seconds: Mapped[int | None] = mapped_column(nullable=True)

    # Metrics (latest snapshot)
    cpu_usage_percent: Mapped[float | None] = mapped_column(nullable=True)
    memory_usage_percent: Mapped[float | None] = mapped_column(nullable=True)
    temperature_celsius: Mapped[float | None] = mapped_column(nullable=True)
    # When each figure above (and uptime_seconds) was last measured: set whenever a
    # writer sets the figure (:data:`RESOURCE_MEASURED_AT`). A status refresh moves
    # last_seen without a new reading; the collector stamps a figure with its own
    # time, so an old reading is not recorded again as new (baseline review B14).
    cpu_measured_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    memory_measured_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    temperature_measured_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    uptime_measured_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Extended data (controller-specific)
    device_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, default=dict, nullable=False
    )
    capabilities: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    # Lifecycle (enterprise state machine)
    lifecycle_state: Mapped[str] = mapped_column(
        String(20),
        default="discovered",
        nullable=False,
        comment="FSM state: discovered, adopting, provisioning, managed, updating, offline, error, decommissioned, ignored",
    )
    lifecycle_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    lifecycle_error: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
        comment="Human-readable error when lifecycle_state=error",
    )

    # Management
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    is_managed: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Adoption & Onboarding
    is_adopted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    adopted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    adopted_by: Mapped[UUID | None] = mapped_column(nullable=True)  # user ID who adopted
    driver_id: Mapped[str | None] = mapped_column(String(100), nullable=True)  # matched driver
    credential_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.credentials.id", ondelete="SET NULL"),
        nullable=True,
    )
    discovery_method: Mapped[str | None] = mapped_column(
        String(50), nullable=True
    )  # scanner, controller, agent
    discovery_data: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, nullable=False
    )  # raw scan data

    # Relationships
    controller: Mapped["Controller"] = relationship(
        "Controller",
        back_populates="devices",
    )
    site: Mapped["Site"] = relationship(
        "Site",
        back_populates="devices",
    )
    ports: Mapped[list["DevicePort"]] = relationship(
        "DevicePort",
        back_populates="device",
        cascade="all, delete-orphan",
    )


# ===========================================
# Device Port Model (for switches/APs)
# ===========================================


#: Each resource column of :class:`Device` and the column holding when it was last
#: measured. Setting the figure (a sync, discovery, a status refresh that reports it)
#: stamps its time; a refresh that does not report it leaves the time as it was.
RESOURCE_MEASURED_AT: dict[str, str] = {
    "cpu_usage_percent": "cpu_measured_at",
    "memory_usage_percent": "memory_measured_at",
    "temperature_celsius": "temperature_measured_at",
    "uptime_seconds": "uptime_measured_at",
}


def _stamp_when_measured(column: str, stamp: str) -> None:
    def _measured(target: Device, value: Any, _old: Any, _initiator: Any) -> None:
        if value is not None:
            setattr(target, stamp, datetime.now(UTC))

    event.listen(getattr(Device, column), "set", _measured)


for _column, _stamp in RESOURCE_MEASURED_AT.items():
    _stamp_when_measured(_column, _stamp)


class PortType(StrEnum):
    """Port type enumeration."""

    ETHERNET = "ethernet"
    SFP = "sfp"
    SFP_PLUS = "sfp+"
    QSFP = "qsfp"
    CONSOLE = "console"
    USB = "usb"


class PortStatus(StrEnum):
    """Port status enumeration."""

    UP = "up"
    DOWN = "down"
    DISABLED = "disabled"
    UNKNOWN = "unknown"


class DevicePort(Base, UUIDMixin):
    """
    DevicePort - A physical or logical port on a device.

    Tracks port configuration and statistics.
    """

    __tablename__ = "device_ports"
    __table_args__ = (
        Index("ix_device_ports_device_id", "device_id"),
        Index("ix_device_ports_status", "status"),
        {"schema": "devices"},
    )

    # Foreign Key
    device_id: Mapped[UUID] = mapped_column(
        ForeignKey("devices.devices.id", ondelete="CASCADE"),
        nullable=False,
    )

    # Identity
    port_number: Mapped[int] = mapped_column(nullable=False)
    name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    port_type: Mapped[PortType] = mapped_column(String(20), default=PortType.ETHERNET)

    # Status
    status: Mapped[PortStatus] = mapped_column(
        String(20),
        default=PortStatus.UNKNOWN,
        nullable=False,
    )
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)
    is_poe_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Configuration
    vlan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    speed_mbps: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duplex: Mapped[str | None] = mapped_column(String(20), nullable=True)  # full, half, auto

    # PoE
    poe_power_watts: Mapped[float | None] = mapped_column(nullable=True)
    poe_class: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Statistics (latest)
    tx_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    rx_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    tx_packets: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    rx_packets: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    errors: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    # Connected device (if detected)
    connected_mac: Mapped[str | None] = mapped_column(String(17), nullable=True)
    connected_device_id: Mapped[UUID | None] = mapped_column(nullable=True)

    # Extended data
    port_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    # Relationship
    device: Mapped["Device"] = relationship(
        "Device",
        back_populates="ports",
    )


# ===========================================
# Device Client Model (for wireless clients)
# ===========================================


class DeviceClient(Base, UUIDMixin):
    """
    DeviceClient - A wireless client connected to a device (AP).

    Tracks wireless client connections and statistics.
    """

    __tablename__ = "device_clients"
    __table_args__ = (
        Index("ix_device_clients_device_id", "device_id"),
        Index("ix_device_clients_mac", "mac_address"),
        {"schema": "devices"},
    )

    # Foreign Key
    device_id: Mapped[UUID] = mapped_column(
        ForeignKey("devices.devices.id", ondelete="CASCADE"),
        nullable=False,
    )

    # Identity
    mac_address: Mapped[str] = mapped_column(String(17), nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)

    # Wireless details
    ssid: Mapped[str | None] = mapped_column(String(32), nullable=True)
    band: Mapped[str | None] = mapped_column(String(10), nullable=True)  # 2.4GHz, 5GHz, 6GHz
    channel: Mapped[int | None] = mapped_column(Integer, nullable=True)
    signal_dbm: Mapped[int | None] = mapped_column(Integer, nullable=True)
    noise_dbm: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Connection
    connected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_online: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False, index=True)

    # Statistics
    tx_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    rx_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    tx_rate_mbps: Mapped[float | None] = mapped_column(nullable=True)
    rx_rate_mbps: Mapped[float | None] = mapped_column(nullable=True)

    # Extended data
    client_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    # Relationship
    device: Mapped["Device"] = relationship("Device")


class DiscoveredHost(Base, UUIDMixin, SoftDeleteMixin):
    """A host the agent has SEEN on the network but that hasn't been
    adopted as a managed Device yet.

    Storage backing for `POST /api/v1/discovery/results` (HTTP push)
    and the WS `scan_result` handler in `services/remote_agent.py`.

    Dedup contract: (site_id, mac_address) is unique when mac is non-NULL.
    When mac is NULL (ICMP-only discovery) the row coexists with future
    MAC-keyed observations and is merged at the service layer once a
    MAC appears for the same IP. The dedup is enforced by the partial
    unique index ``uq_discovered_hosts_site_mac``.
    """

    __tablename__ = "discovered_hosts"
    __table_args__ = (
        Index("ix_discovered_hosts_site", "site_id"),
        Index("ix_discovered_hosts_org", "organization_id"),
        Index("ix_discovered_hosts_ip", "ip_address"),
        Index("ix_discovered_hosts_agent", "discovered_by_agent_id"),
        Index("ix_discovered_hosts_last_seen", "last_seen"),
        # Dedup (site_id, mac_address) when MAC is known — mirrors migration
        # 021. Without it on the model, a non-alembic create_all() (e.g. tests)
        # would allow duplicate discovered hosts per (site, mac).
        Index(
            "uq_discovered_hosts_site_mac",
            "site_id",
            "mac_address",
            unique=True,
            postgresql_where=text("mac_address IS NOT NULL AND deleted_at IS NULL"),
        ),
        {"schema": "devices"},
    )

    # Tenant scope
    site_id: Mapped[UUID] = mapped_column(
        ForeignKey("core.sites.id", ondelete="CASCADE"),
        nullable=False,
    )
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"),
        nullable=False,
    )

    # Identity
    mac_address: Mapped[str | None] = mapped_column(String(17), nullable=True)
    ip_address: Mapped[str] = mapped_column(String(45), nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Classification (best guess; not authoritative)
    vendor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    device_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    manufacturer_confidence: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Source attribution
    discovered_by_agent_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("agents.remote_agents.id", ondelete="SET NULL"),
        nullable=True,
    )
    # List of scanner names that have seen this host. e.g. ["arp","mdns","lldp"]
    discovered_via: Mapped[list[str]] = mapped_column(
        JSONB,
        default=list,
        nullable=False,
        server_default=text("'[]'::jsonb"),
    )

    # Rich per-source data
    open_ports: Mapped[list[int]] = mapped_column(
        JSONB,
        default=list,
        nullable=False,
        server_default=text("'[]'::jsonb"),
    )
    services: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        default=dict,
        nullable=False,
        server_default=text("'{}'::jsonb"),
    )
    mdns_services: Mapped[list[str]] = mapped_column(
        JSONB,
        default=list,
        nullable=False,
        server_default=text("'[]'::jsonb"),
    )
    ssdp_info: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    http_title: Mapped[str | None] = mapped_column(String(255), nullable=True)
    http_server: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # L2 topology hints (LLDP/CDP)
    lldp_chassis_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    lldp_port_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    lldp_system_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    lldp_capabilities: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)

    # Heuristic adoption hints
    likely_device_types: Mapped[list[str]] = mapped_column(
        JSONB,
        default=list,
        nullable=False,
        server_default=text("'[]'::jsonb"),
    )
    recommended_driver: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Adoption tracking
    is_adopted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    adopted_device_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("devices.devices.id", ondelete="SET NULL"),
        nullable=True,
    )
    adopted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ignored: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    ignored_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Time bookkeeping
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("now()"),
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("now()"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("now()"),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("now()"),
    )


class TopologyEdge(Base, UUIDMixin, SoftDeleteMixin):
    """L2 topology edge observed by the agent via LLDP/CDP/etc.

    One row per ``(site_id, agent_interface, neighbor_chassis,
    neighbor_port)`` tuple. Re-observations merge by advancing
    ``last_seen``; the dedup index is partial so soft-deleted rows
    don't block the unique constraint.

    Map to a managed Device by setting ``neighbor_device_id`` once an
    operator identifies the LLDP neighbor as a known device. Until
    then the edge is "unmapped" but still queryable from the topology
    view in the UI.
    """

    __tablename__ = "topology_edges"
    __table_args__ = (
        Index("ix_topology_edges_site", "site_id"),
        Index("ix_topology_edges_org", "organization_id"),
        Index("ix_topology_edges_neighbor_chassis", "neighbor_chassis_id"),
        Index("ix_topology_edges_neighbor_device", "neighbor_device_id"),
        Index("ix_topology_edges_last_seen", "last_seen"),
        # Dedup an edge sighting — mirrors migration 022. Without it on the
        # model, a non-alembic create_all() would allow duplicate edges for the
        # same (site, local iface, neighbor chassis, neighbor port).
        Index(
            "uq_topology_edges_dedup",
            "site_id",
            "local_interface",
            "neighbor_chassis_id",
            "neighbor_port_id",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        {"schema": "devices"},
    )

    site_id: Mapped[UUID] = mapped_column(
        ForeignKey("core.sites.id", ondelete="CASCADE"),
        nullable=False,
    )
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"),
        nullable=False,
    )

    # Source attribution
    discovered_by_agent_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("agents.remote_agents.id", ondelete="SET NULL"),
        nullable=True,
    )
    protocol: Mapped[str] = mapped_column(
        String(8),
        nullable=False,
        server_default=text("'lldp'"),
    )

    # Local side (agent host's interface that observed the frame)
    local_interface: Mapped[str] = mapped_column(String(64), nullable=False)

    # Neighbor side (advertised in LLDP/CDP TLVs)
    neighbor_chassis_id: Mapped[str] = mapped_column(String(64), nullable=False)
    neighbor_chassis_subtype: Mapped[str | None] = mapped_column(String(16), nullable=True)
    neighbor_port_id: Mapped[str] = mapped_column(String(64), nullable=False)
    neighbor_port_subtype: Mapped[str | None] = mapped_column(String(16), nullable=True)
    neighbor_port_description: Mapped[str | None] = mapped_column(String(255), nullable=True)
    neighbor_system_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    neighbor_system_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    neighbor_capabilities: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    neighbor_mgmt_address: Mapped[str | None] = mapped_column(String(45), nullable=True)

    vlan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Adoption: cross-link to a managed Device once an operator maps it
    neighbor_device_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("devices.devices.id", ondelete="SET NULL"),
        nullable=True,
    )

    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("now()"),
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("now()"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("now()"),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("now()"),
    )
