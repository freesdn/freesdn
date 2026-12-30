# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Firewall Gateway Schemas
========================================

Pydantic v2 schemas for the gateway integration API.
"""

import ipaddress
import re
from collections.abc import Iterable
from datetime import datetime
from typing import Any, Literal, Self
from uuid import UUID

from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.required_fields import FilledText, StoredDict, StoredList
from app.modules.firewall.adapter_settings import refuse_unusable_parent
from app.modules.firewall.gateway_credentials import pfsense_credential_problem
from app.modules.firewall.sync_interval import GatewaySyncInterval

# ═══════════════════════════════════════════════════════════════════════════════
# Host Validation Utilities
# ═══════════════════════════════════════════════════════════════════════════════

_BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),  # loopback
    ipaddress.ip_network("169.254.0.0/16"),  # link-local / cloud metadata
    ipaddress.ip_network("::1/128"),  # IPv6 loopback
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
    ipaddress.ip_network("0.0.0.0/8"),  # "this" network
]

_BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata.internal",
}

_HOST_RE = re.compile(
    r"^(?!-)[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$"
)


def _addr_in_blocked_network(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True if ``addr`` falls inside any SSRF-blocked network range.

    RFC1918 private ranges are intentionally NOT in ``_BLOCKED_NETWORKS`` —
    legitimate firewalls/gateways live on private LANs in nearly every
    deployment — so this only trips on loopback / link-local (cloud metadata) /
    unspecified, matching the controller-path policy in adapter_base.
    """
    return any(addr in net for net in _BLOCKED_NETWORKS)


def _validate_host_ssrf(host: str) -> str:
    """Validate a host string is safe — blocks SSRF targets.

    For IP literals the address is checked directly against ``_BLOCKED_NETWORKS``.
    A name is not looked up here: a validator runs in the event loop, where a dead
    name server held every other request up (E830). Its addresses are looked up in a
    thread and judged by :func:`refuse_blocked_addresses`, so a name pointing at the
    cloud-metadata IP ``169.254.169.254`` or this host's own loopback is refused too;
    the live connection is additionally pinned to the resolved IP at connect time
    (``adapter_base._pin_controller_host``) to close the DNS-rebinding window.
    """
    host = host.strip()
    if not host:
        raise ValueError("host must not be empty")

    # Block dangerous hostnames
    if host.lower() in _BLOCKED_HOSTNAMES:
        raise ValueError(f"host '{host}' is not allowed")

    # Check if it's an IP address
    try:
        addr = ipaddress.ip_address(host)
        if _addr_in_blocked_network(addr):
            raise ValueError(f"host '{host}' resolves to a blocked network range")
        return host
    except ValueError as e:
        if "blocked network" in str(e):
            raise
        pass  # Not an IP, treat as hostname

    # Validate hostname format
    if not _HOST_RE.match(host):
        raise ValueError(f"host '{host}' is not a valid hostname or IP address")

    return host


def refuse_blocked_addresses(host: str, addresses: Iterable[str], field: str = "host") -> None:
    """422, as from the request's own check, when one of the ``addresses`` of the name in
    ``field`` is blocked. A name without an address passes: it may resolve only later, and
    the check at connect time is the authoritative one."""
    for address in addresses:
        if _addr_in_blocked_network(ipaddress.ip_address(address)):
            said = f"host '{host}' resolves to a blocked network range ({address})"
            raise RequestValidationError(
                [{"type": "value_error", "loc": ("body", field), "msg": f"Value error, {said}"}]
            )


# Characters that are never legitimate in an IP/CIDR/network address field and
# indicate possible shell injection.
_UNSAFE_ADDR_RE = re.compile(r"[;`|$&!(){}\[\]<>'\"\\\x00-\x1f]")

# Loose allowlist: alphanumeric, dots, colons, slashes, dashes, underscores,
# plus the word "any".  This covers IPv4, IPv6, CIDR notation, and interface
# names used on some firewalls.
_SAFE_ADDR_RE = re.compile(r"^[a-zA-Z0-9.:/_-]+$")


# SECURITY (write-path audit, CRITICAL): the free-form ``settings`` dict is
# splatted into the vendor adapter constructor (GatewayService._build_adapter),
# and the firewall adapters read ``direct_write_force`` from their kwargs to
# bypass the ADAPTER_READ_ONLY safety gate. An operator must never be able to set
# that (or any write-gate control) via settings, so these keys are stripped here
# (every settings validator funnels through this) and again at the constructor
# chokepoint. The staged applier sets force itself, in-window.
FORBIDDEN_ADAPTER_SETTINGS = frozenset(
    {
        "direct_write_force",
        "force",
        "read_only",
        "adapter_read_only",
    }
)


def _validate_settings_size(v: dict[str, Any] | None) -> dict[str, Any] | None:
    """Cap free-form ``settings`` JSONB at 32 KiB / 256 keys and strip adapter
    write-gate control keys (see FORBIDDEN_ADAPTER_SETTINGS).

    Gateway / VPN / IDS schemas all expose ``settings: dict[str, Any]``
    to carry vendor-specific knobs. Without caps an admin could stash
    a multi-MB blob that's reloaded on every gateway sync.
    """
    if v is None:
        return v
    v = {k: val for k, val in v.items() if str(k).lower() not in FORBIDDEN_ADAPTER_SETTINGS}
    if len(v) > 256:
        raise ValueError("settings must contain at most 256 keys")
    import json as _json

    size = len(_json.dumps(v, default=str).encode("utf-8"))
    if size > 32 * 1024:
        raise ValueError(f"settings exceeds 32768 bytes (got {size})")
    return v


def _check_pfsense_credentials(model: Any) -> None:
    """Refuse a pfSense credential set the REST API v2 cannot use (422).

    pfSense takes an API key alone (``X-API-Key``) or a local user's username
    and password (HTTP Basic); see ``app.modules.firewall.gateway_credentials``.
    Other vendors keep their existing requirements.
    """
    if model.vendor != "pfsense":
        return
    problem = pfsense_credential_problem(
        api_key=model.api_key,
        api_secret=model.api_secret,
        username=model.username,
        password=model.password,
    )
    if problem:
        raise ValueError(problem)


def _validate_network_address(v: str | None) -> str | None:
    """Validate a firewall network/address field is safe.

    Accepts IPv4, IPv6, CIDR notation, or the keyword "any".
    Rejects values containing shell-injection characters.
    """
    if v is None:
        return v
    v = v.strip()
    if not v:
        return v
    # Cap to keep DoS-shaped payloads out of vendor adapter calls.
    # Real IPv6 + CIDR is < 50 chars; 128 is comfortable headroom.
    if len(v) > 128:
        raise ValueError(f"address too long (max 128 chars): {v[:40]}...")
    if _UNSAFE_ADDR_RE.search(v):
        raise ValueError(f"address contains forbidden characters: {v!r}")
    if not _SAFE_ADDR_RE.match(v):
        raise ValueError(f"address contains invalid characters: {v!r}")
    return v


_ADDRESS_LIST_MAX = 64


def _validate_address_list(v: str | None) -> str | None:
    """A list of addresses in one field (a WireGuard tunnel's addresses, a peer's
    allowed IPs): ``10.9.0.3/32, 10.9.1.0/24``. Each item is checked as one address;
    the list comes back joined by commas alone, the form OPNsense, pfREST (split
    into rows), OpenWrt and RouterOS all take. The single-address check refused any
    list (no comma or space in its allowlist), so a peer with two allowed IPs could
    not be added or edited."""
    if v is None:
        return v
    items = v.replace(",", " ").split()
    if len(items) > _ADDRESS_LIST_MAX:
        raise ValueError(f"too many addresses (max {_ADDRESS_LIST_MAX})")
    return ",".join(_validate_network_address(item) or "" for item in items)


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Connection
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayConnectionCreate(BaseModel):
    """Create a new gateway connection."""

    name: FilledText = Field(..., min_length=1, max_length=255)
    description: str | None = None
    vendor: str = Field(..., pattern=r"^(opnsense|pfsense|mikrotik|openwrt)$")
    host: str = Field(..., min_length=1, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)
    verify_ssl: bool = True
    site_id: UUID | None = None

    # Credentials
    api_key: str | None = Field(default=None, min_length=1)  # opnsense / pfsense (key alone)
    api_secret: str | None = Field(default=None, min_length=1)  # opnsense only
    username: str | None = Field(default=None, min_length=1)  # mikrotik / openwrt / pfsense
    password: str | None = Field(default=None, min_length=1)  # mikrotik / openwrt / pfsense

    # Sync
    sync_enabled: bool = True
    sync_interval_seconds: GatewaySyncInterval = Field(default=300, validate_default=True)
    settings: dict[str, Any] = Field(default_factory=dict)

    @field_validator("vendor")
    @classmethod
    def validate_vendor(cls, v: str) -> str:
        if v not in ("opnsense", "pfsense", "mikrotik", "openwrt"):
            raise ValueError("vendor must be opnsense, pfsense, mikrotik, or openwrt")
        return v

    @field_validator("host")
    @classmethod
    def validate_host(cls, v: str) -> str:
        return _validate_host_ssrf(v)

    @field_validator("settings")
    @classmethod
    def _v_settings(cls, v: dict[str, Any]) -> dict[str, Any]:
        refuse_unusable_parent(v)
        return _validate_settings_size(v) or {}

    @model_validator(mode="after")
    def _v_pfsense_credentials(self) -> Self:
        _check_pfsense_credentials(self)
        return self


class GatewayPreflightRequest(BaseModel):
    """Describe a prospective staged write to assess BEFORE staging it.

    No mutation and (currently) no device call — the assessor classifies the
    operation's destructiveness so an operator can see whether it will require
    ``confirmed=true`` at apply time.
    """

    feature: str = Field(..., max_length=128, description="e.g. opnsense.firewall.rule")
    operation: str = Field("create", max_length=32, description="create | update | delete")
    payload: dict[str, Any] = Field(
        default_factory=dict,
        description="The change payload the staged write would carry (target_id, etc.)",
    )


class GatewayPreflightResponse(BaseModel):
    feature: str
    operation: str
    risk: str = Field(..., description="safe | destructive | catastrophic")
    requires_confirmation: bool = Field(
        ..., description="True => the staged change must carry confirmed=true to apply"
    )
    warnings: list[str] = []
    impact: dict[str, Any] = {}


class GatewayConnectionUpdate(BaseModel):
    """Partial update of a gateway connection."""

    vendor: str | None = Field(
        default=None, description="Cannot be changed: refused unless it is the gateway's own."
    )
    name: str | None = Field(default=None, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    host: str | None = Field(default=None, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)
    verify_ssl: bool | None = None
    site_id: UUID | None = None

    # Credential updates (optional). Caps match the credentials baseline.
    api_key: str | None = Field(default=None, max_length=512)
    api_secret: str | None = Field(default=None, max_length=16384)
    username: str | None = Field(default=None, max_length=255)
    password: str | None = Field(default=None, max_length=16384)

    # Sync
    sync_enabled: bool | None = None
    sync_interval_seconds: GatewaySyncInterval | None = None
    settings: dict[str, Any] | None = None

    @field_validator("host")
    @classmethod
    def validate_host(cls, v: str | None) -> str | None:
        if v is not None:
            return _validate_host_ssrf(v)
        return v

    @field_validator("settings")
    @classmethod
    def _v_settings(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        refuse_unusable_parent(v)
        return _validate_settings_size(v)


class GatewayConnectionResponse(BaseModel):
    """Public representation of a gateway connection."""

    id: UUID
    org_id: UUID
    site_id: UUID | None
    device_id: UUID | None

    name: str
    description: str | None
    vendor: str
    host: str
    port: int
    verify_ssl: bool

    # Never expose raw credentials
    has_credentials: bool = True

    sync_enabled: bool
    sync_interval_seconds: int
    sync_status: str
    last_sync_at: datetime | None
    last_sync_error: str | None
    last_sync_duration_ms: int | None

    is_online: bool
    last_seen_at: datetime | None

    detected_version: str | None
    detected_hostname: str | None
    detected_model: str | None

    settings: dict[str, Any]

    created_at: datetime
    updated_at: datetime | None

    class Config:
        from_attributes = True


class GatewayConnectionListResponse(BaseModel):
    """Paginated list of gateway connections."""

    items: list[GatewayConnectionResponse]
    total: int


# ═══════════════════════════════════════════════════════════════════════════════
# Connection Test
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayTestRequest(BaseModel):
    """Test connection without persisting."""

    vendor: str = Field(..., pattern=r"^(opnsense|pfsense|mikrotik|openwrt)$")
    host: str = Field(..., min_length=1, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)
    verify_ssl: bool = True

    api_key: str | None = Field(default=None, min_length=1)
    api_secret: str | None = Field(default=None, min_length=1)
    username: str | None = Field(default=None, min_length=1)
    password: str | None = Field(default=None, min_length=1)

    @field_validator("host")
    @classmethod
    def validate_host(cls, v: str) -> str:
        return _validate_host_ssrf(v)

    @model_validator(mode="after")
    def _v_pfsense_credentials(self) -> Self:
        _check_pfsense_credentials(self)
        return self


class GatewayTestOverride(BaseModel):
    """Optional overrides for testing an ALREADY-SAVED gateway against its
    stored credentials. ONLY ``verify_ssl`` may be overridden — the test always
    connects to the gateway's STORED host/port. (a host/port
    override would replay the decrypted stored credentials to a caller-chosen
    destination, letting a low-priv viewer exfiltrate the firewall's admin
    secrets. To test an edited host/port before saving, use the unsaved
    POST /gateways/test endpoint, which is firewall.manage_rules-gated and
    requires the caller to re-supply credentials.)
    """

    verify_ssl: bool | None = None


class GatewayTestResponse(BaseModel):
    """Result of a connection test."""

    success: bool
    message: str
    vendor: str | None = None
    hostname: str | None = None
    version: str | None = None
    model: str | None = None
    latency_ms: int | None = None


# ═══════════════════════════════════════════════════════════════════════════════
# Sync
# ═══════════════════════════════════════════════════════════════════════════════


class GatewaySyncRequest(BaseModel):
    """Trigger a manual sync."""

    full_sync: bool = False  # if True, re-pull everything


class GatewaySyncResponse(BaseModel):
    """A finished manual sync: FreeSDN read the gateway's status. A failed sync is a
    502 with the reason, not this model."""

    status: Literal["success"]
    duration_ms: int
    # A full rule sync into FreeSDN's own models is not offered yet: a caller who
    # asked for one is told it did not happen.
    full_sync_requested: bool
    full_sync_performed: bool
    hostname: str | None = None
    version: str | None = None


class GatewaySyncLogResponse(BaseModel):
    """Single sync log entry."""

    id: UUID
    gateway_id: UUID
    started_at: datetime
    finished_at: datetime | None
    duration_ms: int | None
    status: str
    error: str | None
    items_synced: int
    items_failed: int
    details: dict[str, Any]

    class Config:
        from_attributes = True


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Status / Dashboard
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayStatusResponse(BaseModel):
    """Live status pulled from the gateway."""

    gateway_id: UUID
    vendor: str
    is_online: bool
    system: dict[str, Any] = Field(default_factory=dict)
    interfaces: dict[str, Any] | list[Any] = Field(default_factory=dict)
    gateways: dict[str, Any] | list[Any] = Field(default_factory=dict)
    services: dict[str, Any] | list[Any] = Field(default_factory=dict)
    uptime: str | None = None
    cpu_load: float | None = None
    memory_usage_pct: float | None = None


class GatewayFirewallRulesResponse(BaseModel):
    """Firewall rules pulled from the gateway."""

    gateway_id: UUID
    vendor: str
    rules: list[dict[str, Any]]
    total: int


class GatewayNATRulesResponse(BaseModel):
    """NAT rules from the gateway."""

    gateway_id: UUID
    vendor: str
    rules: list[dict[str, Any]]
    total: int


class GatewayVPNStatusResponse(BaseModel):
    """VPN status from the gateway."""

    gateway_id: UUID
    vendor: str
    tunnels: dict[str, Any]


class GatewayDHCPResponse(BaseModel):
    """DHCP leases from the gateway."""

    gateway_id: UUID
    vendor: str
    leases: list[dict[str, Any]]
    total: int


class GatewayDNSResponse(BaseModel):
    """DNS entries from the gateway."""

    gateway_id: UUID
    vendor: str
    entries: list[dict[str, Any]] | dict[str, Any]


class GatewayServicesResponse(BaseModel):
    """Services from the gateway."""

    gateway_id: UUID
    vendor: str
    services: list[dict[str, Any]] | dict[str, Any]


class GatewayInterfacesResponse(BaseModel):
    """Interfaces from the gateway."""

    gateway_id: UUID
    vendor: str
    interfaces: list[dict[str, Any]] | dict[str, Any]
    statistics: list[dict[str, Any]] | dict[str, Any] = Field(default_factory=dict)


# ═══════════════════════════════════════════════════════════════════════════════
# Rule Push (Tier A)
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayWriteRequest(BaseModel):
    """A gateway write body: unknown fields are refused, never dropped.

    The gateway dialogs once sent ``source`` / ``destination`` for a rule whose
    API fields are ``source_address`` / ``dest_address``; the API dropped them and
    created the rule for any source and any destination. A misnamed field now
    fails the request (422) instead of widening what reaches the firewall.
    """

    model_config = ConfigDict(extra="forbid")


class GatewayRulePushRequest(GatewayWriteRequest):
    """Push a firewall rule to the gateway."""

    action: str = Field(..., pattern=r"^(allow|deny|reject|pass|block)$")
    protocol: str = Field(default="any")
    source_address: str | None = None
    source_port: str | None = None
    dest_address: str | None = None
    dest_port: str | None = None
    description: str | None = None
    enabled: bool = True
    log: bool = False
    interface: str | None = None  # pfSense / OPNsense interface name
    chain: str | None = None  # MikroTik chain (input/forward/output)
    # OPNsense only: the rule's place in the order, lowest first. Left out,
    # OPNsense puts a new rule after every existing one, where a block rule
    # does nothing for traffic an earlier rule already passes.
    sequence: int | None = Field(default=None, ge=1, le=999999)

    @field_validator("source_address", "dest_address")
    @classmethod
    def validate_addresses(cls, v: str | None) -> str | None:
        return _validate_network_address(v)


class GatewayRuleUpdateRequest(GatewayWriteRequest):
    """Edit a firewall rule on the gateway: only the fields the request names change.

    The edit route used the push body, so every edit had to name an action, and the
    edit dialog could not change a description or a port without restating it. Every
    field is optional now. The service sends the vendor keys of the fields named here
    and nothing else (``GatewayService._translate_rule_to_vendor``), so a field
    left out, the action included, keeps the rule's value on the firewall. A null
    source or destination address or port clears that match (any); a null anywhere
    else changes nothing. An edit that names nothing is refused.
    """

    action: str | None = Field(default=None, pattern=r"^(allow|deny|reject|pass|block)$")
    protocol: str | None = None
    source_address: str | None = None
    source_port: str | None = None
    dest_address: str | None = None
    dest_port: str | None = None
    description: str | None = None
    enabled: bool | None = None
    log: bool | None = None
    interface: str | None = None  # pfSense / OPNsense interface name
    chain: str | None = None  # MikroTik chain (input/forward/output)
    sequence: int | None = Field(default=None, ge=1, le=999999)  # OPNsense only
    opened: dict[str, Any] | None = Field(
        default=None,
        description=(
            "The row as the page read it from the gateway's list, sent back unchanged. "
            "The edit is then written only if the firewall still holds that row as it "
            "was: a change made on the firewall since (traffic counters aside) answers "
            "409 and nothing is written. Left out, the edit is written as before."
        ),
    )

    @field_validator("source_address", "dest_address")
    @classmethod
    def validate_addresses(cls, v: str | None) -> str | None:
        return _validate_network_address(v)

    @model_validator(mode="after")
    def names_something(self) -> Self:
        if not self.model_fields_set - {"opened"}:
            raise ValueError("The edit names nothing to change")
        return self


class GatewayRulePushResponse(BaseModel):
    """Result of pushing a rule."""

    success: bool
    message: str
    # UUID for OPNsense, the rule tracker for pfSense, *id for MikroTik
    vendor_rule_id: str | None = None
    applied: bool = False  # whether changes were auto-applied


# ═══════════════════════════════════════════════════════════════════════════════
# Summary / Stats
# ═══════════════════════════════════════════════════════════════════════════════


class GatewaySummaryResponse(BaseModel):
    """Summary stats across all gateways."""

    total_gateways: int
    online: int
    offline: int
    sync_success: int
    sync_failed: int
    sync_idle: int = 0
    sync_never: int = 0
    #: Neither reached nor read yet; not among ``offline``.
    never_asked: int = 0
    by_vendor: dict[str, int] = Field(default_factory=dict)


# ═══════════════════════════════════════════════════════════════════════════════
# Firewall Rule Schemas
# ═══════════════════════════════════════════════════════════════════════════════


class FirewallRuleCreate(BaseModel):
    """Create a firewall rule."""

    device_id: UUID
    name: str = Field(..., min_length=1, max_length=255)
    # description gets propagated into the vendor's rule comment field
    # on push; 2000 chars is plenty without filling vendor UIs.
    description: str | None = Field(default=None, max_length=2000)
    rule_order: int = Field(default=100, ge=0, le=100_000)
    source_address: str | None = None
    # Port specs (e.g. "8080" / "1024-2000" / "any") never legitimately
    # exceed 64 chars.
    source_port: str | None = Field(default=None, max_length=64)
    dest_address: str | None = None
    dest_port: str | None = Field(default=None, max_length=64)
    source_zone: str | None = Field(default=None, max_length=64)
    dest_zone: str | None = Field(default=None, max_length=64)
    protocol: str = Field(default="any", max_length=16)
    action: str = Field(..., pattern=r"^(allow|deny|reject|log)$")
    is_enabled: bool = True
    log_enabled: bool = False

    @field_validator("source_address", "dest_address")
    @classmethod
    def validate_addresses(cls, v: str | None) -> str | None:
        return _validate_network_address(v)


class FirewallRuleUpdate(BaseModel):
    """Update a firewall rule (partial)."""

    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    rule_order: int | None = Field(default=None, ge=0, le=100_000)
    source_address: str | None = None
    source_port: str | None = Field(default=None, max_length=64)
    dest_address: str | None = None
    dest_port: str | None = Field(default=None, max_length=64)
    source_zone: str | None = Field(default=None, max_length=64)
    dest_zone: str | None = Field(default=None, max_length=64)
    protocol: str | None = Field(default=None, max_length=16)
    action: str | None = Field(default=None, pattern=r"^(allow|deny|reject|log)$")
    is_enabled: bool | None = None
    log_enabled: bool | None = None

    @field_validator("source_address", "dest_address")
    @classmethod
    def validate_addresses(cls, v: str | None) -> str | None:
        return _validate_network_address(v)


class FirewallRuleResponse(BaseModel):
    """Firewall rule response."""

    model_config = {"from_attributes": True}

    id: UUID
    device_id: UUID
    name: str
    description: str | None = None
    rule_order: int = 0
    source_address: str | None = None
    source_port: str | None = None
    dest_address: str | None = None
    dest_port: str | None = None
    source_zone: str | None = None
    dest_zone: str | None = None
    protocol: str = "any"
    action: str
    is_enabled: bool = True
    hit_count: int = 0
    log_enabled: bool = False
    created_at: datetime | None = None
    updated_at: datetime | None = None


class FirewallRuleListResponse(BaseModel):
    """Paginated firewall rule list."""

    items: list[FirewallRuleResponse]
    total: int


# ═══════════════════════════════════════════════════════════════════════════════
# NAT Rule Schemas
# ═══════════════════════════════════════════════════════════════════════════════


class NATRuleCreate(BaseModel):
    """Create a NAT rule."""

    device_id: UUID
    name: str = Field(..., min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    nat_type: str = Field(..., pattern=r"^(snat|dnat|masquerade|redirect)$")
    original_address: str | None = None
    original_port: str | None = Field(default=None, max_length=64)
    translated_address: str | None = None
    translated_port: str | None = Field(default=None, max_length=64)
    protocol: str = Field(default="tcp", max_length=16)
    # Interface names are short (eth0 / ge-0/0/0 / lan); 64 is generous.
    interface: str | None = Field(default=None, max_length=64)
    is_enabled: bool = True

    @field_validator("original_address", "translated_address")
    @classmethod
    def validate_addresses(cls, v: str | None) -> str | None:
        return _validate_network_address(v)


class NATRuleUpdate(BaseModel):
    """Update a NAT rule (partial)."""

    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    nat_type: str | None = Field(default=None, pattern=r"^(snat|dnat|masquerade|redirect)$")
    original_address: str | None = None
    original_port: str | None = Field(default=None, max_length=64)
    translated_address: str | None = None
    translated_port: str | None = Field(default=None, max_length=64)
    protocol: str | None = Field(default=None, max_length=16)
    interface: str | None = Field(default=None, max_length=64)
    is_enabled: bool | None = None

    @field_validator("original_address", "translated_address")
    @classmethod
    def validate_addresses(cls, v: str | None) -> str | None:
        return _validate_network_address(v)


class NATRuleResponse(BaseModel):
    """NAT rule response."""

    model_config = {"from_attributes": True}

    id: UUID
    device_id: UUID
    name: str
    description: str | None = None
    nat_type: str
    original_address: str | None = None
    original_port: str | None = None
    translated_address: str | None = None
    translated_port: str | None = None
    protocol: str = "tcp"
    interface: str | None = None
    is_enabled: bool = True
    created_at: datetime | None = None
    updated_at: datetime | None = None


class NATRuleListResponse(BaseModel):
    """Paginated NAT rule list."""

    items: list[NATRuleResponse]
    total: int


# ═══════════════════════════════════════════════════════════════════════════════
# VPN Tunnel Schemas
# ═══════════════════════════════════════════════════════════════════════════════


class VPNTunnelCreate(BaseModel):
    """Create a VPN tunnel."""

    device_id: UUID
    name: str = Field(..., min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=2000)
    vpn_type: str = Field(..., pattern=r"^(ipsec|openvpn|wireguard|l2tp)$")
    remote_address: str | None = None
    # IDs are short identifiers (FQDN / keyid / email-style)
    remote_id: str | None = Field(default=None, max_length=255)
    local_address: str | None = None
    local_id: str | None = Field(default=None, max_length=255)
    # Cap subnet lists to a realistic count (a few dozen at most for
    # large VPN policies; 64 leaves headroom).
    local_subnets: list[str] = Field(default_factory=list, max_length=64)
    remote_subnets: list[str] = Field(default_factory=list, max_length=64)
    auth_type: str = Field(default="psk", max_length=32)
    status: str = Field(default="down", max_length=32)
    is_enabled: bool = True
    settings: dict[str, Any] = Field(default_factory=dict)

    @field_validator("remote_address", "local_address")
    @classmethod
    def validate_addresses(cls, v: str | None) -> str | None:
        return _validate_network_address(v)

    @field_validator("local_subnets", "remote_subnets")
    @classmethod
    def validate_subnets(cls, v: list[str]) -> list[str]:
        for item in v:
            _validate_network_address(item)
        return v

    @field_validator("settings")
    @classmethod
    def _v_settings(cls, v: dict[str, Any]) -> dict[str, Any]:
        return _validate_settings_size(v) or {}


class VPNTunnelUpdate(BaseModel):
    """Update a VPN tunnel (partial)."""

    name: str | None = None
    description: str | None = None
    vpn_type: str | None = None
    remote_address: str | None = None
    remote_id: str | None = None
    local_address: str | None = None
    local_id: str | None = None
    local_subnets: list[str] | None = None
    remote_subnets: list[str] | None = None
    auth_type: str | None = None
    status: str | None = None
    is_enabled: bool | None = None
    settings: dict[str, Any] | None = None

    @field_validator("remote_address", "local_address")
    @classmethod
    def validate_addresses(cls, v: str | None) -> str | None:
        return _validate_network_address(v)

    @field_validator("local_subnets", "remote_subnets")
    @classmethod
    def validate_subnets(cls, v: list[str] | None) -> list[str] | None:
        if v is not None:
            for item in v:
                _validate_network_address(item)
        return v


class VPNTunnelResponse(BaseModel):
    """VPN tunnel response."""

    model_config = {"from_attributes": True}

    id: UUID
    device_id: UUID
    name: str
    description: str | None = None
    vpn_type: str
    remote_address: str | None = None
    remote_id: str | None = None
    local_address: str | None = None
    local_id: str | None = None
    local_subnets: StoredList = Field(default_factory=list)
    remote_subnets: StoredList = Field(default_factory=list)
    auth_type: str = "psk"
    status: str = "down"
    is_enabled: bool = True
    last_connected: datetime | None = None
    bytes_in: int = 0
    bytes_out: int = 0
    settings: StoredDict = Field(default_factory=dict)
    created_at: datetime | None = None
    updated_at: datetime | None = None


class VPNTunnelListResponse(BaseModel):
    """Paginated VPN tunnel list."""

    items: list[VPNTunnelResponse]
    total: int


# ═══════════════════════════════════════════════════════════════════════════════
# IDS Alert Response
# ═══════════════════════════════════════════════════════════════════════════════


class IDSAlertResponse(BaseModel):
    """IDS/IPS alert response."""

    model_config = {"from_attributes": True}

    id: UUID
    device_id: UUID | None = None
    # Where its firewall is: whether the caller may acknowledge it is decided there (E1547).
    site_id: UUID | None = None
    signature_id: str | None = None
    signature_name: str
    category: str | None = None
    severity: str
    timestamp: datetime
    source_ip: str | None = None
    source_port: int | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    protocol: str | None = None
    action_taken: str | None = None
    description: str | None = None
    is_acknowledged: bool = False
    acknowledged_by: UUID | None = None
    acknowledged_at: datetime | None = None


class IDSAlertListResponse(BaseModel):
    """Paginated IDS alert list."""

    items: list[IDSAlertResponse]
    total: int


class IDSAlertStatsResponse(BaseModel):
    """IDS alert statistics."""

    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    unacknowledged: int = 0


# ═══════════════════════════════════════════════════════════════════════════════
# Firewall Log Response
# ═══════════════════════════════════════════════════════════════════════════════


class FirewallLogResponse(BaseModel):
    """Firewall log entry response."""

    model_config = {"from_attributes": True}

    id: UUID
    device_id: UUID | None = None
    rule_id: UUID | None = None
    timestamp: datetime
    source_ip: str | None = None
    source_port: int | None = None
    source_zone: str | None = None
    dest_ip: str | None = None
    dest_port: int | None = None
    dest_zone: str | None = None
    protocol: str | None = None
    action: str
    bytes_sent: int | None = None
    bytes_received: int | None = None
    application: str | None = None


class FirewallLogListResponse(BaseModel):
    """Paginated firewall log list."""

    items: list[FirewallLogResponse]
    total: int


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — DNS
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayDNSOverridesResponse(BaseModel):
    """DNS host overrides from the gateway."""

    gateway_id: UUID
    vendor: str
    overrides: list[dict[str, Any]]
    count: int = 0


class GatewayDNSDomainOverridesResponse(BaseModel):
    """DNS domain overrides from the gateway."""

    gateway_id: UUID
    vendor: str
    domain_overrides: list[dict[str, Any]]
    count: int = 0


class DNSOverrideRequest(GatewayWriteRequest):
    """Create/update a DNS host override."""

    hostname: str = Field(..., min_length=1, max_length=255)
    domain: str = Field(..., min_length=1, max_length=255)
    server: str = Field(..., min_length=1)
    description: str | None = None
    enabled: bool = True


class DNSDomainOverrideRequest(GatewayWriteRequest):
    """Create/update a DNS domain override."""

    domain: str = Field(..., min_length=1, max_length=255)
    server: str = Field(..., min_length=1)
    description: str | None = None
    enabled: bool = True


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — DHCP static mappings
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayDHCPStaticMappingsResponse(BaseModel):
    """DHCP static mappings from the gateway."""

    gateway_id: UUID
    vendor: str
    static_mappings: list[dict[str, Any]]
    count: int = 0


class DHCPStaticMappingRequest(GatewayWriteRequest):
    """Create/update a DHCP static mapping."""

    mac_address: str = Field(..., min_length=1, max_length=17)
    ip_address: str = Field(..., min_length=1)
    hostname: str | None = None
    description: str | None = None
    # The DHCP server (interface) the mapping belongs to, e.g. ``lan``.
    interface: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9_.-]*$")

    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, v: str) -> str:
        result = _validate_network_address(v)
        assert result is not None
        return result


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Port Forwards (DNAT)
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayPortForwardsResponse(BaseModel):
    """Port forward rules from the gateway."""

    gateway_id: UUID
    vendor: str
    port_forwards: list[dict[str, Any]]
    count: int = 0


class PortForwardRequest(GatewayWriteRequest):
    """Create/update a port forward rule."""

    interface: str = "wan"
    protocol: str = "tcp"
    source_net: str | None = None
    source_port: str | None = None
    destination_port: str = Field(..., min_length=1)
    target_ip: str = Field(..., min_length=1)
    target_port: str = Field(..., min_length=1)
    description: str | None = None
    enabled: bool = True
    log: bool = False

    @field_validator("target_ip", "source_net")
    @classmethod
    def validate_addresses(cls, v: str | None) -> str | None:
        return _validate_network_address(v)


class PortForwardUpdateRequest(PortForwardRequest):
    """Update a port forward rule: the whole form, and the row as read."""

    opened: dict[str, Any] | None = Field(
        default=None,
        description=(
            "The row as the page read it from the gateway's list, sent back unchanged. "
            "The edit is then written only if the firewall still holds that row as it "
            "was: a change made on the firewall since (traffic counters aside) answers "
            "409 and nothing is written. Left out, the edit is written as before."
        ),
    )


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Source NAT
# ═══════════════════════════════════════════════════════════════════════════════


class SourceNATRuleRequest(GatewayWriteRequest):
    """Create/update a source NAT rule."""

    interface: str = Field(
        default="wan", description="A new rule has to name it: an empty body made one on WAN"
    )
    protocol: str = "any"
    source_net: str | None = None
    source_port: str | None = None
    destination_net: str | None = None
    destination_port: str | None = None
    target: str = ""
    description: str | None = None
    enabled: bool = True

    @field_validator("source_net", "destination_net", "target")
    @classmethod
    def validate_addresses(cls, v: str | None) -> str | None:
        return _validate_network_address(v)


class SourceNATRuleUpdateRequest(SourceNATRuleRequest):
    """Update a source NAT rule: the fields to change, and the row as read."""

    opened: dict[str, Any] | None = Field(
        default=None,
        description=(
            "The row as the page read it from the gateway's list, sent back unchanged. "
            "The edit is then written only if the firewall still holds that row as it "
            "was: a change made on the firewall since (traffic counters aside) answers "
            "409 and nothing is written. Left out, the edit is written as before."
        ),
    )


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Aliases
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayAliasesResponse(BaseModel):
    """Firewall aliases from the gateway."""

    gateway_id: UUID
    vendor: str
    aliases: list[dict[str, Any]]
    count: int = 0


class AliasRequest(GatewayWriteRequest):
    """Create/update a firewall alias."""

    name: str = Field(..., min_length=1, max_length=255)
    alias_type: str = "host"
    content: list[str] = Field(default_factory=list)
    description: str | None = None
    enabled: bool = True
    proto: str | None = None


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — WireGuard
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayWireGuardResponse(BaseModel):
    """WireGuard status from the gateway."""

    gateway_id: UUID
    vendor: str
    servers: list[dict[str, Any]] = Field(default_factory=list)
    peers: list[dict[str, Any]] = Field(default_factory=list)
    handshakes: dict[str, Any] | list[Any] = Field(default_factory=dict)
    count: int = 0


class WireGuardServerRequest(GatewayWriteRequest):
    """Create/update a WireGuard server."""

    name: str = Field(..., min_length=1, max_length=255)
    listen_port: int = Field(default=51820, ge=1, le=65535)
    tunnel_address: str = ""
    dns_servers: str | None = None
    enabled: bool = True

    @field_validator("tunnel_address")
    @classmethod
    def validate_tunnel_address(cls, v: str | None) -> str | None:
        return _validate_address_list(v)


class WireGuardPeerRequest(GatewayWriteRequest):
    """Create/update a WireGuard peer."""

    name: str = Field(..., min_length=1, max_length=255)
    public_key: str = ""
    tunnel_address: str = ""
    endpoint_address: str | None = None
    endpoint_port: int | None = Field(default=None, ge=1, le=65535)
    keepalive: int | None = None
    preshared_key: str | None = None
    enabled: bool = True
    # The WireGuard server the peer belongs to: its id in the WireGuard table
    # (OPNsense server uuid, OpenWrt interface). OPNsense left a peer without it
    # attached to no server; OpenWrt put it on ``wg0`` whether or not it existed.
    server: str | None = Field(default=None, max_length=255, pattern=r"^[A-Za-z0-9_.:-]*$")

    @field_validator("public_key", "preshared_key")
    @classmethod
    def strip_key(cls, v: str | None) -> str | None:
        """A pasted key often has a space or a line end around it."""
        return v.strip() if v else v

    @field_validator("tunnel_address")
    @classmethod
    def validate_tunnel_address(cls, v: str | None) -> str | None:
        return _validate_address_list(v)

    @field_validator("endpoint_address")
    @classmethod
    def validate_endpoint_address(cls, v: str | None) -> str | None:
        return _validate_network_address(v)


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — OpenVPN
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayOpenVPNResponse(BaseModel):
    """OpenVPN status from the gateway."""

    gateway_id: UUID
    vendor: str
    instances: list[dict[str, Any]] | dict[str, Any] = Field(default_factory=list)
    sessions: list[dict[str, Any]] | dict[str, Any] = Field(default_factory=list)


class OpenVPNInstanceRequest(GatewayWriteRequest):
    """Create/update an OpenVPN instance."""

    description: str = ""
    role: str = "server"
    protocol: str = "udp"
    port: int | None = Field(default=None, ge=1, le=65535)
    dev_type: str = "tun"
    enabled: bool = True
    # A server's tunnel network (IPv4 CIDR, e.g. 10.8.0.0/24). OPNsense requires one.
    tunnel_network: str | None = Field(default=None, max_length=64)
    # The firewall's certificate by its reference id (the certificates list's
    # ``refid``). OPNsense requires one signed by a CA in its trust store for a
    # server, and a certificate or a CA for a client.
    certificate: str | None = Field(default=None, max_length=64)
    # A client's server address.
    remote: str | None = Field(default=None, max_length=255)


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — IPsec
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayIPsecResponse(BaseModel):
    """IPsec status from the gateway."""

    gateway_id: UUID
    vendor: str
    phase1: list[dict[str, Any]] | dict[str, Any] = Field(default_factory=list)
    phase2: list[dict[str, Any]] | dict[str, Any] = Field(default_factory=list)
    sad: list[dict[str, Any]] | dict[str, Any] = Field(default_factory=list)
    spd: list[dict[str, Any]] | dict[str, Any] = Field(default_factory=list)


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Static Routes
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayStaticRoutesResponse(BaseModel):
    """Static routes from the gateway."""

    gateway_id: UUID
    vendor: str
    routes: list[dict[str, Any]]
    count: int = 0


class GatewayRoutingTableResponse(BaseModel):
    """Kernel routing table from the gateway."""

    gateway_id: UUID
    vendor: str
    routing_table: list[dict[str, Any]]
    count: int = 0


class StaticRouteRequest(GatewayWriteRequest):
    """Create/update a static route."""

    network: str = Field(..., min_length=1)
    gateway: str = Field(..., min_length=1)
    description: str | None = None
    enabled: bool = True
    interface: str | None = Field(
        default=None,
        max_length=32,
        pattern=r"^[A-Za-z0-9_]+$",
        description=(
            "OpenWrt: the logical interface the route uses (lan, wan, ...); lan when "
            "left out. Other gateways route by their gateway and ignore it."
        ),
    )

    @field_validator("network", "gateway")
    @classmethod
    def validate_addresses(cls, v: str) -> str:
        result = _validate_network_address(v)
        assert result is not None  # these are required fields
        return result


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — ARP
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayARPResponse(BaseModel):
    """ARP table from the gateway."""

    gateway_id: UUID
    vendor: str
    arp_entries: list[dict[str, Any]]
    count: int = 0


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Gateways (WAN health)
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayHealthResponse(BaseModel):
    """WAN gateway health from the device."""

    gateway_id: UUID
    vendor: str
    gateways: list[dict[str, Any]]
    count: int = 0


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — IDS/IPS
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayIDSSettingsResponse(BaseModel):
    """IDS/IPS settings from the gateway."""

    gateway_id: UUID
    vendor: str
    enabled: bool = False
    ips_mode: bool = False
    interfaces: list[str] = Field(default_factory=list)
    settings: dict[str, Any] = Field(default_factory=dict)


class GatewayIDSAlertsResponse(BaseModel):
    """IDS/IPS alerts from the gateway."""

    gateway_id: UUID
    vendor: str
    alerts: list[dict[str, Any]]
    count: int = 0


class IDSSettingsUpdateRequest(GatewayWriteRequest):
    """Update IDS settings on the gateway."""

    enabled: bool | None = None
    ips_mode: bool | None = None
    # 64 interface entries is well above any realistic firewall.
    interfaces: list[str] | None = Field(default=None, max_length=64)
    settings: dict[str, Any] = Field(default_factory=dict)

    @field_validator("interfaces")
    @classmethod
    def _v_ifaces(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        for s in v:
            if not isinstance(s, str) or len(s) > 64:
                raise ValueError("interface names must be strings <= 64 chars")
        return v

    @field_validator("settings")
    @classmethod
    def _v_settings(cls, v: dict[str, Any]) -> dict[str, Any]:
        return _validate_settings_size(v) or {}


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Traffic Shaper
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayShaperPipesResponse(BaseModel):
    """Traffic shaper pipes from the gateway."""

    gateway_id: UUID
    vendor: str
    pipes: list[dict[str, Any]]
    count: int = 0


# The slowest traffic shaper pipe FreeSDN makes (see ShaperPipeRequest).
SHAPER_PIPE_FLOOR_KBIT = 64


class ShaperPipeRequest(GatewayWriteRequest):
    """Create/update a traffic shaper pipe."""

    bandwidth: int = Field(..., ge=1)
    bandwidth_metric: Literal["Kbit", "Mbit", "Gbit"] = "Kbit"
    description: str | None = None
    mask: str = "none"
    delay_ms: int | None = None
    enabled: bool = True
    # OpenWrt SQM shapes one interface per pipe (an OPNsense pipe has none).
    interface: str | None = Field(default=None, max_length=32, pattern=r"^[A-Za-z0-9_.@-]*$")

    @model_validator(mode="after")
    def _v_not_below_the_floor(self) -> Self:
        """A pipe under ``SHAPER_PIPE_FLOOR_KBIT`` is refused.

        On a pipe that slow FreeSDN's own connections to the firewall stall, and
        so does the way back: in the lab (OPNsense 26.7, 2026-12-06) a 1 Kbit/s
        pipe on FreeSDN's traffic let the lockout guard put the old configuration
        back but not reload the shaper, so the firewall stayed out of reach. The
        unit defaults to Kbit, so ``bandwidth=1`` meant as 1 Mbit/s is exactly this.
        """
        kbit = self.bandwidth * {"Kbit": 1, "Mbit": 1000, "Gbit": 1_000_000}[self.bandwidth_metric]
        if kbit < SHAPER_PIPE_FLOOR_KBIT:
            raise ValueError(
                f"A pipe below {SHAPER_PIPE_FLOOR_KBIT} Kbit/s is refused: traffic that slow "
                "can cut FreeSDN off from the firewall with no way back. Check the unit "
                "(Kbit, Mbit or Gbit)."
            )
        return self


class GatewayShaperQueuesResponse(BaseModel):
    """Traffic shaper queues from the gateway."""

    gateway_id: UUID
    vendor: str
    queues: list[dict[str, Any]]
    count: int = 0


class GatewayShaperRulesResponse(BaseModel):
    """Traffic shaper rules from the gateway."""

    gateway_id: UUID
    vendor: str
    rules: list[dict[str, Any]]
    count: int = 0


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Backups
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayBackupsResponse(BaseModel):
    """Configuration backups from the gateway."""

    gateway_id: UUID
    vendor: str
    backups: list[dict[str, Any]]
    count: int = 0


class BackupRevertRequest(BaseModel):
    """Revert to a named backup configuration."""

    filename: str = Field(
        ...,
        min_length=1,
        max_length=255,
        pattern=r"^[a-zA-Z0-9_.\-]+$",
    )


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Diagnostics
# ═══════════════════════════════════════════════════════════════════════════════


class DiagnosticPingRequest(BaseModel):
    """Ping diagnostic request."""

    host: str = Field(..., min_length=1)
    count: int = Field(default=3, ge=1, le=20)

    @field_validator("host")
    @classmethod
    def validate_host(cls, v: str) -> str:
        return _validate_host_ssrf(v)


class DiagnosticTracerouteRequest(BaseModel):
    """Traceroute diagnostic request."""

    host: str = Field(..., min_length=1)

    @field_validator("host")
    @classmethod
    def validate_host(cls, v: str) -> str:
        return _validate_host_ssrf(v)


class DiagnosticDNSLookupRequest(BaseModel):
    """DNS lookup diagnostic request."""

    hostname: str = Field(..., min_length=1)

    @field_validator("hostname")
    @classmethod
    def validate_hostname(cls, v: str) -> str:
        return _validate_host_ssrf(v)


class GatewayDiagnosticResponse(BaseModel):
    """Generic diagnostic response."""

    gateway_id: UUID
    vendor: str
    result: dict[str, Any]


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Firmware
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayFirmwareResponse(BaseModel):
    """Firmware info from the gateway."""

    gateway_id: UUID
    vendor: str
    firmware: dict[str, Any]


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Logs
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayLogsResponse(BaseModel):
    """Logs from the gateway."""

    gateway_id: UUID
    vendor: str
    logs: list[dict[str, Any]] | dict[str, Any]


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Device Summary / Dashboard
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayDeviceSummaryResponse(BaseModel):
    """Aggregate device summary from the gateway."""

    gateway_id: UUID
    vendor: str
    summary: dict[str, Any]


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway — Service control
# ═══════════════════════════════════════════════════════════════════════════════


class ServiceControlRequest(BaseModel):
    """Control a service on the gateway."""

    action: str = Field(..., pattern=r"^(start|stop|restart)$")


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway — Generic write response
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayWriteResponse(BaseModel):
    """Generic result of a write / mutating operation on the gateway."""

    success: bool
    message: str = ""
    vendor_id: str | None = None
    data: dict[str, Any] = Field(default_factory=dict)


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Firmware extras
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayFirmwareChangelogResponse(BaseModel):
    """Firmware changelog from the gateway."""

    gateway_id: UUID
    vendor: str
    changelog: dict[str, Any]


class GatewayFirmwareCheckResponse(BaseModel):
    """Firmware update check result."""

    gateway_id: UUID
    vendor: str
    result: dict[str, Any]


class GatewayFirmwareUpgradeStatusResponse(BaseModel):
    """Firmware upgrade progress."""

    gateway_id: UUID
    vendor: str
    result: dict[str, Any]


class GatewayPackagesResponse(BaseModel):
    """Installed packages list from the gateway."""

    gateway_id: UUID
    vendor: str
    packages: list[dict[str, Any]] = Field(default_factory=list)
    count: int = 0


class GatewayPluginsResponse(BaseModel):
    """Installed plugins list from the gateway."""

    gateway_id: UUID
    vendor: str
    plugins: list[dict[str, Any]] = Field(default_factory=list)
    count: int = 0


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Config download
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayConfigDownloadResponse(BaseModel):
    """Running config download from the gateway."""

    gateway_id: UUID
    vendor: str
    config: dict[str, Any]


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Interfaces extras (NDP, VIPs)
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayNDPResponse(BaseModel):
    """NDP (IPv6 neighbour) table."""

    gateway_id: UUID
    vendor: str
    ndp_entries: list[dict[str, Any]] = Field(default_factory=list)
    count: int = 0


class GatewayVIPResponse(BaseModel):
    """Virtual IP (CARP/IP Alias/Proxy ARP) status."""

    gateway_id: UUID
    vendor: str
    virtual_ips: list[dict[str, Any]] = Field(default_factory=list)
    count: int = 0


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — DNS extras (Unbound status)
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayUnboundStatusResponse(BaseModel):
    """Unbound DNS resolver status."""

    gateway_id: UUID
    vendor: str
    status: dict[str, Any]


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — VPN extras (handshakes, sessions, IPsec status)
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayWireGuardHandshakesResponse(BaseModel):
    """WireGuard current handshake info."""

    gateway_id: UUID
    vendor: str
    handshakes: list[dict[str, Any]] = Field(default_factory=list)


class GatewayOpenVPNSessionsResponse(BaseModel):
    """OpenVPN active sessions."""

    gateway_id: UUID
    vendor: str
    sessions: list[dict[str, Any]] = Field(default_factory=list)
    count: int = 0


class GatewayIPsecStatusResponse(BaseModel):
    """IPsec service status (SA / SPD)."""

    gateway_id: UUID
    vendor: str
    status: dict[str, Any]


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — IDS/IPS extras (rulesets, rules, status, control)
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayIDSRulesetsResponse(BaseModel):
    """IDS rulesets listing."""

    gateway_id: UUID
    vendor: str
    rulesets: list[dict[str, Any]] = Field(default_factory=list)


class GatewayIDSRulesResponse(BaseModel):
    """IDS individual rules listing."""

    gateway_id: UUID
    vendor: str
    rules: list[dict[str, Any]] = Field(default_factory=list)
    count: int = 0
    # The firewall holds more rules than are listed (``count`` says how many).
    truncated: bool = False


class GatewayIDSStatusResponse(BaseModel):
    """IDS service status."""

    gateway_id: UUID
    vendor: str
    status: dict[str, Any]


class IDSControlRequest(BaseModel):
    """Control the IDS service."""

    action: str = Field(..., pattern=r"^(start|stop|restart|update-rules)$")


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Shaper CRUD request schemas
# ═══════════════════════════════════════════════════════════════════════════════


class ShaperQueueRequest(GatewayWriteRequest):
    """Create or update a traffic shaper queue."""

    description: str = ""
    pipe: str = ""
    weight: int = 100
    mask: str = ""
    enabled: bool = True


class ShaperRuleRequest(GatewayWriteRequest):
    """Create or update a traffic shaper rule."""

    description: str = ""
    sequence: int = 1
    interface: str = ""
    protocol: str = ""
    source: str = "any"
    destination: str = "any"
    target_pipe: str = Field(default="", description="A pipe or a queue, never both.")
    target_queue: str = Field(default="", description="A pipe or a queue, never both.")
    direction: str = ""
    enabled: bool = True

    @model_validator(mode="after")
    def _one_target(self) -> Self:
        # The queue won, without a word (E1726).
        if self.target_pipe and self.target_queue:
            raise ValueError("a shaper rule sends its traffic to a pipe or to a queue: name one")
        return self


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — Diagnostics extras (connections, PF, temperature, disk, traffic)
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayConnectionsResponse(BaseModel):
    """Active PF state connections."""

    gateway_id: UUID
    vendor: str
    connections: list[dict[str, Any]] = Field(default_factory=list)
    count: int = 0
    #: Only the first rows were read (pfSense: 1,000); ``count`` is every state.
    truncated: bool = False


class GatewayPFInfoResponse(BaseModel):
    """PF filter info."""

    gateway_id: UUID
    vendor: str
    pf_info: dict[str, Any]


class GatewayPFStatisticsResponse(BaseModel):
    """PF statistics."""

    gateway_id: UUID
    vendor: str
    pf_statistics: dict[str, Any]


class GatewayTemperatureResponse(BaseModel):
    """Hardware temperature readings."""

    gateway_id: UUID
    vendor: str
    temperature: dict[str, Any]


class GatewayDiskUsageResponse(BaseModel):
    """Disk usage info."""

    gateway_id: UUID
    vendor: str
    disk_usage: dict[str, Any]


class GatewayTrafficStatsResponse(BaseModel):
    """Traffic statistics."""

    gateway_id: UUID
    vendor: str
    traffic: dict[str, Any]


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway Live — System extras (cron)
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayCronJobsResponse(BaseModel):
    """Cron jobs on the gateway."""

    gateway_id: UUID
    vendor: str
    cron_jobs: list[dict[str, Any]] = Field(default_factory=list)
    count: int = 0


# ═══════════════════════════════════════════════════════════════════════════════
# Gateway — Deep health check
# ═══════════════════════════════════════════════════════════════════════════════


class GatewayHealthCheckResponse(BaseModel):
    """Deep health check combining multiple adapter subsystems."""

    gateway_id: UUID
    vendor: str
    health: dict[str, Any]
    healthy: bool
