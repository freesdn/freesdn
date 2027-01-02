# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - pfSense Adapter
===============================

BaseAdapter implementation for pfSense firewalls/routers, speaking the pfSense
REST API package v2 (pfrest 2.x) through :class:`PfSenseClient`.
"""

import asyncio
import contextlib
import logging
import re
import secrets
import time
from collections.abc import Awaitable, Callable, Collection
from typing import Any, ClassVar

from app.adapters import dhcp_scope_notes
from app.adapters.apply_context import undoing_own_writes
from app.adapters.base import (
    OUTCOME_UNKNOWN,
    AdapterManifest,
    AdapterResult,
    BaseAdapter,
    DeviceTypeCapabilities,
    DiscoveredDevice,
    answer_lost,
    same_addresses,
    unsupported_reads,
)
from app.adapters.capabilities import Capability
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterReadOnlyError,
    CapabilityNotSupportedError,
    connection_test_code,
)
from app.adapters.pfsense import gateway_reads, refs
from app.adapters.pfsense.client import (
    PfSenseAPIError,
    PfSenseClient,
    PfSenseOtherObjectError,
    PfSenseUnreadableWriteError,
)
from app.adapters.pfsense.gateway_health import gateway_health
from app.adapters.validation import validate_id
from app.adapters.vlan_tag import vlan_tag
from app.adapters.wireguard_in_place import (
    HalfWrittenError,
    HeldSide,
    OwnSideError,
    SideBefore,
    SideInPlace,
    key_before,
    networks,
    one_tunnel,
    own_peer,
)
from app.adapters.wireguard_link import (
    KEY_LOST,
    KEY_MAY_GO,
    KEY_MAY_GO_UNDONE,
    UNSETTLED_SIDE,
    TunnelSide,
    TunnelSideError,
    is_tunnel_side,
    peer_elsewhere,
    push_unsettled,
    removal_unsettled,
    replaced_note,
    side_name,
    tunnel_side,
)
from app.core.redaction import note_sent_secret, redact_secrets
from app.core.tls_errors import failure_name
from app.core.url_secrets import exception_text

logger = logging.getLogger(__name__)

# A WireGuard tunnel's device: the name the page addresses it by.
_WG_DEVICE = re.compile(r"tun_wg\d{1,4}")

# An OpenVPN instance's interface (``ovpns1`` a server, ``ovpnc2`` a client): the
# name the page addresses it by. pfSense numbers servers and clients from one
# ``vpnid`` sequence and never renumbers one.
_OVPN_IF = re.compile(r"ovpn([sc])([1-9]\d{0,4})")
# A connected client as a session row names it (``gateway_reads.openvpn_session_id``):
# server vpnid, OpenVPN client id, client address (``ip:port``, IPv6 too).
_OVPN_SESSION = re.compile(r"([1-9]\d{0,4}):(\d{1,10}):([0-9A-Fa-f.:\[\]]{3,64})")

# What pfSense's own OpenVPN wizard starts from (pfREST 2.11.1 needs each).
_OVPN_COMMON: dict[str, Any] = {
    "dev_mode": "tun",
    "protocol": "UDP4",
    "interface": "wan",
    "data_ciphers": ["AES-256-GCM"],
    "data_ciphers_fallback": "AES-256-CBC",
    "digest": "SHA256",
}
_OVPN_SERVER: dict[str, Any] = {
    "mode": "server_tls",
    "local_port": "1194",
    "dh_length": "2048",
    "ecdh_curve": "none",
}
_OVPN_CLIENT: dict[str, Any] = {"mode": "p2p_tls", "server_port": "1194"}
# ``UDP`` and ``TCP`` listen on IPv4 and IPv6 on every interface (pfSense's
# "multihome"): pfREST takes no interface with them and reads none back.
_OVPN_MULTIHOME = frozenset({"UDP", "TCP"})
_OVPN_LABELS = {
    "certref": "certificate",
    "tunnel_network": "tunnel network",
    "server_addr": "server address",
}


def _openvpn_static_key() -> str:
    """A new 2048-bit OpenVPN static key (``openvpn --genkey`` format), for a server's
    TLS authentication as pfSense's own page makes one."""
    import secrets

    raw = secrets.token_hex(256)
    rows = "\n".join(raw[i : i + 32] for i in range(0, len(raw), 32))
    return (
        "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n"
        f"{rows}\n-----END OpenVPN Static key V1-----\n"
    )


# pfSense alias types per the REST API v2 FirewallAlias schema (host,
# network, port). Reject anything else at the adapter edge — passing an
# unknown type lets pfSense 400 with a confusing message.
_PFSENSE_ALIAS_TYPES: frozenset[str] = frozenset({"host", "network", "port"})

# ``auth_method`` values the adapter accepts when the caller picks the REST
# API authentication explicitly.
_AUTH_METHODS: frozenset[str] = frozenset({"api_key", "basic"})

# The ``vlanN`` interface name the distribution engine uses for a VLAN's
# DHCP scope.
_VLAN_IFACE_RE = re.compile(r"^vlan(\d{1,4})$", re.IGNORECASE)


def _client_credentials(
    username: str,
    password: str,
    *,
    api_key: str | None = None,
    auth_method: str | None = None,
) -> dict[str, str]:
    """Map adapter credentials onto the v2 client's auth modes.

    Gateways store pfSense credentials as ``api_key`` / ``api_secret`` and
    hand them to the adapter as ``username`` / ``password``. REST API v2
    keys have no secret, so:

    * ``auth_method="api_key"`` / ``"basic"`` decides explicitly;
    * otherwise both values present means a local pfSense user and its
      password (HTTP Basic, the REST API's default method);
    * a single value (``api_key=`` or the username slot alone) is a v2 API
      key, sent as ``X-API-Key``.
    """
    username = username or ""
    password = password or ""
    api_key = api_key or ""
    method = (auth_method or "").strip().lower()
    if method and method not in _AUTH_METHODS:
        raise ValueError("pfSense auth_method must be 'api_key' or 'basic'")
    if method == "api_key":
        return {"api_key": api_key or username}
    if method == "basic" or (username and password):
        return {"username": username, "password": password}
    return {"api_key": api_key or username}


#: The tag a distribution's VLAN description begins with
#: (:mod:`app.modules.gateway.services.distribution_service`).
_MANAGED_TAG = "[FreeSdn:managed]"


def _made_mark() -> str:
    """A mark of one create's own, for a distribution's VLAN."""
    return secrets.token_hex(3)


def _interface_descr(name: str, vlan_id: int) -> str:
    """An interface description pfSense accepts (letters, digits, ``_``)."""
    descr = re.sub(r"[^A-Za-z0-9_]", "_", name or "").strip("_")[:32]
    if not descr or descr.isdigit():
        descr = f"VLAN{vlan_id}"
    return descr


def _not_supported(message: str) -> AdapterResult:
    return AdapterResult.fail(message, error_code="NOT_SUPPORTED")


def _unsupported_here(name: str, message: str) -> AdapterResult:
    """This box cannot answer read ``name``: the gateway page answers 501, as for
    a read the adapter does not have (``unsupported_reads``), not an empty 200."""
    seen = unsupported_reads.get()
    if seen is not None:
        seen.append(name)
    return _not_supported(message)


def _failure(exc: BaseException, message: str | None = None) -> AdapterResult:
    """A failed result that keeps what kind of refusal ``exc`` was.

    ``raise_for_adapter_result`` turns ``READ_ONLY`` into 403 and
    ``NOT_SUPPORTED`` into 501 (the canonical read-only and not-supported
    answers). Every other failure stays code-less (502 there), as before.
    """
    code: str | None = None
    if isinstance(exc, AdapterReadOnlyError):
        code = "READ_ONLY"
    elif answer_lost(exc):
        # A write whose answer was lost or unreadable may have been made: the
        # staging chokepoint keeps it for reconciliation, never as refused.
        code = OUTCOME_UNKNOWN
    elif isinstance(exc, CapabilityNotSupportedError):
        code = "NOT_SUPPORTED"
    elif isinstance(exc, refs.RefError):
        code = "INVALID_IDENTIFIER"
    elif isinstance(exc, PfSenseAPIError) and exc.status_code in (404, 409):
        # Nothing, or several objects, matched the row: 404 / 409, not 502.
        code = "NOT_FOUND" if exc.status_code == 404 else "CONFLICT"
    return AdapterResult.fail(exception_text(exc) if message is None else message, error_code=code)


def _deleted(what: str, result: Any) -> str:
    """``what`` deleted, and that pfSense still has the same again: a delete takes one of
    several that are the same in every field (the client's ``_delete_one``)."""
    left = result.get("identical_left") if isinstance(result, dict) else None
    if not left:
        return f"{what} deleted"
    return f"{what} deleted; pfSense still has {left} more with exactly the same fields"


def _row(ref: Any, table: str) -> Any:
    """The fields of a gateway page row reference (``refs.row_ref``).

    A mapping (the staged appliers) and a DHCP mapping's MAC pass on as they
    are; any other text is a REST API v2 list position, which can name a
    different object by the time it is used, so it is refused here.
    """
    if refs.is_ref(ref):
        return refs.decode(ref, table)
    if isinstance(ref, str) and table != "static_mappings":
        raise refs.RefError(
            f"a pfSense {table.replace('_', ' ').rstrip('s')} is addressed by the row "
            "reference the gateway table gives it, not by its list position"
        )
    return ref


def _rule(ref: Any) -> Any:
    """A firewall rule's ``tracker``, or the fields of the ``rule_ref`` the rules
    table gives a rule whose tracker another rule shares."""
    return refs.decode(ref, "firewall_rules") if refs.is_ref(ref) else ref


# Per-(controller, vlan_tag) idempotency lock cache. A second
# concurrent ``create_vlan_interface`` for the same tag waits for the
# first to complete, then sees the now-existing VLAN via the
# existence short-circuit. Without this the two calls race the
# existence check and BOTH issue ``add_vlan``, producing a
# duplicate-tag error from pfSense on the loser.
_VLAN_CREATE_LOCKS: dict[tuple[str, int], asyncio.Lock] = {}
_VLAN_CREATE_LOCKS_GUARD = asyncio.Lock()


async def _get_vlan_create_lock(controller_id: str, vlan_id: int) -> asyncio.Lock:
    """Return (creating if needed) the per-(controller, vlan) lock."""
    key = (controller_id, vlan_id)
    async with _VLAN_CREATE_LOCKS_GUARD:
        lock = _VLAN_CREATE_LOCKS.get(key)
        if lock is None:
            lock = asyncio.Lock()
            _VLAN_CREATE_LOCKS[key] = lock
        return lock


# FreeBSD ping's summary: "2 packets transmitted, 2 packets received, 0.0% packet loss"
# (", +1 duplicates" may come before the loss) and
# "round-trip min/avg/max/stddev = 0.109/0.112/0.114/0.002 ms".
_PING_COUNTS_RE = re.compile(
    r"(\d+) packets transmitted, (\d+) (?:packets )?received,(?: \+\d+ duplicates,)?"
    r" ([\d.]+)% packet loss"
)
_PING_TIMES_RE = re.compile(
    r"round-trip min/avg/max/std-?dev = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms"
)


def _ping_figures(output: str) -> dict[str, Any]:
    """The figures of a FreeBSD ping's output; None for each one it does not give."""
    counts = _PING_COUNTS_RE.search(output)
    times = _PING_TIMES_RE.search(output)
    sent, received, loss = counts.groups() if counts else (None, None, None)
    low, avg, high, dev = times.groups() if times else (None, None, None, None)
    return {
        "packets_sent": int(sent) if sent is not None else None,
        "packets_received": int(received) if received is not None else None,
        "loss_pct": float(loss) if loss is not None else None,
        "min_ms": float(low) if low is not None else None,
        "avg_ms": float(avg) if avg is not None else None,
        "max_ms": float(high) if high is not None else None,
        "stddev_ms": float(dev) if dev is not None else None,
    }


def _tunnels_of(rows: dict[str, list[dict[str, Any]]], name: str) -> list[str]:
    """The WireGuard tunnels that the peers described ``name`` are on. A peer stays on the
    tunnel's device (``tun``) when the tunnel is renamed."""
    tuns = {row.get("tun") for row in rows["peer"] if row["descr"] == name}
    there = [row for row in rows["tunnel"] if row.get("name") and row["name"] in tuns]
    return [f"{row['name']} {row['descr']}".strip() for row in there]


def _described(rows: list[dict[str, Any]], what: str) -> list[dict[str, Any]]:
    """A WireGuard listing a removal relies on: each row with the name (``descr``)
    it is recognised by."""
    if not all(isinstance(row.get("descr"), str) for row in rows):
        raise PfSenseAPIError(f"pfSense listed WireGuard {what}s without their names")
    return rows


#: The fields that tell one WireGuard row from another in pfSense's lists and answers.
_WG_IDENTITY = {"tunnel": ("name", "descr", "publickey"), "peer": ("tun", "descr", "publickey")}


class _RemovedAnotherRow(PfSenseAPIError):
    """A delete by list position removed another row than the one read there: the list
    changed by hand between the read and the delete (E50). pfSense keeps no copy, so
    that row is gone until someone puts it back."""


def _removed_as_read(kind: str, answer: Any, row: dict[str, Any]) -> None:
    """Raise ``_RemovedAnotherRow`` when pfSense's answer to a delete (the row it
    removed, as pfSense 2.8.1 with the REST API package 2.11.1 answers) is not ``row``,
    the one read at that place in the list, naming what it removed. The answer holds no
    private or preshared key, so the row cannot be put back from it; an answer that is
    not a row says nothing and is let through."""
    if not isinstance(answer, dict):
        return
    fields = [k for k in _WG_IDENTITY[kind] if k in answer and k in row]
    if all(str(answer[k]).strip() == str(row[k]).strip() for k in fields):
        return
    named = ", ".join(f"{k} {answer[k]!r}" for k in ("name", "tun", "descr") if answer.get(k))
    raise _RemovedAnotherRow(
        f"pfSense removed another WireGuard {kind} ({named or 'unnamed'}) than the one "
        "read at that place in its list: the list changed by hand in between. Nothing "
        "more was removed; put that one back on the firewall",
        status_code=409,
    )


def _needs_a_new_peer(change: dict[str, Any]) -> bool:
    """Whether pfSense can make this change of a peer only with a new one: it takes the
    endpoint away (``_peer_made_new``)."""
    return change.get("endpoint", "") is None or change.get("port", "") is None


def _side_peer_body(side: TunnelSide, device: str) -> dict[str, Any]:
    """The other side of a site-to-site tunnel as a peer on the tunnel ``device``."""
    return {
        "enabled": True,
        "tun": device,
        "descr": side.name,
        "publickey": side.peer_public_key,
        "endpoint": side.peer_host or None,
        "port": side.peer_port or None,
        "persistentkeepalive": side.keepalive,
        "allowedips": [
            {"address": net.split("/")[0], "mask": int(net.split("/")[1])} for net in side.networks
        ],
    }


#: The port pfSense gives a peer's endpoint without one.
_WG_PORT = "51820"


def _allowed_ips(rows: Any) -> list[dict[str, Any]]:
    """A peer's allowed addresses as pfREST takes them back, without its list positions."""
    return [{k: row[k] for k in ("address", "mask", "descr") if k in row} for row in rows or []]


class PfSenseAdapter(SideInPlace, BaseAdapter):
    """
    Adapter for pfSense firewalls and routers (REST API package v2).

    Supports:
    - Firewall rule management (filter, NAT, aliases)
    - VPN status (WireGuard, OpenVPN, IPsec)
    - DHCP leases, servers and static mappings
    - DNS resolver host overrides (Unbound)
    - Interface and VLAN monitoring and provisioning
    - Gateway health monitoring
    - Service control
    """

    manifest: ClassVar[AdapterManifest] = AdapterManifest(
        id="pfsense",
        name="pfSense Firewall",
        vendor="Netgate",
        version="1.0.0",
        description=(
            "pfSense CE firewall through the pfSense REST API package v2 (pfrest) – "
            "API key or local-user auth over HTTPS"
        ),
        controller_type=None,
        supports_controller=False,
        supports_direct=True,
        supported_versions=["2.8.1"],
        device_types={
            "firewall": DeviceTypeCapabilities(
                module="firewall",
                capabilities=[
                    Capability.DEVICE_INFO,
                    Capability.DEVICE_REBOOT,
                    # No DEVICE_BACKUP: create_backup is not supported (it
                    # returns NOT_SUPPORTED and contacts nothing).
                    Capability.DEVICE_LOGS,
                    Capability.FIREWALL_BASIC,
                    Capability.FIREWALL_ADVANCED,
                    Capability.FIREWALL_LOGGING,
                    Capability.NAT,
                    Capability.DHCP_SERVER,
                    Capability.DNS,
                    Capability.ROUTING_STATIC,
                    Capability.WAN_FAILOVER,
                    Capability.QOS,
                    # Per-domain feature surfaces — backed by
                    # adapter_pfsense_* services + endpoints.
                    Capability.PFSENSE_FIREWALL_RULES,
                    Capability.PFSENSE_FIREWALL_ALIASES,
                    Capability.PFSENSE_NAT_PORT_FORWARD,
                    Capability.PFSENSE_NAT_OUTBOUND,
                    Capability.PFSENSE_DHCP_LEASES,
                    Capability.PFSENSE_DHCP_STATIC_MAPPINGS,
                    Capability.PFSENSE_DNS_OVERRIDES,
                    Capability.PFSENSE_ROUTING_GATEWAYS,
                    Capability.PFSENSE_ROUTING_STATIC,
                    Capability.PFSENSE_SERVICES_CONTROL,
                    Capability.PFSENSE_SYSTEM_INFO,
                    Capability.PFSENSE_SYSTEM_REBOOT,
                    Capability.PFSENSE_DIAG_LOGS,
                    Capability.PFSENSE_DIAG_PING,
                    # No PFSENSE_DIAG_TRACEROUTE / PFSENSE_DIAG_DNS_LOOKUP:
                    # REST API v2 has neither endpoint.
                    Capability.PFSENSE_INTERFACES_LIST,
                    Capability.PFSENSE_INTERFACES_VLAN,
                    Capability.PFSENSE_INTERFACES_ARP,
                ],
                models=["pfSense*", "Netgate*", "*"],
            ),
            "vpn_gateway": DeviceTypeCapabilities(
                module="firewall",
                capabilities=[
                    Capability.VPN_IPSEC,
                    Capability.VPN_OPENVPN,
                    Capability.VPN_WIREGUARD,
                    Capability.VPN_SERVER,
                    Capability.VPN_CLIENT,
                    Capability.PFSENSE_VPN_OPENVPN,
                    Capability.PFSENSE_VPN_WIREGUARD,
                    Capability.PFSENSE_VPN_IPSEC,
                ],
                models=["pfSense*", "Netgate*", "*"],
            ),
        },
        auth_methods=["api_key", "username_password"],
        rate_limit_calls_per_minute=120,
        rate_limit_concurrent=4,
        default_sync_interval=60,
        min_sync_interval=30,
        supports_webhooks=False,
        supports_real_time_events=False,
        supports_bulk_operations=False,
    )

    # ── init ─────────────────────────────────────────────────────────────

    def __init__(self, host: str, username: str, password: str, **kwargs: Any):
        # high-level adapter write methods thread
        # this flag to the client instead of hard-coding force=True, so a
        # direct live write (gateway-service / device-control route) is refused
        # under ADAPTER_READ_ONLY unless opted in. The staged applier calls the
        # client directly with force=True and does not use these methods, so it
        # is unaffected. Default False = direct routes refused. The diagnostic
        # read-POST (ping) keeps force=True (it is a read).
        self._direct_write_force = bool(kwargs.pop("direct_write_force", False))
        self._sides_before: dict[str, SideBefore] = {}
        # Credential selectors are consumed here, never kept in self.config.
        api_key = kwargs.pop("api_key", None)
        kwargs.pop("api_secret", None)  # v2 keys have no secret
        auth_method = kwargs.pop("auth_method", None)
        super().__init__(host, username, password, **kwargs)
        self._api = PfSenseClient(
            host=host,
            port=kwargs.get("port", 443),
            use_ssl=kwargs.get("use_ssl", True),
            verify_ssl=kwargs.get("verify_ssl", False),
            timeout=kwargs.get("timeout", 30),
            api_version=kwargs.get("api_version", "v2"),
            **_client_credentials(username, password, api_key=api_key, auth_method=auth_method),
        )

    # ── BaseAdapter required ─────────────────────────────────────────────

    async def connect(self) -> bool:
        try:
            await self._api.connect()
            await self._api.get_system_version()
            self._connected = True
            return True
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            raise AdapterConnectionError(
                f"Failed to connect to pfSense at {self.host}: {exc}",
                adapter_id="pfsense",
            ) from exc

    async def disconnect(self) -> None:
        # ``close()`` can raise (httpx mid-flight, network reset, etc.).
        # Disconnect is best-effort cleanup — don't let a transport
        # error abort whatever the caller was doing next.
        try:
            await self._api.close()
        except Exception:
            logger.exception("pfsense disconnect close() raised")
        self._connected = False

    @staticmethod
    def _version_string(ver: Any) -> str:
        """``2.8.1-RELEASE`` from ``/system/version`` data."""
        if isinstance(ver, dict):
            return str(ver.get("version") or "unknown")
        return str(ver) if ver else "unknown"

    async def test_connection(self) -> AdapterResult:
        try:
            await self._api.connect()
            ver = await self._api.get_system_version()
            # The name is a courtesy: a test that reached the version passes
            # even if this read is refused.
            hostname = ""
            with contextlib.suppress(PfSenseAPIError):
                info = await self._api.get_system_info()
                if isinstance(info, dict) and isinstance(info.get("hostname"), str):
                    hostname = info["hostname"]
            await self._api.close()
            return AdapterResult.ok(
                data={
                    "vendor": "pfSense",
                    "version": self._version_string(ver),
                    "version_info": ver,
                    "hostname": hostname or None,
                },
                message="Connection successful",
            )
        except AdapterAuthenticationError as exc:
            return AdapterResult.fail(exception_text(exc), error_code=connection_test_code(exc))
        except Exception as exc:
            return AdapterResult.fail(
                f"Connection failed: {exception_text(exc)}", error_code=connection_test_code(exc)
            )

    async def discover_devices(self) -> list[DiscoveredDevice]:
        try:
            ver = await self._api.get_system_version()
            info = await self._api.get_system_info()
            hostname = info.get("hostname", self.host) if isinstance(info, dict) else self.host
            version = self._version_string(ver)
            return [
                DiscoveredDevice(
                    device_type="firewall",
                    name=hostname,
                    vendor="pfSense",
                    model=f"pfSense {version}",
                    mac_address="",
                    ip_address=self.host,
                    firmware_version=version,
                    status="online",
                    raw_data={"version_info": ver},
                )
            ]
        except Exception:
            # Generic catch — surface only the exception type to the
            # operator and log full repr+traceback server-side. Mirrors
            # the OPNsense adapter pattern: don't leak controller
            # response bodies (which can carry hostnames / paths) into
            # API error fields.
            logger.exception("pfSense discover_devices failed")
            return []

    async def get_device_status(self, device_id: str) -> AdapterResult:
        try:
            status = await self._api.get_system_status()
            ifaces = await self._api.get_interface_stats()
            gw = await self._api.get_gateway_status()
            return AdapterResult.ok(
                data={
                    "system": status,
                    "interfaces": ifaces,
                    "gateways": gw,
                }
            )
        except Exception as exc:
            logger.exception("pfSense get_device_status failed")
            return _failure(exc, failure_name(exc))

    async def get_device_info(self, device_id: str) -> AdapterResult:
        try:
            ver = await self._api.get_system_version()
            info = await self._api.get_system_info()
            return AdapterResult.ok(
                data={
                    "hostname": info.get("hostname") if isinstance(info, dict) else None,
                    "version": ver,
                    "system_info": info,
                }
            )
        except Exception as exc:
            logger.exception("pfSense get_device_info failed")
            return _failure(exc, failure_name(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Firewall (rules are addressed by their ``tracker``)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_firewall_rules(self, interface: str | None = None) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_firewall_rules(interface))
        except Exception as exc:
            return _failure(exc)

    async def get_firewall_rule(self, rule_id: Any) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_firewall_rule(_rule(rule_id)))
        except Exception as exc:
            return _failure(exc)

    async def create_firewall_rule(self, rule: dict[str, Any]) -> AdapterResult:
        # Direct-route entry point: threads ``self._direct_write_force``
        # (default False) to the client, so a direct live write is refused
        # under ADAPTER_READ_ONLY. The sanctioned write path is the staged
        # applier (client-direct, force=True), which does not use this method.
        try:
            result = await self._api.add_firewall_rule(rule, force=self._direct_write_force)
            await self._api.apply_firewall_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="Rule created and applied")
        except Exception as exc:
            return _failure(exc)

    async def update_firewall_rule(self, rule_id: Any, rule: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.update_firewall_rule(
                _rule(rule_id), rule, force=self._direct_write_force
            )
            await self._api.apply_firewall_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="Rule updated and applied")
        except Exception as exc:
            return _failure(exc)

    async def toggle_firewall_rule(self, rule_id: Any, enabled: bool = True) -> AdapterResult:
        """Enable or disable the rule whose ``tracker`` is ``rule_id``."""
        try:
            result = await self._api.update_firewall_rule(
                _rule(rule_id), {"disabled": not enabled}, force=self._direct_write_force
            )
            await self._api.apply_firewall_changes(force=self._direct_write_force)
            return AdapterResult.ok(
                data=result,
                message=f"Rule {'enabled' if enabled else 'disabled'} and applied",
            )
        except Exception as exc:
            return _failure(exc)

    async def delete_firewall_rule(self, rule_id: Any) -> AdapterResult:
        try:
            result = await self._api.delete_firewall_rule(
                _rule(rule_id), force=self._direct_write_force
            )
            await self._api.apply_firewall_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="Rule deleted and applied")
        except Exception as exc:
            return _failure(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Aliases (addressed by ``name``)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_aliases(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_aliases())
        except Exception as exc:
            return _failure(exc)

    async def create_alias(
        self,
        alias: dict[str, Any] | None = None,
        *,
        name: str = "",
        type: str = "",
        members: list[str] | None = None,
        description: str = "",
    ) -> AdapterResult:
        """
        Create a firewall alias on pfSense.

        Called by the distribution engine (Tier 2) with named params,
        or by the gateway API with a dict payload.
        """
        try:
            if alias and isinstance(alias, dict):
                # Validate ``type`` on the dict path too — the gateway
                # API is the other entrypoint and we can't trust its
                # body to have been pre-validated upstream.
                t = alias.get("type")
                if t is not None and t not in _PFSENSE_ALIAS_TYPES:
                    return AdapterResult.fail(
                        f"Invalid alias type {t!r}; must be one of {sorted(_PFSENSE_ALIAS_TYPES)}",
                        error_code="INVALID_ALIAS_TYPE",
                    )
                result = await self._api.add_alias(alias, force=self._direct_write_force)
                # A created alias is invisible to the filter ruleset until
                # the firewall config is applied.
                await self._api.apply_firewall_changes(force=self._direct_write_force)
                return AdapterResult.ok(data=result)

            # Build payload from named params (distribution engine)
            alias_type = type or "network"
            if alias_type not in _PFSENSE_ALIAS_TYPES:
                return AdapterResult.fail(
                    f"Invalid alias type {alias_type!r}; must be one of "
                    f"{sorted(_PFSENSE_ALIAS_TYPES)}",
                    error_code="INVALID_ALIAS_TYPE",
                )
            # An alias of this name with these entries is reported (a retried
            # distribution meets the one it made; an undo leaves it); one with other
            # entries is refused, nothing changed.
            listed = await self._api.get_aliases()
            same_name = [a for a in listed or [] if isinstance(a, dict) and a.get("name") == name]
            if same_name:
                if same_addresses(same_name[0].get("address"), members or []):
                    return AdapterResult.ok(
                        data={"name": name, "members": members or [], "already_existed": True},
                        message=f"Alias '{name}' was already there; nothing changed",
                    )
                return AdapterResult.fail(
                    f"pfSense already has an alias named '{name}' with other entries; "
                    "nothing was changed",
                    error_code="ALIAS_EXISTS",
                )
            payload: dict[str, Any] = {
                "name": name,
                "type": alias_type,
                "address": members or [],
                "descr": description,
            }
            result = await self._api.add_alias(payload, force=self._direct_write_force)
            # Apply so the new alias is usable in subsequent rule writes.
            await self._api.apply_firewall_changes(force=self._direct_write_force)
            return AdapterResult.ok(
                data=result,
                message=f"Alias '{name}' created",
            )
        except Exception as exc:
            return _failure(exc)

    async def update_alias(self, name: str, alias: dict[str, Any]) -> AdapterResult:
        try:
            if refs.is_ref(name):
                name = str(refs.decode(name, "aliases")["name"])
            validate_id(name, label="alias_name")
            result = await self._api.update_alias(name, alias, force=self._direct_write_force)
            await self._api.apply_firewall_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result)
        except Exception as exc:
            return _failure(exc)

    async def delete_alias(
        self,
        alias_name: str | None = None,
        *,
        name: str = "",
    ) -> AdapterResult:
        """
        Delete a firewall alias from pfSense.

        Accepts alias name as positional arg or keyword 'name'
        (distribution engine uses keyword).
        """
        try:
            target = alias_name or name
            if refs.is_ref(target):
                target = str(refs.decode(target, "aliases")["name"])
            if not target:
                return AdapterResult.fail("Alias name is required")
            # Validate at the adapter edge — even though the underlying
            # client will re-validate, we want the failure to surface as
            # an ``AdapterResult.fail`` (not an HTTPException) so the
            # distribution engine handles it uniformly.
            validate_id(target, label="alias_name")
            result = await self._api.delete_alias(target, force=self._direct_write_force)
            await self._api.apply_firewall_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message=f"Alias '{target}' deleted")
        except PfSenseAPIError as exc:
            if exc.status_code == 404:
                return AdapterResult.ok(message=f"Alias '{alias_name or name}' already absent")
            return _failure(exc)
        except Exception as exc:
            return _failure(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # NAT
    # ═══════════════════════════════════════════════════════════════════════

    async def get_nat_rules(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_nat_rules())
        except Exception as exc:
            return _failure(exc)

    async def get_port_forwards(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_port_forwards())
        except Exception as exc:
            return _failure(exc)

    async def create_port_forward(self, rule: dict[str, Any]) -> AdapterResult:
        try:
            # The client applies the filter after the create.
            result = await self._api.add_port_forward(rule, force=self._direct_write_force)
            return AdapterResult.ok(data=result)
        except Exception as exc:
            return _failure(exc)

    async def update_port_forward(self, ref: Any, rule: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.update_port_forward(
                _row(ref, "port_forwards"), rule, force=self._direct_write_force
            )
            return AdapterResult.ok(data=result, message="Port forward updated")
        except Exception as exc:
            return _failure(exc)

    async def delete_port_forward(self, ref: Any) -> AdapterResult:
        try:
            result = await self._api.delete_port_forward(
                _row(ref, "port_forwards"), force=self._direct_write_force
            )
            return AdapterResult.ok(data=result, message=_deleted("Port forward", result))
        except Exception as exc:
            return _failure(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dhcp_leases(self) -> AdapterResult:
        try:
            leases, interfaces = await asyncio.gather(
                self._api.get_dhcp_leases(), self._api.get_interfaces()
            )
            return AdapterResult.ok(data=gateway_reads.dhcp_leases(leases, interfaces))
        except Exception as exc:
            return _failure(exc)

    async def get_dhcp_scopes(self) -> AdapterResult:
        """Every DHCP server as a scope row (``gateway_reads.dhcp_scopes``). Without it the
        base adapter answered NOT_SUPPORTED, and neither the drift checks nor the import
        scan saw DHCP on a pfSense."""
        try:
            rows = gateway_reads.dhcp_scopes(
                await self._api.get_dhcp_servers(),
                await self._interfaces(),
                await self._api.get_vlans(),
            )
            return AdapterResult.ok(data={"scopes": rows, "count": len(rows)})
        except Exception as exc:
            return _failure(exc)

    async def get_dhcp_static_mappings(self, interface: str | None = None) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_dhcp_static_mappings(interface))
        except Exception as exc:
            return _failure(exc)

    async def create_dhcp_static_mapping(self, mapping: dict[str, Any]) -> AdapterResult:
        """Create a mapping on the DHCP server named by ``parent_id`` (applied)."""
        try:
            result = await self._api.add_dhcp_static_mapping(
                mapping, force=self._direct_write_force
            )
            return AdapterResult.ok(data=result, message="DHCP static mapping created")
        except Exception as exc:
            return _failure(exc)

    async def update_dhcp_static_mapping(self, ref: Any, mapping: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.update_dhcp_static_mapping(
                _row(ref, "static_mappings"), mapping, force=self._direct_write_force
            )
            return AdapterResult.ok(data=result, message="DHCP static mapping updated")
        except Exception as exc:
            return _failure(exc)

    async def delete_dhcp_static_mapping(self, ref: Any) -> AdapterResult:
        try:
            result = await self._api.delete_dhcp_static_mapping(
                _row(ref, "static_mappings"), force=self._direct_write_force
            )
            return AdapterResult.ok(data=result, message="DHCP static mapping deleted")
        except Exception as exc:
            return _failure(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # DNS
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dns_overrides(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_dns_host_overrides())
        except Exception as exc:
            return _failure(exc)

    async def create_dns_override(self, override: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.add_dns_host_override(
                override, force=self._direct_write_force, apply=True
            )
            return AdapterResult.ok(data=result)
        except Exception as exc:
            return _failure(exc)

    async def update_dns_override(self, ref: Any, override: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.update_dns_host_override(
                _row(ref, "overrides"), override, force=self._direct_write_force, apply=True
            )
            return AdapterResult.ok(data=result, message="Host override updated")
        except Exception as exc:
            return _failure(exc)

    async def delete_dns_override(self, ref: Any) -> AdapterResult:
        try:
            result = await self._api.delete_dns_host_override(
                _row(ref, "overrides"), force=self._direct_write_force, apply=True
            )
            return AdapterResult.ok(data=result, message="Host override deleted")
        except Exception as exc:
            return _failure(exc)

    async def get_dns_domain_overrides(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_dns_domain_overrides())
        except Exception as exc:
            return _failure(exc)

    async def create_dns_domain_override(self, override: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.add_dns_domain_override(
                override, force=self._direct_write_force, apply=True
            )
            return AdapterResult.ok(data=result, message="Domain override created")
        except Exception as exc:
            return _failure(exc)

    async def update_dns_domain_override(self, ref: Any, override: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.update_dns_domain_override(
                _row(ref, "domain_overrides"),
                override,
                force=self._direct_write_force,
                apply=True,
            )
            return AdapterResult.ok(data=result, message="Domain override updated")
        except Exception as exc:
            return _failure(exc)

    async def delete_dns_domain_override(self, ref: Any) -> AdapterResult:
        try:
            result = await self._api.delete_dns_domain_override(
                _row(ref, "domain_overrides"), force=self._direct_write_force, apply=True
            )
            return AdapterResult.ok(data=result, message=_deleted("Domain override", result))
        except Exception as exc:
            return _failure(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # VPN
    # ═══════════════════════════════════════════════════════════════════════

    async def get_vpn_status(self) -> AdapterResult:
        try:
            ovpn = await self._api.get_openvpn_status()
            wg = await self._api.get_wireguard_tunnels()
            wg_peers = await self._api.get_wireguard_peers()
            ipsec = await self._api.get_ipsec_status()
            # One flat OpenVPN list (servers then clients, each tagged with
            # its role) so the gateway sync's tunnel normaliser reads it.
            openvpn: list[dict[str, Any]] = []
            if isinstance(ovpn, dict):
                for role, key in (("server", "servers"), ("client", "clients")):
                    openvpn.extend(
                        {**item, "role": role}
                        for item in (ovpn.get(key) or [])
                        if isinstance(item, dict)
                    )
            # OpenVPN / WireGuard / IPsec status carries peer pubkeys,
            # PSK fragments, and client cert CNs in some pfSense
            # builds. Strip every sensitive key shape before the
            # response leaves the adapter.
            return AdapterResult.ok(
                data=redact_secrets(
                    {
                        "openvpn": openvpn,
                        "wireguard": {"tunnels": wg, "peers": wg_peers},
                        "ipsec": ipsec,
                    }
                )
            )
        except Exception as exc:
            logger.exception("pfSense get_vpn_status failed")
            return _failure(exc, failure_name(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Interfaces / Gateway
    # ═══════════════════════════════════════════════════════════════════════

    async def get_interfaces(self) -> AdapterResult:
        try:
            data = await self._api.get_interfaces()
            stats = await self._api.get_interface_stats()
            return AdapterResult.ok(data={"interfaces": data, "statistics": stats})
        except Exception as exc:
            logger.exception("pfSense get_interfaces failed")
            return _failure(exc, failure_name(exc))

    async def _gateway_health(self) -> dict[str, Any]:
        status = await self._api.get_gateway_status()
        routing = await self._api.get_gateways()
        default = await self._api.get_default_gateway()
        return gateway_health(status, routing, default)

    async def get_gateway_status(self) -> AdapterResult:
        """``{"gateways": [...], "count": n}``: the monitor joined with the config.

        This used to hand pfREST's bare list on, which the gateway health
        view and the firewall poll both read as no answer.
        """
        try:
            return AdapterResult.ok(data=await self._gateway_health())
        except ValueError:
            logger.warning("pfSense gateway status had an unexpected shape")
            return AdapterResult.fail("Gateway status is unavailable")
        except Exception as exc:
            return _failure(exc)

    async def health_check(self) -> AdapterResult:
        """Reachability, name, uptime and gateway health, as the OPNsense adapter answers."""
        try:
            status = await self._api.get_system_status()
            info = await self._api.get_system_info()
            gateways = await self._gateway_health()
        except ValueError:
            logger.warning("pfSense health check read an unexpected shape")
            return AdapterResult.fail("Gateway status is unavailable")
        except Exception as exc:
            logger.exception("pfSense health_check failed")
            return _failure(exc, failure_name(exc))
        status = status if isinstance(status, dict) else {}
        info = info if isinstance(info, dict) else {}
        return AdapterResult.ok(
            data={
                "reachable": True,
                "hostname": str(info.get("hostname") or ""),
                "uptime": str(status.get("uptime") or ""),
                "gateways": gateways["gateways"],
            }
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Services
    # ═══════════════════════════════════════════════════════════════════════

    async def get_services(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_services())
        except Exception as exc:
            return _failure(exc)

    # start / stop / restart route to the client like the staged
    # ``pfsense.services.*`` appliers do, so the generic gateway service-control
    # route reaches the firewall instead of answering NOT_SUPPORTED. Direct-route
    # entry points: they thread ``self._direct_write_force`` (see
    # ``create_firewall_rule``); the client's read-only gate refuses them while
    # ADAPTER_READ_ONLY is on.

    async def _service_action(self, action: str, name: str) -> AdapterResult:
        call = {
            "start": self._api.start_service,
            "stop": self._api.stop_service,
            "restart": self._api.restart_service,
        }[action]
        try:
            result = await call(name, force=self._direct_write_force)
            return AdapterResult.ok(data=result, message=f"Service {name!r}: {action} sent")
        except Exception as exc:
            return _failure(exc)

    async def start_service(self, name: str) -> AdapterResult:
        return await self._service_action("start", name)

    async def stop_service(self, name: str) -> AdapterResult:
        return await self._service_action("stop", name)

    async def restart_service(self, name: str) -> AdapterResult:
        return await self._service_action("restart", name)

    # ═══════════════════════════════════════════════════════════════════════
    # Logs
    # ═══════════════════════════════════════════════════════════════════════

    async def get_system_log(self, limit: int = 100) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_system_log(limit))
        except Exception as exc:
            return _failure(exc)

    async def get_firewall_log(self, limit: int = 100) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_firewall_log(limit))
        except Exception as exc:
            return _failure(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # System Info (gateway API)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_system_info(self) -> AdapterResult:
        try:
            ver = await self._api.get_system_version()
            info = await self._api.get_system_info()
            status = await self._api.get_system_status()
            return AdapterResult.ok(
                data={
                    "hostname": info.get("hostname") if isinstance(info, dict) else "",
                    "version": ver,
                    "system_status": status,
                }
            )
        except Exception as exc:
            logger.exception("pfSense get_system_info failed")
            return _failure(exc, failure_name(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # VLAN Devices (drift detection)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_vlan_devices(self) -> AdapterResult:
        try:
            vlans = await self._api.get_vlans()
            if not isinstance(vlans, list):
                vlans = [vlans] if vlans else []
            return AdapterResult.ok(data=vlans)
        except Exception as exc:
            return _failure(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Static routes (gateway API)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_static_routes(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_static_routes())
        except Exception as exc:
            return _failure(exc)

    async def create_static_route(self, route: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.add_static_route(route, force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="Static route created")
        except Exception as exc:
            return _failure(exc)

    async def update_static_route(self, ref: Any, route: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.update_static_route(
                _row(ref, "routes"), route, force=self._direct_write_force
            )
            return AdapterResult.ok(data=result, message="Static route updated")
        except Exception as exc:
            return _failure(exc)

    async def delete_static_route(self, ref: Any) -> AdapterResult:
        try:
            result = await self._api.delete_static_route(
                _row(ref, "routes"), force=self._direct_write_force
            )
            return AdapterResult.ok(data=result, message=_deleted("Static route", result))
        except Exception as exc:
            return _failure(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # ARP table (gateway API)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_arp_table(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_arp_table())
        except Exception as exc:
            return _failure(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Gateway page tables (rows shaped in ``gateway_reads.py``)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_installed_packages(self) -> AdapterResult:
        try:
            return AdapterResult.ok(
                data=gateway_reads.packages(await self._api.get_installed_packages())
            )
        except Exception as exc:
            return _failure(exc)

    async def get_cron_jobs(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=gateway_reads.cron_jobs(await self._api.get_cron_jobs()))
        except Exception as exc:
            return _failure(exc)

    async def get_lagg_devices(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=gateway_reads.laggs(await self._api.get_laggs()))
        except Exception as exc:
            return _failure(exc)

    async def get_virtual_ips(self) -> AdapterResult:
        try:
            return AdapterResult.ok(
                data=gateway_reads.virtual_ips(await self._api.get_virtual_ips())
            )
        except Exception as exc:
            return _failure(exc)

    async def get_bridges(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=gateway_reads.bridges(await self._api.get_bridges()))
        except Exception as exc:
            return _failure(exc)

    async def get_dhcp_relay_status(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=gateway_reads.dhcp_relay(await self._api.get_dhcp_relay()))
        except Exception as exc:
            return _failure(exc)

    async def get_syslog_destinations(self) -> AdapterResult:
        try:
            return AdapterResult.ok(
                data=gateway_reads.syslog_destinations(await self._api.get_log_settings())
            )
        except Exception as exc:
            return _failure(exc)

    # Trust store. A device body or exception text never reaches the result or
    # the log: the gateway service answers a fixed 502 for any failure here.

    async def get_certificates(self) -> AdapterResult:
        try:
            return AdapterResult.ok(
                data=gateway_reads.certificates(await self._api.get_certificates())
            )
        except Exception:
            return AdapterResult.fail(
                "Certificate inventory could not be retrieved",
                error_code="CERTIFICATE_LIST_FAILED",
            )

    async def get_certificate_authorities(self) -> AdapterResult:
        try:
            return AdapterResult.ok(
                data=gateway_reads.certificate_authorities(
                    await self._api.get_certificate_authorities()
                )
            )
        except Exception:
            return AdapterResult.fail(
                "Trust inventory could not be retrieved", error_code="TRUST_INVENTORY_FAILED"
            )

    async def get_certificate_revocation_lists(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=gateway_reads.crls(await self._api.get_crls()))
        except Exception:
            return AdapterResult.fail(
                "Trust inventory could not be retrieved", error_code="TRUST_INVENTORY_FAILED"
            )

    async def get_trust_overview(self) -> AdapterResult:
        """All three trust inventories; one that failed fails the overview."""
        results = await asyncio.gather(
            self.get_certificate_authorities(),
            self.get_certificates(),
            self.get_certificate_revocation_lists(),
        )
        if not all(r.success and isinstance(r.data, dict) for r in results):
            return AdapterResult.fail(
                "Trust inventory could not be retrieved", error_code="TRUST_INVENTORY_FAILED"
            )
        cas, certs, crl_rows = (
            r.data[key]
            for r, key in zip(
                results, ("certificate_authorities", "certificates", "crls"), strict=True
            )
        )
        return AdapterResult.ok(
            data={
                "trust": {
                    "certificate_authorities": cas,
                    "certificates": certs,
                    "crls": crl_rows,
                    "ca_count": len(cas),
                    "cert_count": len(certs),
                    "crl_count": len(crl_rows),
                }
            }
        )

    # ═══════════════════════════════════════════════════════════════════════
    # System status and the PF state table (the gateway page's monitoring and
    # diagnostics tabs; pfREST ``/status/system`` and ``/firewall/states``)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_temperature(self) -> AdapterResult:
        try:
            reading = gateway_reads.temperature(await self._api.get_system_status())
        except Exception as exc:
            return _failure(exc, "System status could not be read")
        if reading is None:
            # A box with no sensor (a VM) answers like a read pfSense lacks: 501.
            return _unsupported_here(
                "get_temperature", "This pfSense reports no temperature sensor"
            )
        return AdapterResult.ok(data=reading)

    async def get_disk_usage(self) -> AdapterResult:
        try:
            return AdapterResult.ok(
                data=gateway_reads.disk_usage(await self._api.get_system_status())
            )
        except Exception as exc:
            return _failure(exc, "System status could not be read")

    async def get_pf_info(self) -> AdapterResult:
        try:
            return AdapterResult.ok(
                data=gateway_reads.pf_info(await self._api.get_state_table_size())
            )
        except Exception as exc:
            return _failure(exc, "The state table size could not be read")

    async def get_connections(self) -> AdapterResult:
        try:
            rows, size = await asyncio.gather(
                self._api.get_states(limit=gateway_reads.STATE_ROWS),
                self._api.get_state_table_size(),
            )
            return AdapterResult.ok(data=gateway_reads.connections(rows, size))
        except Exception as exc:
            return _failure(exc, "The state table could not be read")

    # ---- VPN and 1:1 NAT for the gateway page (rows without device ids) ------

    async def get_openvpn_status(self) -> AdapterResult:
        try:
            servers, clients, status = await asyncio.gather(
                self._api.get_openvpn_servers(),
                self._api.get_openvpn_clients(),
                self._api.get_openvpn_server_status(),
            )
            return AdapterResult.ok(
                data={
                    "instances": gateway_reads.openvpn_instances(servers, clients),
                    "sessions": gateway_reads.openvpn_sessions(status)["sessions"],
                }
            )
        except Exception as exc:
            return _failure(exc, "The OpenVPN servers and clients could not be read")

    async def get_openvpn_sessions(self) -> AdapterResult:
        try:
            status = await self._api.get_openvpn_server_status()
            return AdapterResult.ok(data=gateway_reads.openvpn_sessions(status))
        except Exception as exc:
            return _failure(exc, "The OpenVPN sessions could not be read")

    async def get_ipsec_tunnels(self) -> AdapterResult:
        try:
            phase1s, phase2s, sas = await asyncio.gather(
                self._api.get_ipsec_tunnels(),
                self._api.get_ipsec_phase2s(),
                self._api.get_ipsec_status(),
            )
            return AdapterResult.ok(data=gateway_reads.ipsec_tunnels(phase1s, phase2s, sas))
        except Exception as exc:
            return _failure(exc, "The IPsec tunnels could not be read")

    async def get_ipsec_status(self) -> AdapterResult:
        try:
            return AdapterResult.ok(
                data=gateway_reads.ipsec_status(await self._api.get_ipsec_status())
            )
        except Exception as exc:
            return _failure(exc, "The IPsec security associations could not be read")

    async def get_wireguard_servers(self) -> AdapterResult:
        try:
            tunnels, peers, status = await asyncio.gather(
                self._api.get_wireguard_tunnels(),
                self._api.get_wireguard_peers(),
                self._api.get_wireguard_tunnel_status(),
            )
            return AdapterResult.ok(data=gateway_reads.wireguard_servers(tunnels, peers, status))
        except Exception as exc:
            return _failure(exc, "The WireGuard tunnels could not be read")

    async def get_wireguard_peers(self) -> AdapterResult:
        try:
            peers, status = await asyncio.gather(
                self._api.get_wireguard_peers(),
                self._api.get_wireguard_peer_status(),
            )
            return AdapterResult.ok(data=gateway_reads.wireguard_peers(peers, status, time.time()))
        except Exception as exc:
            return _failure(exc, "The WireGuard peers could not be read")

    async def get_wireguard_handshakes(self) -> AdapterResult:
        try:
            return AdapterResult.ok(
                data=gateway_reads.wireguard_handshakes(
                    await self._api.get_wireguard_peer_status(), time.time()
                )
            )
        except Exception as exc:
            return _failure(exc, "The WireGuard handshakes could not be read")

    # ---- Site-to-site tunnels (WireGuard) ------------------------------------

    async def push_vpn_config(self, device_id: str, config: dict[str, Any]) -> AdapterResult:
        """One side of a site-to-site WireGuard tunnel (``app.adapters.wireguard_link``)
        as a tunnel and a peer on it, both described ``s2s-<mark>`` so
        ``remove_vpn_config`` finds them; a refused peer removes its tunnel again. A side
        an earlier push made for the same tunnel (new keys from generate-keys, or a retry)
        is changed in place (:meth:`_change_side`): it was deleted and made new at every
        push, and an interface assigned to the tunnel lost it (E1065).

        The ``pfSense-pkg-WireGuard`` package must be installed and switched on (VPN >
        WireGuard > Settings): FreeSDN installs and switches nothing. The tunnel comes
        up and shakes hands; pfSense routes the other side's networks over it only once
        the tunnel is assigned as an interface with a gateway and routes, which FreeSDN
        does not do yet. A template's vendor sections are OPNsense's, so pfSense takes
        only this shape."""
        if not is_tunnel_side(config):
            return AdapterResult.fail(
                "pfSense takes a site-to-site tunnel only as FreeSDN's generated WireGuard "
                "keys (generate-keys), so nothing was pushed",
                error_code="UNSUPPORTED_VPN_TYPE",
            )
        try:
            side = tunnel_side(config)
        except TunnelSideError as exc:
            return AdapterResult.fail(
                f"{exception_text(exc)}, so nothing was pushed", error_code="INVALID_CONFIG"
            )
        force = self._direct_write_force
        self._sides_before.pop(side.name, None)
        replaced: list[str] = []
        replace_done = False  # the earlier side, if any, is gone in full
        made = False  # part of this side is on the box and was not removed again
        apply_sent = False  # the apply that would take this side in effect was sent
        mistaken = ""  # a row a delete removed in place of the one read (E50)
        try:
            settings = await self._api.get_wireguard_settings()
            if settings is None:
                return AdapterResult.fail(
                    "The WireGuard package (pfSense-pkg-WireGuard) is not installed on this "
                    "pfSense, so nothing was pushed",
                    error_code="WIREGUARD_PUSH_FAILED",
                )
            if settings.get("enable") is not True:
                return AdapterResult.fail(
                    "WireGuard is switched off on this pfSense, so it would save this and "
                    "never bring the tunnel up. Nothing was written. Turn on Enable under "
                    "VPN > WireGuard > Settings in pfSense first.",
                    error_code="WIREGUARD_PUSH_FAILED",
                )
            rows = await self._side_rows()
            held = await self._held_side(side, rows)
            if held is not None:
                return await self._change_side(held, side)
            if any(row["descr"] == side.name for row in rows["peer"]):
                # An earlier push's peer left without its tunnel: pfSense gives it to the
                # next tunnel made under the same device name.
                await self._remove_wireguard_side(side.name, force, replaced)
            replace_done = True
            tunnel = await self._api.add_wireguard_tunnel(
                {
                    "enabled": True,
                    "descr": side.name,
                    "listenport": str(side.listen_port),
                    "privatekey": side.private_key,
                    "mtu": side.mtu or 1420,
                    "addresses": [],
                },
                force=force,
            )
            named = tunnel.get("name") if isinstance(tunnel, dict) else None
            device = named if isinstance(named, str) else ""
            made = True
            if not device.strip():
                # pfSense said it saved a tunnel without naming it: it may be on the
                # box, and a peer needs its name. Nothing more is sent (no peer, no
                # apply) until someone has looked.
                raise PfSenseUnreadableWriteError(
                    "pfSense saved the WireGuard tunnel without naming it; the tunnel may "
                    "be on the box, check this pfSense"
                )
            try:
                await self._api.add_wireguard_peer(_side_peer_body(side, device), force=force)
            except Exception:
                try:
                    # The tunnel this push made goes again, by the name the box gave
                    # it and this side's key (the earlier side named so went before it
                    # was made): the apply then made nothing.
                    with undoing_own_writes(1):
                        await self._remove_made_side(device, side, force)
                    made = False
                except _RemovedAnotherRow as wrong:
                    # Its own words, not exception_text: it is raised while the peer's
                    # failure is handled, and must not be named for that one's cause.
                    mistaken = f"; {wrong}"
                except Exception:  # noqa: BLE001 - the side stays half made: said below
                    pass
                raise
            apply_sent = True
            await self._api.apply_wireguard_changes(force=force)
        except AdapterReadOnlyError as exc:
            return _failure(exc)
        except OwnSideError as exc:
            return AdapterResult.fail(exception_text(exc), error_code="CONFLICT")
        except Exception as exc:
            logger.exception("pfSense %s: WireGuard tunnel push failed", self.host)
            failure = f"pfSense did not take the tunnel ({failure_name(exc)})"
            if isinstance(exc, _RemovedAnotherRow):
                mistaken = f"; {exception_text(exc)}"
            lost = push_unsettled(exc, made=made) or bool(mistaken)
            applied = True
            if replaced and (apply_sent or lost):
                # The apply was sent and did not come back done, or part of the new
                # side may be on the box: nothing more is sent (an apply would put
                # that part in effect), and the removed side may still run.
                applied = False
            elif replaced and not replace_done:
                # The earlier side was removed only in part: an apply would put that
                # part in effect. Nothing more is sent.
                applied = False
            elif replaced:
                try:  # the box drops the removed side too
                    await self._api.apply_wireguard_changes(force=force)
                except Exception:  # noqa: BLE001 - said below
                    applied = False
            note, unsure = replaced_note(
                "pfSense", replaced, complete=replace_done, applied=applied, clean=not lost
            )
            failure += note + mistaken
            if unsure or lost:
                return AdapterResult.fail(failure + UNSETTLED_SIDE, error_code=OUTCOME_UNKNOWN)
            return _failure(exc, failure)
        self._sides_before[side.name] = SideBefore(side, device, side.peer_public_key, made=True)
        done = f"configured on {device}" + (
            ", replacing the side pushed before" if replaced else ""
        )
        return self._side_pushed(side, device, side.peer_public_key, done, replaced)

    # How pfSense holds a side, for :class:`SideInPlace`: the tunnel by its device
    # (``tun_wg0``) and a peer on it by its public key, as pfREST's ids are list
    # positions; each write finds its row in a fresh list and checks the row pfSense
    # says it changed. pfREST lists no private and no preshared key: a push that changed
    # the side's own key cannot be undone, and its undo says so.

    _side_box = "pfSense"
    _side_key = "privatekey"

    async def _side_rows(self) -> dict[str, list[dict[str, Any]]]:
        """Every WireGuard peer and tunnel pfSense lists."""
        return {
            kind: _described(await getattr(self._api, f"get_wireguard_{kind}s")(strict=True), kind)
            for kind in ("peer", "tunnel")
        }

    async def _held_side(
        self, side: TunnelSide, rows: dict[str, list[dict[str, Any]]] | None = None
    ) -> HeldSide | None:
        rows = rows or await self._side_rows()
        tunnel = one_tunnel("pfSense", rows["tunnel"], side, label="descr")
        if tunnel is None:
            if places := _tunnels_of(rows, side.name):
                raise OwnSideError(peer_elsewhere("pfSense", side.name, places))
            return None
        device = str(tunnel.get("name") or "")
        if not device.strip():
            raise PfSenseAPIError("pfSense listed a WireGuard tunnel without its device name")
        on_it = [row for row in rows["peer"] if row.get("tun") == device]
        key = side.peer_public_key
        mine = [r for r in on_it if r["descr"] == side.name or r.get("publickey") == key]
        if not mine and (places := _tunnels_of(rows, side.name)):
            # Moved there by hand: pfREST refuses a second peer with its key, at every push.
            raise OwnSideError(peer_elsewhere("pfSense", side.name, places, moved=True))
        peer = own_peer("pfSense", on_it, side, label="descr", key="publickey")
        return HeldSide(
            device,
            None if peer is None else str(peer.get("publickey") or ""),
            tunnel,
            peer or {},
            frozenset(str(row.get("publickey") or "") for row in on_it),
        )

    def _tunnel_change(self, held: HeldSide, side: TunnelSide) -> dict[str, Any]:
        row = held.tunnel_row
        wanted = {"enabled": True, "listenport": str(side.listen_port), "mtu": side.mtu or 1420}
        change = {key: value for key, value in wanted.items() if str(row.get(key)) != str(value)}
        if row.get("publickey") != side.public_key:
            change["privatekey"] = side.private_key
        return change

    def _peer_change(self, held: HeldSide, side: TunnelSide) -> dict[str, Any]:
        body = _side_peer_body(side, held.tunnel)
        if held.peer is None:
            return body
        row = held.peer_row
        keys = ("enabled", "descr", "publickey", "endpoint", "persistentkeepalive")
        change = {key: body[key] for key in keys if (row.get(key) or None) != (body[key] or None)}
        if body["endpoint"]:
            port = body["port"] or _WG_PORT
            if str(row.get("port") or "") != port:
                change["port"] = port
        elif "endpoint" in change:
            change["port"] = None
        notes = {
            net: ip.get("descr")
            for ip in _allowed_ips(row.get("allowedips"))
            for net in networks([f"{ip.get('address')}/{ip.get('mask')}"])
        }
        if notes.keys() != set(side.networks):
            change["allowedips"] = [
                ip | ({"descr": notes[net]} if notes.get(net) else {})
                for net, ip in zip(side.networks, body["allowedips"], strict=True)
            ]
        return change

    def _values_before(self, row: dict[str, Any], change: dict[str, Any]) -> dict[str, Any]:
        before = {key: row.get(key) for key in change}
        if "endpoint" in before:
            before["endpoint"] = before["endpoint"] or None
        if "port" in before:
            before["port"] = (row.get("port") or _WG_PORT) if row.get("endpoint") else None
        if "allowedips" in before:
            before["allowedips"] = _allowed_ips(before["allowedips"])
        if "privatekey" in before:
            before["privatekey"] = key_before(row.get("privatekey"), row.get("publickey"))
        return before

    async def _wireguard_item(
        self, write: str, kind: str, key: dict[str, Any], *body: dict[str, Any]
    ) -> None:
        """Change or delete a row found by ``key`` in a fresh list."""
        try:
            await getattr(self._api, f"{write}_wireguard_item")(
                kind, key, *body, force=self._direct_write_force
            )
        except PfSenseOtherObjectError as exc:
            raise HalfWrittenError(exception_text(exc)) from exc

    async def _save_tunnel(self, tunnel: str, values: dict[str, Any]) -> None:
        await self._wireguard_item("update", "tunnel", {"name": tunnel}, values)

    async def _save_peer(
        self, tunnel: str, peer: str | None, values: dict[str, Any], lost: list[str]
    ) -> str:
        if peer is None:
            await self._api.add_wireguard_peer(values, force=self._direct_write_force)
            return str(values["publickey"])
        key = {"tun": tunnel, "publickey": peer}
        if _needs_a_new_peer(values):
            await self._peer_made_new(key, values, lost)
        else:
            await self._wireguard_item("update", "peer", key, values)
        return str(values.get("publickey", peer))

    async def lost_when_pushed(self, side: TunnelSide) -> str | None:
        """What a push of ``side`` may lose of what was set by hand here, to be asked about
        before it (E1574): a preshared key, when its peer has to be made new, by the push or
        by its undo (E1619), and pfSense does not list the key."""
        held = await self._held_side(side)
        if held is None or held.peer is None or "presharedkey" in held.peer_row:
            return None
        change = self._peer_change(held, side)
        if _needs_a_new_peer(change):
            return KEY_MAY_GO
        undo = self._values_before(held.peer_row, change)
        return KEY_MAY_GO_UNDONE if _needs_a_new_peer(undo) else None

    async def _peer_made_new(
        self, key: dict[str, str], values: dict[str, Any], lost: list[str]
    ) -> None:
        """Take its endpoint from a peer: pfREST refuses an empty one and ignores none, so
        the peer is deleted and added without it. (A keepalive of none it takes.) pfREST
        2.11 lists no preshared key, so one set by hand goes with the old peer; ``lost``
        says so. One that is listed stays."""
        rows = _described(await self._api.get_wireguard_peers(strict=True), "peer")
        row = next((r for r in rows if all(r.get(k) == v for k, v in key.items())), None)
        if row is None:
            raise PfSenseAPIError("pfSense does not list the WireGuard peer any more")
        keep = ("enabled", "descr", "endpoint", "port", "persistentkeepalive")
        body = {**key, **{k: row.get(k) for k in keep}}
        body["allowedips"] = _allowed_ips(row.get("allowedips"))
        listed = "presharedkey" in row
        if row.get("presharedkey"):
            note_sent_secret(row["presharedkey"])
            body["presharedkey"] = row["presharedkey"]
        await self._wireguard_item("delete", "peer", key)
        try:
            await self._api.add_wireguard_peer({**body, **values}, force=self._direct_write_force)
        except Exception as exc:
            raise HalfWrittenError(
                f"pfSense removed the side's peer to add it changed, then did not add it "
                f"({failure_name(exc)})"
                + ("" if listed else ", so a preshared key set on it by hand is gone too")
            ) from exc
        if not listed:
            lost.append(KEY_LOST)

    async def _drop_peer(self, tunnel: str, peer: str) -> None:
        await self._wireguard_item("delete", "peer", {"tun": tunnel, "publickey": peer})

    async def _apply_side(self) -> None:
        await self._api.apply_wireguard_changes(force=self._direct_write_force)

    async def _remove_pushed(
        self, device_id: str, tunnel_id: str, before: SideBefore
    ) -> AdapterResult:
        return await self.remove_vpn_config(device_id, tunnel_id)

    def _side_pushed(
        self, side: TunnelSide, tunnel: str, peer: str, done: str, replaced: list[str]
    ) -> AdapterResult:
        return AdapterResult.ok(
            data={
                "tunnel": tunnel,
                "name": side.name,
                "public_key": side.public_key,
                "replaced": replaced,
            },
            message=f"WireGuard tunnel {side.name} {done}: listening on {side.listen_port}",
        )

    async def _remove_made_side(self, device: str, side: TunnelSide, force: bool) -> None:
        """Delete the tunnel a push made (the box named it ``device``; it holds this
        side's description and key) and a peer of this side on it (one whose add went
        unanswered may be there). Removed by description, a side another push of the
        same tunnel made in the meantime went too, and the apply still said it made
        nothing. pfREST ids are list positions, so each
        delete reads its list again; a tunnel not listed once, exactly so, is left
        alone and an error says so. The tunnel is found before any peer goes: a peer of
        a tunnel another push made meanwhile (its own key) matched this side's peer and
        went before the tunnel was found not to be this push's (12-17 late review).
        Each kind's list is read just after the turn is asked and just before its delete,
        and pfSense's answer (the row it removed) must be the row read: a row moved by
        hand in between stops the cleanup, and the error names what went (E50)."""
        own = {
            "peer": {"tun": device, "descr": side.name, "publickey": side.peer_public_key},
            "tunnel": {"name": device, "descr": side.name, "publickey": side.public_key},
        }

        async def _own(kind: str) -> list[dict[str, Any]]:
            rows = _described(await getattr(self._api, f"get_wireguard_{kind}s")(strict=True), kind)
            match = [r for r in rows if all(r.get(k) == v for k, v in own[kind].items())]
            if len(match) > 1 or (kind == "tunnel" and not match):
                raise PfSenseAPIError(f"pfSense does not list the WireGuard {kind} this push made")
            return match

        from app.core.device_slot import turn_still_held

        await _own("tunnel")
        for kind in ("peer", "tunnel"):
            # Still this push's turn (E50): one that lapsed (a stalled holder) may be
            # another push's, its rows at these list positions. Asked before the read,
            # so nothing waits between the read and its delete.
            if not await turn_still_held():
                raise PfSenseAPIError(
                    "The firewall's write turn ended before the cleanup was done; "
                    "nothing more was removed"
                )
            for row in await _own(kind):
                delete = getattr(self._api, f"delete_wireguard_{kind}")
                _removed_as_read(kind, await delete(row["id"], force=force), row)

    async def _remove_wireguard_side(self, name: str, force: bool, removed: list[str]) -> None:
        """Delete the peers, then the tunnels, described ``name``, adding each to
        ``removed`` as it goes. pfREST ids are list positions that shift on every
        delete, so each delete re-reads its list, and pfSense's answer (the row it
        removed) must be the row read there: one moved by hand in between stops it, and
        the error names what went (E50)."""
        for kind in ("peer", "tunnel"):
            for deleted in range(65):
                rows = _described(
                    await getattr(self._api, f"get_wireguard_{kind}s")(strict=True), kind
                )
                match = next((r for r in rows if r.get("descr") == name), None)
                if match is None:
                    break
                if deleted == 64:
                    raise PfSenseAPIError(f"pfSense still lists WireGuard {kind}s of {name}")
                delete = getattr(self._api, f"delete_wireguard_{kind}")
                _removed_as_read(kind, await delete(match["id"], force=force), match)
                removed.append(f"wg_{kind}:{match.get('name') or match.get('tun') or ''}")

    async def _wireguard_side_running(self, name: str) -> bool | None:
        """Whether WireGuard still runs the side ``name`` that the saved configuration
        no longer has (an earlier removal deleted it, then its apply failed): True when
        a running row is named ``name``; None when a running row has no name (once its
        saved entry is gone nothing names it: it may be this side, or another's);
        False otherwise."""
        unnamed = False
        for kind in ("tunnel", "peer"):
            rows = _described(
                await getattr(self._api, f"get_wireguard_{kind}_status")(strict=True),
                f"running {kind}",
            )
            if any(r["descr"] == name for r in rows):
                return True
            unnamed = unnamed or any(not r["descr"].strip() for r in rows)
        return None if unnamed else False

    async def side_renamed(self, tunnel_id: str) -> str | None:
        """Why ``remove_vpn_config`` is not to be asked: the tunnel was renamed by hand. The
        removal would take its peer off it and leave it there, running (E1102)."""
        name = side_name(tunnel_id)
        if not name or (
            await self._api.get_wireguard_settings() is None
            and not await self._api.wireguard_package_installed()
        ):
            return None
        rows = await self._side_rows()
        if any(row["descr"] == name for row in rows["tunnel"]):
            return None
        places = _tunnels_of(rows, name)
        return peer_elsewhere("pfSense", name, places, done="removed") if places else None

    async def remove_vpn_config(
        self, device_id: str, tunnel_id: str, vpn_type: str | None = None
    ) -> AdapterResult:
        """What ``push_vpn_config`` made for ``tunnel_id``: its peers and tunnel
        (``vpn_type`` is not needed: every side this push makes is WireGuard).

        With nothing of the side saved, WireGuard is applied (every saved WireGuard
        change goes into effect, someone else's too) only when it runs the side by its
        name; a running row without a name may be the side or another's, and is an
        error of the removal: nothing is applied."""
        name = side_name(tunnel_id)
        if not name:
            return AdapterResult.fail(
                "No tunnel id to find the tunnel by; nothing was removed",
                error_code="INVALID_IDENTIFIER",
            )
        force = self._direct_write_force
        removed: list[str] = []
        try:
            if (
                await self._api.get_wireguard_settings() is None
                and not await self._api.wireguard_package_installed()
            ):
                # The package is not installed: no tunnel of it is saved or runs.
                return AdapterResult.ok(
                    data={"removed": [], "tunnel_id": tunnel_id},
                    message="WireGuard is not installed: nothing to remove",
                )
            await self._remove_wireguard_side(name, force, removed)
            if removed:
                await self._api.apply_wireguard_changes(force=force)
            else:
                try:
                    running = await self._wireguard_side_running(name)
                except AdapterReadOnlyError:
                    raise
                except Exception as exc:
                    # Only reads were sent: a timeout here leaves no write unsettled.
                    logger.warning(
                        "pfSense %s: WireGuard running state read failed (%s)",
                        self.host,
                        type(exc).__name__,
                    )
                    return AdapterResult.fail(
                        "pfSense's WireGuard running state could not be read "
                        f"({failure_name(exc)}); nothing was applied. Check the gateway",
                        error_code="VPN_RUNNING_STATE_UNCLEAR",
                    )
                if running is None:
                    return AdapterResult.fail(
                        "pfSense's WireGuard runs a tunnel or peer without a name, which "
                        "may be this side (its saved entry deleted, not applied) or "
                        "another's; nothing was applied. Check the gateway",
                        error_code="VPN_RUNNING_STATE_UNCLEAR",
                    )
                if running:
                    await self._api.apply_wireguard_changes(force=force)
        except AdapterReadOnlyError as exc:
            return _failure(exc)
        except Exception as exc:
            logger.exception("pfSense %s: WireGuard tunnel removal failed", self.host)
            failure = f"pfSense did not remove the tunnel ({failure_name(exc)})"
            if isinstance(exc, _RemovedAnotherRow):
                return AdapterResult.fail(
                    f"{failure}; {exception_text(exc)}"
                    + (removal_unsettled("pfSense", removed) if removed else ""),
                    error_code=OUTCOME_UNKNOWN,
                )
            if removed or answer_lost(exc):
                return AdapterResult.fail(
                    failure + removal_unsettled("pfSense", removed), error_code=OUTCOME_UNKNOWN
                )
            return _failure(exc, failure)
        return AdapterResult.ok(
            data={"removed": removed, "tunnel_id": tunnel_id},
            message=f"Removed {len(removed)} VPN resource(s)"
            if removed
            else "No matching VPN resources found — may already be removed",
        )

    # ---- WireGuard from the gateway page --------------------------------------
    #
    # Tunnels and peers through pfREST (pfSense-pkg-WireGuard installed; FreeSDN
    # installs nothing). The page names a tunnel by its device (``tun_wg0``) and a
    # peer by the reference the WireGuard view gives it (its tunnel and public key):
    # pfREST's ids are list positions. A save while WireGuard's global switch is off
    # is kept, as pfSense's own page does, and the answer says so.

    async def _wireguard_change(
        self, what: str, write: Callable[[bool], Awaitable[Any]], *, secret: str = ""
    ) -> AdapterResult | tuple[Any, bool]:
        """Run one write (the package checked first) and apply it: pfSense's answer
        and whether WireGuard is switched off, or the failure. ``secret`` never
        reaches a message."""
        force = self._direct_write_force
        try:
            settings = await self._api.get_wireguard_settings()
            if settings is None:
                return AdapterResult.fail(
                    "The WireGuard package (pfSense-pkg-WireGuard) is not installed on this "
                    "pfSense, so nothing was written",
                    error_code="NOT_SUPPORTED",
                )
            answer = await write(force)
            await self._api.apply_wireguard_changes(force=force)
        except AdapterReadOnlyError as exc:
            return _failure(exc)
        except Exception as exc:
            logger.warning("pfSense %s: %s failed (%s)", self.host, what, type(exc).__name__)
            text = exception_text(exc)
            if not text or (secret and secret in text):
                text = failure_name(exc)
            return _failure(exc, f"pfSense did not {what}: {text}")
        return answer, settings.get("enable") is not True

    @staticmethod
    def _wireguard_done(message: str, data: dict[str, Any], off: bool) -> AdapterResult:
        if off:
            message += (
                "; WireGuard is switched off on this pfSense, so it takes effect once Enable "
                "is on under VPN > WireGuard > Settings"
            )
        return AdapterResult.ok(data=data, message=message)

    @staticmethod
    def _tunnel_key(vendor_id: str) -> dict[str, str]:
        if not _WG_DEVICE.fullmatch(str(vendor_id or "")):
            raise refs.RefError("a pfSense WireGuard tunnel is addressed by its device (tun_wg0)")
        return {"name": str(vendor_id)}

    async def create_wireguard_server(self, server: dict[str, Any]) -> AdapterResult:
        """A WireGuard tunnel. Its key pair is made here, at apply time: the private key
        goes to pfSense only, never into the staged change, the audit or the reply;
        the public key comes back for the peers."""
        from app.services.vpn_integration import WireGuardService

        private_key, public_key = WireGuardService.generate_keypair()
        body = {"enabled": True, "mtu": 1420, "addresses": [], **server}
        body["privatekey"] = private_key
        outcome = await self._wireguard_change(
            "create the WireGuard tunnel",
            lambda force: self._api.add_wireguard_tunnel(body, force=force),
            secret=private_key,
        )
        if isinstance(outcome, AdapterResult):
            return outcome
        answer, off = outcome
        device = str(answer.get("name") or "") if isinstance(answer, dict) else ""
        return self._wireguard_done(
            f"WireGuard tunnel {device} created" if device else "WireGuard tunnel created",
            {"id": device, "name": device, "public_key": public_key},
            off,
        )

    async def update_wireguard_server(
        self, vendor_id: str, server: dict[str, Any]
    ) -> AdapterResult:
        try:
            key = self._tunnel_key(vendor_id)
        except refs.RefError as exc:
            return _failure(exc)
        body = {k: v for k, v in server.items() if k not in ("privatekey", "publickey", "name")}
        outcome = await self._wireguard_change(
            "change the WireGuard tunnel",
            lambda force: self._api.update_wireguard_item("tunnel", key, body, force=force),
        )
        if isinstance(outcome, AdapterResult):
            return outcome
        return self._wireguard_done(
            f"WireGuard tunnel {vendor_id} changed", {"id": vendor_id}, outcome[1]
        )

    async def delete_wireguard_server(self, vendor_id: str) -> AdapterResult:
        """Refused while the tunnel has peers: pfREST deletes the tunnel alone, and its
        peers then belong to the next tunnel pfSense makes under the same device name
        (lab 2.8.1, 2026-12-06)."""
        try:
            key = self._tunnel_key(vendor_id)
            peers = [
                str(p.get("descr") or p.get("publickey") or "")
                for p in await self._api.get_wireguard_peers()
                if isinstance(p, dict) and p.get("tun") == key["name"]
            ]
        except refs.RefError as exc:
            return _failure(exc)
        except Exception as exc:
            return _failure(exc, f"The WireGuard peers of {vendor_id} could not be read")
        if peers:
            return AdapterResult.fail(
                f"{vendor_id} still has {len(peers)} peer(s) ({', '.join(peers)}). pfSense "
                "keeps a deleted tunnel's peers and gives them to the next tunnel made "
                "under this name, so delete its peers first. Nothing was deleted.",
                error_code="CONFLICT",
            )
        outcome = await self._wireguard_change(
            "delete the WireGuard tunnel",
            lambda force: self._api.delete_wireguard_item("tunnel", key, force=force),
        )
        if isinstance(outcome, AdapterResult):
            return outcome
        return self._wireguard_done(
            f"WireGuard tunnel {vendor_id} deleted", {"id": vendor_id}, outcome[1]
        )

    async def create_wireguard_peer(self, peer: dict[str, Any]) -> AdapterResult:
        body = {"enabled": True, **peer}
        if not body.get("tun") or not body.get("publickey"):
            return AdapterResult.fail(
                "A pfSense WireGuard peer needs its tunnel and the peer's public key, so "
                "nothing was written",
                error_code="INVALID_CONFIG",
            )
        outcome = await self._wireguard_change(
            "add the WireGuard peer",
            lambda force: self._api.add_wireguard_peer(body, force=force),
            secret=str(body.get("presharedkey") or ""),
        )
        if isinstance(outcome, AdapterResult):
            return outcome
        ref = refs.row_ref("wireguard_peers", {"tun": body["tun"], "publickey": body["publickey"]})
        return self._wireguard_done(
            f"WireGuard peer added to {body['tun']}", {"id": ref}, outcome[1]
        )

    async def update_wireguard_peer(self, vendor_id: str, peer: dict[str, Any]) -> AdapterResult:
        try:
            key = _row(vendor_id, "wireguard_peers")
        except refs.RefError as exc:
            return _failure(exc)
        if peer.get("endpoint") == "" or peer.get("port") == "":
            return AdapterResult.fail(
                "pfSense's API cannot clear a peer's endpoint or port (it refuses an empty "
                "one and ignores none). Delete the peer and add it again without one. "
                "Nothing was changed.",
                error_code="INVALID_CONFIG",
            )
        outcome = await self._wireguard_change(
            "change the WireGuard peer",
            lambda force: self._api.update_wireguard_item("peer", key, peer, force=force),
            secret=str(peer.get("presharedkey") or ""),
        )
        if isinstance(outcome, AdapterResult):
            return outcome
        after = {
            "tun": peer.get("tun", key["tun"]),
            "publickey": peer.get("publickey", key["publickey"]),
        }
        return self._wireguard_done(
            "WireGuard peer changed", {"id": refs.row_ref("wireguard_peers", after)}, outcome[1]
        )

    async def delete_wireguard_peer(self, vendor_id: str) -> AdapterResult:
        try:
            key = _row(vendor_id, "wireguard_peers")
        except refs.RefError as exc:
            return _failure(exc)
        outcome = await self._wireguard_change(
            "delete the WireGuard peer",
            lambda force: self._api.delete_wireguard_item("peer", key, force=force),
        )
        if isinstance(outcome, AdapterResult):
            return outcome
        return self._wireguard_done("WireGuard peer deleted", {"id": vendor_id}, outcome[1])

    # ── OpenVPN instances (the gateway page's OpenVPN tab) ──────────────────
    # pfREST writes a server or client and starts, restarts or stops it in the same
    # call; there is no apply. An instance is addressed by its interface name.

    @staticmethod
    def _openvpn_key(vendor_id: str) -> tuple[str, int]:
        match = _OVPN_IF.fullmatch(str(vendor_id or ""))
        if match is None:
            raise refs.RefError(
                "a pfSense OpenVPN instance is addressed by its interface (ovpns1, ovpnc2)"
            )
        return ("server" if match[1] == "s" else "client"), int(match[2])

    async def _openvpn_caref(self, certref: str) -> str:
        """The CA that signed the firewall certificate ``certref``: pfSense needs both,
        the page picks the certificate."""
        for cert in await self._api.get_certificates():
            if isinstance(cert, dict) and cert.get("refid") == certref:
                caref = str(cert.get("caref") or "")
                if not caref:
                    raise ValueError(
                        f"certificate {certref} was not signed by a CA on this pfSense; "
                        "OpenVPN needs one that was"
                    )
                return caref
        raise ValueError(f"certificate {certref} is not on this pfSense")

    async def _openvpn_change(
        self, what: str, write: Callable[[bool], Awaitable[Any]], *, secret: str = ""
    ) -> AdapterResult | Any:
        force = self._direct_write_force
        try:
            return await write(force)
        except AdapterReadOnlyError as exc:
            return _failure(exc)
        except Exception as exc:
            logger.warning("pfSense %s: %s failed (%s)", self.host, what, type(exc).__name__)
            text = exception_text(exc)
            if not text or (secret and secret in text):
                text = failure_name(exc)
            return _failure(exc, f"pfSense did not {what}: {text}")

    async def create_openvpn_instance(self, instance: dict[str, Any]) -> AdapterResult:
        """An OpenVPN server or client from the gateway page's fields (pfREST names,
        ``role`` and ``port`` still the page's). A server gets a new TLS key for its
        control channel (pfSense's own default), made here and sent to pfSense only;
        a client has none (the page has no field for the server's)."""
        body = dict(instance)
        role = str(body.pop("role", None) or "server")
        port = body.pop("port", None)
        if role not in ("server", "client"):
            return AdapterResult.fail(
                f"An OpenVPN instance is a server or a client, not {role!r}; nothing was written",
                error_code="INVALID_CONFIG",
            )
        required = ("certref", "tunnel_network") if role == "server" else ("certref", "server_addr")
        missing = [_OVPN_LABELS[k] for k in required if not body.get(k)]
        if missing:
            return AdapterResult.fail(
                f"A pfSense OpenVPN {role} needs its {' and '.join(missing)}; nothing was written",
                error_code="INVALID_CONFIG",
            )
        if role == "server":
            body.pop("server_addr", None)
        try:
            caref = await self._openvpn_caref(str(body["certref"]))
        except ValueError as exc:
            return AdapterResult.fail(
                f"{exception_text(exc)}; nothing was written", error_code="INVALID_CONFIG"
            )
        except Exception as exc:
            return _failure(exc, "The firewall's certificates could not be read")
        defaults = _OVPN_SERVER if role == "server" else _OVPN_CLIENT
        body = {**_OVPN_COMMON, **defaults, **body, "caref": caref}
        if body.get("protocol") in _OVPN_MULTIHOME:
            body.pop("interface", None)
        if port not in (None, ""):
            body["local_port" if role == "server" else "server_port"] = str(port)
        key = ""
        if role == "server":
            key = _openvpn_static_key()
            body.update({"use_tls": True, "tls": key, "tls_type": "auth"})
        outcome = await self._openvpn_change(
            f"create the OpenVPN {role}",
            lambda force: self._api.add_openvpn_instance(role, body, force=force),
            secret=key,
        )
        if isinstance(outcome, AdapterResult):
            return outcome
        vpnid = outcome.get("vpnid") if isinstance(outcome, dict) else None
        name = f"ovpn{role[0]}{vpnid}" if isinstance(vpnid, int) else ""
        message = f"OpenVPN {role} {name} created" if name else f"OpenVPN {role} created"
        if role == "client":
            message += " (without a TLS key: add the server's on pfSense if it uses one)"
        return AdapterResult.ok(data={"id": name or None, "vpnid": vpnid}, message=message)

    async def update_openvpn_instance(
        self, vendor_id: str, instance: dict[str, Any]
    ) -> AdapterResult:
        try:
            role, vpnid = self._openvpn_key(vendor_id)
        except refs.RefError as exc:
            return _failure(exc)
        body = dict(instance)
        if body.pop("role", None) not in (None, "", role):
            return AdapterResult.fail(
                f"{vendor_id} is an OpenVPN {role}; a server cannot become a client or the "
                "other way round. Nothing was changed.",
                error_code="INVALID_CONFIG",
            )
        port = body.pop("port", None)
        if port not in (None, ""):
            body["local_port" if role == "server" else "server_port"] = str(port)
        if role == "server":
            body.pop("server_addr", None)
        required = ("certref", "tunnel_network") if role == "server" else ("certref", "server_addr")
        cleared = [k for k in required if body.get(k) == ""]
        if cleared:
            return AdapterResult.fail(
                f"A pfSense OpenVPN {role} cannot be left without its "
                f"{' or '.join(_OVPN_LABELS[k] for k in cleared)}. Nothing was changed.",
                error_code="INVALID_CONFIG",
            )
        if body.get("certref"):
            try:
                body["caref"] = await self._openvpn_caref(str(body["certref"]))
            except ValueError as exc:
                return AdapterResult.fail(
                    f"{exception_text(exc)}; nothing was changed", error_code="INVALID_CONFIG"
                )
            except Exception as exc:
                return _failure(exc, "The firewall's certificates could not be read")
        protocol = body.get("protocol")
        if protocol and protocol not in _OVPN_MULTIHOME and "interface" not in body:
            # From UDP or TCP to one address family: pfREST then needs an interface,
            # which a multihome instance does not have (lab 2.8.1). WAN, as on create.
            try:
                listed = await (
                    self._api.get_openvpn_servers()
                    if role == "server"
                    else self._api.get_openvpn_clients()
                )
            except Exception as exc:
                return _failure(exc, f"The OpenVPN {role}s could not be read")
            current = next(
                (r for r in listed or [] if isinstance(r, dict) and r.get("vpnid") == vpnid),
                None,
            )
            if current is not None and not current.get("interface"):
                body["interface"] = "wan"
        outcome = await self._openvpn_change(
            f"change the OpenVPN {role}",
            lambda force: self._api.update_openvpn_instance(role, vpnid, body, force=force),
        )
        if isinstance(outcome, AdapterResult):
            return outcome
        return AdapterResult.ok(
            data={"id": vendor_id, "vpnid": vpnid}, message=f"OpenVPN {role} {vendor_id} changed"
        )

    async def delete_openvpn_instance(self, vendor_id: str) -> AdapterResult:
        try:
            role, vpnid = self._openvpn_key(vendor_id)
        except refs.RefError as exc:
            return _failure(exc)
        outcome = await self._openvpn_change(
            f"delete the OpenVPN {role}",
            lambda force: self._api.delete_openvpn_instance(role, vpnid, force=force),
        )
        if isinstance(outcome, AdapterResult):
            return outcome
        return AdapterResult.ok(
            data={"id": vendor_id, "vpnid": vpnid}, message=f"OpenVPN {role} {vendor_id} deleted"
        )

    async def kill_openvpn_session(self, session_id: str) -> AdapterResult:
        """End a connected OpenVPN client by its session row's ``id``."""
        match = _OVPN_SESSION.fullmatch(session_id or "")
        if not match:
            return AdapterResult.fail(
                f"{session_id!r} is not a pfSense OpenVPN session (server:client:address, "
                "from the sessions list); nothing was ended.",
                error_code="INVALID_IDENTIFIER",
            )
        vpnid, client_id, remote = int(match[1]), int(match[2]), match[3]
        outcome = await self._openvpn_change(
            "end the OpenVPN session",
            lambda force: self._api.end_openvpn_session(vpnid, client_id, remote, force=force),
        )
        if isinstance(outcome, AdapterResult):
            if outcome.error_code == "NOT_FOUND":
                return AdapterResult.fail(
                    f"No OpenVPN client {client_id} from {remote} is connected to server "
                    f"{vpnid} (it may have ended or reconnected: reload the sessions); "
                    "nothing was ended.",
                    error_code="NOT_FOUND",
                )
            return outcome
        ended = outcome if isinstance(outcome, dict) else {}
        who = str(ended.get("common_name") or "") or f"client {client_id}"
        return AdapterResult.ok(
            data={"id": session_id, "vpnid": vpnid, "client_id": client_id, "address": remote},
            message=(
                f"Ended the OpenVPN session of {who} ({remote}). pfSense tells the client "
                "to stop, and the session leaves the list within a few seconds; a client "
                "its user or a service starts again comes back: revoke its certificate to "
                "keep it out."
            ),
        )

    async def get_onetoone_nat_rules(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=gateway_reads.onetoone_nat(await self._api.get_nat_1to1()))
        except Exception as exc:
            return _failure(exc, "The 1:1 NAT mappings could not be read")

    # ═══════════════════════════════════════════════════════════════════════
    # Diagnostics
    # ═══════════════════════════════════════════════════════════════════════

    async def run_ping(self, target: str, **kwargs: Any) -> AdapterResult:
        """Ping ``target`` from the firewall (pfREST's ``/diagnostics/ping``, ``count``
        clamped to the 1-10 it accepts), reported as OPNsense's ping is: packets sent and
        received, loss and round-trip times, plus the command's own output. No reply at
        all is a result (100% loss); a run that sent nothing (a name the box cannot
        resolve, exit code 68) is a failure in the box's own words."""
        try:
            count = kwargs.get("count", 4)
            # Diagnostic POSTs are non-mutating; pass ``force=True`` so
            # the universal ``ADAPTER_READ_ONLY`` gate doesn't refuse the
            # probe when the operator only wants a ping.
            reply = await self._api.run_ping(target, count=count, force=True)
        except Exception as exc:
            return _failure(exc)
        output = str(reply.get("output") or "").strip() if isinstance(reply, dict) else ""
        figures = _ping_figures(output)
        if figures["packets_sent"] is None:
            said = output.splitlines()[0].removeprefix("ping: ").strip() if output else ""
            code = reply.get("result_code") if isinstance(reply, dict) else None
            return AdapterResult.fail(
                f"Ping to {target} failed: {said or f'pfSense gave no ping result (exit code {code})'}"
            )
        return AdapterResult.ok(data={"target": target, **figures, "error": None, "output": output})

    async def run_traceroute(self, target: str, **kwargs: Any) -> AdapterResult:
        return _not_supported("pfSense REST API v2 has no traceroute endpoint")

    async def run_dns_lookup(self, hostname: str, **kwargs: Any) -> AdapterResult:
        return _not_supported("pfSense REST API v2 has no DNS lookup endpoint")

    # ═══════════════════════════════════════════════════════════════════════
    # Reboot / halt (generic gateway routes; same client calls as the staged
    # ``pfsense.system.reboot`` / ``pfsense.system.halt`` appliers)
    # ═══════════════════════════════════════════════════════════════════════

    async def reboot_device(self, device_id: str = "") -> AdapterResult:
        try:
            result = await self._api.reboot(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="Reboot initiated")
        except Exception as exc:
            logger.warning("pfSense reboot_device failed: %s", type(exc).__name__)
            return _failure(exc)

    async def halt_device(self, device_id: str = "") -> AdapterResult:
        try:
            result = await self._api.halt(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="Halt initiated")
        except Exception as exc:
            logger.warning("pfSense halt_device failed: %s", type(exc).__name__)
            return _failure(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Backup
    # ═══════════════════════════════════════════════════════════════════════

    async def create_backup(self, **kwargs: Any) -> AdapterResult:
        """Do not treat arbitrary configuration payloads as saved backups."""
        return AdapterResult.fail(
            "pfSense backup creation is not supported by this adapter; no backup was created",
            error_code="NOT_SUPPORTED",
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Firmware
    # ═══════════════════════════════════════════════════════════════════════

    async def get_firmware_info(self) -> AdapterResult:
        return _not_supported(
            "pfSense REST API v2 has no firmware or update-status endpoint; the installed "
            "version is in the system information"
        )

    # ═══════════════════════════════════════════════════════════════════════
    # ╔═══════════════════════════════════════════════════════════════════╗
    # ║  DISTRIBUTION ENGINE METHODS                                      ║
    # ║  Called by distribution_service.py via getattr(adapter, action)    ║
    # ╚═══════════════════════════════════════════════════════════════════╝
    # ═══════════════════════════════════════════════════════════════════════

    # ── helpers ───────────────────────────────────────────────────────────

    async def _interfaces(self) -> list[dict[str, Any]]:
        """Interface assignments (``id`` = wan/lan/optN, ``if`` = real NIC)."""
        data = await self._api.get_interfaces()
        if isinstance(data, dict):  # tolerate a mapping keyed by interface id
            return [
                {**iface, "id": iface.get("id", key)}
                for key, iface in data.items()
                if isinstance(iface, dict)
            ]
        if isinstance(data, list):
            return [iface for iface in data if isinstance(iface, dict)]
        return []

    async def _vlans_with_tag(self, vlan_id: int) -> list[dict[str, Any]]:
        vlans = await self._api.get_vlans()
        if not isinstance(vlans, list):
            return []
        out = []
        for v in vlans:
            if not isinstance(v, dict):
                continue
            try:
                if int(v.get("tag", 0)) == vlan_id:
                    out.append(v)
            except (TypeError, ValueError):
                continue
        return out

    @staticmethod
    def _vlanif(vlan: dict[str, Any], vlan_id: int) -> str:
        return str(vlan.get("vlanif") or f"{vlan.get('if', '')}.{vlan_id}")

    async def _assigned_interface_id(self, real_if: str) -> str | None:
        """The interface id (``optN``) assigned to a real interface, if any."""
        for iface in await self._interfaces():
            if str(iface.get("if", "")) == real_if and iface.get("id"):
                return str(iface["id"])
        return None

    async def _already_routed(
        self, vlan: dict[str, Any], vlan_id: int, address: str, prefix: int
    ) -> tuple[str, AdapterResult | None]:
        """The id of ``vlan``'s interface when it carries ``address/prefix`` (E214: any
        VLAN with the tag was reported as already there, one no interface was assigned to
        included, and the VLAN had no gateway). ``("", None)``: FreeSDN's own VLAN
        without an interface (a create whose assignment failed), to be finished.
        Otherwise the refusal; nothing was changed."""
        real_if = self._vlanif(vlan, vlan_id)
        iface = next((i for i in await self._interfaces() if str(i.get("if", "")) == real_if), None)
        if iface is None:
            if str(vlan.get("descr") or "").startswith(_MANAGED_TAG):
                return "", None
            has = "is not assigned to an interface"
        else:
            have = str(iface.get("ipaddr") or "")
            if have == address and str(iface.get("subnet") or prefix) == str(prefix):
                return str(iface.get("id") or ""), None
            size = f"/{iface['subnet']}" if have and iface.get("subnet") else ""
            has = f"is interface {iface.get('id')} with {f'{have}{size}' if have else 'no address'}"
        return "", AdapterResult.fail(
            f"VLAN {vlan_id} on {vlan.get('if')} is there already and {has}, not "
            f"{address}/{prefix}; nothing was changed. Give it that address on the pfSense "
            "(Interfaces > Assignments), or remove it, and try again.",
            error_code="VLAN_EXISTS",
        )

    async def _load_saved(self, iface: str, vlan_id: int) -> AdapterResult | None:
        """Apply ``iface`` when it is saved and waits for that: an apply that failed before
        left the address in the configuration only, and the retry said the VLAN was there
        with nothing on the interface. pfSense applies every waiting interface at once, so
        with changes to others waiting nothing is applied; that refusal is returned."""
        waiting = await self._api.pending_interfaces()
        if iface not in waiting:
            return None
        if others := [name for name in waiting if name != iface]:
            return AdapterResult.fail(
                f"VLAN {vlan_id} is saved on interface {iface} and not applied yet, and so are "
                f"changes to {', '.join(others)}, which FreeSDN would put into effect with it. "
                "Nothing was applied: apply them on the pfSense (Interfaces), then try again.",
                error_code="CONFLICT",
            )
        await self._api.apply_interface_changes(force=self._direct_write_force)
        return None

    async def _others_wait(self, own: str | None, change: str) -> AdapterResult | None:
        """The refusal of a ``change`` while changes to other interfaces than ``own`` are
        saved and not applied: pfSense applies every waiting interface at once, so this
        change's apply put somebody's half-made ones into effect (E642). Asked before
        anything is written."""
        others = [name for name in await self._api.pending_interfaces() if name != own]
        if not others:
            return None
        return AdapterResult.fail(
            f"Changes to {', '.join(others)} are saved on the pfSense and not applied yet, and "
            f"{change} would put them into effect with it. Nothing was changed: apply them on "
            "the pfSense (Interfaces), then try again.",
            error_code="CONFLICT",
        )

    async def _resolve_parent_interface(self) -> str:
        """The NIC new VLANs ride on: LAN's, else the first non-WAN one.

        Refuses instead of guessing a NIC name when neither exists.
        """
        ifaces = await self._interfaces()
        lan = [i for i in ifaces if str(i.get("id", "")).lower() == "lan"]
        others = [i for i in ifaces if str(i.get("id", "")).lower() not in ("wan", "lan")]
        for iface in lan + others:
            real_if = str(iface.get("if") or "")
            if real_if:
                # A VLAN cannot ride on a VLAN: use the NIC under it.
                parent = real_if.split(".", 1)[0]
                validate_id(parent, label="interface")
                return parent
        raise PfSenseAPIError(
            "could not determine the parent interface for a new VLAN; pass parent_if"
        )

    async def _resolve_dhcp_interface(self, interface: str) -> str | None:
        """The DHCP server id for ``interface``: an interface id as is, or the
        interface assigned to ``vlanN``. None when that VLAN, or its
        assignment, does not exist."""
        return (await self._resolve_dhcp_target(interface))[0]

    async def _resolve_dhcp_target(
        self, interface: str
    ) -> tuple[str | None, str | None, str | None]:
        """:meth:`_resolve_dhcp_interface` and, for ``vlanN``, the real interface
        (``igb0.40``) the server id stands for and that VLAN's own description, read
        on the way: what an undo checks the id still names, and that the VLAN is not a
        replacement on the same parent. None
        for an interface id given as is, which is not read."""
        m = _VLAN_IFACE_RE.match(interface or "")
        if not m:
            validate_id(interface, label="interface")
            return interface, None, None
        vlan_id = int(m.group(1))
        vlans = await self._vlans_with_tag(vlan_id)
        if len(vlans) > 1:
            raise PfSenseAPIError(
                f"VLAN {vlan_id} exists on several parent interfaces; refusing to guess",
                status_code=409,
            )
        if not vlans:
            return None, None, None
        real_if = self._vlanif(vlans[0], vlan_id)
        descr = str(vlans[0].get("descr") or "")
        return await self._assigned_interface_id(real_if), real_if, descr

    # ── Tier 1: VLAN Interface CRUD ──────────────────────────────────────

    async def create_vlan_interface(
        self,
        vlan_id: int,
        name: str = "",
        subnet: str = "",
        gateway_ip: str = "",
        description: str = "",
        *,
        parent_if: str | None = None,
    ) -> AdapterResult:
        """
        Create a VLAN sub-interface on pfSense.

        Called by the distribution engine (Tier 1).

        Steps:
          1. Create the 802.1Q VLAN on the parent interface (applies at once)
          2. Assign it as a logical interface (OPTx), with its static IPv4
             address when one is given
          3. Apply the interface changes

        A VLAN already there with an address asked for is taken for it only when its
        interface carries that address (``_already_routed``, E214).
        """
        if not 1 <= vlan_id <= 4094:
            return AdapterResult.fail(
                f"VLAN tag {vlan_id} out of range 1-4094",
                error_code="INVALID_VLAN_TAG",
            )
        made = False  # the VLAN exists: a later failure leaves part of it
        # Idempotency lock: a second concurrent caller for the same
        # ``(host, vlan_id)`` waits here, then sees the now-existing
        # VLAN via the duplicate check below.
        lock = await _get_vlan_create_lock(self.host, vlan_id)
        async with lock:
            try:
                if parent_if is not None:
                    validate_id(parent_if, label="interface")
                # The parent the gateway's settings name comes before a guess, as for
                # OPNsense and OpenWrt; it was dropped (12-17 evening logic review).
                configured = self.config.get("parent_interface")
                if not parent_if and configured:
                    validate_id(configured, label="interface")
                parent = parent_if or configured or await self._resolve_parent_interface()

                prefix: int | None = None
                if gateway_ip and subnet:
                    try:
                        prefix = int(subnet.split("/", 1)[1]) if "/" in subnet else 24
                    except ValueError:
                        prefix = None
                    if prefix is None or not 1 <= prefix <= 32:
                        return AdapterResult.fail(
                            f"Invalid subnet {subnet!r} for VLAN {vlan_id}",
                            error_code="INVALID_SUBNET",
                        )

                # Check for duplicate (now under lock: safe).
                existing = [v for v in await self._vlans_with_tag(vlan_id) if v.get("if") == parent]
                if existing:
                    iface = ""
                    if prefix is not None:
                        iface, refusal = await self._already_routed(
                            existing[0], vlan_id, gateway_ip, prefix
                        )
                        if iface:
                            refusal = await self._load_saved(iface, vlan_id)
                        if refusal is not None:
                            return refusal
                    if iface or prefix is None:
                        return AdapterResult.ok(
                            data={
                                "vlan_id": vlan_id,
                                "existing": existing[0],
                                "already_existed": True,
                            },
                            message=f"VLAN {vlan_id} already exists",
                        )

                if refusal := await self._others_wait(None, f"creating VLAN {vlan_id}"):
                    return refusal
                descr = _interface_descr(name, vlan_id)
                await self._api.refuse_name_of_an_alias(descr)

                # 1. Create the VLAN. Threads ``self._direct_write_force`` so
                # the client's ADAPTER_READ_ONLY gate decides.
                if existing:
                    # FreeSDN's own, left without its interface: only steps 2 and 3.
                    vlan_result: Any = existing[0]
                    vlan_descr = str(existing[0].get("descr") or "")
                else:
                    vlan_descr = description or name or descr
                    if vlan_descr.startswith(_MANAGED_TAG):
                        # A distribution's VLAN carries a mark of this create's own. Its
                        # undo checks the VLAN by its description, and the same VLAN made
                        # again after a removal by hand (by hand or by a later
                        # distribution: same parent, tag, description and assignment) was
                        # otherwise the same to every check, and was removed (gate 10
                        # piece 8, tracked High). Only a copy of the mark is taken for it.
                        vlan_descr = f"{vlan_descr} #{_made_mark()}"
                    vlan_result = await self._api.add_vlan(
                        {"if": parent, "tag": vlan_id, "descr": vlan_descr},
                        force=self._direct_write_force,
                    )
                    made = True
                vlan_if = (
                    str(vlan_result["vlanif"])
                    if isinstance(vlan_result, dict) and vlan_result.get("vlanif")
                    else f"{parent}.{vlan_id}"
                )

                # 2. Assign the interface (v2 ``if`` is the real interface).
                assignment: dict[str, Any] = {
                    "if": vlan_if,
                    "descr": descr,
                    "enable": True,
                    "typev6": "none",
                }
                if prefix is not None:
                    assignment.update({"typev4": "static", "ipaddr": gateway_ip, "subnet": prefix})
                else:
                    assignment["typev4"] = "none"
                iface_result = await self._api.assign_interface(
                    assignment, force=self._direct_write_force
                )
                made = True

                # 3. Apply
                await self._api.apply_interface_changes(force=self._direct_write_force)

                return AdapterResult.ok(
                    data={
                        "vlan_id": vlan_id,
                        "parent": parent,
                        "vlan_if": vlan_if,
                        "descr": descr,
                        # The VLAN's own description (``descr`` is its interface's, in
                        # the letters pfSense takes): what an undo checks it by.
                        "vlan_descr": vlan_descr,
                        "interface_id": (
                            iface_result.get("id") if isinstance(iface_result, dict) else None
                        ),
                        "vlan_result": vlan_result,
                        "interface_result": iface_result,
                    },
                    message=f"VLAN {vlan_id} interface created on {parent}",
                )
            except Exception as exc:
                if made and not isinstance(exc, AdapterReadOnlyError):
                    # The VLAN exists; its assignment or apply did not finish.
                    return AdapterResult.fail(
                        f"Failed to create VLAN {vlan_id}: {exception_text(exc)}; the VLAN was "
                        f"made on {parent}, so part of it is on this pfSense: check it",
                        error_code=OUTCOME_UNKNOWN,
                    )
                return _failure(exc, f"Failed to create VLAN {vlan_id}: {exception_text(exc)}")

    async def delete_vlan_interface(
        self,
        vlan_id: int | None = None,
        *,
        iface_id: str | None = None,
        parent_if: str | None = None,
        descr: str | None = None,
        assigned_as: str | None = None,
        assignment_removed: str | None = None,
    ) -> AdapterResult:
        """
        Delete a VLAN sub-interface from pfSense.

        Removes the interface assignment (and applies that), then the VLAN. A
        distribution's undo names what its create made: the parent (``parent_if``),
        the VLAN's description (``descr``) and the interface it assigned
        (``assigned_as``). Only the VLAN with the tag on that parent, and only while
        its description and assignment are still those: by the tag alone, once the
        VLAN it made was gone, it took the one left with the tag on another parent,
        and a place is not ownership, so a replacement made there since (by hand,
        or renamed) is left.

        An undo that removed the assignment and then had its VLAN delete refused says
        so in its failure (``data["assignment_removed"]``), and its retry names it
        (``assignment_removed``, the same id as ``assigned_as``): the VLAN is then
        expected with no assignment, and only the VLAN is deleted. Any assignment
        there now was made since and is refused. Before, the retry found the VLAN
        unassigned, refused it as a replacement and the operator finished by hand
        (SORT row 44).
        """
        # The assignment this undo has removed (now, or in an earlier attempt), said in
        # a failure after it so the retry carries it.
        removed_assignment: str | None = assignment_removed
        try:
            if vlan_id is None and not iface_id:
                return AdapterResult.fail("Either vlan_id or iface_id is required")
            made = (parent_if, descr, assigned_as, assignment_removed)
            if iface_id and any(v is not None for v in made):
                # What a create made is named with its tag; an assignment id alone is
                # a different delete, and would pass by the checks.
                return AdapterResult.fail(
                    "parent_if, descr and assigned_as name a VLAN by its vlan_id, not an "
                    "interface assignment; nothing was deleted",
                    error_code="INVALID_CONFIG",
                )
            if assignment_removed is not None and (
                not assignment_removed or assignment_removed != assigned_as
            ):
                # What an earlier attempt removed is the assignment the create made.
                return AdapterResult.fail(
                    "assignment_removed names the assignment an earlier attempt of this "
                    "undo removed, which is assigned_as; nothing was deleted",
                    error_code="INVALID_CONFIG",
                )

            if vlan_id is not None:
                vlans = await self._vlans_with_tag(vlan_id)
                if parent_if is not None:
                    validate_id(parent_if, label="interface")
                    vlans = [v for v in vlans if v.get("if") == parent_if]
                    if not vlans:
                        return AdapterResult.ok(
                            message=f"VLAN {vlan_id} already absent from {parent_if}"
                        )
                if not vlans:
                    return AdapterResult.ok(message=f"VLAN {vlan_id} already absent")
                if len(vlans) > 1:
                    return AdapterResult.fail(
                        f"VLAN {vlan_id} exists on several parent interfaces; refusing to guess"
                    )
                vlan = vlans[0]
                assigned = await self._assigned_interface_id(self._vlanif(vlan, vlan_id))
                if descr is not None and str(vlan.get("descr") or "") != descr:
                    return AdapterResult.fail(
                        f"VLAN {vlan_id} on {vlan.get('if')} is not the one this change "
                        "made (its description changed since); nothing was deleted",
                        error_code="CONFLICT",
                    )
                if assignment_removed is not None and assigned:
                    # An earlier attempt removed the assignment: one there now was
                    # made since, by hand.
                    return AdapterResult.fail(
                        f"VLAN {vlan_id} on {vlan.get('if')} is assigned as {assigned}, "
                        "made after an earlier attempt of this undo removed "
                        f"{assignment_removed}; nothing was deleted",
                        error_code="CONFLICT",
                    )
                if (
                    assignment_removed is None
                    and assigned_as is not None
                    and (assigned or "") != assigned_as
                ):
                    # Exactly as made: one assigned since, or one removed and a
                    # replacement left unassigned, is not the change's ("" = made
                    # with none it knows of).
                    return AdapterResult.fail(
                        f"VLAN {vlan_id} on {vlan.get('if')} is assigned as "
                        f"{assigned or 'nothing'}, not as {assigned_as or 'nothing'} "
                        "which this change made; nothing was deleted",
                        error_code="CONFLICT",
                    )
                if assigned and assigned_as is not None and await self._serves_dhcp(assigned):
                    # pfSense drops an interface's DHCP server with it; an undo
                    # switches its own scope off first, so one still on was set
                    # since.
                    return AdapterResult.fail(
                        f"DHCP is on for {assigned} (VLAN {vlan_id}), which this change "
                        "did not leave on; nothing was deleted",
                        error_code="CONFLICT",
                    )
                if assigned:
                    if refusal := await self._others_wait(assigned, f"deleting VLAN {vlan_id}"):
                        return refusal
                    await self._api.delete_interface(assigned, force=self._direct_write_force)
                    await self._api.apply_interface_changes(force=self._direct_write_force)
                    if assigned_as is not None:
                        removed_assignment = assigned
                await self._api.delete_vlan(
                    {"if": vlan.get("if"), "tag": vlan_id}, force=self._direct_write_force
                )
            elif iface_id:
                if refusal := await self._others_wait(iface_id, f"deleting {iface_id}"):
                    return refusal
                await self._api.delete_interface(iface_id, force=self._direct_write_force)
                await self._api.apply_interface_changes(force=self._direct_write_force)

            return AdapterResult.ok(
                data={"vlan_id": vlan_id},
                message=f"VLAN {vlan_id} interface deleted",
            )
        except Exception as exc:
            failed = _failure(exc, f"Failed to delete VLAN {vlan_id}: {exception_text(exc)}")
            if removed_assignment:
                failed.data = {"assignment_removed": removed_assignment}
            return failed

    # ── Tier 2: DHCP Scope CRUD ──────────────────────────────────────────

    async def create_dhcp_scope(
        self,
        interface: str,
        range_start: str,
        range_end: str,
        *,
        gateway: str = "",
        subnet: str = "",
        dns_servers: list[str] | None = None,
        ntp_servers: list[str] | None = None,
        domain_name: str | None = None,
        lease_time: int | None = None,
        own_range: str | None = None,
    ) -> AdapterResult:
        """
        Create/enable a DHCP scope on pfSense.

        Called by the distribution engine (Tier 2) with ``interface`` an
        interface id (``lan``, ``opt1``) or ``vlanN``. pfSense keeps one DHCP
        server per interface: it is updated when it exists and created
        otherwise; the client then applies DHCP. The subnet comes from the
        interface's own address. DNS servers, a domain or a lease time not given (None)
        are left as the server has them. A new one gets a lease of a day, and pfSense's
        defaults for the others. An empty list or name clears them.

        ``own_range`` ("first-last"): what FreeSDN set there last, for a server it made. It
        is changed to what is asked for now, as long as it still hands out that range.
        """
        try:
            iface, real_if, vlan_descr = await self._resolve_dhcp_target(interface)
            if not iface:
                return AdapterResult.fail(
                    f"Failed to create DHCP scope on {interface}: no pfSense interface "
                    "is assigned to that VLAN"
                )
            config: dict[str, Any] = {
                "enable": True,
                "range_from": range_start,
                "range_to": range_end,
            }
            if gateway:
                config["gateway"] = gateway
            if dns_servers is not None:
                config["dnsserver"] = dns_servers
            if ntp_servers:
                config["ntpserver"] = ntp_servers
            if domain_name is not None:
                config["domain"] = domain_name

            servers = await self._api.get_dhcp_servers()
            current = next(
                (
                    s
                    for s in (servers if isinstance(servers, list) else [])
                    if isinstance(s, dict) and str(s.get("id", "")).lower() == iface.lower()
                ),
                None,
            )
            exists = current is not None
            if lease_time or not exists:
                config["defaultleasetime"] = lease_time or 86400
                config["maxleasetime"] = (lease_time or 86400) * 2
            asked = dhcp_scope_notes.asked_for(
                range_start,
                range_end,
                dns_servers=dns_servers,
                domain_name=domain_name,
                lease_time=lease_time,
                own=[gateway],
            )
            now = f"{(current or {}).get('range_from')}-{(current or {}).get('range_to')}"
            held = {"range": now, **self._dhcp_server_values(current or {}, [gateway])}
            differs = dhcp_scope_notes.differing(held, asked)
            # A server that already hands out addresses is the firewall's: the update
            # replaced its range and options, and undoing the distribution then
            # switched it off. The same range again changes nothing; another range is
            # refused, unless the one there is what FreeSDN set (E1603). A server that is
            # off is FreeSDN's to switch on, as before.
            serves = current is not None and current.get("enable") is True
            if serves and ("range" not in differs or now != own_range):
                if "range" not in differs:
                    # Other DNS servers, another domain or lease time than asked for: the
                    # step said "already" and no more (E527). pfSense does not say who
                    # made its server, so it is left and that is said.
                    other = dhcp_scope_notes.otherwise_text(held, asked, differs)
                    left = (
                        [f"The router's own DHCP scope on {iface} was left as it is: {other}"]
                        if other
                        else []
                    )
                    return AdapterResult.ok(
                        data={
                            "interface": iface,
                            "range": f"{range_start}-{range_end}",
                            "already_existed": True,
                            **dhcp_scope_notes.cleared(
                                held,
                                asked,
                                dns_servers=dns_servers,
                                domain_name=domain_name,
                                lease_time=lease_time,
                            ),
                            **dhcp_scope_notes.noted(left),
                        },
                        message=f"DHCP on {iface} already hands out {range_start}-{range_end}; "
                        + (left[0] if left else "nothing changed"),
                    )
                since = (
                    f": FreeSDN set {own_range} there, and it was changed on pfSense since. "
                    "Set it back there, or take that range over in the VLAN"
                    if own_range
                    else ""
                )
                return AdapterResult.fail(
                    f"pfSense already serves DHCP on {iface} ({now}); nothing was changed{since}",
                    error_code="DHCP_EXISTS",
                )
            changed = dhcp_scope_notes.changed_note(
                iface, dhcp_scope_notes.changes_text(held, asked, differs)
            )
            if exists:
                result = await self._api.update_dhcp_server(
                    iface, config, force=self._direct_write_force
                )
            else:
                result = await self._api.add_dhcp_server(
                    iface, config, force=self._direct_write_force
                )

            return AdapterResult.ok(
                data={
                    "interface": iface,
                    # What the server id stands for: an undo checks it still does, as
                    # an id is given again to the next interface assigned.
                    "real_if": real_if,
                    "vlan_descr": vlan_descr,
                    "range": f"{range_start}-{range_end}",
                    "result": result,
                    # The run that made it is the one that removes it.
                    **({"already_existed": True} if serves else {}),
                    **dhcp_scope_notes.noted([changed] if serves else []),
                    **dhcp_scope_notes.cleared(
                        asked,
                        asked,
                        dns_servers=dns_servers,
                        domain_name=domain_name,
                        lease_time=lease_time,
                    ),
                },
                message=changed if serves else f"DHCP scope created on {iface}",
            )
        except Exception as exc:
            return _failure(
                exc, f"Failed to create DHCP scope on {interface}: {exception_text(exc)}"
            )

    @staticmethod
    def _dhcp_server_values(server: dict[str, Any], own: Collection[str]) -> dict[str, str]:
        """What a pfSense DHCP server hands out besides its range (``dhcp_scope_notes``);
        a field it does not name is left out."""
        held = {}
        if "defaultleasetime" in server:
            lease = server["defaultleasetime"]
            held["lease time"] = f"{lease} s" if lease else dhcp_scope_notes.ROUTERS_OWN
        if "dnsserver" in server:
            servers = server["dnsserver"]
            held["DNS servers"] = dhcp_scope_notes.dns_text(
                [str(s) for s in servers] if isinstance(servers, list) else [], own
            )
        if "domain" in server:
            held["domain"] = str(server["domain"] or "") or dhcp_scope_notes.ROUTERS_OWN
        return held

    async def _disable_dhcp_server(self, iface: str) -> Any:
        return await self._api.update_dhcp_server(
            iface, {"enable": False}, force=self._direct_write_force
        )

    async def delete_dhcp_scope(
        self,
        interface: str,
        *,
        server: str | None = None,
        range: str | None = None,
        real_if: str | None = None,
        vlan_descr: str | None = None,
    ) -> AdapterResult:
        """
        Disable DHCP scope on pfSense for a given interface.

        pfSense doesn't delete DHCP configs — we disable them. A distribution's undo
        names the DHCP server its create set (``server``, the interface id it
        resolved) and the range it gave it (``range``, "first-last"): that server
        only, and only while it still hands out that range. By ``vlanN`` alone it
        resolved the tag again, and switched off DHCP on another parent's VLAN once
        the one it made was gone.
        """
        try:
            if any(v is not None for v in (server, range, real_if, vlan_descr)):
                return await self._disable_scope_made(interface, server, range, real_if, vlan_descr)
            iface = await self._resolve_dhcp_interface(interface)
            if not iface:
                return AdapterResult.ok(message=f"No DHCP scope on {interface} — already absent")
            result = await self._disable_dhcp_server(iface)
            return AdapterResult.ok(
                data={"interface": iface, "result": result},
                message=f"DHCP scope disabled on {iface}",
            )
        except PfSenseAPIError as exc:
            if exc.status_code == 404:
                return AdapterResult.ok(message=f"No DHCP scope on {interface} — already absent")
            return _failure(
                exc, f"Failed to delete DHCP scope on {interface}: {exception_text(exc)}"
            )
        except Exception as exc:
            return _failure(
                exc, f"Failed to delete DHCP scope on {interface}: {exception_text(exc)}"
            )

    async def _real_interface(self, iface: str) -> str | None:
        """The real interface (``igb0.40``) an interface id (``opt4``) is assigned to."""
        for assigned in await self._interfaces():
            if str(assigned.get("id", "")).lower() == iface.lower() and assigned.get("if"):
                return str(assigned["if"])
        return None

    async def _vlan_described(self, real_if: str, descr: str) -> bool:
        """A VLAN whose interface is ``real_if`` has the description ``descr``."""
        vlans = await self._api.get_vlans()
        for v in vlans if isinstance(vlans, list) else []:
            try:
                tag = int(v.get("tag", 0)) if isinstance(v, dict) else 0
            except (TypeError, ValueError):
                continue
            if tag and self._vlanif(v, tag) == real_if:
                return str(v.get("descr") or "") == descr
        return False

    async def _serves_dhcp(self, iface: str) -> bool:
        servers = await self._api.get_dhcp_servers()
        return any(
            isinstance(s, dict)
            and str(s.get("id", "")).lower() == iface.lower()
            and s.get("enable") is True
            for s in (servers if isinstance(servers, list) else [])
        )

    async def _disable_scope_made(
        self,
        interface: str,
        server: str | None,
        made_range: str | None,
        real_if: str | None,
        vlan_descr: str | None,
    ) -> AdapterResult:
        """``delete_dhcp_scope`` for an undo: the server, the real interface it stood
        for, that VLAN's description and the range a create recorded."""
        if not server or not made_range or not real_if or vlan_descr is None:
            return AdapterResult.fail(
                "An undo names the DHCP server, the interface it stood for, that VLAN's "
                "description and the range its create set; nothing was changed",
                error_code="INVALID_CONFIG",
            )
        validate_id(server, label="interface")
        now_if = await self._real_interface(server)
        if now_if is None:
            return AdapterResult.ok(message=f"No interface {server} — its DHCP is gone with it")
        if now_if != real_if:
            return AdapterResult.fail(
                f"{server} is {now_if} now, not {real_if} whose DHCP this change set; "
                "nothing was changed",
                error_code="CONFLICT",
            )
        # The VLAN there is the one it set DHCP on, not a replacement on the same
        # parent given the same id and range: its
        # VLAN undo would refuse it, after this had switched its DHCP off.
        if not await self._vlan_described(real_if, vlan_descr):
            return AdapterResult.fail(
                f"The VLAN on {real_if} is not the one whose DHCP this change set (its "
                "description changed since); nothing was changed",
                error_code="CONFLICT",
            )
        servers = await self._api.get_dhcp_servers()
        current = next(
            (
                s
                for s in (servers if isinstance(servers, list) else [])
                if isinstance(s, dict) and str(s.get("id", "")).lower() == server.lower()
            ),
            None,
        )
        if current is None or current.get("enable") is not True:
            return AdapterResult.ok(message=f"No DHCP scope on {server} — already absent")
        now = f"{current.get('range_from')}-{current.get('range_to')}"
        if now not in dhcp_scope_notes.ranges_set(made_range):
            return AdapterResult.fail(
                f"DHCP on {server} hands out {now}, not {made_range} which this change set; "
                "nothing was changed",
                error_code="CONFLICT",
            )
        result = await self._disable_dhcp_server(server)
        return AdapterResult.ok(
            data={"interface": server, "result": result},
            message=f"DHCP scope disabled on {server} (made for {interface})",
        )

    # ── Tier 3: Limb-role VLAN / DHCP suppression ─────────────────────────

    async def create_vlan(self, vlan_id: int, name: str = "", **kwargs: Any) -> AdapterResult:
        """
        Create an L2 VLAN on a pfSense limb device.

        pfSense doesn't have a separate L2-only VLAN concept;
        delegates to create_vlan_interface with no IP.
        """
        return await self.create_vlan_interface(vlan_id, name=name)

    async def delete_vlan(
        self,
        vlan_id: int | str,
        *,
        parent_if: str | None = None,
        descr: str | None = None,
        assigned_as: str | None = None,
        assignment_removed: str | None = None,
    ) -> AdapterResult:
        """Delete a VLAN by its tag; the VLAN page sends it as text ("20").

        The lookup compared integers, so the page's "20" matched nothing and
        answered "already absent" while the VLAN stayed. A distribution's undo names
        the parent its create made the VLAN on (``parent_if``): only that one.
        """
        tag = vlan_tag(vlan_id)
        if tag is None:
            return AdapterResult.fail(
                "A pfSense VLAN is deleted by its tag (1 to 4094), and "
                f"{str(vlan_id).strip()!r} is not one; nothing was deleted",
                error_code="INVALID_IDENTIFIER",
            )
        return await self.delete_vlan_interface(
            vlan_id=tag,
            parent_if=parent_if,
            descr=descr,
            assigned_as=assigned_as,
            assignment_removed=assignment_removed,
        )

    async def update_vlan(self, vlan_id: int | str, config: dict[str, Any]) -> AdapterResult:
        """Rename a VLAN: the network page's edit, by its tag (the page sends it as text).

        ``create_vlan`` writes the name twice: as the VLAN's description and, in the
        letters pfSense accepts, as the description of the interface it assigns. Both
        take the new name; the interface's only while it still has the name FreeSDN
        gave it (one set on the box stays), and then the interface change is applied,
        which pfSense does by reconfiguring that interface, and every other one with a
        change waiting: refused then, before either name is written (E1485). Tag and
        parent stay.
        Before this the edit was answered "does not support 'update_vlan'" (lab,
        pfSense 2.8.1, 2026-12-06).
        """
        name = str(config.get("name") or "").strip()
        if not name:
            return AdapterResult.fail("A VLAN needs a name", error_code="INVALID_CONFIG")
        tag = vlan_tag(vlan_id)
        if tag is None:
            return AdapterResult.fail(
                "A pfSense VLAN is changed by its tag (1 to 4094), and "
                f"{str(vlan_id).strip()!r} is not one; nothing was changed",
                error_code="INVALID_IDENTIFIER",
            )
        try:
            vlans = await self._vlans_with_tag(tag)
            if not vlans:
                return AdapterResult.fail(f"pfSense has no VLAN {tag}", error_code="NOT_FOUND")
            if len(vlans) > 1:
                return AdapterResult.fail(
                    f"VLAN {tag} exists on several parent interfaces; refusing to guess",
                    error_code="AMBIGUOUS_VLAN",
                )
            vlan = vlans[0]
            old_name = str(vlan.get("descr") or "")
            real_if = self._vlanif(vlan, tag)
            iface = next(
                (i for i in await self._interfaces() if str(i.get("if", "")) == real_if),
                None,
            )
            new_descr = _interface_descr(name, tag)
            rename_too = ""
            if (
                iface is not None
                and iface.get("id")
                and str(iface.get("descr") or "") == _interface_descr(old_name, tag)
                and str(iface.get("descr") or "") != new_descr
            ):
                rename_too = str(iface["id"])
                await self._api.refuse_name_of_an_alias(new_descr)
                if refusal := await self._others_wait(rename_too, f"renaming VLAN {tag}"):
                    return refusal
            changed: list[str] = []
            if old_name != name:
                await self._api.update_vlan(
                    {"if": vlan.get("if"), "tag": tag},
                    {"descr": name},
                    force=self._direct_write_force,
                )
                changed.append("VLAN")
            if rename_too:
                await self._api.update_interface(
                    rename_too,
                    {"descr": new_descr},
                    force=self._direct_write_force,
                    apply=True,
                )
                changed.append(f"interface {rename_too}")
            if not changed:
                return AdapterResult.ok(
                    data={"vlan_id": tag, "unchanged": True},
                    message=f"VLAN {tag} is already named {name}",
                )
            return AdapterResult.ok(
                data={"vlan_id": tag, "changed": changed, "interface_descr": new_descr},
                message=f"Renamed VLAN {tag} to {name}",
            )
        except Exception as exc:
            return _failure(exc, f"Failed to rename VLAN {tag}: {exception_text(exc)}")

    async def suppress_dhcp(self, vlan_id: int) -> AdapterResult:
        """
        Suppress DHCP on a limb pfSense for a specific VLAN.

        Finds the interface assigned to the VLAN and disables its
        DHCP server.
        """
        try:
            iface = await self._resolve_dhcp_interface(f"vlan{int(vlan_id)}")
            if not iface:
                return AdapterResult.ok(
                    message=f"No interface assignment for VLAN {vlan_id} — already suppressed",
                )
            await self._disable_dhcp_server(iface)
            return AdapterResult.ok(
                data={"vlan_id": vlan_id, "interface": iface},
                message=f"DHCP suppressed on {iface}",
            )
        except PfSenseAPIError as exc:
            if exc.status_code == 404:
                return AdapterResult.ok(
                    message=f"No DHCP server for VLAN {vlan_id} — already suppressed",
                )
            return _failure(
                exc, f"Failed to suppress DHCP for VLAN {vlan_id}: {exception_text(exc)}"
            )
        except Exception as exc:
            return _failure(
                exc, f"Failed to suppress DHCP for VLAN {vlan_id}: {exception_text(exc)}"
            )
