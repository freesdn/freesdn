# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — OpenWRT Enterprise Adapter
=========================================

Full BaseAdapter implementation for OpenWRT routers and firewalls.

Key architectural differences from OPNsense/pfSense:
  - Uses ubus JSON-RPC (not REST).
  - Config managed via UCI (not per-module APIs).
  - No native UUIDs — uses synthetic ID mapping.
  - Changes require ``uci commit`` + service restart.
  - Package-dependent capabilities (WireGuard, SQM, etc.).

Domains covered:
  System      — board info, resources, uptime, reboot
  Interfaces  — dump, status, VLAN management
  Firewall    — UCI rule CRUD + ipset/address groups
  NAT         — redirect/DNAT CRUD
  DHCP        — dnsmasq leases, static hosts, scope CRUD
  DNS         — dnsmasq host/domain overrides
  Routing     — static route CRUD, kernel table
  Services    — procd service list / restart
  VPN         — WireGuard, OpenVPN (package-dependent)
  Diagnostics — ping, traceroute (best-effort)
  Backup      — LuCI/sysupgrade configuration archive
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import logging
import re
import uuid as uuid_mod
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from functools import wraps
from itertools import product
from typing import Any, ClassVar, cast

from app.adapters import dhcp_scope_notes
from app.adapters.apply_context import putting_back, writes_taken
from app.adapters.base import (
    OUTCOME_UNKNOWN,
    AdapterManifest,
    AdapterResult,
    BaseAdapter,
    DeviceTypeCapabilities,
    DiscoveredDevice,
    answer_lost,
    same_addresses,
)
from app.adapters.capabilities import Capability
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    connection_test_code,
)
from app.adapters.openwrt import dhcp_hosts, dhcp_scopes, live_reads, nft_limits
from app.adapters.openwrt.client import (
    OpenWRTAPIError,
    OpenWRTBatchRefusedError,
    OpenWRTClient,
    OpenWRTInterfaceDownError,
    OpenWRTUnsettledWriteError,
    _permission_denied,
    is_diagnostic_target,
)
from app.adapters.wireguard_link import wireguard_public_key
from app.core.tls_errors import failure_name
from app.core.url_secrets import exception_text, reply_text

logger = logging.getLogger(__name__)


def _load_of(info: dict[str, Any]) -> list[float]:
    """The load averages of ``ubus call system info``, which sends them times 65536, as the
    kernel keeps them (OpenWrt 25.12 lab: 18624 while /proc/loadavg says 0.28)."""
    return [round(value / 65536, 2) for value in info.get("load") or []]


def _public_key_of(private_key: Any) -> str:
    """A WireGuard interface's public key from its UCI ``private_key``; "" without one."""
    try:
        return wireguard_public_key(str(private_key or ""))
    except ValueError:
        return ""


def _stable_id(*parts: str) -> str:
    """Generate a deterministic UUID from content parts."""
    h = hashlib.sha256("|".join(parts).encode()).hexdigest()[:32]
    return str(uuid_mod.UUID(h))


# libuci names an anonymous section ``cfg`` + its ordinal in the package (two or
# more hex digits) + a hash of its type only. The name is a position: when a
# section is deleted, every later section is renamed on the next load, and the
# next section of the same type takes the deleted one's name.
_POSITIONAL_NAME = re.compile(r"^cfg[0-9a-f]{6,}$")


def is_positional_uci_name(name: Any) -> bool:
    """True for a libuci anonymous-section name (``cfg01411c``): a position."""
    return isinstance(name, str) and bool(_POSITIONAL_NAME.match(name))


def _is_anonymous(name: str, section: dict[str, Any]) -> bool:
    flag = section.get(".anonymous")
    if isinstance(flag, bool):
        return flag
    return is_positional_uci_name(name)


def _section_body(section: dict[str, Any]) -> str:
    """A section's type and options, without its name or position."""
    body = {k: v for k, v in section.items() if not str(k).startswith(".")}
    body[".type"] = section.get(".type", "")
    return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)


def _api_server(server: str) -> str:
    """dnsmasq's ``ip#port`` as the gateway API's (Unbound's) ``ip@port``."""
    return server if server == "#" else server.replace("#", "@")


def _domain_override_entry(domain: Any, server: Any) -> str | None:
    """dnsmasq's ``/domain[/domain...]/server`` entry, or None when the domain or
    server could not be one (empty, a space or control character, a ``/`` in
    the server)."""
    domain, server = str(domain or ""), str(server or "")
    text = domain + server
    if (
        not server
        or "/" in server
        or any(not part for part in domain.split("/"))
        or any(ch.isspace() or ord(ch) < 32 for ch in text)
    ):
        return None
    return f"/{domain}/{_dnsmasq_server(server)}"


_SYSLOG_SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
_SYSLOG_FACILITIES = (
    ("kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news")
    + ("uucp", "cron", "authpriv", "ftp", "ntp", "security", "console", "cron2")
    + tuple(f"local{n}" for n in range(8))
)


def _syslog_priority(value: Any) -> tuple[str, str]:
    """logd's ``priority`` is ``facility << 3 | severity``; name both halves."""
    if isinstance(value, bool) or not isinstance(value, int):
        return "", str(value or "")
    facility, severity = divmod(value, 8)
    names = _SYSLOG_FACILITIES
    return (names[facility] if facility < len(names) else str(facility)), _SYSLOG_SEVERITIES[
        severity
    ]


def _log_timestamp(value: Any) -> str:
    """logd stamps entries in milliseconds since the epoch; show UTC ISO time."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return str(value or "")
    seconds = value / 1000 if value > 100_000_000_000 else value
    return datetime.fromtimestamp(seconds, tz=UTC).isoformat(timespec="seconds")


def _lease_expiry(value: Any, now: datetime) -> tuple[str, int | None, str | None]:
    """Status, seconds left and end time of a lease from ``luci-rpc getDHCPLeases``.

    It sends the seconds a lease has LEFT, not an epoch time (34100 on the lab box),
    0 once the lease has run out and ``false`` for a lease that never ends; read as an
    epoch, every lease ended in 1970.
    """
    if value is None or isinstance(value, bool):
        return "active", None, None
    try:
        seconds = int(value)
    except (TypeError, ValueError):
        return "active", None, None
    if seconds <= 0:
        return "expired", 0, None
    return "active", seconds, (now + timedelta(seconds=seconds)).isoformat()


def _pick(body: dict[str, Any], *keys: str) -> Any:
    """The first of ``keys`` present in ``body`` (the gateway API's name first,
    then the UCI name older callers send)."""
    for key in keys:
        if key in body:
            return body[key]
    return None


def _uci_proto(value: Any) -> str:
    """fw4 lists several protocols separated by spaces (the API says tcp/udp)."""
    return str(value or "tcp").replace("/", " ")


def _dnsmasq_server(server: Any) -> str:
    """dnsmasq names a server port as ``ip#port``; the gateway API (Unbound's
    syntax) as ``ip@port``. In dnsmasq's own syntax an ``@`` names the interface or the
    address to ask from (``10.0.0.1@wg0``): only a number after it is a port."""
    return re.sub(r"@(\d+)(?=@|$)", r"#\1", str(server or ""))


#: netifd's section types for static routes. It reads a ``route`` as IPv4 only: an IPv6
#: network written as one was reported created and never installed, and an IPv6 route
#: made on the router was not listed (E272).
_ROUTE_TYPES = ("route", "route6")


def _route_type(target: Any) -> str:
    return "route6" if ":" in str(target) else "route"


# netifd names the WireGuard device after the interface: a Linux ifname.
_WG_IFACE = re.compile(r"^[A-Za-z0-9_]{1,15}$")
#: The services FreeSDN reaches an OpenWrt through: the web server, the login and calls
#: behind it, and the network.
_CARRIES_FREESDN = frozenset({"uhttpd", "rpcd", "network"})

#: The services FreeSDN starts, restarts and stops; the list on the page has all of them.
_CONTROLLED = frozenset(
    {
        "network",
        "firewall",
        "dnsmasq",
        "odhcpd",
        "uhttpd",
        "dropbear",
        "cron",
        "sysntpd",
        "wireguard",
        "openvpn",
        "sqm",
    }
)


# fw4's ``identifier`` (``parse_identifier`` in /usr/share/ucode/fw4.uc). fw4
# skips an ipset whose name fails it with only a warning: the write reported
# success and the router had no such set (lab OpenWrt 25.12).
_FW4_IDENTIFIER = re.compile(r"^[a-zA-Z_.][a-zA-Z0-9/_.-]*$")


def _alias_entries(value: Any) -> list[str]:
    """An address set's entries from a list or a newline-separated string."""
    items = value.split("\n") if isinstance(value, str) else list(value or [])
    return [str(item).strip() for item in items if str(item).strip()]


def _ipset_family(entries: list[str]) -> tuple[str, str | None]:
    """The fw4 ``family`` of an address set, and why it cannot be one.

    fw4 makes an ipset IPv4 unless ``family`` says IPv6, and drops an entry
    that is not an address or network of that family with only a warning: an
    IPv6 address or a host name in the set was lost while the write reported
    success (lab OpenWrt 25.12). Every entry is an address or a network, all
    of one family."""
    versions: set[int] = set()
    bad: list[str] = []
    for entry in entries:
        try:
            versions.add(ipaddress.ip_network(entry, strict=False).version)
        except ValueError:
            bad.append(entry)
    if bad:
        named = ", ".join(repr(entry) for entry in bad)
        return "", f"OpenWrt address sets hold IP addresses and networks only, not {named}"
    if len(versions) > 1:
        return "", "An OpenWrt address set holds IPv4 or IPv6 entries, not both"
    return ("ipv6" if versions == {6} else "ipv4"), None


def _zone_networks(value: Any) -> list[str]:
    """A zone's networks: a UCI list, or an option of names separated by spaces."""
    items = value if isinstance(value, list) else str(value or "").split()
    return [str(item) for item in items]


def _as_list(value: Any) -> list[str]:
    """A list option from a list or a comma-separated string."""
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [part.strip() for part in str(value or "").split(",") if part.strip()]


def _emptied(body: dict[str, Any], *keys: str) -> bool:
    """Whether ``body`` names one of ``keys`` and leaves it empty: an edit that clears
    the option, which UCI does by setting it to nothing."""
    return any(key in body for key in keys) and _pick(body, *keys) in (None, "", [])


def _wireguard_switch(body: dict[str, Any], *, create: bool) -> dict[str, Any]:
    """netifd's ``disabled`` for a WireGuard interface or peer, from ``enabled``: it was
    dropped, so an object created off came up and one switched off stayed on (E269)."""
    if body.get("enabled") is None:
        return {}
    if _uci_bool(body["enabled"]) == "0":
        return {"disabled": "1"}
    return {} if create else {"disabled": ""}


def _peer_values(peer: dict[str, Any], *, create: bool = True) -> dict[str, Any]:
    """A ``wireguard_<iface>`` section from the gateway API's peer (the UCI names
    are still read: the old code read only those, so the API's allowed IPs,
    endpoint, keepalive and preshared key never reached the peer).

    On an edit a field sent empty removes its option: an emptied endpoint, keepalive or
    preshared key was dropped and the edit said it was made (E269)."""
    values: dict[str, Any] = _wireguard_switch(peer, create=create)
    for option, keys in (
        ("public_key", ("public_key",)),
        ("preshared_key", ("preshared_key",)),
        ("endpoint_host", ("endpoint_address", "endpoint_host")),
        ("endpoint_port", ("endpoint_port",)),
        ("persistent_keepalive", ("keepalive", "persistent_keepalive")),
        ("description", ("name", "description")),
    ):
        value = _pick(peer, *keys)
        if value not in (None, ""):
            values[option] = str(value)
        elif not create and _emptied(peer, *keys):
            values[option] = ""
    allowed = _pick(peer, "tunnel_address", "allowed_ips")
    if allowed not in (None, "", []):
        values["allowed_ips"] = _as_list(allowed)
    elif not create and _emptied(peer, "tunnel_address", "allowed_ips"):
        values["allowed_ips"] = ""
    return values


# A client's server as OpenVPN's ``remote`` takes it: a host name or address, then
# optionally its port and its protocol.
def _is_ip_literal(value: object) -> bool:
    try:
        ipaddress.ip_address(str(value))
    except ValueError:
        return False
    return True


_OPENVPN_REMOTE = re.compile(r"^[A-Za-z0-9.:_-]{1,253}( [0-9]{1,5}( (udp|tcp)[46]?(-client)?)?)?$")
# OpenWrt's proto: udp, tcp, a family (4 or 6), and for TCP the role (tcp-server).
_OPENVPN_PROTO = re.compile(r"^(udp|tcp)([46]?)(-server|-client)?$")


def _openvpn_role(section: dict[str, Any]) -> str:
    client = _uci_bool(section.get("client", "0")) == "1" or (
        bool(section.get("remote")) and not section.get("server")
    )
    return "client" if client else "server"


def _openvpn_on(section: dict[str, Any]) -> bool:
    """Whether OpenWrt starts this instance: its init script starts one only with
    ``enabled`` (or the older ``enable``) on, so an instance with neither is off; it was
    listed as on (E276)."""
    return any(_uci_bool(section.get(option, "0")) == "1" for option in ("enabled", "enable"))


def _openvpn_row_fields(section: dict[str, Any]) -> dict[str, Any]:
    """An instance's role, a server's tunnel (CIDR) and a client's first server, each
    as the page's edit sends it back unchanged: the page's form showed every OpenWrt
    client as a server, with no tunnel."""
    role = _openvpn_role(section)
    tunnel = None
    if role == "server" and section.get("server"):
        net, _, mask = str(section["server"]).partition(" ")
        try:
            tunnel = str(ipaddress.IPv4Network(f"{net}/{mask.strip()}"))
        except ValueError:
            tunnel = None
    remotes = _as_list(section.get("remote"))
    remote = remotes[0] if role == "client" and remotes else None
    return {"role": role, "tunnel_network": tunnel, "remote": remote}


def _openvpn_values(
    section: dict[str, Any], body: dict[str, Any]
) -> tuple[dict[str, Any], str | None]:
    """OpenVPN's UCI options from the gateway page's instance edit, for the instance
    ``section`` is; or why the edit cannot be made (nothing is then written).

    The page's fields went to UCI under their own names (``protocol``, ``dev_type``,
    ``description``), which OpenWrt's OpenVPN never reads, and as JSON booleans and
    nulls, which rpcd refused (INVALID_ARGUMENT, the lab OpenWrt, 2026-12-09)."""
    role = _openvpn_role(section)
    client = role == "client"
    values: dict[str, Any] = {}
    if str(body.get("role") or role).lower() != role:
        return {}, f"this instance is a {role}: its role is not changed"
    if body.get("certificate"):
        return {}, (
            "OpenWrt's OpenVPN names its certificate and key files itself (options cert "
            "and key): FreeSDN picks no certificate there"
        )
    if body.get("description") not in (None, "", section.get(".name")):
        return {}, "an OpenWrt OpenVPN instance has no description: its name is fixed"
    if body.get("enabled") is not None:
        values["enabled"] = "1" if body["enabled"] else "0"
    if body.get("port") not in (None, ""):
        values["port"] = str(int(body["port"]))
    if body.get("protocol") not in (None, ""):
        proto = _OPENVPN_PROTO.match(str(body["protocol"]).strip().lower())
        if proto is None or proto.group(3) not in (None, f"-{role}"):
            return {}, f"unknown OpenVPN protocol {body['protocol']!r} (udp or tcp)"
        kind, family = proto.group(1), proto.group(2)
        values["proto"] = f"udp{family}" if kind == "udp" else f"tcp{family}-{role}"
    if body.get("dev_type") not in (None, ""):
        if body["dev_type"] not in ("tun", "tap"):
            return {}, "an OpenVPN device is tun or tap"
        values["dev"] = body["dev_type"]
    if body.get("tunnel_network") not in (None, ""):
        if client:
            return {}, "a client has no tunnel network: its server gives it an address"
        try:
            net = ipaddress.IPv4Network(str(body["tunnel_network"]))
        except ValueError:
            return {}, "the tunnel network is an IPv4 network, such as 10.8.0.0/24"
        values["server"] = f"{net.network_address} {net.netmask}"
    if body.get("remote") not in (None, ""):
        if not client:
            return {}, "a server has no server address"
        remote = str(body["remote"]).strip()
        if not _OPENVPN_REMOTE.match(remote):
            return {}, "the server address is a host name or address, then its port"
        # The page shows the first server; the others stay as they are.
        values["remote"] = [remote, *_as_list(section.get("remote"))[1:]]
    return values, None


_FALSE_WORDS = frozenset({"0", "false", "no", "off", "disabled", ""})


def _uci_bool(value: Any) -> str:
    """UCI's "1" / "0" from a bool or from UCI's own string.

    ``"1" if value else "0"`` turned the string "0" (OpenWrt's own word for
    disabled, which the OpenWrt tab's staged changes send) into "1".
    """
    if isinstance(value, str):
        return "0" if value.strip().lower() in _FALSE_WORDS else "1"
    return "1" if value else "0"


def _blank(value: Any) -> bool:
    # Not ``False``: a misspelled ``enabled`` sent as false must be refused.
    return value is None or value == ""


def _conflicting_names(body: dict[str, Any], fields: dict[str, tuple[str, ...]]) -> list[str]:
    """Two names for one option that disagree (the API's and fw4's).

    A row read back carries both; an edit that changes one must not lose to
    the stale other (a narrowed ``src_ip`` lost to an empty ``source_net``).
    """
    clashes = []
    for keys in fields.values():
        present = [key for key in keys if key in body]
        if len({"" if body[key] is None else str(body[key]) for key in present}) > 1:
            clashes.append(" and ".join(present))
    return clashes


def _refuse_conflict(kind: str, clashes: list[str]) -> AdapterResult:
    return AdapterResult.fail(
        f"OpenWrt {kind}: {'; '.join(clashes)} disagree, send one of them; nothing was written",
        error_code="INVALID_CONFIG",
    )


# Keys a write carries that are not fw4 options (the readers' own fields). A rule's or
# NAT row's ``uci_options`` (every option as read, for the stale-edit check) is never
# written: a row sent back with it writes only the fields it names.
_NOT_OPTIONS = frozenset({"id", "uuid", "uci_name", "uci_options", "enabled", "description"})


def _unknown_fields(body: dict[str, Any], known: frozenset[str]) -> list[str]:
    """Fields of ``body`` with a value this write does not know.

    fw4 ignores an option it does not read, and a mapping drops a name it does
    not know: either way a misspelled source limit leaves a rule or redirect
    matching every source. Such a write is refused instead.
    """
    return sorted(
        k for k, v in body.items() if k not in known and k not in _NOT_OPTIONS and not _blank(v)
    )


def _refuse_unknown(kind: str, fields: list[str]) -> AdapterResult:
    return AdapterResult.fail(
        f"OpenWrt {kind}: cannot write {', '.join(fields)}; nothing was written",
        error_code="INVALID_CONFIG",
    )


# fw4 redirect options: the gateway API's name first, then fw4's own.
_REDIRECT_FIELDS: dict[str, tuple[str, ...]] = {
    "src": ("interface", "src"),
    "proto": ("protocol", "proto"),
    "src_ip": ("source_net", "src_ip"),
    "src_port": ("source_port", "src_port"),
    "src_dport": ("destination_port", "src_dport"),
    "dest_ip": ("target_ip", "dest_ip"),
    "dest_port": ("target_port", "dest_port"),
    "name": ("description", "name"),
}


#: What a port forward can do without: its limits on the client's side and its name.
_REDIRECT_CLEARABLE = frozenset({"src_ip", "src_port", "name"})


def _uci_options(section: dict[str, Any]) -> dict[str, Any]:
    """Every option of a UCI section as fw4 holds it (a string, or a list of strings),
    without the section's own ``.name``, ``.type``, ``.index`` and ``.anonymous``.

    A firewall rule or NAT row carries them as ``uci_options``: the gateway page sends
    the row it opened back with an edit, and the stale-edit check (project decision D5)
    compares it with the row read again, so a change to an option the row's own
    fields leave out (the destination zone, ``src_mac``, ``reflection``, ``icmp_type``)
    is seen too (D5-M1). An anonymous section's id is made from its options and moves
    with them already; a named section's id is its name, so without these the change
    passed."""
    return {key: value for key, value in section.items() if not str(key).startswith(".")}


def _old_port_names(rule: dict[str, Any]) -> AdapterResult | None:
    """Refuse the gateway API's port names without ``target_port`` (26.11 scripts).

    In 26.11 a port forward's ``source_port`` was the outside port and its
    ``destination_port`` the inside one; since 26.12.0 they mean what the gateway
    API says (the client's source port, the outside port) and ``target_port`` is
    the inside one. A body with either and no ``target_port`` cannot tell which it
    meant, and read the new way it moves the forward (an edit that set the inside
    port to 8080 would set the outside port). The gateway page always sends
    ``target_port`` and the OpenWrt tab fw4's own names, so only such a script, or
    a row it staged before an upgrade, meets this.
    """
    named = [k for k in ("source_port", "destination_port") if rule.get(k) not in (None, "")]
    if not named or rule.get("target_port") not in (None, ""):
        return None
    return AdapterResult.fail(
        f"OpenWrt port forward: {' and '.join(named)} without target_port. In the gateway "
        "API source_port is the client's source port, destination_port the outside port and "
        "target_port the inside one (before 26.12.0, OpenWrt read source_port as the outside "
        "port and destination_port as the inside one). Send target_port too, or fw4's own "
        "src_port, src_dport and dest_port; nothing was written",
        error_code="INVALID_CONFIG",
    )


# fw4 redirect options the OpenWrt tab may send under fw4's own names.
_REDIRECT_NATIVE = (
    "src_dip",
    "src_mac",
    "reflection",
    "reflection_src",
    "family",
    "ipset",
    "helper",
    "mark",
    "start_date",
    "stop_date",
    "start_time",
    "stop_time",
    "weekdays",
    "monthdays",
    "utc_time",
)
_REDIRECT_KNOWN = frozenset(
    {k for keys in _REDIRECT_FIELDS.values() for k in keys}
    | set(_REDIRECT_NATIVE)
    # ``dest`` and ``target`` are set by the write; ``log`` is not a match.
    | {"dest", "target", "log"}
)

# fw4 rule options the OpenWrt tab may send (never ``extra``, raw nft text).
_RULE_OPTIONS = frozenset(
    {
        "name",
        "family",
        "src",
        "src_ip",
        "src_mac",
        "src_port",
        "proto",
        "icmp_type",
        "dest",
        "dest_ip",
        "dest_port",
        "ipset",
        "mark",
        "start_date",
        "stop_date",
        "start_time",
        "stop_time",
        "weekdays",
        "monthdays",
        "utc_time",
        "target",
        "set_mark",
        "set_xmark",
        "set_dscp",
        "set_helper",
        "helper",
        "limit",
        "limit_burst",
        "log",
        "log_limit",
        "device",
        "direction",
        "dscp",
    }
)


def _rule_values(rule: dict[str, Any]) -> dict[str, Any]:
    values = {k: v for k, v in rule.items() if k in _RULE_OPTIONS}
    if "name" not in values and rule.get("description"):
        values["name"] = rule["description"]
    if "enabled" in rule:
        values["enabled"] = _uci_bool(rule["enabled"])
    return values


# Source NAT: the gateway API's names and fw4's own (see ``_snat_values``).
_SNAT_KNOWN = frozenset(
    {
        "interface",
        "dest",
        "src",
        "protocol",
        "proto",
        "source_net",
        "src_ip",
        "source_port",
        "src_port",
        "destination_net",
        "dest_ip",
        "destination_port",
        "dest_port",
        "src_dip",
        "target",
        "name",
    }
)


# Source NAT options: the gateway API's name first, then fw4's own.
_SNAT_FIELDS: dict[str, tuple[str, ...]] = {
    "dest": ("interface", "dest"),
    "proto": ("protocol", "proto"),
    "src_ip": ("source_net", "src_ip"),
    "src_port": ("source_port", "src_port"),
    "dest_ip": ("destination_net", "dest_ip"),
    "dest_port": ("destination_port", "dest_port"),
    "src_dip": ("src_dip", "target"),
    "name": ("description", "name"),
}


def _snat_conflicts(rule: dict[str, Any]) -> list[str]:
    """Two names for one source NAT option that disagree.

    The reader returns both ``name`` and ``description``; an edit that renamed
    through ``name`` and sent the old ``description`` back kept the old name
    (``description`` wins in ``_pick``). ``target`` read back is the type
    (``SNAT``), not an address, and ``any`` is no match, as ``""``.
    """
    seen: dict[str, Any] = {}
    for key, value in rule.items():
        text = "" if value is None else str(value).strip()
        if key == "target" and text.upper() == "SNAT":
            continue
        seen[key] = "" if text.lower() == "any" else text
    return _conflicting_names(seen, _SNAT_FIELDS)


def _redirect_values(rule: dict[str, Any], *, create: bool) -> dict[str, Any]:
    """A fw4 DNAT redirect from the gateway API's port forward.

    ``src_dport`` is the port the outside connects to (the API's
    ``destination_port``) and ``dest_port`` the port on the inside host (the
    API's ``target_port``). The old mapping put the API's source port into
    ``src_dport`` and its outside port into ``dest_port``: the forward matched
    every port on the zone and sent it to the wrong inside port.
    """
    values: dict[str, Any] = {"target": "DNAT", "dest": rule.get("dest", "lan")} if create else {}
    if not create and rule.get("dest") not in (None, ""):
        # An edit that moves the forward to another inside zone: written. It
        # was dropped, so the forward kept its old zone, enabled or not.
        values["dest"] = str(rule["dest"])
    for option, keys in _REDIRECT_FIELDS.items():
        value = _pick(rule, *keys)
        if value in (None, ""):
            # An edit that empties an optional match or the name removes it: it was
            # skipped, so the old limit stayed and the edit said it was made (E270).
            # Only "" does (the page's emptied field): None is a field not sent.
            if not create and value == "" and option in _REDIRECT_CLEARABLE:
                values[option] = ""
            continue
        values[option] = _uci_proto(value) if option == "proto" else str(value)
    for option in _REDIRECT_NATIVE:
        value = rule.get(option)
        if value not in (None, ""):
            values[option] = value if isinstance(value, list) else str(value)
    if create:
        values.setdefault("src", "wan")
        values.setdefault("proto", "tcp")
    if "enabled" in rule:
        values["enabled"] = _uci_bool(rule["enabled"])
    return values


def _snat_values(rule: dict[str, Any], *, create: bool) -> dict[str, Any]:
    """A fw4 SNAT redirect from the gateway API's source NAT rule.

    fw4 (``/usr/share/ucode/fw4.uc`` on the lab OpenWrt 25.12) puts an SNAT
    redirect in the ``srcnat`` chain of its ``dest`` zone, matches ``src_ip``,
    ``src_port``, ``dest_ip`` and ``dest_port``, and rewrites the source to
    ``src_dip``; it skips a section without ``src_dip``. The old code read only
    these UCI names, so a rule from the gateway API had no ``src_dip`` and did
    nothing. UCI names from older callers still work.

    ``any`` is no match on an address or port. On an edit a field sent empty
    (or ``any``) is removed: rpcd's ``uci set`` with an empty value deletes the
    option (checked on the lab box).
    """
    values: dict[str, Any] = {"target": "SNAT", "src": rule.get("src", "lan")} if create else {}
    for option, keys in _SNAT_FIELDS.items():
        if not any(key in rule for key in keys):
            continue
        value = _pick(rule, *keys)
        text = "" if value is None else str(value).strip()
        if option == "src_dip" and text.upper() == "SNAT":
            continue  # a row read back from this adapter: its ``target`` is the type
        if option == "proto":
            # fw4's redirect default is "tcp udp": an empty protocol means all.
            text = "all" if text.lower() in ("", "any") else _uci_proto(text)
        elif text.lower() == "any":
            text = ""
        if text or not create:
            values[option] = text
    if create:
        values.setdefault("dest", "wan")
        values.setdefault("proto", "all")
    if "enabled" in rule:
        values["enabled"] = _uci_bool(rule["enabled"])
    return values


def _snat_refusal(values: dict[str, Any], *, create: bool) -> AdapterResult | None:
    """fw4 skips an SNAT redirect without its zone or the address to rewrite to."""
    for option, what in (("dest", "zone (interface)"), ("src_dip", "translated address (target)")):
        if (create or option in values) and not values.get(option):
            return AdapterResult.fail(
                f"source NAT on OpenWrt needs the {what}", error_code="INVALID_CONFIG"
            )
    return None


def _breaks_the_firewall(kind: str, section: dict[str, Any]) -> AdapterResult | None:
    """The refusal of a section with a value that fw4 hands on unread and nft does not take,
    None for one without. nft then loads none of the rules, whichever section it is in."""
    why = nft_limits.why_nft_refuses(kind, section)
    if not why:
        return None
    return AdapterResult.fail(
        f"The router's firewall would refuse this: {why}. Nothing was written",
        error_code="INVALID_CONFIG",
    )


def _edit_fw4_cannot_take(kind: str, section: dict[str, Any]) -> AdapterResult | None:
    """The refusal of an edit that leaves fw4 with a ``section`` that nft refuses, None for one
    it loads. One that is off is left out, so it may hold anything."""
    if kind not in nft_limits.KINDS or _uci_bool(section.get("enabled") or "1") != "1":
        return None
    return _breaks_the_firewall(kind, section)


def _as_held(value: Any) -> list[str]:
    """An option as UCI keeps it: texts, "1" or "0" for a switch, and none when it is empty."""
    items = value if isinstance(value, list) else [value]
    return [str(int(x)) if isinstance(x, bool) else str(x) for x in items if x not in (None, "")]


_KBIT_PER = {"Kbit": 1, "Mbit": 1000, "Gbit": 1_000_000}

#: What the pages call the rows of a UCI section type.
_ROW_NAMES = {
    "rule": "firewall rule",
    "redirect": "port forward",
    "ipset": "alias",
    "host": "DHCP reservation",
    "domain": "DNS override",
    "route": "static route",
    "route6": "static route",
    "interface": "WireGuard interface",
    "openvpn": "OpenVPN instance",
}


def _row_changed(what: str, *, deleting: bool = False) -> AdapterResult:
    """The answer to an edit or delete of a row by an id the router has no longer. The id
    is made from what the row holds, so the row may as well have been changed as deleted: a
    delete said "nothing to delete", and a rule somebody had changed on the router stayed
    active (E1596)."""
    done, then = ("deleted", "delete it there") if deleting else ("changed", "change it there")
    return AdapterResult.fail(
        f"This {what} was changed or deleted on the router since the list was loaded; nothing "
        f"was {done}. Load the list again, and {then} if it is still in it",
        error_code="NOT_FOUND",
    )


def _sqm_kbit(pipe: dict[str, Any]) -> str:
    """SQM's download/upload are kbit/s; the API's pipe bandwidth comes with a
    unit (the gateway dialog's default is 100 Mbit, which SQM read as 100
    kbit/s)."""
    unit = _KBIT_PER.get(str(pipe.get("bandwidth_metric") or "Kbit"), 1)
    return str(int(pipe.get("bandwidth") or 0) * unit)


def _human_bytes(value: int) -> str:
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TiB"


#: The reloads the router refused during one write (``_reports_unloaded``): its change is
#: saved on the router and not running yet.
_UNLOADED: ContextVar[list[str] | None] = ContextVar("openwrt_unloaded", default=None)


def _reports_unloaded[**P, T](write: Callable[P, Awaitable[T]]) -> Callable[P, Awaitable[T]]:
    """A write whose reload the router refused says so: its answer stays a success (the
    change is committed, and its undo removes it) and reads "saved, not loaded", with
    ``loaded: false`` in its data. It said the change was made while the router went on
    running the old configuration. The outermost such
    write in a call answers for the writes it calls."""

    @wraps(write)
    async def reporting(*args: P.args, **kwargs: P.kwargs) -> T:
        if _UNLOADED.get() is not None:
            return await write(*args, **kwargs)
        token = _UNLOADED.set([])
        try:
            result = await write(*args, **kwargs)
            notes = list(_UNLOADED.get() or [])
        finally:
            _UNLOADED.reset(token)
        if notes and isinstance(result, AdapterResult):
            if result.success:
                return cast(T, _saved_not_loaded(result, notes))
            # The failure stands (its code too); what it saved before failing and the
            # router did not load is named with it.
            result.error = (
                f"{(result.error or 'The write failed').rstrip('.')}. Also saved on the "
                f"router but not loaded: {'; '.join(notes)}; that takes effect at the next "
                "reload"
            )
        return result

    return reporting


def _saved_not_loaded(result: AdapterResult, notes: list[str]) -> AdapterResult:
    said = (result.message or "Saved").rstrip(".")
    result.message = (
        f"{said}. Saved on the router, but {'; '.join(notes)}: it takes effect at the next reload"
    )
    if isinstance(result.data, dict):
        result.data = {**result.data, "loaded": False, "not_loaded": notes}
    elif result.data is None:
        result.data = {"loaded": False, "not_loaded": notes}
    return result


class OpenWRTAdapter(BaseAdapter):
    """
    Enterprise adapter for OpenWRT routers and firewalls.

    Covers: system, interfaces, firewall rules, NAT, DHCP (dnsmasq),
    DNS, static routing, services, and package-dependent VPN.
    """

    manifest: ClassVar[AdapterManifest] = AdapterManifest(
        id="openwrt",
        name="OpenWRT Router",
        vendor="OpenWrt Project",
        version="1.0.0",
        description="OpenWRT router/firewall — ubus JSON-RPC adapter",
        controller_type=None,
        supports_controller=False,
        supports_direct=True,
        supported_versions=["21.02", "22.03", "23.05", "24.10"],
        device_types={
            "firewall": DeviceTypeCapabilities(
                module="firewall",
                capabilities=[
                    Capability.DEVICE_INFO,
                    Capability.DEVICE_REBOOT,
                    Capability.DEVICE_BACKUP,
                    Capability.DEVICE_LOGS,
                    Capability.FIREWALL_BASIC,
                    Capability.FIREWALL_ADVANCED,
                    Capability.NAT,
                    Capability.DHCP_SERVER,
                    Capability.DNS,
                    Capability.ROUTING_STATIC,
                    Capability.GATEWAY_VLAN_INTERFACE,
                    Capability.GATEWAY_DHCP_MANAGE,
                    Capability.GATEWAY_DNS_MANAGE,
                    Capability.GATEWAY_ALIAS_MANAGE,
                    Capability.GATEWAY_PING,
                    Capability.GATEWAY_TRACEROUTE,
                    Capability.GATEWAY_DNS_LOOKUP,
                    Capability.GATEWAY_BACKUP,
                    Capability.GATEWAY_SERVICE_RESTART,
                ],
                models=["OpenWrt*", "*"],
            ),
        },
        auth_methods=["username_password"],
        rate_limit_calls_per_minute=60,
        rate_limit_concurrent=3,
        default_sync_interval=120,
        min_sync_interval=60,
        supports_webhooks=False,
        supports_real_time_events=False,
        supports_bulk_operations=False,
    )

    # ── Initialisation ─────────────────────────────────────────────────────

    def __init__(self, host: str, username: str, password: str, **kwargs: Any):
        super().__init__(host, username, password, **kwargs)
        self._api = OpenWRTClient(
            host=host,
            username=username,
            password=password,
            port=kwargs.get("port", 443),
            verify_ssl=kwargs.get("verify_ssl", False),
            timeout=kwargs.get("timeout", 30),
        )
        self._capabilities: dict[str, bool] = {}
        self._capabilities_checked = False

    # ── Helpers ────────────────────────────────────────────────────────────

    def _uci_sections(
        self,
        data: dict[str, Any],
        section_type: str | None = None,
    ) -> list[tuple[str, dict[str, Any]]]:
        """Extract UCI config sections from a ``uci get`` response.

        Returns list of ``(section_name, values_dict)`` tuples,
        optionally filtered by ``.type``.
        """
        values = data.get("values", data)
        if not isinstance(values, dict):
            return []
        result = []
        for name, section in values.items():
            if not isinstance(section, dict):
                continue
            if section_type and section.get(".type") != section_type:
                continue
            result.append((name, section))
        return result

    # ── Generic UCI helpers ───────────────────────────────────────────────

    def _section_ids(
        self,
        data: dict[str, Any],
        prefix: str,
        id_type: str,
        section_type: str | None = None,
        *,
        type_prefix: str | None = None,
    ) -> dict[str, str]:
        """FreeSDN ids of the sections of ``section_type`` (or whose type starts
        with ``type_prefix``), by UCI name.

        A named section's id is ``_stable_id(prefix, id_type, name)``. An
        anonymous section's name is its position (``is_positional_uci_name``):
        an id made from it reached the next row after a delete. Its id is its
        type and options, numbered among identical twins, so the id follows the
        row and a stale one finds nothing."""
        ids: dict[str, str] = {}
        twins: dict[str, int] = {}
        for name, section in self._uci_sections(data, section_type):
            if type_prefix is not None and not str(section.get(".type", "")).startswith(
                type_prefix
            ):
                continue
            if _is_anonymous(name, section):
                body = _section_body(section)
                twin = twins.get(body, 0)
                twins[body] = twin + 1
                ids[name] = _stable_id(prefix, id_type, "anonymous", body, str(twin))
            else:
                ids[name] = _stable_id(prefix, id_type, name)
        return ids

    def _find_uci_section(
        self,
        data: dict[str, Any],
        section_type: str | None,
        stable_id: str,
        *,
        id_type: str | None = None,
        type_prefix: str | None = None,
    ) -> str | None:
        """Resolve a FreeSDN id (``_section_ids``) back to a UCI section name."""
        for prefix in ("firewall", "dhcp", "network", "sqm", "openvpn", "system"):
            ids = self._section_ids(
                data,
                prefix,
                id_type or section_type or "",
                section_type,
                type_prefix=type_prefix,
            )
            for name, sid in ids.items():
                if sid == stable_id:
                    return name
        if section_type is None:
            return None
        # The older two-part id, for named sections only.
        for name, section in self._uci_sections(data, section_type):
            if not _is_anonymous(name, section) and (
                _stable_id(section_type.replace(".", "_"), name) == stable_id
            ):
                return name
        return None

    async def _reload(self, service: str) -> None:
        """Reload ``service`` (``network``, or an init script: ``dnsmasq``, ``sqm``,
        ``openvpn``, ...). The client answers a refused reload with ``reload_skipped``
        instead of raising (the change is committed by then); the write that called it
        says so."""
        answer: Any
        if service == "network":
            answer = await self._api.reload_network()
        else:
            answer = await self._api.restart_service(service)
        if isinstance(answer, dict) and answer.get("reload_skipped"):
            reason = str(answer.get("reason") or "the router refused it")
            what = "the network" if service == "network" else service
            logger.warning("OpenWrt %s reload refused: %s", service, reason)
            notes = _UNLOADED.get()
            if notes is not None:
                # The router's or the library's text, shown in the write's message
                # (a success's message is not wrapped where a reply shows it).
                notes.append(f"{what} was not reloaded ({reply_text(reason)})")

    @_reports_unloaded
    async def _uci_update(
        self,
        config: str,
        section_type: str,
        stable_id: str,
        values: dict[str, Any],
        service: str,
        *,
        uci_name: str | None = None,
        id_type: str | None = None,
        what: str | None = None,
    ) -> AdapterResult:
        """Generic: find UCI section by stable ID → set values → commit → restart.

        ``uci_name`` (kw-only): if the caller has ALREADY resolved
        ``stable_id`` to a UCI section name (e.g., a service applier
        that just fetched the live list to verify ownership), pass it
        here to skip the redundant ``uci_get_all`` lookup. Saves one
        full-tree fetch per write — meaningful for bulk operations
        where N updates would otherwise mean 2N fetches (1 for the
        IDOR guard, 1 here).
        """
        raw: dict[str, Any] = {}
        held: dict[str, Any] = {}
        try:
            if uci_name is None or config == "firewall":
                raw = await self._api.uci_get_all(config)
            if uci_name is None:
                uci_name = self._find_uci_section(raw, section_type, stable_id, id_type=id_type)
            if not uci_name:
                return _row_changed(what or _ROW_NAMES.get(section_type, section_type))
            if config == "firewall":
                held = dict(self._uci_sections(raw, section_type)).get(uci_name, {})
                if refusal := _edit_fw4_cannot_take(section_type, {**held, **values}):
                    return refusal
            taken = writes_taken()
            await self._api.uci_set(config, uci_name, values)
            await self._api.uci_commit(config)
            if service == "network":
                await self._reload("network")
            elif service == "firewall":
                refused = await self._load_firewall(
                    section_type, {**held, **values}, held, taken=taken
                )
                if refused:
                    return refused
            else:
                await self._reload(service)
            return AdapterResult.ok(
                data={"uci_name": uci_name},
                message=f"Updated {section_type} {uci_name}",
            )
        except (AdapterConnectionError, AdapterAuthenticationError):
            # Let middleware map transport/auth failures (conn → 502,
            # auth → 401) instead of flattening them into a 502 here.
            raise
        except OpenWRTAPIError as exc:
            # ubus argument/command errors are caller-input faults
            # (bad value syntax, malformed section) → surface as a
            # 4xx-class INVALID_CONFIG rather than an opaque 502.
            if exc.code in (1, 2):  # INVALID_COMMAND / INVALID_ARGUMENT
                return AdapterResult.fail(
                    f"invalid {section_type} configuration",
                    error_code="INVALID_CONFIG",
                )
            return AdapterResult.fail(exception_text(exc), error_code="UCI_ERROR")
        except Exception:
            return AdapterResult.fail(
                f"failed to update {section_type}",
                error_code="UCI_UPDATE_FAILED",
            )

    @_reports_unloaded
    async def _uci_delete_section(
        self,
        config: str,
        section_type: str,
        stable_id: str,
        service: str,
        *,
        uci_name: str | None = None,
        id_type: str | None = None,
        raw: dict[str, Any] | None = None,
        what: str | None = None,
    ) -> AdapterResult:
        """Generic: find UCI section by stable ID → delete → commit → look → restart.

        ``uci_name`` (kw-only): the section name the caller resolved the id to, and
        ``raw`` the configuration it read for that. An id that finds nothing is refused
        (:func:`_row_changed`).
        """
        what = what or _ROW_NAMES.get(section_type, section_type)
        try:
            if raw is None:
                raw = await self._api.uci_get_all(config)
                if uci_name and is_positional_uci_name(uci_name):
                    uci_name = None  # may be another row by now: found again by its id
            if uci_name is None:
                uci_name = self._find_uci_section(raw, section_type, stable_id, id_type=id_type)
            section = dict(self._uci_sections(raw)).get(uci_name or "")
            if not uci_name or section is None:
                return _row_changed(what, deleting=True)
            await self._api.uci_delete(config, uci_name)
            await self._api.uci_commit(config)
            if await self._still_there(config, raw, section):
                return AdapterResult.fail(
                    f"The router answered that this {what} is deleted, and its configuration "
                    "still has it: it stays active. Load the list again and look",
                    error_code="UCI_DELETE_FAILED",
                )
            if service == "network":
                await self._reload("network")
            elif service == "firewall":
                refused = await self._restart_firewall()
                if refused:
                    return refused
            else:
                await self._reload(service)
            return AdapterResult.ok(
                data={"uci_name": uci_name},
                message=f"{what[0].upper()}{what[1:]} deleted",
            )
        except (AdapterConnectionError, AdapterAuthenticationError):
            # Let middleware map transport/auth failures (conn → 502,
            # auth → 401) instead of flattening them into a 502 here.
            raise
        except OpenWRTAPIError as exc:
            if exc.code == 4:  # NOT_FOUND: gone, or moved, since the read just before
                return _row_changed(what, deleting=True)
            if exc.code in (1, 2):  # INVALID_COMMAND / INVALID_ARGUMENT
                return AdapterResult.fail(
                    f"invalid {section_type} delete request",
                    error_code="INVALID_CONFIG",
                )
            return AdapterResult.fail(exception_text(exc), error_code="UCI_ERROR")
        except Exception:
            return AdapterResult.fail(
                f"failed to delete {section_type}",
                error_code="UCI_DELETE_FAILED",
            )

    async def _still_there(self, config: str, raw: dict[str, Any], section: dict[str, Any]) -> bool:
        """Whether ``config`` holds as many sections like ``section`` as before its delete
        (``raw``). Counted by what they hold: an anonymous section's name is a position, and
        of two alike the one left takes the other's id. A read that fails says nothing
        against the router's own answers."""
        try:
            now = await self._api.uci_get_all(config)
        except Exception as exc:  # noqa: BLE001 - see above
            logger.warning("OpenWrt %s: not read after a delete: %s", self.host, failure_name(exc))
            return False
        body = _section_body(section)
        before, after = (
            sum(_section_body(other) == body for _, other in self._uci_sections(read))
            for read in (raw, now)
        )
        return after >= before

    # ═══════════════════════════════════════════════════════════════════════
    # BaseAdapter — required methods
    # ═══════════════════════════════════════════════════════════════════════

    async def connect(self) -> bool:
        await self._api.connect()
        self._connected = True
        return True

    async def disconnect(self) -> None:
        await self._api.disconnect()
        self._connected = False

    async def test_connection(self) -> AdapterResult:
        try:
            await self._api.connect()
            board = await self._api.get_board_info()
            info = await self._api.get_system_info()
            hostname = board.get("hostname", "")
            model = board.get("model", "")
            release = board.get("release", {})
            version = release.get("version", "")

            # Detect installed packages / capabilities
            await self._detect_capabilities()

            # NOTE: deliberately do NOT call ``self._api.disconnect()`` here.
            # The ``async with adapter:`` context owns the session lifecycle
            # — tearing it down inside ``test_connection`` invalidates every
            # subsequent call in the same context block (get_interfaces,
            # get_firewall_rules, etc. all 404'd with no diagnostic). Caller
            # is responsible for ``adapter.__aexit__`` cleanup.
            return AdapterResult.ok(
                data={
                    "hostname": hostname,
                    "model": model,
                    "version": version,
                    "kernel": board.get("kernel", ""),
                    "uptime": info.get("uptime", 0),
                    "capabilities": self._capabilities,
                }
            )
        except (AdapterAuthenticationError, AdapterConnectionError) as exc:
            return AdapterResult.fail(exception_text(exc), error_code=connection_test_code(exc))
        except Exception as exc:
            return AdapterResult.fail(
                f"Connection failed: {exception_text(exc)}", error_code=connection_test_code(exc)
            )

    async def _detect_capabilities(self) -> None:
        """Probe for installed packages to determine capabilities; none of them when the
        router does not give its package list (see :meth:`_has`)."""
        try:
            pkgs = await self._api.get_package_list()
            packages = pkgs.get("packages", {})
            if isinstance(packages, list):
                pkg_names = set(packages)
            elif isinstance(packages, dict):
                pkg_names = set(packages.keys())
            else:
                pkg_names = set()

            self._capabilities = {
                "wireguard": bool(pkg_names & {"wireguard-tools", "kmod-wireguard"}),
                "openvpn": bool(pkg_names & {"openvpn-openssl", "openvpn-mbedtls"}),
                "sqm": "sqm-scripts" in pkg_names,
                "ids": False,  # No standard IDS on OpenWRT
                "ipset": bool(pkg_names & {"ipset", "kmod-nft-set"}),
                "luci": "luci" in pkg_names or "luci-base" in pkg_names,
            }
        except Exception as exc:
            logger.warning("OpenWrt %s: package list not read: %s", self.host, type(exc).__name__)
            self._capabilities = {}
        self._capabilities_checked = True

    async def _has(self, capability: str) -> bool | None:
        """Whether the router has a package family (WireGuard, OpenVPN, SQM...); None
        when it does not say (its login may not read the package list).

        Asked once per adapter. Each gateway request builds a fresh adapter and only
        connects it; before 27.01 nothing but ``test_connection`` looked at the
        packages, so on a router with WireGuard every WireGuard read answered "none"
        and every WireGuard write "WireGuard not installed".
        """
        if not self._capabilities_checked:
            await self._detect_capabilities()
        return self._capabilities.get(capability)

    async def _package_refusal(self, capability: str, name: str) -> AdapterResult | None:
        """Why a write to a package's settings is refused, or None when the router has
        the package. A list FreeSDN could not read was answered "not installed" on a
        router that has it (E259)."""
        has = await self._has(capability)
        if has:
            return None
        if has is None:
            return AdapterResult.fail(
                f"FreeSDN could not read this router's package list (ubus rpc-sys "
                f"packagelist), so it cannot tell whether {name} is installed. Nothing was "
                "changed"
            )
        return AdapterResult.fail(f"{name} not installed", error_code="NOT_SUPPORTED")

    async def _package_config(self, config: str, capability: str) -> dict[str, Any]:
        """A package's own UCI file. When the router did not say whether it has the
        package, no such file (ubus: not found) is the answer: it does not. A refusal of
        the file then (ubus: permission denied) fails the read, an empty table would say
        "none"; rpcd refuses a file its ACL does not list whether or not it is there, so
        the reason says that too (E259)."""
        try:
            return await self._api.uci_get_all(config)
        except (OpenWRTAPIError, AdapterAuthenticationError) as exc:
            # The client raises "permission denied" (6) in the class of a failed login.
            denied = _permission_denied("uci", "get", {"config": config}) in str(exc)
            code = 6 if denied else getattr(exc, "code", None)
            if code not in (4, 6) or await self._has(capability) is not None:
                raise
            if code == 4:
                return {"values": {}}
            raise OpenWRTAPIError(
                f"FreeSDN may read neither this router's package list (ubus rpc-sys "
                f"packagelist) nor its {config} settings, so it cannot tell whether {config} "
                f"is installed. {exc}",
                code,
            ) from exc

    async def discover_devices(self) -> list[DiscoveredDevice]:
        try:
            board = await self._api.get_board_info()
            info = await self._api.get_system_info()
            release = board.get("release", {})

            ifaces = await self._api.get_network_interfaces()
            # The router's address is the one FreeSDN reaches it on. This took the
            # last interface with an IPv4 address, which moves as interfaces come and
            # go. The interface dump carries no MAC, and the all-zero stand-in it
            # reported made every OpenWrt the same device to discovery's MAC match.
            ip = self.host if _is_ip_literal(self.host) else ""
            mac = ""
            for iface in ifaces.get("interface", []):
                addrs = iface.get("ipv4-address", [])
                if addrs and not ip and iface.get("interface") != "loopback":
                    ip = addrs[0].get("address", "")
                mac_addr = iface.get("macaddr", "")
                if mac_addr and not mac and mac_addr != "00:00:00:00:00:00":
                    mac = mac_addr

            return [
                DiscoveredDevice(
                    mac_address=mac,
                    ip_address=ip or self.host,
                    name=board.get("hostname", "openwrt"),
                    vendor="OpenWrt",
                    model=board.get("model", "Generic"),
                    firmware_version=release.get("version", ""),
                    device_type="firewall",
                    status="online",
                    raw_data={"board": board, "info": info},
                )
            ]
        except Exception as exc:
            logger.error("OpenWRT discovery failed: %s", exc)
            return []

    async def get_device_status(self, device_id: str) -> AdapterResult:
        try:
            board = await self._api.get_board_info()
            info = await self._api.get_system_info()
            ifaces = await self._api.get_network_interfaces()
            return AdapterResult.ok(
                data={
                    "board": board,
                    "info": info,
                    "interfaces": ifaces.get("interface", []),
                }
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_device_info(self, device_id: str | None = None) -> AdapterResult:  # type: ignore[override]
        """Board + system info for THIS device.

        OpenWrt is a single-device adapter -- one adapter instance talks to one
        router -- so there is nothing to select and ``device_id`` is ignored. It
        is accepted anyway because BaseAdapter declares it: a vendor-neutral
        caller does ``adapter.get_device_info(device.id)``, and refusing that
        argument raised TypeError instead of returning information the adapter
        had readily available.
        """
        try:
            board = await self._api.get_board_info()
            info = await self._api.get_system_info()
            release = board.get("release", {})
            return AdapterResult.ok(
                data={
                    "hostname": board.get("hostname", ""),
                    "model": board.get("model", ""),
                    "version": release.get("version", ""),
                    "kernel": board.get("kernel", ""),
                    "uptime": info.get("uptime", 0),
                    "memory": info.get("memory", {}),
                    "load": _load_of(info),
                }
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Interfaces
    # ═══════════════════════════════════════════════════════════════════════

    async def _device_status(self) -> dict[str, Any]:
        """``network.device status`` by device name. An rpcd ACL without it (the
        docs' file before 27.01) leaves MAC, MTU and counters empty."""
        try:
            devices = await self._api.get_network_devices()
        except (OpenWRTAPIError, AdapterAuthenticationError):
            return {}
        return devices if isinstance(devices, dict) else {}

    async def get_interfaces(self) -> AdapterResult:
        """Each netifd interface, with its device's MAC, MTU and counters.

        Those were read from ``network.interface dump``, which has none of them:
        every interface had no MAC and no MTU and counted 0 bytes (lab OpenWrt
        25.12). They come from ``network.device status`` now.
        """
        try:
            raw = await self._api.get_network_interfaces()
            devices = await self._device_status()
            interfaces = []
            for iface in raw.get("interface", []):
                name = iface.get("interface", "")
                device = iface.get("device", iface.get("l3_device", ""))
                up = iface.get("up", False)
                dev = devices.get(iface.get("l3_device") or device) or {}
                stats = dev.get("statistics") or {}

                # IPv4 info
                ipv4_addrs = iface.get("ipv4-address", [])
                ipv4 = ipv4_addrs[0].get("address", "") if ipv4_addrs else ""
                ipv4_mask = str(ipv4_addrs[0].get("mask", "")) if ipv4_addrs else ""

                # IPv6 info
                ipv6_addrs = iface.get("ipv6-address", [])
                ipv6 = ipv6_addrs[0].get("address", "") if ipv6_addrs else ""

                # Route / gateway
                routes = iface.get("route", [])
                gw = ""
                for r in routes:
                    if r.get("target") == "0.0.0.0" and r.get("nexthop"):
                        gw = r["nexthop"]
                        break

                # DNS
                dns = iface.get("dns-server", [])

                # Statistics
                data_block = iface.get("data", {})

                interfaces.append(
                    {
                        "name": name,
                        "device": device,
                        "status": "up" if up else "down",
                        "enabled": not iface.get("disabled", False),
                        "proto": iface.get("proto", ""),
                        "ipv4_address": ipv4 or None,
                        "ipv4_subnet": ipv4_mask,
                        "ipv4_gateway": gw or None,
                        "ipv6_address": ipv6 or None,
                        "mac_address": dev.get("macaddr") or iface.get("macaddr"),
                        "mtu": dev.get("mtu") or iface.get("mtu"),
                        "is_wan": name.lower() in ("wan", "wan6"),
                        "is_lan": name.lower() == "lan",
                        "is_bridge": "br-" in device if device else False,
                        "dns_servers": dns,
                        "rx_bytes": stats.get("rx_bytes", data_block.get("rx_bytes", 0)),
                        "tx_bytes": stats.get("tx_bytes", data_block.get("tx_bytes", 0)),
                        "rx_packets": stats.get("rx_packets", data_block.get("rx_packets", 0)),
                        "tx_packets": stats.get("tx_packets", data_block.get("tx_packets", 0)),
                        "link_type": "bridge" if "br-" in device else "ethernet",
                        "raw": iface,
                    }
                )
            return AdapterResult.ok(data=interfaces)
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # VLAN Devices (drift detection)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_vlan_devices(self) -> AdapterResult:
        """Return VLAN interfaces for drift detection."""
        try:
            result = await self.get_interfaces()
            if not result.success:
                return result
            vlans = []
            for iface in result.data or []:
                device = iface.get("device", "")
                # OpenWRT VLAN devices contain a dot (e.g., eth0.10)
                if "." in device:
                    parts = device.rsplit(".", 1)
                    try:
                        vid = int(parts[1])
                    except (ValueError, IndexError):
                        continue
                    vlans.append(
                        {
                            "name": iface.get("name", ""),
                            "device": device,
                            "vlan_id": vid,
                            "parent": parts[0],
                            "status": iface.get("status", "down"),
                            "ipv4_address": iface.get("ipv4_address"),
                            "ipv4_subnet": iface.get("ipv4_subnet", ""),
                        }
                    )
            return AdapterResult.ok(data=vlans)
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Firewall Rules
    # ═══════════════════════════════════════════════════════════════════════

    async def get_firewall_rules(self) -> AdapterResult:
        try:
            raw = await self._api.uci_get_all("firewall")
            rules = []
            ids = self._section_ids(raw, "firewall", "rule", "rule")
            for name, section in self._uci_sections(raw, "rule"):
                rules.append(
                    {
                        "id": ids[name],
                        "uci_name": name,
                        "name": section.get("name", ""),
                        "enabled": _uci_bool(section.get("enabled", "1")) == "1",
                        "target": section.get("target", "DROP"),
                        "src": section.get("src", ""),
                        "dest": section.get("dest", ""),
                        "src_ip": section.get("src_ip", ""),
                        "dest_ip": section.get("dest_ip", ""),
                        "src_port": section.get("src_port", ""),
                        "dest_port": section.get("dest_port", ""),
                        "proto": section.get("proto", ""),
                        "family": section.get("family", ""),
                        "description": section.get("name", ""),
                        "uci_options": _uci_options(section),
                    }
                )
            return AdapterResult.ok(data={"rules": rules, "count": len(rules)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def create_firewall_rule(self, rule: dict[str, Any]) -> AdapterResult:
        # fw4's own option names, as the OpenWrt tab stages them: anything else
        # was handed to UCI as it came, where fw4 ignores it.
        unknown = _unknown_fields(rule, _RULE_OPTIONS)
        if unknown:
            return _refuse_unknown("firewall rule", unknown)
        try:
            values = _rule_values(rule)
            if refusal := _breaks_the_firewall("rule", values):
                return refusal
            taken = writes_taken()
            result = await self._api.uci_add("firewall", "rule", values=values)
            await self._api.uci_commit("firewall")
            refused = await self._load_firewall("rule", values, taken=taken)
            if refused:
                return refused
            return AdapterResult.ok(data=result, message="Firewall rule created")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def delete_firewall_rule(
        self,
        uci_name: str,
        *,
        resolved_uci_name: str | None = None,
    ) -> AdapterResult:
        try:
            # Accept either a UCI section name, a stable UUID, or a
            # caller-resolved UCI name.
            if resolved_uci_name:
                return await self._uci_delete_section(
                    "firewall", "rule", uci_name, "firewall", uci_name=resolved_uci_name
                )
            raw = await self._api.uci_get_all("firewall")
            target = self._find_uci_section(raw, "rule", uci_name)
            if target is None and is_positional_uci_name(uci_name):
                # An anonymous section's name is its position: after any delete it
                # names the next rule. Refuse it; the rule's id follows the rule.
                return AdapterResult.fail(
                    f"{uci_name!r} is an anonymous section's position, not a rule; "
                    "address the rule by its id",
                    error_code="INVALID_IDENTIFIER",
                )
            if target is None and any(
                name == uci_name for name, _ in self._uci_sections(raw, "rule")
            ):
                target = uci_name  # a named section, by its name
            if target is None:
                return _row_changed("firewall rule", deleting=True)
            return await self._uci_delete_section(
                "firewall", "rule", uci_name, "firewall", uci_name=target, raw=raw
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def update_firewall_rule(
        self,
        uuid: str,
        rule: dict[str, Any],
        *,
        uci_name: str | None = None,
    ) -> AdapterResult:
        unknown = _unknown_fields(rule, _RULE_OPTIONS)
        if unknown:
            return _refuse_unknown("firewall rule", unknown)
        try:
            values = _rule_values(rule)
            return await self._uci_update(
                "firewall",
                "rule",
                uuid,
                values,
                "firewall",
                uci_name=uci_name,
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def toggle_firewall_rule(
        self,
        uuid: str,
        enabled: bool,
    ) -> AdapterResult:
        try:
            return await self._uci_update(
                "firewall",
                "rule",
                uuid,
                {"enabled": "1" if enabled else "0"},
                "firewall",
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def apply_firewall_changes(self) -> AdapterResult:
        # OpenWRT applies on uci commit + service restart — no extra step
        return AdapterResult.ok(message="Firewall changes applied")

    # ═══════════════════════════════════════════════════════════════════════
    # Port Forwards (DNAT)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_port_forwards(self) -> AdapterResult:
        try:
            raw = await self._api.uci_get_all("firewall")
            forwards = []
            ids = self._section_ids(raw, "firewall", "redirect", "redirect")
            for name, section in self._uci_sections(raw, "redirect"):
                if section.get("target", "DNAT") != "DNAT":
                    continue
                forwards.append(
                    {
                        "id": ids[name],
                        "uci_name": name,
                        "name": section.get("name", ""),
                        "enabled": _uci_bool(section.get("enabled", "1")) == "1",
                        "interface": section.get("src", ""),
                        "protocol": section.get("proto", ""),
                        # The gateway API's names, which its edit dialog
                        # loads: the outside port is ``src_dport``, not the
                        # client's ``src_port`` (an edit moved the forward).
                        "source_net": section.get("src_ip", ""),
                        "source_port": section.get("src_port", ""),
                        "destination_port": section.get("src_dport", ""),
                        "target_ip": section.get("dest_ip", ""),
                        "target_port": section.get("dest_port", ""),
                        # fw4's own, for the OpenWrt tab.
                        "src_ip": section.get("src_ip", ""),
                        "src_port": section.get("src_port", ""),
                        "src_dport": section.get("src_dport", ""),
                        "dest_ip": section.get("dest_ip", ""),
                        "dest_port": section.get("dest_port", ""),
                        "description": section.get("name", ""),
                        "uci_options": _uci_options(section),
                    }
                )
            return AdapterResult.ok(
                data={"port_forwards": forwards, "count": len(forwards)},
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def create_port_forward(self, rule: dict[str, Any]) -> AdapterResult:
        unknown = _unknown_fields(rule, _REDIRECT_KNOWN)
        if unknown:
            return _refuse_unknown("port forward", unknown)
        if clashes := _conflicting_names(rule, _REDIRECT_FIELDS):
            return _refuse_conflict("port forward", clashes)
        if old := _old_port_names(rule):
            return old
        try:
            values = _redirect_values(rule, create=True)
            if not values.get("src_dport") or not values.get("dest_ip"):
                # Without the outside port the redirect would take every port.
                return AdapterResult.fail(
                    "a port forward needs the outside port and the inside host",
                    error_code="INVALID_CONFIG",
                )
            if refusal := _breaks_the_firewall("redirect", values):
                return refusal
            taken = writes_taken()
            result = await self._api.uci_add("firewall", "redirect", values=values)
            await self._api.uci_commit("firewall")
            refused = await self._load_firewall("redirect", values, taken=taken)
            if refused:
                return refused
            return AdapterResult.ok(data=result, message="Port forward created")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def update_port_forward(
        self,
        uuid: str,
        rule: dict[str, Any],
        *,
        uci_name: str | None = None,
    ) -> AdapterResult:
        unknown = _unknown_fields(rule, _REDIRECT_KNOWN)
        if unknown:
            return _refuse_unknown("port forward", unknown)
        if clashes := _conflicting_names(rule, _REDIRECT_FIELDS):
            return _refuse_conflict("port forward", clashes)
        if old := _old_port_names(rule):
            return old
        try:
            values = _redirect_values(rule, create=False)
            return await self._uci_update(
                "firewall",
                "redirect",
                uuid,
                values,
                "firewall",
                uci_name=uci_name,
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def delete_port_forward(
        self,
        uuid: str,
        *,
        uci_name: str | None = None,
    ) -> AdapterResult:
        try:
            return await self._uci_delete_section(
                "firewall",
                "redirect",
                uuid,
                "firewall",
                uci_name=uci_name,
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Source NAT
    # ═══════════════════════════════════════════════════════════════════════

    async def get_source_nat_rules(self) -> AdapterResult:
        try:
            raw = await self._api.uci_get_all("firewall")
            rules = []
            ids = self._section_ids(raw, "firewall", "redirect", "redirect")
            for name, section in self._uci_sections(raw, "redirect"):
                if section.get("target") != "SNAT":
                    continue
                rules.append(
                    {
                        "id": ids[name],
                        "uci_name": name,
                        "name": section.get("name", ""),
                        "enabled": _uci_bool(section.get("enabled", "1")) == "1",
                        "target": "SNAT",
                        "src": section.get("src", ""),
                        "dest": section.get("dest", ""),
                        "src_ip": section.get("src_ip", ""),
                        "dest_ip": section.get("dest_ip", ""),
                        "dest_port": section.get("dest_port", ""),
                        "src_port": section.get("src_port", ""),
                        "src_dip": section.get("src_dip", ""),
                        "proto": section.get("proto", ""),
                        "description": section.get("name", ""),
                        "uci_options": _uci_options(section),
                    }
                )
            return AdapterResult.ok(data={"rules": rules, "count": len(rules)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def create_source_nat_rule(self, rule: dict[str, Any]) -> AdapterResult:
        unknown = _unknown_fields(rule, _SNAT_KNOWN)
        if unknown:
            return _refuse_unknown("source NAT rule", unknown)
        if clashes := _snat_conflicts(rule):
            return _refuse_conflict("source NAT rule", clashes)
        try:
            values = _snat_values(rule, create=True)
            if refusal := _snat_refusal(values, create=True):
                return refusal
            if refusal := _breaks_the_firewall("redirect", values):
                return refusal
            taken = writes_taken()
            result = await self._api.uci_add("firewall", "redirect", values=values)
            await self._api.uci_commit("firewall")
            refused = await self._load_firewall("redirect", values, taken=taken)
            if refused:
                return refused
            return AdapterResult.ok(data=result, message="Source NAT rule created")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def update_source_nat_rule(
        self,
        uuid: str,
        rule: dict[str, Any],
        *,
        uci_name: str | None = None,
    ) -> AdapterResult:
        unknown = _unknown_fields(rule, _SNAT_KNOWN)
        if unknown:
            return _refuse_unknown("source NAT rule", unknown)
        if clashes := _snat_conflicts(rule):
            return _refuse_conflict("source NAT rule", clashes)
        try:
            values = _snat_values(rule, create=False)
            if refusal := _snat_refusal(values, create=False):
                return refusal
            if "src" in rule:
                values["src"] = str(rule["src"])
            return await self._uci_update(
                "firewall",
                "redirect",
                uuid,
                values,
                "firewall",
                uci_name=uci_name,
                what="source NAT rule",
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def delete_source_nat_rule(
        self,
        uuid: str,
        *,
        uci_name: str | None = None,
    ) -> AdapterResult:
        try:
            return await self._uci_delete_section(
                "firewall",
                "redirect",
                uuid,
                "firewall",
                uci_name=uci_name,
                what="source NAT rule",
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # NAT Rules
    # ═══════════════════════════════════════════════════════════════════════

    async def get_nat_rules(self) -> AdapterResult:
        try:
            raw = await self._api.uci_get_all("firewall")
            rules = []
            ids = self._section_ids(raw, "firewall", "redirect", "redirect")
            for name, section in self._uci_sections(raw, "redirect"):
                rules.append(
                    {
                        "id": ids[name],
                        "uci_name": name,
                        "name": section.get("name", ""),
                        "enabled": _uci_bool(section.get("enabled", "1")) == "1",
                        "target": section.get("target", "DNAT"),
                        "src": section.get("src", ""),
                        "dest": section.get("dest", ""),
                        # The source match (a port forward limited to some
                        # sources, an SNAT rule's inside hosts); the source NAT
                        # list had it, this one did not (seen 2026-12-07).
                        "src_ip": section.get("src_ip", ""),
                        "src_port": section.get("src_port", ""),
                        "src_dip": section.get("src_dip", ""),
                        "src_dport": section.get("src_dport", ""),
                        "dest_ip": section.get("dest_ip", ""),
                        "dest_port": section.get("dest_port", ""),
                        "proto": section.get("proto", ""),
                        "description": section.get("name", ""),
                        "uci_options": _uci_options(section),
                    }
                )
            return AdapterResult.ok(data={"rules": rules, "count": len(rules)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dhcp_leases(self) -> AdapterResult:
        try:
            raw = await self._api.get_dhcp_leases()
            leases = []
            now = datetime.now(UTC)
            for entry in raw.get("dhcp_leases", raw.get("leases", [])):
                if isinstance(entry, dict):
                    status, expires_in, expires_at = _lease_expiry(entry.get("expires"), now)
                    leases.append(
                        {
                            "mac_address": entry.get("macaddr", entry.get("mac", "")),
                            "ip_address": entry.get("ipaddr", entry.get("ip", "")),
                            "hostname": entry.get("hostname", ""),
                            # As luci-rpc sends it: seconds left, 0 = run out, false = never.
                            "expires": entry.get("expires", 0),
                            "expires_in": expires_in,
                            "expires_at": expires_at,
                            "status": status,
                        }
                    )
            return AdapterResult.ok(data={"leases": leases, "count": len(leases)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_dhcp_scopes(self) -> AdapterResult:
        """Every UCI ``dhcp`` section as a scope row (``dhcp_scopes.scopes``): the
        interface it serves, the names it goes by (``vlan<tag>`` on a VLAN device), on
        or off, and its range.

        Without it the base adapter answered NOT_SUPPORTED, and the drift checks on an
        OpenWrt brain saw no scope, so a distributed VLAN's scope deleted on the router
        went unseen (PLAN-27.01, the DHCP drift row).
        """
        try:
            dhcp = await self._api.uci_get_all("dhcp")
            network = await self._api.uci_get_all("network")
        except Exception as exc:
            return AdapterResult.fail(f"The DHCP settings could not be read ({failure_name(exc)})")
        rows = dhcp_scopes.scopes(
            self._uci_sections(dhcp, "dhcp"),
            self._uci_sections(network, "interface"),
            self._uci_sections(network, "device"),
        )
        return AdapterResult.ok(data={"scopes": rows, "count": len(rows)})

    async def get_dhcp_static_mappings(self) -> AdapterResult:
        try:
            raw = await self._api.uci_get_all("dhcp")
            hosts = []
            ids = self._section_ids(raw, "dhcp", "host", "host")
            for name, section in self._uci_sections(raw, "host"):
                hosts.append(
                    {
                        "id": ids[name],
                        "uci_name": name,
                        "mac_address": section.get("mac", ""),
                        "ip_address": section.get("ip", ""),
                        "hostname": section.get("name", ""),
                        "dns": section.get("dns", "1") == "1",
                        "description": section.get("name", ""),
                    }
                )
            return AdapterResult.ok(data={"static_mappings": hosts, "count": len(hosts)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    @_reports_unloaded
    async def create_dhcp_static_mapping(
        self,
        mapping: dict[str, Any],
    ) -> AdapterResult:
        try:
            values: dict[str, Any] = {
                "mac": mapping.get("mac_address", mapping.get("mac", "")),
                "ip": mapping.get("ip_address", mapping.get("ip", "")),
                "name": mapping.get("hostname", mapping.get("name", "")),
            }
            if "dns" in mapping:
                values["dns"] = "1" if mapping["dns"] else "0"
            raw = await self._api.uci_get_all("dhcp")
            if refused := await self._reservation_refusal(raw, None, values):
                return refused

            result = await self._api.uci_add("dhcp", "host", values=values)
            await self._api.uci_commit("dhcp")
            await self._reload("dnsmasq")
            return AdapterResult.ok(data=result, message="DHCP static mapping created")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def _reservation_refusal(
        self, dhcp: dict[str, Any], name: str | None, values: dict[str, Any]
    ) -> AdapterResult | None:
        """Why a reservation is not written (``dhcp_hosts.problem``), or None, with the MAC
        address in ``values`` put in dnsmasq's form. ``name``: the section an edit changes."""
        hosts = self._uci_sections(dhcp, "host")
        nets = []
        if values.get("ip") or values.get("mac"):
            network = await self._api.uci_get_all("network")
            live: Any = None
            with contextlib.suppress(Exception):  # the configured networks are enough
                live = await self._api.get_network_interfaces()
            nets = dhcp_hosts.networks(self._uci_sections(network, "interface"), live)
        found = dhcp_hosts.problem(
            values, dict(hosts).get(name or "", {}), [s for n, s in hosts if n != name], nets
        )
        if found is not None:
            code, why = found
            return AdapterResult.fail(f"{why}. Nothing was changed", error_code=code)
        if values.get("mac"):
            values["mac"] = dhcp_hosts.mac_form(values["mac"])
        return None

    async def update_dhcp_static_mapping(
        self,
        uuid: str,
        mapping: dict[str, Any],
        *,
        uci_name: str | None = None,
    ) -> AdapterResult:
        try:
            values: dict[str, Any] = {}
            if "mac_address" in mapping or "mac" in mapping:
                values["mac"] = mapping.get("mac_address", mapping.get("mac"))
            if "ip_address" in mapping or "ip" in mapping:
                values["ip"] = mapping.get("ip_address", mapping.get("ip"))
            if "hostname" in mapping or "name" in mapping:
                values["name"] = mapping.get("hostname", mapping.get("name"))
            if "dns" in mapping:
                values["dns"] = "1" if mapping["dns"] else "0"
            raw = await self._api.uci_get_all("dhcp")
            if not uci_name or is_positional_uci_name(uci_name):
                uci_name = self._find_uci_section(raw, "host", uuid)
            if not uci_name:
                return _row_changed("DHCP reservation")
            if refused := await self._reservation_refusal(raw, uci_name, values):
                return refused
            return await self._uci_update(
                "dhcp",
                "host",
                uuid,
                values,
                "dnsmasq",
                uci_name=uci_name,
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def delete_dhcp_static_mapping(
        self,
        uuid: str,
        *,
        uci_name: str | None = None,
    ) -> AdapterResult:
        try:
            return await self._uci_delete_section(
                "dhcp",
                "host",
                uuid,
                "dnsmasq",
                uci_name=uci_name,
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # DNS
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dns_overrides(self) -> AdapterResult:
        try:
            raw = await self._api.uci_get_all("dhcp")
            overrides = []
            ids = self._section_ids(raw, "dhcp", "domain", "domain")
            for name, section in self._uci_sections(raw, "domain"):
                overrides.append(
                    {
                        "id": ids[name],
                        "uci_name": name,
                        "hostname": section.get("name", ""),
                        "ip_address": section.get("ip", ""),
                        "description": section.get("name", ""),
                    }
                )
            return AdapterResult.ok(data={"overrides": overrides, "count": len(overrides)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    @staticmethod
    def _override_refusal(override: dict[str, Any]) -> AdapterResult | None:
        """Why dnsmasq cannot hold this override, or None. It has no switch for one
        entry: an override sent off was created on (E274)."""
        if override.get("enabled") is not None and _uci_bool(override["enabled"]) == "0":
            return AdapterResult.fail(
                "OpenWrt cannot keep a DNS override switched off: delete it, or leave it on. "
                "Nothing was changed",
                error_code="INVALID_CONFIG",
            )
        host = str(_pick(override, "hostname", "name") or "").rstrip(".")
        domain = str(override.get("domain") or "").strip(".")
        if domain and "." in host and not f".{host}".lower().endswith(f".{domain}".lower()):
            return AdapterResult.fail(
                f"The host name {host!r} is not in the domain {domain!r}: send the name "
                "without its domain, or whole with the domain it ends in. Nothing was changed",
                error_code="INVALID_CONFIG",
            )
        return None

    @staticmethod
    def _host_values(override: dict[str, Any]) -> dict[str, Any]:
        """A dnsmasq ``domain`` section (``name`` -> ``ip``) from a host override.

        The gateway API sends ``hostname`` + ``domain`` + ``server``; the old code
        read ``ip`` / ``ip_address`` (never sent, so the override had no address)
        and dropped the domain.
        """
        values: dict[str, Any] = {}
        host = _pick(override, "hostname", "name")
        domain = override.get("domain")
        if host not in (None, ""):
            values["name"] = f"{host}.{domain}" if domain and "." not in str(host) else str(host)
        ip = _pick(override, "server", "ip_address", "ip")
        if isinstance(ip, list):
            ip = ip[0] if ip else None
        if ip not in (None, ""):
            values["ip"] = str(ip)
        return values

    @_reports_unloaded
    async def create_dns_override(
        self,
        override: dict[str, Any],
    ) -> AdapterResult:
        try:
            if refused := self._override_refusal(override):
                return refused
            values = self._host_values(override)
            if not values.get("name") or not values.get("ip"):
                return AdapterResult.fail(
                    "a host override needs a hostname and an address", error_code="INVALID_CONFIG"
                )
            result = await self._api.uci_add("dhcp", "domain", values=values)
            await self._api.uci_commit("dhcp")
            await self._reload("dnsmasq")
            return AdapterResult.ok(data=result, message="DNS override created")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def update_dns_override(
        self,
        uuid: str,
        override: dict[str, Any],
        *,
        uci_name: str | None = None,
    ) -> AdapterResult:
        try:
            if refused := self._override_refusal(override):
                return refused
            values = self._host_values(override)
            return await self._uci_update(
                "dhcp",
                "domain",
                uuid,
                values,
                "dnsmasq",
                uci_name=uci_name,
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def delete_dns_override(
        self,
        uuid: str,
        *,
        uci_name: str | None = None,
    ) -> AdapterResult:
        try:
            return await self._uci_delete_section(
                "dhcp",
                "domain",
                uuid,
                "dnsmasq",
                uci_name=uci_name,
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # DNS Domain Overrides (conditional forwarding)
    # ═══════════════════════════════════════════════════════════════════════

    def _server_overrides(
        self, raw: dict[str, Any]
    ) -> tuple[str | None, list[str], list[tuple[int, str, str, str]]]:
        """The first dnsmasq section, its ``server`` list and its domain overrides.

        Each override is ``(index, id, domain, server)``. dnsmasq writes
        ``/domain[/domain...]/server`` (the server is the last part; ``ip#port``
        reads as the API's ``ip@port``). The id is the entry itself, numbered
        among identical entries; it was the entry's position, so after a delete
        an edit or a delete reached the next entry."""
        for name, section in self._uci_sections(raw, "dnsmasq"):
            servers = section.get("server", [])
            if isinstance(servers, str):
                servers = [servers]
            servers = [str(entry) for entry in servers]
            found: list[tuple[int, str, str, str]] = []
            twins: dict[str, int] = {}
            for idx, entry in enumerate(servers):
                parts = entry.strip("/").split("/") if entry.startswith("/") else []
                if len(parts) < 2:
                    continue  # a plain upstream server, or a local-only domain
                twin = twins.get(entry, 0)
                twins[entry] = twin + 1
                sid = _stable_id("dhcp", "dnsmasq_server", entry, str(twin))
                found.append((idx, sid, "/".join(parts[:-1]), _api_server(parts[-1])))
            return name, servers, found
        return None, [], []

    async def _set_servers(self, section: str, servers: list[str]) -> None:
        await self._api.uci_set("dhcp", section, {"server": servers})
        await self._api.uci_commit("dhcp")
        await self._reload("dnsmasq")

    async def get_dns_domain_overrides(self) -> AdapterResult:
        """dnsmasq ``server`` entries for a domain (``/domain/server``)."""
        try:
            raw = await self._api.uci_get_all("dhcp")
            _, _, found = self._server_overrides(raw)
            overrides = [
                {
                    "id": sid,
                    "domain": domain,
                    "server": server,
                    "description": f"{domain} → {server}",
                    "enabled": True,
                }
                for _, sid, domain, server in found
            ]
            return AdapterResult.ok(
                data={"domain_overrides": overrides, "count": len(overrides)},
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    @_reports_unloaded
    async def create_dns_domain_override(
        self,
        override: dict[str, Any],
    ) -> AdapterResult:
        try:
            if refused := self._override_refusal({"enabled": override.get("enabled")}):
                return refused
            entry = _domain_override_entry(override.get("domain"), override.get("server"))
            if entry is None:
                return AdapterResult.fail(
                    "a domain override needs a domain and one server address "
                    "(no spaces, no '/' in the server)",
                    error_code="INVALID_CONFIG",
                )
            raw = await self._api.uci_get_all("dhcp")
            section, servers, _ = self._server_overrides(raw)
            if section is None:
                return AdapterResult.fail(
                    "this OpenWrt has no dnsmasq section", error_code="NOT_SUPPORTED"
                )
            await self._set_servers(section, [*servers, entry])
            return AdapterResult.ok(
                message=f"DNS domain override for {override.get('domain')} created"
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    @_reports_unloaded
    async def update_dns_domain_override(
        self,
        uuid: str,
        override: dict[str, Any],
    ) -> AdapterResult:
        try:
            if refused := self._override_refusal({"enabled": override.get("enabled")}):
                return refused
            entry = _domain_override_entry(override.get("domain"), override.get("server"))
            if entry is None:
                return AdapterResult.fail(
                    "a domain override needs a domain and one server address "
                    "(no spaces, no '/' in the server)",
                    error_code="INVALID_CONFIG",
                )
            raw = await self._api.uci_get_all("dhcp")
            section, servers, found = self._server_overrides(raw)
            match = [idx for idx, sid, _, _ in found if sid == uuid]
            if section is None or not match:
                # Before, a stale id rewrote the list unchanged and said "updated".
                return _row_changed("DNS domain override")
            servers[match[0]] = entry
            await self._set_servers(section, servers)
            return AdapterResult.ok(message="DNS domain override updated")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    @_reports_unloaded
    async def delete_dns_domain_override(self, uuid: str) -> AdapterResult:
        try:
            raw = await self._api.uci_get_all("dhcp")
            section, servers, found = self._server_overrides(raw)
            match = [idx for idx, sid, _, _ in found if sid == uuid]
            if section is None or not match:
                return _row_changed("DNS domain override", deleting=True)
            entry = servers.pop(match[0])
            await self._set_servers(section, servers)
            now = self._server_overrides(await self._api.uci_get_all("dhcp"))[1]
            if now.count(entry) > servers.count(entry):
                return AdapterResult.fail(
                    "The router answered that this DNS domain override is deleted, and its "
                    "configuration still has it: it stays active. Load the list again and look",
                    error_code="UCI_DELETE_FAILED",
                )
            return AdapterResult.ok(message="DNS domain override deleted")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Static Routes
    # ═══════════════════════════════════════════════════════════════════════

    async def get_static_routes(self) -> AdapterResult:
        try:
            raw = await self._api.uci_get_all("network")
            routes = []
            ids = {
                name: sid
                for kind in _ROUTE_TYPES
                for name, sid in self._section_ids(raw, "network", kind, kind).items()
            }
            for name, section in self._uci_sections(raw):
                if section.get(".type") not in _ROUTE_TYPES:
                    continue
                routes.append(
                    {
                        "id": ids[name],
                        "uci_name": name,
                        "interface": section.get("interface", ""),
                        "target": section.get("target", ""),
                        "netmask": section.get("netmask", ""),
                        "gateway": section.get("gateway", ""),
                        "metric": int(section.get("metric", 0) or 0),
                        "description": section.get("comment", ""),
                        "enabled": _uci_bool(section.get("disabled", "0")) != "1",
                    }
                )
            return AdapterResult.ok(data={"routes": routes, "count": len(routes)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    @_reports_unloaded
    async def create_static_route(self, route: dict[str, Any]) -> AdapterResult:
        try:
            named = route.get("interface")
            values: dict[str, Any] = {
                # The gateway API sends ``interface: None`` when the caller names none.
                "interface": named or "lan",
                # The gateway API sends ``network`` (CIDR; netifd takes it as target).
                "target": _pick(route, "network", "target", "destination") or "",
                "gateway": route.get("gateway", ""),
            }
            if not values["target"]:
                return AdapterResult.fail(
                    "a static route needs its network", error_code="INVALID_CONFIG"
                )
            if named and not self._network_interface_known(
                await self._api.uci_get_all("network"), str(named)
            ):
                return self._unknown_route_interface(str(named))
            if route.get("netmask"):
                values["netmask"] = route["netmask"]
            if route.get("metric"):
                values["metric"] = str(route["metric"])
            if route.get("description") or route.get("comment"):
                values["comment"] = route.get("description", route.get("comment", ""))
            # netifd's option is ``disabled``: ``enabled`` was dropped, so a route
            # created off was installed (seen 2026-12-07).
            if "enabled" in route and _uci_bool(route["enabled"]) == "0":
                values["disabled"] = "1"

            result = await self._api.uci_add(
                "network", _route_type(values["target"]), values=values
            )
            await self._api.uci_commit("network")
            await self._reload("network")
            return AdapterResult.ok(data=result, message="Static route created")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def _fw4_handle(self) -> tuple[bool, int | None]:
        """(readable, handle) of fw4's nftables table; nothing is claimed from an
        unreadable ruleset."""
        try:
            handle = await self._api.get_fw4_table_handle()
        except Exception:  # noqa: BLE001 - no ``nft`` grant (permission denied), or not nft's answer
            return False, None
        if handle is not None and type(handle) is not int:
            return False, None  # not a handle: claim nothing
        return True, handle

    @staticmethod
    def _fw4_refused(before: int | None, after: int | None) -> bool:
        # A restart that loads replaces fw4's table, and the table its handle.
        return after is None or after == before

    async def _restart_firewall(self, *, required: bool = False) -> AdapterResult | None:
        """Restart fw4 after a committed firewall change: a failure result when fw4
        refused to load it, else None.

        ``rc init firewall restart`` answers 0 even when fw4 refuses the new
        ruleset (lab 25.12: an ipset whose family changed in place), and the
        previous ruleset keeps running, so such a write said "created" and every
        later firewall write loaded nothing either. A restart that loads gives
        fw4's table a new handle; a refused one leaves it. Where the ruleset
        cannot be read, or the restart itself was refused (best effort, as
        before), nothing is claimed; with ``required`` (a change whose whole point
        is the loaded rule), a refused restart is a failure too."""
        readable, before = await self._fw4_handle()
        restarted = await self._api.restart_service("firewall")
        if isinstance(restarted, dict) and restarted.get("reload_skipped"):
            if not required:
                return None
            return AdapterResult.fail(
                "The change is saved on the router, but its firewall (fw4) was not "
                "restarted, so the new rule is not loaded until it is",
                error_code="FIREWALL_NOT_LOADED",
            )
        if not readable:
            return None
        readable, after = await self._fw4_handle()
        if not readable or not self._fw4_refused(before, after):
            return None
        return AdapterResult.fail(
            "The change is saved on the router, but its firewall (fw4) refused to load "
            "the new configuration: the previous firewall rules are still running",
            error_code="FIREWALL_NOT_LOADED",
        )

    async def _load_firewall(
        self,
        kind: str,
        section: dict[str, Any],
        before: dict[str, Any] | None = None,
        *,
        taken: int,
    ) -> AdapterResult | None:
        """Load the committed change of one section, and take it back when fw4 refuses it: a
        configuration that the router cannot load must not stay on it. ``section`` is what it
        holds since the change, ``before`` what it held (None: the change added it), ``taken``
        the writes of the apply before it: one that is taken back is a refusal
        (``putting_back``)."""
        refused = await self._restart_firewall()
        if refused is None:
            return None
        said = f"{refused.error}. FreeSDN could not take the change back: correct or delete it"
        try:
            with putting_back(taken):
                back = await self._put_back(kind, section, before)
                loaded = back and await self._restart_firewall() is None
            if back:
                if loaded:
                    return AdapterResult.fail(
                        "The router's firewall (fw4) refused to load this change, so FreeSDN took "
                        "it back: the router has the settings and rules it had before. Check the "
                        "values of the change",
                        error_code="INVALID_CONFIG",
                    )
                if before is None:
                    return AdapterResult.fail(
                        "The router's firewall (fw4) does not load its configuration, also without "
                        "this change, so FreeSDN took the change back. Something that was there "
                        "before is the reason: fw4 check on the router names it. Correct or delete "
                        "that first",
                        error_code="CONFLICT",
                    )
                # An edit may be the repair of one of several: it stays.
                if await self._put_back(kind, before, section):
                    said = (
                        f"{refused.error}. Something else on the router is refused too: fw4 check "
                        "there names it"
                    )
        except Exception as exc:  # noqa: BLE001 - the answer is the refusal, with what is left
            logger.warning("OpenWrt: a refused firewall change stays: %s", exception_text(exc))
            with contextlib.suppress(Exception):
                await self._api.uci_revert("firewall")
        return AdapterResult.fail(said, error_code=refused.error_code)

    async def _put_back(
        self, kind: str, section: dict[str, Any], wanted: dict[str, Any] | None
    ) -> bool:
        """Make the firewall section that holds ``section`` hold ``wanted``, or delete it when
        that is None; False when there is none. Found by what it holds: the name of an
        anonymous section is its position."""
        raw = await self._api.uci_get_all("firewall")
        options = {k: v for k, v in section.items() if not k.startswith(".")}
        found = [
            name
            for name, held in self._uci_sections(raw, kind)
            if all(_as_held(held.get(k)) == _as_held(v) for k, v in options.items())
        ]
        if not found:
            return False
        if wanted is None:
            await self._api.uci_delete("firewall", found[-1])
        else:
            keys = {*options, *(k for k in wanted if not k.startswith("."))}
            values = {
                k: wanted.get(k, "")
                for k in sorted(keys)
                if _as_held(wanted.get(k)) != _as_held(options.get(k))
            }
            await self._api.uci_set("firewall", found[-1], values)
        await self._api.uci_commit("firewall")
        return True

    def _network_interface_known(self, raw: dict[str, Any], name: str) -> bool:
        return name in dict(self._uci_sections(raw, "interface"))

    @staticmethod
    def _unknown_route_interface(name: str) -> AdapterResult:
        # netifd keeps a route whose interface does not exist and never installs
        # it: saying so beats a "created" route that never routes anything.
        return AdapterResult.fail(
            f"OpenWRT has no network interface named {name!r}", error_code="INVALID_CONFIG"
        )

    async def update_static_route(
        self,
        uuid: str,
        route: dict[str, Any],
    ) -> AdapterResult:
        try:
            values: dict[str, Any] = {}
            for key in ("interface", "target", "netmask", "gateway"):
                if key in route:
                    values[key] = route[key]
            if not values.get("interface"):
                # A route cannot lose its interface (netifd needs one): an edit that
                # names none keeps the route's own.
                values.pop("interface", None)
            if "destination" in route:
                values["target"] = route["destination"]
            if "network" in route:
                values["target"] = route["network"]
            if "metric" in route:
                values["metric"] = str(route["metric"])
            if "description" in route or "comment" in route:
                values["comment"] = route.get("description", route.get("comment", ""))
            if "enabled" in route:
                # netifd's ``disabled``; an empty value removes the option. An edit
                # that turned a route off reported success and left it on.
                values["disabled"] = "" if _uci_bool(route["enabled"]) == "1" else "1"
            raw = await self._api.uci_get_all("network")
            kind, uci_name = self._find_route(raw, uuid)
            if not uci_name:
                return _row_changed("static route")
            current = dict(self._uci_sections(raw, kind)).get(uci_name, {})
            if values.get("target") and _route_type(values["target"]) != kind:
                return AdapterResult.fail(
                    "OpenWrt keeps IPv4 and IPv6 routes apart, and this one is stored as an "
                    f"{'IPv6' if kind == 'route6' else 'IPv4'} route: delete it and create it "
                    "again for the other network. Nothing was changed",
                    error_code="INVALID_CONFIG",
                )
            if "interface" in values and not self._network_interface_known(
                raw, str(values["interface"])
            ):
                return self._unknown_route_interface(str(values["interface"]))
            if (
                "/" in str(values.get("target", ""))
                and "netmask" not in route
                and current.get("netmask")
            ):
                # A target with its prefix (the gateway page sends ``network`` as
                # CIDR): netifd lets a ``netmask`` option override that prefix, so a
                # route made with target and netmask apart (as LuCI makes one) kept
                # its old mask. Remove it.
                values["netmask"] = ""
            return await self._uci_update(
                "network", kind, uuid, values, "network", uci_name=uci_name
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def delete_static_route(self, uuid: str) -> AdapterResult:
        try:
            raw = await self._api.uci_get_all("network")
            kind, uci_name = self._find_route(raw, uuid)
            if not uci_name:
                return _row_changed("static route", deleting=True)
            return await self._uci_delete_section(
                "network", kind, uuid, "network", uci_name=uci_name, raw=raw
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    def _find_route(self, raw: dict[str, Any], uuid: str) -> tuple[str, str | None]:
        """The type and UCI name of the static route with this id, IPv4 or IPv6."""
        for kind in _ROUTE_TYPES:
            name = self._find_uci_section(raw, kind, uuid)
            if name:
                return kind, name
        return "route", None

    async def get_routing_table(self) -> AdapterResult:
        """The routes netifd reports per interface, with their prefix length, and
        each up interface's own subnets (connected).

        The rows went out as ``entries``, which the gateway page does not read (it
        reads ``routing_table``, like OPNsense's), so the page stayed empty; a
        destination had no prefix length (``198.51.100.0`` for a /24); and the
        connected subnets were missing (lab OpenWrt 25.12).
        """
        try:
            ifaces = await self._api.get_network_interfaces()
            entries: list[dict[str, Any]] = []
            for iface in ifaces.get("interface", []):
                name = iface.get("interface", "")
                for key in ("ipv4-address", "ipv6-address") if iface.get("up") else ():
                    for addr in iface.get(key, []):
                        try:
                            net = ipaddress.ip_interface(
                                f"{addr.get('address')}/{addr.get('mask')}"
                            ).network
                        except ValueError:
                            continue
                        entries.append(
                            {
                                "destination": str(net),
                                "gateway": "",
                                "flags": "U",
                                "interface": name,
                                "metric": 0,
                                "type": "connected",
                            }
                        )
                for route in iface.get("route", []):
                    target = str(route.get("target", ""))
                    mask = route.get("mask")
                    nexthop = str(route.get("nexthop") or "")
                    via = nexthop not in ("", "0.0.0.0", "::")
                    entries.append(
                        {
                            "destination": f"{target}/{mask}" if mask is not None else target,
                            "gateway": nexthop if via else "",
                            "flags": "UG" if via else "U",
                            "interface": name,
                            "metric": route.get("metric", 0),
                        }
                    )
            return AdapterResult.ok(data={"routing_table": entries, "count": len(entries)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Services
    # ═══════════════════════════════════════════════════════════════════════

    async def get_services(self) -> AdapterResult:
        try:
            listed = await self._api.get_services()
            try:
                scripts: Any = await self._api.get_init_scripts()
            except Exception as exc:  # noqa: BLE001 - a login without ``rc list`` sees procd's
                logger.debug("OpenWrt %s: init scripts not read: %s", self.host, exc)
                scripts = None
            services = live_reads.services(listed, scripts)
            for row in services:
                # What its buttons may do: of the others each one could only fail (E1625).
                can = row["name"] in _CONTROLLED
                stays = row["name"] in _CARRIES_FREESDN
                row["actions"] = ["start", "restart", *([] if stays else ["stop"])] if can else []
            return AdapterResult.ok(data={"services": services, "count": len(services)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def restart_service(self, service_name: str) -> AdapterResult:
        if service_name not in _CONTROLLED:
            return AdapterResult.fail(
                f"Service '{service_name}' not in allowed list",
                error_code="SERVICE_NOT_ALLOWED",
            )
        readable, before = await self._fw4_handle() if service_name == "firewall" else (False, None)
        try:
            result = await self._api.restart_service(service_name)
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

        # ``client.restart_service`` SWALLOWS ubus failures and returns a
        # ``{"reload_skipped": True, "reason": ...}`` sentinel instead of
        # raising. That is deliberate and right for the reload that follows a
        # UCI write: the config was already committed, so a refused reload
        # should not 503 a write that landed.
        #
        # It is wrong here. This method is the operator pressing "Restart" on a
        # service, and there is no committed write behind it -- the restart IS
        # the whole action. Inheriting the swallow meant ubus answering
        # "Access denied" (the common case: OpenWrt 24.10+ needs an explicit
        # ``rc init`` ACL grant, which the docs call out) produced HTTP 200
        # "Restarted dnsmasq" while nothing had restarted.
        if isinstance(result, dict) and result.get("reload_skipped"):
            reason = result.get("reason") or "ubus refused the request"
            return AdapterResult.fail(
                f"Could not restart {service_name}: {reason}",
                error_code="SERVICE_RESTART_REFUSED",
            )
        if readable:
            readable, after = await self._fw4_handle()
            if readable and self._fw4_refused(before, after):
                # rc answers 0 either way; fw4 kept the rules it was running.
                return AdapterResult.fail(
                    "The firewall (fw4) refused to load its configuration: the "
                    "previous firewall rules are still running",
                    error_code="FIREWALL_NOT_LOADED",
                )
        return AdapterResult.ok(message=f"Restarted {service_name}")

    async def start_service(self, service_name: str) -> AdapterResult:
        if service_name not in _CONTROLLED:
            return AdapterResult.fail(
                f"Service '{service_name}' not in allowed list",
                error_code="SERVICE_NOT_ALLOWED",
            )
        try:
            await self._api.start_service(service_name)
            return AdapterResult.ok(message=f"Started {service_name}")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def stop_service(self, service_name: str) -> AdapterResult:
        if service_name in _CARRIES_FREESDN:
            # Nothing FreeSDN sends could start it again (E1484).
            return AdapterResult.fail(
                f"Stopping {service_name} would end FreeSDN's own connection to the router, and "
                "it could not be started from here again. Nothing was sent: restart it instead, "
                f"or run '/etc/init.d/{service_name} stop' on the router",
                error_code="SERVICE_NOT_ALLOWED",
            )
        if service_name not in _CONTROLLED:
            return AdapterResult.fail(
                f"Service '{service_name}' not in allowed list",
                error_code="SERVICE_NOT_ALLOWED",
            )
        try:
            await self._api.stop_service(service_name)
            return AdapterResult.ok(message=f"Stopped {service_name}")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # System & Monitoring
    # ═══════════════════════════════════════════════════════════════════════

    async def get_system_info(self) -> AdapterResult:
        try:
            board = await self._api.get_board_info()
            info = await self._api.get_system_info()
            release = board.get("release", {})
            memory = info.get("memory", {})
            load = _load_of(info)
            return AdapterResult.ok(
                data={
                    "hostname": board.get("hostname", ""),
                    "model": board.get("model", ""),
                    "board_name": board.get("board_name", ""),
                    "kernel": board.get("kernel", ""),
                    "release_distribution": release.get("distribution", "OpenWrt"),
                    "release_version": release.get("version", ""),
                    "release_revision": release.get("revision", ""),
                    "release_description": release.get("description", ""),
                    "uptime": info.get("uptime", 0),
                    "localtime": info.get("localtime", 0),
                    "load_1m": load[0] if len(load) > 0 else 0,
                    "load_5m": load[1] if len(load) > 1 else 0,
                    "load_15m": load[2] if len(load) > 2 else 0,
                    "memory_total": memory.get("total", 0),
                    "memory_free": memory.get("free", 0),
                    "memory_buffered": memory.get("buffered", 0),
                    "memory_shared": memory.get("shared", 0),
                    "swap_total": memory.get("swap_total", info.get("swap", {}).get("total", 0)),
                    "swap_free": memory.get("swap_free", info.get("swap", {}).get("free", 0)),
                }
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_system_resources(self) -> AdapterResult:
        try:
            info = await self._api.get_system_info()
            memory = info.get("memory", {})
            load = _load_of(info)
            mem_total = memory.get("total", 0)
            mem_free = memory.get("free", 0)
            mem_used = mem_total - mem_free if mem_total else 0
            return AdapterResult.ok(
                data={
                    "cpu_usage": None,  # Not available via ubus
                    "memory_total": mem_total,
                    "memory_used": mem_used,
                    "memory_free": mem_free,
                    "memory_usage_percent": round(mem_used / mem_total * 100, 1)
                    if mem_total
                    else 0,
                    "swap_total": memory.get("swap_total", info.get("swap", {}).get("total", 0)),
                    "swap_used": None,
                    "uptime": info.get("uptime", 0),
                    "load_average": load,
                }
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def reboot_device(self, device_id: str = "") -> AdapterResult:
        try:
            await self._api.reboot()
            return AdapterResult.ok(message="Device rebooting")
        except Exception as exc:
            if answer_lost(exc):
                return AdapterResult.fail(
                    "The router's answer to the reboot was lost, so it may be restarting "
                    f"({exception_text(exc)})",
                    error_code=OUTCOME_UNKNOWN,
                )
            return AdapterResult.fail(exception_text(exc))

    async def halt_device(self, device_id: str = "") -> AdapterResult:
        # OpenWrt's ``system`` ubus object offers reboot but no halt or
        # poweroff (checked on 25.12), and LuCI has no shutdown either.
        return AdapterResult.fail(
            "OpenWrt has no remote shutdown call; reboot it, or power it off by hand",
            error_code="NOT_SUPPORTED",
        )

    async def get_system_log(self, limit: int = 100) -> AdapterResult:
        try:
            raw = await self._api.get_system_log(lines=limit)
            entries = []
            log_data = raw.get("log", raw.get("data", []))
            if isinstance(log_data, str):
                # Parse syslog text lines
                for line in log_data.strip().splitlines()[-limit:]:
                    entries.append(
                        {
                            "timestamp": "",
                            "priority": "",
                            "facility": "",
                            "message": line,
                        }
                    )
            elif isinstance(log_data, list):
                for entry in log_data[-limit:]:
                    if isinstance(entry, dict):
                        facility, severity = _syslog_priority(entry.get("priority"))
                        entries.append(
                            {
                                "timestamp": _log_timestamp(
                                    entry.get("time", entry.get("timestamp", ""))
                                ),
                                "priority": severity,
                                "facility": facility,
                                "message": entry.get("msg", entry.get("message", "")),
                            }
                        )
                    elif isinstance(entry, str):
                        entries.append(
                            {
                                "timestamp": "",
                                "priority": "",
                                "facility": "",
                                "message": entry,
                            }
                        )
            return AdapterResult.ok(data={"logs": entries, "count": len(entries)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_firewall_log(self, limit: int = 100) -> AdapterResult:
        try:
            # Far back: on a router whose other programs write much, the last 500 lines held
            # none of the firewall's while its log had them (E1599).
            result = await self.get_system_log(limit=2000)
            if not result.success:
                return result
            logs = result.data.get("logs", []) if result.data else []
            fw_logs = [entry for entry in logs if live_reads.is_firewall_line(entry)]
            # The log runs from old to new: the newest ``limit`` lines, not the oldest.
            fw_logs = fw_logs[-limit:]
            return AdapterResult.ok(data={"logs": fw_logs, "count": len(fw_logs)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_firmware_info(self) -> AdapterResult:
        try:
            board = await self._api.get_board_info()
            release = board.get("release", {})
            return AdapterResult.ok(
                data={
                    "product_name": board.get("model", ""),
                    "product_version": release.get("version", ""),
                    "product_series": release.get("distribution", "OpenWrt"),
                    "product_revision": release.get("revision", ""),
                    "product_id": board.get("board_name", ""),
                    "description": release.get("description", ""),
                }
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_installed_packages(self) -> AdapterResult:
        try:
            raw = await self._api.get_package_list()
            packages = raw.get("packages", {})
            pkg_list = []
            if isinstance(packages, dict):
                for name, version in packages.items():
                    pkg_list.append({"name": name, "version": version})
            elif isinstance(packages, list):
                for pkg in packages:
                    if isinstance(pkg, dict):
                        pkg_list.append(pkg)
                    else:
                        pkg_list.append({"name": str(pkg), "version": ""})
            return AdapterResult.ok(
                data={"packages": pkg_list, "count": len(pkg_list)},
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_backup_list(self) -> AdapterResult:
        """This adapter cannot enumerate backup history on the gateway."""
        return AdapterResult.fail(
            "OpenWRT backup inventory is not supported", error_code="NOT_SUPPORTED"
        )

    async def download_config(self) -> AdapterResult:
        try:
            data = await self._api.create_backup()
            return AdapterResult.ok(
                data={
                    "backup_data": data,
                    "format": "tar.gz",
                    "scope": "sysupgrade",
                }
            )
        except Exception:
            return AdapterResult.fail("Configuration download failed", error_code="DOWNLOAD_FAILED")

    async def delete_backup(self, filename: str) -> AdapterResult:
        return AdapterResult.fail(
            "OpenWRT does not support backup deletion",
            error_code="NOT_SUPPORTED",
        )

    async def revert_backup(self, filename: str) -> AdapterResult:
        return AdapterResult.fail(
            "OpenWRT does not support backup restore via API",
            error_code="NOT_SUPPORTED",
        )

    async def get_cron_jobs(self) -> AdapterResult:
        try:
            raw = await self._api.uci_get_all("system")
            crons = []
            ids = self._section_ids(raw, "system", "crontab", "crontab")
            for name, section in self._uci_sections(raw, "crontab"):
                crons.append(
                    {
                        "id": ids[name],
                        "command": section.get("command", ""),
                        "schedule": section.get("schedule", ""),
                        "enabled": _uci_bool(section.get("enabled", "1")) == "1",
                    }
                )
            return AdapterResult.ok(data={"cron_jobs": crons, "count": len(crons)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_disk_usage(self) -> AdapterResult:
        """Writable storage first: ``/overlay`` on squashfs images (the root
        there is read-only and always full), else ``/``."""
        try:
            raw = await self._api.get_filesystem_usage()
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))
        filesystems = raw.get("filesystems", [])
        by_mount = {fs["mount"]: fs for fs in filesystems}
        main = by_mount.get("/overlay") or by_mount.get("/")
        if main is None:
            return AdapterResult.ok(data={"filesystems": filesystems, "count": len(filesystems)})
        return AdapterResult.ok(
            data={
                "mount": main["mount"],
                "used_percent": main["used_percent"],
                "total": _human_bytes(main["total"]),
                "total_bytes": main["total"],
                "used_bytes": main["used"],
                "available_bytes": main["available"],
                "filesystems": filesystems,
                "count": len(filesystems),
            }
        )

    async def health_check(self) -> AdapterResult:
        try:
            board = await self._api.get_board_info()
            info = await self._api.get_system_info()
            return AdapterResult.ok(
                data={
                    "status": "healthy",
                    "hostname": board.get("hostname", ""),
                    "uptime": info.get("uptime", 0),
                }
            )
        except Exception as exc:
            return AdapterResult.fail(f"Health check failed: {exception_text(exc)}")

    async def get_gateway_status(self) -> AdapterResult:
        try:
            ifaces = await self._api.get_network_interfaces()
            gateways = []
            for iface in ifaces.get("interface", []):
                name = iface.get("interface", "")
                if name.lower() not in ("wan", "wan6"):
                    continue
                up = iface.get("up", False)
                routes = iface.get("route", [])
                gw_addr = ""
                for r in routes:
                    # IPv4 or IPv6 default route: wan6's is ``::`` (only IPv4 was looked for).
                    if r.get("target") in ("0.0.0.0", "::") and r.get("nexthop"):
                        gw_addr = r["nexthop"]
                        break
                addrs = iface.get("ipv4-address") or iface.get("ipv6-address") or []
                addr = addrs[0].get("address", "") if addrs else ""
                gateways.append(
                    {
                        "name": name,
                        "address": gw_addr or addr,
                        # An up WAN with no address and no gateway carries nothing
                        # (lab wan6 without IPv6 upstream read "online").
                        "status": "online" if up and (gw_addr or addr) else "offline",
                        "interface": iface.get("device", iface.get("l3_device", "")),
                        "default_gateway": bool(gw_addr),
                    }
                )
            return AdapterResult.ok(
                data={"gateways": gateways, "count": len(gateways)},
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # VPN — WireGuard
    # ═══════════════════════════════════════════════════════════════════════

    async def get_vpn_status(self) -> AdapterResult:
        tunnels: dict[str, Any] = {"wireguard": [], "openvpn": []}
        unread: list[str] = []
        try:
            if await self._has("wireguard") is not False:
                raw = await self._api.uci_get_all("network")
                for name, section in self._uci_sections(raw, "interface"):
                    if section.get("proto") == "wireguard":
                        tunnels["wireguard"].append(
                            {
                                "name": name,
                                "private_key": "***",
                                "listen_port": section.get("listen_port", ""),
                                "addresses": section.get("addresses", []),
                            }
                        )
        except Exception as exc:
            unread.append("wireguard")
            logger.debug("WireGuard status failed: %s", exc)

        try:
            if await self._has("openvpn") is not False:
                raw = await self._package_config("openvpn", "openvpn")
                for name, section in self._uci_sections(raw, "openvpn"):
                    tunnels["openvpn"].append(
                        {
                            "name": name,
                            "enabled": _openvpn_on(section),
                            "proto": section.get("proto", ""),
                            "dev": section.get("dev", ""),
                        }
                    )
        except Exception as exc:
            unread.append("openvpn")
            logger.debug("OpenVPN status failed: %s", exc)

        # ``unread``: a part that could not be read is not a part with no tunnels, and
        # the sync keeps the rows it has of it (E268).
        return AdapterResult.ok(data={"tunnels": tunnels, **({"unread": unread} if unread else {})})

    async def get_wireguard_servers(self) -> AdapterResult:
        if await self._has("wireguard") is False:
            return AdapterResult.ok(data={"servers": [], "count": 0})
        try:
            raw = await self._api.uci_get_all("network")
            servers = []
            ids = self._section_ids(raw, "network", "wireguard", "interface")
            for name, section in self._uci_sections(raw, "interface"):
                if section.get("proto") != "wireguard":
                    continue
                addrs = section.get("addresses", [])
                if isinstance(addrs, str):
                    addrs = [addrs]
                servers.append(
                    {
                        "id": ids[name],
                        "uci_name": name,
                        "name": name,
                        "enabled": _uci_bool(section.get("disabled", "0")) == "0",
                        "listen_port": int(section.get("listen_port", 0) or 0),
                        "addresses": addrs,
                        # The public keys, as pfSense's and RouterOS's rows: the brain's
                        # VPN list showed every server without a peer (E1604).
                        "peers": [
                            str(peer.get("public_key", ""))
                            for _, peer in self._uci_sections(raw, f"wireguard_{name}")
                        ],
                        # Derived from the interface's key (UCI keeps only the private
                        # one); it was "***", so the page and the brain import had none.
                        "public_key": _public_key_of(section.get("private_key")),
                    }
                )
            return AdapterResult.ok(data={"servers": servers, "count": len(servers)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_wireguard_peers(self) -> AdapterResult:
        if await self._has("wireguard") is False:
            return AdapterResult.ok(data={"peers": [], "count": 0})
        try:
            raw = await self._api.uci_get_all("network")
            peers = []
            ids = self._section_ids(raw, "network", "wireguard_peer", type_prefix="wireguard_")
            for name, section in self._uci_sections(raw):
                stype = section.get(".type", "")
                if not stype.startswith("wireguard_"):
                    continue
                allowed = section.get("allowed_ips", [])
                if isinstance(allowed, str):
                    allowed = [allowed]
                peers.append(
                    {
                        "id": ids[name],
                        "uci_name": name,
                        "name": section.get("description", name),
                        "enabled": _uci_bool(section.get("disabled", "0")) == "0",
                        "public_key": section.get("public_key", ""),
                        "endpoint_host": section.get("endpoint_host", ""),
                        "endpoint_port": int(section.get("endpoint_port", 0) or 0),
                        "allowed_ips": allowed,
                        "persistent_keepalive": int(section.get("persistent_keepalive", 0) or 0),
                    }
                )
            return AdapterResult.ok(data={"peers": peers, "count": len(peers)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    @_reports_unloaded
    async def create_wireguard_server(
        self,
        server: dict[str, Any],
    ) -> AdapterResult:
        if refused := await self._package_refusal("wireguard", "WireGuard"):
            return refused
        try:
            iface_name = str(server.get("name") or "")
            if not _WG_IFACE.match(iface_name):
                return AdapterResult.fail(
                    "a WireGuard interface name is 1 to 15 letters, digits or _",
                    error_code="INVALID_CONFIG",
                )
            if await self._netifd_lacks("wireguard"):
                return AdapterResult.fail(
                    "OpenWrt's network daemon does not know WireGuard yet: the package was "
                    "installed after it started, so a WireGuard interface would never come "
                    "up. Restart the network service on the router (service network "
                    "restart) or reboot it, then try again. Nothing was changed",
                    error_code="NOT_SUPPORTED",
                )
            raw = await self._api.uci_get_all("network")
            if any(name == iface_name for name, _ in self._uci_sections(raw)):
                return AdapterResult.fail(
                    f"network section {iface_name!r} already exists", error_code="CONFLICT"
                )
            private_key = server.get("private_key")
            public_key = None
            if not private_key:
                # A WireGuard interface needs its private key (LuCI generates one).
                # Made here at apply time: it goes to the router only, never into
                # the staged change, the audit or the reply.
                from app.services.vpn_integration import WireGuardService

                private_key, public_key = WireGuardService.generate_keypair()
            values: dict[str, Any] = {
                "proto": "wireguard",
                "private_key": private_key,
                "listen_port": str(server.get("listen_port") or 51820),
                **_wireguard_switch(server, create=True),
            }
            addrs = _as_list(_pick(server, "tunnel_address", "addresses"))
            if addrs:
                values["addresses"] = addrs
            dns = _as_list(server.get("dns_servers"))
            if dns:
                values["dns"] = dns
            # ``uci set`` on a section that does not exist answers "Not found"
            # (checked on the lab OpenWrt 25.12): this create never worked.
            await self._api.uci_add("network", "interface", name=iface_name, values=values)
            await self._api.uci_commit("network")
            await self._reload("network")
            # A new interface is in no fw4 zone, and fw4 refuses what comes in on an
            # interface of no zone: the lab OpenWrt answered FreeSDN's own tunnel
            # with "port unreachable" (2026-12-09). Which zone it joins decides what
            # its peers reach (lan: the whole LAN), so that is the admin's choice.
            return AdapterResult.ok(
                data={"name": iface_name, "public_key": public_key},
                message=(
                    f"WireGuard interface {iface_name} created. OpenWrt puts a new "
                    "interface in no firewall zone: until it joins one (LuCI: Network, "
                    "Firewall, a zone's covered networks), the router refuses the "
                    "traffic its peers send. Its peers also need the listen port "
                    f"{values['listen_port']}/udp open on the zone they come from"
                ),
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def update_wireguard_server(
        self,
        uuid: str,
        server: dict[str, Any],
    ) -> AdapterResult:
        try:
            if refused := await self._package_refusal("wireguard", "WireGuard"):
                return refused
            values: dict[str, Any] = _wireguard_switch(server, create=False)
            if server.get("listen_port") not in (None, ""):
                values["listen_port"] = str(server["listen_port"])
            addrs = _as_list(_pick(server, "tunnel_address", "addresses"))
            if addrs or _emptied(server, "tunnel_address", "addresses"):
                values["addresses"] = addrs or ""
            dns = _as_list(server.get("dns_servers"))
            if dns or _emptied(server, "dns_servers"):
                values["dns"] = dns or ""
            if server.get("private_key"):
                values["private_key"] = server["private_key"]
            raw = await self._api.uci_get_all("network")
            name = self._wireguard_interface(raw, uuid)
            if name is None:
                return _row_changed("WireGuard interface")
            return await self._uci_update(
                "network", "interface", uuid, values, "network", uci_name=name
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def delete_wireguard_server(self, uuid: str) -> AdapterResult:
        """Delete a WireGuard interface, once it has no peers: a peer is a
        ``wireguard_<interface>`` section, which UCI keeps when the interface goes and
        hands to the next interface of that name (refused like pfSense's tunnel with
        peers).

        The lookup used the generic interface id while the reader names these ids
        "wireguard": every delete answered "not found, nothing to delete" and the
        interface stayed on the router (the lab OpenWrt, 2026-12-09)."""
        try:
            if refused := await self._package_refusal("wireguard", "WireGuard"):
                return refused
            raw = await self._api.uci_get_all("network")
            name = self._wireguard_interface(raw, uuid)
            if name is None:
                return _row_changed("WireGuard interface", deleting=True)
            peers = [
                peer
                for peer, section in self._uci_sections(raw)
                if section.get(".type") == f"wireguard_{name}"
            ]
            if peers:
                return AdapterResult.fail(
                    f"WireGuard interface {name} still has {len(peers)} peer(s): delete "
                    "them first (OpenWrt would keep them for the next interface of that "
                    "name). Nothing was changed",
                    error_code="CONFLICT",
                )
            return await self._uci_delete_section(
                "network", "interface", uuid, "network", uci_name=name, raw=raw
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    def _wireguard_interface(self, raw: dict[str, Any], uuid: str) -> str | None:
        """The WireGuard interface (``proto wireguard``) whose id the WireGuard
        table shows is ``uuid``. Edits and deletes looked across every interface,
        so an id made for ``lan`` would have reached the LAN."""
        ids = self._section_ids(raw, "network", "wireguard", "interface")
        for name, section in self._uci_sections(raw, "interface"):
            if section.get("proto") == "wireguard" and ids.get(name) == uuid:
                return name
        return None

    async def _netifd_lacks(self, proto: str) -> bool:
        """True when OpenWrt's netifd has no handler for ``proto``: it loads them
        when it starts, so a package installed after that (wireguard-tools on the lab
        OpenWrt, 2026-12-09) leaves every new interface of that protocol down with
        NO_DEVICE until the network service restarts. False when the router does not
        answer the question (an ACL without the call): the write goes ahead."""
        try:
            handlers = await self._api.call("network", "get_proto_handlers", {})
        except Exception:  # noqa: BLE001 - cannot tell; never block a write on it
            return False
        return isinstance(handlers, dict) and bool(handlers) and proto not in handlers

    @_reports_unloaded
    async def create_wireguard_peer(
        self,
        peer: dict[str, Any],
    ) -> AdapterResult:
        if refused := await self._package_refusal("wireguard", "WireGuard"):
            return refused
        try:
            values = _peer_values(peer, create=True)
            if not values.get("public_key"):
                return AdapterResult.fail(
                    "a WireGuard peer needs its public key", error_code="INVALID_CONFIG"
                )
            raw = await self._api.uci_get_all("network")
            iface, problem = self._peer_interface(raw, _pick(peer, "server", "interface"))
            if iface is None:
                return AdapterResult.fail(problem, error_code="INVALID_CONFIG")
            if twice := self._peer_twice(raw, iface, values["public_key"]):
                return twice

            result = await self._api.uci_add(
                "network",
                f"wireguard_{iface}",
                values=values,
            )
            await self._api.uci_commit("network")
            await self._reload("network")
            not_running = await self._peers_take_effect(iface)
            if not_running is not None:
                return not_running
            return AdapterResult.ok(data=result, message="WireGuard peer created")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    def _peer_twice(
        self, raw: dict[str, Any], iface: str, key: Any, *, but: str | None = None
    ) -> AdapterResult | None:
        """Refused: a second peer with this public key on one interface. WireGuard knows a
        peer by its key, so the two are one peer to it, with the networks of the last
        (E1605). The same key on another interface is right."""
        for name, section in self._uci_sections(raw, f"wireguard_{iface}"):
            if name != but and str(section.get("public_key", "")).strip() == str(key).strip():
                return AdapterResult.fail(
                    f"{iface} already has a peer with this public key "
                    f"({section.get('description') or name}): WireGuard would take the two for "
                    "one. Change that peer instead. Nothing was changed",
                    error_code="CONFLICT",
                )
        return None

    def _peer_interface(self, raw: dict[str, Any], server: Any) -> tuple[str | None, str]:
        """The WireGuard interface a new peer goes on: the one ``server`` names
        (its id in the WireGuard table or its name), else the only one."""
        ids = self._section_ids(raw, "network", "wireguard", "interface")
        wg = [
            name
            for name, section in self._uci_sections(raw, "interface")
            if section.get("proto") == "wireguard"
        ]
        if server not in (None, ""):
            for name in wg:
                if server in (name, ids.get(name)):
                    return name, ""
            return None, f"no WireGuard interface {server!r} on this router"
        if len(wg) == 1:
            return wg[0], ""
        if not wg:
            return None, "this router has no WireGuard interface"
        return None, "this router has several WireGuard interfaces: choose the server"

    @_reports_unloaded
    async def update_wireguard_peer(
        self,
        uuid: str,
        peer: dict[str, Any],
    ) -> AdapterResult:
        if refused := await self._package_refusal("wireguard", "WireGuard"):
            return refused
        values = _peer_values(peer, create=False)
        if values.get("public_key") == "":
            return AdapterResult.fail(
                "a WireGuard peer needs its public key", error_code="INVALID_CONFIG"
            )
        # Find the matching wireguard_ section type
        try:
            raw = await self._api.uci_get_all("network")
            peer_ids = self._section_ids(raw, "network", "wireguard_peer", type_prefix="wireguard_")
            types = {n: str(s.get(".type", "")) for n, s in self._uci_sections(raw)}
            for name, sid in peer_ids.items():
                if sid == uuid:
                    server = _pick(peer, "server", "interface")
                    if server not in (None, ""):
                        # The interface is the type of the peer's section, which UCI does
                        # not change: an edit to another server said it was made and left
                        # the peer where it was (E537).
                        iface, problem = self._peer_interface(raw, server)
                        now = types[name].removeprefix("wireguard_")
                        if iface is None:
                            return AdapterResult.fail(problem, error_code="INVALID_CONFIG")
                        if iface != now:
                            return AdapterResult.fail(
                                f"OpenWrt cannot move a WireGuard peer from {now} to {iface}: "
                                "nothing was changed. Create the peer on "
                                f"{iface} and delete this one",
                                error_code="NOT_SUPPORTED",
                            )
                    before = dict(self._uci_sections(raw)).get(name, {}).get("public_key")
                    if values.get("public_key") not in (None, before):
                        iface = types[name].removeprefix("wireguard_")
                        if twice := self._peer_twice(raw, iface, values["public_key"], but=name):
                            return twice
                    await self._api.uci_set("network", name, values)
                    await self._api.uci_commit("network")
                    await self._reload("network")
                    not_running = await self._peers_take_effect(
                        types[name].removeprefix("wireguard_")
                    )
                    if not_running is not None:
                        return not_running
                    return AdapterResult.ok(message=f"WireGuard peer {name} updated")
            return _row_changed("WireGuard peer")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    @_reports_unloaded
    async def delete_wireguard_peer(self, uuid: str) -> AdapterResult:
        if refused := await self._package_refusal("wireguard", "WireGuard"):
            return refused
        try:
            raw = await self._api.uci_get_all("network")
            peer_ids = self._section_ids(raw, "network", "wireguard_peer", type_prefix="wireguard_")
            types = {n: str(s.get(".type", "")) for n, s in self._uci_sections(raw)}
            for name, sid in peer_ids.items():
                if sid == uuid:
                    await self._api.uci_delete("network", name)
                    await self._api.uci_commit("network")
                    if await self._still_there("network", raw, dict(self._uci_sections(raw))[name]):
                        return AdapterResult.fail(
                            "The router answered that this WireGuard peer is deleted, and its "
                            "configuration still has it: it stays active. Load the list again "
                            "and look",
                            error_code="UCI_DELETE_FAILED",
                        )
                    await self._reload("network")
                    not_running = await self._peers_take_effect(
                        types[name].removeprefix("wireguard_")
                    )
                    if not_running is not None:
                        return not_running
                    return AdapterResult.ok(message=f"WireGuard peer {name} deleted")
            return _row_changed("WireGuard peer", deleting=True)
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def _peers_take_effect(self, iface: str) -> AdapterResult | None:
        """Set a WireGuard interface up again after a change to its peers; None when
        done. netifd's reload compares an interface's own options, and a peer is a
        section of its own (``wireguard_<iface>``): a peer FreeSDN reported created
        never reached the running interface (the lab OpenWrt, 2026-12-09); only down
        and up, what ``ifup`` does, applies it. The interface's sessions restart
        with it (they come back at the next handshake), as with LuCI's restart."""
        if not _WG_IFACE.match(iface):
            return None  # a section name UCI made; never a call built from it
        by_hand = f"run 'ifup {iface}' on the router, or restart {iface} in LuCI"
        try:
            await self._api.restart_interface(iface)
        except OpenWRTInterfaceDownError as exc:
            return AdapterResult.fail(
                f"The change is saved on the router, but OpenWrt took the WireGuard "
                f"interface {iface} down and did not set it up again ({exception_text(exc)}): "
                f"it is down now, and none of its peers can connect. To set it up, {by_hand}",
                error_code="INTERFACE_DOWN",
            )
        except OpenWRTBatchRefusedError as exc:
            return AdapterResult.fail(
                f"The change is saved on the router, but the WireGuard interface {iface} was "
                "not restarted: it still has its previous peers. This router does not take "
                f"down and up in one request ({exception_text(exc)}), and sent one by one they "
                f"would leave {iface} down if FreeSDN reaches the router through it. To put "
                f"the change into effect, {by_hand}",
                error_code="INTERFACE_NOT_RESTARTED",
            )
        except Exception as exc:  # noqa: BLE001 - the reason is the answer
            if answer_lost(exc):
                return AdapterResult.fail(
                    f"The change is saved on the router and the restart of the WireGuard "
                    f"interface {iface} was sent, but its answer was lost "
                    f"({exception_text(exc)}) and the router did not say how the interface "
                    f"is: it may be down. Check it; to set it up, {by_hand}",
                    error_code=OUTCOME_UNKNOWN,
                )
            return AdapterResult.fail(
                f"The change is saved on the router, but OpenWrt did not restart the "
                f"WireGuard interface {iface} ({exception_text(exc)}): the running "
                "interface still has its previous peers until it restarts",
                error_code="INTERFACE_NOT_RESTARTED",
            )
        return None

    async def get_wireguard_handshakes(self) -> AdapterResult:
        """The running peers' last handshakes, from the router's ``wg``. It answered an empty
        list, so a working tunnel looked like one that never came up (E1604)."""
        if await self._has("wireguard") is False:
            return AdapterResult.ok(data={"handshakes": [], "count": 0})
        try:
            shown = await self._api.get_wireguard_shown()
        except (AdapterAuthenticationError, OpenWRTAPIError) as exc:
            # The login's rpcd ACL does not list the command, or the tools are not there: the
            # tunnel health check then judges nothing by it (E1387).
            return AdapterResult.fail(
                f"OpenWrt did not show its WireGuard handshakes ({exception_text(exc)}): "
                "FreeSDN reads them with /usr/bin/wg, which the login's rpcd ACL file has to "
                "allow, as in FreeSDN's OpenWrt adapter docs",
                error_code="NOT_SUPPORTED",
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))
        names: dict[tuple[str, str], str] = {}
        with contextlib.suppress(Exception):  # without them a row is named by its key
            for _, section in self._uci_sections(await self._api.uci_get_all("network")):
                kind = str(section.get(".type", ""))
                if kind.startswith("wireguard_") and section.get("description"):
                    peer = (kind.removeprefix("wireguard_"), str(section.get("public_key", "")))
                    names[peer] = str(section["description"])
        now = datetime.now(UTC).timestamp()
        return AdapterResult.ok(data=live_reads.handshakes(shown, names, now))

    # ═══════════════════════════════════════════════════════════════════════
    # VPN — OpenVPN
    # ═══════════════════════════════════════════════════════════════════════

    async def get_openvpn_status(self) -> AdapterResult:
        if await self._has("openvpn") is False:
            return AdapterResult.ok(data={"instances": [], "count": 0})
        try:
            raw = await self._package_config("openvpn", "openvpn")
            instances = []
            ids = self._section_ids(raw, "openvpn", "openvpn", "openvpn")
            for name, section in self._uci_sections(raw, "openvpn"):
                instances.append(
                    {
                        "id": ids[name],
                        "uci_name": name,
                        "name": name,
                        "enabled": _openvpn_on(section),
                        "proto": section.get("proto", ""),
                        "dev": section.get("dev", ""),
                        "port": section.get("port", ""),
                        "mode": section.get("mode", ""),
                        **_openvpn_row_fields(section),
                    }
                )
            return AdapterResult.ok(
                data={"instances": instances, "count": len(instances)},
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def create_openvpn_instance(
        self,
        config: dict[str, Any],
    ) -> AdapterResult:
        """Refused: an instance needs its certificates and keys as files on the router
        (OpenWrt has no certificate store FreeSDN could pick one from), and the page's
        body went to UCI as it was, which rpcd refused (INVALID_ARGUMENT on the lab
        OpenWrt, 2026-12-09): the create never worked."""
        if refused := await self._package_refusal("openvpn", "OpenVPN"):
            return refused
        return AdapterResult.fail(
            "OpenWrt keeps an OpenVPN instance's certificates and keys as files on the "
            "router, which FreeSDN does not place: make the instance in LuCI "
            "(luci-app-openvpn) or /etc/config/openvpn. FreeSDN lists it and can switch it "
            "on or off, change its port, protocol and tunnel, and delete it. Nothing was "
            "changed",
            error_code="NOT_SUPPORTED",
        )

    async def update_openvpn_instance(
        self,
        uuid: str,
        config: dict[str, Any],
    ) -> AdapterResult:
        try:
            if refused := await self._package_refusal("openvpn", "OpenVPN"):
                return refused
            raw = await self._api.uci_get_all("openvpn")
            ids = self._section_ids(raw, "openvpn", "openvpn", "openvpn")
            sections = dict(self._uci_sections(raw, "openvpn"))
            name = next((n for n, sid in ids.items() if sid == uuid), None)
            if name is None:
                return _row_changed("OpenVPN instance")
            values, problem = _openvpn_values({**sections[name], ".name": name}, config)
            if problem is not None:
                return AdapterResult.fail(
                    f"{problem}. Nothing was changed", error_code="INVALID_CONFIG"
                )
            if not values:
                return AdapterResult.ok(message=f"OpenVPN instance {name}: nothing to change")
            return await self._uci_update(
                "openvpn", "openvpn", uuid, values, "openvpn", uci_name=name
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def delete_openvpn_instance(self, uuid: str) -> AdapterResult:
        try:
            if refused := await self._package_refusal("openvpn", "OpenVPN"):
                return refused
            return await self._uci_delete_section("openvpn", "openvpn", uuid, "openvpn")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_openvpn_sessions(self) -> AdapterResult:
        # Not easily available via ubus
        return AdapterResult.ok(data={"sessions": [], "count": 0})

    async def kill_openvpn_session(self, session_id: str) -> AdapterResult:
        return AdapterResult.fail(
            "OpenVPN session kill not supported via ubus",
            error_code="NOT_SUPPORTED",
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Aliases / Address Groups (ipset)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_aliases(self) -> AdapterResult:
        try:
            raw = await self._api.uci_get_all("firewall")
            groups = []
            ids = self._section_ids(raw, "firewall", "ipset", "ipset")
            for name, section in self._uci_sections(raw, "ipset"):
                entries = section.get("entry", [])
                if isinstance(entries, str):
                    entries = [entries]
                groups.append(
                    {
                        "id": ids[name],
                        "uci_name": name,
                        "name": section.get("name", name),
                        "match": section.get("match", "src_net"),
                        "family": "ipv6" if "6" in str(section.get("family", "")) else "ipv4",
                        "enabled": _uci_bool(section.get("enabled", "1")) == "1",
                        "entries": entries,
                        "description": section.get("comment", ""),
                    }
                )
            return AdapterResult.ok(data={"aliases": groups, "count": len(groups)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def create_alias(
        self,
        alias: dict[str, Any] | None = None,
        *,
        name: str = "",
        type: str = "",
        members: list[str] | None = None,
        description: str = "",
    ) -> AdapterResult:
        try:
            enabled: Any = True
            if alias is None:
                alias_name = name
                entries = _alias_entries(members)
            else:
                alias_name = alias.get("name", "")
                # The gateway API sends ``content``; the old code read only
                # ``members`` / ``entry`` and created an empty ipset.
                entries = _alias_entries(_pick(alias, "content", "members", "entry"))
                description = alias.get("description") or description
                # It created every set enabled, whatever the page said.
                enabled = alias.get("enabled", True)
                alias_type = alias.get("alias_type") or alias.get("type")
                if alias_type not in (None, "", "host", "network"):
                    return AdapterResult.fail(
                        f"OpenWrt aliases are address sets; type {alias_type!r} is not supported",
                        error_code="INVALID_ALIAS_TYPE",
                    )
            refused = self._alias_refusal(alias_name, entries)
            if refused:
                return refused
            family, _ = _ipset_family(entries)

            raw = await self._api.uci_get_all("firewall")
            same_name = [
                s for _, s in self._uci_sections(raw, "ipset") if s.get("name") == alias_name
            ]
            if (
                len(same_name) == 1
                and same_name[0].get("enabled") != "0"
                and same_addresses(same_name[0].get("entry"), entries)
            ):
                # The set is there, on, with these entries (a retried distribution, or
                # the operator made it): nothing to create, and an undo leaves it.
                return AdapterResult.ok(
                    data={"name": alias_name, "members": entries, "already_existed": True},
                    message=f"ipset '{alias_name}' was already there; nothing changed",
                )
            if same_name:
                # fw4 merges two sets of one name: both aliases would hold
                # each other's members.
                return AdapterResult.fail(
                    f"The router already has an address set named {alias_name!r} with "
                    "other entries, off, or twice; nothing was changed",
                    error_code="ALIAS_EXISTS",
                )

            # No ``storage``: fw3's option, which fw4 warns about on every
            # firewall reload ("not supported by fw4", lab OpenWrt 25.12).
            values: dict[str, Any] = {
                "name": alias_name,
                "family": family,
                "match": "src_net",
                "enabled": _uci_bool(enabled),
            }
            if entries:
                values["entry"] = entries
            if description:
                values["comment"] = description
            if refusal := _breaks_the_firewall("ipset", values):
                return refusal

            taken = writes_taken()
            result = await self._api.uci_add("firewall", "ipset", values=values)
            await self._api.uci_commit("firewall")
            refused = await self._load_firewall("ipset", values, taken=taken)
            if refused:
                return refused
            return AdapterResult.ok(data=result, message=f"ipset '{alias_name}' created")
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def update_alias(
        self,
        uuid: str,
        alias: dict[str, Any],
    ) -> AdapterResult:
        try:
            values: dict[str, Any] = {}
            alias_type = alias.get("alias_type") or alias.get("type")
            if alias_type not in (None, "", "host", "network"):
                return AdapterResult.fail(
                    f"OpenWrt aliases are address sets; type {alias_type!r} is not supported",
                    error_code="INVALID_ALIAS_TYPE",
                )
            refused = self._alias_refusal(alias.get("name"), [])
            if refused:
                return refused
            raw = await self._api.uci_get_all("firewall")
            own = self._find_uci_section(raw, "ipset", uuid)
            current = dict(self._uci_sections(raw, "ipset")).get(own or "", {})
            if "content" in alias or "entries" in alias or "members" in alias:
                entries = _alias_entries(_pick(alias, "content", "entries", "members"))
                refused = self._alias_refusal(None, entries)
                if refused:
                    return refused
                family, _ = _ipset_family(entries)
                was = "ipv6" if "6" in str(current.get("family", "")) else "ipv4"
                if entries and own and family != was:
                    # The live set keeps its type: fw4's reload and restart
                    # then refuse the whole ruleset ("set already exists with
                    # different datatype"), and no firewall change loads until
                    # the router reboots (lab OpenWrt 25.12).
                    return AdapterResult.fail(
                        f"OpenWrt cannot turn an {was} address set into an {family} one "
                        "in place; delete the alias and create it again",
                        error_code="ALIAS_FAMILY_CHANGE",
                    )
                values["entry"] = entries
            if "name" in alias:
                if any(
                    s.get("name") == alias["name"] and n != own
                    for n, s in self._uci_sections(raw, "ipset")
                ):
                    return AdapterResult.fail(
                        f"The router already has an address set named {alias['name']!r}",
                        error_code="ALIAS_EXISTS",
                    )
                values["name"] = alias["name"]
                if own and alias["name"] != current.get("name", own):
                    if refused := self._alias_in_use(raw, own, "renaming it"):
                        return refused
            if "match" in alias:
                values["match"] = alias["match"]
            if "enabled" in alias:
                # ``"1" if value else "0"`` made the string "0" enabled.
                values["enabled"] = _uci_bool(alias["enabled"])
                was_on = _uci_bool(current.get("enabled", "1")) == "1"
                if own and was_on and values["enabled"] == "0":
                    if refused := self._alias_in_use(raw, own, "turning it off"):
                        return refused
            if "description" in alias:
                # None (the page's empty description) went to rpcd as a null.
                values["comment"] = alias["description"] or ""
            return await self._uci_update("firewall", "ipset", uuid, values, "firewall")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    def _alias_in_use(self, raw: dict[str, Any], own: str, change: str) -> AdapterResult | None:
        """The refusal of a ``change`` that takes the address set ``own`` from the rules that
        name it, or None when none does. fw4 leaves a rule naming a set it does not have out
        of the ruleset, with a warning only the router's log holds: a block rule blocked
        nothing from then on, and the change said success (E1486)."""
        sets = dict(self._uci_sections(raw, "ipset"))
        name = str(sets.get(own, {}).get("name", own))
        if any(n != own and s.get("name", n) == name for n, s in sets.items()):
            return None  # another section makes a set of this name
        users = [
            str(section.get("name") or section_name)
            for section_name, section in self._uci_sections(raw)
            if section.get(".type") != "ipset"
            # ``[!]name [direction]``
            and (str(section.get("ipset") or "").lstrip("! ").split() or [""])[0] == name
        ]
        if not users:
            return None
        more = f" and {len(users) - 5} more" if len(users) > 5 else ""
        return AdapterResult.fail(
            f"The address set {name!r} is used by {', '.join(map(repr, users[:5]))}{more} in the "
            f"router's firewall, and {change} would leave OpenWrt without them: it skips a rule "
            "whose set is not there. Nothing was changed: change or delete those rules first",
            error_code="CONFLICT",
        )

    @staticmethod
    def _alias_refusal(name: Any, entries: list[str]) -> AdapterResult | None:
        """Why fw4 would skip this set, or drop some of its entries, as a
        refusal before anything is written; None when it would load it whole."""
        if name is not None and not _FW4_IDENTIFIER.match(str(name)):
            return AdapterResult.fail(
                f"OpenWrt cannot load an address set named {name!r}: a name starts with a "
                "letter, '_' or '.' and holds only letters, digits and '_', '.', '-', '/'",
                error_code="INVALID_ALIAS_NAME",
            )
        _, why = _ipset_family(entries)
        if why:
            return AdapterResult.fail(why, error_code="INVALID_ALIAS_ENTRY")
        return None

    async def delete_alias(
        self,
        uuid: str | None = None,
        *,
        name: str = "",
    ) -> AdapterResult:
        try:
            target_section = None
            # ``uuid`` was declared, accepted, and READ BY NOTHING. Deleting an
            # alias by id therefore fell through to the failure below and told
            # the caller "Either uuid or name required" -- while holding the
            # uuid they had just supplied. Delete-by-id was impossible, and the
            # error blamed the caller for the adapter's own gap.
            #
            # ``update_alias`` directly above resolves the same identifier with
            # ``_find_uci_section``; use it here so the two agree on what an
            # alias id means.
            if uuid:
                raw = await self._api.uci_get_all("firewall")
                target_section = self._find_uci_section(raw, "ipset", uuid)
            if not target_section and name:
                raw = await self._api.uci_get_all("firewall")
                for sec_name, section in self._uci_sections(raw, "ipset"):
                    if section.get("name", sec_name) == name:
                        target_section = sec_name
                        break
            if not target_section:
                if name:
                    # By the name it was given (a distribution's undo): gone is what was
                    # asked for. An id says only that the set is not as it was (E1596).
                    return AdapterResult.ok(
                        data={"name": name, "uuid": uuid, "already_absent": True},
                        message=f"ipset {name!r} not found",
                    )
                if uuid:
                    return _row_changed("alias", deleting=True)
                return AdapterResult.fail("Either uuid or name required")
            if refused := self._alias_in_use(raw, target_section, "deleting it"):
                return refused
            return await self._uci_delete_section(
                "firewall",
                "ipset",
                uuid or name,
                "firewall",
                uci_name=target_section,
                raw=raw,
            )
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Network Tables
    # ═══════════════════════════════════════════════════════════════════════

    async def get_arp_table(self) -> AdapterResult:
        try:
            raw = await self._api.get_arp_table()
            entries = [
                {
                    "ip_address": entry.get("ipaddr", ""),
                    "mac_address": entry.get("macaddr", ""),
                    "hostname": "",
                    "interface": entry.get("device", ""),
                    "state": entry.get("state", ""),
                    "permanent": entry.get("state") == "PERMANENT",
                }
                for entry in raw.get("entries", [])
                if isinstance(entry, dict)
            ]
            return AdapterResult.ok(data={"arp_entries": entries, "count": len(entries)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_ndp_table(self) -> AdapterResult:
        try:
            raw = await self._api.get_ndp_table()
            entries = [
                {
                    "ipv6": entry.get("ipaddr", ""),
                    "mac": entry.get("macaddr", ""),
                    "interface": entry.get("device", ""),
                    "state": entry.get("state", ""),
                }
                for entry in raw.get("entries", [])
                if isinstance(entry, dict)
            ]
            return AdapterResult.ok(data={"ndp_entries": entries, "count": len(entries)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def flush_arp(self) -> AdapterResult:
        return AdapterResult.fail(
            "ARP flush not supported via ubus",
            error_code="NOT_SUPPORTED",
        )

    async def get_bridges(self) -> AdapterResult:
        try:
            raw = await self._api.uci_get_all("network")
            bridges = []
            for name, section in self._uci_sections(raw, "device"):
                if section.get("type") == "bridge":
                    ports = section.get("ports", [])
                    if isinstance(ports, str):
                        ports = [ports]
                    bridges.append(
                        {
                            "name": section.get("name", name),
                            "members": ports,
                            "stp": section.get("stp", "0") == "1",
                        }
                    )
            # Also check interfaces for br- devices
            result = await self.get_interfaces()
            if result.success and result.data:
                for iface in result.data:
                    if isinstance(iface, dict) and iface.get("is_bridge"):
                        already = any(b["name"] == iface.get("device", "") for b in bridges)
                        if not already:
                            bridges.append(
                                {
                                    "name": iface.get("device", ""),
                                    "members": [],
                                    "stp": False,
                                }
                            )
            return AdapterResult.ok(data={"bridges": bridges, "count": len(bridges)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_connections(self) -> AdapterResult:
        try:
            raw = await self._api.get_conntrack_count()
            try:
                listed: Any = await self._api.get_conntrack_list()
            except Exception as exc:  # noqa: BLE001 - a login that may read only their number
                logger.debug("OpenWrt %s: connections not listed: %s", self.host, exc)
                listed = None
            return AdapterResult.ok(
                data={
                    **live_reads.connections(listed, raw.get("count", 0)),
                    "max": raw.get("limit", 0),
                }
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Backup
    # ═══════════════════════════════════════════════════════════════════════

    async def create_backup(self) -> AdapterResult:
        """An archive export does not create a saved backup on the gateway."""
        return AdapterResult.fail(
            "OpenWRT backup creation is not supported; use configuration download to export an archive",
            error_code="NOT_SUPPORTED",
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Diagnostics
    # ═══════════════════════════════════════════════════════════════════════

    def _validate_host(self, host: str) -> str:
        if not is_diagnostic_target(host):
            raise ValueError("Invalid diagnostic target")
        return host

    async def _diagnostic(self, label: str, target: str, run: Any) -> AdapterResult:
        """Run a diagnostic tool on the device through rpcd ``file exec``.

        The tool's exit code is part of the answer (ping exits 1 when nothing
        replies), so a non-zero code is still a successful read.
        """
        try:
            self._validate_host(target)
        except ValueError as exc:
            return AdapterResult.fail(exception_text(exc))
        try:
            out = await run()
        except Exception as exc:
            return AdapterResult.fail(f"{label} failed: {exception_text(exc)}")
        return AdapterResult.ok(
            data={
                "target": target,
                "exit_code": out.get("code"),
                "output": str(out.get("stdout", "")),
                "errors": str(out.get("stderr", "")),
            }
        )

    async def run_ping(self, host: str, count: int = 3) -> AdapterResult:
        return await self._diagnostic("Ping", host, lambda: self._api.run_ping(host, count))

    async def run_traceroute(self, host: str) -> AdapterResult:
        return await self._diagnostic("Traceroute", host, lambda: self._api.run_traceroute(host))

    async def run_dns_lookup(self, hostname: str) -> AdapterResult:
        return await self._diagnostic(
            "DNS lookup", hostname, lambda: self._api.run_nslookup(hostname)
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Dashboard / Summary
    # ═══════════════════════════════════════════════════════════════════════

    async def get_device_summary(self) -> AdapterResult:
        try:
            board = await self._api.get_board_info()
            info = await self._api.get_system_info()
            ifaces_raw = await self._api.get_network_interfaces()
            services = await self._api.get_services()

            iface_list = ifaces_raw.get("interface", [])
            iface_up = sum(1 for i in iface_list if i.get("up"))
            memory = info.get("memory", {})
            if not self._capabilities_checked:
                await self._detect_capabilities()

            return AdapterResult.ok(
                data={
                    "hostname": board.get("hostname", ""),
                    "model": board.get("model", ""),
                    "version": board.get("release", {}).get("version", ""),
                    "uptime": info.get("uptime", 0),
                    "interfaces_total": len(iface_list),
                    "interfaces_up": iface_up,
                    "memory_total": memory.get("total", 0),
                    "memory_free": memory.get("free", 0),
                    "services_total": len(services),
                    "capabilities": self._capabilities,
                }
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # QoS / SQM (capability-gated)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_shaper_pipes(self) -> AdapterResult:
        """SQM queues mapped to OPNsense 'pipes' format."""
        if await self._has("sqm") is False:
            return AdapterResult.ok(data={"pipes": [], "count": 0})
        try:
            raw = await self._package_config("sqm", "sqm")
            pipes = []
            ids = self._section_ids(raw, "sqm", "queue", "queue")
            for name, section in self._uci_sections(raw, "queue"):
                pipes.append(
                    {
                        "id": ids[name],
                        "uci_name": name,
                        "interface": section.get("interface", ""),
                        # sqm-scripts start a queue only with ``enabled 1`` (E276).
                        "enabled": _uci_bool(section.get("enabled", "0")) == "1",
                        "download": int(section.get("download", 0) or 0),
                        "upload": int(section.get("upload", 0) or 0),
                        "qdisc": section.get("qdisc", "fq_codel"),
                        "script": section.get("script", "simple.qos"),
                        "bandwidth": int(section.get("download", 0) or 0),
                        "description": section.get("comment", ""),
                    }
                )
            return AdapterResult.ok(data={"pipes": pipes, "count": len(pipes)})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    @_reports_unloaded
    async def create_shaper_pipe(self, pipe: dict[str, Any]) -> AdapterResult:
        if refused := await self._package_refusal("sqm", "SQM"):
            return refused
        if not str(pipe.get("interface") or "").strip():
            # sqm-scripts shape one interface per queue; without it nothing runs.
            return AdapterResult.fail(
                "SQM on OpenWrt needs the interface to shape", error_code="INVALID_CONFIG"
            )
        try:
            bandwidth = _sqm_kbit(pipe)
            values: dict[str, Any] = {
                "interface": str(pipe["interface"]).strip(),
                "download": str(pipe.get("download", bandwidth)),
                "upload": str(pipe.get("upload", bandwidth)),
                "qdisc": pipe.get("qdisc", "fq_codel"),
                "script": pipe.get("script", "simple.qos"),
                "enabled": "1" if pipe.get("enabled", True) else "0",
            }
            if pipe.get("comment") or pipe.get("description"):
                values["comment"] = pipe.get("comment") or pipe.get("description")

            result = await self._api.uci_add("sqm", "queue", values=values)
            await self._api.uci_commit("sqm")
            await self._reload("sqm")
            return AdapterResult.ok(data=result, message="SQM queue created")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def update_shaper_pipe(
        self,
        uuid: str,
        pipe: dict[str, Any],
    ) -> AdapterResult:
        try:
            if refused := await self._package_refusal("sqm", "SQM"):
                return refused
            values: dict[str, Any] = {}
            if "interface" in pipe:
                if not str(pipe["interface"] or "").strip():
                    return AdapterResult.fail(
                        "SQM on OpenWrt needs the interface to shape",
                        error_code="INVALID_CONFIG",
                    )
                values["interface"] = str(pipe["interface"]).strip()
            if "download" in pipe:
                values["download"] = str(pipe["download"])
            if "upload" in pipe:
                values["upload"] = str(pipe["upload"])
            raw = await self._api.uci_get_all("sqm")
            name = self._find_uci_section(raw, "queue", uuid)
            if name is None:
                return AdapterResult.fail(f"queue with id {uuid} not found", error_code="NOT_FOUND")
            if "bandwidth" in pipe and "download" not in pipe:
                # The page's one bandwidth is the download, and every edit carries it: it
                # was written to the upload too, so renaming a 100/20 Mbit line's queue
                # made its upload 100 (E271). The upload follows only where it was the
                # same.
                queue = dict(self._uci_sections(raw, "queue"))[name]
                values["download"] = _sqm_kbit(pipe)
                if "upload" not in pipe and queue.get("upload") == queue.get("download"):
                    values["upload"] = values["download"]
            for key in ("description", "comment"):
                if key in pipe:
                    values["comment"] = str(pipe[key] or "")
            if "qdisc" in pipe:
                values["qdisc"] = pipe["qdisc"]
            if "script" in pipe:
                values["script"] = pipe["script"]
            if "enabled" in pipe:
                values["enabled"] = "1" if pipe["enabled"] else "0"
            return await self._uci_update("sqm", "queue", uuid, values, "sqm", uci_name=name)
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def delete_shaper_pipe(self, uuid: str) -> AdapterResult:
        try:
            if refused := await self._package_refusal("sqm", "SQM"):
                return refused
            return await self._uci_delete_section("sqm", "queue", uuid, "sqm")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_shaper_queues(self) -> AdapterResult:
        # SQM is per-interface, no separate queue objects
        return AdapterResult.ok(data={"queues": [], "count": 0})

    async def get_shaper_rules(self) -> AdapterResult:
        # SQM doesn't have separate rules
        return AdapterResult.ok(data={"rules": [], "count": 0})

    async def create_shaper_queue(self, queue: dict[str, Any]) -> AdapterResult:
        return AdapterResult.fail("SQM uses per-interface pipes", error_code="NOT_SUPPORTED")

    async def update_shaper_queue(self, uuid: str, queue: dict[str, Any]) -> AdapterResult:
        return AdapterResult.fail("SQM uses per-interface pipes", error_code="NOT_SUPPORTED")

    async def delete_shaper_queue(self, uuid: str) -> AdapterResult:
        return AdapterResult.fail("SQM uses per-interface pipes", error_code="NOT_SUPPORTED")

    async def create_shaper_rule(self, rule: dict[str, Any]) -> AdapterResult:
        return AdapterResult.fail("SQM uses per-interface pipes", error_code="NOT_SUPPORTED")

    async def update_shaper_rule(self, uuid: str, rule: dict[str, Any]) -> AdapterResult:
        return AdapterResult.fail("SQM uses per-interface pipes", error_code="NOT_SUPPORTED")

    async def delete_shaper_rule(self, uuid: str) -> AdapterResult:
        return AdapterResult.fail("SQM uses per-interface pipes", error_code="NOT_SUPPORTED")

    # ═══════════════════════════════════════════════════════════════════════
    # Distribution Engine — VLAN Interface CRUD
    # ═══════════════════════════════════════════════════════════════════════

    async def _resolve_parent_interface(self) -> str | None:
        """Find the LAN bridge or first non-WAN interface device."""
        try:
            result = await self.get_interfaces()
            if not result.success:
                return None
            interfaces = result.data if isinstance(result.data, list) else []
            for iface in interfaces:
                if not isinstance(iface, dict):
                    continue
                if iface.get("is_lan") and iface.get("device"):
                    return iface["device"]
            for iface in interfaces:
                if not isinstance(iface, dict):
                    continue
                if not iface.get("is_wan") and iface.get("device"):
                    return iface["device"]
            return None
        except Exception:
            return None

    @_reports_unloaded
    async def create_vlan_interface(
        self,
        vlan_id: int,
        name: str = "",
        subnet: str = "",
        gateway_ip: str = "",
        description: str = "",
        *,
        parent_if: str | None = None,
        proto: str = "802.1q",
        pcp: int = 0,
    ) -> AdapterResult:
        """
        Create a VLAN interface on OpenWRT.

        Creates both a VLAN device (bridge-vlan or 802.1q) and a
        network interface with static IP configuration.
        """
        staged = False
        zone: str | None = None
        try:
            if not 1 <= vlan_id <= 4094:
                return AdapterResult.fail(
                    f"VLAN tag {vlan_id} out of range 1-4094",
                    error_code="INVALID_VLAN_TAG",
                )

            resolved_parent = parent_if or self.config.get("parent_interface")
            if not resolved_parent:
                resolved_parent = await self._resolve_parent_interface()
            if not resolved_parent:
                return AdapterResult.fail(
                    "Cannot determine parent interface",
                    error_code="NO_PARENT_INTERFACE",
                )

            iface_name = f"vlan{vlan_id}"
            device_name = f"{resolved_parent}.{vlan_id}"
            wanted: dict[str, Any] = {"proto": "static", "device": device_name}

            # Set IP if provided
            if gateway_ip and subnet:
                import ipaddress as _ipaddress

                try:
                    net = _ipaddress.IPv4Network(subnet, strict=False)
                    netmask = str(net.netmask)
                except (ValueError, TypeError):
                    return AdapterResult.fail(
                        f"Invalid subnet CIDR: {subnet}",
                        error_code="INVALID_SUBNET",
                    )
                wanted.update({"ipaddr": gateway_ip, "netmask": netmask})

            # An interface of this name the router already has is not this
            # call's to change: uci set overwrote its protocol and device. The
            # same settings again are no change; other settings are refused.
            raw = await self._api.uci_get_all("network")
            values = raw.get("values", raw) if isinstance(raw, dict) else {}
            existing = values.get(iface_name) if isinstance(values, dict) else None
            if isinstance(existing, dict):
                if all(existing.get(key) == value for key, value in wanted.items()):
                    return AdapterResult.ok(
                        data={
                            "tag": vlan_id,
                            "parent": resolved_parent,
                            "device": device_name,
                            "interface": iface_name,
                            "name": name,
                            "subnet": subnet,
                            "gateway_ip": gateway_ip,
                            "existing": True,
                            "already_existed": True,
                        },
                        message=(
                            f"VLAN {vlan_id} on {resolved_parent} was already there; "
                            "nothing changed"
                        ),
                    )
                return AdapterResult.fail(
                    f"The router already has an interface {iface_name} with other "
                    "settings; nothing was changed",
                    error_code="VLAN_EXISTS",
                )

            # A new named section: ``uci set`` changes only a section that
            # exists, so a fresh interface is added with its name.
            staged = True
            await self._api.uci_add("network", "interface", name=iface_name, values=wanted)
            zone = await self._stage_vlan_zone(iface_name)
            await self._api.uci_commit("network")
            if zone:
                await self._api.uci_commit("firewall")
            await self._reload("network")
            if zone:
                refused = await self._restart_firewall()
                if refused:
                    return refused

            return AdapterResult.ok(
                data={
                    "tag": vlan_id,
                    "parent": resolved_parent,
                    "device": device_name,
                    "interface": iface_name,
                    "name": name,
                    "subnet": subnet,
                    "gateway_ip": gateway_ip,
                    "firewall_zone": zone,
                },
                message=f"Created VLAN {vlan_id} on {resolved_parent}",
            )
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            # Revert only what this call staged: a failed read staged nothing,
            # and a revert drops the session's other pending network edits.
            for config, mine in (("network", staged), ("firewall", zone)):
                if mine:
                    with contextlib.suppress(Exception):
                        await self._api.uci_revert(config)
            return AdapterResult.fail(exception_text(exc))

    async def _stage_vlan_zone(self, iface: str) -> str | None:
        """Stage a firewall zone of its own for a new VLAN interface: its name,
        or None when a zone already lists the interface or has its name.

        fw4 lets traffic from an interface in only through the zone that lists
        it; from one in no zone every packet met ``jump handle_reject`` at the
        end of the input chain, so the VLAN's DHCP scope never answered (lab
        OpenWrt 25.12). The zone refuses input and forwarding, as OPNsense and
        pfSense do on a new interface; the DHCP scope lets DHCP in
        (``_stage_dhcp_rule``). The section is named ``fsdn_<iface>``, so the
        VLAN's delete removes only the zone it made."""
        raw = await self._api.uci_get_all("firewall")
        for _, zone in self._uci_sections(raw, "zone"):
            if zone.get("name") == iface or iface in _zone_networks(zone.get("network")):
                return None
        await self._api.uci_add(
            "firewall",
            "zone",
            name=f"fsdn_{iface}",
            values={
                "name": iface,
                "network": [iface],
                "input": "REJECT",
                "output": "ACCEPT",
                "forward": "REJECT",
            },
        )
        return iface

    async def _stage_dhcp_rule(self, iface: str) -> bool:
        """Stage a rule letting DHCP in from ``iface``'s zone (section
        ``fsdn_dhcp_<iface>``) when that zone refuses input; True when staged.

        dnsmasq answers on a UDP socket, which fw4's input chain filters: in a
        zone that refuses input its scope never answered."""
        raw = await self._api.uci_get_all("firewall")
        sections = self._uci_sections(raw)
        if any(name == f"fsdn_dhcp_{iface}" for name, _ in sections):
            return False
        defaults = next((s for _, s in sections if s.get(".type") == "defaults"), {})
        for _, zone in sections:
            if zone.get(".type") != "zone" or iface not in _zone_networks(zone.get("network")):
                continue
            policy = zone.get("input") or defaults.get("input") or "REJECT"
            if str(policy).upper() == "ACCEPT" or not zone.get("name"):
                return False
            await self._api.uci_add(
                "firewall",
                "rule",
                name=f"fsdn_dhcp_{iface}",
                values={
                    "name": f"FreeSDN: allow DHCP on {iface}",
                    "src": zone["name"],
                    "proto": "udp",
                    "dest_port": "67",
                    "family": "ipv4",
                    "target": "ACCEPT",
                },
            )
            return True
        return False

    async def _dhcp_rule_not_loaded(self, iface: str) -> bool:
        """Whether the rule letting DHCP in from ``iface``'s zone is saved on the router
        and missing from the ruleset fw4 runs. A repair whose firewall restart the router
        refused leaves it so; the next attempt found the rule saved and said nothing
        changed while DHCP stayed blocked (gate 10 piece 1 follow-up). A rule turned
        off by hand is not this write's to load, and an unreadable ruleset (or a rule
        without its name) claims nothing, as :meth:`_restart_firewall` does."""
        raw = await self._api.uci_get_all("firewall")
        rule = dict(self._uci_sections(raw)).get(f"fsdn_dhcp_{iface}")
        if rule is None or _uci_bool(rule.get("enabled", "1")) == "0":
            return False
        name = rule.get("name")
        if not isinstance(name, str) or not name:
            return False
        try:
            return not await self._api.fw4_rule_loaded(name)
        except Exception:  # noqa: BLE001 - no ``nft`` grant, or not nft's answer
            return False

    async def _load_dhcp_rule(self, iface: str) -> AdapterResult | None:
        """Restart fw4 for the rule letting DHCP in from ``iface``'s zone: a failure
        when the router refused the restart, or loaded its configuration without the
        rule (fw4 skips a rule it cannot place), else None. A restart that loaded
        counted as the rule loaded, and each later create or repair restarted fw4
        again for the same missing rule, saying it was restored (12-19 review)."""
        refused = await self._restart_firewall(required=True)
        if refused:
            return refused
        # The restart's own read of the ruleset holds the rule under its usual name;
        # a rule renamed by hand, or an unread ruleset, is read again.
        seen = getattr(self._api, "last_fw4_rule_comments", None)
        if isinstance(seen, frozenset) and f"!fw4: FreeSDN: allow DHCP on {iface}" in seen:
            return None
        if await self._dhcp_rule_not_loaded(iface):
            return AdapterResult.fail(
                f"The rule letting DHCP in on {iface} is saved on the router, but its "
                "firewall (fw4) loaded its configuration without it, so the zone still "
                "refuses DHCP",
                error_code="FIREWALL_NOT_LOADED",
            )
        return None

    async def _delete_sections(self, config: str, *sections: str) -> bool:
        """Delete named sections, already gone counting as done; True when one was."""
        removed = False
        for section in sections:
            try:
                await self._api.uci_delete(config, section)
                removed = True
            except OpenWRTAPIError as exc:
                # Only ubus's NOT_FOUND status: METHOD_NOT_FOUND says nothing of the section.
                if exc.code != 4 or isinstance(exc, OpenWRTUnsettledWriteError):
                    raise
        return removed

    async def vlan_removal_problem(self, vlan_id: int | None = None, **_: Any) -> str | None:
        """Why the interface a distribution made for ``vlan_id`` has to stay, else None: a DHCP
        section somebody made hands out addresses on it, and serves nobody without it. The undo
        asks before its first write, and again right before it deletes the interface."""
        interface = f"vlan{vlan_id}"
        sections, _target, ours = await self._dhcp_sections_of(interface)
        theirs = sorted(n for n, s in sections.items() if n != ours and dhcp_scopes.answers(s))
        if not theirs or not await self._has_interface(interface):
            return None
        return (
            f"the router's own DHCP section for {interface} ({', '.join(theirs)}) hands out "
            "addresses there. Remove it on the router, then retry this removal"
        )

    async def _has_interface(self, name: str) -> bool:
        network = await self._api.uci_get_all("network")
        return name in dict(self._uci_sections(network, "interface"))

    @_reports_unloaded
    async def delete_vlan_interface(
        self,
        vlan_id: int | None = None,
        *,
        uuid: str | None = None,
    ) -> AdapterResult:
        try:
            if vlan_id is None:
                return AdapterResult.fail("vlan_id is required")

            iface_name = f"vlan{vlan_id}"

            # The zone and DHCP rule the VLAN's create and scope made go with it.
            network = await self._delete_sections("network", iface_name)
            firewall = await self._delete_sections(
                "firewall", f"fsdn_dhcp_{iface_name}", f"fsdn_{iface_name}"
            )
            if not network and not firewall:
                # ``vlan<id>`` is the name FreeSDN gives, so its VLAN is gone. The router may
                # have the tag on an interface of another name, which is not FreeSDN's to
                # delete: said, not passed over as "nothing" (E1596).
                raw = await self._api.uci_get_all("network")
                others = dhcp_scopes.interfaces_on_vlan(
                    vlan_id, self._uci_sections(raw, "interface"), self._uci_sections(raw, "device")
                )
                left = (
                    f"the router's own interface {', '.join(others)} on VLAN {vlan_id} was left"
                    if others
                    else ""
                )
                return AdapterResult.ok(
                    data={
                        "vlan_id": vlan_id,
                        "already_absent": True,
                        **({"left_in_place": left, "not_its_own": True} if left else {}),
                    },
                    message=f"FreeSDN's VLAN {vlan_id} is not on the router"
                    + (f"; {left}" if left else ", nothing to delete"),
                )
            if network:
                await self._api.uci_commit("network")
            if firewall:
                await self._api.uci_commit("firewall")
            if network:
                await self._reload("network")
            if firewall:
                refused = await self._restart_firewall()
                if refused:
                    return refused

            return AdapterResult.ok(
                data={"vlan_id": vlan_id, "interface": iface_name},
                message=f"Deleted VLAN {vlan_id}",
            )
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Distribution Engine — DHCP Scope CRUD
    # ═══════════════════════════════════════════════════════════════════════

    @_reports_unloaded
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
        own_subnet: str | None = None,
    ) -> AdapterResult:
        """
        Create a DHCP scope on OpenWRT via dnsmasq UCI config.

        OpenWRT dnsmasq uses ``start`` (offset) and ``limit`` (count)
        rather than explicit start/end IPs.  We calculate the offset
        from the subnet.

        ``dns_servers``, ``domain_name`` and ``lease_time`` are each judged by itself. None:
        nobody set it, and a scope that is there keeps what it has. A new one is sent no
        DNS servers and no domain (clients get the router's own answer), and a lease of a
        day. An empty list or name clears it. A lease time has no empty value: a day clears
        it. ``cleared`` in the answer names those of the three that were to be cleared and
        that the scope does not have now.

        ``own_range`` ("first-last", "-" for the usual one): what FreeSDN set last in its own
        section, which gets the range asked for now as long as it still has that one, as this
        version or an older one counted it (E1495). ``own_subnet``: the subnet it was in, when
        that was another one than ``subnet``.
        """
        try:
            # Calculate start offset and limit from IP range
            start_offset, limit = self._ip_range_to_offset(
                range_start,
                range_end,
                subnet,
            )

            problem = dhcp_scopes.bad_answers(dns_servers, domain_name)
            if problem:
                return AdapterResult.fail(
                    f"{problem}; nothing was changed", error_code="INVALID_CONFIG"
                )

            section_name = interface.replace("vlan", "dhcp_vlan")

            # A DHCP section the router already has for this interface (FreeSDN's
            # name or another) is not this call's to add beside: dnsmasq would get
            # two. The same range on a serving section for this interface changes
            # nothing; anything else, a section with DHCP off (`ignore 1` or `dhcpv4
            # disabled`, as the scope reader counts it off) included, is refused. A
            # section under FreeSDN's name that serves another interface is not this
            # one's scope: it was taken for it when its offsets matched, and success was
            # reported with no DHCP on the VLAN.
            raw = await self._api.uci_get_all("dhcp")
            named = [
                (name, section)
                for name, section in self._uci_sections(raw, "dhcp")
                if name == section_name or section.get("interface") == interface
            ]
            present = [section for _, section in named]
            wanted = (str(start_offset), str(limit))
            if present:
                only = present[0] if len(present) == 1 else None
                has = (str(present[0].get("start")), str(present[0].get("limit")))
                first, _, last = (own_range or "").partition("-")
                net = own_subnet or subnet
                counts = [
                    tuple(map(str, self._ip_range_to_offset(first, last, net, up_to_beta_7=older)))
                    for older in (False, True)
                ]
                moved = (
                    own_range is not None
                    and named[0][0] == section_name
                    and has != wanted
                    and has in counts
                )
                if (
                    only is not None
                    and only.get("interface") == interface
                    and dhcp_scopes.serves(only)
                    and (has == wanted or moved)
                ):
                    # The scope is there; the rule letting DHCP in from a zone that
                    # refuses input may not be (removed by hand, or the zone changed
                    # since): without it dnsmasq never answers, and success was reported
                    # with no DHCP on the VLAN (G10-21).
                    # What the scope tells its clients besides an address: a changed DNS
                    # server, domain or lease time was answered "already hands out"
                    # and kept the old one (E527). FreeSDN's own section is brought to
                    # what was asked; someone else's is left, and the step says so.
                    options = dhcp_scopes.with_answers(only, dns_servers, domain_name)
                    asked = {**only, "dhcp_option": options}
                    if lease_time:
                        asked["leasetime"] = dhcp_scopes.lease_text(lease_time)
                    before, after = dhcp_scopes.answers_of(only), dhcp_scopes.answers_of(asked)
                    if moved:
                        # A range edited in FreeSDN was refused by its own scope (E1603).
                        asked["start"], asked["limit"] = wanted
                        before["range"] = f"{first}-{last}" if first else "the usual one"
                        if has != counts[0]:  # an older version's: it ends a little later
                            offsets = (int(counts[0][0]), int(counts[0][1]))
                            before["range"] = str(dhcp_scopes.other_range(only, net, offsets))
                        after["range"] = (
                            f"{range_start}-{range_end}" if range_start else "the usual one"
                        )
                        if after["range"] == before["range"]:
                            # Kept, in a subnet that begins elsewhere now: what is there is
                            # an offset, so other addresses of the new subnet go out.
                            offsets = (start_offset, limit)
                            before["range"] = str(dhcp_scopes.other_range(only, subnet, offsets))
                    differs = [part for part in after if after[part] != before[part]]
                    ours = named[0][0] == section_name
                    if differs and ours:
                        parts = ("start", "limit") if moved else ()
                        await self._api.uci_set(
                            "dhcp",
                            section_name,
                            {
                                k: asked[k]
                                for k in (*parts, "dhcp_option", "leasetime")
                                if k in asked
                            },
                        )
                        await self._api.uci_commit("dhcp")
                        await self._reload("dnsmasq")
                    rule = await self._stage_dhcp_rule(interface)
                    if rule:
                        await self._api.uci_commit("firewall")
                    elif await self._dhcp_rule_not_loaded(interface):
                        # Saved by an earlier repair whose restart was refused: the
                        # rule is there and DHCP is still blocked. Loading it is the
                        # repair (gate 10 piece 1 follow-up).
                        rule = True
                    if rule:
                        # The rule is the whole repair: a restart the router refused
                        # leaves DHCP blocked, which success would hide.
                        refused = await self._load_dhcp_rule(interface)
                        if refused:
                            return refused
                    said = ["the firewall rule letting DHCP in was restored"] if rule else []
                    note = ""
                    if differs and ours:
                        note = "the scope was there before and was updated: " + ", ".join(
                            f"{p} now {after[p]} (before: {before[p]})" for p in differs
                        )
                    elif differs:
                        note = (
                            f"the router's own DHCP section for {interface} was left as it is: "
                            + ", ".join(f"{p} {before[p]} (asked for: {after[p]})" for p in differs)
                        )
                    if note:
                        said.append(note)
                    return AdapterResult.ok(
                        data={
                            "interface": interface,
                            "range_start": range_start,
                            "range_end": range_end,
                            "backend": "dnsmasq",
                            # The scope was there before this call, whatever was set in
                            # it: undoing the step must not delete it. What differed is
                            # said in the step's reason, which is read from
                            # ``left_in_place`` (E527).
                            "already_existed": True,
                            **dhcp_scopes.cleared(
                                asked if ours else only, dns_servers, domain_name, lease_time
                            ),
                            **({"left_in_place": note} if note else {}),
                        },
                        message=f"DHCP on {interface} already hands out {range_start}-"
                        f"{range_end}; " + ("; ".join(said) or "nothing changed"),
                    )
                return AdapterResult.fail(
                    f"The router already has a DHCP section for {interface} with other "
                    "settings; nothing was changed",
                    error_code="DHCP_EXISTS",
                )

            values: dict[str, Any] = {
                "interface": interface,
                "start": str(start_offset),
                "limit": str(limit),
                "leasetime": dhcp_scopes.lease_text(lease_time or dhcp_scopes.NEW_SCOPE_LEASE),
            }
            # Left out of the section and the step said done (E527).
            if options := dhcp_scopes.with_answers({}, dns_servers, domain_name):
                values["dhcp_option"] = options

            await self._api.uci_add("dhcp", "dhcp", name=section_name, values=values)
            rule = await self._stage_dhcp_rule(interface)
            await self._api.uci_commit("dhcp")
            if rule:
                await self._api.uci_commit("firewall")
            elif await self._dhcp_rule_not_loaded(interface):
                # The rule an earlier attempt saved and the router never loaded: the
                # new scope needs it running all the same (gate 10 piece 1 follow-up).
                rule = True
            await self._reload("dnsmasq")
            if rule:
                # Without the rule loaded, the zone refuses DHCP: a restart the router
                # refused is no success.
                refused = await self._load_dhcp_rule(interface)
                if refused:
                    return refused

            return AdapterResult.ok(
                data={
                    "interface": interface,
                    "range_start": range_start,
                    "range_end": range_end,
                    "subnet": subnet,
                    "backend": "dnsmasq",
                    **dhcp_scopes.cleared(values, dns_servers, domain_name, lease_time),
                },
                message=f"Created DHCP scope on {interface}",
            )
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            for config in ("dhcp", "firewall"):
                with contextlib.suppress(Exception):
                    await self._api.uci_revert(config)
            return AdapterResult.fail(exception_text(exc))

    async def _dhcp_sections_of(self, interface: str) -> tuple[dict[str, Any], str | None, str]:
        """The DHCP sections of an interface, the one a removal takes (FreeSDN's own, else
        the first) and the name FreeSDN gives its own."""
        raw = await self._api.uci_get_all("dhcp")
        sections = {
            name: section
            for name, section in self._uci_sections(raw, "dhcp")
            if section.get("interface") == interface
        }
        ours = interface.replace("vlan", "dhcp_vlan")
        return sections, ours if ours in sections else next(iter(sections), None), ours

    @_reports_unloaded
    async def delete_dhcp_scope(
        self, interface: str, *, range: str | None = None, subnet: str | None = None
    ) -> AdapterResult:
        """Delete FreeSDN's DHCP scope on ``interface``. A distribution's undo names the
        range its create set (``range``, "first-last", in ``subnet``; "-" for the usual one;
        several, each with its subnet or all in one, are joined by " or "):
        the scope goes only while it still hands out that one, as on pfSense. One changed by
        hand on the router was deleted and nothing said (E1608). It takes no section but
        FreeSDN's own, the only one a create makes: one made by hand has the usual range too.
        """
        try:
            # FreeSDN's own section for this interface, or the only one there is. Of two,
            # the first was deleted, whoever's it was, and the other kept serving while
            # the step said the scope was gone.
            sections, target, ours = await self._dhcp_sections_of(interface)
            if range and target != ours:
                target = None
            others = [name for name in sections if name != target]
            if others and target not in (None, ours):
                return AdapterResult.fail(
                    f"The router has {len(sections)} DHCP sections for {interface} and none is "
                    "FreeSDN's; nothing was changed",
                    error_code="DHCP_NOT_OURS",
                )
            serving = sorted(name for name in others if dhcp_scopes.answers(sections[name]))
            if range and serving and not await self._has_interface(interface):
                serving = []  # they serve nobody without it
            left = ""
            note: dict[str, Any] = {}
            rule_name = f"fsdn_dhcp_{interface}"
            if serving:
                left = (
                    f"the router's own DHCP section for {interface} ({', '.join(serving)}) was "
                    "left and still hands out addresses"
                )
                # That section needs the rule that lets DHCP in, whoever made it.
                rules = self._uci_sections(await self._api.uci_get_all("firewall"), "rule")
                if rule_name in dict(rules):
                    left += "; FreeSDN's firewall rule that lets DHCP in stays for it"
                    note = {"left_in_place": left}
                else:
                    note = {"left_in_place": left, "not_its_own": True}

            if left and target is None:
                return AdapterResult.ok(
                    data={"interface": interface, "already_absent": True, **note},
                    message=f"FreeSDN's DHCP scope for {interface} is not on the router; {left}",
                )

            if range and target and dhcp_scopes.answers(sections[target]):
                ranges = dhcp_scope_notes.ranges_set(range)
                nets = dhcp_scope_notes.ranges_set(subnet or "")
                if len(nets) != len(ranges):
                    nets = nets[:1] * len(ranges)
                now: str | None = "addresses to its static hosts only"
                sets = list(zip(ranges, nets, strict=True))
                if not dhcp_scopes.serves(sections[target]):
                    sets = []
                for (one, of), older in product(sets, (False, True)):
                    first, _, last = one.partition("-")
                    net = of if "/" in of else f"{first}/24"
                    asked = self._ip_range_to_offset(first, last, net, up_to_beta_7=older)
                    now = dhcp_scopes.other_range(sections[target], net, asked)
                    if now is None:
                        break
                if now is not None:
                    made = " or ".join(
                        one if one != "-" else "the router's usual range"
                        for one in dict.fromkeys(ranges)
                    )
                    return AdapterResult.fail(
                        f"DHCP on {interface} hands out {now}, not {made} which this change "
                        "set; nothing was changed",
                        error_code="CONFLICT",
                    )

            if not left and await self._delete_sections("firewall", rule_name):
                await self._api.uci_commit("firewall")
                refused = await self._restart_firewall()
                if refused:
                    return refused
            if not target:
                return AdapterResult.ok(
                    data={"interface": interface, "already_absent": True},
                    message=f"No DHCP scope found for {interface}",
                )

            await self._api.uci_delete("dhcp", target)
            await self._api.uci_commit("dhcp")
            await self._reload("dnsmasq")

            return AdapterResult.ok(
                data={"interface": interface, **note},
                message=f"Deleted DHCP scope for {interface}" + (f"; {left}" if left else ""),
            )
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Distribution Engine — Limb VLAN + DHCP Suppression
    # ═══════════════════════════════════════════════════════════════════════

    async def create_vlan(
        self,
        vlan_id: int,
        name: str = "",
        **kwargs: Any,
    ) -> AdapterResult:
        return await self.create_vlan_interface(
            vlan_id=vlan_id,
            name=name,
            description=f"[FreeSdn:limb] {name}" if name else "",
        )

    async def delete_vlan(self, vlan_id: int) -> AdapterResult:
        return await self.delete_vlan_interface(vlan_id=vlan_id)

    async def suppress_dhcp(self, vlan_id: int) -> AdapterResult:
        try:
            interface = f"vlan{vlan_id}"
            # The VLAN may be served by an interface FreeSDN did not make (``iot`` on
            # br-lan.30): only ``vlan<id>`` was looked for, so that router kept handing
            # out addresses and the step said DHCP was off (E263). It is not FreeSDN's
            # to change: the step stops and says whose it is.
            found = await self.get_dhcp_scopes()
            if not found.success:
                return AdapterResult.fail(
                    f"Failed to suppress DHCP on VLAN {vlan_id}: {found.error}. Nothing was changed"
                )
            others = sorted(
                {
                    str(scope["interface"])
                    for scope in found.data["scopes"]
                    if scope["answers"]
                    and interface in scope["names"]
                    and scope["interface"] != interface
                }
            )
            if others:
                return AdapterResult.fail(
                    f"VLAN {vlan_id} gets its addresses from this router's interface "
                    f"{', '.join(others)}, which FreeSDN did not create: turn its DHCP "
                    "server off on the router, then try again. Nothing was changed",
                    error_code="DHCP_NOT_OURS",
                )
            sections, target, ours = await self._dhcp_sections_of(interface)
            serving = sorted(name for name in sections if dhcp_scopes.answers(sections[name]))
            if serving and serving != [target]:
                # Removing one section would leave another that hands out addresses.
                return AdapterResult.fail(
                    f"More than FreeSDN's own DHCP section serves {interface} "
                    f"({', '.join(serving)}): turn the router's own off on the router, then "
                    "try again. Nothing was changed",
                    error_code="DHCP_NOT_OURS",
                )
            if not serving and len(sections) > 1 and target != ours:
                return AdapterResult.ok(
                    data={"interface": interface, "already_absent": True},
                    message=f"DHCP on {interface} is already off",
                )
            return await self.delete_dhcp_scope(interface)
        except Exception as exc:
            return AdapterResult.fail(
                f"Failed to suppress DHCP on VLAN {vlan_id}: {exception_text(exc)}"
            )

    # ═══════════════════════════════════════════════════════════════════════
    # Utility methods
    # ═══════════════════════════════════════════════════════════════════════

    @staticmethod
    def _prefix_to_netmask(prefix: int) -> str:
        """Convert CIDR prefix length to dotted-decimal netmask."""
        bits = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
        return f"{(bits >> 24) & 0xFF}.{(bits >> 16) & 0xFF}.{(bits >> 8) & 0xFF}.{bits & 0xFF}"

    @staticmethod
    def _ip_range_to_offset(
        start: str,
        end: str,
        subnet: str,
        *,
        up_to_beta_7: bool = False,
    ) -> tuple[int, int]:
        """Convert IP range to dnsmasq offset + limit.

        Returns ``(start_offset, limit)`` where ``start_offset``
        is the offset from the network address: 2 at the least, which leaves the
        first address to the router. The end stays the one asked for: the count was
        not lowered with it, and a range from .1 to .50 handed out .51 (E1495).
        ``up_to_beta_7``: as 27.01.0-beta.7 and older set it, for a scope they made.
        """
        import ipaddress

        try:
            start_ip = ipaddress.IPv4Address(start)
            end_ip = ipaddress.IPv4Address(end)

            if subnet and "/" in subnet:
                net = ipaddress.IPv4Network(subnet, strict=False)
                net_addr = int(net.network_address)
            else:
                # Guess /24 network from start IP
                net_addr = int(start_ip) & 0xFFFFFF00

            offset = max(int(start_ip) - net_addr, 2)
            first = int(start_ip) if up_to_beta_7 else net_addr + offset
            limit = int(end_ip) - first + 1
            return offset, max(limit, 1)
        except Exception:
            return 100, 150  # sensible defaults
