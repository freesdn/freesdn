# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - MikroTik Adapter
================================

BaseAdapter implementation for MikroTik RouterOS devices.
Uses the REST API introduced in RouterOS 7.1+.
"""

import asyncio
import contextlib
import ipaddress
import logging
import re
import time
from collections.abc import Awaitable, Callable, Collection
from dataclasses import dataclass, field
from typing import Any, ClassVar

from app.adapters import dhcp_scope_notes
from app.adapters.apply_context import undoing_own_writes, write_refused
from app.adapters.base import (
    OUTCOME_UNKNOWN,
    AdapterManifest,
    AdapterPartsResult,
    AdapterResult,
    BaseAdapter,
    DeviceTypeCapabilities,
    DiscoveredDevice,
    already_existed,
    answer_lost,
    same_addresses,
)
from app.adapters.capabilities import Capability
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterError,
    AdapterOutcomeUnknownError,
    AdapterPartlyDoneError,
    AdapterReadOnlyError,
    connection_test_code,
)
from app.adapters.mikrotik import dhcp_scopes, ipsec, openvpn, wireguard
from app.adapters.mikrotik.client import MikroTikAPIError, MikroTikClient, PPPServiceMismatch
from app.adapters.mikrotik.own_service import is_own_service
from app.adapters.vlan_tag import vlan_tag
from app.adapters.wireguard_link import (
    SWITCHED_ON,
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


# ────────────────────────────────────────────────────────────────────
# Module-level helpers
# ────────────────────────────────────────────────────────────────────
#
# IMPORTANT: do NOT add module-level mutable caches (dicts/sets keyed
# by org/user/host) without bounded eviction. RouterOS deployments
# can hold thousands of devices across hundreds of organizations and
# an unbounded cache here would leak indefinitely. Use ``functools.lru_cache``
# with maxsize OR an explicit TTL+size policy in ``app.core.cache``
# if a future patch needs caching at this layer.


#: The words RouterOS writes a boolean field as.
_MT_BOOL_WORDS = frozenset({"true", "false", "yes", "no"})


def _mt_bool(value: Any) -> bool:
    """Normalise a RouterOS boolean-shaped field to a Python bool.

    Why this exists: RouterOS 7.0/7.1 returns booleans as actual
    Python ``True``/``False`` after JSON parse, but 7.2+ returns the
    string ``"true"``/``"false"``. A simple ``v == "true"`` check
    silently breaks on the older firmware (and on 7.2+ if RouterOS
    ever switches back). This helper accepts both shapes plus the
    historical ``"yes"``/``"no"`` and ``1``/``0`` variants emitted
    by a few RouterOS subsystems.

    Returns False for None/missing/unrecognised values — the
    safe-default for "is this interface running?" / "is this rule
    disabled?" checks where the caller wants a positive signal.
    """
    if value is True:
        return True
    if value is False or value is None:
        return False
    if isinstance(value, str):
        return value.strip().lower() in ("true", "yes", "1", "on")
    if isinstance(value, (int, float)):
        return value != 0
    return False


# Parse a RouterOS bridge ``vlan-ids`` field shape (e.g. ``"10"``,
# ``"10,20,30"``, ``"10-15"``, ``"10,20-25,40"``) and test whether a
# given VID falls inside it. The wire grammar matches the create-side
# regex at ``client._BRIDGE_VLAN_IDS_RE``.
_VID_TOKEN_RE = re.compile(r"^\s*(\d+)(?:\s*-\s*(\d+))?\s*$")

# A RouterOS item id (``*8D``); anything else answers 400 "no such command prefix".
_PPP_SESSION_ID = re.compile(r"\*[0-9A-Fa-f]{1,8}")


def _vid_in_set(vid: int, spec: str) -> bool:
    """Return True iff ``vid`` is contained in the RouterOS bridge
    VLAN-ids spec ``spec``.

    Accepts the same comma-list-with-ranges grammar as the create
    side. Whitespace inside tokens is tolerated; bad tokens are
    silently skipped (caller should validate input upstream).
    """
    if not isinstance(spec, str) or not spec.strip():
        return False
    try:
        vid_int = int(vid)
    except (TypeError, ValueError):
        return False
    for token in spec.split(","):
        match = _VID_TOKEN_RE.match(token)
        if not match:
            continue
        low = int(match.group(1))
        high = int(match.group(2)) if match.group(2) else low
        if low > high:
            low, high = high, low
        if low <= vid_int <= high:
            return True
    return False


def _vid_alone(vid: Any, spec: str) -> bool:
    """True iff the RouterOS VLAN-ids ``spec`` names ``vid`` and no other VLAN."""
    tokens = [token for token in str(spec).split(",") if token.strip()]
    if len(tokens) != 1:
        return False
    match = _VID_TOKEN_RE.match(tokens[0])
    if not match:
        return False
    try:
        vid_int = int(vid)
    except (TypeError, ValueError):
        return False
    low = int(match.group(1))
    high = int(match.group(2)) if match.group(2) else low
    return low == high == vid_int


class _LeftAloneError(MikroTikAPIError):
    """Something on the router was left as it is. The text is FreeSDN's own."""


class RouterOSUnsettledWriteError(AdapterOutcomeUnknownError):
    """A write RouterOS answered without the row it made: it may have been made."""


#: The fields an add names its row by. RouterOS answers an add with the row it made,
#: these as they were sent (every one of the 81 adds the lab router answered); it
#: rewrites others (``yes`` as ``true``, ``24h`` as ``1d``).
_NAMED_BY = ("name", "interface", "list", "bridge", "vlan-id", "vlan-ids", "address")


def _same_named(field: str, sent: Any, answered: Any, *, network: bool = False) -> bool:
    """``answered`` names what ``sent`` named: an address as the same address and
    prefix (a host's ``/32`` the host alone), its host bits kept: ``192.0.2.99/24``
    is not the gateway ``192.0.2.1/24`` asked for.

    A ``network`` (a DHCP network, an address-list entry) may also be answered as the
    network the address sent lies in (``10.40.0.7/24`` as ``10.40.0.0/24``), that
    network only: read as another row, the add was left unknown.
    """
    if str(sent) == str(answered):
        return True
    if field != "address":
        return False
    try:
        if ipaddress.ip_interface(str(sent).strip()) == ipaddress.ip_interface(
            str(answered).strip()
        ):
            return True
        return network and str(answered).strip() == str(
            ipaddress.ip_network(str(sent).strip(), strict=False)
        )
    except ValueError:
        return False


def _id_key(row_id: str) -> str:
    """A RouterOS id as the router reads it: its hex digits in either case (``*1a`` is
    ``*1A``)."""
    return row_id.upper()


def _created_id(
    answer: Any,
    what: str,
    *,
    sent: dict[str, Any] | None = None,
    known: set[str] | frozenset[str] = frozenset(),
    network: bool = False,
) -> str:
    """The id of the row a RouterOS REST add made: the add answers with the row it
    made, ``.id`` included (RouterOS 7.5 and earlier: the new id under ``ret``). An
    answer without either (an empty 2xx, a blank id, anything else) leaves it unknown
    whether the row was made, never taken as made. So does an id with space around it
    (``"*B "``: the listing names the row ``*B``, and the undo took the row for gone),
    and an answer naming two ids (``.id`` and ``ret`` apart).

    So does an answer that is not the row this add asked for: a row whose name (or
    interface, list, bridge, address) is not the one ``sent`` named, or whose id a
    listing read before the add (``known``) already held. Taken as made, an earlier row
    of someone else's was this call's to roll back, and its rollback removed it.
    """
    row_id = None
    if isinstance(answer, dict):
        row_id = answer.get(".id") if ".id" in answer else answer.get("ret")
        if ".id" in answer and "ret" in answer and answer.get("ret") != row_id:
            raise RouterOSUnsettledWriteError(f"RouterOS answered the {what} add with two ids")
    if not _canonical_id(row_id):
        raise RouterOSUnsettledWriteError(
            f"RouterOS answered the {what} add without the row it made"
        )
    if _id_key(row_id) in {_id_key(str(k)) for k in known}:
        raise RouterOSUnsettledWriteError(
            f"RouterOS answered the {what} add with a row it had before"
        )
    if sent and isinstance(answer, dict):
        for field in _NAMED_BY:
            if (
                field in sent
                and field in answer
                and not _same_named(field, sent[field], answer[field], network=network)
            ):
                raise RouterOSUnsettledWriteError(
                    f"RouterOS answered the {what} add with a row of another {field}"
                )
    return str(row_id)


def _vid_list_usable(value: str) -> bool:
    """A bridge VLAN list read token by token as :func:`_vid_in_set` reads it, every
    token a tag or a range of tags (1 to 4094). One the matcher would skip (``3 0``)
    is no list: read as "not this VLAN", the delete fell through to an L3 interface."""
    for token in value.split(","):
        match = _VID_TOKEN_RE.match(token)
        if not match:
            return False
        if not all(1 <= int(tag) <= 4094 for tag in match.groups() if tag is not None):
            return False
    return True


def _canonical_id(row_id: Any) -> bool:
    """``row_id`` is an id as RouterOS writes it: text (``*1F``), with nothing around
    it. Ids are compared as they are written: one with space around it named no row
    of a listing, and a row still there was taken for gone."""
    return isinstance(row_id, str) and bool(row_id) and row_id == row_id.strip()


def _has_id(row: dict[str, Any]) -> bool:
    """``row`` carries its id: RouterOS answers it as text (``*1F``)."""
    return _canonical_id(row.get(".id"))


def _usable(field: str, value: Any) -> bool:
    """A field a listing's row is matched by, usable for what it means: a VLAN tag (1
    to 4094) for ``vlan-id``, a bridge VLAN list (``10,20-25``) for ``vlan-ids``,
    otherwise text that is not blank (RouterOS answers every field as text). A blank
    tag read as VLAN 0, and a name that is no name as "not that one"."""
    if field == "vlan-id":
        return vlan_tag(value) is not None
    if not isinstance(value, str) or not value.strip():
        return False
    if field == "vlan-ids":
        return _vid_list_usable(value)
    return True


def _rows(raw: Any, what: str, *fields: str, need_id: bool = True) -> list[dict[str, Any]]:
    """The rows of a listing a removal, a lookup or a duplicate check relies on: a list
    of rows, each with its id (unless ``need_id`` is False) and the ``fields`` it is
    matched by, each usable for what it means (:func:`_usable`). An empty answer
    (RouterOS turns an empty body into ``{}``), a row without its id, or one without a
    usable field it is matched by (a VLAN without its tag read as "not that VLAN") is
    not "none there". Ids a listing carries are each as RouterOS writes them, and each
    once, ``need_id`` or not: a DHCP server is found by its interface, and a second
    server naming its id was the one its removal took."""
    if not isinstance(raw, list) or not all(
        isinstance(row, dict)
        and (_has_id(row) if need_id or ".id" in row else True)
        and all(_usable(field, row.get(field)) for field in fields)
        for row in raw
    ):
        raise MikroTikAPIError(f"RouterOS answered the {what} listing without its rows")
    _ids_once(raw, what)
    return raw


def _ids_once(rows: list[dict[str, Any]], what: str) -> None:
    """A listing that names one id twice (once for the row a removal looks for, once
    for another) does not say which row a delete by that id removes
    (both were taken, and a bridge entry's undo took the first). One id in
    two spellings (``*1a``, ``*1A``) is one id twice: RouterOS reads its hex digits
    either way."""
    ids = [_id_key(str(row[".id"])) for row in rows if ".id" in row]
    if len(set(ids)) != len(ids):
        raise MikroTikAPIError(f"RouterOS answered the {what} listing with one id twice")


def _row_failure(exc: BaseException) -> AdapterResult:
    """A failed write to one row: a 404 when the router has nothing with that id, which
    was answered as a fault of the router's (502, E1724)."""
    if isinstance(exc, MikroTikAPIError) and exc.no_such_item:
        return AdapterResult.fail(
            "The router has nothing with that id (no such item); nothing was changed",
            error_code="NOT_FOUND",
        )
    return AdapterResult.fail(exception_text(exc))


def _write_failure(what: str, exc: BaseException, made: bool) -> AdapterResult:
    """A distribution write that raised: an unknown outcome when part of it may be on
    the router (a write was answered, or the answer to one was lost), a refusal
    otherwise."""
    if not isinstance(exc, AdapterReadOnlyError) and (made or answer_lost(exc)):
        return AdapterResult.fail(
            f"{what}: {exception_text(exc)}; part of it may be on this router: check it",
            error_code=OUTCOME_UNKNOWN,
        )
    return AdapterResult.fail(f"{what}: {exception_text(exc)}")


async def _turn_still_held() -> None:
    """Raise unless the device's write turn is still this push's (E50): asked before each
    delete of a cleanup, which a lapsed turn left to run while another push wrote."""
    from app.core.device_slot import turn_still_held

    if not await turn_still_held():
        raise _LeftAloneError(
            "The router's write turn ended before the cleanup was done; nothing more was removed"
        )


@dataclass
class _SideBefore:
    """What a push changed of a WireGuard side, for ``undo_vpn_push``. It may hold the
    private key the interface had, so it is kept in memory only and shows none of it."""

    side: TunnelSide
    interface_id: str
    #: The push made the interface and its peer.
    made: bool = False
    #: The fields it changed, with the values they had.
    interface: dict[str, str] = field(default_factory=dict, repr=False)
    peer_id: str = ""
    #: None: the push added the peer.
    peer: dict[str, str] | None = field(default=None, repr=False)
    #: Every peer on the interface after the push (``_id_key``).
    peer_ids: set[str] = field(default_factory=set)


#: Why a refused push's cleanup left the interface it made: a peer on it is not this
#: push's (E50).
_ANOTHER_PEER = (
    "RouterOS lists a peer on the interface this push made that is not this push's (one "
    "added by hand meanwhile); it and the interface were left alone"
)


class _AmbiguousVlanError(Exception):
    """Several VLAN interfaces carry the tag a distribution step names."""

    code = "AMBIGUOUS_VLAN"


class _AmbiguousDhcpServerError(_AmbiguousVlanError):
    """Several DHCP servers sit on the interface a distribution step names: which one is
    the scope's cannot be told (G10-18)."""

    code = "AMBIGUOUS_DHCP_SERVER"


class _PoolOfAnotherServerError(_AmbiguousDhcpServerError):
    """The address pool a DHCP scope's name gives serves the DHCP server on another
    interface (another segment sharing the tag): taken up, that segment's range changed
    (12-18 recheck)."""


#: What a DHCP server's ``address-pool`` holds when it hands out no pool's addresses.
_NO_POOL = dhcp_scopes.STATIC_ONLY


def _pool_served_elsewhere(servers: list[dict[str, Any]], pool: str, interface: str) -> str | None:
    """The interface, other than ``interface``, of a DHCP server that uses the address
    pool ``pool``; None when no other server does. ``static-only`` (or no name) is no
    pool: two servers that both name it share nothing, and a removal left its own DHCP
    networks behind as another segment's."""
    if not pool or not pool.strip() or pool.strip() == _NO_POOL:
        return None
    for row in servers:
        if row.get("address-pool") == pool and row.get("interface", "") != interface:
            return str(row.get("interface", ""))
    return None


#: What a DHCP scope tells its clients besides an address, by RouterOS property.
_ANSWERS = {"dns-server": "DNS servers", "domain": "domain", "lease-time": "lease time"}


#: The lease time of a new DHCP scope nobody set one for: a day, as the VLAN page shows
#: and every release wrote. RouterOS's own default is 30 minutes.
_NEW_SCOPE_LEASE = dhcp_scope_notes.NEW_SCOPE_LEASE


def _lease_text(seconds: int) -> str:
    """A lease time as RouterOS takes it (24h, 90m, 90s): the largest unit that says it
    whole (90 minutes went out as 1h)."""
    return next(
        f"{seconds // size}{unit}"
        for size, unit in ((3600, "h"), (60, "m"), (1, "s"))
        if seconds % size == 0
    )


def _changed_answers(
    network: dict[str, Any], dns_servers: list[str] | None, domain_name: str | None
) -> dict[str, str]:
    """What to write on a DHCP network so that it hands out these DNS servers and this
    domain, each by itself: None leaves what the network has, an empty list or name
    clears it."""
    asked = {
        "dns-server": None if dns_servers is None else ",".join(dns_servers),
        "domain": domain_name,
    }
    return {k: v for k, v in asked.items() if v is not None and v != str(network.get(k) or "")}


def _cleared(
    held: dict[str, Any],
    dns_servers: list[str] | None,
    domain_name: str | None,
    lease_time: int | None,
) -> dict[str, list[str]]:
    """The answer's ``cleared`` field for a scope with these values, its network's and its
    server's (``dhcp_scope_notes.cleared_of``)."""
    lease = wireguard.duration_seconds(held.get("lease-time"))
    return dhcp_scope_notes.cleared_of(
        dns_servers=(dns_servers, not held.get("dns-server")),
        domain_name=(domain_name, not held.get("domain")),
        lease_time=(lease_time, lease == _NEW_SCOPE_LEASE),
    )


def _left_as_is(interface: str, left: list[str]) -> str:
    return (
        f"the router's own DHCP server or network for {interface} was left as it is: "
        + ", ".join(left)
    )


def _answer_left(key: str, row: dict[str, Any], value: str) -> str:
    return f"{_ANSWERS[key]} {row.get(key) or 'none set'} (asked for: {value or 'none set'})"


async def lease_interfaces(client: MikroTikClient, leases: Any) -> dict[str, Any]:
    """The interface of each DHCP server, for the leases that name one: RouterOS gives a
    lease its server and no interface. Empty when no lease names a server, or when the
    servers cannot be read: the leases are worth more than that."""
    if not any(row.get("server") for row in leases):
        return {}
    try:
        return {
            str(server.get("name")): server.get("interface")
            for server in await client.get_dhcp_servers()
        }
    except Exception as exc:  # noqa: BLE001 - see above
        logger.warning("MikroTik %s: DHCP servers not read: %s", client.host, type(exc).__name__)
        return {}


def _another_segment_may_share(
    interface: str, router_iface: str, carrying: list[str] | None, servers: list[dict[str, Any]]
) -> bool:
    """Whether a DHCP network named for the scope ``interface`` may be another segment's.

    The engine's ``vlan<id>`` names a scope's networks, not the router's interface the
    tag resolved to: when another interface carries the tag (or, its VLAN interfaces
    unread, another interface has a DHCP server), a network of that name can be that
    segment's. Another name (``ether1``) is the router's own interface."""
    if re.fullmatch(r"vlan\d{1,4}", interface) is None:
        return False
    if carrying is not None:
        return any(name != router_iface for name in carrying)
    return any(str(row.get("interface", "")) != router_iface for row in servers)


def _network_of_held(network: Any, held: list[Any]) -> bool:
    """Whether the DHCP network is the subnet of one of the addresses ``held``: how
    RouterOS ties a network to the server on that address's interface. An address that
    only lies in it is not enough: 10.20.0.1/24 on the interface lies in another
    segment's 10.20.0.0/16 too, and the removal took that segment's network (
    High). A network that is no address's subnet there is kept and named."""
    try:
        subnet = ipaddress.ip_network(str(network or "").strip(), strict=False)
    except ValueError:
        return False
    return any(address.network == subnet for address in held)


def _listed(raw: Any, what: str, key: str) -> list[dict[str, Any]]:
    """The rows of a WireGuard listing a removal relies on. An empty answer (RouterOS
    turns an empty body into ``{}``), or a row without its id or the ``key`` the
    removal recognises it by, is not "none left"."""
    if not isinstance(raw, list) or not all(
        isinstance(row, dict) and _has_id(row) and _usable(key, row.get(key)) for row in raw
    ):
        raise MikroTikAPIError(f"RouterOS answered the WireGuard {what} listing without its rows")
    _ids_once(raw, f"WireGuard {what}")
    return raw


class MikroTikAdapter(BaseAdapter):
    """
    Adapter for MikroTik RouterOS devices (v7.1+).

    Supports:
    - Firewall filter / NAT / mangle / address-list management
    - DHCP server & leases
    - DNS static entries
    - Interface management (Ethernet, bridge, VLAN)
    - IP address management
    - Routing (static routes)
    - QoS (simple queues)
    - VPN (IPsec, WireGuard, L2TP, PPTP)
    """

    manifest: ClassVar[AdapterManifest] = AdapterManifest(
        id="mikrotik",
        name="MikroTik RouterOS",
        vendor="MikroTik",
        version="1.0.0",
        description="MikroTik RouterOS REST API (v7.1+) – HTTP Basic auth",
        controller_type=None,
        supports_controller=False,
        supports_direct=True,
        supported_versions=[
            "7.1",
            "7.2",
            "7.3",
            "7.4",
            "7.5",
            "7.6",
            "7.7",
            "7.8",
            "7.9",
            "7.10",
            "7.11",
            "7.12",
            "7.13",
            "7.14",
            "7.15",
            "7.16",
            "7.17",
            "7.18",
        ],
        device_types={
            "router": DeviceTypeCapabilities(
                module="firewall",
                capabilities=[
                    Capability.DEVICE_INFO,
                    Capability.DEVICE_REBOOT,
                    Capability.DEVICE_BACKUP,
                    Capability.DEVICE_LOGS,
                    Capability.FIREWALL_BASIC,
                    Capability.FIREWALL_ADVANCED,
                    Capability.FIREWALL_LOGGING,
                    Capability.NAT,
                    Capability.DHCP_SERVER,
                    Capability.DNS,
                    Capability.ROUTING_STATIC,
                    Capability.ROUTING_DYNAMIC,
                    Capability.QOS,
                    Capability.TRAFFIC_SHAPING,
                    Capability.VLAN_MANAGEMENT,
                    Capability.VLAN_CREATE,
                    Capability.VLAN_DELETE,
                    # Per-domain feature surfaces — backed by
                    # adapter_mikrotik_* services + endpoints. The
                    # frontend reads these to gate per-domain tabs.
                    Capability.MIKROTIK_FIREWALL_FILTER,
                    Capability.MIKROTIK_FIREWALL_NAT,
                    Capability.MIKROTIK_FIREWALL_MANGLE,
                    Capability.MIKROTIK_FIREWALL_ADDRESS_LIST,
                    Capability.MIKROTIK_INTERFACES_LIST,
                    Capability.MIKROTIK_INTERFACES_VLAN,
                    Capability.MIKROTIK_INTERFACES_BRIDGE,
                    Capability.MIKROTIK_INTERFACES_ETHERNET,
                    Capability.MIKROTIK_IP_ADDRESS,
                    Capability.MIKROTIK_IP_POOL,
                    Capability.MIKROTIK_IP_ARP,
                    Capability.MIKROTIK_DHCP_SERVER,
                    Capability.MIKROTIK_DHCP_LEASES,
                    Capability.MIKROTIK_DNS_SETTINGS,
                    Capability.MIKROTIK_DNS_STATIC,
                    Capability.MIKROTIK_ROUTING_STATIC,
                    Capability.MIKROTIK_ROUTING_OSPF,
                    Capability.MIKROTIK_ROUTING_BGP,
                    Capability.MIKROTIK_QUEUES_SIMPLE,
                    Capability.MIKROTIK_QUEUES_TREE,
                    Capability.MIKROTIK_PPP_PPPOE_SERVER,
                    Capability.MIKROTIK_PPP_PPPOE_CLIENT,
                    Capability.MIKROTIK_PPP_SECRETS,
                    Capability.MIKROTIK_HOTSPOT_SERVER,
                    Capability.MIKROTIK_HOTSPOT_USERS,
                    Capability.MIKROTIK_HOTSPOT_WALLED_GARDEN,
                    Capability.MIKROTIK_CAPSMAN_CONFIG,
                    Capability.MIKROTIK_CAPSMAN_DATAPATH,
                    Capability.MIKROTIK_CAPSMAN_SECURITY,
                    Capability.MIKROTIK_CAPSMAN_REGISTRATIONS,
                    Capability.MIKROTIK_SECURITY_USERS,
                    Capability.MIKROTIK_SECURITY_CERTIFICATES,
                    Capability.MIKROTIK_SECURITY_SNMP,
                    Capability.MIKROTIK_SECURITY_RADIUS,
                    Capability.MIKROTIK_SYSTEM_REBOOT,
                    Capability.MIKROTIK_SYSTEM_BACKUP,
                    Capability.MIKROTIK_SYSTEM_EXPORT,
                    Capability.MIKROTIK_SYSTEM_SERVICES,
                    Capability.MIKROTIK_SYSTEM_SWITCH,
                    Capability.MIKROTIK_SYSTEM_TOOLS,
                    Capability.MIKROTIK_SYSTEM_LOGS,
                ],
                models=["RB*", "CCR*", "hAP*", "hEX*", "RB4011*", "RB5009*", "*"],
            ),
            "firewall": DeviceTypeCapabilities(
                module="firewall",
                capabilities=[
                    Capability.FIREWALL_BASIC,
                    Capability.FIREWALL_ADVANCED,
                    Capability.FIREWALL_LOGGING,
                    Capability.NAT,
                ],
                models=["*"],
            ),
            "vpn_gateway": DeviceTypeCapabilities(
                module="firewall",
                capabilities=[
                    Capability.VPN_IPSEC,
                    Capability.VPN_WIREGUARD,
                    Capability.VPN_L2TP,
                    Capability.VPN_PPTP,
                    Capability.VPN_SERVER,
                    Capability.VPN_CLIENT,
                ],
                models=["*"],
            ),
            "switch": DeviceTypeCapabilities(
                module="network",
                capabilities=[
                    Capability.SWITCH_PORT_CONFIG,
                    Capability.SWITCH_PORT_ENABLE,
                    Capability.VLAN_MANAGEMENT,
                    Capability.PORT_STATISTICS,
                    Capability.POE_STATUS,
                ],
                models=["CRS*", "CSS*", "*"],
            ),
        },
        auth_methods=["basic"],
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
        # direct live write (gateway-service / passthrough route) is refused
        # under ADAPTER_READ_ONLY unless opted in. The staged applier calls the
        # client directly with force=True and does not use these methods, so it
        # is unaffected. Default False = direct routes refused. Diagnostic
        # read-POSTs (ping/traceroute/dns) keep force=True (they are reads).
        self._direct_write_force = bool(kwargs.pop("direct_write_force", False))
        super().__init__(host, username, password, **kwargs)
        self._api = MikroTikClient(
            host=host,
            username=username,
            password=password,
            port=kwargs.get("port", 443),
            use_ssl=kwargs.get("use_ssl"),  # None → auto-detect from port
            verify_ssl=kwargs.get("verify_ssl", False),
            timeout=kwargs.get("timeout", 30),
        )
        # By the side's name: what its last push changed.
        self._sides_before: dict[str, _SideBefore] = {}

    # ── BaseAdapter required ─────────────────────────────────────────────

    async def connect(self) -> bool:
        try:
            await self._api.connect()
            await self._api.get_system_resource()
            self._connected = True
            return True
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            raise AdapterConnectionError(
                f"Failed to connect to MikroTik at {self.host}: {exc}",
                adapter_id="mikrotik",
            ) from exc

    async def disconnect(self) -> None:
        await self._api.close()
        self._connected = False

    async def test_connection(self) -> AdapterResult:
        try:
            await self._api.connect()
            resource = await self._api.get_system_resource()
            identity = await self._api.get_system_identity()
            await self._api.close()
            return AdapterResult.ok(
                data={
                    "vendor": "MikroTik",
                    "identity": identity,
                    "resource": resource,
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
            resource = await self._api.get_system_resource()
            identity = await self._api.get_system_identity()
            rb = await self._api.get_system_routerboard()

            hostname = identity.get("name", self.host)
            version = resource.get("version", "unknown")
            model = rb.get("model", resource.get("board-name", "RouterOS"))

            return [
                DiscoveredDevice(
                    device_type="router",
                    name=hostname,
                    vendor="MikroTik",
                    model=model,
                    mac_address="",
                    ip_address=self.host,
                    firmware_version=version,
                    status="online",
                    raw_data={
                        "resource": resource,
                        "routerboard": rb,
                        "architecture": resource.get("architecture-name"),
                    },
                )
            ]
        except Exception as exc:
            logger.warning("MikroTik discover_devices failed: %s", exc)
            return []

    async def get_device_status(self, device_id: str) -> AdapterResult:
        # CRIT-perf: parallelise 3 independent reads.
        try:
            resource, health, ifaces = await asyncio.gather(
                self._api.get_system_resource(),
                self._api.get_system_health(),
                self._api.get_interfaces(),
                return_exceptions=True,
            )

            def _ok(val: Any, fallback: Any) -> Any:
                return fallback if isinstance(val, BaseException) else val

            return AdapterResult.ok(
                data={
                    "resource": _ok(resource, {}),
                    "health": _ok(health, []),
                    "interfaces": _ok(ifaces, []),
                }
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_device_info(self, device_id: str) -> AdapterResult:
        # CRIT-perf: parallelise 4 independent reads.
        try:
            resource, identity, rb, lic = await asyncio.gather(
                self._api.get_system_resource(),
                self._api.get_system_identity(),
                self._api.get_system_routerboard(),
                self._api.get_system_license(),
                return_exceptions=True,
            )

            def _ok(val: Any, fallback: Any) -> Any:
                return fallback if isinstance(val, BaseException) else val

            resource = _ok(resource, {})
            identity = _ok(identity, {})
            rb = _ok(rb, {})
            lic = _ok(lic, {})
            return AdapterResult.ok(
                data={
                    "hostname": identity.get("name"),
                    "version": resource.get("version"),
                    "model": rb.get("model", resource.get("board-name")),
                    "architecture": resource.get("architecture-name"),
                    "uptime": resource.get("uptime"),
                    "cpu_load": resource.get("cpu-load"),
                    "memory_total": resource.get("total-memory"),
                    "memory_free": resource.get("free-memory"),
                    "license": lic,
                    "routerboard": rb,
                }
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Firewall Filter
    # ═══════════════════════════════════════════════════════════════════════

    async def get_firewall_rules(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_firewall_filter_rules())
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_firewall_rule(self, rule_id: str) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_firewall_filter_rule(rule_id))
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def create_firewall_rule(self, rule: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.add_firewall_filter_rule(rule)
            return AdapterResult.ok(data=result, message="Rule created")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def update_firewall_rule(self, rule_id: str, rule: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.update_firewall_filter_rule(rule_id, rule)
            return AdapterResult.ok(data=result, message="Rule updated")
        except Exception as exc:
            return _row_failure(exc)

    async def update_firewall_rule_clearing(
        self, rule_id: str, rule: dict[str, Any], clear: list[str]
    ) -> AdapterResult:
        """Edit a filter rule and clear the matches named in ``clear``, in one request.

        The caller has checked the result against the rule on the router
        (``rule_clears.edit_problem``).
        """
        from app.adapters.mikrotik.rule_clears import apply_rule_edit

        try:
            result, note = await apply_rule_edit(self._api, "filter", rule_id, rule, clear)
            # The page shows a server's message for what follows a semicolon.
            done = f"Rule updated; {note}" if note else "Rule updated"
            return AdapterResult.ok(data=result, message=done)
        except AdapterPartlyDoneError as exc:
            # The change keeps the text of this kind of result: what was not cleared.
            return AdapterPartsResult.fail(exception_text(exc), error_code=OUTCOME_UNKNOWN)
        except Exception as exc:
            return _row_failure(exc)

    async def delete_firewall_rule(self, rule_id: str) -> AdapterResult:
        try:
            result = await self._api.delete_firewall_filter_rule(rule_id)
            return AdapterResult.ok(data=result, message="Rule deleted")
        except Exception as exc:
            return _row_failure(exc)

    async def toggle_firewall_rule(self, rule_id: str, enabled: bool) -> AdapterResult:
        try:
            if enabled:
                result = await self._api.enable_firewall_filter_rule(rule_id)
            else:
                result = await self._api.disable_firewall_filter_rule(rule_id)
            return AdapterResult.ok(data=result)
        except Exception as exc:
            return _row_failure(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # NAT
    # ═══════════════════════════════════════════════════════════════════════

    async def get_nat_rules(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_firewall_nat_rules())
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def create_nat_rule(self, rule: dict[str, Any]) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.add_firewall_nat_rule(rule))
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def update_nat_rule(self, rule_id: str, rule: dict[str, Any]) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.update_firewall_nat_rule(rule_id, rule))
        except Exception as exc:
            return _row_failure(exc)

    async def delete_nat_rule(self, rule_id: str) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.delete_firewall_nat_rule(rule_id))
        except Exception as exc:
            return _row_failure(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Address Lists (alias equivalent)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_address_lists(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_firewall_address_lists())
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def create_address_list_entry(
        self, list_name: str, address: str, **kw: Any
    ) -> AdapterResult:
        try:
            return AdapterResult.ok(
                data=await self._api.add_firewall_address_list(list_name, address, **kw)
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def delete_address_list_entry(self, entry_id: str) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.delete_firewall_address_list(entry_id))
        except Exception as exc:
            return _row_failure(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dhcp_leases(self) -> AdapterResult:
        """RouterOS's lease rows, with the names the other gateways' rows have beside its
        own: the sync read only those, and stored RouterOS leases without their MAC
        address and host name (E267). A lease names its DHCP server, and the server its
        interface; None when the router does not say (a lease for every server, or a
        server list that could not be read)."""
        try:
            rows = await self._api.get_dhcp_leases()
            interfaces = await lease_interfaces(self._api, rows)
            leases = [
                {
                    **row,
                    "ip_address": row.get("active-address") or row.get("address") or "",
                    "mac_address": row.get("active-mac-address") or row.get("mac-address") or "",
                    "hostname": row.get("host-name"),
                    "interface": interfaces.get(str(row.get("server") or "")) or None,
                }
                for row in rows
            ]
            return AdapterResult.ok(data=leases)
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # DNS
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dns_entries(self) -> AdapterResult:
        try:
            settings = await self._api.get_dns_settings()
            static = await self._api.get_dns_static_entries()
            return AdapterResult.ok(data={"settings": settings, "static": static})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def create_dns_entry(self, name: str, address: str, **kw: Any) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.add_dns_static_entry(name, address, **kw))
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Interfaces
    # ═══════════════════════════════════════════════════════════════════════

    async def get_interfaces(self) -> AdapterResult:
        try:
            ifaces = await self._api.get_interfaces()
            addrs = await self._api.get_ip_addresses()
            return AdapterResult.ok(data={"interfaces": ifaces, "addresses": addrs})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # VPN
    # ═══════════════════════════════════════════════════════════════════════

    async def get_vpn_status(self) -> AdapterResult:
        # CRIT-perf: parallelise — 7 independent RouterOS reads.
        # Previously sequential, so a single 1s read serialised into
        # a 7s page-load. Each call is wrapped in try/except (via
        # ``return_exceptions=True``) so one failing sub-system (e.g.
        # WireGuard package missing) doesn't blank the whole panel —
        # that section just returns ``None`` and the caller can show
        # a partial view.
        try:
            (
                ipsec_policies,
                ipsec_peers,
                ipsec_active,
                wg_ifaces,
                wg_peers,
                l2tp,
                pptp,
            ) = await asyncio.gather(
                self._api.get_ipsec_policies(),
                self._api.get_ipsec_peers(),
                self._api.get_ipsec_active(),
                self._api.get_wireguard_interfaces(),
                self._api.get_wireguard_peers(),
                self._api.get_l2tp_server(),
                self._api.get_pptp_server(),
                return_exceptions=True,
            )

            def _ok(val: Any, fallback: Any) -> Any:
                return fallback if isinstance(val, BaseException) else val

            # A part that could not be read is empty here like one with no tunnels;
            # ``unread`` names it, and the sync keeps the rows it has of it (E268).
            unread = [
                name
                for name, parts in (
                    ("ipsec", (ipsec_policies, ipsec_peers, ipsec_active)),
                    ("wireguard", (wg_ifaces, wg_peers)),
                    ("l2tp", (l2tp,)),
                    ("pptp", (pptp,)),
                )
                if any(isinstance(part, BaseException) for part in parts)
            ]

            # RouterOS answers each WireGuard interface with its ``private-key``,
            # peers with ``preshared-key`` (and ``private-key`` where RouterOS keeps
            # a client's), and the L2TP server with its ``ipsec-secret``. The page,
            # the gateway sync (which stores the rows) and the brain need none of
            # them: masked here, as on pfSense, OPNsense and OpenWrt. Seen on the
            # lab CHR 7.25.2.
            return AdapterResult.ok(
                data=redact_secrets(
                    {
                        "ipsec": {
                            "policies": _ok(ipsec_policies, []),
                            "peers": _ok(ipsec_peers, []),
                            "active": _ok(ipsec_active, []),
                        },
                        "wireguard": {
                            "interfaces": _ok(wg_ifaces, []),
                            "peers": _ok(wg_peers, []),
                        },
                        "l2tp": _ok(l2tp, None),
                        "pptp": _ok(pptp, None),
                        **({"unread": unread} if unread else {}),
                    }
                )
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ---- WireGuard: the gateway page's view (``wireguard.py``) ----------------

    async def get_wireguard_servers(self) -> AdapterResult:
        try:
            interfaces, peers, addresses = await asyncio.gather(
                self._api.get("/interface/wireguard"),
                self._api.get("/interface/wireguard/peers"),
                self._api.get_ip_addresses(),
            )
            return AdapterResult.ok(data=wireguard.servers(interfaces, peers, addresses))
        except Exception as exc:
            return AdapterResult.fail(
                f"The WireGuard interfaces could not be read ({failure_name(exc)})"
            )

    async def get_wireguard_peers(self) -> AdapterResult:
        try:
            rows = await self._api.get("/interface/wireguard/peers")
            return AdapterResult.ok(data=wireguard.peers(rows, time.time()))
        except Exception as exc:
            return AdapterResult.fail(
                f"The WireGuard peers could not be read ({failure_name(exc)})"
            )

    async def get_wireguard_handshakes(self) -> AdapterResult:
        try:
            rows = await self._api.get("/interface/wireguard/peers")
            return AdapterResult.ok(data=wireguard.handshakes(rows, time.time()))
        except Exception as exc:
            return AdapterResult.fail(
                f"The WireGuard handshakes could not be read ({failure_name(exc)})"
            )

    # ---- IPsec: the gateway page's view (``ipsec.py``) ------------------------

    async def get_ipsec_tunnels(self) -> AdapterResult:
        try:
            peers, identities, policies, proposals, active = await asyncio.gather(
                self._api.get_ipsec_peers(),
                self._api.get_ipsec_identities(),
                self._api.get_ipsec_policies(),
                self._api.get_ipsec_proposals(),
                self._api.get_ipsec_active(),
            )
            return AdapterResult.ok(
                data=ipsec.tunnels(peers, identities, policies, proposals, active)
            )
        except Exception as exc:
            return AdapterResult.fail(
                f"The IPsec peers and policies could not be read ({failure_name(exc)})"
            )

    async def get_ipsec_status(self) -> AdapterResult:
        try:
            active, peers, profiles, policies = await asyncio.gather(
                self._api.get_ipsec_active(),
                self._api.get_ipsec_peers(),
                self._api.get_ipsec_profiles(),
                self._api.get_ipsec_policies(),
            )
            return AdapterResult.ok(data=ipsec.status(active, peers, profiles, policies))
        except Exception as exc:
            return AdapterResult.fail(
                f"The IPsec security associations could not be read ({failure_name(exc)})"
            )

    # ---- OpenVPN: the gateway page's view (``openvpn.py``) --------------------

    async def get_openvpn_status(self) -> AdapterResult:
        try:
            servers, clients, active = await asyncio.gather(
                self._api.get_ovpn_servers(),
                self._api.get_ovpn_clients(),
                self._api.get_ppp_active(),
            )
            return AdapterResult.ok(
                data={
                    "instances": openvpn.instances(servers, clients),
                    "sessions": openvpn.sessions(active, time.time())["sessions"],
                }
            )
        except Exception as exc:
            return AdapterResult.fail(
                f"The OpenVPN servers and clients could not be read: {exception_text(exc)}"
            )

    async def get_openvpn_sessions(self) -> AdapterResult:
        try:
            return AdapterResult.ok(
                data=openvpn.sessions(await self._api.get_ppp_active(), time.time())
            )
        except Exception as exc:
            return AdapterResult.fail(
                f"The OpenVPN sessions could not be read: {exception_text(exc)}"
            )

    async def kill_openvpn_session(self, session_id: str) -> AdapterResult:
        """End a connected OpenVPN client by its ``/ppp/active`` id (the session row's
        ``id``); the client refuses a PPP session of another service."""
        if not _PPP_SESSION_ID.fullmatch(session_id or ""):
            return AdapterResult.fail(
                f"{session_id!r} is not a RouterOS session id (like *8D); nothing was ended.",
                error_code="INVALID_IDENTIFIER",
            )
        try:
            ended = await self._api.end_ovpn_session(session_id, force=self._direct_write_force)
        except AdapterReadOnlyError as exc:
            return AdapterResult.fail(exception_text(exc), error_code="READ_ONLY")
        except PPPServiceMismatch as exc:
            return AdapterResult.fail(exception_text(exc), error_code="CONFLICT")
        except MikroTikAPIError as exc:
            if exc.status_code == 404:
                return AdapterResult.fail(
                    f"No OpenVPN session {session_id} is connected to this router (it may "
                    "have ended already); nothing was ended.",
                    error_code="NOT_FOUND",
                )
            return AdapterResult.fail(f"RouterOS did not end the session: {exception_text(exc)}")
        except Exception as exc:
            logger.exception("MikroTik %s: OpenVPN session end failed", self.host)
            return AdapterResult.fail(f"RouterOS did not end the session: {exception_text(exc)}")
        who = ended["name"] or session_id
        where = f" ({ended['address']})" if ended["address"] else ""
        return AdapterResult.ok(
            data={"id": session_id, **ended},
            message=(
                f"Ended the OpenVPN session of {who}{where}. A client set to reconnect "
                "comes back; disable its PPP secret to keep it out."
            ),
        )

    # ---- Site-to-site tunnels (WireGuard) ------------------------------------

    async def push_vpn_config(self, device_id: str, config: dict[str, Any]) -> AdapterResult:
        """One side of a site-to-site WireGuard tunnel (``app.adapters.wireguard_link``)
        as an interface and a peer on it, both named ``s2s-<mark>`` (the peer by its
        comment) so ``remove_vpn_config`` finds them; a refused peer removes its
        interface again. A side an earlier push made for the same tunnel (new keys from
        generate-keys, or a retry) is changed in place (:meth:`_change_side`).

        WireGuard is built into RouterOS 7, always on. RouterOS adds no routes for a
        peer's allowed addresses: routing the other side's networks over the tunnel
        (an address on the interface and routes) is still set up on the router."""
        if not is_tunnel_side(config):
            return AdapterResult.fail(
                "RouterOS takes a site-to-site tunnel only as FreeSDN's generated "
                "WireGuard keys (generate-keys), so nothing was pushed",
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
        replace_done = False  # what an earlier push left is gone in full
        made = False  # part of this side is on the router and was not removed again
        try:
            held = _listed(await self._api.get("/interface/wireguard"), "interface", "name")
            row = next((row for row in held if row.get("name") == side.name), None)
            if row is not None:
                return await self._change_side(row, side)
            # The interfaces there before the add, as the replacement read them: an
            # answer naming one of them is not the row this add made, and a refused
            # peer's cleanup removed it (an unrelated interface, with its peers: 12-18
            # review, High).
            before: set[str] = set()
            others = {str(row.get("name")) for row in held}
            await self._remove_wireguard_side(side.name, replaced, before, others)
            replace_done = True
            interface = wireguard.interface_body(side)
            answer = await self._api.add_wireguard_interface(interface, force=force)
            made = True  # answered: the interface may be on the router
            interface_id = _created_id(answer, "interface", sent=interface, known=before)
            try:
                peer = wireguard.peer_body(side)
                _created_id(
                    await self._api.add_wireguard_peer(peer, force=force), "peer", sent=peer
                )
            except Exception:
                try:
                    # The interface this push made goes again, by the id its add
                    # answered (the earlier side named so went before it was made): the
                    # apply then made nothing.
                    with undoing_own_writes(1):
                        await self._remove_made_side(
                            interface_id, force, side.name, side.peer_public_key
                        )
                    made = False
                except Exception:  # noqa: BLE001 - the side stays half made: said below
                    pass
                raise
        except AdapterReadOnlyError as exc:
            return AdapterResult.fail(exception_text(exc), error_code="READ_ONLY")
        except wireguard.OwnPeerError as exc:
            return AdapterResult.fail(exception_text(exc), error_code="CONFLICT")
        except Exception as exc:
            logger.exception("MikroTik %s: WireGuard tunnel push failed", self.host)
            failure = f"RouterOS did not take the tunnel ({failure_name(exc)})"
            lost = push_unsettled(exc, made=made)
            note, unsure = replaced_note("router", replaced, complete=replace_done, clean=not lost)
            failure += note
            if unsure or lost:
                return AdapterResult.fail(failure + UNSETTLED_SIDE, error_code=OUTCOME_UNKNOWN)
            return AdapterResult.fail(failure, error_code="WIREGUARD_PUSH_FAILED")
        self._sides_before[side.name] = _SideBefore(side, interface_id, made=True)
        return self._pushed(
            side,
            "configured" + (", replacing the side pushed before" if replaced else ""),
            replaced,
        )

    @staticmethod
    def _pushed(side: TunnelSide, done: str, replaced: list[str]) -> AdapterResult:
        return AdapterResult.ok(
            data={
                "interface": side.name,
                "name": side.name,
                "public_key": side.public_key,
                "replaced": replaced,
            },
            message=f"WireGuard tunnel {side.name} {done}: listening on {side.listen_port}",
        )

    async def _change_side(self, row: dict[str, Any], side: TunnelSide) -> AdapterResult:
        """Push ``side`` to the interface ``row`` an earlier push made and to the peer that
        push made there, by changing what differs. An address, a route or a rule set by hand
        on the interface stays that way: made new under the same name, RouterOS took none of
        them for it (7.25.3, lab CHR, E756, E762). Peers added by hand stay too.

        The peer first: when that is refused, nothing was changed. When the interface is
        refused, the peer gets its old values back; when its answer is lost, nothing more is
        sent and the side has to be checked."""
        force = self._direct_write_force
        peers = await self._peers_on(side.name)
        try:
            peer = wireguard.own_peer(peers, side)
        except wireguard.OwnPeerError as exc:
            return AdapterResult.fail(exception_text(exc), error_code="CONFLICT")
        on_interface = wireguard.interface_change(row, side)
        before = _SideBefore(
            side, str(row[".id"]), interface=wireguard.values_before(row, on_interface)
        )
        note_sent_secret(before.interface.get("private-key"))
        on_peer: dict[str, str] = {}
        try:
            if peer is None:
                sent = wireguard.peer_body(side)
                answer = await self._api.add_wireguard_peer(sent, force=force)
                before.peer_id = _created_id(answer, "peer", sent=sent)
            else:
                on_peer = wireguard.peer_change(peer, side)
                before.peer_id = str(peer[".id"])
                before.peer = wireguard.values_before(peer, on_peer)
                if on_peer:
                    await self._api.update_wireguard_peer(before.peer_id, on_peer, force=force)
        except Exception as exc:  # noqa: BLE001 - the answer names it
            return self._side_not_changed(exc)
        before.peer_ids = {_id_key(str(row[".id"])) for row in peers} | {_id_key(before.peer_id)}
        try:
            if on_interface:
                await self._api.update_wireguard_interface(
                    before.interface_id, on_interface, force=force
                )
        except Exception as exc:  # noqa: BLE001 - the answer names it
            if not push_unsettled(exc, made=False):
                try:
                    with undoing_own_writes(1):
                        await self._peer_as_before(before)
                except Exception:  # noqa: BLE001 - said in the answer
                    return self._side_not_changed(exc, "; its peer kept the new values")
            return self._side_not_changed(exc)
        self._sides_before[side.name] = before
        changed = peer is None or on_peer or on_interface
        done = self._pushed(side, "changed in place" if changed else "had all of this already", [])
        if "disabled" in {**on_peer, **on_interface}:
            done.message = f"{done.message}; {SWITCHED_ON}"
        return done

    def _side_not_changed(self, exc: Exception, left: str = "") -> AdapterResult:
        """The answer of a push that did not change a side in place. ``left``: what it left
        behind."""
        logger.error("MikroTik %s: WireGuard tunnel push failed", self.host, exc_info=exc)
        if isinstance(exc, AdapterReadOnlyError) and not left:
            return AdapterResult.fail(exception_text(exc), error_code="READ_ONLY")
        failure = f"RouterOS did not take the tunnel ({failure_name(exc)}){left}"
        if left or push_unsettled(exc, made=False):
            return AdapterResult.fail(failure + UNSETTLED_SIDE, error_code=OUTCOME_UNKNOWN)
        return AdapterResult.fail(
            f"{failure}; the side pushed before is as it was", error_code="WIREGUARD_PUSH_FAILED"
        )

    async def _peer_as_before(self, before: _SideBefore) -> None:
        """Give FreeSDN's peer on a side the values it had, or remove one the push added."""
        force = self._direct_write_force
        if before.peer is None:
            await _turn_still_held()
            await self._api.delete_wireguard_peer(before.peer_id, force=force)
        elif before.peer:
            await _turn_still_held()
            await self._api.update_wireguard_peer(before.peer_id, before.peer, force=force)

    def undo_ends_the_side(self, tunnel_id: str) -> bool:
        """Whether :meth:`undo_vpn_push` takes the tunnel's side down: the push made it or its
        peer, or switched one of them on."""
        before = self._sides_before.get(side_name(tunnel_id))
        if before is None or before.made or before.peer is None:
            return True
        return "true" in (before.interface.get("disabled"), before.peer.get("disabled"))

    async def undo_vpn_push(self, device_id: str, tunnel_id: str) -> AdapterResult:
        """Take back what this object's last ``push_vpn_config`` of the tunnel changed: a side
        that was there before gets its values back, its private key too, and only what the
        push made goes. ``remove_vpn_config`` took a side away that an earlier push had made
        and that worked (E762)."""
        name = side_name(tunnel_id)
        before = self._sides_before.pop(name, None)
        if before is None:
            return AdapterResult.fail(
                "FreeSDN does not know what this side was before the push; it was left alone",
                error_code="WIREGUARD_UNDO_FAILED",
            )
        force = self._direct_write_force
        sent: list[str] = []
        try:
            if before.made:
                await self._remove_made_side(
                    before.interface_id, force, name, before.side.peer_public_key, sent
                )
                return AdapterResult.ok(message=f"The side {name} this push made was removed")
            await self._still_as_pushed(before)
            if before.interface:
                if before.interface.get("private-key") == "":
                    raise _LeftAloneError(
                        "FreeSDN could not read the key this side had before the push, so the "
                        "side was left as it was pushed"
                    )
                note_sent_secret(before.interface.get("private-key"))
                await _turn_still_held()
                await self._api.update_wireguard_interface(
                    before.interface_id, before.interface, force=force
                )
                sent.append(name)
            await self._peer_as_before(before)
        except Exception as exc:  # noqa: BLE001 - the answer names it
            # Its name only: the request may have held the key the side had.
            why = exception_text(exc) if isinstance(exc, _LeftAloneError) else failure_name(exc)
            logger.warning("MikroTik %s: a tunnel push was not undone (%s)", self.host, why)
            failure = f"RouterOS did not take the side back as it was ({why})"
            if sent or push_unsettled(exc, made=False):
                return AdapterResult.fail(failure + UNSETTLED_SIDE, error_code=OUTCOME_UNKNOWN)
            return AdapterResult.fail(failure, error_code="WIREGUARD_UNDO_FAILED")
        # ``put_back``: read from the change's record (``other_side_left_on``).
        return AdapterResult.ok(
            data={"put_back": True}, message=f"The side {name} is as it was before this push"
        )

    async def _still_as_pushed(self, before: _SideBefore) -> None:
        """Raise unless the interface and FreeSDN's peer on it are as the push left them, with
        no peer added or gone: what somebody set by hand since is not written over, and a peer
        added since has the key this push gave the interface."""
        side = before.side
        held = _listed(await self._api.get("/interface/wireguard"), "interface", "name")
        interface = next(
            (r for r in held if _id_key(str(r[".id"])) == _id_key(before.interface_id)), {}
        )
        peers = {_id_key(str(row[".id"])): row for row in await self._peers_on(side.name)}
        if (
            interface.get("name") != side.name
            or peers.keys() != before.peer_ids
            or wireguard.interface_change(interface, side)
            or wireguard.peer_change(peers[_id_key(before.peer_id)], side)
        ):
            raise _LeftAloneError("the side was changed after this push, and was left alone")

    async def _remove_wireguard_side(
        self,
        name: str,
        removed: list[str],
        kept: set[str] | None = None,
        others: Collection[str] = (),
    ) -> None:
        """Delete the peers on the interface ``name`` (or marked with it), then the
        interface, adding each to ``removed`` as it goes. RouterOS ids are stable.
        ``kept`` gets the ids of the interfaces left on the router. With a marked peer on
        one of the interfaces ``others`` nothing goes (``OwnPeerError``): a tunnel renamed
        by hand is still running with it (E1065)."""
        force = self._direct_write_force
        rows = _listed(await self._api.get("/interface/wireguard/peers"), "peer", "interface")
        mine = [row for row in rows if name in (row.get("interface"), row.get("comment"))]
        places = sorted({str(row.get("interface")) for row in mine} & set(others))
        if places:
            raise wireguard.OwnPeerError(peer_elsewhere("router", name, places))
        for row in mine:
            await self._api.delete_wireguard_peer(row[".id"], force=force)
            removed.append(f"wg_peer:{row['.id']}")
        for row in _listed(await self._api.get("/interface/wireguard"), "interface", "name"):
            if row.get("name") == name:
                await self._api.delete_wireguard_interface(row[".id"], force=force)
                removed.append(f"wg_interface:{name}")
            elif kept is not None and row.get(".id"):
                kept.add(str(row[".id"]))

    async def _peers_on(self, interface: str) -> list[dict[str, Any]]:
        """The WireGuard peers RouterOS lists on ``interface``."""
        rows = _listed(await self._api.get("/interface/wireguard/peers"), "peer", "interface")
        return [row for row in rows if row.get("interface") == interface]

    async def _remove_made_side(
        self,
        interface_id: str,
        force: bool,
        name: str,
        peer_key: str,
        removed: list[str] | None = None,
    ) -> None:
        """Delete the WireGuard interface a push made, by the id its add answered, and
        the peers on it (a peer whose add went unanswered may be there). Removed by
        name, a side another push of the same tunnel made under that name in the
        meantime went too, and the apply still said it made nothing.
        An interface no longer listed under that id is left alone, and
        an error says so. Only this push's peer goes (this side's peer key and name):
        with another peer on the interface, one added by hand meanwhile, nothing goes;
        the peers are read again just before the interface goes, and one added while
        this push's went keeps the interface too (E50). An error says so."""
        rows = _listed(await self._api.get("/interface/wireguard"), "interface", "name")
        # Its id as the router reads it: an add answering ``*1a`` lists the row as
        # ``*1A`` (12-17 late review, Low).
        made = next(
            (row for row in rows if _id_key(str(row.get(".id") or "")) == _id_key(interface_id)),
            None,
        )
        if made is None:
            raise _LeftAloneError("RouterOS no longer lists the interface this push made")
        if made.get("name") != name:
            # Not the interface this push made, whatever the add answered: left alone.
            raise _LeftAloneError(
                "RouterOS lists another interface under the id this push's add answered; "
                "it was left alone"
            )
        on_it = await self._peers_on(name)
        if any(row.get("public-key") != peer_key or row.get("comment") != name for row in on_it):
            raise _LeftAloneError(_ANOTHER_PEER)
        for row in on_it:
            await _turn_still_held()
            await self._api.delete_wireguard_peer(row[".id"], force=force)
            if removed is not None:
                removed.append(f"wg_peer:{row['.id']}")
        await _turn_still_held()
        if await self._peers_on(name):  # read again at once: one added meanwhile (E50)
            raise _LeftAloneError(_ANOTHER_PEER)
        await self._api.delete_wireguard_interface(str(made[".id"]), force=force)

    async def side_renamed(self, tunnel_id: str) -> str | None:
        """Why ``remove_vpn_config`` is not to be asked: the tunnel's interface was renamed by
        hand. The removal would take its peer off it and leave it there (E1102)."""
        name = side_name(tunnel_id)
        held = _listed(await self._api.get("/interface/wireguard"), "interface", "name")
        others = {str(row.get("name")) for row in held}
        rows = _listed(await self._api.get("/interface/wireguard/peers"), "peer", "interface")
        places = {str(row.get("interface")) for row in rows if row.get("comment") == name}
        if not name or name in others or not places & others:
            return None
        return peer_elsewhere("router", name, sorted(places & others), done="removed")

    async def remove_vpn_config(
        self, device_id: str, tunnel_id: str, vpn_type: str | None = None
    ) -> AdapterResult:
        """What ``push_vpn_config`` made for ``tunnel_id``: its peers and interface.
        RouterOS makes each change as it is sent: nothing saved waits to be applied.
        ``vpn_type`` is not needed: every side this push makes is WireGuard."""
        name = side_name(tunnel_id)
        if not name:
            return AdapterResult.fail(
                "No tunnel id to find the tunnel by; nothing was removed",
                error_code="INVALID_IDENTIFIER",
            )
        removed: list[str] = []
        try:
            await self._remove_wireguard_side(name, removed)
        except AdapterReadOnlyError as exc:
            return AdapterResult.fail(exception_text(exc), error_code="READ_ONLY")
        except Exception as exc:
            logger.exception("MikroTik %s: WireGuard tunnel removal failed", self.host)
            failure = f"RouterOS did not remove the tunnel ({failure_name(exc)})"
            if removed or answer_lost(exc):
                return AdapterResult.fail(
                    failure + removal_unsettled("router", removed), error_code=OUTCOME_UNKNOWN
                )
            return AdapterResult.fail(failure, error_code="WIREGUARD_REMOVE_FAILED")
        return AdapterResult.ok(
            data={"removed": removed, "tunnel_id": tunnel_id},
            message=f"Removed {len(removed)} VPN resource(s)"
            if removed
            else "No matching VPN resources found — may already be removed",
        )

    # ═══════════════════════════════════════════════════════════════════════
    # QoS
    # ═══════════════════════════════════════════════════════════════════════

    async def get_queues(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_simple_queues())
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Logs
    # ═══════════════════════════════════════════════════════════════════════

    async def get_system_log(self, limit: int = 100) -> AdapterResult:
        """The router's newest log entries, newest first."""
        try:
            return AdapterResult.ok(data=await self._api.get_logs(limit=limit))
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def get_firewall_log(self, limit: int = 100) -> AdapterResult:
        """What firewall rules with logging on wrote, newest first: RouterOS has no
        separate firewall log, such rules write to the router's log under the
        ``firewall`` topic."""
        try:
            return AdapterResult.ok(data=await self._api.get_logs(limit=limit, topic="firewall"))
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # System Info (gateway API)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_system_info(self) -> AdapterResult:
        # CRIT-perf: parallelise 3 independent reads.
        try:
            resource, identity, rb = await asyncio.gather(
                self._api.get_system_resource(),
                self._api.get_system_identity(),
                self._api.get_system_routerboard(),
                return_exceptions=True,
            )

            def _ok(val: Any, fallback: Any) -> Any:
                return fallback if isinstance(val, BaseException) else val

            resource = _ok(resource, {})
            identity = _ok(identity, {})
            rb = _ok(rb, {})
            return AdapterResult.ok(
                data={
                    "hostname": identity.get("name", ""),
                    "model": rb.get("model", resource.get("board-name", "")),
                    "board_name": resource.get("board-name", ""),
                    "architecture": resource.get("architecture-name", ""),
                    "version": resource.get("version", ""),
                    "uptime": resource.get("uptime", ""),
                    "cpu_load": resource.get("cpu-load", 0),
                    "cpu_count": resource.get("cpu-count", 0),
                    "memory_total": resource.get("total-memory", 0),
                    "memory_free": resource.get("free-memory", 0),
                    "hdd_total": resource.get("total-hdd-space", 0),
                    "hdd_free": resource.get("free-hdd-space", 0),
                    "serial_number": rb.get("serial-number", ""),
                    "factory_firmware": rb.get("factory-firmware", ""),
                    "current_firmware": rb.get("current-firmware", ""),
                }
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # VLAN Devices (drift detection)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_vlan_devices(self) -> AdapterResult:
        try:
            vlans = await self._api.get_vlan_interfaces()
            addrs = await self._api.get_ip_addresses()
            addr_map: dict[str, str] = {}
            for a in addrs:
                iface = a.get("interface", "")
                if iface:
                    addr_map[iface] = a.get("address", "")
            result = []
            for v in vlans:
                name = v.get("name", "")
                result.append(
                    {
                        "id": v.get(".id", ""),
                        "name": name,
                        "vlan_id": self._safe_int(v.get("vlan-id", 0)),
                        "interface": v.get("interface", ""),
                        # _mt_bool handles RouterOS 7.0/7.1 (Python bool)
                        # and 7.2+ ("true"/"false" strings) consistently.
                        "running": _mt_bool(v.get("running")),
                        "disabled": _mt_bool(v.get("disabled")),
                        "address": addr_map.get(name, ""),
                    }
                )
            return AdapterResult.ok(data=result)
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP — extended
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dhcp_scopes(self) -> AdapterResult:
        """Every DHCP server on this router as a scope row (``dhcp_scopes.scopes``): its
        interface, the names it goes by (``vlan<tag>`` on a VLAN interface), on or off,
        and its pool's range.

        Without it the base adapter answered NOT_SUPPORTED, and the drift checks on a
        MikroTik brain saw no scope, so a distributed VLAN's scope deleted on the router
        went unseen (PLAN-27.01, the DHCP drift row).
        """
        try:
            rows = dhcp_scopes.scopes(
                await self._api.get_dhcp_servers(),
                await self._api.get_ip_pools(),
                await self._api.get_vlan_interfaces(),
            )
        except Exception as exc:
            return AdapterResult.fail(f"The DHCP servers could not be read ({failure_name(exc)})")
        return AdapterResult.ok(data={"scopes": rows, "count": len(rows)})

    async def reboot_device(self, device_id: str = "") -> AdapterResult:
        """Reboot the router: the gateway page's reboot and a bulk reboot. The adapter
        had none, so both answered NOT_SUPPORTED for a MikroTik gateway."""
        try:
            await self._api.reboot(force=self._direct_write_force)
        except Exception as exc:
            if answer_lost(exc):
                return AdapterResult.fail(
                    "The router's answer to the reboot was lost, so it may be restarting "
                    f"({type(exc).__name__}: {exception_text(exc)})",
                    error_code=OUTCOME_UNKNOWN,
                )
            return AdapterResult.fail(
                f"The reboot was refused ({type(exc).__name__}: {exception_text(exc)})"
            )
        return AdapterResult.ok(message="Reboot initiated")

    async def get_dhcp_static_mappings(self) -> AdapterResult:
        try:
            leases = await self._api.get_dhcp_leases()
            # ``dynamic=false`` means it's a static reservation. Use
            # _mt_bool so RouterOS 7.0/7.1 boolean responses also
            # filter correctly.
            static = [lease for lease in leases if not _mt_bool(lease.get("dynamic", "true"))]
            return AdapterResult.ok(data=static)
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # DNS overrides (import wizard)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dns_overrides(self) -> AdapterResult:
        try:
            static = await self._api.get_dns_static_entries()
            return AdapterResult.ok(data=static)
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Static routes (gateway API)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_static_routes(self) -> AdapterResult:
        try:
            routes = await self._api.get_routes()
            return AdapterResult.ok(data=routes)
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Services (gateway API)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_services(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_services())
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def restart_service(self, service_name: str) -> AdapterResult:
        """Direct-route entry point — threads ``self._direct_write_force``
        (default False) to the client, so a direct live restart is refused
        under ADAPTER_READ_ONLY. The sanctioned write path is the staged
        applier (client-direct, force=True), which does not use this method.

        MikroTik services are always-on; toggle disabled state.

        A naive disable-then-re-enable can lock the operator out of
        ``api``/``www-ssl``: if the re-enable fails for any reason
        (transient network blip, RouterOS spinning under load, breaker
        tripping) the service stays disabled. This is therefore hardened:
          1. A service that is off is left off: a restart is refused, not a
             way to switch on a service the operator turned off (telnet, ftp).
             It was enabled "idempotently".
          2. The service FreeSDN comes in through is refused: once it is off, the
             switch-on has no way to the router (E604).
          3. Re-enable is retried up to 3 times with exponential
             backoff before giving up.
          4. On final re-enable failure we emit a structured
             ``mikrotik.restart_service.LOCKED_OUT`` log line and
             return AdapterResult.fail, which says that the service is off.
        """
        try:
            services = await self._api.get_services()
            target = None
            for svc in services:
                if svc.get("name", "") == service_name:
                    target = svc
                    break
            if target is None:
                return AdapterResult.fail(f"Service {service_name} not found")
            if is_own_service(self._api, target):
                return AdapterResult.fail(
                    f"FreeSDN reaches this router through the {service_name} service: a "
                    "restart switches it off, and FreeSDN could not switch it on again. "
                    "Nothing was changed; restart it on the router itself",
                    error_code="CONFLICT",
                )

            sid = target.get(".id", "")
            state = target.get("disabled")
            if not (
                isinstance(state, bool)
                or (isinstance(state, str) and state.strip().lower() in _MT_BOOL_WORDS)
            ):
                # Read as "on", a service that was off was switched on.
                return AdapterResult.fail(
                    f"Service {service_name}'s on/off state is unreadable "
                    f"({state!r}); nothing was changed"
                )
            if _mt_bool(state):
                return AdapterResult.fail(
                    f"Service {service_name} is off on this router; a restart leaves it "
                    "off. Turn it on in RouterOS first",
                    error_code="CONFLICT",
                )

            # Step 1: disable. A disable RouterOS did not refuse (its answer lost, or
            # no acknowledgement) may have turned the service off: it is enabled
            # again all the same. Raising here left it off, the management service
            # with it.
            disable_unsettled: Exception | None = None
            try:
                await self._api.update_service(
                    sid, {"disabled": "true"}, force=self._direct_write_force
                )
            except Exception as exc:
                if write_refused(exc):
                    raise
                disable_unsettled = exc

            # Step 2: re-enable with bounded retries. Each retry uses
            # exponential backoff (0.5s, 1s, 2s) so transient breaker
            # holds and network blips don't trip the lock-out path
            # immediately.
            last_exc: Exception | None = None
            # Whether RouterOS surely has it off: it took the disable, and refused each
            # enable. One whose answer was lost may have been made.
            surely_off = disable_unsettled is None
            for attempt in range(3):
                if attempt > 0:
                    await asyncio.sleep(0.5 * (2 ** (attempt - 1)))
                try:
                    await self._api.update_service(
                        sid, {"disabled": "false"}, force=self._direct_write_force
                    )
                    last_exc = None
                    break
                except Exception as exc:  # noqa: BLE001 — caught + re-raised
                    last_exc = exc
                    surely_off = surely_off and write_refused(exc)
                    logger.warning(
                        "mikrotik.restart_service.re_enable_retry service=%s attempt=%d/3 error=%s",
                        service_name,
                        attempt + 1,
                        exc,
                    )

            if last_exc is not None:
                # A structured line that operations can grep for.
                logger.error(
                    "mikrotik.restart_service.LOCKED_OUT service=%s host=%s sure=%s error=%s",
                    service_name,
                    self.host,
                    surely_off,
                    last_exc,
                )
                state = "is off now" if surely_off else "may be off now"
                return AdapterResult.fail(
                    f"The {service_name} service {state}: the restart switched it off, and "
                    "switching it on again failed 3 times. Switch it on on the router "
                    f"(IP > Services). The last answer: {exception_text(last_exc)}",
                    error_code=None if surely_off else OUTCOME_UNKNOWN,
                )

            if disable_unsettled is not None:
                return AdapterResult.fail(
                    f"Service {service_name} is enabled, but RouterOS did not confirm "
                    f"that it was turned off first ({exception_text(disable_unsettled)}), "
                    "so it may not have restarted",
                    error_code=OUTCOME_UNKNOWN,
                )
            return AdapterResult.ok(message=f"Service {service_name} restarted")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Diagnostics
    # ═══════════════════════════════════════════════════════════════════════

    async def run_ping(self, target: str, **kwargs: Any) -> AdapterResult:
        # Diagnostics are sanctioned by the adapter (this method IS
        # the write-path entrypoint) so propagate force=True down to
        # the client — RouterOS' /tool/ping is a POST and the dual-
        # gate refuses it by default.
        try:
            count = kwargs.get("count", 4)
            results = await self._api.run_ping(target, count=count, force=True)
            return AdapterResult.ok(data={"results": results, "target": target})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def run_traceroute(self, target: str, **kwargs: Any) -> AdapterResult:
        try:
            results = await self._api.run_traceroute(target, force=True)
            return AdapterResult.ok(data={"results": results, "target": target})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    async def run_dns_lookup(self, hostname: str, **kwargs: Any) -> AdapterResult:
        """MikroTik doesn't have a dedicated DNS lookup tool — use ping with count=1."""
        try:
            results = await self._api.run_ping(hostname, count=1, force=True)
            return AdapterResult.ok(data={"results": results, "hostname": hostname})
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Backup
    # ═══════════════════════════════════════════════════════════════════════

    async def create_backup(self, **kwargs: Any) -> AdapterResult:
        """Distribution-engine entrypoint — passes force=True to the
        underlying client because this method IS the sanctioned write
        path; the dual-gate is enforced by the env var alone for
        distribution writes."""
        try:
            result = await self._api.create_backup(name="freesdn", force=self._direct_write_force)
            # Strip any password field that may echo back in the
            # response (RouterOS 7 returns an envelope of the saved
            # request body for /system/backup/save). The applied
            # response is persisted to ``adapter_pending_changes`` so
            # we do not want secrets at rest there.
            result = redact_secrets(result)
            return AdapterResult.ok(data=result, message="Backup created")
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # Firmware
    # ═══════════════════════════════════════════════════════════════════════

    async def get_firmware_info(self) -> AdapterResult:
        # CRIT-perf: parallelise 3 independent reads.
        try:
            resource, rb, packages = await asyncio.gather(
                self._api.get_system_resource(),
                self._api.get_system_routerboard(),
                self._api.get_packages(),
                return_exceptions=True,
            )

            def _ok(val: Any, fallback: Any) -> Any:
                return fallback if isinstance(val, BaseException) else val

            resource = _ok(resource, {})
            rb = _ok(rb, {})
            packages = _ok(packages, [])
            return AdapterResult.ok(
                data={
                    "current_version": resource.get("version", ""),
                    "factory_firmware": rb.get("factory-firmware", ""),
                    "current_firmware": rb.get("current-firmware", ""),
                    "upgrade_firmware": rb.get("upgrade-firmware", ""),
                    "packages": packages,
                }
            )
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # ARP (gateway API)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_arp_table(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_arp_table())
        except Exception as exc:
            return AdapterResult.fail(exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════════
    # ╔═══════════════════════════════════════════════════════════════════╗
    # ║  DISTRIBUTION ENGINE METHODS                                      ║
    # ║  Called by distribution_service.py via getattr(adapter, action)    ║
    # ╚═══════════════════════════════════════════════════════════════════╝
    # ═══════════════════════════════════════════════════════════════════════

    # ── helpers ───────────────────────────────────────────────────────────

    def _mk_bool(self, val: Any) -> str:
        """Convert Python bool to MikroTik string bool."""
        if isinstance(val, bool):
            return "true" if val else "false"
        return str(val).lower()

    @staticmethod
    def _safe_int(val: Any, default: int = 0) -> int:
        """Safely convert a MikroTik field value to int."""
        try:
            return int(val)
        except (ValueError, TypeError):
            return default

    async def _vlan_ifaces(self, vlan_id: int) -> list[dict[str, Any]]:
        """Every VLAN interface carrying ``vlan_id`` (one per parent at most)."""
        vlans = _rows(await self._api.get_vlan_interfaces(), "VLAN interface", "vlan-id", "name")
        return [v for v in vlans if self._safe_int(v.get("vlan-id", 0)) == vlan_id]

    async def _find_vlan_iface(self, vlan_id: int) -> dict[str, Any] | None:
        """An existing VLAN interface carrying vlan-id (the first: "is it there")."""
        found = await self._vlan_ifaces(vlan_id)
        return found[0] if found else None

    async def _addresses_on(self, iface_name: str) -> list[str]:
        """The ids of the IP addresses on ``iface_name``, read before anything is
        removed: a listing it cannot read fails the removal with nothing sent."""
        if not iface_name:
            return []
        return [
            str(row[".id"])
            for row in _rows(await self._api.get_ip_addresses(), "IP address", "interface")
            if row.get("interface") == iface_name
        ]

    async def _addresses_held_on(self, iface_name: str) -> list[Any] | None:
        """The IP addresses (with their prefix) on ``iface_name``; None when the listing
        cannot be read. A disabled or invalid address is not held: one kept from the
        other segment's subnet made that segment's network this one's (High)."""
        try:
            rows = _rows(await self._api.get_ip_addresses(), "IP address", "interface")
        except Exception as exc:  # noqa: BLE001 - unknown: the caller keeps what it cannot place
            logger.debug("IP address listing unreadable: %s", exc)
            return None
        held: list[Any] = []
        for row in rows:
            if row.get("interface") != iface_name:
                continue
            if _mt_bool(row.get("disabled")) or _mt_bool(row.get("invalid")):
                continue
            with contextlib.suppress(ValueError):
                held.append(ipaddress.ip_interface(str(row.get("address", "")).strip()))
        return held

    async def _left_on_a_gone_interface(
        self, rows: list[dict[str, Any]], ours: dict[str, str]
    ) -> dict[str, Any] | None:
        """The one of ``rows`` with the values ``ours`` that still names an interface
        somebody removed on the router; None without one, or with several.

        RouterOS keeps the VLAN's address and DHCP server when its interface is removed
        by hand, and gives them to no interface made again (E1539)."""
        found = [
            row
            for row in rows
            if dhcp_scopes.interface_is_gone(row.get("interface"))
            and _has_id(row)
            and all(_same_named(field, value, row.get(field)) for field, value in ours.items())
        ]
        if len(found) != 1:
            return None
        there = _rows(await self._api.get_interfaces(), "interface", "name")
        return None if found[0]["interface"] in {i.get("name") for i in there} else found[0]

    async def _address_left_behind(self, address: str) -> dict[str, Any] | None:
        """The row of ``address`` on an interface that is gone. None too when the router's
        addresses cannot be read: the VLAN then gets its address as a new row."""
        try:
            rows = _rows(await self._api.get_ip_addresses(), "IP address", "interface")
            return await self._left_on_a_gone_interface(rows, {"address": address})
        except Exception as exc:  # noqa: BLE001 - nothing depends on it
            logger.debug("IP address listing unreadable: %s", exc)
            return None

    async def _delete_addresses(self, address_ids: list[str], done: list[str] | None = None) -> int:
        """Delete the IP addresses ``address_ids``; how many went. Each one deleted is
        added to ``done`` as it goes."""
        for address_id in address_ids:
            await self._api.delete_ip_address(address_id, force=self._direct_write_force)
            if done is not None:
                done.append(address_id)
        return len(address_ids)

    async def _find_dhcp_server_for_interface(
        self, iface_name: str, listed: list[dict[str, Any]] | None = None
    ) -> dict[str, Any] | None:
        """The DHCP server on an interface, or None; ``listed`` gets every server listed.

        Two servers on the interface (RouterOS lists each under its own id, one of them
        perhaps disabled) are refused: the first match was taken, so a removal or a
        suppress acted on one and said the scope was handled while the other still
        served the VLAN (gate 10, G10-18).
        """
        # A server is found by its interface: one listed without its id is still there
        # (its removal then fails and says so).
        servers = _rows(
            await self._api.get_dhcp_servers(), "DHCP server", "interface", need_id=False
        )
        if listed is not None:
            listed.extend(servers)
        found = [s for s in servers if s.get("interface", "") == iface_name]
        if len(found) > 1:
            raise _AmbiguousDhcpServerError(
                f"{len(found)} DHCP servers are on {iface_name}; nothing was changed: keep "
                "the one you mean on the router and remove the others"
            )
        return found[0] if found else None

    async def _resolve_dhcp_interface(
        self, interface: str, seen: dict[str, list[str]] | None = None
    ) -> str:
        """The router's interface for a DHCP scope the distribution names ``vlan<id>``.

        The distribution engine calls the brain's VLAN interface ``vlan<id>``; on MikroTik
        that interface carries the VLAN's own name (``create_vlan_interface``), so RouterOS
        refused the scope's DHCP server ("input does not match any value of interface",
        seen on the lab CHR) and no MikroTik brain ever served DHCP on a distributed VLAN.
        An interface of exactly that name wins; otherwise ``vlan<id>`` is the one VLAN
        interface carrying that tag (several: refused, nothing written).

        ``seen["carrying"]`` gets the names of every VLAN interface with the tag, when
        the listing was read.
        """
        match = re.fullmatch(r"vlan(\d{1,4})", interface)
        if match is None:
            return interface
        parent = self.config.get("parent_interface")
        if parent:
            # The VLAN interface is the one on the parent the gateway's settings name,
            # where tier 1 made or found it: resolved by name first, a ``vlan20`` on
            # another port (another segment sharing the tag) got the scope (12-18
            # review, High).
            tag = int(match.group(1))
            tagged = [
                v
                for v in _rows(
                    await self._api.get_vlan_interfaces(), "VLAN interface", "vlan-id", "name"
                )
                if self._safe_int(v.get("vlan-id", 0)) == tag
            ]
            if seen is not None:
                seen["carrying"] = [str(v.get("name", "")) for v in tagged]
            on_parent = [
                str(v.get("name", "")) for v in tagged if str(v.get("interface")) == parent
            ]
            if len(on_parent) == 1:
                return on_parent[0]
            raise _AmbiguousVlanError(
                f"{len(on_parent)} VLAN interfaces carry VLAN {tag} on {parent}, the parent "
                "the gateway's settings name; nothing was changed"
            )
        interfaces = _rows(await self._api.get_interfaces(), "interface", "name")
        named = any(row.get("name") == interface for row in interfaces)
        if named and seen is None:
            return interface
        tag = int(match.group(1))
        try:
            carrying = [
                str(v.get("name", ""))
                for v in _rows(
                    await self._api.get_vlan_interfaces(), "VLAN interface", "vlan-id", "name"
                )
                if self._safe_int(v.get("vlan-id", 0)) == tag
            ]
        except Exception:
            if named:
                return interface  # which others carry the tag stays unknown
            raise
        if seen is not None:
            seen["carrying"] = list(carrying)
        if named:
            return interface
        if len(carrying) > 1:
            raise _AmbiguousVlanError(
                f"{len(carrying)} VLAN interfaces carry VLAN {tag} ({', '.join(carrying)}); "
                "nothing was changed"
            )
        return carrying[0] if carrying else interface

    async def _find_pool_by_name(
        self, pool_name: str, ids: set[str] | None = None
    ) -> dict[str, Any] | None:
        """Find IP pool by name; ``ids`` gets every pool's id the listing names."""
        pools = _rows(await self._api.get_ip_pools(), "address pool", "name")
        if ids is not None:
            ids.update(str(p[".id"]) for p in pools)
        for p in pools:
            if p.get("name", "") == pool_name:
                return p
        return None

    async def _find_dhcp_network_for_subnet(
        self, subnet: str, ids: set[str] | None = None
    ) -> dict[str, Any] | None:
        """Find DHCP network by subnet address; ``ids`` gets every network's id the
        listing names."""
        networks = _rows(await self._api.get_dhcp_networks(), "DHCP network", "address")
        if ids is not None:
            ids.update(str(n[".id"]) for n in networks)
        for n in networks:
            # As the add's check reads it: 10.40.0.7/24 is the network 10.40.0.0/24
            # (a reapply added a second network).
            if _same_named("address", subnet, n.get("address", ""), network=True):
                return n
        return None

    async def _answers_to_change(
        self,
        server: dict[str, Any],
        *,
        interface: str,
        subnet: str,
        dns_servers: list[str] | None,
        domain_name: str | None,
        lease_time: int | None,
    ) -> tuple[
        list[tuple[Callable[..., Awaitable[Any]], str, dict[str, str]]], str, dict[str, list[str]]
    ]:
        """The writes that make a scope that is there hand out what is asked for, what to
        say of it (E527: it was answered "already exists" and kept the old ones), and what
        is cleared once they are done (``_cleared``). Only FreeSDN's own server and network
        are changed; what someone else made is left, and the step says so."""
        network: dict[str, Any] = {}
        if subnet and not (dns_servers is None and domain_name is None):
            network = await self._find_dhcp_network_for_subnet(subnet) or {}
        lease: dict[str, str] = {}
        if lease_time and wireguard.duration_seconds(server.get("lease-time")) != lease_time:
            lease["lease-time"] = _lease_text(lease_time)
        ours = server.get("name") == f"FreeSdn_{interface}"
        our_network = ours and network.get("comment") == f"FreeSdn managed – {interface}"
        writes: list[tuple[Callable[..., Awaitable[Any]], str, dict[str, str]]] = []
        updated: list[str] = []
        left: list[str] = []
        held: dict[str, Any] = {}
        for row, mine, values, write in (
            (
                network,
                our_network,
                _changed_answers(network, dns_servers, domain_name),
                self._api.update_dhcp_network,
            ),
            (server, ours, lease, self._api.update_dhcp_server),
        ):
            row_id = str(row.get(".id") or "") if mine else ""
            if values and row_id:
                writes.append((write, row_id, values))
            held.update({**row, **values} if row_id else row)
            for key, value in values.items():
                before, after = str(row.get(key) or "none set"), value or "none set"
                if row_id:
                    updated.append(f"{_ANSWERS[key]} now {after} (before: {before})")
                else:
                    left.append(_answer_left(key, row, value))
        said = []
        if updated:
            said.append("the scope was there before and was updated: " + ", ".join(updated))
        if left:
            said.append(_left_as_is(interface, left))
        cleared = _cleared(held, dns_servers, domain_name, lease_time)
        return writes, "; ".join(said), cleared

    async def _write_answers(
        self, write: Callable[..., Awaitable[Any]], row_id: str, values: dict[str, str]
    ) -> None:
        """One write on a scope's row. A refusal of one that clears something says what was
        not cleared: RouterOS's own words name neither the field nor the empty value."""
        try:
            await write(row_id, values, force=self._direct_write_force)
        except MikroTikAPIError as exc:
            emptied = [_ANSWERS[k] for k, v in values.items() if v == "" and k in _ANSWERS]
            if emptied and write_refused(exc):
                raise MikroTikAPIError(
                    f"the router did not clear the {' and the '.join(emptied)} (it kept what "
                    f"it had): {exc}",
                    error_code=exc.error_code,
                    details=exc.details,
                ) from exc
            raise

    async def _resolve_parent_interface(self) -> str:
        """Auto-detect the best parent interface for VLAN sub-interfaces.

        Raises ``AdapterError`` (typed, breaker-aware) when no
        running bridge or ethernet is available so VLAN
        distribution fails fast at the adapter layer rather than
        silently writing a VLAN onto a hard-coded ``ether1`` that
        may not exist on the target device. The previous fallback
        was load-bearing for tests and brand-new devices but
        masked real network misconfig.
        """
        ifaces = await self._api.get_interfaces()
        # Prefer bridge interface (most common for MikroTik VLAN trunking).
        # _mt_bool tolerates RouterOS 7.0/7.1 Python-bool "running" AND
        # the 7.2+ "true"/"false" string shape (the previous string-only
        # check returned False on 7.0/7.1 and the resolver fell through
        # to ethernet, sometimes picking the wrong physical port).
        for iface in ifaces:
            if iface.get("type") == "bridge" and _mt_bool(iface.get("running")):
                return iface.get("name", "bridge1")
        # No bridge: a running ethernet port, and not the one that leads out while
        # another runs. The first running port alone put the VLAN, its gateway
        # address and DHCP server on the uplink: on the lab CHR (2026-12-09) ether1
        # carries the default route and FreeSDN's own management address, ether2 the
        # LAN. A router with one port (a router on a stick) keeps it.
        ethers = [
            str(iface.get("name") or "ether1")
            for iface in ifaces
            if iface.get("type") == "ether" and _mt_bool(iface.get("running"))
        ]
        if len(ethers) > 1:
            uplinks = await self._uplink_interfaces()
            inside = [name for name in ethers if name not in uplinks]
            if inside:
                return inside[0]
        if ethers:
            return ethers[0]
        raise AdapterError(
            "MikroTik: cannot auto-resolve parent interface for VLAN "
            "distribution — no running bridge or ethernet interface "
            "found. Pass parent_if explicitly or fix the device's "
            "interface state.",
            adapter_id="mikrotik",
        )

    async def _uplink_interfaces(self) -> set[str]:
        """The interfaces that lead out of the router: the active default route's, a
        DHCP client's and the WAN interface list's. A read that fails names none, so
        the resolver falls back to the first running port, as before."""
        names: set[str] = set()
        with contextlib.suppress(Exception):
            hops: list[str] = []
            for route in await self._api.get_routes():
                if str(route.get("dst-address") or "") != "0.0.0.0/0":
                    continue
                if not _mt_bool(route.get("active")):
                    continue
                gateway = str(route.get("immediate-gw") or route.get("gateway") or "")
                hop, _, iface = gateway.partition("%")
                if iface:
                    names.add(iface)
                    continue
                try:
                    ipaddress.ip_address(hop)
                except ValueError:
                    if hop:
                        names.add(hop)  # the gateway is an interface (pppoe-out1)
                    continue
                hops.append(hop)
            if hops:
                for row in await self._api.get_ip_addresses():
                    with contextlib.suppress(ValueError):
                        net = ipaddress.ip_interface(str(row.get("address"))).network
                        if any(ipaddress.ip_address(hop) in net for hop in hops):
                            names.add(str(row.get("interface")))
        with contextlib.suppress(Exception):
            for row in await self._api.get("/ip/dhcp-client"):
                if row.get("interface") and not _mt_bool(row.get("disabled")):
                    names.add(str(row["interface"]))
        with contextlib.suppress(Exception):
            for row in await self._api.get("/interface/list/member"):
                if str(row.get("list") or "").upper() == "WAN" and row.get("interface"):
                    names.add(str(row["interface"]))
        return names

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
        Distribution-engine entrypoint — passes force=True to the
        underlying client because this method IS the sanctioned write
        path; the dual-gate is enforced by the env var alone for
        distribution writes.

        Create a VLAN sub-interface on MikroTik.

        Called by the distribution engine (Tier 1).

        Steps:
          1. Create /interface/vlan with vlan-id on parent interface
          2. Add /ip/address with gateway_ip on the new VLAN interface

        MikroTik changes take effect immediately — no commit step.
        """
        if not 1 <= vlan_id <= 4094:
            return AdapterResult.fail(
                f"VLAN tag {vlan_id} out of range 1-4094",
                error_code="INVALID_VLAN_TAG",
            )
        made = False  # the interface exists: a later failure leaves part of it
        iface_id: str | None = None
        try:
            # Check for duplicate. The listing's ids are rows the add cannot have
            # made.
            listing = _rows(
                await self._api.get_vlan_interfaces(), "VLAN interface", "vlan-id", "name"
            )
            known = {str(v[".id"]) for v in listing}
            tagged = [v for v in listing if self._safe_int(v.get("vlan-id", 0)) == vlan_id]
            # The parent the gateway's settings name comes before a guess, as for
            # OPNsense and OpenWrt; it was dropped (12-17 evening logic review).
            parent = (
                parent_if
                or self.config.get("parent_interface")
                or await self._resolve_parent_interface()
            )
            if tagged:
                # Only an interface with the tag on the parent this VLAN goes on is its
                # own. One on another parent is another segment that shares the number:
                # taken as the VLAN's, its DHCP server was the one the distribution
                # turned off.
                existing = next((v for v in tagged if str(v.get("interface")) == parent), None)
                if existing is None and any(
                    not _usable("interface", v.get("interface")) for v in tagged
                ):
                    return AdapterResult.fail(
                        f"RouterOS listed a VLAN {vlan_id} interface without its parent; "
                        "nothing was changed"
                    )
                if existing is None:
                    elsewhere = ", ".join(
                        sorted(f"{v.get('name')} on {v.get('interface')}" for v in tagged)
                    )
                    return AdapterResult.fail(
                        f"VLAN {vlan_id} is already on this router on another parent "
                        f"({elsewhere}), not on {parent}; nothing was changed",
                        error_code="VLAN_ON_ANOTHER_PARENT",
                    )
                note = ""
                if gateway_ip and subnet:
                    addr = f"{gateway_ip}/{subnet.partition('/')[2] or '24'}"
                    refusal, note = await self._address_existing_vlan(existing, vlan_id, addr)
                    if refusal is not None:
                        return refusal
                return AdapterResult.ok(
                    data={
                        "id": existing.get(".id"),
                        "vlan_id": vlan_id,
                        "already_existed": True,
                        **({"left_in_place": note} if note else {}),
                    },
                    message=f"VLAN {vlan_id} already exists" + (f"; {note}" if note else ""),
                )

            iface_name = name or f"vlan{vlan_id}"
            address = (
                f"{gateway_ip}/{subnet.partition('/')[2] or '24'}" if gateway_ip and subnet else ""
            )
            # The address of the VLAN whose interface was removed by hand goes onto the new
            # one: added beside it, the old row stayed on the router for good.
            left = await self._address_left_behind(address) if address else None

            # 1. Create the VLAN interface
            vlan_data: dict[str, Any] = {
                "name": iface_name,
                "vlan-id": str(vlan_id),
                "interface": parent,
            }
            if description:
                vlan_data["comment"] = description
            result = await self._api.add_vlan_interface(
                iface_name,
                vlan_id,
                parent,
                comment=description if description else "",
                force=self._direct_write_force,
            )
            made = True  # answered: the interface may be on the router
            # Its tag too: a row answered for another tag is not the one asked for.
            iface_id = _created_id(
                result,
                "VLAN interface",
                sent={"name": iface_name, "interface": parent, "vlan-id": str(vlan_id)},
                known=known,
            )

            # 2. Assign IP address if provided
            ip_result = None
            if left is not None:
                ip_result = await self._api.update_ip_address(
                    left[".id"],
                    {"interface": iface_name, "disabled": "false"},
                    force=self._direct_write_force,
                )
            elif address:
                ip_result = await self._api.add_ip_address(
                    address, iface_name, force=self._direct_write_force
                )
                _created_id(
                    ip_result, "address", sent={"address": address, "interface": iface_name}
                )

            return AdapterResult.ok(
                data={
                    "vlan_id": vlan_id,
                    "interface_name": iface_name,
                    # What it made, its id on the router and its parent: an undo
                    # removes this interface only, never another carrying the tag (a
                    # brain's as a limb's).
                    "made": "vlan_interface",
                    "interface_id": iface_id,
                    "parent": parent,
                    "address": address or None,
                    "vlan_result": result,
                    "ip_result": ip_result,
                },
                message=f"VLAN {vlan_id} interface created on {parent}",
            )
        except Exception as exc:
            if not isinstance(exc, AdapterReadOnlyError) and (made or answer_lost(exc)):
                # The interface exists (its address did not follow), or the answer
                # to a write was lost: part of it may be on the router. What it made
                # stays with the unresolved change, for the check that follows (its id
                # was lost from the answer).
                return AdapterResult(
                    success=False,
                    data=(
                        {
                            "vlan_id": vlan_id,
                            "interface_name": iface_name,
                            "made": "vlan_interface",
                            "interface_id": iface_id,
                            "parent": parent,
                        }
                        if iface_id
                        else None
                    ),
                    error=f"Failed to create VLAN {vlan_id}: {exception_text(exc)}; part of it "
                    "may be on this router: check it",
                    error_code=OUTCOME_UNKNOWN,
                )
            return AdapterResult.fail(f"Failed to create VLAN {vlan_id}: {exception_text(exc)}")

    async def _address_existing_vlan(
        self, vlan: dict[str, Any], vlan_id: int, address: str
    ) -> tuple[AdapterResult | None, str]:
        """See to it that the interface of a VLAN that is there already has ``address``.

        Any interface with the tag was reported as there, whatever address it had: the
        distribution read done while the VLAN's DHCP server named a gateway the router was
        not (E1481; E214 was the same on pfSense). One without an address gets it, and the
        note says so: undoing the distribution leaves the interface, and that address on
        it. One with another address is refused and named, never changed: it is somebody's."""
        name = str(vlan.get("name"))
        held = [
            row
            for row in _rows(await self._api.get_ip_addresses(), "IP address", "interface")
            if row.get("interface") == name
        ]
        used = [r for r in held if not (_mt_bool(r.get("disabled")) or _mt_bool(r.get("invalid")))]
        if any(_same_named("address", address, row.get("address")) for row in used):
            return None, ""
        if held:
            has = ", ".join(
                str(row.get("address")) + ("" if row in used else " (not in use)") for row in held
            )
            return (
                AdapterResult.fail(
                    f"VLAN {vlan_id} is there already on interface {name} with {has}, not "
                    f"{address}; nothing was changed. Give the interface that address on the "
                    "router (IP > Addresses), or remove the one it has, and try again",
                    error_code="VLAN_EXISTS",
                ),
                "",
            )
        added = await self._api.add_ip_address(address, name, force=self._direct_write_force)
        _created_id(added, "address", sent={"address": address, "interface": name})
        return None, f"its interface {name} had no address and now has {address}"

    async def vlan_removal_problem(
        self, vlan_id: int | None = None, *, iface_id: str | None = None, **_: Any
    ) -> str | None:
        """Why the VLAN interface ``iface_id`` that a distribution made has to stay, else None:
        somebody made a DHCP server on it, which serves nobody without it. The undo asks before
        its first write, and again right before it deletes the interface."""
        if not iface_id:
            return None
        listed = _rows(await self._api.get_vlan_interfaces(), "VLAN interface", "name")
        name = next(
            (v["name"] for v in listed if _id_key(str(v.get(".id"))) == _id_key(iface_id)), None
        )
        if name is None:
            return None
        theirs = [
            str(s.get("name", ""))
            for s in _rows(await self._api.get_dhcp_servers(), "DHCP server")
            if s.get("interface") == name and not str(s.get("name", "")).startswith("FreeSdn_")
        ]
        if not theirs:
            return None
        return (
            f"the DHCP server {', '.join(theirs)} on VLAN interface {name} is not FreeSDN's. "
            "Remove that server on the router, then retry this removal"
        )

    async def delete_vlan_interface(
        self,
        vlan_id: int | None = None,
        *,
        iface_id: str | None = None,
        parent: str | None = None,
    ) -> AdapterResult:
        """
        Distribution-engine entrypoint — passes force=True to the
        underlying client because this method IS the sanctioned write
        path; the dual-gate is enforced by the env var alone for
        distribution writes.

        Delete a VLAN sub-interface from MikroTik.

        Called by the distribution engine (rollback) with vlan_id, or with the
        ``iface_id`` (and ``parent``) the interface's create answered. Removes the VLAN
        interface and its IP addresses. By id, it removes that interface only while it
        still has the tag and parent it was made with: one gone is already absent, one
        that changed is refused, and another carrying the tag is never looked for.
        """
        touched = False  # a removal was sent
        # What a removal did: an address it deleted. A refusal of the first delete
        # (nothing gone) is a refusal, not an unknown outcome.
        deleted: list[str] = []
        try:
            if iface_id:
                if not _canonical_id(iface_id):
                    return AdapterResult.fail(
                        f"{iface_id!r} is not a RouterOS id; nothing was deleted",
                        error_code="INVALID_IDENTIFIER",
                    )
                if vlan_id is not None and vlan_tag(vlan_id) is None:
                    # an expected tag that is not a tag skipped
                    # the comparison below.
                    return AdapterResult.fail(
                        f"{vlan_id!r} is not a VLAN tag (1 to 4094); nothing was deleted",
                        error_code="INVALID_VLAN_ID",
                    )
                # Direct deletion by .id, with the addresses on it.
                listed = _rows(await self._api.get_vlan_interfaces(), "VLAN interface", "name")
                # Found as RouterOS reads an id (either case), deleted as it lists it:
                # an id answered as ``*1a`` and listed as ``*1A`` read as gone, and
                # the interface stayed.
                row = next(
                    (v for v in listed if _id_key(str(v.get(".id"))) == _id_key(iface_id)),
                    None,
                )
                if row is None:
                    # Removed by hand: its addresses stay, and name it by this id.
                    left_over = [
                        str(a[".id"])
                        for a in _rows(
                            await self._api.get_ip_addresses(), "IP address", "interface"
                        )
                        if _id_key(str(a.get("interface"))) == _id_key(iface_id)
                    ]
                    touched = bool(left_over)
                    removed = await self._delete_addresses(left_over, deleted)
                    again = [
                        str(v.get("name", ""))
                        for v in listed
                        if vlan_id is not None
                        and vlan_tag(v.get("vlan-id")) == vlan_tag(vlan_id)
                        and parent in (None, v.get("interface"))
                    ]
                    return AdapterResult.ok(
                        data={
                            "vlan_id": vlan_id,
                            "already_absent": True,
                            **dhcp_scope_notes.another_vlan(vlan_id, again),
                            **({"addresses_deleted": removed} if removed else {}),
                        },
                        message=f"VLAN interface {iface_id} already absent",
                    )
                # The tag as ``vlan_tag`` reads it (1 to 4094, never ``40.5`` as 40):
                # one it cannot read is not the tag the interface was made with.
                changed = [
                    what
                    for what, made_with, now in (
                        (
                            "tag",
                            None if vlan_id is None else vlan_tag(vlan_id),
                            vlan_tag(row.get("vlan-id")),
                        ),
                        ("parent", parent, row.get("interface")),
                    )
                    if made_with is not None and made_with != now
                ]
                if changed:
                    return AdapterResult.fail(
                        f"VLAN interface {iface_id} has another {' and '.join(changed)} "
                        "than it was made with (or one FreeSDN cannot read); nothing was "
                        "deleted: remove it on the router if it should go",
                        error_code="VLAN_INTERFACE_CHANGED",
                    )
                addresses = await self._addresses_on(str(row.get("name", "")))
                touched = True
                removed = await self._delete_addresses(addresses, deleted)
                await self._api.delete_vlan_interface(
                    str(row[".id"]), force=self._direct_write_force
                )
                return AdapterResult.ok(
                    data={"addresses_deleted": removed},
                    message=f"VLAN interface {iface_id} deleted",
                )

            if vlan_id is None:
                return AdapterResult.fail("Either vlan_id or iface_id is required")

            matches = [
                v
                for v in _rows(
                    await self._api.get_vlan_interfaces(), "VLAN interface", "vlan-id", "name"
                )
                if self._safe_int(v.get("vlan-id", 0)) == vlan_id
            ]
            if len(matches) > 1:
                return AdapterResult.fail(
                    f"{len(matches)} VLAN interfaces carry VLAN {vlan_id}; nothing was "
                    "deleted: remove the one you mean on the router",
                    error_code="AMBIGUOUS_VLAN",
                )
            existing = matches[0] if matches else None
            if not existing:
                return AdapterResult.ok(
                    data={"vlan_id": vlan_id, "already_absent": True},
                    message=f"VLAN {vlan_id} already absent",
                )

            iface_name = existing.get("name", "")
            mt_id = existing.get(".id", "")

            # Every address on it first: RouterOS keeps an address whose interface
            # is deleted (an invalid entry), and only the first one went before.
            addresses = await self._addresses_on(iface_name)
            touched = True
            removed = await self._delete_addresses(addresses, deleted)

            # Remove the VLAN interface
            await self._api.delete_vlan_interface(mt_id, force=self._direct_write_force)

            return AdapterResult.ok(
                data={
                    "vlan_id": vlan_id,
                    "interface_name": iface_name,
                    "addresses_deleted": removed,
                },
                message=f"VLAN {vlan_id} interface deleted",
            )
        except Exception as exc:
            if not touched:
                # Only read so far (the interface, the addresses on it): nothing was
                # sent, so even a read that timed out is a plain failure.
                return AdapterResult.fail(f"Failed to delete VLAN {vlan_id}: {exception_text(exc)}")
            return _write_failure(f"Failed to delete VLAN {vlan_id}", exc, bool(deleted))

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
    ) -> AdapterResult:
        """
        Distribution-engine entrypoint — passes force=True to the
        underlying client because this method IS the sanctioned write
        path; the dual-gate is enforced by the env var alone for
        distribution writes.

        Create a DHCP scope on MikroTik.

        Called by the distribution engine (Tier 2).

        MikroTik DHCP requires three components:
          1. IP pool (address range)
          2. DHCP network (subnet, gateway, DNS)
          3. DHCP server (binds pool to interface)

        ``dns_servers``, ``domain_name`` and ``lease_time`` are each judged by itself. None:
        nobody set it, and a scope that is there keeps what it has. A new one is sent no
        DNS servers and no domain (clients get the router's own answer), and a lease of a
        day. An empty list or name clears it on the router. A lease time has no empty value:
        a DHCP server always has one, and a day clears it. ``cleared`` in the answer names
        those of the three that were to be cleared and that the scope does not have now.
        """
        # Track each successfully-created RouterOS row so we can
        # roll back on partial failure. RouterOS doesn't have a
        # transactional create across pool/network/server, so we
        # implement compensating deletes ourselves; a half-built
        # scope on a production router would silently leak addresses
        # or shadow another DHCP scope's pool.
        created: list[tuple[str, str]] = []
        updated = False  # a row taken up was changed: not undone on a failure
        try:
            # The names (pool, server, network comment) keep the engine's name, so
            # delete_dhcp_scope finds them by it; the server sits on the router's.
            router_iface = await self._resolve_dhcp_interface(interface)
            # Check for existing DHCP server on this interface
            servers: list[dict[str, Any]] = []
            existing = await self._find_dhcp_server_for_interface(router_iface, servers)
            pool_name = f"FreeSdn_{interface}_pool"
            server_name = f"FreeSdn_{interface}"
            if existing and (existing.get("name"), existing.get("address-pool")) != (
                server_name,
                pool_name,
            ):
                # Someone else's server, or one given another pool: its range stays.
                writes, note, cleared = await self._answers_to_change(
                    existing,
                    interface=interface,
                    subnet=subnet,
                    dns_servers=dns_servers,
                    domain_name=domain_name,
                    lease_time=lease_time,
                )
                for write, row_id, values in writes:
                    await self._write_answers(write, row_id, values)
                    updated = True
                return AdapterResult.ok(
                    data={
                        "id": existing.get(".id"),
                        # There before this call, whatever was set in it: undoing the
                        # step must not delete it. The step's reason is read from
                        # ``left_in_place``.
                        "already_existed": True,
                        **cleared,
                        **({"left_in_place": note} if note else {}),
                    },
                    message=f"DHCP server already exists on {interface}"
                    + (f"; {note}" if note else ""),
                )
            # The engine's own server stays; its pool and network are brought to the
            # values asked for below (E213: a changed range was answered "already
            # exists", and the VLAN kept handing out the old one).
            # The names keep the engine's ``vlan<id>`` while the server goes on the tag on
            # the configured parent: a pool of that name serving the server on another
            # interface (another segment sharing the tag) is that segment's, and taking it
            # up changed its range (12-18 recheck). Refused before anything is written.
            # The engine's own server on an interface that is gone is no other segment's:
            # the VLAN's interface was removed on the router, and FreeSDN made it again. The
            # server goes onto the new one, with the reservations tied to it.
            left_server = None
            if existing is None:
                left_server = await self._left_on_a_gone_interface(
                    servers, {"name": server_name, "address-pool": pool_name}
                )
            elsewhere = _pool_served_elsewhere(
                [row for row in servers if row is not left_server], pool_name, router_iface
            )
            if elsewhere is not None:
                raise _PoolOfAnotherServerError(
                    f"the address pool {pool_name} serves the DHCP server on {elsewhere}, "
                    "another interface; nothing was changed"
                )

            # Each add answers with the row it made (``_created_id``: ``.id``, or ``ret``
            # from RouterOS 7.5 and earlier), so a rollback walks a complete ``created``
            # list; one answered without either may be on the router.
            # A person who removes only the server on the router (Winbox "remove" on
            # the server row) leaves the engine's pool and DHCP network behind. They
            # are taken up again, not added twice: RouterOS refuses a second pool of
            # the name ("pool with such name exists", lab CHR 2026-12-10), so a drift
            # reapply failed. Rows taken up are not this call's to roll back.
            reused: list[str] = []
            # What the engine's own scope handed out before this call changed it, for
            # the step: its undo leaves the scope, and said no more (E213).
            before: dict[str, str] = {}
            after: dict[str, str] = {}

            # 1. Create IP pool
            pool_range = f"{range_start}-{range_end}"
            pool_ids: set[str] = set()
            pool = await self._find_pool_by_name(pool_name, pool_ids)
            if pool is None:
                pool_resp = await self._api.add_ip_pool(
                    pool_name, pool_range, force=self._direct_write_force
                )
                created.append(
                    (
                        "pool",
                        _created_id(
                            pool_resp, "address pool", sent={"name": pool_name}, known=pool_ids
                        ),
                    )
                )
            else:
                reused.append("pool")
                if pool.get("ranges") != pool_range:
                    await self._api.update_ip_pool(
                        pool[".id"], {"ranges": pool_range}, force=self._direct_write_force
                    )
                    # Acknowledged: a refusal changed nothing; a lost answer is an
                    # unknown outcome by itself (``_write_failure``).
                    updated = True
                    before["range"], after["range"] = str(pool.get("ranges")), pool_range

            # 2. Create DHCP network
            net_data: dict[str, Any] = {}
            if subnet:
                net_data["address"] = subnet
            if gateway:
                net_data["gateway"] = gateway
            if dns_servers:
                net_data["dns-server"] = ",".join(dns_servers)
            if domain_name:
                net_data["domain"] = domain_name
            if ntp_servers:
                net_data["ntp-server"] = ",".join(ntp_servers)
            net_data["comment"] = f"FreeSdn managed – {interface}"
            net_ids: set[str] = set()
            network = (
                await self._find_dhcp_network_for_subnet(net_data["address"], net_ids)
                if net_data.get("address")
                else None
            )
            held: dict[str, Any] = network or {}  # a new one is sent nothing to clear
            left = ""
            if network is not None:
                # One network per subnet: a second row for it would leave RouterOS
                # to pick either. The engine's own row is brought to the canonical
                # values; a row someone else made for the subnet is left as it is.
                reused.append("network")
                answers = _changed_answers(network, dns_servers, domain_name)
                if network.get("comment") == net_data["comment"]:
                    # The network as the lookup found it (10.40.0.7/24 is 10.40.0.0/24)
                    # is no change: patched, a refused server add after it read as an
                    # unknown outcome.
                    changed = {
                        k: v
                        for k, v in net_data.items()
                        if network.get(k) != v
                        and not (
                            k == "address" and _same_named(k, v, network.get(k, ""), network=True)
                        )
                    }
                    # What was cleared is not in ``net_data``, so the row kept it.
                    changed.update(answers)
                    if changed:
                        await self._write_answers(
                            self._api.update_dhcp_network, network[".id"], changed
                        )
                        updated = True
                        for field, part in (("gateway", "gateway"), *_ANSWERS.items()):
                            if field in changed:
                                before[part] = str(network.get(field) or "none set")
                                after[part] = str(changed[field] or "none set")
                    held = {**network, **changed}
                elif answers:
                    left = _left_as_is(
                        interface, [_answer_left(k, network, v) for k, v in answers.items()]
                    )
            elif net_data.get("address"):
                net_resp = await self._api.add_dhcp_network(
                    net_data, force=self._direct_write_force
                )
                created.append(
                    (
                        "network",
                        _created_id(
                            net_resp, "DHCP network", sent=net_data, known=net_ids, network=True
                        ),
                    )
                )

            if existing:
                # The lease time is the server's, and the last of the three to be set.
                writes, _, _ = await self._answers_to_change(
                    existing,
                    interface=interface,
                    subnet="",
                    dns_servers=None,
                    domain_name=None,
                    lease_time=lease_time,
                )
                held_lease = str(existing.get("lease-time") or "")
                for write, row_id, values in writes:
                    await self._write_answers(write, row_id, values)
                    updated = True
                    before["lease time"] = held_lease or "none set"
                    after["lease time"] = held_lease = values["lease-time"]
                changes = dhcp_scope_notes.changes_text(before, after, list(after))
                notes = [dhcp_scope_notes.changed_note(interface, changes)] if changes else []
                noted = dhcp_scope_notes.noted([*notes, *([left] if left else [])])
                return AdapterResult.ok(
                    data={
                        "id": existing.get(".id"),
                        "already_existed": True,
                        **_cleared(
                            {**held, "lease-time": held_lease},
                            dns_servers,
                            domain_name,
                            lease_time,
                        ),
                        **noted,
                    },
                    message="; ".join(
                        [
                            f"The DHCP scope on {interface} now hands out {pool_range}"
                            if updated or created
                            else f"DHCP server already exists on {interface}",
                            *noted.values(),
                        ]
                    ),
                )

            # 3. Create DHCP server
            server_data: dict[str, Any] = {
                "name": server_name,
                "interface": router_iface,
                "address-pool": pool_name,
                "lease-time": _lease_text(lease_time or _NEW_SCOPE_LEASE),
                "disabled": "false",
            }
            if left_server is not None:
                if lease_time is None and left_server.get("lease-time"):
                    server_data["lease-time"] = str(left_server["lease-time"])  # keeps its own
                result = await self._api.update_dhcp_server(
                    left_server[".id"], server_data, force=self._direct_write_force
                )
                reused.append("server")
            else:
                result = await self._api.add_dhcp_server(
                    server_data, force=self._direct_write_force
                )
                created.append(("server", _created_id(result, "DHCP server", sent=server_data)))

            return AdapterResult.ok(
                data={
                    "interface": interface,
                    "router_interface": router_iface,
                    "pool_name": pool_name,
                    "server_name": server_name,
                    "range": pool_range,
                    "result": result,
                    "reused": reused,
                    **_cleared({**held, **server_data}, dns_servers, domain_name, lease_time),
                    **({"left_in_place": left} if left else {}),
                },
                message=f"DHCP scope created on {interface}" + (f"; {left}" if left else ""),
            )
        except _AmbiguousVlanError as exc:
            return AdapterResult.fail(
                f"Failed to create DHCP scope on {interface}: {exception_text(exc)}",
                error_code=exc.code,
            )
        except Exception as exc:
            # A refusal after rows were made and removed again left nothing; an add
            # answered without its row, or a lost answer, may have (``_write_failure``).
            removed = await self._rollback_dhcp_scope(created)
            return _write_failure(
                f"Failed to create DHCP scope on {interface}", exc, updated or not removed
            )

    async def _rollback_dhcp_scope(self, created: list[tuple[str, str]]) -> bool:
        """Best-effort delete of partial DHCP-scope creates: True when every row
        was removed again.

        Walks ``created`` in reverse so we tear down in the opposite
        order from which the rows were added. Each delete swallows
        its own error — we never let a rollback failure mask the
        original exception that triggered it. Logged at WARNING so
        an operator can see what got orphaned if cleanup fails.
        """
        removed = True
        for kind, row_id in reversed(created):
            try:
                # Each delete removes a row this same call made (by the id its add
                # answered): a scope made and removed again made nothing.
                with undoing_own_writes(1):
                    if kind == "pool":
                        await self._api.delete_ip_pool(row_id, force=self._direct_write_force)
                    elif kind == "network":
                        await self._api.delete_dhcp_network(row_id, force=self._direct_write_force)
                    elif kind == "server":
                        await self._api.delete_dhcp_server(row_id, force=self._direct_write_force)
            except Exception as cleanup_exc:
                removed = False
                logger.warning(
                    "DHCP scope rollback partial: %s id=%s did not delete cleanly: %s",
                    kind,
                    row_id,
                    cleanup_exc,
                )
        return removed

    async def _handed_out_otherwise(
        self, server: dict[str, Any] | None, own_pool: str, made: str
    ) -> str | None:
        """What the engine's DHCP server (or, once that is gone, its address pool) hands out
        now, where that is not the range ``made`` from the pool FreeSDN gave it. None for a
        pool that is gone: nothing is handed out, and nobody chose that range."""
        name = str(server.get("address-pool")) if server else own_pool
        if name == _NO_POOL:
            return "addresses to its static hosts only"
        pool = await self._find_pool_by_name(name)
        if pool is None:
            return None
        if name != own_pool:
            return f"the addresses of the address pool {name}"
        now = [dhcp_scopes.other_range(pool, one) for one in dhcp_scope_notes.ranges_set(made)]
        return now[0] if all(now) else None

    async def delete_dhcp_scope(self, interface: str, *, range: str | None = None) -> AdapterResult:
        """
        Distribution-engine entrypoint — passes force=True to the
        underlying client because this method IS the sanctioned write
        path; the dual-gate is enforced by the env var alone for
        distribution writes.

        Delete a DHCP scope from MikroTik.

        Removes the DHCP server, network entry, and IP pool FreeSDN made for the
        interface, told by their names: a server made by hand is left with all it uses.
        A distribution's undo names the range FreeSDN set last (``range``,
        "first-last"): the scope goes only while it hands out that one, as on pfSense
        and OpenWrt. Both were removed, whoever's they were (review of 12-29).

        the previous network-cleanup loop matched on
        ``"FreeSdn" in comment and interface in comment`` (substring).
        If two interfaces shared a name-prefix (``ether1`` vs
        ``ether10``) both rows matched and BOTH got deleted, silently
        nuking an adjacent scope. The new logic narrows by:

          1. The server-side DHCP-network lookup: the DHCP server we
             already deleted has its ``address-pool``; we resolve the
             matching network rows by their assigned subnet (the pool
             range overlap) rather than text-matching a comment.
          2. As a fallback we still scan comments but require an
             *exact* token match (split on whitespace and ``–``) on
             ``interface`` rather than substring containment.

        Each per-row delete is wrapped in try/except so a partial
        failure leaves a precise audit trail in ``deleted`` rather than
        a single ambiguous exception bubble.
        """
        deleted: list[dict[str, Any]] = []

        lost: list[bool] = []  # a failed delete whose answer was lost: it may be gone

        def _record(
            kind: str, row_id: str, *, ok: bool, error: str = "", exc: BaseException | None = None
        ) -> None:
            """Append a structured entry so the caller can audit
            exactly which RouterOS rows were touched and which failed."""
            entry = {"kind": kind, "id": row_id, "ok": ok}
            if not ok:
                entry["error"] = error
                lost.append(exc is not None and answer_lost(exc))
            deleted.append(entry)

        def _interface_token_match(comment: str, target: str) -> bool:
            """Exact-token match on the comment field so ``ether1``
            does not match ``ether10``."""
            if not comment or not target:
                return False
            # Tokenise on whitespace and en/em-dash + hyphen so the
            # ``FreeSdn managed – ether1`` shape works.
            tokens = re.split(r"[\s\-–—]+", comment)
            return target in tokens

        try:
            # 1. Find and delete DHCP server (exact interface match —
            #    _find_dhcp_server_for_interface already does ``==``).
            seen: dict[str, list[str]] = {}
            router_iface = await self._resolve_dhcp_interface(interface, seen)
            servers: list[dict[str, Any]] = []
            server = await self._find_dhcp_server_for_interface(router_iface, servers)
            if server is None:
                # The VLAN's interface was removed by hand, and the engine's server stayed.
                server = await self._left_on_a_gone_interface(
                    servers,
                    {
                        "name": f"FreeSdn_{interface}",
                        "address-pool": f"FreeSdn_{interface}_pool",
                    },
                )
                servers = [row for row in servers if row is not server]
            pool_name_from_server = ""
            if server:
                # Its id and its pool are read before anything goes: a server listed
                # without a usable id has nothing a removal could be addressed to, and
                # one whose pool reads blank was removed with its pool left behind (the
                # pool lookup found nothing, and the scope said removed).
                pool_name_from_server = server.get("address-pool")
                if not _has_id(server) or not all(
                    _usable(field, server.get(field)) for field in ("name", "address-pool")
                ):
                    raise MikroTikAPIError(
                        f"RouterOS listed the DHCP server on {router_iface} without a usable "
                        "id, name or address pool; nothing was removed"
                    )
                if server["name"] != f"FreeSdn_{interface}":
                    theirs = f"the DHCP server {server['name']} on {router_iface} is not FreeSDN's"
                    if pool_name_from_server == f"FreeSdn_{interface}_pool":
                        return AdapterResult.fail(
                            f"{theirs}, and hands out addresses from FreeSDN's pool "
                            f"{pool_name_from_server}; nothing was changed. Remove that server "
                            "on the router, or give it another pool, then retry this removal",
                            error_code="CONFLICT",
                        )
                    own = [
                        f"the DHCP server {s['name']}"
                        for s in servers
                        if s.get("name") == f"FreeSdn_{interface}"
                    ]
                    if await self._find_pool_by_name(f"FreeSdn_{interface}_pool") is not None:
                        own.append(f"the address pool FreeSdn_{interface}_pool")
                    own += [
                        f"the DHCP network {net.get('address')}"
                        for net in _rows(await self._api.get_dhcp_networks(), "DHCP network")
                        if "FreeSdn" in net.get("comment", "")
                        and _interface_token_match(net.get("comment", ""), interface)
                    ]
                    # The interface stays too (:meth:`vlan_removal_problem`), so that server
                    # goes on: its clients get their gateway from FreeSDN's DHCP network.
                    also = f", with what FreeSDN made and it may use: {', '.join(own)}"
                    return AdapterResult.ok(
                        data={
                            "deleted": [],
                            "interface": interface,
                            "left_in_place": f"{theirs}: it was left{also if own else ''}",
                            **({} if own else {"not_its_own": True}),
                        },
                        message=f"FreeSDN's DHCP scope is not on {interface}; {theirs}",
                    )
            own_pool = f"FreeSdn_{interface}_pool"
            now = await self._handed_out_otherwise(server, own_pool, range) if range else None
            if server and now is not None:
                return AdapterResult.fail(
                    f"DHCP on {interface} hands out {now}, not {range} which FreeSDN set last; "
                    "nothing was changed",
                    error_code="CONFLICT",
                )
            if server:
                srv_id = server[".id"]
                try:
                    await self._api.delete_dhcp_server(srv_id, force=self._direct_write_force)
                    _record("server", srv_id, ok=True)
                except Exception as exc:  # noqa: BLE001
                    _record("server", srv_id, ok=False, error=exception_text(exc), exc=exc)

            # 2. Delete the IP pool by exact name: the server's, or the engine's own
            #    name when the server was already removed on the router (its pool
            #    stayed behind and was never removed).
            pool_name = pool_name_from_server or own_pool
            # The pool serves a DHCP server on another interface too: that pool, and the
            # DHCP networks named for the scope, are that segment's as well (12-18
            # recheck), whether or not this interface had a server. Only this
            # interface's server goes: removing the pool with it took the other
            # segment's addresses (12-18, High).
            elsewhere = _pool_served_elsewhere(servers, pool_name, router_iface)
            left_alone = (
                f"the address pool {pool_name} serves the DHCP server on {elsewhere}, "
                f"another interface; it and the DHCP networks named for {interface} were "
                "left alone"
                if elsewhere is not None
                else ""
            )
            if elsewhere is not None and not server:
                return AdapterResult.ok(
                    data={"deleted": [], "interface": interface, "left_in_place": left_alone},
                    message=f"No DHCP scope found on {interface}; {left_alone}",
                )
            pool = None if elsewhere is not None else await self._find_pool_by_name(pool_name)
            if pool and pool_name != own_pool:
                left_alone = f"the address pool {pool_name} is not FreeSDN's: it was left"
                pool = None
            elif pool and now is not None:
                left_alone = (
                    f"the address pool {pool_name} has {now} now, not {range} which FreeSDN set "
                    "last: it was left"
                )
                pool = None
            if pool and pool.get(".id"):
                pid = pool[".id"]
                try:
                    await self._api.delete_ip_pool(pid, force=self._direct_write_force)
                    _record("pool", pid, ok=True)
                except Exception as exc:  # noqa: BLE001
                    _record("pool", pid, ok=False, error=exception_text(exc), exc=exc)

            # 3. Delete DHCP networks that belong to THIS interface.
            #    Strategy: a FreeSdn-managed scope's network row has
            #    ``comment = "FreeSdn managed – <interface>"`` so we
            #    only delete rows where the comment includes the
            #    interface name as an *exact whitespace-delimited
            #    token* — not a substring. This prevents the
            #    ether1/ether10 silent-cascade described above.
            networks: list[dict[str, Any]] = []
            if elsewhere is None:
                networks = [
                    net
                    for net in _rows(await self._api.get_dhcp_networks(), "DHCP network")
                    if "FreeSdn" in net.get("comment", "")
                    and _interface_token_match(net.get("comment", ""), interface)
                ]
            # Another interface carries the tag (another segment): a network named for
            # the scope is this one's only when it is the subnet of an address on this
            # interface; the others are left, and the result says so. Two static-only
            # servers share no pool, and the removal took the other segment's networks
            # by their name.
            kept_note = ""
            shared = (
                "another interface carries the same VLAN"
                if seen.get("carrying") is not None
                else "the VLAN interfaces could not be read, and another interface has DHCP"
            )
            if networks and _another_segment_may_share(
                interface, router_iface, seen.get("carrying"), servers
            ):
                held = await self._addresses_held_on(router_iface)
                mine = [
                    net
                    for net in networks
                    if held is not None and _network_of_held(net.get("address"), held)
                ]
                kept_ids = ", ".join(str(net.get(".id", "")) for net in networks if net not in mine)
                if kept_ids and held is None:
                    kept_note = (
                        f"the DHCP networks named for {interface} ({kept_ids}) were left "
                        f"alone: the addresses on {router_iface} could not be read, and {shared}"
                    )
                elif kept_ids:
                    kept_note = (
                        f"the DHCP networks named for {interface} that are not the subnet "
                        f"of an address on {router_iface} ({kept_ids}) were left alone: {shared}"
                    )
                networks = mine
            # What it left in place on purpose, beside the message: a distribution step
            # keeps the data, not the message, and a removal read done with another
            # segment's networks kept and named nowhere.
            left = "; ".join(note for note in (left_alone, kept_note) if note)
            for net in networks:
                net_id = net.get(".id", "")
                try:
                    await self._api.delete_dhcp_network(net_id, force=self._direct_write_force)
                    _record("network", net_id, ok=True)
                except Exception as exc:  # noqa: BLE001
                    _record("network", net_id, ok=False, error=exception_text(exc), exc=exc)

            successes = [d for d in deleted if d["ok"]]
            failures = [d for d in deleted if not d["ok"]]
            if not deleted:
                return AdapterResult.ok(
                    data={
                        "deleted": [],
                        "interface": interface,
                        **({"left_in_place": left} if left else {}),
                    },
                    message="; ".join(
                        note for note in (f"No DHCP scope found on {interface}", left) if note
                    ),
                )
            data = {
                "deleted": deleted,
                "interface": interface,
                "success_count": len(successes),
                "failure_count": len(failures),
                **({"left_in_place": left} if left else {}),
            }
            if failures:
                logger.warning(
                    "mikrotik.delete_dhcp_scope.partial interface=%s ok=%d fail=%d",
                    interface,
                    len(successes),
                    len(failures),
                )
                # A scope half removed is not removed: an undo that reported it
                # done left the rest serving (or holding the pool) unseen.
                kinds = ", ".join(f"{d['kind']} {d['id']}" for d in failures)
                if not successes and not any(lost):
                    # Every delete refused: nothing changed, a plain failure.
                    return AdapterResult(
                        success=False,
                        data=data,
                        error=f"DHCP scope on {interface} not removed; still there: {kinds}",
                        error_code="DELETE_FAILED",
                    )
                return AdapterResult(
                    success=False,
                    data=data,
                    error=f"DHCP scope on {interface} only partly removed; still there: {kinds}",
                    error_code="PARTIAL_DELETE",
                )

            done = f"DHCP scope deleted from {interface}"
            return AdapterResult.ok(
                data=data,
                message="; ".join(note for note in (done, left_alone, kept_note) if note),
            )
        except _AmbiguousVlanError as exc:
            return AdapterResult.fail(
                f"Failed to delete DHCP scope on {interface}: {exception_text(exc)}",
                error_code=exc.code,
            )
        except Exception as exc:
            if any(d["ok"] for d in deleted) or any(lost):
                # Part of the scope went before a lookup failed: not removed, and
                # not untouched either.
                return AdapterResult(
                    success=False,
                    data={"deleted": deleted, "interface": interface},
                    error=f"DHCP scope on {interface} only partly removed "
                    f"({exception_text(exc)}); check the router",
                    error_code="PARTIAL_DELETE",
                )
            return AdapterResult.fail(
                f"Failed to delete DHCP scope on {interface}: {exception_text(exc)}"
            )

    # ── Tier 2: Alias (address-list) CRUD ─────────────────────────────────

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
        Distribution-engine entrypoint — passes force=True to the
        underlying client because this method IS the sanctioned write
        path; the dual-gate is enforced by the env var alone for
        distribution writes.

        Create a firewall address-list group on MikroTik.

        Called by the distribution engine (Tier 2) with named params,
        or by the gateway API with a dict payload.

        MikroTik address-lists differ from OPNsense aliases: each
        member is a separate entry sharing the same list name. So the answer
        names the entries (``entry_ids``), and has an ``id`` only for a list of
        one: that is what a delete by id takes off.
        """
        made = False  # an entry add was answered: it may be on the router
        enabled: bool | None = None
        try:
            if alias and isinstance(alias, dict):
                alias_type = alias.get("alias_type") or alias.get("type")
                if alias_type not in (None, "", "host", "network"):
                    # Port 80 became the address 80 (E1716).
                    return AdapterResult.fail(
                        "A MikroTik address list holds hosts and networks; the alias type "
                        f"{alias_type!r} is not supported. Nothing was changed",
                        error_code="INVALID_ALIAS_TYPE",
                    )
                enabled = alias.get("enabled")
                name = alias.get("name", name)
                # The gateway API sends ``content``; reading only ``members``
                # created an address list with no entries.
                members = alias.get("content", alias.get("members", members))
                description = alias.get("description") or description

            if not name:
                return AdapterResult.fail("Alias name is required")

            members = members or []
            if not members:
                # RouterOS has no empty address list: it exists through its entries.
                return AdapterResult.fail(
                    f"Alias '{name}' needs at least one address: a MikroTik address list "
                    "exists only through its entries",
                    error_code="INVALID_CONFIG",
                )
            # A list of this name is the router's: adding to it merged FreeSDN's
            # entries into it, and deleting the alias then took the router's own
            # entries too. The same entries again change nothing; others are refused.
            current = [
                entry
                for entry in _rows(
                    await self._api.get_firewall_address_lists(), "address-list", "list", "address"
                )
                if entry.get("list") == name
            ]
            if current:
                # The gateway API says whether the list is to be on; a distribution does not.
                as_asked = enabled is None or all(
                    (str(entry.get("disabled")).lower() != "true") is enabled for entry in current
                )
                addresses = [str(entry.get("address", "")) for entry in current]
                if as_asked and same_addresses(addresses, members):
                    ids = [entry.get(".id") for entry in current]
                    return AdapterResult.ok(
                        data={
                            "name": name,
                            "members": members,
                            "already_existed": True,
                            "entry_ids": ids,
                            **({"id": ids[0]} if len(ids) == 1 else {}),
                        },
                        message=f"Address-list '{name}' was already there; nothing changed",
                    )
                return AdapterResult.fail(
                    f"The router already has an address list named '{name}' with other "
                    "entries, or not switched on or off as asked; nothing was changed",
                    error_code="ALIAS_EXISTS",
                )
            created = []
            # An alias that was asked for switched off was active on the router (E1716).
            off = {"disabled": "true"} if enabled is False else {}
            for member in members:
                entry = await self._api.add_firewall_address_list(
                    name,
                    member,
                    comment=description if description else "",
                    force=self._direct_write_force,
                    **off,
                )
                made = True
                created.append(
                    _created_id(
                        entry,
                        "address-list entry",
                        sent={"list": name, "address": member},
                        network=True,
                    )
                )

            return AdapterResult.ok(
                data={
                    "name": name,
                    "entries_created": len(created),
                    "members": members,
                    "entry_ids": created,
                    **({"id": created[0]} if len(created) == 1 else {}),
                },
                message=f"Address-list '{name}' created with {len(created)} entries",
            )
        except Exception as exc:
            return _write_failure(f"Failed to create alias '{name}'", exc, made)

    async def delete_alias(
        self,
        entry_id: str | None = None,
        *,
        name: str = "",
    ) -> AdapterResult:
        """
        Distribution-engine entrypoint — passes force=True to the
        underlying client because this method IS the sanctioned write
        path; the dual-gate is enforced by the env var alone for
        distribution writes.

        Delete a firewall address-list group from MikroTik.

        If *name* is given, all entries with that list name are deleted: refused while a
        firewall rule matches by the list. If *entry_id* is given, only that single entry
        is deleted, also the list's last one: that takes one address off it, as asked.
        """
        deleted = 0
        try:
            if entry_id and not name:
                await self._api.delete_firewall_address_list(
                    entry_id, force=self._direct_write_force
                )
                return AdapterResult.ok(message=f"Address-list entry {entry_id} deleted")

            if not name:
                return AdapterResult.fail("Either name or entry_id is required")

            # Delete all entries with this list name
            all_entries = _rows(
                await self._api.get_firewall_address_lists(), "address-list", "list"
            )
            if any(entry.get("list") == name for entry in all_entries):
                if refused := await self._list_in_use(name):
                    return refused
            for entry in all_entries:
                if entry.get("list", "") == name:
                    eid = entry.get(".id", "")
                    if eid:
                        await self._api.delete_firewall_address_list(
                            eid, force=self._direct_write_force
                        )
                        deleted += 1

            if deleted == 0:
                return AdapterResult.ok(message=f"Address-list '{name}' already absent")

            return AdapterResult.ok(
                data={"name": name, "entries_deleted": deleted},
                message=f"Address-list '{name}' deleted ({deleted} entries)",
            )
        except Exception as exc:
            return _write_failure(f"Failed to delete alias '{name}'", exc, deleted > 0)

    async def _list_in_use(self, name: str) -> AdapterResult | None:
        """The refusal to remove the address list ``name`` while firewall rules match by it,
        or None when none does. RouterOS removes it all the same, and such a rule matches
        nothing from then on (one for everything but the list: everything): a block rule
        blocked nothing, and an undo of a distribution said success (E1486)."""
        users: list[str] = []
        for kind, read in (
            ("filter", self._api.get_firewall_filter_rules),
            ("NAT", self._api.get_firewall_nat_rules),
            ("mangle", self._api.get_firewall_mangle_rules),
            ("raw", self._api.get_firewall_raw_rules),
        ):
            for row in _rows(await read(), f"{kind} rule", need_id=False):
                named = (row.get("src-address-list"), row.get("dst-address-list"))
                if name in [str(value or "").lstrip("!").strip() for value in named]:
                    what = str(row.get("comment") or "").strip()
                    users.append(f"{kind} rule {row.get('.id')}" + (f" ({what})" if what else ""))
        if not users:
            return None
        more = f" and {len(users) - 5} more" if len(users) > 5 else ""
        return AdapterResult.fail(
            f"The address list '{name}' is used by {', '.join(users[:5])}{more} on the router: "
            "without it they would no longer match what they do now. Nothing was changed: "
            "change or delete those rules first",
            error_code="CONFLICT",
        )

    # ── Tier 3: Limb-role VLAN / DHCP suppression ─────────────────────────

    async def _limb_bridge(
        self, bridges: list[dict[str, Any]], vlan_id: int
    ) -> tuple[str | None, str]:
        """The bridge a limb's VLAN goes on, or None and why it cannot be told. The first
        one listed was taken whatever the gateway's settings said, so on a router with
        several the VLAN went on, and DHCP off, a bridge nobody had named (E262).

        The bridge the ``parent_interface`` setting names, or the one the named port is in
        (a port is what the setting names for a brain); a name that is neither is refused,
        no other bridge was meant. Without the setting, in this order: the router's only
        one; the one that has this VLAN already; the only one that carries VLANs."""
        names = [str(b.get("name")) for b in bridges]
        wanted = str(self.config.get("parent_interface") or "")
        if wanted in names:
            return wanted, ""
        if wanted:
            ports = await self._api.get_bridge_ports()
            ports = _rows(ports, "bridge port", "bridge", "interface", need_id=False)
            holding = {str(p.get("bridge")) for p in ports if p.get("interface") == wanted}
            if len(holding) == 1 and holding <= set(names):
                return holding.pop(), ""
            return None, (
                f"the gateway's parent interface setting (parent_interface) names {wanted}, "
                f"which is neither a bridge of this router ({', '.join(names)}) nor a port "
                "of one. Set it to the bridge its VLANs go on, or clear it"
            )
        if len(names) == 1:
            return names[0], ""
        # RouterOS adds entries of its own for each port's untagged VLAN (dynamic).
        entries = [
            entry
            for entry in _rows(
                await self._api.get_bridge_vlans(strict=True), "bridge VLAN", "bridge", "vlan-ids"
            )
            if not _mt_bool(entry.get("dynamic"))
        ]
        tag = vlan_tag(vlan_id)
        has_it = {
            str(entry.get("bridge"))
            for entry in entries
            if tag is not None and _vid_in_set(tag, str(entry.get("vlan-ids", "")))
        }
        carries = {str(entry.get("bridge")) for entry in entries}
        carries |= {str(b.get("name")) for b in bridges if _mt_bool(b.get("vlan-filtering"))}
        for found in (has_it, carries):
            if len(found) == 1 and found <= set(names):
                return found.pop(), ""
        return None, (
            f"this router has several bridges ({', '.join(names)}) and FreeSDN cannot tell "
            f"which one VLAN {vlan_id} goes on. On the router, add VLAN {vlan_id} to that "
            "bridge's VLAN table (Bridge, VLANs) and distribute again: FreeSDN takes the "
            "bridge that has it"
        )

    async def vlan_placement_problem(self, vlan_id: int) -> str | None:
        """Why :meth:`create_vlan` would not know where to put this VLAN; None when it
        would. Reads only, for a distribution's check before its first write: the limb is
        written last, when the brain already has its VLAN, DHCP scope and alias (E262)."""
        try:
            bridges = _rows(
                await self._api.get_bridge_interfaces(), "bridge", "name", need_id=False
            )
            if not bridges:
                return None  # a router without a bridge gets a VLAN interface
            bridge, unclear = await self._limb_bridge(bridges, vlan_id)
        except Exception as exc:  # noqa: BLE001 - unread is not "no problem"
            return f"the router's bridges could not be read ({type(exc).__name__})"
        return None if bridge is not None else unclear

    async def create_vlan(self, vlan_id: int, name: str = "", **kwargs: Any) -> AdapterResult:
        """
        Distribution-engine entrypoint — passes force=True to the
        underlying client because this method IS the sanctioned write
        path; the dual-gate is enforced by the env var alone for
        distribution writes.

        Create an L2 VLAN on a MikroTik limb device.

        For MikroTik as limb (switch role), this adds a bridge VLAN
        entry. For router role, delegates to create_vlan_interface
        — kwargs (subnet, gateway_ip, description, parent_if) are
        forwarded so the L3 fallback receives the full distribution
        intent rather than an interface stub.
        """
        try:
            # Try bridge VLAN first (switch/limb mode). An empty or unreadable listing
            # is a failure: read as "no bridge", the VLAN became an L3 interface.
            bridges = _rows(
                await self._api.get_bridge_interfaces(), "bridge", "name", need_id=False
            )
            if bridges:
                bridge_name, unclear = await self._limb_bridge(bridges, vlan_id)
                if bridge_name is None:
                    return AdapterResult.fail(
                        f"Failed to create VLAN {vlan_id}: {unclear}. Nothing was created",
                        error_code="AMBIGUOUS_BRIDGE",
                    )
                tag = vlan_tag(vlan_id)
                if tag is None:
                    return AdapterResult.fail(
                        f"A MikroTik VLAN is created by its tag (1 to 4094), and "
                        f"{str(vlan_id).strip()!r} is not one; nothing was created",
                        error_code="INVALID_IDENTIFIER",
                    )
                # A bridge entry that already carries the tag (alone or in a list
                # such as "10,20,30") is the VLAN there before this call: report it,
                # so undoing the distribution leaves it in place. A failed listing,
                # or a row without its bridge or a VLAN list it can read, is a
                # failure, never "not there".
                listed = _rows(
                    await self._api.get_bridge_vlans(strict=True),
                    "bridge VLAN",
                    "bridge",
                    "vlan-ids",
                )
                carried = [
                    bv
                    for bv in listed
                    if bv.get("bridge") == bridge_name
                    and _vid_in_set(tag, str(bv.get("vlan-ids", "")))
                ]
                if carried:
                    return AdapterResult.ok(
                        data={
                            "vlan_id": tag,
                            "bridge": bridge_name,
                            "matched_spec": carried[0].get("vlan-ids"),
                            "already_existed": True,
                        },
                        message=f"Bridge {bridge_name} already carries VLAN {tag}; nothing changed",
                    )
                vlan_id = tag
                # The entry it answers is the one it asked for (this bridge, this tag),
                # and none the listing held: another bridge's entry for the tag, taken
                # as made, was the one its undo removed.
                entry_id = _created_id(
                    await self._api.add_bridge_vlan(
                        bridge_name,
                        str(vlan_id),
                        comment=name or f"FreeSdn VLAN {vlan_id}",
                        force=self._direct_write_force,
                    ),
                    "bridge VLAN",
                    sent={"bridge": bridge_name, "vlan-ids": str(vlan_id)},
                    known={str(bv[".id"]) for bv in listed},
                )
                # The entry it made (its id on the router and its bridge): its undo
                # removes that entry, never another carrying the tag.
                return AdapterResult.ok(
                    data={
                        "vlan_id": vlan_id,
                        "bridge": bridge_name,
                        "made": "bridge_vlan",
                        "entry_id": entry_id,
                    },
                    message=f"Bridge VLAN {vlan_id} created on {bridge_name}",
                )
            # Fallback to L3 VLAN interface — forward kwargs so the
            # full intent (subnet/gateway_ip/description/parent_if)
            # makes it through. ``create_vlan_interface`` is itself a
            # distribution-engine entrypoint that passes force=True.
            made = await self.create_vlan_interface(
                vlan_id,
                name=name,
                subnet=kwargs.get("subnet", ""),
                gateway_ip=kwargs.get("gateway_ip", ""),
                description=kwargs.get("description", ""),
                parent_if=kwargs.get("parent_if"),
            )
            # What it made, for its undo (an L3 interface, never a bridge entry).
            if made.success and isinstance(made.data, dict) and not already_existed(made):
                made.data["made"] = "vlan_interface"
            if made.success and isinstance(made.data, dict):
                # The interface the VLAN is on (made, or there before), for its DHCP
                # suppression.
                made.data.setdefault("interface_id", made.data.get("id"))
            return made
        except Exception as exc:
            if answer_lost(exc):
                return AdapterResult.fail(
                    f"Failed to create VLAN {vlan_id}: {exception_text(exc)}; the answer was "
                    "lost, so it may be on this router: check it",
                    error_code=OUTCOME_UNKNOWN,
                )
            return AdapterResult.fail(f"Failed to create VLAN {vlan_id}: {exception_text(exc)}")

    async def delete_vlan(
        self,
        vlan_id: int,
        *,
        bridge_only: bool = False,
        bridge: str | None = None,
        entry_id: str | None = None,
    ) -> AdapterResult:
        """
        Distribution-engine entrypoint — passes force=True to the
        underlying client because this method IS the sanctioned write
        path; the dual-gate is enforced by the env var alone for
        distribution writes.

        Delete an L2 VLAN from a MikroTik limb device.

        Removes the bridge VLAN entry if present, otherwise removes
        the L3 VLAN interface. ``bridge_only``: the undo of a bridge VLAN entry a
        distribution made, which never removes an L3 interface with the same tag;
        ``entry_id`` and ``bridge`` name that entry (as its create answered), and only it
        is removed: another bridge's entry with the tag, or one made after it, is not.
        """
        try:
            # Try bridge VLANs first.
            # A plain ``str(vlan_id) == str(vids)`` only matches single-VID
            # rows ("10"). RouterOS stores
            # the ``vlan-ids`` field as a comma/range grammar
            # (``"10,20,30"`` or ``"10-15"``) so a multi-VID entry that
            # legitimately contains the requested VID would be missed
            # and the caller would fall through to L3 deletion. Use
            # ``_vid_in_set`` which mirrors the create-side regex.
            # The VLAN page sends the tag as text ("20"); the L3 fallback
            # compares integers, so "20" matched nothing and answered
            # "already absent" while the interface stayed.
            tag = vlan_tag(vlan_id)
            if tag is None:
                return AdapterResult.fail(
                    "A MikroTik VLAN is deleted by its tag (1 to 4094), and "
                    f"{str(vlan_id).strip()!r} is not one; nothing was deleted",
                    error_code="INVALID_IDENTIFIER",
                )
            vlan_id = tag
            # An entry is removed only when it carries this VLAN alone: the
            # whole entry goes, so "10,20,30" took VLANs 10 and 30 with 20.
            # A failed listing is a failure: read as "no bridge VLANs", the
            # delete fell through to an L3 interface with the same tag.
            # A row without its id or a VLAN list it can read is not "not this
            # VLAN" either: read so, the delete fell through to an L3 interface.
            bridge_vlans = _rows(
                await self._api.get_bridge_vlans(strict=True), "bridge VLAN", "vlan-ids"
            )
            if entry_id is not None:
                if not _canonical_id(entry_id):
                    return AdapterResult.fail(
                        f"{entry_id!r} is not a RouterOS id; nothing was deleted",
                        error_code="INVALID_IDENTIFIER",
                    )
                # Either case, as the VLAN interface's undo;
                # deleted by the id as listed.
                mine = [
                    bv for bv in bridge_vlans if _id_key(str(bv.get(".id"))) == _id_key(entry_id)
                ]
                if not mine:
                    again = [
                        str(bv.get("bridge", ""))
                        for bv in bridge_vlans
                        if bv.get("bridge") == bridge
                        and _vid_in_set(vlan_id, str(bv.get("vlan-ids", "")))
                    ]
                    return AdapterResult.ok(
                        data={
                            "vlan_id": vlan_id,
                            "already_absent": True,
                            **dhcp_scope_notes.another_vlan(vlan_id, again),
                        },
                        message=f"The bridge VLAN entry made for VLAN {vlan_id} is already gone",
                    )
                vids = str(mine[0].get("vlan-ids", ""))
                if mine[0].get("bridge") != bridge or not _vid_alone(vlan_id, vids):
                    return AdapterResult.fail(
                        f"The bridge VLAN entry made for VLAN {vlan_id} ({entry_id}) now "
                        f"carries {vids} on {mine[0].get('bridge')}; nothing was deleted: "
                        "check it on the router",
                        error_code="BRIDGE_VLAN_CHANGED",
                    )
                await self._api.delete_bridge_vlan(
                    str(mine[0][".id"]), force=self._direct_write_force
                )
                return AdapterResult.ok(
                    data={"vlan_id": vlan_id, "matched_spec": vids},
                    message=f"Bridge VLAN {vlan_id} deleted",
                )
            rows = [bv for bv in bridge_vlans if _vid_in_set(vlan_id, str(bv.get("vlan-ids", "")))]
            if len(rows) > 1:
                return AdapterResult.fail(
                    f"VLAN {vlan_id} is on {len(rows)} bridge VLAN entries; nothing was "
                    "deleted: remove it on the router",
                    error_code="AMBIGUOUS_VLAN",
                )
            for bv in rows:
                vids = bv.get("vlan-ids", "")
                if not _vid_alone(vlan_id, str(vids)):
                    return AdapterResult.fail(
                        f"The bridge VLAN entry for VLAN {vlan_id} also carries other VLANs "
                        f"({vids}); nothing was deleted: remove VLAN {vlan_id} from that "
                        "entry on the router",
                        error_code="SHARED_BRIDGE_VLAN",
                    )
                await self._api.delete_bridge_vlan(bv[".id"], force=self._direct_write_force)
                return AdapterResult.ok(
                    data={"vlan_id": vlan_id, "matched_spec": vids},
                    message=f"Bridge VLAN {vlan_id} deleted",
                )
            if bridge_only:
                # The bridge entry the distribution made is gone already: an L3
                # interface with the same tag was never its to remove.
                return AdapterResult.ok(
                    data={"vlan_id": vlan_id, "already_absent": True},
                    message=f"Bridge VLAN {vlan_id} already absent",
                )
            # Fallback to L3 VLAN interface
            return await self.delete_vlan_interface(vlan_id=vlan_id)
        except MikroTikAPIError as exc:
            return AdapterResult.fail(f"Failed to delete VLAN {vlan_id}: {exception_text(exc)}")
        except Exception as exc:
            return AdapterResult.fail(f"Failed to delete VLAN {vlan_id}: {exception_text(exc)}")

    async def suppress_dhcp(
        self, vlan_id: int, bridge: str | None = None, interface_id: str | None = None
    ) -> AdapterResult:
        """
        Distribution-engine entrypoint — passes force=True to the
        underlying client because this method IS the sanctioned write
        path; the dual-gate is enforced by the env var alone for
        distribution writes.

        Suppress DHCP on a limb device for a specific VLAN.

        Finds and disables/removes the DHCP server bound to the
        VLAN interface.

        ``bridge``: the bridge the distribution's ``create_vlan`` put the VLAN on, as
        it answered. The interface on that bridge is the VLAN's, not one on the bridge
        listed first now: a bridge added or removed between the two steps changes the
        first. A bridge no longer listed changes nothing.
        ``interface_id``: the VLAN interface a create on a router without a bridge made
        (or found): its server, whatever bridges the router has now (a bridge added
        since has its own VLAN interface). An interface no longer
        listed changes nothing.
        """
        try:
            # Find the VLAN interface name. Two interfaces with the tag (on two
            # parents): either may be the distribution's, and the other's DHCP server
            # is not its to turn off.
            carrying = await self._vlan_ifaces(vlan_id)
            if interface_id is not None:
                carrying = [v for v in carrying if str(v.get(".id")) == str(interface_id)]
                if not carrying:
                    return AdapterResult.fail(
                        f"The VLAN {vlan_id} interface the distribution put the VLAN on "
                        f"({interface_id}) is no longer on the router; nothing was changed"
                    )
            # A limb with a bridge has the VLAN on it (``_limb_bridge``, ``create_vlan``'s
            # choice). An interface with the tag on another bridge or port is another
            # segment, and its DHCP server is not this VLAN's to turn off (G10-7, gate
            # 10). A listing it cannot read, or a VLAN interface listed
            # without its parent, is a failure: nothing is changed.
            bridges = _rows(
                await self._api.get_bridge_interfaces(), "bridge", "name", need_id=False
            )
            if interface_id is not None:
                bridges = []  # the interface is the VLAN's; no bridge picks it
            elif bridge is not None and bridge not in {str(b.get("name")) for b in bridges}:
                return AdapterResult.fail(
                    f"Bridge {bridge}, which VLAN {vlan_id} was made on, is no longer on "
                    "the router; nothing was changed"
                )
            if interface_id is None and any(
                not _usable("interface", v.get("interface")) for v in carrying
            ):
                # On a router without a bridge too: an interface listed without its
                # parent cannot be told from another segment's.
                # One the distribution named by its id needs no parent.
                return AdapterResult.fail(
                    f"RouterOS listed a VLAN {vlan_id} interface without its parent; "
                    "nothing was changed"
                )
            if bridges and carrying:
                bridge_name, unclear = (
                    (bridge, "")
                    if bridge is not None
                    else await self._limb_bridge(bridges, vlan_id)
                )
                if bridge_name is None:
                    return AdapterResult.fail(
                        f"Failed to suppress DHCP for VLAN {vlan_id}: {unclear}. Nothing was "
                        "changed",
                        error_code="AMBIGUOUS_BRIDGE",
                    )
                elsewhere = [v for v in carrying if v.get("interface") != bridge_name]
                carrying = [v for v in carrying if v.get("interface") == bridge_name]
                if not carrying:
                    return AdapterResult.ok(
                        message=(
                            f"No VLAN {vlan_id} interface on {bridge_name}, nothing to "
                            f"suppress; the one on {elsewhere[0]['interface']} is another "
                            "segment's and stays as it is"
                        ),
                    )
            if len(carrying) > 1:
                return AdapterResult.fail(
                    f"{len(carrying)} VLAN interfaces carry VLAN {vlan_id}; nothing was "
                    "changed: turn DHCP off on the one you mean on the router",
                    error_code="AMBIGUOUS_VLAN",
                )
            vlan_iface = carrying[0] if carrying else None
            if not vlan_iface:
                return AdapterResult.ok(
                    message=f"No VLAN {vlan_id} interface found — nothing to suppress",
                )

            iface_name = vlan_iface.get("name", "")
            server = await self._find_dhcp_server_for_interface(iface_name)
            if not server:
                return AdapterResult.ok(
                    message=f"No DHCP server on {iface_name} — already suppressed",
                )

            if not _has_id(server):
                return AdapterResult.fail(
                    f"RouterOS listed the DHCP server on {iface_name} without its id; "
                    "nothing was changed"
                )
            # Disable the DHCP server rather than deleting (safer)
            await self._api.update_dhcp_server(
                server[".id"], {"disabled": "true"}, force=self._direct_write_force
            )
            return AdapterResult.ok(
                data={"vlan_id": vlan_id, "interface": iface_name},
                message=f"DHCP suppressed on {iface_name}",
            )
        except _AmbiguousVlanError as exc:
            return AdapterResult.fail(
                f"Failed to suppress DHCP for VLAN {vlan_id}: {exception_text(exc)}",
                error_code=exc.code,
            )
        except MikroTikAPIError as exc:
            return AdapterResult.fail(
                f"Failed to suppress DHCP for VLAN {vlan_id}: {exception_text(exc)}"
            )
        except Exception as exc:
            return AdapterResult.fail(
                f"Failed to suppress DHCP for VLAN {vlan_id}: {exception_text(exc)}"
            )
