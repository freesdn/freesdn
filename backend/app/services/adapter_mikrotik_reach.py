# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Whether a staged MikroTik write could cut FreeSDN off from the router.

FreeSDN manages the router over the connection a firewall rule, a NAT rule, an address
list, a route or a WireGuard peer can take away, and then only the router's own console
undoes it; so can the key or port of its tunnel, the login or line of its PPPoE client, a
routing mark for the router's answers, and the VLAN filtering or VLAN table of the bridge
it comes in by. Every delete already asks for a confirmation at apply; these writes did
not.

The router's own rows are judged before the change and as they would be after it, for
the connection FreeSDN has: from the address the router sees it come from, through the
interface that address is reached by, to the API port. A rule that is new on that
connection's way and stops it, or an accept above such a rule that is gone, asks. So
does anything this cannot tell (a match on something it does not know). A change that
plainly does not touch that connection (the forward chain, another source, another
port, a rule that is off) does not ask: a question on every write is one nobody reads.

What already matched FreeSDN before and is unchanged does not ask either: FreeSDN
reaches the router now, so it does not stop it.

A rule the router calls invalid is not in use. It says so for about a second of one that
was just added or switched on too, so the rules are read again until none is, for a short
time (``_Facts.rules``). One that stays invalid lets nobody in, and may stop FreeSDN.

A table is read only when the answer hangs on it (``_Facts``): with what is not read yet
taken as "maybe", a change nothing can come of is found without it, and of the address
lists only those are read that the rules in question name. So a table the router does
not give, or one too long to look through, asks only when it could decide the change.
A rule the change alters may be "maybe" before and after it and still have changed, so
what tells about that rule is read before the change is let through (``_Step.varies``).

The end of a WireGuard peer or an interface (deleted, switched off, or a VLAN taken
elsewhere) is not only asked about: it is refused when FreeSDN comes in by it or by what
rides on it. When FreeSDN may, and the router's rows do not say which way it does, the
switching off asks, and the delete is refused with the way that is left: switch it off
first. The pages confirm every delete, so a question about one would be seen by nobody;
once it is off, and FreeSDN is still there, it can be deleted. The delete of a firewall
rule, an address list entry, a route or an entry of a bridge's VLAN table is refused when
FreeSDN surely does not reach the router without it. Otherwise it has the question of
every delete, which says what it may cut off (E1571): one that is not confirmed yet is
asked about once the router was read. A read that fails and may work at the next try is
no way past the refusal of an interface's, a peer's or such an entry's end: confirmed, it
is refused until the router answers (E692, E757).

Others may sign in with FreeSDN's login too, another FreeSDN say. When this host's own
address is among those the router sees that login come from, it is the one that counts.
When it is not (a translation on the way), a change asks when it may cut off any of them
and is refused only when it cuts off all.

What a request writes itself (a gateway's page, a VLAN distribution, a site-to-site tunnel,
the VLAN page) is judged here too (``what_writing_could_cut``). No confirmation comes with
its deletes, so what those may do is asked as well, about an interface or a peer too: what
FreeSDN made, it could not take away again when it does not know which way it comes in.

A request may write several things, and each may cut FreeSDN off in its own way: the
question names them all, as one answer is for all of them.

A question is asked anew by each apply that is not confirmed, with the reason the router's
rows give then; that it was asked before is kept nowhere. ``confirmed=true`` answers it and
nothing else: what is refused is judged from the router's rows of that moment all the same.

The certificate given to the service FreeSDN comes in by is judged here too, by the
applier's own rule (``refuse_service_lockout``): one HTTPS surely fails with is refused,
and one the router does not tell that about asks.

Not judged: the IPv6 firewall and the IPv6 routes, so over IPv6 the way in is not known;
raw rules, which FreeSDN does not write, except that an entry for a list one of them uses
is; and what takes the router's answers another way than its main table, except that a
route in a table a routing rule names for FreeSDN's connection asks, and so does a mangle
rule by which those answers get a routing mark or lose one (it gives the mark, or the
connection mark a rule that gives it goes by, it jumps to such a rule or sends them past
it); an entry for a list such a rule goes by does not. When they may go another way (by a
routing rule, by a table whose name a mangle rule gives them as a mark, or by a VRF the
address FreeSDN connects to is in) the way in is not known. By which interface the packets
of a tunnel itself come in is not looked up: behind one, or behind a bridge or a bond one
is a port of, another bridge's VLAN filtering asks, and FreeSDN may come in by any other
interface that runs.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters._response_limits import ResponseTooLargeError
from app.adapters.mikrotik import wireguard
from app.adapters.mikrotik.adapter import _id_key, _vid_in_set
from app.adapters.mikrotik.client import MikroTikAPIError
from app.adapters.mikrotik.rule_clears import split_edit
from app.adapters.wireguard_link import TunnelSide
from app.core.url_secrets import JudgedText, reply_text
from app.services.adapter_mikrotik_interfaces import (
    listed_row,
    own_session_addresses,
    refuse_management_lockout,
)
from app.services.adapter_mikrotik_system import refuse_service_lockout
from app.services.adapter_preflight_common import confirmation_required
from app.services.adapter_redaction import redact_secrets

logger = logging.getLogger(__name__)

#: The whole check has this long, and one table this; then it asks.
CHECK_SECONDS = 30.0
READ_SECONDS = 10.0
#: How long a check waits in all for rules the router calls invalid, and how long before
#: it reads them again. A new one was so for 1.0 to 1.1 seconds (RouterOS 7.25.3, lab CHR).
SETTLE_SECONDS = 2.0
SETTLE_PAUSE = 0.4
#: How long those that were invalid after that are not waited for again.
SETTLED_FOR = 60.0
#: The most rows of one table (a block list, a full routing table) this looks through.
MOST_ROWS = 10_000
#: The most doubts one question spells out.
MOST_DOUBTS = 5

#: Whether a rule takes in FreeSDN's connection. In this order, so that the least of
#: its matches is the rule's, and ``YES - x`` turns a match round.
NO, MAYBE, YES = 0, 1, 2

#: The tables an answer can hang on, by the name they have in a sentence.
Needs = frozenset[str]
_NOTHING: Needs = frozenset()
_ROUTES = "the routes"
_ROUTING_RULES = "the routing rules"
_MANGLE = "the mangle rules"
_INTERFACE_LISTS = "the interface lists"
_LIST_MEMBERS = "the interface list members"
_PEERS = "the WireGuard peers"
_TUNNELS = "the WireGuard interfaces"
_POLICIES = "the IPsec policies"
_IPSEC_PEERS = "the IPsec peers"
_BRIDGES = "the bridges"
_VLANS = "the VLAN interfaces"
_BRIDGE_PORTS = "the bridge ports"
_BRIDGE_VLANS = "the bridge VLAN entries"
_BONDS = "the bonds"
_PPPOE_CLIENTS = "the PPPoE clients"
_DHCP_CLIENTS = "the DHCP clients"
_INTERFACES = "the interfaces"
_SESSIONS = "the open sessions"
_SERVICES = "the services"
_ENTRY = "the address list entry"

_FILTER_RULE = "mikrotik.firewall.filter_rule"
_FILTER_TOGGLE = "mikrotik.firewall.filter_toggle"
_FILTER_REORDER = "mikrotik.firewall.filter_reorder"
_NAT_RULE = "mikrotik.firewall.nat_rule"
_MANGLE_RULE = "mikrotik.firewall.mangle_rule"
_ADDRESS_LIST = "mikrotik.firewall.address_list"
_ROUTE = "mikrotik.routing.static_route"
_IP_ADDRESS = "mikrotik.ip.address"
_PEER = "mikrotik.vpn.wireguard.peer"
_TUNNEL = "mikrotik.vpn.wireguard.interface"
_IPSEC_POLICY = "mikrotik.vpn.ipsec.policy"
_IPSEC_PEER = "mikrotik.vpn.ipsec.peer"
_IPSEC_IDENTITY = "mikrotik.vpn.ipsec.identity"
_IPSEC_PROFILE = "mikrotik.vpn.ipsec.profile"
_IPSEC_PROPOSAL = "mikrotik.vpn.ipsec.proposal"
_IPSEC = (_IPSEC_POLICY, _IPSEC_PEER, _IPSEC_IDENTITY, _IPSEC_PROFILE, _IPSEC_PROPOSAL)
_BRIDGE = "mikrotik.interfaces.bridge"
_BRIDGE_VLAN = "mikrotik.interfaces.bridge_vlan"
_VLAN = "mikrotik.interfaces.vlan"
_INTERFACE_TOGGLE = "mikrotik.interfaces.toggle"
_PPPOE_CLIENT = "mikrotik.ppp.pppoe_client"
_SERVICE = "mikrotik.system.service_toggle"

#: Where an interface can be switched off or deleted: its table, the client's read of
#: that, and what a row of it is.
_INTERFACE_MENUS = {
    _INTERFACE_TOGGLE: (_INTERFACES, "get_interfaces", "interface"),
    _VLAN: (_VLANS, "get_vlan_interfaces", "VLAN interface"),
    _BRIDGE: (_BRIDGES, "get_bridge_interfaces", "bridge"),
    _TUNNEL: (_TUNNELS, "get_wireguard_interfaces", "WireGuard interface"),
    _PPPOE_CLIENT: (_PPPOE_CLIENTS, "get_pppoe_clients", "PPPoE client"),
}
#: What is judged by the way FreeSDN comes in, not by rules that name addresses.
_BY_THE_WAY_IN = frozenset({_PEER, _BRIDGE_VLAN, *_INTERFACE_MENUS})
#: What takes a VLAN interface elsewhere.
_VLAN_MOVES = ("vlan-id", "interface")
#: What a PPPoE client's edit may change and its line still comes up, by the same route.
_LINE_STAYS = ("comment", "name", "disabled", "use-peer-dns", "max-mtu", "max-mru", "mrru")

#: What a bridge edit may change about the frames that reach the router itself. All but
#: ``arp`` counts only on a bridge that filters VLANs.
_BRIDGE_DECIDES = frozenset(
    {"vlan-filtering", "pvid", "frame-types", "ingress-filtering", "ether-type", "arp"}
)
#: What RouterOS says of a read the login's group has no right to (HTTP 500).
_NOT_PERMITTED = "not enough permissions"

#: The interface types that are no bridge and do not ride on another interface.
_OF_ITS_OWN = frozenset({"ether", "bond", "wlan", "wifi", "lte"})
#: Those whose traffic comes in by no interface but what this looks up; ``veth`` is a
#: container's on the router itself.
_LOOKED_UP = _OF_ITS_OWN | {"bridge", "vlan", "pppoe-out", "veth"}
#: Those that may add a default route of their own by a setting that is not read here.
_MAY_ADD_A_DEFAULT = frozenset({"l2tp-out", "pptp-out", "sstp-out", "ovpn-out", "ppp-out", "lte"})
#: The other types that ride on the interface they name, and where they are listed.
_ON_ANOTHER = {
    "vrrp": ("the VRRP interfaces", "/interface/vrrp"),
    "macvlan": ("the MACVLAN interfaces", "/interface/macvlan"),
}
#: The mangle chains the router's own answers do not pass.
_NOT_FOR_ANSWERS = ("prerouting", "input", "forward", "postrouting")

#: What a mangle rule gives.
_NEW_MARKS = ("new-routing-mark", "new-connection-mark", "new-packet-mark")
#: What a rule row holds besides its matches.
_NOT_A_MATCH = frozenset(
    {
        ".id",
        "chain",
        "action",
        "disabled",
        "invalid",
        "dynamic",
        "comment",
        "bytes",
        "packets",
        "log",
        "log-prefix",
        "jump-target",
        "reject-with",
        "address-list",
        "address-list-timeout",
        "to-addresses",
        "to-ports",
        *_NEW_MARKS,
        "passthrough",
        "place-before",
        "confirmed",
        "force",
        "_edit_format",
        "_opened",
    }
)
#: What a routing rule may hold and still be known to match all it names. Not here: an
#: interface, a routing mark, ``min-prefix`` (it passes over the shorter routes).
_ROUTING_RULE_KEYS = frozenset(
    {
        "action",
        "table",
        "src-address",
        "dst-address",
        "comment",
        "disabled",
        "inactive",
        "invalid",
        "dynamic",
    }
)
#: What a rule does, for telling an unchanged rule from a changed one.
_DOES = ("chain", "action", "jump-target", "to-addresses", "to-ports")
#: What an edit may change without any effect on traffic, and how it is sent.
_WORDS_ONLY = frozenset(
    {"comment", "log", "log-prefix", "confirmed", "force", "_edit_format", "_opened"}
)

_FILTER_STOPS = frozenset({"drop", "reject", "tarpit"})
_NAT_STOPS = frozenset({"dst-nat", "redirect", "netmap", "same"})

_ANY_PORT = range(1, 65536)
#: The ports a client's system picks from.
_CLIENT_PORTS = range(1024, 65536)


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value if value is not None else "").strip()


def _on(value: Any) -> bool:
    return _text(value).lower() in ("true", "yes")


def _names(value: Any) -> list[str]:
    return [name.strip() for name in _text(value).split(",") if name.strip()]


def _version(address: str | None) -> int | None:
    try:
        return ipaddress.ip_address(address or "").version
    except ValueError:
        return None


# ── What one match says about the connection ─────────────────────────


def _address_matches(spec: str, address: str | None) -> int:
    """An address, a network or a range against ``address`` (None: not known)."""
    if ":" in spec:
        return NO  # IPv6, and the connection judged here is not
    try:
        first, _, last = spec.partition("-")
        if last:
            if address is None:
                return MAYBE
            low, high = ipaddress.IPv4Address(first.strip()), ipaddress.IPv4Address(last.strip())
            return YES if low <= ipaddress.IPv4Address(address) <= high else NO
        network = ipaddress.IPv4Network(spec, strict=False)
        if network.prefixlen == 0:
            return YES
        if address is None:
            return MAYBE
        return YES if ipaddress.IPv4Address(address) in network else NO
    except ValueError:
        return MAYBE


def _ports_match(spec: str, ports: range) -> int:
    """A list of ports and port ranges against the ports the connection may have."""
    found = NO
    for part in spec.split(","):
        low, _, high = part.strip().partition("-")
        if not low.isdigit() or (high and not high.isdigit()):
            return MAYBE
        first, last = int(low), int(high or low)
        if first <= ports.start and ports.stop - 1 <= last:
            return YES
        if first < ports.stop and ports.start <= last:
            found = MAYBE
    return found


# ── What the router says ─────────────────────────────────────────────


def _list_named(name: str) -> str:
    return f"the address list {name}"


def _is_a_name(entry: dict[str, Any]) -> bool:
    """Whether an address list entry is a DNS name. The addresses it stands for are rows of
    their own, which the router makes (:func:`_stands_for`)."""
    return _version(_text(entry.get("address")).split("/")[0].split("-")[0].strip()) is None


def _stands_for(row: dict[str, Any]) -> list[str]:
    """The names an address on a list stands for. The router lists an address once, with
    all of its names for the comment (``a.lab,b.lab``); [] for one entered by hand. One with
    a timeout is dynamic too, and its comment is what somebody wrote (E693)."""
    made = _on(row.get("dynamic")) and not _text(row.get("timeout"))
    return _names(_text(row.get("comment")).lower()) if made else []


#: The rules a router called invalid to the end of the wait, by its controller and the
#: table, and when that was: each change of a batch is a check of its own, and would wait
#: again.
_STAY_INVALID: dict[tuple[UUID, str], tuple[float, frozenset[tuple[Any, ...]]]] = {}


def _invalid(rules: list[dict[str, Any]] | None) -> frozenset[tuple[Any, ...]]:
    """The rules that are on and not in use, each as it was read but for its counters."""
    return frozenset(
        tuple(sorted((k, _text(v)) for k, v in rule.items() if k not in ("bytes", "packets")))
        for rule in rules or ()
        if _on(rule.get("invalid")) and not _on(rule.get("disabled"))
    )


class _TooManyRowsError(Exception):
    """A table is too long to look through, by the router's own count of it."""


class _Facts:
    """The router's tables, each read once and only when an answer hangs on it."""

    def __init__(self, client: Any, controller_id: UUID) -> None:
        self.client = client
        self.controller_id = controller_id
        #: When this has waited enough for rules that are invalid; None: not yet waited.
        self.settled_by: float | None = None
        #: The router's own address FreeSDN connects to; None: translated on the way.
        self.here: str | None = None
        #: The interfaces that hold it.
        self.held_by: frozenset[str] = frozenset()
        #: The addresses the router sees FreeSDN come from; None: not told.
        self.sources: list[str | None] = [None]
        #: Whether it connects over IPv4 or IPv6.
        self.version = 4
        #: What the router did not give, and the question's words for it: its name, and
        #: that it is too long when that is why.
        self.unread: dict[str, str] = {}
        #: Those of them the router does not let FreeSDN's login read.
        self.forbidden: set[str] = set()
        #: What was not read and may be at the next try.
        self.try_again: list[str] = []
        self._tables: dict[str, list[dict[str, Any]] | None] = {}
        self._on_list: dict[tuple[str, str | None, frozenset[str]], int] = {}
        self._ways: dict[str | None, tuple[str | None, str]] = {}
        self._main_ways: dict[str | None, tuple[str | None, str]] = {}
        self._others: dict[str | None, set[str]] = {}

    async def tell(self, what: str, read: Callable[[], Awaitable[Any]]) -> Any:
        """One read; None when the router refuses it or takes too long."""
        try:
            async with asyncio.timeout(READ_SECONDS):
                return await read()
        except Exception as exc:  # noqa: BLE001 - one more thing it cannot tell
            logger.warning("MikroTik reach check: %s not read (%s)", what, type(exc).__name__)
            self.unread[what] = what
            code = exc.error_code if isinstance(exc, MikroTikAPIError) else None
            refused = code is not None and 400 <= code < 500 and code not in (408, 429)
            if _NOT_PERMITTED in str(exc).lower():
                self.forbidden.add(what)
                rows = "who is signed in (/user/active)" if what == _SESSIONS else "them"
                self.unread[what] = f"{what}, as the router does not let its login read {rows}"
            elif isinstance(exc, ResponseTooLargeError):
                self.unread[what] = f"{what} (the router's answer is too large)"
            elif isinstance(exc, _TooManyRowsError):
                self.unread[what] = f"{what} (more than {MOST_ROWS} rows)"
            elif not refused:
                self.try_again.append(what)
            return None

    async def rows(
        self, what: str, read: Callable[[], Awaitable[Any]]
    ) -> list[dict[str, Any]] | None:
        """A table; None: not given, or too long to look through."""
        if what not in self._tables:
            answer = await self.tell(what, read)
            if isinstance(answer, list) and len(answer) <= MOST_ROWS:
                self._tables[what] = [dict(row) for row in answer if isinstance(row, dict)]
            else:
                self._tables[what] = None
                if isinstance(answer, list):
                    self.unread[what] = f"{what} (more than {MOST_ROWS} rows)"
                self.unread.setdefault(what, what)
        return self._tables[what]

    async def counted(
        self, what: str, read: Callable[[], Awaitable[Any]], menu: str, *where: str
    ) -> list[dict[str, Any]] | None:
        """:meth:`rows` of a table that may be too long, which the router is asked first.
        Read all the same, a full routing table took longer than a read may: a confirmed
        change was told to try again, and that at every try (E784)."""

        async def unless_too_long() -> Any:
            try:
                count = await self.client.count_rows(menu, *where)
            except (MikroTikAPIError, KeyError, ValueError):
                count = 0  # it does not count: the read says why, or gives the rows
            if count > MOST_ROWS:
                raise _TooManyRowsError
            return await read()

        return await self.rows(what, unless_too_long)

    async def routes(self) -> list[dict[str, Any]] | None:
        return await self.counted(_ROUTES, self.client.get_routes, "/ip/route")

    async def rules(self, table: str) -> list[dict[str, Any]] | None:
        """A firewall table (:data:`_MENUS`), read again while the router calls a rule that
        is on invalid: in the second after it was added a drop did not count, and the
        accept rule above it was switched off without a question (E681)."""
        what, read = _MENUS[table]
        if self.asked(what):
            return self.table(what)
        rows = await self.rows(what, getattr(self.client, read))
        since, known = _STAY_INVALID.get((self.controller_id, table), (0.0, frozenset()))
        if time.monotonic() - since > SETTLED_FOR:
            known = frozenset()
        while _invalid(rows) - known:
            if self.settled_by is None:
                self.settled_by = time.monotonic() + SETTLE_SECONDS
            if time.monotonic() >= self.settled_by:
                since = time.monotonic()
                break
            await asyncio.sleep(SETTLE_PAUSE)
            del self._tables[what]
            rows = await self.rows(what, getattr(self.client, read))
        _STAY_INVALID[self.controller_id, table] = since, _invalid(rows)
        return rows

    def table(self, what: str) -> list[dict[str, Any]] | None:
        """A table as far as it was read; None: not given, too long or not asked for."""
        return self._tables.get(what)

    def asked(self, need: str) -> bool:
        return need in self._tables

    async def ask(self, need: str) -> None:
        """Read what an answer hangs on (one of a match's ``needs``)."""
        if need in (_ROUTES, _ROUTING_RULES):
            await self.routes()
            rules = await self.rows(_ROUTING_RULES, self.client.get_routing_rules)
            marks = {
                _text(r.get("routing-mark")) for r in rules or () if not _on(r.get("disabled"))
            }
            marks.update(*(self.other_tables(source) for source in self.sources))
            if marks - {""}:
                mangle = await self.rows(_MANGLE, self.client.get_firewall_mangle_rules)
                for rule in mangle or ():
                    if _text(rule.get("new-routing-mark")) in marks:
                        # The lists that would tell whether it marks the answers.
                        for source in self.sources:
                            for table in sorted(_marks_answers(self, rule, source)[1]):
                                await self.ask(table)
        elif need == _INTERFACE_LISTS:
            await self.rows(_INTERFACE_LISTS, self.client.get_interface_lists)
            await self.rows(_LIST_MEMBERS, self.client.get_interface_list_members)
        else:
            name = need.removeprefix(_list_named(""))
            read = partial(self.client.get_firewall_address_lists, list_name=name)
            await self.counted(need, read, "/ip/firewall/address-list", f"list={name}")

    # What is not read yet is MAYBE, with the table that would tell.

    def on_list(
        self, name: str, address: str | None, gone: frozenset[str] = frozenset()
    ) -> tuple[int, Needs, bool]:
        """Whether ``address`` is on an address list, the rows ``gone`` left out; the last
        value: the list was read."""
        need = _list_named(name)
        if need not in self._tables:
            return MAYBE, frozenset({need}), False
        rows = self._tables[need]
        if rows is None:
            return MAYBE, _NOTHING, False
        if (name, address, gone) not in self._on_list:
            listed = [
                row
                for row in rows
                if _text(row.get("list")) == name and not _on(row.get("disabled"))
            ]
            left = [row for row in listed if _text(row.get(".id")) not in gone]
            level = max(
                (
                    _address_matches(_text(row.get("address")), address)
                    for row in left
                    if not _is_a_name(row)
                ),
                default=NO,
            )
            # The router lists an address once: a name that stays may stand for one that was
            # entered by hand too. One that goes with one of its names is not listed again
            # for the others (RouterOS 7.25.3, lab CHR), so they are no way in.
            went = [row for row in listed if _text(row.get(".id")) in gone]
            names = {_text(row.get("address")).lower() for row in went if _is_a_name(row)}
            if any(map(_is_a_name, left)) and any(
                not _is_a_name(row)
                and names.isdisjoint(_stands_for(row))
                and _address_matches(_text(row.get("address")), address) != NO
                for row in went
            ):
                level = max(level, MAYBE)
            self._on_list[name, address, gone] = level
        return self._on_list[name, address, gone], _NOTHING, True

    def on_interface_list(self, name: str, interface: str, seen: tuple[str, ...] = ()) -> int:
        lists, members = self._tables[_INTERFACE_LISTS], self._tables[_LIST_MEMBERS]
        if lists is None or members is None or name in ("static", "dynamic"):
            return MAYBE
        row = next((r for r in lists if _text(r.get("name")) == name), None)
        if row is None:
            return MAYBE
        if name in seen:
            return NO
        seen = (*seen, name)
        found = NO
        for other in _names(row.get("include")):
            found = max(found, self.on_interface_list(other, interface, seen))
        for other in _names(row.get("exclude")):
            found = min(found, YES - self.on_interface_list(other, interface, seen))
        held = any(
            _text(m.get("list")) == name
            and _text(m.get("interface")) == interface
            and not _on(m.get("disabled"))
            for m in members
        )
        return YES if held else found

    def way(self, source: str | None) -> tuple[str | None, Needs]:
        """The interface FreeSDN's connection uses: the one the router answers it by.
        None when that is not one for sure (:meth:`why`). With a routing rule for it, or
        with several default routes in use when it is reached by one, the way back is no
        sign of the way in."""
        if not (self.asked(_ROUTES) and self.asked(_ROUTING_RULES)):
            return None, frozenset({_ROUTES})
        if source not in self._ways:
            self._ways[source] = self._way(source)
        return self._ways[source][0], _NOTHING

    def why(self, source: str | None) -> str:
        """Why :meth:`way` cannot tell; to be called after it."""
        return self._ways[source][1]

    def _way(self, source: str | None) -> tuple[str | None, str]:
        if source is None:
            if _SESSIONS in self.forbidden:
                return None, f"it could not read {self.unread[_SESSIONS]}"
            return None, "it could not tell from which address the router sees it come"
        if self.version == 6:
            return None, "it does not look at the router's IPv6 routes"
        rules = self.table(_ROUTING_RULES)
        if self.table(_ROUTES) is None or rules is None:
            missing = [self.unread[t] for t in (_ROUTES, _ROUTING_RULES) if t in self.unread]
            return None, f"it could not read {' and '.join(missing)}"
        if steering := _steering_rules(self, source):
            name = _routing_rule_name(steering[0])
            return None, f"the routing rule {name} may send the router's answers another way"
        way, why = self.main_way(source)
        for table in sorted(self.other_tables(source)) if way is not None else ():
            if self.may_use(table, source):
                return None, f"the routing table {table} may send the router's answers another way"
        return way, why

    def main_way(self, source: str | None) -> tuple[str | None, str]:
        """The same by the main table alone, whatever else may choose one; to be asked
        once the routes are read."""
        if source not in self._main_ways:
            self._main_ways[source] = self._main_way(source)
        return self._main_ways[source]

    def _main_way(self, source: str | None) -> tuple[str | None, str]:
        best = _best_routes(self.table(_ROUTES) or [], source)
        default = any(_is_default(route) for route in best)
        if default:  # with several in use, it may come in by the interface of any
            best = [
                route
                for route in self.table(_ROUTES) or []
                if _table(route) == "main" and _is_default(route) and _active(route)
            ]
        names = set[str]().union(*(_sends_by(route) for route in best))
        if len(names) > 1 and len(own := names & self.held_by) == 1:
            names = own  # what is sent to the address on one of them comes in there
        if len(names) == 1 and "" not in names:
            return names.pop(), ""
        if default and len(best) > 1:
            return None, "the router has more than one default route in use"
        return None, "the router's routes do not name one interface for it"

    def other_tables(self, source: str | None) -> set[str]:
        """The tables that would send the answers to ``source`` by another interface than
        the main one does; to be asked once the routes are read."""
        if source not in self._others:
            routes = self.table(_ROUTES) or []
            way, _ = self.main_way(source)
            self._others[source] = {
                table
                for table in {_table(route) for route in routes} - {"main"}
                if set[str]().union(*map(_sends_by, _best_routes(routes, source, table))) - {way}
            }
        return self._others[source]

    def may_use(self, table: str, source: str | None) -> bool:
        """Whether the router may answer ``source`` by a table that no routing rule sends
        the answers to: a mangle rule marks them with its name, or it is that of a VRF and
        the address FreeSDN connects to is in there."""
        return _may_be_marked(self, table, source) or any(
            _table(route) == table
            and _active(route)
            and _distance(route) == 0  # connected
            and (self.here is None or _address_matches(_destination(route), self.here) == YES)
            for route in self.table(_ROUTES) or []
        )


# ── The routes FreeSDN is answered by ────────────────────────────────


def _destination(route: dict[str, Any]) -> str:
    return _text(route.get("dst-address")) or "0.0.0.0/0"


def _is_default(route: dict[str, Any]) -> bool:
    return _destination(route) == "0.0.0.0/0"


def _table(route: dict[str, Any]) -> str:
    return _text(route.get("routing-table")) or "main"


def _distance(route: dict[str, Any]) -> int:
    text = _text(route.get("distance"))
    return int(text) if text.isdigit() else 1


def _active(route: dict[str, Any]) -> bool:
    """Whether the router uses the route: one whose gateway does not answer, or behind
    another of a shorter distance, is listed and not used."""
    return not any(_on(route.get(key)) for key in ("disabled", "inactive")) and _on(
        route.get("active", "true")
    )


def _sends_by(route: dict[str, Any]) -> set[str]:
    """The interfaces a route sends by; "" for a gateway it names no interface of."""
    names = set()
    for hop in _names(_text(route.get("immediate-gw")) or _text(route.get("gateway"))):
        address, _, interface = hop.partition("%")
        names.add(interface or ("" if _version(address) else address))
    return names


def _is_blackhole(route: dict[str, Any]) -> bool:
    return "blackhole" in route and _text(route["blackhole"]).lower() not in ("false", "no")


def _best_routes(
    routes: list[dict[str, Any]], source: str | None, table: str = "main"
) -> list[dict[str, Any]]:
    """The active routes of a table that carry the answers to ``source``."""
    best: list[dict[str, Any]] = []
    rank: tuple[int, int] | None = None
    for route in routes:
        if _table(route) != table or not _active(route):
            continue
        spec = _destination(route)
        if source is None or _address_matches(spec, source) != YES:
            continue
        prefix = int(spec.partition("/")[2] or 32)
        this = (-prefix, _distance(route))
        if rank is None or this < rank:
            best, rank = [route], this
        elif this == rank:
            best.append(route)
    return best


def _steers(facts: _Facts, rule: dict[str, Any], source: str | None) -> bool:
    """Whether a routing rule may send the answers to ``source`` by another table. One
    for what comes in by an interface FreeSDN does not use is not about them, nor is one
    for a routing mark that no mangle rule gives them."""
    if _on(rule.get("disabled")):
        return False
    if _text(rule.get("action")).startswith("lookup") and _text(rule.get("table")) == "main":
        return False
    if interface := _text(rule.get("interface")):
        way, _ = facts.main_way(source)
        if way is not None and way != interface:
            return False
    mark = _text(rule.get("routing-mark"))
    if mark and not _may_be_marked(facts, mark, source):
        return False
    return all(
        not _text(rule.get(key)) or _address_matches(_text(rule.get(key)), end) != NO
        for key, end in (("src-address", facts.here), ("dst-address", source))
    )


def _settles(facts: _Facts, rule: dict[str, Any], source: str | None) -> bool:
    """Whether the router surely looks no further than this routing rule for the way of
    the answers to ``source``."""
    if _on(rule.get("disabled")) or _on(rule.get("inactive")) or _on(rule.get("invalid")):
        return False
    if any(_text(rule[key]) for key in rule if key[0] != "." and key not in _ROUTING_RULE_KEYS):
        return False
    if any(
        _text(rule.get(key)) and _address_matches(_text(rule.get(key)), end) != YES
        for key, end in (("src-address", facts.here), ("dst-address", source))
    ):
        return False
    # A lookup in a table without a route for it goes on with the next rule.
    return _text(rule.get("action")) != "lookup" or bool(
        _best_routes(facts.table(_ROUTES) or [], source, _text(rule.get("table")) or "main")
    )


def _steering_rules(facts: _Facts, source: str | None) -> list[dict[str, Any]]:
    """The routing rules that may send the answers to ``source`` by another table. The
    router takes them in their order: one that surely decides is the last that counts."""
    found = []
    for rule in facts.table(_ROUTING_RULES) or ():
        if _steers(facts, rule, source):
            found.append(rule)
        if _settles(facts, rule, source):
            break
    return found


def _may_be_marked(facts: _Facts, mark: str, source: str | None) -> bool:
    """Whether a mangle rule may give the router's answers to ``source`` a routing mark.
    They pass the output chain, and the chains it jumps to, but none of the others."""
    rules = facts.table(_MANGLE)
    return rules is None or any(
        _text(rule.get("new-routing-mark")) == mark and _marks_answers(facts, rule, source)[0] != NO
        for rule in rules
    )


def _answers(facts: _Facts, source: str | None) -> _Flow:
    """The router's answers to ``source`` as its mangle rules meet them, before a routing
    mark: by the main table. To be asked once the routes are read."""
    return _Flow(
        "output",
        "established",
        facts.here,
        source,
        _api_ports(facts),
        _CLIENT_PORTS,
        out_interface=facts.main_way(source)[0],
        seeks="mark-routing",
    )


def _marks_answers(facts: _Facts, rule: dict[str, Any], source: str | None) -> tuple[int, Needs]:
    """Whether a mangle rule gives the router's answers to ``source`` a routing mark, and
    the lists that would tell."""
    if (
        _text(rule.get("action")).lower() != "mark-routing"
        or rule.get("chain") in _NOT_FOR_ANSWERS
        or _on(rule.get("disabled"))
        or _on(rule.get("invalid"))
    ):
        return NO, _NOTHING
    level, needs = _rule_matches(rule, _answers(facts, source), _Lists(facts))
    # Whether something jumps to a chain of its own is not looked up.
    return (level if rule.get("chain") == "output" else min(level, MAYBE)), needs


def _routing_rule_name(rule: dict[str, Any]) -> str:
    says = ("src-address", "dst-address", "interface", "routing-mark", "table")
    parts = [f"{key} {_text(rule.get(key))}" for key in says if _text(rule.get(key))]
    return f"{_text(rule.get('.id'))} ({', '.join(parts)})"


# ── A rule against the connection ────────────────────────────────────


@dataclass(frozen=True)
class _Flow:
    """One direction of FreeSDN's connection, as the router's firewall meets it."""

    chain: str
    state: str
    src: str | None
    dst: str | None
    src_ports: range
    dst_ports: range
    in_interface: str | None = None
    out_interface: str | None = None
    #: What would tell an interface that is None.
    unsure: Needs = _NOTHING
    #: The mangle action this is about; "": what stops the connection.
    seeks: str = ""


@dataclass(frozen=True)
class _Lists:
    """The router's lists as one side of the change has them."""

    facts: _Facts
    #: The address lists the change may put FreeSDN on or take it off, by an entry or by
    #: a rule that fills one, and the rules it alters.
    altered: frozenset[str] = frozenset()
    rules: frozenset[str] = frozenset()
    #: An entry only this side has, the one the change adds or takes away: the list and
    #: the address. Then the ids of the rows that go with one it deletes.
    entry: tuple[str, str] | None = None
    gone: frozenset[str] = frozenset()
    #: The address lists the router's own rules put FreeSDN's address on.
    filled: dict[str, Needs] = field(default_factory=dict)
    #: Whether FreeSDN's connection has a mark, by the match and the mark; MAYBE else.
    marks: dict[tuple[str, str], int] = field(default_factory=dict)

    def holds_address(self, name: str, address: str | None) -> tuple[int, Needs]:
        level, needs, read = self.facts.on_list(name, address, self.gone)
        if name in self.altered and not read:
            level = NO  # so that what the change does to the list shows
        if self.entry is not None and self.entry[0] == name:
            level = max(level, _address_matches(self.entry[1], address))
        if name in self.filled:
            level, needs = max(level, MAYBE), needs | self.filled[name]
        return level, needs if level != YES else _NOTHING

    def varies(self, rule: dict[str, Any]) -> bool:
        """Whether the change alters what ``rule`` takes in."""
        return _text(rule.get(".id")) in self.rules or not self.altered.isdisjoint(
            _lists_named(rule)
        )

    def holds_interface(self, name: str, interface: str | None, unsure: Needs) -> tuple[int, Needs]:
        if name in ("all", "none"):
            return (YES if name == "all" else NO), _NOTHING
        if not self.facts.asked(_INTERFACE_LISTS):
            unsure = unsure | {_INTERFACE_LISTS}
        if interface is None or not self.facts.asked(_INTERFACE_LISTS):
            return MAYBE, unsure
        return self.facts.on_interface_list(name, interface), _NOTHING


def _lists_named(rule: dict[str, Any]) -> set[str]:
    return {
        _text(rule.get(key)).lstrip("!").strip()
        for key in ("src-address-list", "dst-address-list")
        if _text(rule.get(key))
    }


def _interface_matches(name: str, interface: str | None, unsure: Needs) -> tuple[int, Needs]:
    if interface is None or name.startswith("all-"):
        return MAYBE, unsure
    return (YES if name == interface else NO), _NOTHING


def _rule_matches(rule: dict[str, Any], flow: _Flow, lists: _Lists) -> tuple[int, Needs]:
    """Whether every match of ``rule`` takes the connection in, and the tables that
    would tell when that is not sure."""

    def sure(level: int) -> tuple[int, Needs]:
        return level, _NOTHING

    judges: dict[str, Callable[[str], tuple[int, Needs]]] = {
        "protocol": lambda v: sure(YES if v.lower() in ("tcp", "6", "all") else NO),
        "src-address": lambda v: sure(_address_matches(v, flow.src)),
        "dst-address": lambda v: sure(_address_matches(v, flow.dst)),
        "src-address-list": lambda v: lists.holds_address(v, flow.src),
        "dst-address-list": lambda v: lists.holds_address(v, flow.dst),
        "in-interface": lambda v: _interface_matches(v, flow.in_interface, flow.unsure),
        "out-interface": lambda v: _interface_matches(v, flow.out_interface, flow.unsure),
        "in-interface-list": lambda v: lists.holds_interface(v, flow.in_interface, flow.unsure),
        "out-interface-list": lambda v: lists.holds_interface(v, flow.out_interface, flow.unsure),
        "src-port": lambda v: sure(_ports_match(v, flow.src_ports)),
        "dst-port": lambda v: sure(_ports_match(v, flow.dst_ports)),
        "port": lambda v: sure(
            max(_ports_match(v, flow.src_ports), _ports_match(v, flow.dst_ports))
        ),
        "connection-state": lambda v: sure(YES if flow.state in _names(v.lower()) else NO),
        "connection-mark": lambda v: sure(lists.marks.get(("connection-mark", v), MAYBE)),
        "packet-mark": lambda v: sure(lists.marks.get(("packet-mark", v), MAYBE)),
    }
    found, open_ = YES, _NOTHING
    for key, value in rule.items():
        text = _text(value)
        if key in _NOT_A_MATCH or not text:
            continue
        judge = judges.get(key)
        named = text[1:].strip() if text[0] == "!" else text
        level, needs = judge(named) if judge is not None else sure(MAYBE)
        level = YES - level if text[0] == "!" else level
        if level == NO:
            return NO, _NOTHING
        if level == MAYBE:
            open_ |= needs
        found = min(found, level)
    return found, open_


# ── The rules the connection meets ───────────────────────────────────


@dataclass(frozen=True)
class _Step:
    """A rule on the connection's way that ends it there, or lets it through."""

    rule: dict[str, Any]
    match: int
    stops: bool
    #: The tables that would tell whether it matches, when that is not sure.
    needs: Needs = _NOTHING
    #: The change alters the rule, or one that jumps to it.
    varies: bool = False
    #: The router calls the rule, or one that jumps to it, invalid.
    invalid: bool = False

    @property
    def identity(self) -> tuple[Any, ...]:
        matches = sorted(
            (key, _text(value))
            for key, value in self.rule.items()
            if key not in _NOT_A_MATCH and _text(value)
        )
        return (self.rule.get(".id"), *(_text(self.rule.get(k)) for k in _DOES), *matches)


@dataclass(frozen=True)
class _Stop:
    """What may stop the connection after the change and did not before."""

    step: _Step
    #: The rule that kept the connection from it before.
    lost: _Step | None
    needs: Needs
    flow: _Flow
    table: str


def _stops(rule: dict[str, Any], flow: _Flow) -> bool:
    action = _text(rule.get("action")).lower()
    if flow.seeks:
        return action == flow.seeks
    if flow.chain != "dstnat":
        return action in _FILTER_STOPS
    if action == "redirect":
        # To the same port of the router itself: the connection still arrives.
        port = _text(rule.get("to-ports"))
        return bool(port) and _ports_match(port, flow.dst_ports) != YES
    return action in _NAT_STOPS


def _goes_on(rule: dict[str, Any]) -> bool:
    """Whether what a mangle rule marks or changes goes on to the next one. Only there do
    rules have the field, and theirs is ``yes`` unless told otherwise."""
    return _text(rule.get("passthrough")).lower() not in ("false", "no")


def _way_through(
    rules: list[dict[str, Any]],
    flow: _Flow,
    lists: _Lists,
    chain: str | None = None,
    entered: tuple[str, ...] = (),
) -> tuple[list[_Step], bool]:
    """The rules that decide about the connection, in order, down to the first that
    surely does. The second value says whether one did. One that is invalid may stop the
    connection, and does nothing else."""
    chain = chain or flow.chain
    steps: list[_Step] = []
    for rule in rules:
        if rule.get("chain") != chain or _on(rule.get("disabled")):
            continue
        action = _text(rule.get("action")).lower() or "accept"
        invalid = _on(rule.get("invalid"))
        if invalid and (flow.seeks or not (action == "jump" or _stops(rule, flow))):
            continue
        match, needs = _rule_matches(rule, flow, lists)
        if match == NO:
            continue
        match = min(match, MAYBE) if invalid else match
        varies = lists.varies(rule)
        if action == "jump":
            target = _text(rule.get("jump-target"))
            if target in (*entered, chain):
                continue
            inner, ended = _way_through(rules, flow, lists, target, (*entered, chain))
            steps += [
                replace(
                    step,
                    match=min(step.match, match),
                    needs=step.needs | needs,
                    varies=step.varies or varies,
                    invalid=step.invalid or invalid,
                )
                for step in inner
                if step.stops or not invalid
            ]
            if ended and match == YES:
                return steps, True
        elif action == "return":
            steps.append(_Step(rule, match, stops=False, needs=needs, varies=varies))
            if match == YES:
                return steps, False
        elif _stops(rule, flow) or action in ("accept", "redirect") or not _goes_on(rule):
            steps.append(_Step(rule, match, _stops(rule, flow), needs, varies, invalid))
            if match == YES and not (action.startswith("mark-") and _goes_on(rule)):
                return steps, True
    return steps, False


def _new_stop(before: list[_Step], after: list[_Step]) -> tuple[_Step, _Step | None, Needs] | None:
    """The first rule that may stop the connection now and did not before, or that a
    rule above it kept the connection from before (the second value). The last: the
    tables that would tell, those of the rules that may let it through first included.
    As long as one of them would tell about a rule the change alters, the rule is
    returned for that alone."""
    was: dict[tuple[Any, ...], tuple[int, list[_Step]]] = {}
    passes: list[_Step] = []
    for step in before:
        if step.stops:
            was.setdefault(step.identity, (step.match, list(passes)))
        else:
            passes.append(step)
    above: set[tuple[Any, ...]] = set()
    needs = altered = _NOTHING
    for step in after:
        if not step.stops:
            above.add(step.identity)
            needs |= step.needs
            altered |= step.needs if step.varies else _NOTHING
            continue
        match, let_in = was.get(step.identity, (NO, []))
        lost = next((p for p in let_in if p.identity not in above), None)
        if match < step.match or altered or (step.varies and step.needs):
            return step, None, needs | step.needs
        if lost is not None:
            return step, lost, needs | step.needs | lost.needs
    return None


def _describe_rule(rule: dict[str, Any]) -> str:
    shown = redact_secrets(rule)
    parts = [f"chain {_text(shown.get('chain'))}", f"action {_text(shown.get('action'))}"]
    parts += [
        f"{key} {_text(value)}"
        for key, value in shown.items()
        if key not in _NOT_A_MATCH and _text(value)
    ]
    comment = _text(shown.get("comment"))
    name = _text(rule.get(".id"))
    return f"{name} ({', '.join(parts)}{f', comment {comment!r}' if comment else ''})"


# ── The three questions ──────────────────────────────────────────────


class NoLongerListedError(HTTPException):
    """The router does not list what the change is for: the change can never be made, so
    it is closed as the applier's own check closes it, not kept to be asked about."""

    def __init__(self, what: str, target_id: str | None) -> None:
        super().__init__(
            404,
            detail=reply_text(
                f"The router no longer has the {what} {target_id}. Nothing was changed"
            ),
        )


def _listed(rows: list[dict[str, Any]], target_id: str | None, what: str) -> dict[str, Any]:
    try:
        return listed_row(rows, target_id, what)
    except HTTPException:
        raise NoLongerListedError(what, target_id) from None


def _rules_after(change: Any, rules: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
    """The rule table after the change; None when a new order does not name every rule
    (applying it refuses)."""
    payload = change.payload or {}
    done = {_id_key(rid) for rid in getattr(change, "done", ())}
    if change.operation == "delete":
        done.add(_id_key(_text(change.target_id)))
        return [rule for rule in rules if _id_key(_text(rule.get(".id"))) not in done]
    if change.feature == _FILTER_REORDER:
        order = payload.get("order")
        by_id = {_id_key(_text(rule.get(".id"))): rule for rule in rules}
        keys = [_id_key(str(rid)) for rid in order] if isinstance(order, list) else []
        if set(keys) != set(by_id):
            return None
        return [by_id[key] for key in keys]
    sets, clears = split_edit(payload)
    if change.feature != _FILTER_TOGGLE and change.operation == "create":
        after = [*rules]
        place = _id_key(_text(sets.get("place-before")))
        index = next(
            (i for i, r in enumerate(rules) if place and _id_key(_text(r.get(".id"))) == place),
            len(rules),
        )
        after.insert(index, {**sets, ".id": "the new rule"})
        return after
    what = "mangle rule" if change.feature == _MANGLE_RULE else "firewall rule"
    index = rules.index(_listed(rules, change.target_id, what))
    if change.feature == _FILTER_TOGGLE:
        sets = {"disabled": "false" if _on(payload.get("enabled")) else "true"}
        clears = []

    def changed(rule: dict[str, Any]) -> dict[str, Any]:
        # Judged as if the router takes it: its old ``invalid`` mark may not survive.
        kept = {k: v for k, v in rule.items() if k != "invalid" and k not in clears}
        return {**kept, **sets}

    return [
        changed(rule) if i == index or (done and _id_key(_text(rule.get(".id"))) in done) else rule
        for i, rule in enumerate(rules)
    ]


#: The rules FreeSDN's connection meets. The raw ones only for a list one may use.
_MENUS = {
    "filter": ("the filter rules", "get_firewall_filter_rules"),
    "NAT": ("the NAT rules", "get_firewall_nat_rules"),
    "raw": ("the raw rules", "get_firewall_raw_rules"),
}


def _api_ports(facts: _Facts) -> range:
    """The router's port FreeSDN connects to; any when it is translated on the way."""
    api = getattr(facts.client, "port", None)
    return range(api, api + 1) if facts.here and isinstance(api, int) else _ANY_PORT


def _flows(facts: _Facts, source: str | None) -> list[tuple[str, _Flow]]:
    """FreeSDN's connection as each table meets it: it, and the router's answers."""
    ports = _api_ports(facts)
    way, unsure = facts.way(source)
    to = _Flow(
        "input", "new", source, facts.here, _CLIENT_PORTS, ports, in_interface=way, unsure=unsure
    )
    answers = _Flow(
        "output",
        "established",
        facts.here,
        source,
        ports,
        _CLIENT_PORTS,
        out_interface=way,
        unsure=unsure,
    )
    return [
        ("filter", to),
        ("filter", replace(to, state="established")),
        ("filter", answers),
        ("NAT", replace(to, chain="dstnat")),
        ("raw", replace(to, chain="prerouting")),
        ("raw", answers),
    ]


async def _takes_in(facts: _Facts, rule: dict[str, Any], table: str, *, look: bool) -> bool:
    """Whether a rule may take FreeSDN's connection in; ``look``: what would tell is read."""
    while True:
        found, open_ = False, _NOTHING
        for source in facts.sources:
            for name, flow in _flows(facts, source):
                if name != table:
                    continue
                match, needs = _rule_matches(rule, flow, _Lists(facts))
                if match != NO:
                    found, open_ = True, open_ | needs
        unread = sorted(need for need in open_ if not facts.asked(need))
        if not found or not look or not unread:
            return found
        for need in unread:
            await facts.ask(need)


async def _rule_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    payload = change.payload or {}
    entry: tuple[str, str] | None = None
    goes: dict[str, Any] | None = None
    new_rule: dict[str, Any] | None = None
    if change.feature == _ADDRESS_LIST:
        tables = ["filter", "NAT", "raw"]
        entry = (
            _text(payload.get("list") or payload.get("list_name")),
            _text(payload.get("address")),
        )
        if change.operation == "delete":
            goes = await _entry_gone(facts, change)
            if goes is None:
                return (
                    f"FreeSDN could not read {facts.unread[_ENTRY]}, so it cannot tell whether "
                    "a rule lets it in by that one"
                )
            entry = _text(goes.get("list")), _text(goes.get("address"))
        ends = (facts.here, *facts.sources)
        if not entry[0] or all(_address_matches(entry[1], end) == NO for end in ends):
            return None
    else:
        tables = ["NAT" if change.feature == _NAT_RULE else "filter"]
        if change.operation == "create" and change.feature != _FILTER_TOGGLE:
            new_rule = split_edit(payload)[0]
            if not await _takes_in(facts, new_rule, tables[0], look=False):
                return None

    before: dict[str, list[dict[str, Any]]] = {}
    for table in tables:
        what, rows = _MENUS[table][0], await facts.rules(table)
        if rows is not None:
            before[table] = rows
        elif entry is not None:
            return (
                f"FreeSDN could not read {what}, and one of them may use the address list "
                f"{entry[0]}"
            )
        elif new_rule is None or await _takes_in(facts, new_rule, table, look=True):
            return (
                f"FreeSDN could not read {what}, so it cannot tell what this does to its own "
                "connection"
            )
        else:
            return None

    after = before
    touched: list[dict[str, Any]] = []
    if entry is not None:
        if not any(entry[0] in _lists_named(rule) for rules in before.values() for rule in rules):
            return None
    else:
        [(table, rules)] = before.items()
        changed = _rules_after(change, rules)
        if changed is None:
            return None
        kept = {id(rule) for rule in rules} & {id(rule) for rule in changed}
        touched = [rule for rule in (*rules, *changed) if id(rule) not in kept]
        # Routed traffic, and an answer's source, never decide about FreeSDN's way in. What
        # the same request changes before this was judged already.
        other = "srcnat" if table == "NAT" else "forward"
        own = _id_key(_text(change.target_id)) if getattr(change, "done", ()) else ""
        mine = [r for r in touched if not own or _id_key(_text(r.get(".id"))) == own]
        if touched and all(rule.get("chain") == other for rule in mine):
            return None
        after = {table: changed}

    lists = _Lists(
        facts,
        altered=_altered(touched, entry, [rule for rules in before.values() for rule in rules]),
        rules=frozenset(_text(rule.get(".id")) for rule in touched),
    )
    was, now = lists, replace(lists, entry=entry)
    shared = ""
    if goes is not None and entry is not None:
        now = replace(lists, gone=await _rows_gone(facts, goes))
        shared = _shared(facts, goes)
        if facts.table(_list_named(entry[0])) is None:
            was = replace(lists, entry=entry)
    while True:
        found = _stopped(was, now, before, after)
        if found is None:
            for source in facts.sources if "NAT" in before else ():
                if await _port_lost(facts, source, before["NAT"], after["NAT"], was, now):
                    return f"{_port_words(facts, source, router)} after this change{shared}"
            return None
        unread = sorted(need for need in found.needs if not facts.asked(need))
        if not unread:
            return _rule_words(found, facts, router) + shared
        for need in unread:
            await facts.ask(need)


def _fills(rule: dict[str, Any]) -> bool:
    return _text(rule.get("action")) == "add-src-to-address-list"


def _altered(
    touched: list[dict[str, Any]], entry: tuple[str, str] | None, rules: list[dict[str, Any]]
) -> frozenset[str]:
    """The address lists the change may put FreeSDN on or take it off: the one it adds to,
    those a rule it alters fills, and those a rule fills that reads one of these."""
    altered = {_text(rule.get("address-list")) for rule in touched if _fills(rule)}
    if entry is not None:
        altered.add(entry[0])
    while True:
        more = {
            _text(rule.get("address-list"))
            for rule in rules
            if _fills(rule) and not altered.isdisjoint(_lists_named(rule))
        }
        if more <= altered:
            return frozenset(altered)
        altered |= more


def _met(rules: list[dict[str, Any]], flow: _Flow, lists: _Lists) -> tuple[list[_Step], bool]:
    """:func:`_way_through` with the address lists as the rules themselves fill them."""
    return _way_through(rules, flow, replace(lists, filled=_filled(rules, flow, lists)))


def _stopped(
    was: _Lists,
    now: _Lists,
    before: dict[str, list[dict[str, Any]]],
    after: dict[str, list[dict[str, Any]]],
) -> _Stop | None:
    """The first rule that may stop FreeSDN's connection by this change, as far as the
    tables read so far say. ``was`` and ``now``: the lists before the change and after."""
    for source in was.facts.sources:
        for table, flow in _flows(was.facts, source):
            if table not in before:
                continue
            stop = _new_stop(_met(before[table], flow, was)[0], _met(after[table], flow, now)[0])
            if stop is not None:
                step, lost, needs = stop
                own = frozenset(_list_named(name) for name in was.altered)
                return _Stop(step, lost, needs | own, flow, table)
    return None


async def _port_lost(
    facts: _Facts,
    source: str | None,
    before: list[dict[str, Any]],
    after: list[dict[str, Any]],
    was: _Lists,
    now: _Lists,
) -> bool:
    """Whether FreeSDN at ``source`` surely gets in by a NAT rule that sends it to another
    port or address, and after the change no rule may, where the router has no service at
    the port FreeSDN connects to."""
    if source is None or facts.here is None:
        return False
    [flow] = [flow for table, flow in _flows(facts, source) if table == "NAT"]
    while True:
        (by, ended), (then, _) = _met(before, flow, was), _met(after, flow, now)
        # Here what "stops" the connection is what lets FreeSDN in: not an invalid one.
        by, then = [[step for step in steps if not step.invalid] for steps in (by, then)]
        if not any(step.stops for step in by):
            return False
        unread = _unread(facts, [*by, *then])
        if not unread:
            break
        for need in sorted(unread):
            await facts.ask(need)
    if not ended or len(by) > 1 or any(step.stops for step in then):
        return False
    services = await facts.rows(_SERVICES, facts.client.get_services)
    port = _text(getattr(facts.client, "port", None))
    return bool(services) and not any(
        _text(row.get("port")) == port and not _on(row.get("disabled")) for row in services or ()
    )


def _port_words(facts: _Facts, source: str | None, router: str | None) -> str:
    return (
        f"FreeSDN at {source} reaches this router at {router}, port "
        f"{getattr(facts.client, 'port', None)}, and nothing on the router answers at that port"
    )


def _filled(rules: list[dict[str, Any]], flow: _Flow, lists: _Lists) -> dict[str, Needs]:
    """The address lists the router's own rules put FreeSDN's address on, and what
    would tell when that is not sure."""
    filled: dict[str, Needs] = {}
    for rule in rules:
        if _fills(rule) and rule.get("chain") != "forward" and not _on(rule.get("disabled")):
            match, needs = _rule_matches(rule, flow, lists)
            if match != NO:
                name = _text(rule.get("address-list"))
                filled[name] = filled.get(name, _NOTHING) | needs
    return filled


def _rule_words(found: _Stop, facts: _Facts, router: str | None) -> str:
    source = found.flow.dst if found.flow.chain == "output" else found.flow.src
    would = "would" if found.step.match == YES and source else "could"
    words = (
        f"FreeSDN reaches this router at {router or 'an address it could not resolve'}, "
        f"port {getattr(facts.client, 'port', None) or 'unknown'}, "
        f"from {source or 'an address it could not tell'}, and the {found.table} rule "
        f"{_describe_rule(found.step.rule)} {would} stop it"
    )
    if found.step.invalid:
        words += " (the router calls it invalid now, which may pass)"
    if found.lost is not None:
        words += f" once {_describe_rule(found.lost.rule)} no longer lets it through first"
    return words


def _changed(row: dict[str, Any], payload: dict[str, Any], ignored: tuple[str, ...]) -> set[str]:
    """The fields an edit gives another value (the edit forms may resend the rest)."""
    return {
        key
        for key, value in payload.items()
        if key not in (*ignored, "confirmed", "force") and _text(value) != _text(row.get(key))
    }


async def _route_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    payload = dict(change.payload or {})

    def carries(route: dict[str, Any]) -> bool:
        return any(_address_matches(_destination(route), s) != NO for s in facts.sources)

    if change.operation == "create" and not carries(payload):
        return None
    routes = await facts.routes()
    if routes is None:
        return (
            f"FreeSDN could not read {facts.unread[_ROUTES]}, so it cannot tell whether this "
            "one carries its own connection"
        )
    row: dict[str, Any] = {}
    others = routes
    if change.operation == "update":
        row = _listed(routes, change.target_id, "route")
        if not _changed(row, payload, ("comment",)):
            return None
    elif change.operation == "delete":
        row = _row_of(routes, change.target_id)
        if not row or _on(row.get("disabled")):
            return None
    if row:
        others = [r for r in routes if r is not row]
    # Judged as if the router uses it: a route is active once its gateway answers.
    new = {**row, **payload, "active": "true", "inactive": "false"}
    after = [*others, new]
    if change.operation == "delete":
        new, after = row, others
    name = f"to {_destination(new)} by {_text(new.get('gateway'))}"
    if not carries(new) and not (row and carries(row)):
        return None
    elsewhere = {_table(route) for route in (row, new) if route} - {"main"}
    if elsewhere:
        await facts.ask(_ROUTING_RULES)
        rules = facts.table(_ROUTING_RULES)
        if rules is None or any(
            _text(rule.get("table")) in elsewhere
            for source in facts.sources
            for rule in _steering_rules(facts, source)
        ):
            return (
                "FreeSDN could not tell whether the router's routing rules send its own "
                f"connection by the table {', '.join(sorted(elsewhere))}, and the route "
                f"{name} is in it"
            )

    def hops(rows: list[dict[str, Any]], source: str | None) -> set[tuple[str, str]]:
        return {
            (_text(r.get("gateway")), "blackhole" if _is_blackhole(r) else "")
            for r in _best_routes(rows, source)
        }

    for source in facts.sources:
        if source is None:
            if elsewhere == {_table(route) for route in (row, new) if route}:
                continue
            return (
                "FreeSDN could not tell which route carries its own connection, and the "
                f"route {name} may"
            )
        if hops(routes, source) != hops(after, source):
            return (
                f"the router answers FreeSDN at {source} by the route this change decides "
                f"(the route {name})"
            )
    return None


#: The marks a mangle rule may go by: the action that gives one, the field that names it
#: there, and the match that goes by it.
_MARKS_READ = (
    ("mark-connection", "new-connection-mark", "connection-mark"),
    ("mark-packet", "new-packet-mark", "packet-mark"),
)


def _decides_a_mark(rule: dict[str, Any]) -> bool:
    """Whether a mangle rule may have a say in the marks of the router's answers: it gives
    one, or it sends them past the rules that do."""
    chain, action = rule.get("chain"), _text(rule.get("action")).lower()
    if chain == "forward":
        return False
    if action in ("", "accept", "return", "jump", "mark-connection") or not _goes_on(rule):
        return True
    return action in ("mark-routing", "mark-packet") and chain not in _NOT_FOR_ANSWERS


def _marked_flows(facts: _Facts, source: str | None, gives: str) -> list[_Flow]:
    """Where a rule can give FreeSDN's connection the mark that the router's answers have
    in the output chain. A connection keeps its mark, so any chain it passes counts, on
    its way in too; a packet's own is given in the output chain."""
    answers = _answers(facts, source)
    flows = [answers]
    if gives == "mark-connection":
        way, _ = facts.way(source)
        to = replace(
            answers,
            src=source,
            dst=facts.here,
            src_ports=_CLIENT_PORTS,
            dst_ports=_api_ports(facts),
            in_interface=way,
            out_interface=None,
        )
        flows += [
            replace(to, chain=chain, state=state)
            for chain in ("prerouting", "input")
            for state in ("new", "established")
        ]
        flows.append(replace(answers, chain="postrouting", out_interface=way))
    return [replace(flow, seeks=gives) for flow in flows]


def _deciding(rules: list[dict[str, Any]], flow: _Flow, lists: _Lists) -> list[_Step]:
    """The rules that decide which mark the flow gets, in order: those that give it one,
    and above them those that send it past them."""
    steps, _ = _way_through(rules, flow, lists)
    while steps and not steps[-1].stops:
        steps.pop()
    return steps


def _said(step: _Step) -> tuple[Any, ...]:
    marks = (_text(step.rule.get(key)) for key in _NEW_MARKS)
    return (step.rule.get(".id"), _text(step.rule.get("action")), step.match, *marks)


def _differs(before: list[_Step], after: list[_Step]) -> bool:
    """Whether other rules decide after the change, or less surely. One it alters that may
    take the flow in is another one: what it takes in is not known on either side."""
    return [_said(step) for step in before] != [_said(step) for step in after] or any(
        step.varies and step.match != YES for step in (*before, *after)
    )


def _unread(facts: _Facts, steps: list[_Step]) -> set[str]:
    return {need for step in steps for need in step.needs if not facts.asked(need)}


def _marked_otherwise(
    lists: _Lists,
    before: list[dict[str, Any]],
    after: list[dict[str, Any]],
    source: str | None,
) -> tuple[str | None, set[str]]:
    """What the change does to the routing mark of the router's answers to ``source``, and
    the lists still to be read that may say it does nothing."""
    facts, answers = lists.facts, _answers(lists.facts, source)
    to = f"the router's answers to FreeSDN at {source or 'an address it could not tell'}"
    was, now = _deciding(before, answers, lists), _deciding(after, answers, lists)
    if _differs(was, now):
        old, new = {_said(step) for step in was}, {_said(step) for step in now}
        given = [
            s for s in now if s.stops and (_said(s) not in old or (s.varies and s.match != YES))
        ]
        taken = [s for s in was if s.stops and _said(s) not in new]
        # Neither: only whether something keeps them from a rule is another.
        step = next(iter(given or taken or [s for s in now if s.stops]))
        gives = "gives" if step.match == YES else "may give"
        if not given:
            gives = "no longer gives" if taken else "may give"
        return (
            f"after this change the mangle rule {_describe_rule(step.rule)} {gives} {to} the "
            f"routing mark {_text(step.rule.get('new-routing-mark'))}, and by that they may "
            "go another way"
        ), _unread(facts, [*was, *now])
    for gives, sets, names in _MARKS_READ:
        if not any(_text(rule.get(names)) for rule in after):
            continue
        marks, changed, seen = {"no-mark"}, False, set[str]()
        for flow in _marked_flows(facts, source, gives):
            was, now = _deciding(before, flow, lists), _deciding(after, flow, lists)
            marks |= {_text(step.rule.get(sets)) for step in (*was, *now) if step.stops}
            changed = changed or _differs(was, now)
            seen |= _unread(facts, [*was, *now])
        # What decides with each of them: whether it matters which one the connection has.
        ways = [
            _deciding(
                after,
                answers,
                replace(lists, marks={(names, m): YES if m == mark else NO for m in marks}),
            )
            for mark in sorted(marks)
        ]
        if changed and any(_differs(ways[0], way) for way in ways):
            steps = [step for way in ways for step in way if step.stops]
            kept = set.intersection(*({_said(step) for step in way} for way in ways))
            step = next((s for s in steps if _said(s) not in kept), steps[0])
            what = names.replace("-", " ")
            return (
                f"this change decides which {what} FreeSDN's connection from "
                f"{source or 'an address it could not tell'} has, and by that the mangle rule "
                f"{_describe_rule(step.rule)} may give {to} the routing mark "
                f"{_text(step.rule.get('new-routing-mark'))}, so they may go another way"
            ), seen | _unread(facts, [step for way in ways for step in way])
    return None, set()


async def _mark_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    """A mangle rule by which the router's answers to FreeSDN get a routing mark, another
    one or none any more: with a mark they go by the routing table of that name. That is
    the rule that gives it, and also one that marks the connection it goes by, jumps to
    where it is, or sends the answers past it."""
    payload = dict(change.payload or {})
    new_rule = split_edit(payload)[0] if change.operation == "create" else None
    # Its connection is the one the filter meets.
    if new_rule is not None and not await _takes_in(facts, new_rule, "filter", look=False):
        return None
    rules = await facts.rows(_MANGLE, facts.client.get_firewall_mangle_rules)
    if rules is None:
        if new_rule is not None and not await _takes_in(facts, new_rule, "filter", look=True):
            return None
        return (
            f"FreeSDN could not read {facts.unread[_MANGLE]}, so it cannot tell whether "
            "this one decides which way the router's answers to it go"
        )
    if new_rule is None and not _changed(
        _listed(rules, change.target_id, "mangle rule"), payload, tuple(_WORDS_ONLY)
    ):
        return None
    after = _rules_after(change, rules) or []
    same = {id(rule) for rule in rules} & {id(rule) for rule in after}
    touched = [rule for rule in (*rules, *after) if id(rule) not in same]
    lists = _Lists(facts, rules=frozenset(_text(rule.get(".id")) for rule in touched))
    await facts.ask(_ROUTES)
    for source in facts.sources:
        while True:
            problem, unread = _marked_otherwise(lists, rules, after, source)
            if problem is None or not unread:
                break
            for need in sorted(unread):
                await facts.ask(need)
        if problem is not None:
            return problem
    return None


def _peer_reach(facts: _Facts, peer: dict[str, Any], source: str | None) -> int:
    """The longest allowed address of a peer that takes ``source`` in; -1: none does.
    A source that is not known may be any address the peer has, of the kind FreeSDN
    connects over."""
    if not peer or _on(peer.get("disabled")):
        return -1
    found = -1
    for spec in _names(peer.get("allowed-address")):
        try:
            network = ipaddress.ip_network(spec, strict=False)
        except ValueError:
            continue
        if network.version == facts.version and (
            source is None or ipaddress.ip_address(source) in network
        ):
            found = max(found, network.prefixlen)
    return found


def _peer_name(peer: dict[str, Any]) -> str:
    label = _text(redact_secrets(peer).get("name")) or _text(peer.get("allowed-address"))
    return f"the WireGuard peer {label} on {_text(peer.get('interface'))}"


def _ends_a_peer(change: Any) -> bool:
    return change.feature == _PEER and (
        change.operation == "delete"
        or (change.operation == "update" and _on((change.payload or {}).get("disabled")))
    )


def _ends_an_interface(change: Any) -> bool:
    """Whether the change deletes or switches off an interface, or may take a VLAN
    elsewhere."""
    payload: dict[str, Any] = change.payload or {}
    operation: str = change.operation or ""
    if change.feature not in _INTERFACE_MENUS or not change.target_id:
        return False
    if change.feature == _INTERFACE_TOGGLE:
        return _text(payload.get("enabled")).lower() == "false"
    if operation == "update":
        moved = change.feature == _VLAN and not payload.keys().isdisjoint(_VLAN_MOVES)
        return moved or _on(payload.get("disabled"))
    return operation == "delete"


class CutOffError(HTTPException):
    """The refusal to end what FreeSDN comes in by (``way``), which no confirmation
    answers. ``first``: what makes it possible from here."""

    def __init__(self, way: str, ends: str, first: str = "") -> None:
        self.way = way
        super().__init__(
            409,
            detail=reply_text(
                f"{way}: {ends} would cut FreeSDN off from the router. Nothing was changed; "
                f"{f'{first}; or ' if first else ''}make this change on the router itself"
            ),
        )


class NotAnsweredError(HTTPException):
    """The refusal of a confirmed end of a peer, an interface or an entry of a bridge's VLAN
    table while a read fails (``unread``) that tells whether FreeSDN surely comes in by it.
    That is refused when it is known, so a failed read is no way past it (E692, E757). What
    the router does not let FreeSDN's login read is, and so is an answer too large to take:
    no other try would tell."""

    def __init__(self, unread: Sequence[str] = ()) -> None:
        what = ", ".join(dict.fromkeys(unread)) or "what it needs from the router"
        super().__init__(
            409,
            detail=reply_text(
                f"FreeSDN could not read {what}, so it cannot rule out that this surely cuts "
                "it off. Nothing was changed; try again, or make this change on the router "
                "itself"
            ),
        )


def _one_of_them(ways: list[str]) -> str:
    """The doubt when only some of the addresses FreeSDN's login comes from are cut off."""
    return (
        f"{ways[0]}, and FreeSDN could not tell which of the addresses its login comes from "
        "is its own"
    )


def _starts_an_interface(change: Any) -> bool:
    """Whether the change may switch an interface on."""
    payload: dict[str, Any] = change.payload or {}
    if change.feature not in _INTERFACE_MENUS or not change.target_id:
        return False
    if change.feature == _INTERFACE_TOGGLE:
        return _on(payload.get("enabled"))
    off = _text(payload.get("disabled")).lower()
    return change.operation == "update" and off in ("false", "no")


def _name_of(change: Any, facts: _Facts | None = None) -> str:
    """What a delete is for, by the router's row when that was read."""
    peer = change.feature == _PEER
    table, _, what = (_PEERS, "", "WireGuard peer") if peer else _INTERFACE_MENUS[change.feature]
    if rows := facts.table(table) if facts is not None else None:
        row = _listed(rows, change.target_id, what)
        return _peer_name(row) if peer else f"the {what} {_text(row.get('name'))}"
    return f"the {what} {change.target_id}"


def _not_deleted(
    doubt: str, name: str, facts: _Facts | None = None, table: str = ""
) -> HTTPException:
    """The refusal to delete what FreeSDN may come in by, with the way that is left: the
    question about switching it off is put to the operator, one about a delete is not.
    ``table`` lists it; when that is not given for good, it could not be seen to be off."""
    way = f"switch {name} off first; once it is off it can be deleted"
    if facts is not None and facts.unread.get(table, table) != table:
        way = "make this change on the router itself"
    elif facts is None or any(words == name for name, words in facts.unread.items()):
        way = f"try again, or {way}"
    unread = "" if facts is None else _not_read(facts, doubt)
    return HTTPException(
        409,
        detail=reply_text(
            f"{doubt}{unread}: deleting it could cut FreeSDN off from the router. Nothing "
            f"was changed; {way}"
        ),
    )


async def _sure_end(
    facts: _Facts,
    source: str,
    table: str,
    before: list[dict[str, Any]],
    after: list[dict[str, Any]],
    was: _Lists,
    now: _Lists,
    router: str | None,
) -> str:
    """Why FreeSDN at ``source`` surely does not get past this table after the change: a
    rule takes its connection in and stops it, and none above may let it through. "": it
    may get past it, or it did not before either."""
    for name, flow in _flows(facts, source):
        if name != table:
            continue
        while True:
            (old, ended), (new, ends) = _met(before, flow, was), _met(after, flow, now)
            unread = _unread(facts, [*old, *new])
            if not unread:
                break
            for need in sorted(unread):
                await facts.ask(need)
        if (
            ends
            and all(step.stops for step in new)
            and not (ended and all(step.stops for step in old))
        ):
            return _rule_words(_Stop(new[-1], None, _NOTHING, flow, table), facts, router)
    if table == "NAT" and await _port_lost(facts, source, before, after, was, now):
        return _port_words(facts, source, router)
    return ""


async def _entry_gone(facts: _Facts, change: Any) -> dict[str, Any] | None:
    """The address list entry a delete is for, read by its id. {}: there is none, or it is
    off; None: not read. Without an id the delete is for all of a list."""
    if not change.target_id:
        return {"list": (change.payload or {}).get("list")}

    async def read() -> Any:
        try:
            return await facts.client.get_firewall_address_list(change.target_id)
        except MikroTikAPIError as exc:
            if exc.error_code == 404:
                return {}
            raise

    entry = await facts.tell(_ENTRY, read)
    return {} if entry is not None and _on(entry.get("disabled")) else entry


async def _rows_gone(facts: _Facts, entry: dict[str, Any]) -> frozenset[str]:
    """The ids of the rows that go with an address list entry: its own and, when it is a
    name, the addresses the router lists for that, for another name too or not; without an
    address all of its list. No other list is read: a router may hold a block list of a
    hundred thousand beside it."""
    need, address = _list_named(_text(entry.get("list"))), _text(entry.get("address"))
    await facts.ask(need)
    return frozenset(
        _text(row.get(".id"))
        for row in (entry, *(facts.table(need) or ()))
        if row is entry
        or not address
        or (_is_a_name(entry) and address.lower() in _stands_for(row))
    )


def _shared(facts: _Facts, entry: dict[str, Any]) -> str:
    """For the words about a name that goes: the names that lose FreeSDN's address with it."""
    name = _text(entry.get("address"))
    for row in facts.table(_list_named(_text(entry.get("list")))) or ():
        names = _stands_for(row) if _is_a_name(entry) else []
        others = [other for other in names if other != name.lower()]
        address = _text(row.get("address"))
        if len(others) < len(names) and others:
            if any(_address_matches(address, source) != NO for source in facts.sources):
                return (
                    f" (the router lists {address} once for {name} and {', '.join(others)}, "
                    "and takes it off the list for all of them)"
                )
    return ""


async def _rule_delete_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    """The delete of the rule, or of the address list entry, that lets FreeSDN in, with a
    rule below that surely stops it then; or of the NAT rule that sends it to the port the
    router answers at. Refused when it cuts off every address FreeSDN may come from; a
    doubt when it cuts off some of them (E1571)."""
    lists = then = _Lists(facts)
    first = "first add another rule that does the same, above any that stops FreeSDN"
    if change.feature == _FILTER_RULE:
        # Its switch is on the page, asks, and can be confirmed. The others have none there.
        first += "; or switch this one off and delete it if FreeSDN still reaches the router then"
    entry: dict[str, Any] | None = None
    tables = ["NAT" if change.feature == _NAT_RULE else "filter"]
    if change.feature == _ADDRESS_LIST:
        tables = ["filter", "NAT", "raw"]
        entry = await _entry_gone(facts, change)
        if not entry:
            return None
        gone = f"{_list_named(_text(entry.get('list')))} is gone"
        first = "first let FreeSDN's address in by another rule"
        if entry.get("address"):
            gone = f"the entry {_text(entry['address'])} of {gone}"
            first = "first let FreeSDN's address in by another entry or rule"
    cut: dict[str, str] = {}
    shared = ""
    for table in tables:
        rules = await facts.rules(table) or []
        after = rules
        if entry is None:
            row = _row_of(rules, change.target_id)
            if not row:
                return None
            after = _rules_after(change, rules) or []
            gone = f"{_describe_rule(row)} is gone"
            if done := len(getattr(change, "done", ())):
                gone = f"{_describe_rule(row)} and the {done} deleted before it are gone"
        elif _names_list(rules, _text(entry.get("list"))):
            then = replace(lists, gone=await _rows_gone(facts, entry))
            shared = _shared(facts, entry)
        else:
            continue
        await facts.ask(_ROUTES)
        for source in facts.sources:
            if source is not None and source not in cut:
                why = await _sure_end(facts, source, table, rules, after, lists, then, router)
                if why:
                    cut[source] = f"{why} once {gone}{shared}"
    if len(cut) < len(facts.sources):
        return _one_of_them(list(cut.values())) if cut else None
    raise CutOffError(next(iter(cut.values())), "deleting it", first)


def _names_list(rules: list[dict[str, Any]], name: str) -> bool:
    return any(name in _lists_named(rule) for rule in rules)


def _row_of(rows: list[dict[str, Any]] | None, target_id: str | None) -> dict[str, Any]:
    """The row a delete is for; {}: not listed, which the applier answers."""
    wanted = _id_key(_text(target_id))
    return next((row for row in rows or () if _id_key(_text(row.get(".id"))) == wanted), {})


async def _route_delete_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    """The delete of the only route the router has for its answers to FreeSDN; a doubt when
    it is that for some of the addresses FreeSDN may come from (E1571)."""
    await facts.ask(_ROUTES)
    routes = facts.table(_ROUTES) or []
    row = _row_of(routes, change.target_id)
    cut = []
    for source in facts.sources:
        # By the main table for sure, or this does not say which route they need.
        if source is None or facts.way(source)[0] is None:
            continue
        # Another one may take over, also one that is not in use now. One that drops what
        # it takes is none.
        others = [
            route
            for route in routes
            if route is not row
            and _table(route) == "main"
            and not _on(route.get("disabled"))
            and not _is_blackhole(route)
            and _address_matches(_destination(route), source) != NO
        ]
        if others or not any(route is row for route in _best_routes(routes, source)):
            continue
        cut.append(
            f"the router answers FreeSDN at {source} by the route to {_destination(row)} by "
            f"{_text(row.get('gateway'))}, and has no other one for it"
        )
    if len(cut) < len(facts.sources):
        return _one_of_them(cut) if cut else None
    raise CutOffError(cut[0], "deleting it", "first add another route to FreeSDN")


async def _peer_end_problem(facts: _Facts, change: Any) -> str | None:
    """The end of the WireGuard peer FreeSDN comes in through is refused, as that of its
    interface is (E258): no confirmation makes that work. The doubt about one it may come
    in through is what is answered here."""
    peers = await facts.rows(_PEERS, facts.client.get_wireguard_peers)
    if peers is None:
        return (
            f"FreeSDN could not read {facts.unread[_PEERS]}, so it cannot tell whether it "
            "comes in through this one"
        )
    row = _listed(peers, change.target_id, "WireGuard peer")
    if all(_peer_reach(facts, row, source) < 0 for source in facts.sources):
        return None  # one that is off among them
    await facts.ask(_ROUTES)
    ends = "deleting it" if change.operation == "delete" else "disabling it"
    interface = _text(row.get("interface"))
    beside = [p for p in peers if p is not row and _text(p.get("interface")) == interface]
    doubt = None
    surely: list[str] = []
    for source in facts.sources:
        way, _ = facts.way(source)
        reach = _peer_reach(facts, row, source)
        if reach < 0 or way not in (None, interface):
            continue
        # The router sends an address to the peer with the longest network for it.
        if source is not None and reach <= max(
            (_peer_reach(facts, peer, source) for peer in beside), default=-1
        ):
            continue
        if way is not None:
            surely.append(f"FreeSDN at {source} reaches this router through {_peer_name(row)}")
            continue
        doubt = (
            f"{_peer_name(row)} may carry FreeSDN's own connection from "
            f"{source or 'an address it could not tell'}, and FreeSDN could not tell "
            f"which way that reaches this router, because {facts.why(source)}"
        )
    if len(surely) == len(facts.sources):
        raise CutOffError(surely[0], ends)
    return _one_of_them(surely) if surely else doubt


async def _peer_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    payload = dict(change.payload or {})
    if change.operation == "create" and all(
        _peer_reach(facts, payload, s) < 0 for s in facts.sources
    ):
        return None
    peers = await facts.rows(_PEERS, facts.client.get_wireguard_peers)
    if peers is None:
        return (
            f"FreeSDN could not read {facts.unread[_PEERS]}, so it cannot tell whether this "
            "one carries its own connection"
        )
    row: dict[str, Any] = {}
    changed: set[str] = set()
    if change.operation == "update":
        row = _listed(peers, change.target_id, "WireGuard peer")
        changed = _changed(row, payload, ("comment", "name"))
        if not changed:
            return None
    new = {**row, **payload}
    if all(max(_peer_reach(facts, row, s), _peer_reach(facts, new, s)) < 0 for s in facts.sources):
        return None
    interface = _text(new.get("interface"))
    name = _peer_name(new)
    await facts.ask(_ROUTES)
    for source in facts.sources:
        way, _ = facts.way(source)
        if source is None or way is None:
            takes = max(_peer_reach(facts, row, source), _peer_reach(facts, new, source)) >= 0
            if takes and any(_text(peer.get("interface")) == interface for peer in peers):
                return (
                    "FreeSDN could not tell which way its own connection reaches this "
                    f"router, and {name} may carry it"
                )
            continue
        others = max(
            (
                _peer_reach(facts, p, source)
                for p in peers
                if p is not row and p.get("interface") == way
            ),
            default=-1,
        )
        if row.get("interface") == way and _peer_reach(facts, row, source) > others:
            # The addresses may change as long as they still take FreeSDN's in.
            still = interface == way and _peer_reach(facts, new, source) > others
            if still and changed == {"allowed-address"}:
                continue
            allowed = {**row, "allowed-address": new.get("allowed-address")}
            lost = ""
            if _peer_reach(facts, allowed, source) <= others:
                lost = ", which does not carry it with the new allowed addresses"
            return f"FreeSDN at {source} reaches this router through {name}{lost}"
        if interface == way and _peer_reach(facts, new, source) >= max(others, 0):
            return (
                f"FreeSDN at {source} reaches this router through {way}, and {name} "
                "would take that traffic over"
            )
    return None


async def _tunnel_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    """A new key or port of the WireGuard interface FreeSDN comes in through: its own end
    still has the old one (E592)."""
    payload = dict(change.payload or {})
    tunnels = await facts.rows(_TUNNELS, facts.client.get_wireguard_interfaces)
    if tunnels is None:
        return (
            f"FreeSDN could not read {facts.unread[_TUNNELS]}, so it cannot tell whether it "
            "comes in through this one"
        )
    row = _listed(tunnels, change.target_id, "WireGuard interface")
    changed = _changed(row, payload, ("comment", "name", "mtu"))
    if not changed:
        return None
    name = _text(row.get("name"))
    # Not by the field's name: the reply filter takes a sentence with it for a credential
    # and hides all of it.
    says = {"private-key": "identity toward its peers"}
    does = f"this changes its {', '.join(says.get(key, key) for key in sorted(changed))}"
    await facts.ask(_ROUTES)
    for source in facts.sources:
        way, _ = facts.way(source)
        if source is not None and way is not None:
            if way == name:
                return f"FreeSDN at {source} reaches this router through {name}, and {does}"
            continue
        peers = await facts.rows(_PEERS, facts.client.get_wireguard_peers)
        if peers is None or any(
            _text(peer.get("interface")) == name
            and (source is None or _peer_reach(facts, peer, source) >= 0)
            for peer in peers
        ):
            return (
                "FreeSDN could not tell which way its own connection reaches this router, "
                f"and it may be {name}: {does}"
            )
    return None


def _adds_a_default(client: dict[str, Any]) -> str:
    """The distance of the default route the router adds for a PPPoE client once its line is
    up (RouterOS: 1 unless given); "": it adds none."""
    if _on(client.get("disabled")) or not _on(client.get("add-default-route")):
        return ""
    return _text(client.get("default-route-distance")) or "1"


async def _pppoe_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    """A PPPoE client made or edited. What the edit does to the line FreeSDN comes in by,
    and the default route the router adds for the client: it may take the answers to FreeSDN
    over as one made by hand may (E683)."""
    payload: dict[str, Any] = change.payload or {}
    row: dict[str, Any] = {}
    if change.operation == "update":
        doubt = await _interface_problem(facts, change, router)
        if doubt is not None:
            return doubt
        rows = await facts.rows(_PPPOE_CLIENTS, facts.client.get_pppoe_clients)
        row = _listed(rows or [], change.target_id, "PPPoE client")
    new = {**row, **payload}
    distance = _adds_a_default(new)
    if not distance or distance == _adds_a_default(row) or _version(router) == 6:
        return None
    route = {
        "dst-address": "0.0.0.0/0",
        "gateway": _text(new.get("name")) or "the new PPPoE client",
        "distance": distance,
    }
    made = DirectWrite(change.controller_id, _ROUTE, "create", None, route)
    problem = await _route_problem(facts, made, router)
    return problem and f"{problem}: the router adds it once the line of this PPPoE client is up"


async def _start_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    """An interface switched on, and with it what rides on it: its addresses, the routes by
    it and a default route of its own come back, and each may take the answers to FreeSDN
    over as one made by hand may (E713). What a lease or a routing protocol brings is not
    known before."""
    if _version(router) == 6:
        return None
    table, read, what = _INTERFACE_MENUS[change.feature]
    rows = await facts.rows(table, getattr(facts.client, read))
    if rows is None:
        return (
            f"FreeSDN could not read {facts.unread[table]}, so it cannot tell which routes "
            "switching this one on brings back"
        )
    row = _listed(rows, change.target_id, what)
    if not _on(row.get("disabled")):
        return None  # it is on
    name = _text(row.get("name"))
    above = await _carried_by(facts, name)
    if above is None:
        return f"FreeSDN could not tell which routes switching {name} on brings back"
    interfaces = {_text(i.get("name")): i for i in facts.table(_INTERFACES) or ()}
    up = {i for i in above if i == name or not _on(interfaces.get(i, {}).get("disabled"))}

    await facts.ask(_ROUTES)
    held = await facts.rows("the addresses", facts.client.get_ip_addresses)
    for menu in ("the addresses", _ROUTES):
        if facts.table(menu) is None:
            return (
                f"FreeSDN could not read {facts.unread[menu]}, so it cannot tell which routes "
                f"switching {name} on brings back"
            )
    addresses = [
        a for a in held or () if _text(a.get("interface")) in up and not _on(a.get("disabled"))
    ]
    made = [(_IP_ADDRESS, address) for address in addresses]
    # The other end of a point to point address is its ``network``, outside the address.
    networks = [_text(a.get(key)) for a in addresses for key in ("address", "network")]
    networks = [network for network in networks if network]
    waiting = [r for r in facts.table(_ROUTES) or () if not (_active(r) or _on(r.get("disabled")))]
    while waiting:
        hops = {hop for route in waiting for hop in _names(route.get("gateway"))}
        reached = {
            hop
            for hop in hops
            if hop.rpartition("%")[2] in up
            or (_version(hop) == 4 and any(_address_matches(n, hop) == YES for n in networks))
        }
        back = [r for r in waiting if not reached.isdisjoint(_names(r.get("gateway")))]
        if not back:
            break
        made += [(_ROUTE, route) for route in back]
        # The gateway of another may be reached by one of these.
        networks = [_destination(route) for route in back]
        waiting = [r for r in waiting if reached.isdisjoint(_names(r.get("gateway")))]

    def default(interface: str, distance: str) -> tuple[str, dict[str, Any]]:
        route = {"dst-address": "0.0.0.0/0", "gateway": interface, "distance": distance}
        return _ROUTE, route

    kinds = {i: _text(interfaces.get(i, {}).get("type")) for i in sorted(up)}
    made += [default(i, "1") for i, kind in kinds.items() if kind in _MAY_ADD_A_DEFAULT]
    if "pppoe-out" in kinds.values():
        lines = await facts.rows(_PPPOE_CLIENTS, facts.client.get_pppoe_clients)
        if lines is None:
            made += [default(i, "1") for i, kind in kinds.items() if kind == "pppoe-out"]
        for line in lines or ():
            distance = _adds_a_default({**line, "disabled": "false"})
            if distance and _text(line.get("name")) in up:
                made.append(default(_text(line.get("name")), distance))
    leases = await facts.rows(_DHCP_CLIENTS, lambda: facts.client.get("/ip/dhcp-client"))
    if leases is None:  # one on it may add a default route, as they do unless told not to
        made.append(default(name, "1"))
    for lease in leases or ():
        adds = _text(lease.get("add-default-route")).lower() not in ("no", "false")
        if adds and _text(lease.get("interface")) in up and not _on(lease.get("disabled")):
            made.append(
                default(
                    _text(lease.get("interface")), _text(lease.get("default-route-distance")) or "1"
                )
            )
    for kind, payload in made:
        write = DirectWrite(change.controller_id, kind, "create", None, payload)
        judge = _address_problem if kind == _IP_ADDRESS else _route_problem
        problem = await judge(facts, write, router)
        if problem is not None:
            return f"{problem}: that may come up with {name}"
    return None


def _has(interfaces: list[dict[str, Any]] | None, kind: str) -> bool:
    return any(_text(row.get("type")) == kind for row in interfaces or ())


async def _riders(facts: _Facts) -> dict[str, dict[str, Any]] | None:
    """The VLAN interfaces and PPPoE clients by their name: each rides on the interface it
    names. None when this cannot tell."""
    interfaces = await facts.rows(_INTERFACES, facts.client.get_interfaces)
    vlans = await facts.rows(_VLANS, facts.client.get_vlan_interfaces)
    clients: list[dict[str, Any]] | None = []
    if _has(interfaces, "pppoe-out"):
        clients = await facts.rows(_PPPOE_CLIENTS, facts.client.get_pppoe_clients)
    if interfaces is None or vlans is None or clients is None:
        return None
    return {_text(row.get("name")): row for row in (*vlans, *clients)}


async def _way_in(
    facts: _Facts, source: str | None
) -> tuple[list[str], str, dict[str, Any] | None]:
    """The interfaces FreeSDN's connection comes in by: the one its answers leave by, when
    that is a VLAN or a PPPoE client the one it rides on, and so on down. Then the last
    VLAN's ID ("": none) and the last interface's row: None when this cannot tell all of
    them."""
    await facts.ask(_ROUTES)
    name, _ = facts.way(source)
    under = await _riders(facts)
    interfaces = facts.table(_INTERFACES)
    if name is None or under is None or interfaces is None:
        return [name] if name else [], "", None
    path, tag = [name], ""
    while name in under:
        tag, name = _text(under[name].get("vlan-id")), _text(under[name].get("interface"))
        if name in path:
            break
        path.append(name)
    return path, tag, next((r for r in interfaces if _text(r.get("name")) == name), {})


async def _rides(facts: _Facts) -> tuple[list[tuple[str, str]], set[str]] | None:
    """Which interface the traffic of another comes in by, lower and upper: the port of a
    bridge or a bond and that, what a VLAN, a PPPoE client, a VRRP or a MACVLAN interface is
    on and that. Then the ports. None when this cannot tell."""
    riders = await _riders(facts)
    ports = await facts.rows(_BRIDGE_PORTS, facts.client.get_bridge_ports)
    bonds: list[dict[str, Any]] | None = []
    if _has(facts.table(_INTERFACES), "bond"):
        bonds = await facts.rows(_BONDS, facts.client.get_bonding_interfaces)
    others: list[dict[str, Any]] | None = []
    for kind, (what, menu) in _ON_ANOTHER.items():
        if others is not None and _has(facts.table(_INTERFACES), kind):
            more = await facts.rows(what, partial(facts.client.get, menu))
            others = None if more is None else others + more
    if riders is None or ports is None or bonds is None or others is None:
        return None
    port_of = [(_text(port.get("interface")), _text(port.get("bridge"))) for port in ports]
    port_of += [(port, _text(b.get("name"))) for b in bonds for port in _names(b.get("slaves"))]
    rides = [*port_of, *((_text(row.get("interface")), upper) for upper, row in riders.items())]
    rides += [(_text(row.get("interface")), _text(row.get("name"))) for row in others]
    return rides, {port for port, _ in port_of}


async def _carried_by(facts: _Facts, name: str) -> set[str] | None:
    """The interfaces whose traffic may pass the interface ``name``: itself, the bridge or
    the bond it is a port of, the VLANs, PPPoE clients, VRRP and MACVLAN interfaces on any
    of them, and so on up. None when this cannot tell, as for a port of something else."""
    known = await _rides(facts)
    interfaces = facts.table(_INTERFACES)
    if known is None or interfaces is None:
        return None
    rides, ports = known
    found = {name}
    while more := {upper for lower, upper in rides if lower in found} - found:
        found |= more
    slaves = {_text(row.get("name")) for row in interfaces if _on(row.get("slave"))}
    return None if found & slaves - ports else found


async def _tunnel_in(facts: _Facts, name: str) -> str | None:
    """One of the interfaces the traffic of ``name`` may come in by (itself, the ports of
    a bridge or a bond, and so on down) whose own packets come in by another that is not
    looked up, as those of an EoIP or a VXLAN tunnel do. "": none of them; None when this
    cannot tell."""
    known = await _rides(facts)
    interfaces = facts.table(_INTERFACES)
    if known is None or interfaces is None:
        return None
    found = {name}
    while more := {lower for lower, upper in known[0] if upper in found} - found:
        found |= more
    rows = {_text(row.get("name")): row for row in interfaces}
    for lower in (name, *sorted(found - {name})):
        row = rows.get(lower, {})
        idle = _on(row.get("disabled")) or _text(row.get("running")).lower() == "false"
        if _text(row.get("type")) not in _LOOKED_UP and (lower == name or not idle):
            return lower
    return ""


def _may_answer_by(facts: _Facts, interfaces: set[str] | None, source: str | None) -> bool:
    """Whether a route in use may send the answers to ``source`` by one of these
    interfaces, in any table they may go by."""
    routes, rules = facts.table(_ROUTES), facts.table(_ROUTING_RULES)
    if routes is None or rules is None or interfaces is None:
        return True
    steered = {_text(rule.get("table")) for rule in _steering_rules(facts, source)}
    others = {_table(route) for route in routes} - {"main"} - steered
    tables = {"main"} | steered | {t for t in others if facts.may_use(t, source)}
    return any(
        _table(route) in tables
        and _active(route)
        and _address_matches(_destination(route), source) != NO
        and not _sends_by(route).isdisjoint({*interfaces, ""})
        for route in routes
    )


async def _interface_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    """The end of an interface FreeSDN comes in by is refused, as that of its own peer is,
    also when the address it connects to is on another interface: the applier's guard goes
    by that address alone (E258). The doubt about one it may come in by is what is
    answered here, and so is what gives a PPPoE client another line or login: the new one
    may work."""
    table, read, what = _INTERFACE_MENUS[change.feature]
    payload = change.payload or {}
    rows = await facts.rows(table, getattr(facts.client, read))
    row: dict[str, Any] = {} if rows is None else _listed(rows, change.target_id, what)
    name = _text(row.get("name")) or _text(change.target_id)
    does = ""
    if change.operation == "delete":
        ends = "deleting it"
    elif change.feature == _INTERFACE_TOGGLE or _on(payload.get("disabled")):
        ends = "disabling it"
    elif change.feature == _PPPOE_CLIENT:
        # Not by the fields' names, as for a tunnel's key.
        says = {"user": "login", "password": "login"}
        ends = ", ".join(sorted({says.get(k, k) for k in _changed(row, payload, _LINE_STAYS)}))
        if not ends:
            return None
        does = f", and this changes its {ends}"
    elif any(k in payload and _text(payload[k]) != _text(row.get(k)) for k in _VLAN_MOVES):
        ends = "changing its VLAN ID or parent"
    else:
        return None
    if _on(row.get("disabled")):
        return None  # it carries nothing now
    idle = _text(row.get("running")).lower() == "false"
    doubt = None
    surely: list[str] = []
    if rows is None:
        doubt = (
            f"FreeSDN could not read {facts.unread[table]}, so it cannot tell whether it "
            "comes in by this one"
        )
    elif _version(router) == 6 and not idle:
        doubt = f"FreeSDN could not tell whether its own connection comes in by {name}"
    for source in [] if rows is None or _version(router) == 6 else facts.sources:
        path, _, _ = await _way_in(facts, source)
        if name in path:
            way = f"FreeSDN at {source} reaches this router through {name}"
            if does:
                return way + does
            surely.append(way)
        if idle or name in path:
            continue
        above = await _carried_by(facts, name)
        if not path:
            if _may_answer_by(facts, above, source):
                doubt = (
                    "FreeSDN's own connection from "
                    f"{source or 'an address it could not tell'} may come in by {name}, and "
                    "FreeSDN could not tell which way that reaches this router, because "
                    f"{facts.why(source)}"
                )
        elif above is not None and not above.isdisjoint(path):
            doubt = (
                f"FreeSDN at {source} reaches this router by {path[-1]}, and {name} is one "
                "of the ports it may come in by"
            )
        # The packets of a tunnel come in by another interface, and by which is not
        # looked up; the tunnel may be a port of the bridge FreeSDN comes in by.
        elif (tunnel := await _tunnel_in(facts, path[-1])) != "" or above is None:
            part = f", which {tunnel} is a part of" if tunnel and tunnel != path[-1] else ""
            doubt = (
                f"FreeSDN at {source} reaches this router through {path[-1]}{part}, and it "
                f"could not tell whether {name} carries that"
            )
    if surely:
        if len(surely) == len(facts.sources):
            raise CutOffError(surely[0], ends)
        doubt = _one_of_them(surely)
    if not does and (doubt is not None or isinstance(change, DirectWrite)):
        # What the applier refuses is not asked about first, nor told to be switched off. A
        # request's own write has no applier that would.
        await refuse_management_lockout(
            facts.client, _text(change.target_id), router, name=name if row else None, change=ends
        )
    return doubt and doubt + does


async def _bridge_used(facts: _Facts, source: str | None, asked: str) -> tuple[str | None, str]:
    """The bridge FreeSDN's connection comes in by, and the VLAN it has there ("": none).
    "" when it comes in by no bridge; None when this cannot tell, as behind a tunnel, or
    a bridge other than ``asked`` that one is a port of: the tunnel's own packets come in
    by another interface, and that may be ``asked``."""
    path, tag, row = await _way_in(facts, source)
    if row is None:
        return None, ""
    kind = _text(row.get("type"))
    if kind in ("bridge", "bond") and path[-1] != asked and await _tunnel_in(facts, path[-1]) != "":
        return None, ""
    if kind == "bridge":
        return path[-1], tag
    # A port of a bridge ("slave") that has an address or a VLAN of its own.
    return ("" if kind in _OF_ITS_OWN and not _on(row.get("slave")) else None), ""


async def _bridge_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    """VLAN filtering, or an entry of the VLAN table, of the bridge FreeSDN comes in by:
    they decide which frames reach the router itself (E592)."""
    payload = dict(change.payload or {})
    entry = change.feature == _BRIDGE_VLAN
    ids = _text(payload.get("vlan-ids") or payload.get("vlan_ids"))
    named = _text(payload.get("bridge")) if entry else change.target_id
    bridges = await facts.rows(_BRIDGES, facts.client.get_bridge_interfaces)
    row: dict[str, Any] = {} if bridges is None else _listed(bridges, named, "bridge")
    filters = not row or _on(row.get("vlan-filtering")) or _on(payload.get("vlan-filtering"))
    changed = _changed(row, payload, ()) & (_BRIDGE_DECIDES if filters else {"arp"})
    if not (filters if entry else changed):
        return None
    name = _text(row.get("name")) or (_text(named) if entry else "")
    does = (
        f"this entry is for VLAN {ids} there"
        if entry
        else f"this changes its {', '.join(sorted(changed))}"
    )
    for source in facts.sources:
        bridge, tag = await _bridge_used(facts, source, name)
        if bridge == "" or (bridge and name and bridge != name):
            continue
        if bridge is None:
            return (
                "FreeSDN could not tell whether its own connection comes in by the bridge "
                f"{name or change.target_id}, and {does}"
            )
        vlan = tag or _text(row.get("pvid"))
        if entry and vlan.isdigit() and not _vid_in_set(int(vlan), ids):
            continue
        return (
            f"FreeSDN at {source} reaches this router by the bridge {bridge}"
            f"{f', VLAN {vlan}' if vlan else ''}, and {does}"
        )
    return None


async def _bridge_vlan_delete_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    """The delete of the entry in a bridge's VLAN table for the VLAN FreeSDN comes in by
    (E687): refused when the bridge filters and nothing else there has a port in that VLAN.
    An untagged one is not refused: the router keeps an entry of its own for a PVID. A doubt
    when that is so for some of the addresses FreeSDN may come from (E1571)."""
    rows = await facts.rows(_BRIDGE_VLANS, lambda: facts.client.get_bridge_vlans(strict=True))
    row = _row_of(rows, change.target_id)
    name, ids = _text(row.get("bridge")), _text(row.get("vlan-ids"))
    bridges = await facts.rows(_BRIDGES, facts.client.get_bridge_interfaces)
    filters = any(
        _text(b.get("name")) == name and _on(b.get("vlan-filtering")) for b in bridges or ()
    )
    if not row or _on(row.get("disabled")) or not filters:
        return None

    def has_a_port(entry: dict[str, Any]) -> bool:
        members = ("tagged", "untagged", "current-tagged", "current-untagged")
        return bool({port for key in members for port in _names(entry.get(key))} - {name})

    cut = []
    for source in facts.sources:
        bridge, tag = await _bridge_used(facts, source, name)
        if bridge != name or not tag.isdigit() or not _vid_in_set(int(tag), ids):
            continue
        ports = await facts.rows(_BRIDGE_PORTS, facts.client.get_bridge_ports)
        if ports is None or any(
            _text(port.get("bridge")) == name and _text(port.get("pvid")) == tag for port in ports
        ):
            continue
        if any(
            other is not row
            and _text(other.get("bridge")) == name
            and not _on(other.get("disabled"))
            and _vid_in_set(int(tag), _text(other.get("vlan-ids")))
            and has_a_port(other)
            for other in rows or ()
        ):
            continue
        cut.append(
            f"FreeSDN at {source} reaches this router by the bridge {name}, VLAN {tag}, and "
            f"this entry (VLAN {ids}) is what lets that VLAN in there"
        )
    if len(cut) < len(facts.sources):
        return _one_of_them(cut) if cut else None
    raise CutOffError(cut[0], "deleting it")


async def _entry_delete_doubt(facts: _Facts, change: Any, router: str | None) -> str | None:
    """Whether the staged delete of an entry in a bridge's VLAN table may take FreeSDN's way
    in, for the question about it and where a read failed:
    :func:`_bridge_vlan_delete_problem` says only what is sure."""
    rows = facts.table(_BRIDGE_VLANS)
    if rows is None:
        return "FreeSDN could not read what this entry is for"
    row = _row_of(rows, change.target_id)
    if not row or _on(row.get("disabled")):
        return None
    entry = DirectWrite(change.controller_id, _BRIDGE_VLAN, "delete", change.target_id, row)
    return await _bridge_problem(facts, entry, router)


async def _delete_doubt(facts: _Facts, change: Any, router: str | None) -> str | None:
    """What a delete that is not refused may do to FreeSDN's way in, for the question about
    it (E1571). What the router does not list any more does nothing."""
    try:
        if change.feature == _BRIDGE_VLAN:
            return await _entry_delete_doubt(facts, change, router)
        if change.feature == _ROUTE:
            return await _route_problem(facts, change, router)
        return await _rule_problem(facts, change, router)
    except NoLongerListedError:
        return None


# ── Asking ───────────────────────────────────────────────────────────


@dataclass(frozen=True)
class DirectWrite:
    """A write that a request makes itself, with what is read here of a staged change."""

    #: The gateway it is for.
    controller_id: UUID
    feature: str
    operation: str
    target_id: str | None = None
    payload: dict[str, Any] = field(default_factory=dict)
    #: The rules the same request changes in the same way before this one.
    done: tuple[str, ...] = ()


class TunnelRows:
    """A router's WireGuard peers and interfaces, for what is asked about one side ``name`` of
    a site-to-site tunnel there. The interfaces' private keys are among them: no key goes
    into a :class:`DirectWrite`."""

    def __init__(self, controller_id: UUID, name: str, peers: Any, tunnels: Any) -> None:
        self.controller_id, self.name = controller_id, name
        self._peers: list[dict[str, Any]] = peers
        self._on_it = [row for row in peers if row.get("interface") == name]
        self._interface = next((row for row in tunnels if row.get("name") == name), None)

    @classmethod
    async def read(cls, client: Any, controller_id: UUID, name: str) -> TunnelRows:
        """The request, and the tunnel's row, wait for this no longer than for the check
        itself (E785)."""
        async with asyncio.timeout(CHECK_SECONDS):
            peers = await client.get_wireguard_peers()
            return cls(controller_id, name, peers, await client.get_wireguard_interfaces())

    def _write(
        self, feature: str, operation: str, row: dict[str, Any], payload: dict[str, Any]
    ) -> DirectWrite:
        rid = _text(row.get(".id")) or None
        return DirectWrite(self.controller_id, feature, operation, rid, payload)

    def ends(self) -> list[DirectWrite]:
        """What goes when the side is removed (``MikroTikAdapter._remove_wireguard_side``):
        the peers on its interface or marked with it, then the interface."""
        marked = [r for r in self._peers if self.name in (r.get("interface"), r.get("comment"))]
        gone = [self._write(_PEER, "delete", row, {}) for row in marked]
        if self._interface is not None:
            gone.append(self._write(_TUNNEL, "delete", self._interface, {}))
        return gone

    def touched(self, own: Any) -> list[DirectWrite]:
        """The peers that lose their connection when the tunnel changes, if only for a
        while, as what ends them: the side's own, and with another key for the interface than
        ``own`` those added by hand as well. The interface and its addresses stay."""
        if self._interface is None:
            return []
        rows = self._on_it
        if self._interface.get("public-key") == own:
            rows = [row for row in rows if row.get("comment") == self.name] or rows
        return [self._write(_PEER, "delete", row, {}) for row in rows]

    def has_keys(self, other: Any, own: Any) -> bool:
        """Whether the side has these public keys, the other side's and its own."""
        return (
            bool(other and own)
            and self._interface is not None
            and self._interface.get("public-key") == own
            and any(row.get("public-key") == other for row in self._on_it)
        )

    def edits(self, side: TunnelSide) -> list[DirectWrite] | None:
        """What a push of ``side`` changes there (``MikroTikAdapter._change_side``); None: the
        side is made new. ``OwnPeerError``: that push is refused."""
        if self._interface is None:
            return None
        peer = wireguard.own_peer(self._on_it, side)
        edits = []
        if peer is None:
            edits.append(self._write(_PEER, "create", {}, dict(wireguard.peer_body(side))))
        elif change := wireguard.peer_change(peer, side):
            edits.append(self._write(_PEER, "update", peer, dict(change)))
        if change := wireguard.interface_change(self._interface, side):
            if "private-key" in change:
                change["private-key"] = "another one"
            edits.append(self._write(_TUNNEL, "update", self._interface, dict(change)))
        return edits


async def vlan_delete_writes(client: Any, controller_id: UUID, tag: int) -> list[DirectWrite]:
    """What the delete of a VLAN by its tag takes away (``MikroTikAdapter.delete_vlan``): the
    entry of a bridge's VLAN table, or without one the VLAN interface and its addresses.
    [] for none, and for more than one, where that delete refuses."""
    entries = [
        row
        for row in await client.get_bridge_vlans(strict=True)
        if _vid_in_set(tag, _text(row.get("vlan-ids")))
    ]
    if entries:
        table = {"bridge": _text(entries[0].get("bridge")), "vlan-ids": str(tag)}
        rid = _text(entries[0].get(".id"))
        entry = DirectWrite(controller_id, _BRIDGE_VLAN, "delete", rid, table)
        return [entry] if len(entries) == 1 else []
    rows = [r for r in await client.get_vlan_interfaces() if _text(r.get("vlan-id")) == str(tag)]
    interface = [DirectWrite(controller_id, _VLAN, "delete", _text(r.get(".id"))) for r in rows]
    return interface if len(interface) == 1 else []


async def _address_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    """A new address: the router answers all of its network by the interface that has it,
    and takes the address itself for its own."""
    payload = change.payload or {}
    address = _text(payload.get("address"))
    try:
        own = ipaddress.IPv4Interface(address)
        first = _text(payload.get("network")) or str(own.network.network_address)
        network = ipaddress.IPv4Network(f"{first}/{own.network.prefixlen}", strict=False)
    except ValueError:
        return f"FreeSDN could not tell which network the address {address} is in"
    if str(own.ip) in facts.sources:
        return f"FreeSDN comes from {own.ip}, and the router would take that address for its own"
    route = {
        "dst-address": str(network),
        "gateway": _text(payload.get("interface")),
        "distance": "0",
    }
    made = DirectWrite(change.controller_id, _ROUTE, "create", None, route)
    return await _route_problem(facts, made, router)


async def _ipsec_problem(facts: _Facts, change: Any, router: str | None) -> str | None:
    """An edit of the IPsec tunnel FreeSDN comes in by: its policy, or the peer, the
    identity, the profile or the proposal it is built with. The router was looked at only
    for a policy that would begin to hold FreeSDN's traffic; to change or switch off the one
    that carries it was not asked about, and only its console brought it back (E1375)."""
    from app.services.adapter_mikrotik_vpn import _describe, _matching

    if router is None:
        return None
    policies = await facts.rows(_POLICIES, facts.client.get_ipsec_policies)
    if policies is None:
        return (
            f"FreeSDN could not read {facts.unread[_POLICIES]}, so it cannot tell whether "
            "its own connection goes through this tunnel"
        )
    port = getattr(facts.client, "port", None)
    ours = _matching(
        policies,
        router,
        port if isinstance(port, int) else None,
        [source for source in facts.sources if source],
        holding=True,
    )
    if not ours:
        return None
    carries = f"FreeSDN's own connection goes through the IPsec policy {_describe(ours[0])}"
    if change.feature == _IPSEC_POLICY:
        row = _listed(policies, change.target_id, "IPsec policy")
        return f"{carries}, which this changes" if row in ours else None
    if change.feature == _IPSEC_PROPOSAL:
        proposals = await facts.rows("the IPsec proposals", facts.client.get_ipsec_proposals)
        used = {_text(row.get("proposal")) or "default" for row in ours}
        edited = _names_of(proposals, change, "name")
        return f"{carries}, which uses this proposal" if used & edited or not edited else None
    # A policy without a peer's name is one the router made from an identity.
    peers = {_text(row.get("peer")) for row in ours}
    if change.feature == _IPSEC_IDENTITY:
        identities = await facts.rows("the IPsec identities", facts.client.get_ipsec_identities)
        edited = _names_of(identities, change, "peer")
        sure = "" not in peers and bool(edited)
        return f"{carries}, whose peer this signs in" if peers & edited or not sure else None
    rows = await facts.rows(_IPSEC_PEERS, facts.client.get_ipsec_peers)
    if change.feature == _IPSEC_PEER:
        edited = _names_of(rows, change, "name")
        sure = "" not in peers and bool(edited)
        return f"{carries}, which ends at this peer" if peers & edited or not sure else None
    profiles = await facts.rows("the IPsec profiles", facts.client.get_ipsec_profiles)
    edited = _names_of(profiles, change, "name")
    used = {
        _text(row.get("profile")) or "default"
        for row in rows or []
        if _text(row.get("name")) in peers
    }
    sure = "" not in peers and bool(edited) and bool(used)
    return f"{carries}, whose peer uses this profile" if used & edited or not sure else None


def _names_of(rows: list[dict[str, Any]] | None, change: Any, field: str) -> set[str]:
    """What the row a change edits is called by, now; empty when it could not be read."""
    if rows is None:
        return set()
    name = _text(_listed(rows, change.target_id, "IPsec entry").get(field))
    return {name} if name else set()


_JUDGES: dict[tuple[str, str], Callable[[_Facts, Any, str | None], Awaitable[str | None]]] = {
    **{(feature, "update"): _ipsec_problem for feature in _IPSEC},
    (_FILTER_RULE, "create"): _rule_problem,
    (_FILTER_RULE, "update"): _rule_problem,
    (_FILTER_TOGGLE, "create"): _rule_problem,
    (_FILTER_REORDER, "update"): _rule_problem,
    (_NAT_RULE, "create"): _rule_problem,
    (_NAT_RULE, "update"): _rule_problem,
    (_MANGLE_RULE, "create"): _mark_problem,
    (_MANGLE_RULE, "update"): _mark_problem,
    (_ADDRESS_LIST, "create"): _rule_problem,
    (_ROUTE, "create"): _route_problem,
    (_ROUTE, "update"): _route_problem,
    (_IP_ADDRESS, "create"): _address_problem,
    (_PEER, "create"): _peer_problem,
    (_PEER, "update"): _peer_problem,
    (_TUNNEL, "update"): _tunnel_problem,
    (_PPPOE_CLIENT, "create"): _pppoe_problem,
    (_PPPOE_CLIENT, "update"): _pppoe_problem,
    (_BRIDGE, "update"): _bridge_problem,
    (_BRIDGE_VLAN, "create"): _bridge_problem,
}
#: Deletes that only a sure end of FreeSDN's way refuses. What else they may do is said in
#: the question every delete asks (:func:`asked_with_its_reason`).
_DELETES: dict[str, Callable[[_Facts, Any, str | None], Awaitable[str | None]]] = {
    _FILTER_RULE: _rule_delete_problem,
    _NAT_RULE: _rule_delete_problem,
    _ADDRESS_LIST: _rule_delete_problem,
    _ROUTE: _route_delete_problem,
    _BRIDGE_VLAN: _bridge_vlan_delete_problem,
}


def asked_with_its_reason(change: Any) -> bool:
    """Whether the question about this delete waits until the router was read
    (:func:`ask_before_cutting_off`), so that it says what the delete may cut off. Asked
    before that, one that cuts off some of the addresses FreeSDN may come from read as any
    other delete (E1571)."""
    return (
        change.controller_id is not None
        and change.operation == "delete"
        and change.feature in _DELETES
    )


def _harmless(change: Any) -> bool:
    """Whether the change says by itself that it leaves FreeSDN's connection alone."""
    payload = change.payload or {}
    if change.feature == _BRIDGE:
        return not _BRIDGE_DECIDES & set(payload)
    if change.operation == "update":
        return change.feature != _FILTER_REORDER and not set(payload) - _WORDS_ONLY
    if change.operation != "create" or change.feature == _FILTER_TOGGLE:
        return False
    if _on(payload.get("disabled")):
        return True
    if change.feature == _PPPOE_CLIENT:
        return not _adds_a_default(payload)
    if change.feature == _MANGLE_RULE:
        return not _decides_a_mark(payload)
    return change.feature in (_FILTER_RULE, _NAT_RULE) and (
        payload.get("chain") in ("forward", "srcnat")
        or _text(payload.get("action")).lower() in ("", "accept", "log", "passthrough")
    )


def _gives_a_certificate(change: Any) -> bool:
    """Whether the change gives a service of the router another certificate."""
    return (
        change.feature == _SERVICE
        and bool(change.target_id)
        and "certificate" in (change.payload or {})
    )


def looks_at_the_router(change: Any, *, confirmed: bool) -> bool:
    """Whether :func:`ask_before_cutting_off` reads the router for this change. A
    confirmation answers the question; what is refused is looked for still: the end of a
    WireGuard peer or of an interface, the delete of a rule, a list entry or a route, and
    a certificate HTTPS does not work with."""
    if change.controller_id is None:
        return False
    if _ends_a_peer(change) or _ends_an_interface(change) or _gives_a_certificate(change):
        return True
    if change.operation == "delete" and change.feature in _DELETES:
        return True
    if confirmed:
        return False
    judged = (change.feature or "", change.operation or "") in _JUDGES
    return (judged and not _harmless(change)) or _starts_an_interface(change)


def _refused_in_doubt(change: Any) -> bool:
    """Whether a doubt refuses this delete: the page has asked about it already, and what it
    is for can be switched off first, which asks. What a request deletes itself is asked
    about (:class:`DirectWrite`)."""
    return (
        change.operation == "delete"
        and change.feature not in _DELETES
        and not isinstance(change, DirectWrite)
    )


def _ends_its_way(change: Any) -> bool:
    """Whether the change ends a peer, an interface or an entry of a bridge's VLAN table,
    which is refused when FreeSDN surely comes in by it."""
    entry: bool = change.feature == _BRIDGE_VLAN and change.operation == "delete"
    return entry or _ends_a_peer(change) or _ends_an_interface(change)


def in_one_text(doubts: Sequence[str]) -> str:
    """The doubts for one question, :data:`MOST_DOUBTS` of them. Each is judged by itself:
    one that is hidden for a credential hides no other."""
    shown = [reply_text(doubt) for doubt in doubts[:MOST_DOUBTS]]
    if len(shown) == 1:
        return JudgedText(shown[0])
    text = "; ".join(f"({number}) {doubt}" for number, doubt in enumerate(shown, 1))
    more = len(doubts) - len(shown)
    return JudgedText(f"{text}; and {more} more" if more else text)


async def _in_time(
    service: Any,
    connected: Callable[[], Awaitable[Any]],
    changes: Sequence[Any],
    *,
    confirmed: bool,
) -> list[str]:
    """What to ask about; []: nothing, or it was confirmed. What it cannot read in time it
    cannot rule out."""
    try:
        async with asyncio.timeout(CHECK_SECONDS):
            return await _doubts(service, await connected(), changes, confirmed=confirmed)
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 - what it cannot read it cannot rule out
        failed = exc
    # Answered here, not above: with the timeout as its context a refusal reads as a write
    # whose answer was lost, and none was sent.
    change = changes[0]
    logger.warning(
        "MikroTik reach check of change %s (%s) failed",
        getattr(change, "id", None),
        change.feature,
        exc_info=failed,
    )
    if _refused_in_doubt(change):
        raise _not_deleted(
            "FreeSDN could not read what it needs from the router, so it cannot tell "
            "whether it comes in by this",
            _name_of(change),
        )
    if confirmed and any(map(_ends_its_way, changes)):
        raise NotAnsweredError()
    if confirmed:
        return []  # it was asked about
    return [
        f"the router did not answer FreeSDN's questions within {CHECK_SECONDS:g} seconds"
        if isinstance(failed, TimeoutError)
        else "FreeSDN could not read from the router whether it does"
    ]


async def ask_before_cutting_off(db: AsyncSession, change: Any, *, confirmed: bool) -> None:
    """Refuse (409) an unconfirmed MikroTik write that could cut FreeSDN off, and,
    confirmed or not, the end of the WireGuard peer or the interface it comes in by, the
    delete of one it may come in by, that of a rule, a list entry or a route without
    which it surely does not reach the router, and a change of its own service that
    surely ends it.

    Runs with the device's turn held and before the change is claimed, so a refusal
    leaves it pending, to be applied again with ``confirmed=true``; a change for what the
    router no longer has is over (:class:`NoLongerListedError`). The change's row must
    not be locked meanwhile: the reads may take ``CHECK_SECONDS``."""
    if not looks_at_the_router(change, confirmed=confirmed):
        return
    from app.services.adapter_mikrotik_vpn import GatewayMikrotikVpnService

    service = GatewayMikrotikVpnService(db)
    controller = await service._resolve_controller_or_gateway(
        change.controller_id, change.organization_id
    )

    async def connected() -> Any:
        client = await service._get_client(controller)
        # The lookups began a transaction, which held a pooled database connection
        # for as long as the router took. Nothing below needs it.
        await db.commit()
        return client

    doubts = await _in_time(service, connected, [change], confirmed=confirmed)
    if not doubts:
        return
    # The one question here that ``confirmed=true`` answers; the refusals above are not.
    # The reason is judged apart from the words around it: a certificate or a key it speaks
    # of, before "confirmed=true", reads as a credential, and hid the whole question.
    raise confirmation_required(
        JudgedText(
            f"{change.feature} ({change.operation}) could cut FreeSDN off from this "
            f"router: {in_one_text(doubts)}. Nothing was changed; re-apply the change with "
            "confirmed=true to proceed"
        ),
        confirm_with="confirmed",
    )


async def what_writing_could_cut(
    db: AsyncSession, client: Any, writes: Sequence[DirectWrite], *, confirmed: bool
) -> list[str]:
    """:func:`ask_before_cutting_off` for what a request writes itself, over its own
    connection ``client``: refuses what surely does, and answers all there is to ask about,
    which the caller words (:func:`in_one_text`); []: nothing. ``writes`` are in the order
    they are made, and all are judged before the first is. A write for what the router does
    not list is left to the router's own answer."""
    looked = [write for write in writes if looks_at_the_router(write, confirmed=confirmed)]
    if not looked:
        return []
    from app.services.adapter_mikrotik_vpn import GatewayMikrotikVpnService

    async def connected() -> Any:
        return client

    return await _in_time(GatewayMikrotikVpnService(db), connected, looked, confirmed=confirmed)


def _not_read(facts: _Facts, problem: str) -> str:
    if not facts.unread or "could not read" in problem:
        return ""
    return f" (FreeSDN could not read {', '.join(facts.unread.values())})"


async def _doubt(facts: _Facts, change: Any, router: str | None, *, confirmed: bool) -> str | None:
    """What one change may do to FreeSDN's connection; None: nothing, or it was confirmed.
    What it surely ends is refused."""
    if _ends_a_peer(change):
        table, doubt = _PEERS, await _peer_end_problem(facts, change)
    elif _ends_an_interface(change):
        table = _INTERFACE_MENUS[change.feature][0]
        doubt = await _interface_problem(facts, change, router)
    else:
        judge = (
            _DELETES[change.feature]
            if change.operation == "delete"
            else _JUDGES.get((change.feature, change.operation))
        )
        table, doubt = "", None if judge is None else await judge(facts, change, router)
        if judge is _bridge_vlan_delete_problem and isinstance(change, DirectWrite):
            # No typed confirmation comes with it, as with a staged delete. Taken away, an
            # entry decides what it decides when made.
            doubt = await _bridge_problem(facts, change, router)
        elif change.operation == "delete" and (
            not confirmed or (judge is _bridge_vlan_delete_problem and facts.try_again)
        ):
            doubt = doubt or await _delete_doubt(facts, change, router)
    if doubt is not None and _refused_in_doubt(change):
        raise _not_deleted(doubt, _name_of(change, facts), facts, table)
    if doubt is not None and confirmed and facts.try_again and _ends_its_way(change):
        raise NotAnsweredError(facts.try_again)
    if doubt is None and not confirmed and _starts_an_interface(change):
        doubt = await _start_problem(facts, change, router)
    return None if confirmed else doubt


async def _doubts(
    service: Any, client: Any, changes: Sequence[Any], *, confirmed: bool
) -> list[str]:
    """What the changes may do to FreeSDN's connection, each doubt once. All are looked at:
    one that surely ends it is refused whatever there is to ask about the others."""
    if changes[0].feature == _SERVICE:
        # Which way FreeSDN comes in does not matter: its service is told by name or port.
        change = changes[0]
        service_doubt = await refuse_service_lockout(client, change.target_id, change.payload or {})
        return [service_doubt] if service_doubt is not None and not confirmed else []
    router = await service._management_address(client)
    if _version(router) == 6:
        # The other menus are IPv4 only.
        both = (_PEER, _TUNNEL, _PPPOE_CLIENT, _BRIDGE, _BRIDGE_VLAN, *_IPSEC)
        changes = [c for c in changes if _ends_an_interface(c) or c.feature in both]
    if not changes:
        return []
    facts = _Facts(client, changes[0].controller_id)
    facts.version = _version(router) or 4
    own = await facts.rows("the addresses", client.get_ip_addresses)
    # An address the router does not hold is translated to it on the way, the port maybe.
    held = [row for row in own or [] if _text(row.get("address")).split("/")[0] == router]
    facts.here = router if held else None
    facts.held_by = frozenset(
        _text(row.get("interface")) for row in held if not _on(row.get("disabled"))
    )

    async def sessions() -> Any:
        # The router lists the API session of the very request that asks. Without one,
        # this host's own address toward the router is what is left, which a container
        # or a translation on the way makes a guess: no answer to the question which way
        # FreeSDN comes in.
        # Nor is a guess enough to refuse a delete.
        found = await own_session_addresses(client)
        if found or any(c.feature in _BY_THE_WAY_IN or c.operation == "delete" for c in changes):
            return found
        return await service._freesdn_addresses(client, router)

    found = await facts.tell(_SESSIONS, sessions) if router else None
    # Over IPv6, an IPv4 session of the same login is another connection.
    ours = sorted(found or ())
    facts.sources = [a for a in ours if _version(a) == facts.version] or [None]
    from app.services.adapter_mikrotik_vpn import _local_source_toward

    own_address = _local_source_toward(router) if router else None
    if own_address in facts.sources:
        facts.sources = [own_address]  # the others are somebody else's
    doubts: list[str] = []
    for change in changes:
        try:
            doubt = await _doubt(facts, change, router, confirmed=confirmed)
        except NoLongerListedError:
            if not isinstance(change, DirectWrite):
                raise
            continue
        if doubt is not None and doubt not in doubts:
            doubts.append(doubt)
        await asyncio.sleep(0)  # a batch may be of two hundred rules
    if doubts:
        doubts[0] += _not_read(facts, " ".join(doubts))
    return doubts
