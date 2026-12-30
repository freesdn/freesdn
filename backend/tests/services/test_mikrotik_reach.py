# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E529: a MikroTik write that could cut FreeSDN off asks before it is sent.

Only deletes asked. A new drop above the rule that lets FreeSDN in, that rule narrowed,
switched off or moved, a redirect of the API's port, an entry on a list a block uses, a
route or a WireGuard peer that carries FreeSDN's way: each was applied as given, and only
the router's console could undo it. Each is judged from the router's own rows and refused
with 409 until it is applied with ``confirmed=true``; the change stays pending and nothing
is sent. A write that plainly does not touch FreeSDN's way is applied as before, also when
a table that could not have changed that was not read.

The router here has the address 192.0.2.1 on ether1, its WAN side. FreeSDN comes in there
from 198.51.100.7, let in by the rule for the list ``mgmt`` above the one that drops
everything that is not from the LAN. Real PostgreSQL and the real appliers; the router is
rows in memory.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import select

import app.services.adapter_mikrotik_reach as reach
import app.services.adapter_mikrotik_vpn as vpn
from app.adapters._response_limits import ResponseTooLargeError
from app.adapters.exceptions import AdapterTimeoutError
from app.adapters.mikrotik.client import MikroTikAPIError, MikroTikClient
from app.api.v1.endpoints.adapter_omada_vpn import _service_for_feature
from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.staging import AdapterPendingChange
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_staging import AdapterStagingService

MGMT = "192.0.2.1"
FREESDN = "198.51.100.7"

RULE = "mikrotik.firewall.filter_rule"
NAT = "mikrotik.firewall.nat_rule"
MANGLE = "mikrotik.firewall.mangle_rule"
TOGGLE = "mikrotik.firewall.filter_toggle"
REORDER = "mikrotik.firewall.filter_reorder"
LIST = "mikrotik.firewall.address_list"
ROUTE = "mikrotik.routing.static_route"
ADDRESS = "mikrotik.ip.address"
PEER = "mikrotik.vpn.wireguard.peer"
TUNNEL = "mikrotik.vpn.wireguard.interface"
BRIDGE = "mikrotik.interfaces.bridge"
BRIDGE_VLAN = "mikrotik.interfaces.bridge_vlan"
VLAN = "mikrotik.interfaces.vlan"
SWITCH = "mikrotik.interfaces.toggle"
PPPOE = "mikrotik.ppp.pppoe_client"
SERVICE = "mikrotik.system.service_toggle"
EDIT = {"_edit_format": "changed_fields"}


#: Two WireGuard private keys nobody uses.
OLD_KEY, NEW_KEY = "b2xk" * 10 + "b2s=", "bmV3" * 10 + "bmU="

#: How the client's writes begin.
_WRITES = {"add", "update", "enable", "disable", "move", "delete", "patch", "post"}


class Router:
    """A router's tables, and every write it was sent. What it is sent for a filter rule, or
    for a list entry's delete, its rows have after."""

    host = MGMT
    port = 443
    username = "freesdn"
    use_ssl = True
    #: The router's own certificate, taken as it is.
    verify_ssl = False

    def __init__(self) -> None:
        self.filter: list[dict[str, Any]] = [
            {".id": "*0", "chain": "input", "action": "drop", "disabled": "true"},
            {
                ".id": "*1",
                "chain": "input",
                "action": "accept",
                "connection-state": "established,related,untracked",
            },
            {".id": "*2", "chain": "input", "action": "drop", "connection-state": "invalid"},
            {".id": "*3", "chain": "input", "action": "accept", "protocol": "icmp"},
            {".id": "*4", "chain": "input", "action": "accept", "src-address-list": "mgmt"},
            {".id": "*5", "chain": "input", "action": "drop", "in-interface-list": "!LAN"},
            {".id": "*6", "chain": "forward", "action": "accept", "connection-state": "new"},
            {".id": "*7", "chain": "forward", "action": "drop"},
            {".id": "*8", "chain": "guard", "action": "drop", "protocol": "tcp"},
        ]
        self.nat: list[dict[str, Any]] = [
            {".id": "*1", "chain": "srcnat", "action": "masquerade", "out-interface": "ether1"}
        ]
        self.lists: list[dict[str, Any]] = [
            {".id": "*1", "list": "mgmt", "address": "198.51.100.0/24"},
            {".id": "*2", "list": "blocked", "address": "203.0.113.66"},
        ]
        self.routes: list[dict[str, Any]] = [
            {
                ".id": "*1",
                "dst-address": "0.0.0.0/0",
                "gateway": "192.0.2.254",
                "immediate-gw": "192.0.2.254%ether1",
                "distance": "1",
                "active": "true",
            },
            {
                ".id": "*2",
                "dst-address": "192.0.2.0/24",
                "gateway": "ether1",
                "immediate-gw": "ether1",
                "distance": "0",
                "active": "true",
            },
            {
                ".id": "*3",
                "dst-address": "10.0.0.0/24",
                "gateway": "bridge",
                "immediate-gw": "bridge",
                "distance": "0",
                "active": "true",
            },
        ]
        self.peers: list[dict[str, Any]] = [
            {
                ".id": "*1",
                "name": "office",
                "interface": "wg0",
                "allowed-address": "198.51.100.0/24",
                "endpoint-address": "203.0.113.10",
            },
            {
                ".id": "*2",
                "name": "laptop",
                "interface": "wg0",
                "allowed-address": "10.8.0.3/32",
                "endpoint-address": "",
            },
        ]
        self.bridges: list[dict[str, Any]] = [
            {".id": "*B1", "name": "bridge", "vlan-filtering": "false", "pvid": "1"},
            {".id": "*B2", "name": "guests", "vlan-filtering": "true", "pvid": "1"},
        ]
        self.interfaces: list[dict[str, Any]] = [
            {".id": "*1", "name": "ether1", "type": "ether", "running": "true"},
            {".id": "*2", "name": "ether2", "type": "ether", "running": "true"},
            {".id": "*3", "name": "ether3", "type": "ether", "slave": "true"},
            {".id": "*4", "name": "ether4", "type": "ether", "slave": "true"},
            {".id": "*B1", "name": "bridge", "type": "bridge"},
            {".id": "*B2", "name": "guests", "type": "bridge"},
            {".id": "*A", "name": "mgmt", "type": "vlan"},
            {".id": "*7", "name": "wg0", "type": "wg", "running": "true"},
        ]
        self.ports: list[dict[str, Any]] = [
            {".id": "*1", "interface": "ether3", "bridge": "bridge"},
            {".id": "*2", "interface": "ether4", "bridge": "guests"},
        ]
        self.pppoe: list[dict[str, Any]] = [
            {
                ".id": "*9",
                "name": "pppoe-out1",
                "interface": "ether2",
                "user": "line@isp.example",
                "password": OLD_KEY,
                "profile": "default",
                "add-default-route": "yes",
            }
        ]
        self.bonds: list[dict[str, Any]] = []
        self.bridge_vlans: list[dict[str, Any]] = []
        self.vlans: list[dict[str, Any]] = [
            {".id": "*A", "name": "mgmt", "vlan-id": "99", "interface": "bridge"}
        ]
        self.tunnels: list[dict[str, Any]] = [
            {".id": "*7", "name": "wg0", "listen-port": "13231", "private-key": OLD_KEY}
        ]
        #: An exception: the read fails.
        self.certificates: Any = [
            {".id": "*1", "name": "freesdn", "private-key": "true"},
            {".id": "*2", "name": "renewed", "private-key": "true"},
            {".id": "*3", "name": "imported-ca", "private-key": "false"},
            {".id": "*4", "name": "untold"},
        ]
        self.raw: list[dict[str, Any]] = []
        #: An exception: the read fails.
        self.policies: Any = []
        self.ipsec: dict[str, list[dict[str, Any]]] = {}
        self.routing_rules: list[dict[str, Any]] = []
        self.addresses: list[dict[str, Any]] = [
            {"address": "192.0.2.1/24", "interface": "ether1"},
            {"address": "10.0.0.1/24", "interface": "bridge"},
        ]
        #: An exception: the read fails.
        self.dhcp: Any = []
        self.vrrp: list[dict[str, Any]] = []
        self.macvlans: list[dict[str, Any]] = []
        self.mangle: list[dict[str, Any]] = []
        self.services: list[dict[str, Any]] = [
            {".id": "*1", "name": "www-ssl", "port": "443", "disabled": "false"},
            {".id": "*2", "name": "www", "port": "8443", "disabled": "true"},
        ]
        #: Where FreeSDN's login is signed in from.
        self.signed_in: tuple[str, ...] = (FREESDN,)
        self.writes: list[tuple[str, tuple[Any, ...]]] = []
        #: The address lists that were read; None: all of them at once.
        self.lists_read: list[str | None] = []
        #: How many more reads call a filter rule invalid: the router says so for about a
        #: second of one just added or switched on (RouterOS 7.25.3, lab CHR, E681).
        self.settling: dict[str, int] = {}
        self.filter_reads = 0

    async def get_firewall_filter_rules(self) -> list[dict[str, Any]]:
        self.filter_reads += 1
        rows = [
            {**row, "invalid": "true"} if self.settling.get(row[".id"]) else row
            for row in self.filter
        ]
        self.settling = {rid: left - 1 for rid, left in self.settling.items() if left > 1}
        return rows

    def _sent(self, name: str, args: tuple[Any, ...]) -> None:
        """What a write does to the rows."""
        if name == "delete_firewall_address_list":
            self.lists = [row for row in self.lists if row[".id"] != args[0]]
        elif name == "delete_firewall_filter_rule":
            self.filter = [row for row in self.filter if row[".id"] != args[0]]
        elif name == "add_firewall_filter_rule":
            new = {**args[0], ".id": f"*{99 + len(self.writes)}"}
            before = new.pop("place-before", None)
            ids = [row[".id"] for row in self.filter]
            self.filter.insert(ids.index(before) if before in ids else len(ids), new)
            self.settling[new[".id"]] = 2
        elif name == "patch" and args[0].startswith("/ip/firewall/"):
            menu, rid = args[0].split("/")[3:]
            self._edited(rid, args[1], menu)
        elif name == "update_firewall_filter_rule":
            self._edited(*args)
        elif name in ("enable_firewall_filter_rule", "disable_firewall_filter_rule"):
            self._edited(args[0], {"disabled": str(name.startswith("disable")).lower()})

    def _edited(self, rid: str, fields: dict[str, Any], menu: str = "filter") -> None:
        rows = getattr(self, menu)
        for number, row in enumerate(rows):
            if row[".id"].lower() == rid.lower():
                gone = {name[1:] for name in fields if name.startswith("!")}
                new = {key: v for key, v in {**row, **fields}.items() if key not in gone}
                rows[number] = new = {k: v for k, v in new.items() if k[0] != "!"}
                if row.get("disabled") == "true" != new.get("disabled"):
                    self.settling[row[".id"]] = 2

    async def get_firewall_nat_rules(self) -> list[dict[str, Any]]:
        return self.nat

    async def get_firewall_raw_rules(self) -> list[dict[str, Any]]:
        return self.raw

    async def get_ipsec_policies(self) -> list[dict[str, Any]]:
        if isinstance(self.policies, Exception):
            raise self.policies
        return list(self.policies)

    async def get_ipsec_peers(self) -> list[dict[str, Any]]:
        return self.ipsec["peers"]

    async def get_ipsec_identities(self) -> list[dict[str, Any]]:
        return self.ipsec["identities"]

    async def get_ipsec_profiles(self) -> list[dict[str, Any]]:
        return self.ipsec["profiles"]

    async def get_ipsec_proposals(self) -> list[dict[str, Any]]:
        return self.ipsec["proposals"]

    async def get_routing_rules(self) -> list[dict[str, Any]]:
        return self.routing_rules

    async def get_firewall_mangle_rules(self) -> list[dict[str, Any]]:
        return self.mangle

    async def get_firewall_address_lists(
        self, *, list_name: str | None = None
    ) -> list[dict[str, Any]]:
        self.lists_read.append(list_name)
        return [row for row in self.lists if list_name in (None, row["list"])]

    async def get_firewall_address_list(self, eid: str) -> dict[str, Any]:
        for row in self.lists:
            if row[".id"].lower() == eid.lower():
                return row
        raise MikroTikAPIError("no such item", error_code=404)

    async def get_services(self) -> list[dict[str, Any]]:
        return self.services

    async def get_interface_lists(self) -> list[dict[str, Any]]:
        return [{"name": "all", "builtin": "true"}, {"name": "LAN"}, {"name": "WAN"}]

    async def get_interface_list_members(self) -> list[dict[str, Any]]:
        return [
            {"list": "LAN", "interface": "bridge"},
            {"list": "WAN", "interface": "ether1"},
        ]

    async def get_ip_addresses(self) -> list[dict[str, Any]]:
        return self.addresses

    async def get(self, path: str) -> Any:
        if path.startswith("/ip/firewall/"):  # a rule by its id, after an edit of it
            menu, rid = path.split("/")[3:]
            return next(row for row in getattr(self, menu) if row[".id"] == rid)
        rows = {
            "/ip/dhcp-client": self.dhcp,
            "/interface/vrrp": self.vrrp,
            "/interface/macvlan": self.macvlans,
        }[path]
        if isinstance(rows, Exception):
            raise rows
        return list(rows)

    async def get_routes(self) -> list[dict[str, Any]]:
        return self.routes

    async def count_rows(self, menu: str, *where: str) -> int:
        if menu == "/ip/route":
            return len(self.routes)
        assert menu == "/ip/firewall/address-list"
        return sum(where == (f"list={row['list']}",) for row in self.lists)

    async def get_wireguard_peers(self) -> list[dict[str, Any]]:
        return self.peers

    async def get_wireguard_interfaces(self) -> list[dict[str, Any]]:
        return self.tunnels

    async def get_bridge_interfaces(self) -> list[dict[str, Any]]:
        return self.bridges

    async def get_bridge_vlans(self, *, strict: bool = False) -> list[dict[str, Any]]:
        return self.bridge_vlans

    async def get_vlan_interfaces(self) -> list[dict[str, Any]]:
        return self.vlans

    async def get_interfaces(self) -> list[dict[str, Any]]:
        return self.interfaces

    async def get_interface(self, iface_id: str) -> dict[str, Any]:
        return next(r for r in self.interfaces if iface_id in (r[".id"], r["name"]))

    async def get_bridge_ports(self) -> list[dict[str, Any]]:
        return self.ports

    async def get_bonding_interfaces(self) -> list[dict[str, Any]]:
        return self.bonds

    async def get_pppoe_clients(self) -> list[dict[str, Any]]:
        return self.pppoe

    async def get_service(self, sid: str) -> dict[str, Any]:
        port, certificate = ("443", "freesdn") if sid == "www-ssl" else ("8729", "none")
        return {".id": "*6", "name": sid, "port": port, "certificate": certificate}

    async def get_certificates(self) -> list[dict[str, Any]]:
        if isinstance(self.certificates, Exception):
            raise self.certificates
        return list(self.certificates)

    async def get_active_sessions(self) -> list[dict[str, Any]]:
        return [
            *({"name": "freesdn", "via": "rest-api", "address": a} for a in self.signed_in),
            {"name": "someone", "via": "winbox", "address": "203.0.113.50"},
        ]

    def __getattr__(self, name: str) -> Any:
        if name.split("_")[0] not in _WRITES:
            raise AttributeError(name)

        async def write(*args: Any, **_kw: Any) -> dict[str, Any]:
            self.writes.append((name, args))
            self._sent(name, args)
            return {".id": "*99"}

        return write


@pytest.fixture
def router(monkeypatch: pytest.MonkeyPatch) -> Router:
    box = Router()
    monkeypatch.setattr(reach, "SETTLE_PAUSE", 0.01, raising=False)

    async def client(_self: Any, _controller: Any) -> Router:
        return box

    async def writable(_self: Any) -> bool:
        return False

    monkeypatch.setattr(GatewayServiceBase, "_get_client", client)
    monkeypatch.setattr(AdapterStagingService, "read_only_now", writable)
    # The test host's own route toward 192.0.2.1 is not part of these cases.
    monkeypatch.setattr(vpn, "_local_source_toward", lambda _router: None)
    return box


@pytest.fixture
async def controller(db_session: Any) -> Controller:
    org = Organization(name="reach", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(organization_id=org.id, name="Lab", slug=uuid4().hex)
    db_session.add(site)
    await db_session.flush()
    row = Controller(
        site_id=site.id, name="router", controller_type="mikrotik", host=MGMT, port=443
    )
    db_session.add(row)
    await db_session.flush()
    row.reach_org = org.id
    return row


async def _stage(
    db: Any, controller: Any, feature: str, operation: str, payload: Any, target: str | None
) -> Any:
    return await AdapterStagingService(db).stage_change(
        organization_id=controller.reach_org,
        controller_id=controller.id,
        feature=feature,
        operation=operation,
        payload=payload,
        target_id=target,
    )


async def _apply(db: Any, change: Any, *, confirmed: bool = False) -> Any:
    applier = _service_for_feature(change.feature, db).build_applier(change)
    return await AdapterStagingService(db).apply_change(
        change.id, force=True, confirmed=confirmed, applier=applier
    )


async def _refused(db: Any, change: Any, *, confirmed: bool = False) -> str:
    """The words of the refusal; the change is still pending."""
    try:
        await _apply(db, change, confirmed=confirmed)
    except HTTPException as exc:
        assert exc.status_code == 409, exc.detail
        assert change.status == "pending"
        return str(exc.detail)
    pytest.fail("it was applied without a question")


def _drop(**match: Any) -> dict[str, Any]:
    return {"chain": "input", "action": "drop", "place-before": "*1", **match}


def _behind_a_tunnel(router: Router) -> None:
    """FreeSDN's network is behind wg0 instead of the default route."""
    router.routes.append(
        {
            ".id": "*4",
            "dst-address": "198.51.100.0/24",
            "gateway": "wg0",
            "immediate-gw": "wg0",
            "distance": "1",
            "active": "true",
        }
    )
    router.filter = [r for r in router.filter if r[".id"] != "*5"]


def _by(router: Router, interface: str) -> None:
    router.routes.append(
        {
            ".id": "*4",
            "dst-address": "198.51.100.0/24",
            "gateway": "10.0.0.2",
            "immediate-gw": f"10.0.0.2%{interface}",
            "distance": "1",
            "active": "true",
        }
    )


def _behind_the_bridge(router: Router) -> None:
    _by(router, "bridge")


def _behind_a_vlan(router: Router) -> None:
    """FreeSDN's network is behind VLAN 99 of the bridge."""
    _by(router, "mgmt")


def _filters(setup: Callable[[Router], None]) -> Callable[[Router], None]:
    """The bridge filters VLANs already."""

    def both(router: Router) -> None:
        setup(router)
        router.bridges[0]["vlan-filtering"] = "true"

    return both


def _behind_a_port(router: Router) -> None:
    """A VLAN on a port of the bridge instead of on the bridge: it works until the bridge
    filters."""
    _by(router, "mgmt")
    router.vlans[0]["interface"] = "ether3"


def _blocks_a_list(router: Router) -> None:
    router.filter.insert(
        0, {".id": "*9", "chain": "input", "action": "drop", "src-address-list": "blocked"}
    )


def _raw_blocks_a_list(router: Router) -> None:
    router.raw = [
        {".id": "*1", "chain": "prerouting", "action": "drop", "src-address-list": "blocked"},
        {".id": "*2", "chain": "output", "action": "drop", "dst-address-list": "quiet"},
    ]


def _at(host: str) -> Callable[[Router], None]:
    """FreeSDN connects to another address; 10.0.0.1 is on the bridge."""
    return lambda router: setattr(router, "host", host)


def _table(name: str, *ways: tuple[str, str]) -> Callable[[Router], None]:
    """A routing table besides the main one: networks and the interfaces they are behind.
    192.0.2.0/24 and 10.9.0.0/24 are networks the router itself is in."""

    def add(router: Router) -> None:
        router.routes += [
            {
                ".id": f"*7{number}",
                "dst-address": network,
                "gateway": interface,
                "immediate-gw": interface,
                "distance": "0" if network in ("192.0.2.0/24", "10.9.0.0/24") else "1",
                "routing-table": name,
                "active": "true",
            }
            for number, (network, interface) in enumerate(ways)
        ]

    return add


def _gives_the_mark(**match: str) -> Callable[[Router], None]:
    """A mangle rule for the router's own answers. No routing rule: the mark is the name of
    a table."""

    def add(router: Router) -> None:
        _marks("output", **match)(router)
        router.routing_rules = []

    return add


def _through_pppoe(router: Router) -> None:
    """The uplink is a PPPoE client, and FreeSDN connects to the bridge's address."""
    _at("10.0.0.1")(router)
    router.routes[0] |= {"gateway": "pppoe-out1", "immediate-gw": "pppoe-out1"}
    router.interfaces.append({".id": "*9", "name": "pppoe-out1", "type": "pppoe-out"})


#: A PPPoE client for another line, with a default route of its own.
SECOND_LINE = {
    "name": "pppoe-out2",
    "interface": "ether2",
    "user": "second@isp.example",
    "password": NEW_KEY,
    "add-default-route": "yes",
}


def _pppoe(**fields: str) -> Callable[[Router], None]:
    """The PPPoE client there is, on a line FreeSDN does not come in by."""
    return lambda router: router.pppoe[0].update(fields)


def _through_pppoe_on_a_vlan(router: Router) -> None:
    """The provider's line is VLAN 99 of the bridge."""
    _through_pppoe(router)
    router.pppoe[0]["interface"] = "mgmt"


def _bond(router: Router) -> None:
    """ether2 and ether5 are one link."""
    router.bonds.append({".id": "*C", "name": "bond1", "slaves": "ether2,ether5"})
    router.interfaces[1]["slave"] = "true"
    router.interfaces += [
        {".id": "*C", "name": "bond1", "type": "bond", "running": "true"},
        {".id": "*5", "name": "ether5", "type": "ether", "running": "true", "slave": "true"},
    ]


def _behind_a_bond(router: Router) -> None:
    _bond(router)
    _by(router, "bond1")


def _behind_a_bridge_on_a_bond(router: Router) -> None:
    _bond(router)
    _behind_the_bridge(router)
    router.ports.append({".id": "*3", "interface": "bond1", "bridge": "bridge"})


def _with_a_port(kind: str, bridge: str = "bridge", **row: str) -> Callable[[Router], None]:
    """One more port of a bridge, ``link1``: a tunnel to another site, say."""

    def add(router: Router) -> None:
        router.interfaces.append(
            {".id": "*D", "name": "link1", "type": kind, "running": "true", "slave": "true", **row}
        )
        router.ports.append({".id": "*4", "interface": "link1", "bridge": bridge})

    return add


def _behind_a_bond_of_tunnels(router: Router) -> None:
    _behind_a_bond(router)
    router.bonds[0]["slaves"] = "link1,ether5"
    router.interfaces[1]["slave"] = "false"
    router.interfaces.append({".id": "*D", "name": "link1", "type": "eoip", "slave": "true"})


def _two_uplinks(router: Router) -> None:
    """Both in use; one in reserve says nothing about the way in."""
    router.routes.append(
        {
            ".id": "*5",
            "dst-address": "0.0.0.0/0",
            "gateway": "203.0.113.254",
            "immediate-gw": "203.0.113.254%ether2",
            "distance": "1",
            "active": "true",
        }
    )


def _two_uplinks_and_a_tunnel(router: Router) -> None:
    _two_uplinks(router)
    _behind_a_tunnel(router)


def _policy_routing(router: Router) -> None:
    router.routing_rules = [
        {".id": "*1", "src-address": "192.0.2.0/24", "action": "lookup", "table": "isp2"}
    ]


def _settled_first(**match: str) -> Callable[[Router], None]:
    """The rule for FreeSDN's network comes before the one for all that the router sends."""

    def add(router: Router) -> None:
        main = {".id": "*1", "dst-address": "198.51.100.0/24", "action": "lookup", "table": "main"}
        router.routing_rules = [
            {**main, **match},
            {".id": "*2", "src-address": "0.0.0.0/0", "action": "lookup", "table": "isp2"},
        ]

    return add


def _rules_for(**match: str) -> Callable[[Router], None]:
    """A routing rule with only this match."""

    def add(router: Router) -> None:
        router.routing_rules.append(
            {".id": "*5", "action": "lookup", "table": "isp2", "disabled": "false", **match}
        )

    return add


def _marks(chain: str, **match: str) -> Callable[[Router], None]:
    """A routing rule for a mark, and the mangle rule that gives it."""

    def add(router: Router) -> None:
        _rules_for(**{"routing-mark": "isp2"})(router)
        router.mangle = [
            {
                ".id": "*1",
                "chain": chain,
                "action": "mark-routing",
                "new-routing-mark": "isp2",
                "passthrough": "false",
                **match,
            }
        ]

    return add


def _marked(**rule: str) -> Callable[[Router], None]:
    """A mangle rule that gives the router's answers to FreeSDN a routing mark, or did
    before it was switched off. Nothing else goes by marks."""
    return _gives_the_mark(**{"dst-address": "198.51.100.0/24", **rule})


def _a_default_through_the_tunnel(**ether1: str) -> Callable[[Router], None]:
    """FreeSDN is answered by the default route, through wg0; the one by ether1 is there
    too, as ``ether1`` says."""

    def change(router: Router) -> None:
        router.peers[0]["allowed-address"] = "0.0.0.0/0"
        router.filter = [r for r in router.filter if r[".id"] != "*5"]
        through = {**router.routes[0], ".id": "*4", "gateway": "wg0", "immediate-gw": "wg0"}
        router.routes[0] |= {"distance": "2", **ether1}
        router.routes.append(through)

    return change


def _both(*setups: Callable[[Router], None]) -> Callable[[Router], None]:
    def all_of_them(router: Router) -> None:
        for setup in setups:
            setup(router)

    return all_of_them


def _a_tunnel_for_others(router: Router) -> None:
    _policy_routing(router)
    router.tunnels.append({".id": "*8", "name": "wg1", "listen-port": "13232"})
    router.peers.append({".id": "*3", "interface": "wg1", "allowed-address": "10.9.0.0/24"})


def _policy_routing_for_others(router: Router) -> None:
    router.routing_rules = [
        {".id": "*1", "src-address": "10.0.0.0/24", "action": "lookup", "table": "isp2"},
        {".id": "*2", "action": "lookup", "table": "isp2", "disabled": "true"},
        {".id": "*3", "action": "lookup", "table": "main"},
    ]


def _a_jump_for_scanners(router: Router) -> None:
    router.filter.insert(
        0,
        {
            ".id": "*9",
            "chain": "input",
            "action": "jump",
            "jump-target": "guard",
            "src-address-list": "scanners",
        },
    )


def _fills_the_list_it_blocks(router: Router) -> None:
    """Port scanners on the WAN side go on a list, and what is on it is dropped there."""
    router.filter[:0] = [
        {
            ".id": "*A",
            "chain": "input",
            "action": "add-src-to-address-list",
            "address-list": "blocked",
            "psd": "21,3s,3,1",
        },
        {
            ".id": "*B",
            "chain": "input",
            "action": "drop",
            "src-address-list": "blocked",
            "in-interface-list": "WAN",
        },
    ]


def _no_certificates(router: Router) -> None:
    router.certificates = MikroTikAPIError("HTTP 500", 500)


def _nothing(_router: Router) -> None:
    pass


Case = tuple[str, str, str | None, dict[str, Any], Callable[[Router], None], str]

#: A routing mark for the router's own answers.
MARK = {"chain": "output", "action": "mark-routing", "new-routing-mark": "isp2"}

#: A rule that gives them one by their connection's mark, one that gives the connection
#: that mark, and one that sends them to a chain of the router's own.
GOES_BY = {**MARK, "connection-mark": "wan2", "passthrough": "false"}
GIVES = {"action": "mark-connection", "new-connection-mark": "wan2"}
JUMP = {"chain": "output", "action": "jump", "jump-target": "wan"}


def _mangle(*rules: dict[str, str]) -> Callable[[Router], None]:
    """These mangle rules, ``*1`` first."""

    def add(router: Router) -> None:
        router.mangle = [{".id": f"*{n}", **rule} for n, rule in enumerate(rules, 1)]

    return add


ASKS: dict[str, Case] = {
    "a drop of the API's port": (
        RULE,
        "create",
        None,
        _drop(protocol="tcp", **{"dst-port": "80,443"}),
        _nothing,
        "dst-port 80,443",
    ),
    "a reject of FreeSDN's network": (
        RULE,
        "create",
        None,
        _drop(action="reject", **{"src-address": "198.51.100.0/24"}),
        _nothing,
        "action reject",
    ),
    "a tarpit on the interface it comes in by": (
        RULE,
        "create",
        None,
        _drop(action="tarpit", protocol="tcp", **{"in-interface-list": "WAN"}),
        _nothing,
        "action tarpit",
    ),
    "a drop by something FreeSDN cannot judge": (
        RULE,
        "create",
        None,
        _drop(**{"src-mac-address": "00:00:5E:00:53:01"}),
        _nothing,
        "could stop it",
    ),
    "a drop of the router's answers": (
        RULE,
        "create",
        None,
        {"chain": "output", "action": "drop", "dst-address": "198.51.100.0/24"},
        _nothing,
        "chain output",
    ),
    "a jump into a chain that drops": (
        RULE,
        "create",
        None,
        _drop(action="jump", **{"jump-target": "guard"}),
        _nothing,
        "*8",
    ),
    "the rule that lets it in, narrowed": (
        RULE,
        "update",
        "*4",
        {**EDIT, "src-address-list": "", "src-address": "203.0.113.9"},
        _nothing,
        "*5",
    ),
    "a drop widened to take it in": (
        RULE,
        "update",
        "*2",
        {**EDIT, "connection-state": ""},
        _nothing,
        "*2",
    ),
    "the rule that lets it in, switched off": (
        TOGGLE,
        "create",
        "*4",
        {"enabled": False},
        _nothing,
        "*5",
    ),
    "a drop switched on": (TOGGLE, "create", "*0", {"enabled": True}, _nothing, "*0"),
    "the drop moved above the rule that lets it in": (
        REORDER,
        "update",
        None,
        {"order": ["*0", "*1", "*2", "*3", "*5", "*4", "*6", "*7", "*8"]},
        _nothing,
        "*5",
    ),
    "a redirect of the API's port": (
        NAT,
        "create",
        None,
        {
            "chain": "dstnat",
            "action": "redirect",
            "protocol": "tcp",
            "dst-port": "443",
            "to-ports": "8080",
        },
        _nothing,
        "action redirect",
    ),
    "a port forward of the API's port": (
        NAT,
        "create",
        None,
        {
            "chain": "dstnat",
            "action": "dst-nat",
            "protocol": "tcp",
            "dst-port": "440-450",
            "in-interface": "ether1",
            "to-addresses": "10.0.0.20",
        },
        _nothing,
        "action dst-nat",
    ),
    "its address on a list a drop uses": (
        LIST,
        "create",
        None,
        {"list": "blocked", "address": "198.51.100.0/25"},
        _blocks_a_list,
        "src-address-list blocked",
    ),
    "a name on a list a drop uses": (
        LIST,
        "create",
        None,
        {"list": "blocked", "address": "host.example.test"},
        _blocks_a_list,
        "src-address-list blocked",
    ),
    "its address on a list a raw rule drops": (
        LIST,
        "create",
        None,
        {"list": "blocked", "address": "198.51.100.7"},
        _raw_blocks_a_list,
        "the raw rule *1",
    ),
    "its address on a list the router answers nobody of": (
        LIST,
        "create",
        None,
        {"list": "quiet", "address": "198.51.100.7"},
        _raw_blocks_a_list,
        "the raw rule *2",
    ),
    "its address on a list the router fills too": (
        LIST,
        "create",
        None,
        {"list": "blocked", "address": "198.51.100.7"},
        _fills_the_list_it_blocks,
        "*B",
    ),
    "a rule that puts it on a list a drop uses": (
        RULE,
        "create",
        None,
        _drop(action="add-src-to-address-list", **{"address-list": "blocked"}),
        _blocks_a_list,
        "src-address-list blocked",
    ),
    "a jump that takes its interface in now": (
        RULE,
        "update",
        "*9",
        {**EDIT, "src-address-list": "", "in-interface-list": "WAN"},
        _a_jump_for_scanners,
        "*8",
    ),
    "a drop on one of two uplinks": (
        RULE,
        "create",
        None,
        _drop(**{"in-interface": "ether2"}),
        _both(_two_uplinks, _at("10.0.0.1")),
        "could stop it",
    ),
    "a drop on an interface policy routing may use": (
        RULE,
        "create",
        None,
        _drop(**{"in-interface": "ether2"}),
        _policy_routing,
        "could stop it",
    ),
    "a route in the table policy routing sends it to": (
        ROUTE,
        "create",
        None,
        {"gateway": "10.0.0.9", "routing-table": "isp2"},
        _policy_routing,
        "the table isp2",
    ),
    "a route for FreeSDN's network": (
        ROUTE,
        "create",
        None,
        {"dst-address": "198.51.100.0/24", "gateway": "10.0.0.9"},
        _nothing,
        "198.51.100.0/24 by 10.0.0.9",
    ),
    "the route it is answered by, changed": (
        ROUTE,
        "update",
        "*1",
        {"gateway": "192.0.2.253"},
        _nothing,
        "0.0.0.0/0 by 192.0.2.253",
    ),
    "the peer it comes in through, changed": (
        PEER,
        "update",
        "*1",
        {"endpoint-address": "203.0.113.11"},
        _behind_a_tunnel,
        "office",
    ),
    "the peer it comes in through, without its network": (
        PEER,
        "update",
        "*1",
        {"allowed-address": "10.9.0.0/24"},
        _behind_a_tunnel,
        "office on wg0, which does not carry it with the new allowed addresses",
    ),
    "a peer that takes its address over": (
        PEER,
        "create",
        None,
        {"interface": "wg0", "name": "new", "allowed-address": "198.51.100.7/32"},
        _behind_a_tunnel,
        "take that traffic over",
    ),
    "a new key of the tunnel it comes in through": (
        TUNNEL,
        "update",
        "*7",
        {"name": "wg0", "private-key": NEW_KEY},
        _behind_a_tunnel,
        "through wg0, and this changes its identity toward its peers",
    ),
    "another port of the tunnel it comes in through": (
        TUNNEL,
        "update",
        "wg0",
        {"listen-port": "13299"},
        _behind_a_tunnel,
        "through wg0, and this changes its listen-port",
    ),
    "another port of a tunnel it may come in through": (
        TUNNEL,
        "update",
        "*7",
        {"listen-port": "13299"},
        _policy_routing,
        "it may be wg0",
    ),
    "VLAN filtering on the bridge it comes in by": (
        BRIDGE,
        "update",
        "*B1",
        {"vlan-filtering": "true"},
        _behind_the_bridge,
        "by the bridge bridge, VLAN 1, and this changes its vlan-filtering",
    ),
    "VLAN filtering on the bridge under its VLAN": (
        BRIDGE,
        "update",
        "*B1",
        {"name": "bridge", "vlan-filtering": True},
        _behind_a_vlan,
        "by the bridge bridge, VLAN 99",
    ),
    "VLAN filtering switched off under its VLAN": (
        BRIDGE,
        "update",
        "*B1",
        {"vlan-filtering": "false"},
        _filters(_behind_a_vlan),
        "this changes its vlan-filtering",
    ),
    "another PVID of the bridge it comes in by": (
        BRIDGE,
        "update",
        "*B1",
        {"pvid": "20"},
        _filters(_behind_the_bridge),
        "this changes its pvid",
    ),
    "no ARP on the bridge it comes in by": (
        BRIDGE,
        "update",
        "*B1",
        {"arp": "disabled"},
        _behind_the_bridge,
        "this changes its arp",
    ),
    "VLAN filtering on a bridge its tunnel may come in by": (
        BRIDGE,
        "update",
        "*B1",
        {"vlan-filtering": "true"},
        _behind_a_tunnel,
        "could not tell whether its own connection comes in by the bridge bridge",
    ),
    "VLAN filtering on the bridge of the port under its VLAN": (
        BRIDGE,
        "update",
        "*B1",
        {"vlan-filtering": "true"},
        _behind_a_port,
        "could not tell whether",
    ),
    "a VLAN table entry for its VLAN": (
        BRIDGE_VLAN,
        "create",
        None,
        {"bridge": "bridge", "vlan-ids": "20,90-100", "tagged": "ether2"},
        _filters(_behind_a_vlan),
        "VLAN 99, and this entry is for VLAN 20,90-100 there",
    ),
    "a VLAN table entry for the bridge's own VLAN": (
        BRIDGE_VLAN,
        "create",
        None,
        {"bridge": "bridge", "vlan-ids": "1", "tagged": "ether2"},
        _filters(_behind_the_bridge),
        "VLAN 1, and this entry",
    ),
    "VLAN filtering on a bridge a tunnel in its bridge may come in by": (
        BRIDGE,
        "update",
        "*B2",
        {"vlan-filtering": "false"},
        _both(_behind_the_bridge, _with_a_port("eoip")),
        "could not tell whether its own connection comes in by the bridge guests",
    ),
    "a routing mark for its answers": (
        MANGLE,
        "create",
        None,
        {**MARK, "dst-address": "198.51.100.0/24"},
        _nothing,
        f"gives the router's answers to FreeSDN at {FREESDN} the routing mark isp2",
    ),
    "a routing mark for a list it is on": (
        MANGLE,
        "create",
        None,
        {**MARK, "dst-address-list": "mgmt"},
        _nothing,
        "(chain output, action mark-routing, dst-address-list mgmt) gives the router's",
    ),
    "a routing mark for marked connections": (
        MANGLE,
        "create",
        None,
        {**MARK, "connection-mark": "isp2"},
        _nothing,
        "may give the router's answers",
    ),
    "a routing mark in a chain of its own": (
        MANGLE,
        "create",
        None,
        {**MARK, "chain": "wan"},
        _mangle({**JUMP, "psd": "21,3s,3,1"}),
        "may give the router's answers",
    ),
    "a rule that marks its answers, switched on": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "disabled": "false"},
        _marked(disabled="true"),
        "the mangle rule *1",
    ),
    "a rule that marks its answers, switched off": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "disabled": "true"},
        _marked(),
        "no longer gives the router's answers",
    ),
    "a rule that marks others, widened to take it in": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "dst-address": ""},
        _marked(**{"dst-address": "203.0.113.0/24"}),
        "gives the router's answers",
    ),
    "another routing mark for its answers": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "new-routing-mark": "isp3"},
        _marked(),
        "the routing mark isp3",
    ),
    "its PPPoE client with another user": (
        PPPOE,
        "update",
        "*9",
        {"user": "other@isp.example"},
        _through_pppoe,
        "through pppoe-out1, and this changes its login",
    ),
    "its PPPoE client with another password": (
        PPPOE,
        "update",
        "*9",
        {"user": "line@isp.example", "password": NEW_KEY},
        _through_pppoe,
        "through pppoe-out1, and this changes its login",
    ),
    "its PPPoE client on another port": (
        PPPOE,
        "update",
        "pppoe-out1",
        {"interface": "ether4"},
        _through_pppoe,
        "through pppoe-out1, and this changes its interface",
    ),
    "its PPPoE client with another profile": (
        PPPOE,
        "update",
        "*9",
        {"profile": "guests"},
        _through_pppoe,
        "through pppoe-out1, and this changes its profile",
    ),
    "its PPPoE client without its default route": (
        PPPOE,
        "update",
        "*9",
        {"add-default-route": "no"},
        _through_pppoe,
        "through pppoe-out1, and this changes its add-default-route",
    ),
    "a PPPoE client with a default route of its own": (
        PPPOE,
        "create",
        None,
        SECOND_LINE,
        _nothing,
        f"the router answers FreeSDN at {FREESDN} by the route this change decides (the route "
        "to 0.0.0.0/0 by pppoe-out2): the router adds it once the line of this PPPoE client is "
        "up",
    ),
    "a default route of its own for a PPPoE client": (
        PPPOE,
        "update",
        "*9",
        {"add-default-route": "yes"},
        _pppoe(**{"add-default-route": "no"}),
        "(the route to 0.0.0.0/0 by pppoe-out1)",
    ),
    "a shorter distance for a PPPoE client's default route": (
        PPPOE,
        "update",
        "*9",
        {"default-route-distance": "1"},
        _pppoe(**{"default-route-distance": "5"}),
        "(the route to 0.0.0.0/0 by pppoe-out1)",
    ),
    "a PPPoE client with a default route, switched on": (
        PPPOE,
        "update",
        "*9",
        {"disabled": "false"},
        _pppoe(disabled="true"),
        "(the route to 0.0.0.0/0 by pppoe-out1)",
    ),
    "the login of a PPPoE client its tunnel may come in by": (
        PPPOE,
        "update",
        "*9",
        {"user": "other@isp.example"},
        _behind_a_tunnel,
        "could not tell whether pppoe-out1 carries that, and this changes its login",
    ),
    "the login of any PPPoE client, over IPv6": (
        PPPOE,
        "update",
        "*9",
        {"user": "other@isp.example"},
        _at("2001:db8::1"),
        "comes in by pppoe-out1, and this changes its login",
    ),
    "a connection mark a rule for its answers goes by": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "output"},
        _mangle(GOES_BY),
        "which connection mark FreeSDN's connection from 198.51.100.7 has",
    ),
    "the same given on its way in": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "input", "in-interface": "ether1"},
        _mangle(GOES_BY),
        "the mangle rule *1 (chain output, action mark-routing, connection-mark wan2) may give",
    ),
    "the same given to its first packet": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "prerouting", "connection-state": "new", "dst-port": "443"},
        _mangle(GOES_BY),
        "the routing mark isp2, so they may go another way",
    ),
    "a connection mark where a rule goes by none": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "prerouting"},
        _mangle({**GOES_BY, "connection-mark": "no-mark"}),
        "connection-mark no-mark) may give",
    ),
    "a connection mark over the one a rule goes by": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "prerouting", "new-connection-mark": "guests"},
        _mangle({**GIVES, "chain": "prerouting"}, GOES_BY),
        "the mangle rule *2",
    ),
    "a connection mark a rule goes by, below an accept for another": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "input"},
        _mangle(
            {**GIVES, "chain": "input", "new-connection-mark": "own"},
            {"chain": "output", "action": "accept", "connection-mark": "own"},
            GOES_BY,
        ),
        "the mangle rule *3",
    ),
    "a connection mark a jump goes by": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "prerouting"},
        _mangle({**JUMP, "connection-mark": "wan2"}, {**MARK, "chain": "wan"}),
        "the mangle rule *2 (chain wan, action mark-routing) may give",
    ),
    "a rule that gives others' connections a mark, now that one": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "new-connection-mark": "wan2"},
        _mangle({**GIVES, "chain": "input", "new-connection-mark": "own"}, GOES_BY),
        "the mangle rule *2",
    ),
    "the rule that gives that connection mark, switched off": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "disabled": "true"},
        _mangle({**GIVES, "chain": "input"}, GOES_BY),
        "the mangle rule *2",
    ),
    "a jump on its way in to a rule that gives that mark": (
        MANGLE,
        "create",
        None,
        {**JUMP, "chain": "prerouting", "jump-target": "in"},
        _mangle({**GIVES, "chain": "in"}, GOES_BY),
        "the mangle rule *2",
    ),
    "a packet mark a rule for its answers goes by": (
        MANGLE,
        "create",
        None,
        {"chain": "output", "action": "mark-packet", "new-packet-mark": "own"},
        _mangle({**MARK, "packet-mark": "own"}),
        "which packet mark",
    ),
    "a jump to a rule that marks its answers": (
        MANGLE,
        "create",
        None,
        JUMP,
        _mangle({**MARK, "chain": "wan"}),
        "after this change the mangle rule *1 (chain wan, action mark-routing) gives the router's",
    ),
    "a jump to a chain that jumps to one": (
        MANGLE,
        "create",
        None,
        {**JUMP, "jump-target": "far"},
        _mangle({**JUMP, "chain": "far"}, {**MARK, "chain": "wan"}),
        "the mangle rule *2 (chain wan",
    ),
    "the jump to that rule, switched off": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "disabled": "true"},
        _mangle(JUMP, {**MARK, "chain": "wan"}),
        "no longer gives the router's answers",
    ),
    "the jump to that rule, for others only": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "dst-address-list": "!mgmt"},
        _mangle(JUMP, {**MARK, "chain": "wan"}),
        "no longer gives the router's answers",
    ),
    "the answers sent past the rule that marks them": (
        MANGLE,
        "create",
        None,
        {"chain": "output", "action": "accept", "place-before": "*1"},
        _mangle(MARK),
        "no longer gives the router's answers",
    ),
    "what sends the answers past that rule, switched off": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "disabled": "true"},
        _mangle({"chain": "output", "action": "accept"}, MARK),
        "the mangle rule *2 (chain output, action mark-routing) gives",
    ),
    "the rule that marks its answers, now going on to another": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "passthrough": "true"},
        _mangle({**MARK, "passthrough": "false"}, {**MARK, "new-routing-mark": "isp3"}),
        "the routing mark isp3",
    ),
    "the rule that marks its answers, no longer going on": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "passthrough": "false"},
        _mangle({**MARK, "passthrough": "true"}, {**MARK, "new-routing-mark": "isp3"}),
        "the mangle rule *2 (chain output, action mark-routing) no longer gives",
    ),
    "a connection marked in the output chain, and no further": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "output", "passthrough": "false", "place-before": "*1"},
        _mangle(MARK),
        "no longer gives the router's answers",
    ),
    "an address in FreeSDN's network on another interface": (
        ADDRESS,
        "create",
        None,
        {"address": "198.51.100.1/24", "interface": "bridge"},
        _nothing,
        "the route to 198.51.100.0/24 by bridge",
    ),
    "an address whose other end is FreeSDN's": (
        ADDRESS,
        "create",
        None,
        {"address": "10.9.9.1/32", "network": FREESDN, "interface": "bridge"},
        _nothing,
        f"the route to {FREESDN}/32 by bridge",
    ),
    "FreeSDN's own address": (
        ADDRESS,
        "create",
        None,
        {"address": f"{FREESDN}/32", "interface": "ether1"},
        _nothing,
        "the router would take that address for its own",
    ),
    "a certificate for its service, when none can be read": (
        SERVICE,
        "update",
        "www-ssl",
        {"certificate": "renewed"},
        _no_certificates,
        "the router's certificates could not be read",
    ),
    "a certificate the router does not say has a key": (
        SERVICE,
        "update",
        "www-ssl",
        {"certificate": "untold"},
        _nothing,
        "does not say whether the certificate untold has one",
    ),
}


@pytest.mark.parametrize("name", ASKS)
async def test_a_write_that_could_cut_freesdn_off_asks_first(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E529: refused with the words a delete is refused with, the rule named; pending and
    unsent. Confirmed, the same change is applied."""
    feature, operation, target, payload, setup, named = ASKS[name]
    setup(router)
    change = await _stage(db_session, controller, feature, operation, payload, target)

    refusal = None
    try:
        await _apply(db_session, change)
    except HTTPException as exc:
        refusal = exc

    assert router.writes == []
    assert refusal is not None and refusal.status_code == 409
    assert "confirmed=true" in refusal.detail
    assert named in refusal.detail, refusal.detail
    assert OLD_KEY not in refusal.detail and NEW_KEY not in refusal.detail
    assert change.status == "pending"

    applied = await _apply(db_session, change, confirmed=True)
    assert applied.status == "applied"
    assert router.writes


PLAIN: dict[str, Case] = {
    "forward chain": (
        RULE,
        "create",
        None,
        {"chain": "forward", "action": "drop", "place-before": "*6"},
        _nothing,
        "",
    ),
    "another source": (
        RULE,
        "create",
        None,
        _drop(**{"src-address": "203.0.113.0/24"}),
        _nothing,
        "",
    ),
    "every source but its own": (
        RULE,
        "create",
        None,
        _drop(**{"src-address-list": "!mgmt"}),
        _nothing,
        "",
    ),
    "another port": (
        RULE,
        "create",
        None,
        _drop(protocol="tcp", **{"dst-port": "22,8291"}),
        _nothing,
        "",
    ),
    "another protocol": (RULE, "create", None, _drop(protocol="udp"), _nothing, ""),
    "an address in another network": (
        ADDRESS,
        "create",
        None,
        {"address": "10.9.0.1/24", "interface": "bridge"},
        _nothing,
        "",
    ),
    "an address that is off": (
        ADDRESS,
        "create",
        None,
        {"address": "198.51.100.1/24", "interface": "bridge", "disabled": "true"},
        _nothing,
        "",
    ),
    "another interface": (
        RULE,
        "create",
        None,
        _drop(**{"in-interface-list": "LAN"}),
        _nothing,
        "",
    ),
    "a rule that is off": (RULE, "create", None, _drop(disabled="true"), _nothing, ""),
    "an accept": (RULE, "create", None, _drop(action="accept"), _nothing, ""),
    "a drop below the rule that lets it in": (
        RULE,
        "create",
        None,
        {"chain": "input", "action": "drop"},
        _nothing,
        "",
    ),
    "a comment on the rule that lets it in": (
        RULE,
        "update",
        "*4",
        {**EDIT, "comment": "management"},
        _nothing,
        "",
    ),
    "a drop switched off": (TOGGLE, "create", "*5", {"enabled": False}, _nothing, ""),
    "forward rules moved": (
        REORDER,
        "update",
        None,
        {"order": ["*0", "*1", "*2", "*3", "*4", "*5", "*7", "*6", "*8"]},
        _nothing,
        "",
    ),
    "a port forward on the LAN side": (
        NAT,
        "create",
        None,
        {
            "chain": "dstnat",
            "action": "dst-nat",
            "protocol": "tcp",
            "dst-port": "443",
            "in-interface": "bridge",
            "to-addresses": "10.0.0.20",
        },
        _nothing,
        "",
    ),
    "a port forward of another port": (
        NAT,
        "create",
        None,
        {
            "chain": "dstnat",
            "action": "dst-nat",
            "protocol": "tcp",
            "dst-port": "8443",
            "to-addresses": "10.0.0.20",
        },
        _nothing,
        "",
    ),
    "a source NAT rule": (
        NAT,
        "create",
        None,
        {"chain": "srcnat", "action": "masquerade"},
        _nothing,
        "",
    ),
    "another address on the list": (
        LIST,
        "create",
        None,
        {"list": "blocked", "address": "203.0.113.67"},
        _blocks_a_list,
        "",
    ),
    "a list no rule uses": (
        LIST,
        "create",
        None,
        {"list": "notes", "address": "198.51.100.7"},
        _blocks_a_list,
        "",
    ),
    "another address on a list a raw rule drops": (
        LIST,
        "create",
        None,
        {"list": "blocked", "address": "203.0.113.67"},
        _raw_blocks_a_list,
        "",
    ),
    "a rule that puts others on a list a drop uses": (
        RULE,
        "create",
        None,
        _drop(
            action="add-src-to-address-list",
            **{"address-list": "blocked", "src-address": "203.0.113.0/24"},
        ),
        _blocks_a_list,
        "",
    ),
    "a jump that takes another interface in now": (
        RULE,
        "update",
        "*9",
        {**EDIT, "src-address-list": "", "in-interface-list": "LAN"},
        _a_jump_for_scanners,
        "",
    ),
    "a drop on an uplink it does not use": (
        RULE,
        "create",
        None,
        _drop(**{"in-interface": "ether2"}),
        _nothing,
        "",
    ),
    "a drop on the uplink its address is not on": (
        RULE,
        "create",
        None,
        _drop(**{"in-interface": "ether2"}),
        _two_uplinks,
        "",
    ),
    "a drop on an uplink, behind a tunnel": (
        RULE,
        "create",
        None,
        _drop(**{"in-interface": "ether2"}),
        _two_uplinks_and_a_tunnel,
        "",
    ),
    "a drop beside policy routing for others": (
        RULE,
        "create",
        None,
        _drop(**{"in-interface": "ether2"}),
        _policy_routing_for_others,
        "",
    ),
    "a route in a table it does not use": (
        ROUTE,
        "create",
        None,
        {"gateway": "10.0.0.9", "routing-table": "guests"},
        _policy_routing,
        "",
    ),
    "a route in a table that only a later routing rule names": (
        ROUTE,
        "create",
        None,
        {"gateway": "10.0.0.9", "routing-table": "isp2"},
        _settled_first(),
        "",
    ),
    "a route for another network": (
        ROUTE,
        "create",
        None,
        {"dst-address": "203.0.113.0/24", "gateway": "10.0.0.9"},
        _nothing,
        "",
    ),
    "a comment on its route": (ROUTE, "update", "*1", {"comment": "uplink"}, _nothing, ""),
    "another peer": (
        PEER,
        "update",
        "*2",
        {"endpoint-address": "203.0.113.12"},
        _behind_a_tunnel,
        "",
    ),
    "a peer on a tunnel it does not use": (
        PEER,
        "update",
        "*1",
        {"endpoint-address": "203.0.113.11"},
        _nothing,
        "",
    ),
    "its peer with one more network": (
        PEER,
        "update",
        "*1",
        {"allowed-address": "198.51.100.0/24,10.9.0.0/24"},
        _behind_a_tunnel,
        "",
    ),
    "its tunnel as it is, with a comment": (
        TUNNEL,
        "update",
        "*7",
        {"name": "wg0", "listen-port": 13231, "private-key": OLD_KEY, "comment": "FreeSDN"},
        _behind_a_tunnel,
        "",
    ),
    "a new key of a tunnel it does not use": (
        TUNNEL,
        "update",
        "*7",
        {"private-key": NEW_KEY},
        _nothing,
        "",
    ),
    "a tunnel it does not use, with policy routing": (
        TUNNEL,
        "update",
        "*8",
        {"listen-port": "13299"},
        _a_tunnel_for_others,
        "",
    ),
    "a drop on another interface, with a routing rule for a third": (
        RULE,
        "create",
        None,
        _drop(**{"in-interface": "ether2"}),
        _rules_for(interface="bridge"),
        "",
    ),
    "a drop on another interface, with a routing rule for marks of others": (
        RULE,
        "create",
        None,
        _drop(**{"in-interface": "ether2"}),
        _marks("prerouting", **{"src-address": "10.0.0.0/24"}),
        "",
    ),
    "a drop on another interface, with a default route in reserve": (
        RULE,
        "create",
        None,
        _drop(**{"in-interface": "ether2"}),
        lambda router: router.routes.append(
            {**router.routes[0], ".id": "*4", "immediate-gw": "", "active": "false"}
        ),
        "",
    ),
    "the form of the bridge it comes in by": (
        BRIDGE,
        "update",
        "*B1",
        {"name": "bridge", "comment": "LAN", "mtu": "1500"},
        _filters(_behind_a_vlan),
        "",
    ),
    "VLAN filtering on a bridge it does not come in by": (
        BRIDGE,
        "update",
        "*B1",
        {"vlan-filtering": "true"},
        _nothing,
        "",
    ),
    "VLAN filtering on another bridge": (
        BRIDGE,
        "update",
        "*B2",
        {"vlan-filtering": "false"},
        _behind_a_vlan,
        "",
    ),
    "a PVID of its bridge, which does not filter": (
        BRIDGE,
        "update",
        "*B1",
        {"pvid": "20"},
        _behind_the_bridge,
        "",
    ),
    "a VLAN table entry for another VLAN": (
        BRIDGE_VLAN,
        "create",
        None,
        {"bridge": "bridge", "vlan-ids": "20,30-40", "tagged": "bridge,ether2"},
        _filters(_behind_a_vlan),
        "",
    ),
    "a VLAN table entry on another bridge": (
        BRIDGE_VLAN,
        "create",
        None,
        {"bridge": "guests", "vlan-ids": "99", "tagged": "ether2"},
        _filters(_behind_a_vlan),
        "",
    ),
    "VLAN filtering on another bridge, a tunnel that is off in its own": (
        BRIDGE,
        "update",
        "*B2",
        {"vlan-filtering": "false"},
        _both(_behind_the_bridge, _with_a_port("eoip", running="false")),
        "",
    ),
    "a routing mark for what passes through": (
        MANGLE,
        "create",
        None,
        {**MARK, "chain": "prerouting"},
        _nothing,
        "",
    ),
    "a routing mark for answers to others": (
        MANGLE,
        "create",
        None,
        {**MARK, "dst-address": "203.0.113.0/24"},
        _nothing,
        "",
    ),
    "a routing mark for a list it is not on": (
        MANGLE,
        "create",
        None,
        {**MARK, "dst-address-list": "blocked"},
        _nothing,
        "",
    ),
    "a routing mark in a rule that is off": (
        MANGLE,
        "create",
        None,
        {**MARK, "disabled": "true"},
        _nothing,
        "",
    ),
    "a connection mark for the router's answers": (
        MANGLE,
        "create",
        None,
        {"chain": "output", "action": "mark-connection", "new-connection-mark": "own"},
        _nothing,
        "",
    ),
    "a comment on the rule that marks its answers": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "comment": "second uplink"},
        _marked(),
        "",
    ),
    "a rule that marks its answers as before": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "dst-address": "198.51.0.0/16"},
        _marked(),
        "",
    ),
    "the form of its PPPoE client": (
        PPPOE,
        "update",
        "*9",
        {
            "name": "pppoe-out1",
            "interface": "ether2",
            "user": "line@isp.example",
            "password": OLD_KEY,
            "max-mtu": "1492",
            "disabled": "false",
        },
        _through_pppoe,
        "",
    ),
    "a PPPoE client without a default route": (
        PPPOE,
        "create",
        None,
        {**SECOND_LINE, "add-default-route": "no"},
        _nothing,
        "",
    ),
    "a PPPoE client that is off": (
        PPPOE,
        "create",
        None,
        {**SECOND_LINE, "disabled": "true"},
        _nothing,
        "",
    ),
    "a PPPoE client with a default route in reserve": (
        PPPOE,
        "create",
        None,
        {**SECOND_LINE, "default-route-distance": "5"},
        _nothing,
        "",
    ),
    "a PPPoE client with a default route, itself behind the bridge": (
        PPPOE,
        "create",
        None,
        SECOND_LINE,
        _behind_the_bridge,
        "",
    ),
    "a PPPoE client with a default route, over IPv6": (
        PPPOE,
        "create",
        None,
        SECOND_LINE,
        _at("2001:db8::1"),
        "",
    ),
    "the login of a PPPoE client it does not use": (
        PPPOE,
        "update",
        "*9",
        {"user": "other@isp.example"},
        _nothing,
        "",
    ),
    "a VLAN table entry on its bridge, which does not filter": (
        BRIDGE_VLAN,
        "create",
        None,
        {"bridge": "bridge", "vlan-ids": "99", "tagged": "ether2"},
        _behind_a_vlan,
        "",
    ),
    "a routing mark in a chain nothing jumps to": (
        MANGLE,
        "create",
        None,
        {**MARK, "chain": "wan"},
        _nothing,
        "",
    ),
    "a connection mark no rule goes by": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "input", "new-connection-mark": "guests"},
        _mangle(GOES_BY),
        "",
    ),
    "a connection mark a rule that is off goes by": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "output"},
        _mangle({**GOES_BY, "disabled": "true"}),
        "",
    ),
    "a connection mark a rule for answers to others goes by": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "output"},
        _mangle({**GOES_BY, "dst-address": "203.0.113.0/24"}),
        "",
    ),
    "a connection mark a rule for a list it is not on goes by": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "output"},
        _mangle({**GOES_BY, "dst-address-list": "blocked"}),
        "",
    ),
    "a connection mark a rule for what passes through goes by": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "prerouting"},
        _mangle({**GOES_BY, "chain": "prerouting"}),
        "",
    ),
    "that connection mark on an uplink it does not use": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "prerouting", "in-interface": "ether2"},
        _mangle(GOES_BY),
        "",
    ),
    "that connection mark for a list it is not on": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "prerouting", "src-address-list": "blocked"},
        _mangle(GOES_BY),
        "",
    ),
    "that connection mark for what passes through": (
        MANGLE,
        "create",
        None,
        {**GIVES, "chain": "forward"},
        _mangle(GOES_BY),
        "",
    ),
    "a comment on the rule that gives that mark": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "comment": "wan 2"},
        _mangle({**GIVES, "chain": "input"}, GOES_BY),
        "",
    ),
    "a jump to a chain that marks nothing": (
        MANGLE,
        "create",
        None,
        JUMP,
        _mangle(
            {"chain": "wan", "action": "change-mss", "new-mss": "1400"}, {**MARK, "chain": "far"}
        ),
        "",
    ),
    "a jump to that rule for answers to others": (
        MANGLE,
        "create",
        None,
        {**JUMP, "dst-address": "203.0.113.0/24"},
        _mangle({**MARK, "chain": "wan"}),
        "",
    ),
    "a jump to that rule from another chain": (
        MANGLE,
        "create",
        None,
        {**JUMP, "chain": "prerouting"},
        _mangle({**MARK, "chain": "wan"}),
        "",
    ),
    "an accept below the rule that marks its answers": (
        MANGLE,
        "create",
        None,
        {"chain": "output", "action": "accept"},
        _mangle(MARK),
        "",
    ),
    "the last rule that marks its answers, going on": (
        MANGLE,
        "update",
        "*1",
        {**EDIT, "passthrough": "true"},
        _mangle({**MARK, "passthrough": "false"}),
        "",
    ),
    "a certificate with its key for its service": (
        SERVICE,
        "update",
        "www-ssl",
        {"certificate": "renewed"},
        _nothing,
        "",
    ),
    "a certificate for a service it does not come in by": (
        SERVICE,
        "update",
        "api-ssl",
        {"certificate": "untold"},
        _nothing,
        "",
    ),
}


@pytest.mark.parametrize("target", ["*1", "office"])
@pytest.mark.parametrize(
    ("operation", "payload"), [("delete", {}), ("update", {"disabled": "true"})]
)
async def test_the_peer_freesdn_comes_through_is_not_ended(
    db_session: Any, controller: Any, router: Router, operation: str, payload: Any, target: str
) -> None:
    """E258: deleting or switching off its WireGuard interface was refused, its peer went
    after the usual question. No confirmation makes that work, so none is asked for."""
    _behind_a_tunnel(router)
    change = await _stage(db_session, controller, PEER, operation, payload, target)
    refusal = None
    try:
        await _apply(db_session, change, confirmed=True)
    except HTTPException as exc:
        refusal = exc
    assert router.writes == []
    assert refusal is not None and refusal.status_code == 409
    assert "the WireGuard peer office on wg0" in refusal.detail
    assert "make this change on the router itself" in refusal.detail
    assert change.status == "pending"


@pytest.mark.parametrize(("tunnel", "target"), [(True, "*2"), (False, "*1")])
async def test_another_peer_is_still_deleted(
    db_session: Any, controller: Any, router: Router, tunnel: bool, target: str
) -> None:
    if tunnel:
        _behind_a_tunnel(router)
    change = await _stage(db_session, controller, PEER, "delete", {}, target)
    applied = await _apply(db_session, change, confirmed=True)
    assert applied.status == "applied"
    assert router.writes == [("delete_wireguard_peer", (target,))]


ENDS = pytest.mark.parametrize(
    ("operation", "payload"), [("delete", {}), ("update", {"disabled": "true"})]
)

#: What the refusal to delete these calls them.
CALLED = {
    PEER: "the WireGuard peer office on wg0",
    TUNNEL: "the WireGuard interface wg0",
    VLAN: "the VLAN interface mgmt",
    BRIDGE: "the bridge bridge",
    PPPOE: "the PPPoE client pppoe-out1",
}


def _off_first(name: str) -> str:
    """The way that is left for what is not deleted."""
    return f"switch {name} off first; once it is off it can be deleted"


#: Where FreeSDN's way in cannot be told, and what is said.
NO_WAY_KNOWN: dict[str, tuple[Callable[[Router], None], str]] = {
    "a routing rule for its addresses": (
        _both(_behind_a_tunnel, _policy_routing),
        "the routing rule *1 (src-address 192.0.2.0/24, table isp2)",
    ),
    "a routing rule for the interface it comes in by": (
        _both(_behind_a_tunnel, _rules_for(interface="wg0")),
        "the routing rule *5 (interface wg0, table isp2)",
    ),
    "a routing rule after one for shorter routes only": (
        _both(_behind_a_tunnel, _settled_first(**{"min-prefix": "0"})),
        "the routing rule *2 (src-address 0.0.0.0/0, table isp2)",
    ),
    "a routing rule after one that is not in use": (
        _both(_behind_a_tunnel, _settled_first(inactive="true")),
        "the routing rule *2",
    ),
    "a routing rule before the one that settles it": (
        _both(
            _behind_a_tunnel,
            _settled_first(),
            lambda router: router.routing_rules.reverse(),
        ),
        "the routing rule *2",
    ),
    "a routing rule for a mark its answers may have": (
        _both(_behind_a_tunnel, _marks("output", **{"connection-mark": "isp2"})),
        "the routing rule *5 (routing-mark isp2, table isp2)",
    ),
    "a routing rule for a mark given in a chain of its own": (
        _both(_behind_a_tunnel, _marks("wan")),
        "the routing rule *5",
    ),
    "two default routes": (
        _both(_a_default_through_the_tunnel(), _at("10.0.0.1")),
        "more than one default route in use",
    ),
    "a table a mangle rule marks its answers for": (
        _both(_table("isp2", ("198.51.100.0/24", "wg0")), _gives_the_mark()),
        "the routing table isp2 may send the router's answers another way",
    ),
    "a table for the marks of a list it is on": (
        _both(
            _table("isp2", ("198.51.100.0/24", "wg0")),
            _gives_the_mark(**{"dst-address-list": "mgmt"}),
        ),
        "the routing table isp2",
    ),
    "a VRF its address is in": (
        _table("office", ("192.0.2.0/24", "ether1"), ("0.0.0.0/0", "wg0")),
        "the routing table office",
    ),
    "too many routes": (
        _both(
            _behind_a_tunnel,
            lambda router: router.routes.extend(
                {"dst-address": f"10.1.{n}.0/24", "gateway": "bridge"} for n in range(60)
            ),
        ),
        "it could not read the routes (more than 50 rows)",
    ),
    "too many routing rules": (
        _both(
            _behind_a_tunnel,
            lambda router: router.routing_rules.extend(
                {"dst-address": f"10.1.{n}.0/24", "table": "isp2"} for n in range(60)
            ),
        ),
        "it could not read the routing rules (more than 50 rows)",
    ),
    "too many peers": (
        _both(
            _behind_a_tunnel,
            lambda router: router.peers.extend(
                {"interface": "wg1", "allowed-address": f"10.1.{n}.0/24"} for n in range(60)
            ),
        ),
        "could not read the WireGuard peers (more than 50 rows)",
    ),
    "no session of its own": (
        _both(_behind_a_tunnel, lambda router: setattr(router, "username", "another login")),
        "it could not tell from which address the router sees it come",
    ),
}


@ENDS
@pytest.mark.parametrize("name", NO_WAY_KNOWN)
async def test_a_peer_it_may_come_through_is_not_ended_when_the_way_is_unknown(
    db_session: Any,
    controller: Any,
    router: Router,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    operation: str,
    payload: Any,
) -> None:
    """E258: with the way unknown the check said nothing, and the pages confirm every
    delete: FreeSDN's own peer went. The refusal says why, and what to do instead: the
    question about a switch-off is one the operator sees."""
    monkeypatch.setattr(reach, "MOST_ROWS", 50)
    setup, why = NO_WAY_KNOWN[name]
    setup(router)
    change = await _stage(db_session, controller, PEER, operation, payload, "*1")
    unconfirmed = await _refused(db_session, change)
    assert "confirmed=true" in unconfirmed
    if operation == "update":
        assert why in unconfirmed, unconfirmed
        assert (await _apply(db_session, change, confirmed=True)).status == "applied"
        return
    words = await _refused(db_session, change, confirmed=True)
    assert router.writes == []
    assert why in words, words
    # Not seen to be off when the peers are not listed.
    way = _off_first(CALLED[PEER])
    if name == "too many peers":
        way = "make this change on the router itself"
    assert f"Nothing was changed; {way}" in words, words
    assert "confirmed=true" not in words and "try again" not in words


#: What is no doubt about the way in: FreeSDN comes in through wg0.
WAY_KNOWN: dict[str, Callable[[Router], None]] = {
    "a routing rule for another interface": _both(_behind_a_tunnel, _rules_for(interface="ether2")),
    "a routing rule for a mark nothing gives": _both(
        _behind_a_tunnel, _rules_for(**{"routing-mark": "isp2"})
    ),
    "a routing rule for a mark of what passes through": _both(
        _behind_a_tunnel, _marks("prerouting", **{"in-interface": "bridge"})
    ),
    "a routing rule for a mark of answers to others": _both(
        _behind_a_tunnel, _marks("output", **{"dst-address": "203.0.113.0/24"})
    ),
    "a routing rule after the one that settles it": _both(_behind_a_tunnel, _settled_first()),
    "a routing rule after one for all its own addresses": _both(
        _behind_a_tunnel,
        _settled_first(**{"dst-address": "", "src-address": "192.0.2.1", "comment": "own"}),
    ),
    "a routing rule for IPv6": _both(
        _behind_a_tunnel, _rules_for(**{"dst-address": "2001:db8::/32"})
    ),
    "a default route in reserve": _a_default_through_the_tunnel(active="false"),
    "a default route of a table nothing sends its answers to": _both(
        _a_default_through_the_tunnel(active="false"), _table("isp2", ("0.0.0.0/0", "ether2"))
    ),
    # A route whose gateway does not answer, as RouterOS 7.25.2 lists it.
    "a default route in reserve, without the key": _both(
        _a_default_through_the_tunnel(inactive="true"),
        lambda router: router.routes[0].pop("active"),
    ),
}


@ENDS
@pytest.mark.parametrize("name", WAY_KNOWN)
async def test_what_is_not_about_its_connection_hides_no_way_in(
    db_session: Any,
    controller: Any,
    router: Router,
    name: str,
    operation: str,
    payload: Any,
) -> None:
    """E258: each of these made the way unknown, and its own peer went."""
    WAY_KNOWN[name](router)
    change = await _stage(db_session, controller, PEER, operation, payload, "*1")
    words = await _refused(db_session, change, confirmed=True)
    assert f"FreeSDN at {FREESDN} reaches this router through the WireGuard peer" in words
    assert router.writes == []


#: A peer whose network FreeSDN's address is in, and that it does not come in through.
NOT_ITS_PEER: dict[str, Callable[[Router], None]] = {
    "a routing rule for another interface": _rules_for(interface="bridge"),
    "a routing rule for a mark nothing gives": _rules_for(**{"routing-mark": "isp2"}),
    "a default route in reserve": lambda router: router.routes.append(
        {**router.routes[0], ".id": "*4", "immediate-gw": "", "active": "false"}
    ),
    "a default route of a table nothing sends its answers to": _table(
        "isp2", ("0.0.0.0/0", "ether2")
    ),
    "a way through the tunnel in a table nothing sends its answers to": _table(
        "isp2", ("0.0.0.0/0", "wg0")
    ),
    "a table for the marks of a list it is not on": _both(
        _table("isp2", ("198.51.100.0/24", "wg0")),
        _gives_the_mark(**{"dst-address-list": "blocked"}),
    ),
    "a routing rule for the marks of a list it is not on": _marks(
        "output", **{"dst-address-list": "blocked"}
    ),
    "a routing rule after the one that settles it": _settled_first(),
    "a VRF its address is not in": _table("lab", ("10.9.0.0/24", "ether2"), ("0.0.0.0/0", "wg0")),
    "two uplinks, its address on one": _two_uplinks,
    "another peer of the tunnel has its address": _both(
        _behind_a_tunnel,
        _policy_routing,
        lambda router: router.peers.append(
            {".id": "*3", "interface": "wg0", "allowed-address": f"{FREESDN}/32"}
        ),
    ),
}


@pytest.mark.parametrize("name", NOT_ITS_PEER)
async def test_a_peer_it_surely_does_not_come_through_is_ended(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E258: a refusal nobody can answer is for a doubt that is one."""
    NOT_ITS_PEER[name](router)
    change = await _stage(db_session, controller, PEER, "delete", {}, "*1")
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"


@pytest.mark.parametrize("confirmed", [False, True])
@pytest.mark.parametrize(
    ("feature", "operation", "target", "payload"),
    [
        (PEER, "delete", "*1", {}),
        (PEER, "update", "*1", {"disabled": "true"}),
        (PEER, "update", "*1", {"endpoint-address": "203.0.113.11"}),
        (TUNNEL, "update", "*7", {"listen-port": "13299"}),
        (TUNNEL, "delete", "*7", {}),
        (SWITCH, "create", "*7", {"enabled": False}),
        (BRIDGE, "update", "*B1", {"vlan-filtering": "true"}),
    ],
)
async def test_a_guessed_address_is_no_way_in(
    db_session: Any,
    controller: Any,
    router: Router,
    monkeypatch: pytest.MonkeyPatch,
    feature: str,
    operation: str,
    target: str,
    payload: Any,
    confirmed: bool,
) -> None:
    """E258: the router lists no session of FreeSDN's login, and FreeSDN runs in a
    container: 172.18.0.5 is its address in there, and not what the router sees. It was
    taken for that, no peer had it, and FreeSDN's own peer went."""
    _behind_a_tunnel(router)
    router.username = "another login"
    monkeypatch.setattr(vpn, "_local_source_toward", lambda _router: "172.18.0.5")
    change = await _stage(db_session, controller, feature, operation, payload, target)
    if confirmed and operation != "delete":
        assert (await _apply(db_session, change, confirmed=True)).status == "applied"
        return
    words = await _refused(db_session, change, confirmed=confirmed)
    assert router.writes == []
    assert "172.18.0.5" not in words
    if operation != "delete" or confirmed:
        assert "could not tell" in words, words
    assert ("confirmed=true" in words) is not confirmed


@pytest.mark.parametrize("operation", ["delete", "update"])
async def test_the_sessions_of_routeros_7_15_tell_where_it_comes_from(
    db_session: Any, controller: Any, router: Router, operation: str
) -> None:
    """E258: RouterOS 7.13 to 7.15 say ``(unknown)`` of a session over the REST API, and
    list one of the login over the API that has no address. FreeSDN's address was unknown
    then, and next to every delete refused."""

    async def sessions() -> list[dict[str, Any]]:
        return [
            {"name": "freesdn", "via": "(unknown)", "address": FREESDN},
            {"name": "freesdn", "via": "api"},
            {"name": "someone", "via": "(unknown)", "address": "10.8.0.3"},
            {"name": "freesdn", "via": "winbox", "address": "10.8.0.3"},
        ]

    _behind_a_tunnel(router)
    router.get_active_sessions = sessions  # type: ignore[method-assign]
    off = {} if operation == "delete" else {"disabled": "true"}
    own = await _stage(db_session, controller, PEER, operation, off, "*1")
    words = await _refused(db_session, own, confirmed=True)
    assert f"FreeSDN at {FREESDN} reaches this router through the WireGuard peer" in words
    other = await _stage(db_session, controller, PEER, operation, off, "*2")
    applied = await _apply(db_session, other, confirmed=operation == "delete")
    assert applied.status == "applied"


async def test_a_session_without_an_address_leaves_the_other_one_known(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E258: during a request of FreeSDN's, RouterOS 7.25.3 lists two sessions of its login
    (lab CHR): the REST request's with its address, and one over the API with none."""

    async def sessions() -> list[dict[str, Any]]:
        return [
            {"name": "freesdn", "via": "api", "group": "full"},
            {"name": "freesdn", "via": "rest-api", "address": FREESDN, "group": "full"},
        ]

    _behind_a_tunnel(router)
    router.get_active_sessions = sessions  # type: ignore[method-assign]
    own = await _stage(db_session, controller, PEER, "delete", {}, "*1")
    words = await _refused(db_session, own, confirmed=True)
    assert f"FreeSDN at {FREESDN} reaches this router through the WireGuard peer" in words
    other = await _stage(db_session, controller, PEER, "update", {"disabled": "true"}, "*2")
    assert (await _apply(db_session, other)).status == "applied"


def _may_not_read(router: Router) -> None:
    """The real client's read of the open sessions, answered as RouterOS answers a login
    whose group has no right to it."""
    answer = MagicMock(status_code=500, text="x")
    answer.json.return_value = {
        "detail": "not enough permissions (9)",
        "error": 500,
        "message": "Internal Server Error",
    }
    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(return_value=answer)

    async def sessions() -> list[dict[str, Any]]:
        # A client for each read: the real one gets its other reads answered in between,
        # and one that only fails opens its breaker, which is no answer about a right.
        client = MikroTikClient(host=MGMT, username="freesdn", password="synthetic", port=443)
        client._client = http
        return await client.get_active_sessions()

    router.get_active_sessions = sessions  # type: ignore[method-assign]


@pytest.mark.parametrize(
    ("feature", "operation", "target", "payload"),
    [
        (PEER, "delete", "*1", {}),
        (PEER, "update", "*1", {"disabled": "true"}),
        (TUNNEL, "delete", "*7", {}),
    ],
)
async def test_a_login_that_may_not_read_the_sessions_is_told_what_is_missing(
    db_session: Any,
    controller: Any,
    router: Router,
    feature: str,
    operation: str,
    target: str,
    payload: Any,
) -> None:
    """E258: "try again" does not help a login that may not read ``/user/active``. Which
    policy gives that right MikroTik does not say, so what is said is what cannot be read
    and the way that is left."""
    _behind_a_tunnel(router)
    _may_not_read(router)
    change = await _stage(db_session, controller, feature, operation, payload, target)
    words = await _refused(db_session, change, confirmed=operation == "delete")
    assert router.writes == []
    assert "the router does not let its login read who is signed in (/user/active)" in words, words
    assert "could not tell which way that reaches this router" in words
    assert "try again" not in words and "not enough permissions" not in words
    assert "the right to" not in words
    if operation == "delete":
        assert f"Nothing was changed; {_off_first(CALLED[feature])}" in words
    else:
        assert (await _apply(db_session, change, confirmed=True)).status == "applied"


async def test_a_question_names_the_missing_right_too(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E529: what could not be read is named, with why when it will not change."""
    _may_not_read(router)
    drop = _drop(**{"src-address": "203.0.113.0/24"})
    change = await _stage(db_session, controller, RULE, "create", drop, None)
    words = await _refused(db_session, change)
    assert "the router does not let its login read who is signed in (/user/active)" in words
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"


@pytest.mark.parametrize("menu", ["get_routes", "get_wireguard_peers"])
async def test_another_table_the_login_may_not_read_is_not_worth_another_try(
    db_session: Any, controller: Any, router: Router, menu: str
) -> None:
    """E258: the right that is missing was named for the sessions only."""
    _behind_a_tunnel(router)

    async def refused() -> list[dict[str, Any]]:
        raise MikroTikAPIError("Internal Server Error: not enough permissions (9)", error_code=500)

    setattr(router, menu, refused)
    change = await _stage(db_session, controller, PEER, "delete", {}, "*1")
    words = await _refused(db_session, change, confirmed=True)
    assert "the router does not let its login read them" in words, words
    assert "try again" not in words and router.writes == []


async def test_only_the_list_a_mark_hangs_on_is_read(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E258: a mangle rule for an address list made the way unknown, and the list was never
    looked at."""
    NOT_ITS_PEER["a routing rule for the marks of a list it is not on"](router)
    change = await _stage(db_session, controller, PEER, "delete", {}, "*1")
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"
    assert router.lists_read == ["blocked"]


SIX = "2001:db8:5::7"


def _over_ipv6(*networks: str, session: str = SIX) -> Callable[[Router], None]:
    """FreeSDN connects to the router's IPv6 address, and the first peer has these
    networks. A session of its login over IPv4 is another connection."""

    def change(router: Router) -> None:
        async def sessions() -> list[dict[str, Any]]:
            return [
                {"name": "freesdn", "via": "rest-api", "address": address}
                for address in (session, "10.8.0.3")
                if address
            ]

        router.host = "2001:db8::1"
        router.peers[0]["allowed-address"] = ",".join(("10.8.0.2/32", *networks))
        router.get_active_sessions = sessions  # type: ignore[method-assign]

    return change


def _another_peer(network: str) -> Callable[[Router], None]:
    return lambda router: router.peers.append(
        {".id": "*3", "interface": "wg0", "allowed-address": network}
    )


@ENDS
@pytest.mark.parametrize(
    ("session", "why"),
    [
        (SIX, f"from {SIX}, and"),
        ("", "it could not tell from which address the router sees it come"),
    ],
)
async def test_a_peer_it_may_come_through_over_ipv6_is_not_ended(
    db_session: Any,
    controller: Any,
    router: Router,
    operation: str,
    payload: Any,
    session: str,
    why: str,
) -> None:
    """E258: only a peer's IPv4 networks were looked at, and over IPv6 no peer at all:
    FreeSDN's own went after the usual question, or without one."""
    _over_ipv6("2001:db8:5::/64", session=session)(router)
    change = await _stage(db_session, controller, PEER, operation, payload, "*1")
    words = await _refused(db_session, change, confirmed=operation == "delete")
    assert router.writes == []
    assert "the WireGuard peer office on wg0 may carry FreeSDN's own connection" in words, words
    assert why in words, words
    assert ("it does not look at the router's IPv6 routes" in words) is bool(session)
    if operation == "delete":
        assert f"Nothing was changed; {_off_first(CALLED[PEER])}" in words
        assert "confirmed=true" not in words
        router.peers[0]["disabled"] = "true"
    else:
        assert "confirmed=true" in words
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"


#: A peer FreeSDN does not come in through over IPv6.
NOT_ITS_PEER_OVER_IPV6: dict[str, Callable[[Router], None]] = {
    "one for IPv4 only": _over_ipv6(),
    "one for IPv4 only, no session of its own": _over_ipv6(session=""),
    "one for another network": _over_ipv6("2001:db8:6::/64"),
    "one beside the peer that has its address": _both(
        _over_ipv6("::/0"), _another_peer(f"{SIX}/128")
    ),
}


@ENDS
@pytest.mark.parametrize("name", NOT_ITS_PEER_OVER_IPV6)
async def test_a_peer_it_does_not_come_through_over_ipv6_is_ended(
    db_session: Any, controller: Any, router: Router, name: str, operation: str, payload: Any
) -> None:
    """E258: the other peers of a router FreeSDN connects to over IPv6 are as before."""
    NOT_ITS_PEER_OVER_IPV6[name](router)
    change = await _stage(db_session, controller, PEER, operation, payload, "*1")
    applied = await _apply(db_session, change, confirmed=operation == "delete")
    assert applied.status == "applied"


@pytest.mark.parametrize(
    ("feature", "target", "payload"),
    [
        (PEER, "*1", {"allowed-address": "10.8.0.2/32"}),
        (PEER, "*1", {"endpoint-address": "203.0.113.11"}),
        (TUNNEL, "*7", {"listen-port": "13299"}),
    ],
)
@pytest.mark.parametrize(("network", "asks"), [("2001:db8:5::/64", True), ("fd00::/8", False)])
async def test_an_edit_of_the_peer_it_may_come_through_over_ipv6_asks(
    db_session: Any,
    controller: Any,
    router: Router,
    feature: str,
    target: str,
    payload: Any,
    network: str,
    asks: bool,
) -> None:
    """E529: its network taken from the peer, or another port, cuts FreeSDN off as well."""
    _over_ipv6(network)(router)
    change = await _stage(db_session, controller, feature, "update", payload, target)
    if asks:
        words = await _refused(db_session, change)
        assert "could not tell which way its own connection reaches this router" in words, words
        assert "confirmed=true" in words and router.writes == []
    assert (await _apply(db_session, change, confirmed=asks)).status == "applied"


# ── The interface FreeSDN comes in by ────────────────────────────────

End = tuple[str, str, str, dict[str, Any], Callable[[Router], None], str]
OFF = {"enabled": False}

#: The address FreeSDN connects to is on ether1, or on the bridge for the PPPoE client.
ITS_WAY_IN: dict[str, End] = {
    "its tunnel switched off": (SWITCH, "create", "*7", OFF, _behind_a_tunnel, "through wg0: dis"),
    "its tunnel switched off, by name": (
        SWITCH,
        "create",
        "wg0",
        {"enabled": "false"},
        _behind_a_tunnel,
        "through wg0: dis",
    ),
    "its tunnel switched off in its form": (
        TUNNEL,
        "update",
        "*7",
        {"disabled": "true"},
        _behind_a_tunnel,
        "through wg0: dis",
    ),
    "its tunnel deleted": (TUNNEL, "delete", "*7", {}, _behind_a_tunnel, "through wg0: deleting"),
    "its tunnel deleted, a default route in reserve": (
        TUNNEL,
        "delete",
        "*7",
        {},
        _a_default_through_the_tunnel(active="false"),
        "through wg0: deleting",
    ),
    "its VLAN deleted": (VLAN, "delete", "*A", {}, _behind_a_vlan, "through mgmt: deleting"),
    "its VLAN switched off": (
        VLAN,
        "update",
        "*A",
        {"disabled": True},
        _behind_a_vlan,
        "through mgmt: disabling",
    ),
    "its VLAN with another ID": (
        VLAN,
        "update",
        "*A",
        {"name": "mgmt", "vlan-id": 98, "interface": "bridge"},
        _behind_a_vlan,
        "through mgmt: changing its VLAN ID or parent",
    ),
    "the bridge under its VLAN deleted": (
        BRIDGE,
        "delete",
        "*B1",
        {},
        _behind_a_vlan,
        "through bridge: deleting",
    ),
    "the bridge under its VLAN switched off": (
        BRIDGE,
        "update",
        "*B1",
        {"disabled": "yes"},
        _behind_a_vlan,
        "through bridge: disabling",
    ),
    "the port under its VLAN": (SWITCH, "create", "*3", OFF, _behind_a_port, "through ether3: dis"),
    "the VLAN under its PPPoE client deleted": (
        VLAN,
        "delete",
        "*A",
        {},
        _through_pppoe_on_a_vlan,
        "through mgmt: deleting",
    ),
    "the port under its PPPoE client": (
        SWITCH,
        "create",
        "*2",
        OFF,
        _through_pppoe,
        "through ether2: dis",
    ),
    "the bond it comes in by": (SWITCH, "create", "*C", OFF, _behind_a_bond, "through bond1: dis"),
    "its PPPoE client deleted": (
        PPPOE,
        "delete",
        "*9",
        {},
        _through_pppoe,
        "through pppoe-out1: deleting",
    ),
    "its PPPoE client switched off": (
        PPPOE,
        "update",
        "*9",
        {"disabled": "true"},
        _through_pppoe,
        "through pppoe-out1: disabling",
    ),
}


@pytest.mark.parametrize("name", ITS_WAY_IN)
async def test_the_interface_freesdn_comes_in_by_is_not_ended(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E258: the guard went by the interface that holds the address FreeSDN connects to.
    Another one carried its connection, such as the tunnel, and was switched off or
    deleted; no confirmation makes that work, so none is asked for."""
    feature, operation, target, payload, setup, said = ITS_WAY_IN[name]
    setup(router)
    change = await _stage(db_session, controller, feature, operation, payload, target)
    unconfirmed = await _refused(db_session, change)
    words = await _refused(db_session, change, confirmed=True)
    assert router.writes == []
    assert f"FreeSDN at {FREESDN} reaches this router {said}" in words, words
    assert "would cut FreeSDN off from the router" in words
    assert "confirmed=true" not in words
    assert "confirmed=true" in unconfirmed if operation == "delete" else unconfirmed == words


#: One it may come in by, and what is asked.
MAY_BE_ITS_WAY_IN: dict[str, End] = {
    "a tunnel, with a routing rule for its addresses": (
        SWITCH,
        "create",
        "*7",
        OFF,
        _both(_behind_a_tunnel, _policy_routing),
        "may come in by wg0",
    ),
    "a PPPoE client, with two uplinks": (
        PPPOE,
        "update",
        "*9",
        {"disabled": "true"},
        _both(_through_pppoe, _two_uplinks),
        "more than one default route in use",
    ),
    "a port of the bridge it comes in by": (
        SWITCH,
        "create",
        "*3",
        OFF,
        _behind_the_bridge,
        "by bridge, and ether3 is one of the ports it may come in by",
    ),
    "a port of the bridge under its VLAN": (
        SWITCH,
        "create",
        "ether3",
        OFF,
        _behind_a_vlan,
        "by bridge, and ether3 is one of the ports",
    ),
    "a port of the bond it comes in by": (
        SWITCH,
        "create",
        "*2",
        OFF,
        _behind_a_bond,
        "by bond1, and ether2 is one of the ports it may come in by",
    ),
    "a port of a bond that is one of its bridge": (
        SWITCH,
        "create",
        "*5",
        OFF,
        _behind_a_bridge_on_a_bond,
        "by bridge, and ether5 is one of the ports it may come in by",
    ),
    "a port of what the router does not say": (
        SWITCH,
        "create",
        "*2",
        OFF,
        _both(_behind_the_bridge, lambda router: router.interfaces[1].update(slave="true")),
        "through bridge, and it could not tell whether ether2 carries that",
    ),
    "a port that may carry a tunnel in its bridge": (
        SWITCH,
        "create",
        "*2",
        OFF,
        _both(_behind_the_bridge, _with_a_port("eoip")),
        "through bridge, which link1 is a part of, and it could not tell whether ether2 carries",
    ),
    "a port that may carry a tunnel in the bridge under its VLAN": (
        SWITCH,
        "create",
        "*2",
        OFF,
        _both(_behind_a_vlan, _with_a_port("vxlan")),
        "through bridge, which link1 is a part of",
    ),
    "a port that may carry a tunnel in its bond": (
        SWITCH,
        "create",
        "*2",
        OFF,
        _behind_a_bond_of_tunnels,
        "through bond1, which link1 is a part of",
    ),
    "the tunnel in its bridge": (
        SWITCH,
        "create",
        "*D",
        OFF,
        _both(_behind_the_bridge, _with_a_port("eoip")),
        "by bridge, and link1 is one of the ports it may come in by",
    ),
    "a port that may carry its tunnel": (
        SWITCH,
        "create",
        "*2",
        OFF,
        _behind_a_tunnel,
        "through wg0, and it could not tell whether ether2 carries that",
    ),
    "any interface, over IPv6": (
        SWITCH,
        "create",
        "*2",
        OFF,
        _at("2001:db8::1"),
        "could not tell whether its own connection comes in by ether2",
    ),
}


@pytest.mark.parametrize("name", MAY_BE_ITS_WAY_IN)
async def test_an_interface_it_may_come_in_by_is_asked_about(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E258: it was switched off without a word. Confirmed, it is switched off."""
    feature, operation, target, payload, setup, said = MAY_BE_ITS_WAY_IN[name]
    setup(router)
    change = await _stage(db_session, controller, feature, operation, payload, target)
    words = await _refused(db_session, change)
    assert router.writes == []
    assert said in words, words
    assert "confirmed=true" in words
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"
    assert len(router.writes) == 1


@pytest.mark.parametrize(
    ("feature", "operation", "target", "payload", "host", "said"),
    [
        (SWITCH, "create", "*1", OFF, MGMT, "through ether1: disabling it would cut"),
        (BRIDGE, "delete", "*B1", {}, "10.0.0.1", "through bridge: deleting it would cut"),
    ],
)
async def test_an_interface_the_apply_refuses_is_not_asked_about_first(
    db_session: Any,
    controller: Any,
    router: Router,
    feature: str,
    operation: str,
    target: str,
    payload: Any,
    host: str,
    said: str,
) -> None:
    """E258: it has the address FreeSDN connects to. Behind the tunnel it may also carry
    that; the answer to a question about switching it off would be a refusal, and so no
    way to a delete either."""
    _both(_behind_a_tunnel, _at(host))(router)
    change = await _stage(db_session, controller, feature, operation, payload, target)
    words = await _refused(db_session, change, confirmed=operation == "delete")
    assert said in words, words
    assert "confirmed=true" not in words and "off first" not in words
    assert router.writes == []


async def test_a_port_is_asked_about_when_the_bonds_are_not_read(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E258: ether2 is a port of something, and of what was not to be read."""
    _behind_a_bond(router)

    async def refused() -> list[dict[str, Any]]:
        raise RuntimeError("busy")

    router.get_bonding_interfaces = refused  # type: ignore[method-assign]
    change = await _stage(db_session, controller, SWITCH, "create", OFF, "*2")
    assert "could not read the bonds" in await _refused(db_session, change)
    assert router.writes == []


@pytest.mark.parametrize(
    ("feature", "target", "table", "setup"),
    [
        (PEER, "*1", "peers", _both(_behind_a_tunnel, _policy_routing)),
        (TUNNEL, "*7", "tunnels", _both(_behind_a_tunnel, _policy_routing)),
        (VLAN, "*A", "vlans", _both(_behind_a_vlan, _policy_routing)),
        (BRIDGE, "*B1", "bridges", _both(_behind_a_vlan, _policy_routing)),
        (PPPOE, "*9", "pppoe", _both(_through_pppoe, _two_uplinks)),
    ],
)
async def test_what_it_may_come_in_by_is_deleted_once_it_is_off(
    db_session: Any,
    controller: Any,
    router: Router,
    feature: str,
    target: str,
    table: str,
    setup: Callable[[Router], None],
) -> None:
    """E258: the refusal to delete it named no way that works, and for a peer there was
    none: switching it off was refused as well. It says what to switch off."""
    setup(router)
    delete = await _stage(db_session, controller, feature, "delete", {}, target)
    assert _off_first(CALLED[feature]) in await _refused(db_session, delete, confirmed=True)
    off = await _stage(db_session, controller, feature, "update", {"disabled": "true"}, target)
    assert "confirmed=true" in await _refused(db_session, off)
    assert router.writes == []
    assert (await _apply(db_session, off, confirmed=True)).status == "applied"
    row = next(row for row in getattr(router, table) if row[".id"] == target)
    row["disabled"] = "true"
    assert (await _apply(db_session, delete, confirmed=True)).status == "applied"
    assert len(router.writes) == 2


async def test_a_peer_that_is_off_is_deleted_whatever_was_not_read(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E258: it carries nothing, so where FreeSDN comes from does not matter."""

    async def refused() -> list[dict[str, Any]]:
        raise RuntimeError("busy")

    _behind_a_tunnel(router)
    router.get_active_sessions = refused  # type: ignore[method-assign]
    router.peers[0]["disabled"] = "true"
    change = await _stage(db_session, controller, PEER, "delete", {}, "*1")
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"


@pytest.mark.parametrize(
    ("feature", "target", "setup", "why"),
    [
        (TUNNEL, "*7", _both(_behind_a_tunnel, _policy_routing), "the routing rule *1"),
        (VLAN, "*A", _both(_behind_a_vlan, _policy_routing), "the routing rule *1"),
        (BRIDGE, "*B1", _both(_behind_a_vlan, _policy_routing), "the routing rule *1"),
        (PPPOE, "*9", _both(_through_pppoe, _two_uplinks), "more than one default route"),
        (VLAN, "*A", _both(_through_pppoe_on_a_vlan, _two_uplinks), "may come in by mgmt"),
        (VLAN, "*A", _behind_a_tunnel, "through wg0, and it could not tell whether mgmt carries"),
        (VLAN, "*A", _at("2001:db8::1"), "could not tell whether its own connection comes in by"),
        (
            VLAN,
            "*A",
            _both(_behind_the_bridge, _with_a_port("eoip")),
            "through bridge, which link1 is a part of, and it could not tell whether mgmt",
        ),
        (
            TUNNEL,
            "*7",
            _both(_table("isp2", ("0.0.0.0/0", "wg0")), _gives_the_mark()),
            "the routing table isp2",
        ),
    ],
)
async def test_an_interface_it_may_come_in_by_is_not_deleted(
    db_session: Any,
    controller: Any,
    router: Router,
    feature: str,
    target: str,
    setup: Callable[[Router], None],
    why: str,
) -> None:
    """E258: the pages confirm every delete, so a question would be seen by nobody. Refused
    as the peer in the same doubt is."""
    setup(router)
    change = await _stage(db_session, controller, feature, "delete", {}, target)
    words = await _refused(db_session, change, confirmed=True)
    assert router.writes == []
    assert why in words, words
    assert f"Nothing was changed; {_off_first(CALLED[feature])}" in words
    assert "confirmed=true" not in words and "try again" not in words


@pytest.mark.parametrize(
    "menu", ["get_active_sessions", "get_routes", "get_wireguard_interfaces", "get_bridge_ports"]
)
async def test_an_interface_is_not_deleted_on_what_was_not_read(
    db_session: Any, controller: Any, router: Router, menu: str
) -> None:
    """E258: the way in is not known now, and may be with the next try. The tunnel has a
    route, for the laptop on it."""
    _behind_a_tunnel(router)
    router.routes[-1]["dst-address"] = "10.8.0.0/24"

    async def refused() -> list[dict[str, Any]]:
        raise RuntimeError("busy")

    setattr(router, menu, refused)
    change = await _stage(db_session, controller, TUNNEL, "delete", {}, "*7")
    words = await _refused(db_session, change, confirmed=True)
    assert "cannot tell" in words or "could not tell" in words, words
    name = "the WireGuard interface *7" if "interfaces" in menu else CALLED[TUNNEL]
    assert f"try again, or {_off_first(name)}" in words and "confirmed=true" not in words
    assert router.writes == []
    delattr(router, menu)
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"


async def test_a_switch_off_waits_for_what_was_not_read(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E258: asked about. E757: the operator's answer made it while the routes were not read,
    and those tell whether FreeSDN surely comes in by it; it is made once they are."""

    async def refused() -> list[dict[str, Any]]:
        raise RuntimeError("busy")

    router.get_routes = refused  # type: ignore[method-assign]
    change = await _stage(db_session, controller, SWITCH, "create", OFF, "*7")
    assert "could not read the routes" in await _refused(db_session, change)
    assert "try again" in await _refused(db_session, change, confirmed=True)
    assert router.writes == []
    del router.get_routes  # type: ignore[method-assign]
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"


#: What FreeSDN does not come in by; the deletes are confirmed, as the pages do.
NOT_ITS_WAY_IN: dict[str, tuple[str, str, str, dict[str, Any], Callable[[Router], None]]] = {
    "another port": (SWITCH, "create", "*2", OFF, _nothing),
    "a tunnel it does not use": (SWITCH, "create", "*7", OFF, _nothing),
    "its tunnel switched on": (SWITCH, "create", "*7", {"enabled": True}, _behind_a_tunnel),
    "a port of another bridge": (SWITCH, "create", "*4", OFF, _behind_the_bridge),
    "a port with no link, behind a tunnel": (
        SWITCH,
        "create",
        "*2",
        OFF,
        _both(_behind_a_tunnel, lambda router: router.interfaces[1].update(running="false")),
    ),
    "its VLAN's form as it is": (
        VLAN,
        "update",
        "*A",
        {"name": "mgmt", "vlan-id": 99, "interface": "bridge", "comment": "FreeSDN"},
        _behind_a_vlan,
    ),
    "a tunnel it does not use, deleted": (TUNNEL, "delete", "*7", {}, _nothing),
    "a port, with a tunnel in another bridge": (
        SWITCH,
        "create",
        "*2",
        OFF,
        _both(_behind_the_bridge, _with_a_port("eoip", "guests")),
    ),
    "a port, with a tunnel that is off in its bridge": (
        SWITCH,
        "create",
        "*2",
        OFF,
        _both(_behind_the_bridge, _with_a_port("eoip", disabled="true")),
    ),
    "a port, with a container in its bridge": (
        SWITCH,
        "create",
        "*2",
        OFF,
        _both(_behind_the_bridge, _with_a_port("veth")),
    ),
    "a VLAN with no link, behind a tunnel": (
        VLAN,
        "delete",
        "*A",
        {},
        _both(_behind_a_tunnel, lambda router: router.vlans[0].update(running="false")),
    ),
    "a VLAN that is off, behind a tunnel": (
        VLAN,
        "delete",
        "*A",
        {},
        _both(_behind_a_tunnel, lambda router: router.vlans[0].update(disabled="true")),
    ),
    "a port of a bond it does not use": (
        SWITCH,
        "create",
        "*5",
        OFF,
        _both(_bond, _behind_the_bridge),
    ),
    "a tunnel in a table that only a later routing rule names": (
        TUNNEL,
        "delete",
        "*7",
        {},
        _both(
            _two_uplinks, _at("10.0.0.1"), _table("isp2", ("0.0.0.0/0", "wg0")), _settled_first()
        ),
    ),
    "another bridge": (BRIDGE, "delete", "*B2", {}, _behind_a_vlan),
    "a tunnel for others, with policy routing": (TUNNEL, "delete", "*8", {}, _a_tunnel_for_others),
    "a tunnel in a table nothing sends its answers to": (
        TUNNEL,
        "delete",
        "*7",
        {},
        _both(_two_uplinks, _at("10.0.0.1"), _table("isp2", ("0.0.0.0/0", "wg0"))),
    ),
    "its tunnel, which is off already": (
        TUNNEL,
        "delete",
        "*7",
        {},
        _both(_policy_routing, lambda router: router.tunnels[0].update(disabled="true")),
    ),
}


@pytest.mark.parametrize("name", NOT_ITS_WAY_IN)
async def test_an_interface_it_does_not_come_in_by_is_ended(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E258: a question on every switch-off would be one nobody reads."""
    feature, operation, target, payload, setup = NOT_ITS_WAY_IN[name]
    setup(router)
    change = await _stage(db_session, controller, feature, operation, payload, target)
    applied = await _apply(db_session, change, confirmed=operation == "delete")
    assert applied.status == "applied"
    assert len(router.writes) == 1


def _an_accept_in_the_nat_table(router: Router) -> None:
    """The API's port is redirected for all but FreeSDN."""
    router.nat = [
        {".id": "*1", "chain": "dstnat", "action": "accept", "src-address-list": "mgmt"},
        {
            ".id": "*2",
            "chain": "dstnat",
            "action": "redirect",
            "protocol": "tcp",
            "dst-port": "443",
            "to-ports": "8443",
        },
    ]


def _by_id_a(router: Router) -> None:
    router.filter[4][".id"] = "*A"


def _another_accept(**rule: str) -> Callable[[Router], None]:
    """A second rule above the one that drops everything not from the LAN."""
    return lambda router: router.filter.insert(
        5, {".id": "*9", "chain": "input", "action": "accept", **rule}
    )


def _a_default_in_reserve(router: Router) -> None:
    router.routes.append(
        {
            ".id": "*5",
            "dst-address": "0.0.0.0/0",
            "gateway": "203.0.113.254",
            "distance": "2",
            "active": "false",
        }
    )


def _by_a_name(*others: dict[str, Any]) -> Callable[[Router], None]:
    """FreeSDN's address is on the list by a DNS name. The router lists it itself, with the
    name for its comment, and takes that row away with the name's."""

    def listed(router: Router) -> None:
        router.lists = [
            {".id": "*1", "list": "mgmt", "address": "office.example", "dynamic": "false"},
            {
                ".id": "*8",
                "list": "mgmt",
                "address": FREESDN,
                "dynamic": "true",
                "comment": "office.example",
            },
            *others,
        ]

    return listed


def _for_an_hour(router: Router) -> None:
    """E693: somebody listed FreeSDN's address with a timeout and wrote the name of another
    entry for its comment. The router calls such a row dynamic too, and it stays when the
    name goes."""
    _by_a_name()(router)
    router.lists[1]["timeout"] = "59m30s"


def _by_two_names(router: Router) -> None:
    """FreeSDN's address is on the list by two names. The router lists it once, as the lab
    CHR does (RouterOS 7.25.3), and takes that row away when the first of them is deleted:
    it does not come back for the other."""
    router.signed_in = ("192.0.2.50",)
    router.lists = [
        {".id": "*1", "list": "mgmt", "address": "fsdn-probe-a.lab", "dynamic": "false"},
        {".id": "*2", "list": "mgmt", "address": "fsdn-probe-b.lab", "dynamic": "false"},
        {
            ".id": "*D",
            "address": "192.0.2.50",
            "dynamic": "true",
            "comment": "fsdn-probe-a.lab,fsdn-probe-b.lab",
            "list": "mgmt",
        },
    ]


def _a_blackhole(router: Router) -> None:
    router.routes.append(
        {
            ".id": "*5",
            "dst-address": "198.0.0.0/8",
            "blackhole": "",
            "distance": "250",
            "active": "false",
        }
    )


def _translated(*others: dict[str, Any], **rule: str) -> Callable[[Router], None]:
    """FreeSDN connects to port 8443, where a rule sends it on to the one the router
    answers at."""

    def translate(router: Router) -> None:
        router.port = 8443
        to = {"chain": "dstnat", "protocol": "tcp", "dst-port": "8443", "to-ports": "443"}
        router.nat += [{".id": "*2", **to, **rule}, *others]

    return translate


_REDIRECTED = _translated(action="redirect")


def _served_at_that_port(router: Router) -> None:
    _REDIRECTED(router)
    router.services[1]["disabled"] = "false"


Delete = tuple[str, str, Callable[[Router], None], str]

#: What FreeSDN surely does not reach the router without, and what is said.
LET_IN_BY: dict[str, Delete] = {
    "the rule that lets it in": (
        RULE,
        "*4",
        _nothing,
        "the filter rule *5 (chain input, action drop, in-interface-list !LAN) would stop it once "
        "*4 (chain input, action accept, src-address-list mgmt) is gone",
    ),
    "the rule that lets it in, in lower case": (RULE, "*a", _by_id_a, "once *A (chain input"),
    "the entry of the list that rule is for": (
        LIST,
        "*1",
        _nothing,
        "once the entry 198.51.100.0/24 of the address list mgmt is gone",
    ),
    "what keeps the API's port from a redirect": (
        NAT,
        "*1",
        _an_accept_in_the_nat_table,
        "the NAT rule *2",
    ),
    "the entry of the list that is for": (LIST, "*1", _an_accept_in_the_nat_table, "is gone"),
    "the only route to it": (
        ROUTE,
        "*1",
        _nothing,
        "by the route to 0.0.0.0/0 by 192.0.2.254, and has no other one for it",
    ),
    "the only route to it beside one that drops": (
        ROUTE,
        "*1",
        _a_blackhole,
        "by the route to 0.0.0.0/0 by 192.0.2.254, and has no other one for it",
    ),
    "the name its address is on the list by": (
        LIST,
        "*1",
        _by_a_name(),
        "once the entry office.example of the address list mgmt is gone",
    ),
    "one of the two names its address is on the list by": (
        LIST,
        "*1",
        _by_two_names,
        "once the entry fsdn-probe-a.lab of the address list mgmt is gone (the router lists "
        "192.0.2.50 once for fsdn-probe-a.lab and fsdn-probe-b.lab, and takes it off the list "
        "for all of them)",
    ),
    "the other of the two": (
        LIST,
        "*2",
        _by_two_names,
        "192.0.2.50 once for fsdn-probe-b.lab and fsdn-probe-a.lab",
    ),
    "the name its address is on the list by, with another name left": (
        LIST,
        "*1",
        _by_a_name({".id": "*9", "list": "mgmt", "address": "vpn.example"}),
        "once the entry office.example of the address list mgmt is gone",
    ),
    "the redirect of its port": (
        NAT,
        "*2",
        _REDIRECTED,
        "port 8443, and nothing on the router answers at that port once *2 (chain dstnat, "
        "action redirect",
    ),
    "the dst-nat of its port": (
        NAT,
        "*2",
        _translated(action="dst-nat", **{"to-addresses": MGMT}),
        "port 8443, and nothing on the router answers at that port once *2 (chain dstnat, "
        "action dst-nat",
    ),
}


@pytest.mark.parametrize("name", LET_IN_BY)
async def test_what_lets_freesdn_in_is_not_deleted(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E529: only the end of a peer or an interface was looked at once confirmed, and the
    page confirms every delete: the rule, the list entry or the route FreeSDN comes in by
    was deleted with no word about it. No confirmation makes that work."""
    feature, target, setup, said = LET_IN_BY[name]
    setup(router)
    change = await _stage(db_session, controller, feature, "delete", {}, target)
    words = await _refused(db_session, change, confirmed=True)
    assert said in words, words
    assert "would cut FreeSDN off from the router" in words
    assert "make this change on the router itself" in words and "confirmed=true" not in words
    # What helps from here. Only a filter rule has a switch on the page.
    same = "; first add another rule that does the same, above any that stops FreeSDN; or "
    first = {
        LIST: "; first let FreeSDN's address in by another entry or rule; or make",
        ROUTE: "; first add another route to FreeSDN; or make",
        NAT: same + "make",
        RULE: same + "switch this one off and delete it if FreeSDN still reaches the router then",
    }
    assert first[feature] in words, words
    assert router.writes == []


#: The entry for the VLAN FreeSDN comes in by, and those the router makes itself: one for
#: the PVID of each port, and one for a VLAN interface on the bridge (RouterOS 7.16).
ENTRY = {".id": "*1", "bridge": "bridge", "vlan-ids": "99", "tagged": "bridge,ether3"}
ITS_OWN = [
    {
        ".id": "*2",
        "bridge": "bridge",
        "vlan-ids": "1",
        "dynamic": "true",
        "current-untagged": "bridge,ether3",
    },
    {
        ".id": "*3",
        "bridge": "bridge",
        "vlan-ids": "99",
        "dynamic": "true",
        "tagged": "bridge",
        "current-tagged": "bridge",
    },
]


def _by_a_vlan_entry(*others: dict[str, Any], **entry: str) -> Callable[[Router], None]:
    def setup(router: Router) -> None:
        _filters(_behind_a_vlan)(router)
        router.bridge_vlans = [{**ENTRY, **entry}, *ITS_OWN, *others]

    return setup


@pytest.mark.parametrize("ids", ["99", "20,90-100"])
async def test_the_vlan_entry_freesdn_comes_in_by_is_not_deleted(
    db_session: Any, controller: Any, router: Router, ids: str
) -> None:
    """E687: on a bridge that filters, the entry of the VLAN FreeSDN comes in by went with
    the confirmation every delete asks for and no word about it."""
    _by_a_vlan_entry(**{"vlan-ids": ids})(router)
    change = await _stage(db_session, controller, BRIDGE_VLAN, "delete", {}, "*1")
    words = await _refused(db_session, change, confirmed=True)
    assert (
        f"FreeSDN at {FREESDN} reaches this router by the bridge bridge, VLAN 99, and this "
        f"entry (VLAN {ids}) is what lets that VLAN in there: deleting it would cut FreeSDN "
        "off from the router"
    ) in words, words
    assert router.writes == []


def _without_filtering(router: Router) -> None:
    router.bridges[0]["vlan-filtering"] = "false"


def _a_port_of_that_vlan(router: Router) -> None:
    router.ports[0]["pvid"] = "99"


#: The entries of a bridge's VLAN table that FreeSDN does not surely need.
OTHER_ENTRIES: dict[str, Callable[[Router], None]] = {
    "for another VLAN": _by_a_vlan_entry(**{"vlan-ids": "20,30-40"}),
    "of another bridge": _by_a_vlan_entry(bridge="guests"),
    "that is off": _by_a_vlan_entry(disabled="true"),
    "of a bridge that does not filter": _both(_by_a_vlan_entry(), _without_filtering),
    "beside another for that VLAN": _by_a_vlan_entry(
        {".id": "*4", "bridge": "bridge", "vlan-ids": "99", "tagged": "bridge,ether5"}
    ),
    "with a port that has that VLAN for its PVID": _both(_by_a_vlan_entry(), _a_port_of_that_vlan),
    "when it is not known where FreeSDN comes from": _both(_by_a_vlan_entry(), _may_not_read),
    "for the bridge's own VLAN, which it comes in by": _both(
        _filters(_behind_the_bridge),
        lambda router: router.bridge_vlans.append({**ENTRY, "vlan-ids": "1"}),
    ),
}


@pytest.mark.parametrize("name", OTHER_ENTRIES)
async def test_any_other_vlan_entry_is_still_deleted(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E687: only a sure end is refused, as for a rule or a route."""
    OTHER_ENTRIES[name](router)
    change = await _stage(db_session, controller, BRIDGE_VLAN, "delete", {}, "*1")
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"
    assert router.writes == [("delete_bridge_vlan", ("*1",))]


async def _no_answer(*_args: Any, **_kw: Any) -> Any:
    """What the real client raises for a read without an answer."""
    raise AdapterTimeoutError("no answer") from httpx.ReadTimeout("")


#: The end of what FreeSDN comes in by, staged.
ENDS: dict[str, tuple[str, str, str, dict[str, Any], Callable[[Router], None]]] = {
    "a peer switched off": (PEER, "update", "*1", {"disabled": "true"}, _behind_a_tunnel),
    "its interface switched off": (SWITCH, "create", "*7", {"enabled": False}, _behind_a_tunnel),
    "a VLAN taken elsewhere": (VLAN, "update", "*A", {"vlan-id": "98"}, _behind_a_vlan),
    "a bridge's VLAN entry deleted": (BRIDGE_VLAN, "delete", "*1", {}, _by_a_vlan_entry()),
}


@pytest.mark.parametrize("name", ENDS)
async def test_a_confirmed_end_is_refused_while_a_read_fails(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E757: a sure end is refused, confirmed or not. Staged, it went through once that was
    confirmed while the router did not answer what tells that it is one."""
    feature, operation, target, payload, setup = ENDS[name]
    setup(router)
    router.get_active_sessions = _no_answer  # type: ignore[method-assign]
    change = await _stage(db_session, controller, feature, operation, payload, target)
    words = await _refused(db_session, change, confirmed=True)
    assert router.writes == []
    assert (
        "FreeSDN could not read the open sessions, so it cannot rule out that this surely cuts "
        "it off. Nothing was changed; try again, or make this change on the router itself"
    ) in words, words
    assert "confirmed=true" not in words


@pytest.mark.parametrize("name", ENDS)
async def test_a_confirmed_end_goes_on_when_no_other_try_would_tell(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E755: a table that is too large to take is so at the next try as well, and the change
    was refused every time. The question about it says why."""
    feature, operation, target, payload, setup = ENDS[name]
    setup(router)

    async def too_large() -> Any:
        raise ResponseTooLargeError("response body 67108865 bytes exceeds 67108864 cap")

    router.get_routes = too_large  # type: ignore[method-assign]
    change = await _stage(db_session, controller, feature, operation, payload, target)
    if operation != "delete":
        words = await _refused(db_session, change)
        assert "the routes (the router's answer is too large)" in words, words
        assert "confirmed=true" in words
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"


@pytest.mark.parametrize("name", [*ENDS, "another interface switched off"])
async def test_a_confirmed_end_goes_on_past_a_full_routing_table(
    db_session: Any,
    controller: Any,
    router: Router,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> None:
    """E784: a full routing table is not read within the time a read has, now or at any
    other try. That was told to try again, and the change was refused every time, also that
    of an interface FreeSDN does not use. The router says how many routes it has."""
    monkeypatch.setattr(reach, "READ_SECONDS", 0.3)
    another = (SWITCH, "create", "*2", {"enabled": False}, _nothing)
    feature, operation, target, payload, setup = ENDS.get(name, another)
    setup(router)

    async def slow() -> Any:
        await asyncio.sleep(1)
        return router.routes

    async def many(menu: str, *_where: str) -> int:
        return 950_000 if menu == "/ip/route" else 1

    router.get_routes = slow  # type: ignore[method-assign]
    router.count_rows = many  # type: ignore[method-assign]
    change = await _stage(db_session, controller, feature, operation, payload, target)
    if operation != "delete":
        words = await _refused(db_session, change)
        assert "the routes (more than 10000 rows)" in words, words
        assert "confirmed=true" in words
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"


@pytest.mark.parametrize("count", [3, "refused"])
async def test_a_slow_table_that_is_not_long_is_still_worth_another_try(
    db_session: Any,
    controller: Any,
    router: Router,
    monkeypatch: pytest.MonkeyPatch,
    count: int | str,
) -> None:
    """E784, E757: the router is only slow now, or does not count for FreeSDN."""
    monkeypatch.setattr(reach, "READ_SECONDS", 0.3)

    async def slow() -> Any:
        await asyncio.sleep(1)
        return router.routes

    async def counted(_menu: str, *_where: str) -> int:
        if count == "refused":
            raise MikroTikAPIError("no such command", error_code=400)
        return int(count)

    router.get_routes = slow  # type: ignore[method-assign]
    router.count_rows = counted  # type: ignore[method-assign]
    change = await _stage(db_session, controller, SWITCH, "create", {"enabled": False}, "*2")
    words = await _refused(db_session, change, confirmed=True)
    assert "FreeSDN could not read the routes, so it cannot rule out" in words, words
    assert "try again" in words and router.writes == []


@pytest.mark.parametrize("name", ["that is off", "of a bridge that does not filter"])
async def test_an_entry_that_decides_nothing_is_deleted_while_a_read_fails(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E757: what was not read could not make its delete a sure end."""
    OTHER_ENTRIES[name](router)
    router.get_active_sessions = _no_answer  # type: ignore[method-assign]
    change = await _stage(db_session, controller, BRIDGE_VLAN, "delete", {}, "*1")
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"


def _drops_nothing_yet(router: Router) -> None:
    """The rule that drops all is there and off; FreeSDN is let in by the one for the list."""
    router.filter = [rule for rule in router.filter if rule[".id"] != "*5"]
    router.filter.append({".id": "*9", "chain": "input", "action": "drop", "disabled": "true"})


#: What makes a rule that drops all: a new one, and one that is switched on.
DROPS_ALL: dict[str, tuple[str, dict[str, Any], str | None]] = {
    "added": (RULE, {"chain": "input", "action": "drop"}, None),
    "switched on": (TOGGLE, {"enabled": True}, "*9"),
}


@pytest.mark.parametrize("name", DROPS_ALL)
async def test_a_drop_counts_in_the_second_before_it_is_in_use(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E681: for about a second the router calls a rule invalid that was just added or
    switched on, and the check passed over it. Two changes applied one after the other, the
    drop and the accept rule above it off, cut FreeSDN off without a question."""
    _drops_nothing_yet(router)
    feature, payload, target = DROPS_ALL[name]
    drop = await _stage(db_session, controller, feature, "create", payload, target)
    off = await _stage(db_session, controller, TOGGLE, "create", {"enabled": False}, "*4")
    assert (await _apply(db_session, drop)).status == "applied"
    sent = list(router.writes)
    words = await _refused(db_session, off)
    assert "(chain input, action drop) would stop it" in words, words
    assert "confirmed=true" in words and "invalid" not in words
    assert router.writes == sent


@pytest.mark.parametrize(("feature", "target"), [(LIST, "*1"), (RULE, "*4")])
@pytest.mark.parametrize("name", DROPS_ALL)
async def test_what_lets_freesdn_in_is_not_deleted_right_after_a_drop(
    db_session: Any, controller: Any, router: Router, name: str, feature: str, target: str
) -> None:
    """E681: in that second the entry, or the rule, that lets FreeSDN in was deleted with
    ``confirmed=true``, though it surely does not reach the router without it."""
    _drops_nothing_yet(router)
    made, payload, which = DROPS_ALL[name]
    drop = await _stage(db_session, controller, made, "create", payload, which)
    delete = await _stage(db_session, controller, feature, "delete", {}, target)
    assert (await _apply(db_session, drop)).status == "applied"
    sent = list(router.writes)
    words = await _refused(db_session, delete, confirmed=True)
    assert "would cut FreeSDN off from the router" in words, words
    assert router.writes == sent


#: Rules the router calls invalid for good that would stop FreeSDN if they were in use.
STAYS_INVALID: dict[str, dict[str, Any]] = {
    "a drop": {"chain": "input", "action": "drop"},
    "a jump to a drop": {"chain": "input", "action": "jump", "jump-target": "guard"},
}


@pytest.mark.parametrize("name", STAYS_INVALID)
async def test_a_drop_that_stays_invalid_is_asked_about(
    db_session: Any,
    controller: Any,
    router: Router,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> None:
    """E681: whether it will be in use is not known. That is a question, and no reason to
    refuse a delete."""
    monkeypatch.setattr(reach, "SETTLE_SECONDS", 0.05, raising=False)
    _drops_nothing_yet(router)
    router.filter[-1] = {".id": "*9", "invalid": "true", **STAYS_INVALID[name]}
    off = await _stage(db_session, controller, TOGGLE, "create", {"enabled": False}, "*4")
    words = await _refused(db_session, off)
    assert "could stop it (the router calls it invalid now, which may pass)" in words, words
    assert "confirmed=true" in words and router.writes == []
    delete = await _stage(db_session, controller, RULE, "delete", {}, "*4")
    assert (await _apply(db_session, delete, confirmed=True)).status == "applied"


async def test_an_accept_that_stays_invalid_lets_nobody_in(
    db_session: Any, controller: Any, router: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E681: the rule that lets FreeSDN in is refused its delete beside it."""
    monkeypatch.setattr(reach, "SETTLE_SECONDS", 0.05, raising=False)
    _another_accept(**{"src-address": "198.51.100.0/24", "invalid": "true"})(router)
    change = await _stage(db_session, controller, RULE, "delete", {}, "*4")
    assert "would cut FreeSDN off" in await _refused(db_session, change, confirmed=True)
    assert router.writes == []


async def test_a_translation_that_stays_invalid_lets_nobody_in(
    db_session: Any, controller: Any, router: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E681: FreeSDN gets in by the redirect of its port. One beside it that is not in use
    does not take its place."""
    monkeypatch.setattr(reach, "SETTLE_SECONDS", 0.05, raising=False)
    _REDIRECTED(router)
    router.nat.insert(0, {**router.nat[-1], ".id": "*3", "invalid": "true"})
    change = await _stage(db_session, controller, NAT, "delete", {}, "*2")
    assert "nothing on the router answers" in await _refused(db_session, change, confirmed=True)
    assert router.writes == []


async def test_a_rule_that_is_invalid_for_good_is_waited_for_once(
    db_session: Any, controller: Any, router: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E681: "Apply all" checks each change by itself, and each would wait again. A new rule
    is still waited for."""
    monkeypatch.setattr(reach, "SETTLE_SECONDS", 0.05, raising=False)
    gone = {"chain": "input", "action": "drop", "in-interface": "*F0", "invalid": "true"}
    router.filter.insert(0, {".id": "*9", **gone, "packets": "0"})

    async def reads(enabled: bool) -> int:
        """How often a check reads the rules, for the switch of one that does not matter."""
        change = await _stage(db_session, controller, TOGGLE, "create", {"enabled": enabled}, "*3")
        looked = router.filter_reads
        await reach.ask_before_cutting_off(db_session, change, confirmed=False)
        return router.filter_reads - looked

    assert await reads(False) > 2
    router.filter[0]["packets"] = "7"
    assert [await reads(False) for _ in range(3)] == [1, 1, 1]
    await router.add_firewall_filter_rule({"chain": "forward", "action": "accept"})
    assert [await reads(False) for _ in range(2)] == [3, 1]
    monkeypatch.setattr(reach, "SETTLED_FOR", 0.0)
    assert await reads(False) > 2


async def test_a_router_that_stops_answering_meanwhile_is_asked_about(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E681: the rules of the first read say nothing when the next one fails."""
    _drops_nothing_yet(router)
    await router.enable_firewall_filter_rule("*9")
    read, answers = router.get_firewall_filter_rules, [True, False]

    async def once() -> list[dict[str, Any]]:
        if not answers.pop(0):
            raise RuntimeError("busy")
        return await read()

    router.get_firewall_filter_rules = once  # type: ignore[method-assign]
    off = await _stage(db_session, controller, TOGGLE, "create", {"enabled": False}, "*4")
    assert "could not read the filter rules" in await _refused(db_session, off)


async def test_a_long_list_beside_the_entrys_own_is_not_read(
    db_session: Any, controller: Any, router: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E529: an entry was looked for in all address lists at once. With a block list of
    thousands beside the small one that lets FreeSDN in that was too much to look through,
    and the entry was deleted with no word about it."""
    monkeypatch.setattr(reach, "MOST_ROWS", 10)
    router.lists += [
        {".id": f"*F{n}", "list": "blocked", "address": f"203.0.113.{n}"} for n in range(20)
    ]
    change = await _stage(db_session, controller, LIST, "delete", {}, "*1")
    words = await _refused(db_session, change, confirmed=True)
    assert "once the entry 198.51.100.0/24 of the address list mgmt is gone" in words
    assert router.lists_read == ["mgmt"]
    assert router.writes == []


async def test_switching_off_the_redirect_of_its_port_asks(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E529: as its delete, only that this may be confirmed."""
    _REDIRECTED(router)
    change = await _stage(db_session, controller, NAT, "update", {**EDIT, "disabled": "true"}, "*2")
    words = await _refused(db_session, change)
    assert "nothing on the router answers at that port after this change" in words
    assert "confirmed=true" in words and router.writes == []
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"


#: Another host FreeSDN's login is used from: another FreeSDN, say.
OTHER = "203.0.113.9"


def _another_signed_in(router: Router) -> None:
    """The other one is let in by a rule of its own."""
    router.signed_in = (FREESDN, OTHER)
    _another_accept(**{"src-address": OTHER})(router)


def _another_by_the_bridge(router: Router) -> None:
    router.signed_in = (FREESDN, OTHER)
    router.routes.append(
        {
            ".id": "*6",
            "dst-address": f"{OTHER}/32",
            "gateway": "10.0.0.2",
            "immediate-gw": "10.0.0.2%bridge",
            "distance": "1",
            "active": "true",
        }
    )


def _both_let_in_by_one_rule(router: Router) -> None:
    router.signed_in = (FREESDN, OTHER)
    router.lists.append({".id": "*7", "list": "mgmt", "address": OTHER})


def _both_behind_a_vlan(router: Router) -> None:
    router.signed_in = (FREESDN, "198.51.100.9")
    _behind_a_vlan(router)


#: What ends the way of one session of FreeSDN's login: the change, this host's own address
#: when it is known (None: translated on the way), and what is answered: "" for nothing,
#: ``ask`` for the question, ``refuse``. A staged delete always has the usual question.
ONE_OF_TWO: dict[str, tuple[Any, Callable[[Router], None], str | None, str]] = {
    "the other's rule": ((RULE, "delete", {}, "*9"), _another_signed_in, FREESDN, "ask"),
    "its own rule": ((RULE, "delete", {}, "*4"), _another_signed_in, FREESDN, "refuse"),
    "a rule of either": ((RULE, "delete", {}, "*9"), _another_signed_in, None, "ask"),
    "the rule of both": ((RULE, "delete", {}, "*4"), _both_let_in_by_one_rule, None, "refuse"),
    "the other's rule, off": ((TOGGLE, "create", OFF, "*9"), _another_signed_in, FREESDN, ""),
    "a rule of either, off": ((TOGGLE, "create", OFF, "*9"), _another_signed_in, None, "ask"),
    "the other's bridge": ((SWITCH, "create", OFF, "*B1"), _another_by_the_bridge, FREESDN, ""),
    "its own bridge": ((SWITCH, "create", OFF, "*B1"), _another_by_the_bridge, OTHER, "refuse"),
    "a bridge of either": ((SWITCH, "create", OFF, "*B1"), _another_by_the_bridge, None, "ask"),
    "the VLAN of both": ((VLAN, "delete", {}, "*A"), _both_behind_a_vlan, None, "refuse"),
    "the way of all but the other": (
        (ROUTE, "delete", {}, "*1"),
        _another_by_the_bridge,
        None,
        "ask",
    ),
    "its own route": ((ROUTE, "delete", {}, "*1"), _another_by_the_bridge, FREESDN, "refuse"),
}


@pytest.mark.parametrize("name", ONE_OF_TWO)
async def test_another_session_of_the_same_login_is_not_freesdns_way(
    db_session: Any,
    controller: Any,
    router: Router,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> None:
    """E529, E258: the router sees FreeSDN's login come from two hosts. Whatever ended the
    way of either was refused, that of another FreeSDN too. This host's own address counts
    alone when it is one of them; when it is not, only the end of both is refused."""
    (feature, operation, payload, target), setup, own, answer = ONE_OF_TWO[name]
    setup(router)
    monkeypatch.setattr(vpn, "_local_source_toward", lambda _router: own or "172.18.0.5")
    change = await _stage(db_session, controller, feature, operation, payload, target)
    if answer == "refuse":
        words = await _refused(db_session, change, confirmed=True)
        assert "would cut FreeSDN off from the router" in words and router.writes == []
        return
    if answer == "ask":
        words = await _refused(db_session, change)
        assert "confirmed=true" in words and router.writes == []
        if feature == SWITCH:
            assert "could not tell which of the addresses its login comes from is its own" in words
    assert (await _apply(db_session, change, confirmed=answer == "ask")).status == "applied"
    assert len(router.writes) == 1


def _two_signed_in(router: Router) -> None:
    router.signed_in = (FREESDN, OTHER)


#: Deletes that end the way of one of the two and leave the other's.
ENDS_ONE_WAY: dict[str, tuple[str, str, Callable[[Router], None], str]] = {
    "a rule": (RULE, "*9", _another_signed_in, "would stop it once *9 (chain input"),
    "a NAT rule": (
        NAT,
        "*2",
        _both(_translated(action="redirect", **{"src-address": FREESDN}), _two_signed_in),
        "port 8443, and nothing on the router answers at that port once *2",
    ),
    "a list entry": (
        LIST,
        "*1",
        _both_let_in_by_one_rule,
        "once the entry 198.51.100.0/24 of the address list mgmt is gone",
    ),
    "a route": (
        ROUTE,
        "*1",
        _another_by_the_bridge,
        "by the route to 0.0.0.0/0 by 192.0.2.254, and has no other one for it",
    ),
    "a VLAN entry": (
        BRIDGE_VLAN,
        "*1",
        _both(_by_a_vlan_entry(), _two_signed_in),
        "this entry (VLAN 99) is what lets that VLAN in there",
    ),
}


@pytest.mark.parametrize("name", ENDS_ONE_WAY)
async def test_a_delete_that_ends_one_of_two_ways_says_so_first(
    db_session: Any,
    controller: Any,
    router: Router,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> None:
    """E1571: the question read as that about any other delete, since the router was only
    looked at once it was answered. The same answer lets it through."""
    feature, target, setup, said = ENDS_ONE_WAY[name]
    setup(router)
    monkeypatch.setattr(vpn, "_local_source_toward", lambda _router: "172.18.0.5")
    change = await _stage(db_session, controller, feature, "delete", {}, target)
    words = await _refused(db_session, change)
    assert "could cut FreeSDN off from this router" in words, words
    assert "could not tell which of the addresses its login comes from is its own" in words
    assert said in words and "confirmed=true" in words, words
    assert router.writes == []
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"
    assert len(router.writes) == 1


@pytest.mark.parametrize("name", ["the rule that lets it in", "the only route to it"])
async def test_a_sure_end_is_refused_before_anything_is_confirmed(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E1571: a question no answer helps with is not asked."""
    feature, target, setup, said = LET_IN_BY[name]
    setup(router)
    change = await _stage(db_session, controller, feature, "delete", {}, target)
    words = await _refused(db_session, change)
    assert said in words and "confirmed=true" not in words, words
    assert router.writes == []


@pytest.mark.parametrize(
    ("feature", "target"),
    [
        (RULE, "*3"),
        (RULE, "*77"),
        (NAT, "*77"),
        (LIST, "*77"),
        (ROUTE, "*3"),
        (ROUTE, "*77"),
        (BRIDGE_VLAN, "*77"),
    ],
)
async def test_every_delete_is_still_asked_about(
    db_session: Any, controller: Any, router: Router, feature: str, target: str
) -> None:
    """E1571: one the router's rows say nothing about, or which are gone, has the question
    it had, and waits for the answer."""
    change = await _stage(db_session, controller, feature, "delete", {}, target)
    words = await _refused(db_session, change)
    assert "confirmed=true" in words and "cut FreeSDN off" not in words, words
    assert router.writes == []


def _nobody_signed_in(router: Router) -> None:
    router.username = "another login"


#: Deletes FreeSDN may still reach the router after.
MAY_GO: dict[str, tuple[str, str, Callable[[Router], None]]] = {
    "a rule for something else": (RULE, "*3", _nothing),
    "a rule that is off": (RULE, "*0", _nothing),
    "the rule that lets it in, with another below": (
        RULE,
        "*4",
        _another_accept(**{"src-address": "198.51.100.0/24"}),
    ),
    "the rule that lets it in, with one below that may": (
        RULE,
        "*4",
        _another_accept(**{"src-mac-address": "00:00:5E:00:53:01"}),
    ),
    "the rule that lets it in, its address not known": (RULE, "*4", _nobody_signed_in),
    "an entry of another list": (LIST, "*2", _blocks_a_list),
    "an entry of its list, with another that has it": (
        LIST,
        "*1",
        lambda router: router.lists.append({".id": "*3", "list": "mgmt", "address": FREESDN}),
    ),
    "the rule that let it in, switched off before": (
        RULE,
        "*4",
        lambda router: router.filter[4].update(disabled="true"),
    ),
    "its address on the list, with a name left that may be it": (
        LIST,
        "*1",
        lambda router: router.lists.append({".id": "*9", "list": "mgmt", "address": "vpn.example"}),
    ),
    "a name of two, with its address on the list by hand": (
        LIST,
        "*1",
        _both(
            _by_two_names,
            lambda router: router.lists.append(
                {".id": "*3", "list": "mgmt", "address": "192.0.2.0/24"}
            ),
        ),
    ),
    "a name that is the comment of its address for an hour": (LIST, "*1", _for_an_hour),
    "a name for another address": (
        LIST,
        "*9",
        _by_a_name({".id": "*9", "list": "blocked", "address": "vpn.example"}),
    ),
    "the redirect of its port, with a service at it": (NAT, "*2", _served_at_that_port),
    "the redirect of its port, with one more below": (
        NAT,
        "*2",
        _translated(
            {".id": "*3", "chain": "dstnat", "action": "redirect", "to-ports": "443"},
            action="redirect",
        ),
    ),
    "a NAT rule for what goes out": (NAT, "*1", _nothing),
    "a route to another network": (ROUTE, "*3", _nothing),
    "the route to it, with one in reserve": (ROUTE, "*1", _a_default_in_reserve),
    "the route to it, with a routing rule for its addresses": (ROUTE, "*1", _policy_routing),
    "the route to it, its address not known": (ROUTE, "*1", _nobody_signed_in),
}


@pytest.mark.parametrize("name", MAY_GO)
async def test_another_rule_entry_or_route_is_still_deleted(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E529: only a sure end is refused; the rest is what the usual confirmation is for."""
    feature, target, setup = MAY_GO[name]
    setup(router)
    change = await _stage(db_session, controller, feature, "delete", {}, target)
    assert "confirmed=true" in await _refused(db_session, change)
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"
    [(sent, (row, *_))] = router.writes
    assert sent.startswith("delete_") and row == target


@pytest.mark.parametrize(
    ("menu", "feature", "target"),
    [
        ("get_routes", RULE, "*4"),
        ("get_routes", ROUTE, "*1"),
        ("get_interface_lists", RULE, "*4"),
        ("get_active_sessions", LIST, "*1"),
    ],
)
async def test_a_delete_is_left_to_its_confirmation_when_a_table_is_not_read(
    db_session: Any, controller: Any, router: Router, menu: str, feature: str, target: str
) -> None:
    """E529: what is not known for sure is no reason to refuse a rule's or a route's delete;
    unlike an interface it cannot be told to be switched off first."""

    async def refused() -> list[dict[str, Any]]:
        raise RuntimeError("busy")

    setattr(router, menu, refused)
    change = await _stage(db_session, controller, feature, "delete", {}, target)
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"


#: What asks as long as FreeSDN's way in is not known, and is refused once it is.
ONCE_KNOWN: dict[str, tuple[str, str, str, dict[str, Any], Callable[[Router], None]]] = {
    "its peer": (PEER, "update", "*1", {"disabled": "true"}, _behind_a_tunnel),
    "its tunnel": (TUNNEL, "update", "*7", {"disabled": "true"}, _behind_a_tunnel),
    "its tunnel, by its switch": (SWITCH, "create", "*7", OFF, _behind_a_tunnel),
    "its VLAN": (VLAN, "update", "*A", {"disabled": "true"}, _behind_a_vlan),
    "its VLAN's ID": (VLAN, "update", "*A", {"vlan-id": "98"}, _behind_a_vlan),
    "its bridge": (BRIDGE, "update", "*B1", {"disabled": "true"}, _behind_a_vlan),
    "its PPPoE client": (PPPOE, "update", "*9", {"disabled": "true"}, _through_pppoe),
}


@pytest.mark.parametrize("name", ONCE_KNOWN)
async def test_the_answer_to_a_question_is_no_answer_to_a_refusal(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E258: asked about while the way in was not known, and confirmed when it is: the
    router is looked at again, and what surely ends FreeSDN's way is not sent."""
    feature, operation, target, payload, setup = ONCE_KNOWN[name]
    setup(router)
    router.routing_rules = [{".id": "*1", "action": "lookup", "table": "isp2"}]
    change = await _stage(db_session, controller, feature, operation, payload, target)
    assert "confirmed=true" in await _refused(db_session, change)
    router.routing_rules = []
    words = await _refused(db_session, change, confirmed=True)
    assert "would cut FreeSDN off from the router" in words and "confirmed=true" not in words
    assert router.writes == []


async def test_a_rule_is_found_as_the_router_finds_it(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E258: ``*a`` is ``*A`` to RouterOS."""
    router.filter[4][".id"] = "*A"
    change = await _stage(db_session, controller, TOGGLE, "create", {"enabled": False}, "*a")
    assert "confirmed=true" in await _refused(db_session, change)
    assert router.writes == []


@pytest.mark.parametrize(
    ("feature", "operation", "payload", "confirmed"),
    [
        (TOGGLE, "create", {"enabled": False}, False),
        (RULE, "update", {**EDIT, "protocol": "tcp"}, False),
        (NAT, "update", {**EDIT, "protocol": "tcp"}, False),
        (MANGLE, "update", {**EDIT, "disabled": "true"}, False),
        (ROUTE, "update", {"gateway": "192.0.2.253"}, False),
        (PEER, "update", {"endpoint-address": "203.0.113.11"}, False),
        (PEER, "delete", {}, True),
        (TUNNEL, "update", {"listen-port": "13299"}, False),
        (BRIDGE, "update", {"vlan-filtering": "true"}, False),
        (SWITCH, "create", {"enabled": False}, False),
        (VLAN, "delete", {}, True),
    ],
)
async def test_a_change_for_what_is_gone_is_over(
    db_session: Any,
    controller: Any,
    router: Router,
    feature: str,
    operation: str,
    payload: Any,
    confirmed: bool,
) -> None:
    """E529: the router no longer has the row, so the change can never be made. The applier
    closed it as failed; the check in front of it left it pending, to be refused again
    each time it is applied."""
    change = await _stage(db_session, controller, feature, operation, payload, "*77")
    with pytest.raises(HTTPException) as refusal:
        await _apply(db_session, change, confirmed=confirmed)
    assert refusal.value.status_code == 404 and "*77" in refusal.value.detail
    assert router.writes == []
    await db_session.refresh(change)
    assert change.status == "failed"
    # Not "refused before the device was contacted": the router was read.
    assert (change.failure_reason or "").startswith("The router no longer has")


@pytest.mark.parametrize("name", PLAIN)
async def test_a_write_that_plainly_cannot_does_not_ask(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E529: a question on every write would be one nobody reads."""
    feature, operation, target, payload, setup, _ = PLAIN[name]
    setup(router)
    change = await _stage(db_session, controller, feature, operation, payload, target)
    applied = await _apply(db_session, change)
    assert applied.status == "applied"
    assert router.writes


#: Which table is not read, the change, and what is said (None: it is not asked about).
UNREAD: dict[str, tuple[str, str, dict[str, Any], str | None]] = {
    "the routes, for its interface": (
        "get_routes",
        RULE,
        _drop(**{"in-interface": "ether1"}),
        "could not read the routes",
    ),
    "the routes, for another network": (
        "get_routes",
        ROUTE,
        {"dst-address": "203.0.113.0/24", "gateway": "10.0.0.9"},
        None,
    ),
    "the routes, for its own network": (
        "get_routes",
        ROUTE,
        {"dst-address": "198.51.100.0/24", "gateway": "10.0.0.9"},
        "could not read the routes",
    ),
    "the routing rules, for its interface": (
        "get_routing_rules",
        RULE,
        _drop(**{"in-interface": "ether2"}),
        "could not read the routing rules",
    ),
    "the address lists, for the list named": (
        "get_firewall_address_lists",
        RULE,
        _drop(**{"src-address-list": "!mgmt"}),
        "could not read the address list mgmt",
    ),
    "the address lists, for another port": (
        "get_firewall_address_lists",
        RULE,
        _drop(protocol="tcp", **{"dst-port": "22"}),
        None,
    ),
    "the interface lists, for another source": (
        "get_interface_lists",
        RULE,
        _drop(**{"src-address-list": "blocked"}),
        None,
    ),
    "the filter rules, for its network": (
        "get_firewall_filter_rules",
        RULE,
        _drop(**{"src-address": "198.51.100.0/24"}),
        "could not read the filter rules",
    ),
    "the filter rules, for another source": (
        "get_firewall_filter_rules",
        RULE,
        _drop(**{"src-address": "203.0.113.0/24"}),
        None,
    ),
    "the filter rules, for a list it is not on": (
        "get_firewall_filter_rules",
        RULE,
        _drop(**{"src-address-list": "blocked"}),
        None,
    ),
    "the raw rules, for its address": (
        "get_firewall_raw_rules",
        LIST,
        {"list": "notes", "address": "198.51.100.7"},
        "could not read the raw rules",
    ),
    "the raw rules, for another address": (
        "get_firewall_raw_rules",
        LIST,
        {"list": "notes", "address": "203.0.113.67"},
        None,
    ),
    "the peers, for another network": (
        "get_wireguard_peers",
        PEER,
        {"interface": "wg0", "name": "new", "allowed-address": "10.9.0.0/24"},
        None,
    ),
    "the peers, for its own network": (
        "get_wireguard_peers",
        PEER,
        {"interface": "wg0", "name": "new", "allowed-address": "198.51.100.0/24"},
        "could not read the WireGuard peers",
    ),
    "the mangle rules, for a connection mark": (
        "get_firewall_mangle_rules",
        MANGLE,
        {**GIVES, "chain": "prerouting"},
        "could not read the mangle rules",
    ),
    "the mangle rules, for a jump": (
        "get_firewall_mangle_rules",
        MANGLE,
        JUMP,
        "could not read the mangle rules",
    ),
    "the mangle rules, for a connection mark for a list it is not on": (
        "get_firewall_mangle_rules",
        MANGLE,
        {**GIVES, "chain": "prerouting", "src-address-list": "blocked"},
        None,
    ),
    "the mangle rules, for a connection mark for what passes through": (
        "get_firewall_mangle_rules",
        MANGLE,
        {**GIVES, "chain": "forward"},
        None,
    ),
}


@pytest.mark.parametrize("feature", [RULE, NAT, MANGLE])
async def test_a_rule_loses_its_port_with_its_protocol(
    db_session: Any, controller: Any, router: Router, feature: str
) -> None:
    """E529: a drop of tcp port 23 made one of icmp lost the port first, and until the
    protocol followed it dropped all of tcp, FreeSDN's own connection too. Switched off for
    that (E688), a rule that lets FreeSDN in did not let its next step in, and one that
    stayed on let all of tcp in when that step was refused (E753). Both are one PATCH."""
    chain, rows = {
        RULE: ("input", router.filter),
        NAT: ("dstnat", router.nat),
        MANGLE: ("prerouting", router.mangle),
    }[feature]
    action = "drop" if feature == RULE else "accept"
    rows.insert(
        0, {".id": "*9", "chain": chain, "action": action, "protocol": "tcp", "dst-port": "23"}
    )
    edit = {**EDIT, "protocol": "icmp", "dst-port": ""}
    change = await _stage(db_session, controller, feature, "update", edit, "*9")
    assert (await _apply(db_session, change, confirmed=True)).status == "applied"
    menu = feature.removesuffix("_rule").rpartition(".")[2]
    assert router.writes == [
        ("patch", (f"/ip/firewall/{menu}/*9", {"protocol": "icmp", "!dst-port": ""}))
    ]
    assert "message" not in (change.applied_response or {}), "the rule was looked at"


async def test_the_only_rule_that_lets_it_in_stays_on_meanwhile(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E688: that rule was switched off first too, and FreeSDN's next step did not get in."""
    router.filter[4] = {
        ".id": "*4",
        "chain": "input",
        "action": "accept",
        "protocol": "tcp",
        "dst-port": "443",
    }
    edit = {**EDIT, "protocol": "!icmp", "dst-port": ""}
    change = await _stage(db_session, controller, RULE, "update", edit, "*4")
    assert (await _apply(db_session, change)).status == "applied"
    assert router.writes == [
        ("patch", ("/ip/firewall/filter/*4", {"protocol": "!icmp", "!dst-port": ""}))
    ]


#: Changes with a key that is no property's name. RouterOS reads ``!name`` as "clear name".
ODD_NAMES: dict[str, tuple[str, str, dict[str, Any], str]] = {
    "a filter rule's match": (RULE, "update", {**EDIT, "!src-address": "x"}, "!src-address"),
    "a mangle rule's match": (MANGLE, "update", {**EDIT, "!src-address": ""}, "!src-address"),
    "a NAT rule's match": (NAT, "update", {**EDIT, "!dst-address": ""}, "!dst-address"),
    "a route's gateway": (ROUTE, "update", {"!gateway": ""}, "!gateway"),
    "a peer's networks": (PEER, "update", {"!allowed-address": ""}, "!allowed-address"),
    "an interface's port": (TUNNEL, "update", {"!listen-port": ""}, "!listen-port"),
    # Answered 200 and not done.
    "a chain": (RULE, "update", {**EDIT, "!chain": ""}, "!chain"),
    "an action": (RULE, "update", {**EDIT, "!action": ""}, "!action"),
    "a switch": (RULE, "update", {**EDIT, "!disabled": ""}, "!disabled"),
    "a comment": (RULE, "update", {**EDIT, "!comment": ""}, "!comment"),
    # The router takes the value, the check saw a clear.
    "a value beside it": (RULE, "update", {**EDIT, "dst-port": "10", "!dst-port": ""}, "!dst-port"),
    # Switched off by the plain name, so nobody was asked.
    "a new rule": (
        RULE,
        "create",
        {"chain": "input", "action": "drop", "disabled": "true", "!disabled": ""},
        "!disabled",
    ),
    "a space": (RULE, "update", {**EDIT, "src-address ": ""}, "src-address "),
    # E844: these name the row a request is for, and RouterOS goes by the first one.
    "another rule": (RULE, "update", {**EDIT, "comment": "x", "numbers": "*4"}, "numbers"),
    "another route": (ROUTE, "update", {"comment": "x", "numbers": "*1"}, "numbers"),
    "another rule's id": (RULE, "update", {**EDIT, "comment": "x", ".id": "*4"}, ".id"),
    "a switch of another rule": (
        "mikrotik.firewall.filter_toggle",
        "create",
        {"enabled": True, "numbers": "*4"},
        "numbers",
    ),
}


@pytest.mark.parametrize("name", ODD_NAMES)
async def test_a_key_that_is_no_name_is_not_staged(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E753: what a change may cut off is judged by the plain names. A mangle rule's match, a
    route's gateway or a peer's networks cleared by ``!name`` counted as no change. E844: and
    by the rule the change is for, while ``numbers`` had the router change another one."""
    feature, operation, payload, key = ODD_NAMES[name]
    target = None if operation == "create" else "*9"
    with pytest.raises(HTTPException) as refused:
        await _stage(db_session, controller, feature, operation, payload, target)
    assert refused.value.status_code == 400
    assert repr(key) in refused.value.detail and "nothing was staged" in refused.value.detail
    ours = AdapterPendingChange.organization_id == controller.reach_org
    assert (await db_session.scalars(select(AdapterPendingChange).where(ours))).all() == []


@pytest.mark.parametrize("name", ODD_NAMES)
async def test_a_key_that_is_no_name_is_not_sent(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E753, E844: the same for a change staged before the update, also when its question is
    answered. It stays pending, to be discarded."""
    feature, operation, payload, key = ODD_NAMES[name]
    plain = {k: value for k, value in payload.items() if k != key}
    target = None if operation == "create" else "*9"
    change = await _stage(db_session, controller, feature, operation, plain, target)
    change.payload = payload
    await db_session.commit()
    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, change, confirmed=True)
    assert refused.value.status_code == 400, refused.value.detail
    assert repr(key) in refused.value.detail and "nothing was written" in refused.value.detail
    await db_session.refresh(change)
    assert change.status == "pending"
    assert router.writes == []


#: A port RouterOS stores as another one, and answers 200.
OTHER_PORTS = [
    (TUNNEL, "create", {"name": "wg9", "listen-port": "99999"}, "listen-port"),
    (TUNNEL, "update", {"listen-port": 65536}, "listen-port"),
    (TUNNEL, "update", {"listen-port": "0"}, "listen-port"),
    (PEER, "update", {"endpoint-port": "65537"}, "endpoint-port"),
]


@pytest.mark.parametrize(("feature", "operation", "payload", "key"), OTHER_PORTS)
async def test_a_port_the_router_stores_as_another_one_is_refused(
    db_session: Any,
    controller: Any,
    router: Router,
    feature: str,
    operation: str,
    payload: dict[str, Any],
    key: str,
) -> None:
    """E870: RouterOS stored a listen port of 99999 as 34463, and the change said applied.
    It is not staged, and one staged before the update is not sent."""
    target = None if operation == "create" else "*1"
    with pytest.raises(HTTPException) as refused:
        await _stage(db_session, controller, feature, operation, payload, target)
    assert refused.value.status_code == 400
    assert refused.value.detail.startswith(f"{key} must be a port from 1 to 65535")
    assert "nothing was staged" in refused.value.detail
    ours = AdapterPendingChange.organization_id == controller.reach_org
    assert (await db_session.scalars(select(AdapterPendingChange).where(ours))).all() == []

    good = {**payload, key: "51821"}
    change = await _stage(db_session, controller, feature, operation, good, target)
    change.payload = payload
    await db_session.commit()
    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, change, confirmed=True)
    assert refused.value.status_code == 400, refused.value.detail
    assert key in refused.value.detail and "nothing was written" in refused.value.detail
    await db_session.refresh(change)
    assert change.status == "pending"
    assert router.writes == []


async def test_a_clear_the_router_left_out_is_to_be_checked(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E753: the router accepts the edit, and the rule still has the match when it is read
    afterwards. The change said "applied"; now it keeps what was not cleared."""
    row = {".id": "*9", "chain": "forward", "action": "drop", "src-address": "203.0.113.0/24"}
    router.filter.append(row)
    router.patch = AsyncMock(return_value=[])  # type: ignore[attr-defined]
    edit = {**EDIT, "src-address": ""}
    change = await _stage(db_session, controller, RULE, "update", edit, "*9")
    with pytest.raises(HTTPException) as failed:
        await _apply(db_session, change, confirmed=True)
    assert failed.value.status_code == 502
    assert "did not clear src-address" in failed.value.detail
    await db_session.refresh(change)
    assert change.status == "reconciliation_required"
    assert "did not clear src-address" in change.failure_reason
    router.patch.assert_awaited_once()


@pytest.mark.parametrize("look", ["seen", "lost", "refused", "gone"])
async def test_an_edit_is_applied_whatever_becomes_of_the_look_at_it(
    db_session: Any, controller: Any, router: Router, look: str
) -> None:
    """E753: the router has accepted the edit when the rule is read afterwards. No answer to
    that read, or a rule that is gone, is no unknown outcome: the change is applied, says
    that nobody looked, and is not sent again."""
    router.filter.append(dict(WEB))
    _by_the_real_client(router, "", look)
    edit = {**EDIT, "protocol": "icmp", "dst-port": "", "src-address": "203.0.113.9"}
    change = await _stage(db_session, controller, RULE, "update", edit, "*9")
    await _apply(db_session, change)
    await db_session.refresh(change)
    assert (change.status, change.failure_reason) == ("applied", None)
    assert [name for name, _args in router.writes] == ["set"]
    note = (change.applied_response or {}).get("message")
    assert (note is None) == (look == "seen")
    if note is not None:
        assert "not look at the rule afterwards: check on the router that dst-port is" in note


def _by_the_real_client(router: Router, fault: str, look: str = "seen") -> None:
    """The edit of a filter rule goes through the real client, and the router answers it as
    RouterOS does. ``fault``: what becomes of the edit. "lost": it is not made, "made": it is,
    both without an answer; "down": there is no connection. ``look``: what becomes of the
    read of the rule after it."""

    def looked(request: httpx.Request) -> httpx.Response:
        if look == "lost":
            raise httpx.ReadTimeout("", request=request)
        if look == "refused":
            return httpx.Response(500, json={"error": 500, "message": "Internal Server Error"})
        if look == "gone":
            return httpx.Response(404, json={"error": 404, "message": "Not Found"})
        rid = request.url.path.rpartition("/")[2]
        return httpx.Response(200, json=next(r for r in router.filter if r[".id"] == rid))

    def answer(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return looked(request)
        body = json.loads(request.content)
        router.writes.append((request.url.path.rpartition("/")[2], (body,)))
        if fault == "down":
            raise httpx.ConnectError("", request=request)
        if fault == "lost":
            raise httpx.ReadTimeout("", request=request)
        at = next(n for n, row in enumerate(router.filter) if row[".id"] == body[".id"])
        gone = {name[1:] for name in body if name.startswith("!")}
        new = {key: v for key, v in {**router.filter[at], **body}.items() if key[0] != "!"}
        new = {key: value for key, value in new.items() if key not in gone}
        wrong = "ports can be specified if proto is tcp" if new["protocol"] != "tcp" else ""
        wrong = wrong if new.get("dst-port") else ""
        if new.get("src-address") == "203.0.113.400":
            wrong = "value of range expects range of ip addresses"
        if new["protocol"] == "icpm":
            wrong = "input does not match any value of protocol"
        if "hunter2" in new.get("comment", ""):
            wrong = f"invalid value for argument comment: {new['comment']}"
        if wrong:
            says = {"error": 400, "message": "Bad Request", "detail": wrong}
            return httpx.Response(400, json=says)
        router.filter[at] = new
        if fault == "made":
            raise httpx.ReadTimeout("", request=request)
        return httpx.Response(200, json=[])

    client = MikroTikClient(host=MGMT, username="freesdn", password="synthetic", port=443)
    client._client = httpx.AsyncClient(
        base_url=f"https://{MGMT}", transport=httpx.MockTransport(answer)
    )
    router.patch = client.patch  # type: ignore[attr-defined]
    tables = router.get

    async def get(path: str) -> Any:
        return await (client.get if path.startswith("/ip/firewall/") else tables)(path)

    router.get = get  # type: ignore[method-assign]


#: A rule that lets the world in on one port.
WEB = {
    ".id": "*9",
    "chain": "input",
    "action": "accept",
    "protocol": "tcp",
    "dst-port": "443",
}
MADE = {
    ".id": "*9",
    "chain": "input",
    "action": "accept",
    "protocol": "icmp",
    "src-address": "203.0.113.9",
}
NOT_TOLD = "may or may not have been applied"


@pytest.mark.parametrize(
    ("fault", "wrong", "after", "status", "said"),
    [
        ("", {"src-address": "203.0.113.400"}, WEB, "failed", "expects range of ip addresses"),
        ("", {"protocol": "icpm"}, WEB, "failed", "does not match any value of protocol"),
        # The router's words are hidden when they may hold a credential.
        ("", {"comment": "password=hunter2-of-nobody"}, WEB, "failed", "credential"),
        ("lost", {}, WEB, "reconciliation_required", NOT_TOLD),
        ("made", {}, MADE, "reconciliation_required", NOT_TOLD),
        ("down", {}, WEB, "failed", "AdapterConnectionError"),
    ],
)
async def test_an_accept_rule_does_not_stay_open_after_a_failed_edit(
    db_session: Any,
    controller: Any,
    router: Router,
    fault: str,
    wrong: dict[str, str],
    after: dict[str, Any],
    status: str,
    said: str,
) -> None:
    """E753: such a rule stayed on while its ports were cleared and then its protocol was
    changed. When that last step was refused or lost, it let in every port of tcp. What the
    router says of an edit it refuses is told: a mistyped protocol is found only there."""
    router.filter.append(dict(WEB))
    _by_the_real_client(router, fault)
    edit = {**EDIT, "protocol": "icmp", "dst-port": "", "src-address": "203.0.113.9", **wrong}
    change = await _stage(db_session, controller, RULE, "update", edit, "*9")
    with pytest.raises(HTTPException) as failed:
        await _apply(db_session, change)
    assert router.filter[-1] == after
    # Nothing was changed before it, and it is not sent again after a lost answer.
    assert [name for name, _args in router.writes] == ["set"]
    await db_session.refresh(change)
    assert change.status == status, change.failure_reason
    assert failed.value.status_code == 502
    assert said in str(failed.value.detail), failed.value.detail
    if status == "failed":
        assert said in change.failure_reason, change.failure_reason
    assert "hunter2" not in f"{failed.value.detail} {change.failure_reason}"


ON = {"enabled": True}

#: A static route to FreeSDN's network by a neighbour on 10.9.0.0/30; it is not in use while
#: the router has no address there.
BY_A_NEIGHBOUR = {
    ".id": "*6",
    "dst-address": "198.51.100.0/24",
    "gateway": "10.9.0.1",
    "distance": "1",
    "inactive": "true",
}


def _off(
    *addresses: tuple[str, str],
    routes: tuple[dict[str, str], ...] = (),
    dhcp: Any = (),
    more: Callable[[Router], None] = _nothing,
) -> Callable[[Router], None]:
    """ether2 is off, with these addresses (and their interfaces), routes and DHCP clients."""

    def setup(router: Router) -> None:
        router.interfaces[1] |= {"disabled": "true", "running": "false"}
        router.addresses += [{"address": a, "interface": i} for a, i in addresses]
        router.routes += [dict(route) for route in routes]
        router.dhcp = dhcp
        more(router)

    return setup


def _a_vlan_on_it(router: Router, **state: str) -> None:
    router.vlans.append({".id": "*D", "name": "iot", "vlan-id": "30", "interface": "ether2"})
    router.interfaces.append({".id": "*D", "name": "iot", "type": "vlan", **state})


def _on_a_line(router: Router) -> None:
    """The address of a point to point line: the other end is its network."""
    router.addresses.append(
        {"address": "10.9.0.2/32", "network": "10.9.0.1", "interface": "ether2"}
    )


#: A default route by a host, and the route to that host.
BY_A_HOST = (
    {".id": "*7", "dst-address": "0.0.0.0/0", "gateway": "203.0.113.1", "inactive": "true"},
    {
        ".id": "*8",
        "dst-address": "203.0.113.1/32",
        "gateway": "10.9.0.1",
        "scope": "10",
        "inactive": "true",
    },
)


def _another_on_it(kind: str) -> Callable[[Router], None]:
    def setup(router: Router) -> None:
        rows = router.vrrp if kind == "vrrp" else router.macvlans
        rows.append({".id": "*E", "name": "second", "interface": "ether2"})
        router.interfaces.append({".id": "*E", "name": "second", "type": kind})

    return setup


def _a_modem_that_is_off(router: Router) -> None:
    router.interfaces.append(
        {".id": "*E", "name": "ppp-out1", "type": "ppp-out", "disabled": "true"}
    )


def _a_line_that_is_off(router: Router) -> None:
    router.pppoe[0]["disabled"] = "true"
    router.interfaces.append(
        {".id": "*9", "name": "pppoe-out1", "type": "pppoe-out", "disabled": "true"}
    )


def _its_vlan_is_off(router: Router) -> None:
    router.interfaces[6]["disabled"] = "true"
    router.vlans[0]["disabled"] = "true"
    router.addresses.append({"address": "198.51.100.1/24", "interface": "mgmt"})


#: What is switched on, on which router, and the route named ("": nothing is asked).
SWITCHED_ON: dict[str, tuple[str, str, str, dict[str, Any], Callable[[Router], None], str]] = {
    "its address covers FreeSDN's network": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(("198.51.100.1/24", "ether2")),
        "to 198.51.100.0/24 by ether2): that may come up with ether2",
    ),
    "a VLAN on it has such an address": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(("198.51.100.1/24", "iot"), more=_a_vlan_on_it),
        "to 198.51.100.0/24 by iot): that may come up with ether2",
    ),
    "a static route by a neighbour on it": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(("10.9.0.2/30", "ether2"), routes=(BY_A_NEIGHBOUR,)),
        "to 198.51.100.0/24 by 10.9.0.1): that may come up with ether2",
    ),
    "a static route by the other end of a line": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(routes=(BY_A_NEIGHBOUR,), more=_on_a_line),
        "to 198.51.100.0/24 by 10.9.0.1): that may come up with ether2",
    ),
    "a default route by a host behind a neighbour on it": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(("10.9.0.2/30", "ether2"), routes=BY_A_HOST),
        "to 0.0.0.0/0 by 203.0.113.1): that may come up with ether2",
    ),
    "a default route by a host behind another neighbour": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(
            ("10.9.0.2/30", "ether2"),
            routes=(BY_A_HOST[0], {**BY_A_HOST[1], "gateway": "10.7.0.1"}),
        ),
        "",
    ),
    "a VRRP interface on it has such an address": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(("198.51.100.1/24", "second"), more=_another_on_it("vrrp")),
        "to 198.51.100.0/24 by second): that may come up with ether2",
    ),
    "a MACVLAN interface on it has such an address": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(("198.51.100.1/24", "second"), more=_another_on_it("macvlan")),
        "to 198.51.100.0/24 by second): that may come up with ether2",
    ),
    "a PPP client, which may add a default route": (
        SWITCH,
        "create",
        "*E",
        ON,
        _a_modem_that_is_off,
        "to 0.0.0.0/0 by ppp-out1): that may come up with ppp-out1",
    ),
    "its DHCP client adds a default route": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(dhcp=({"interface": "ether2", "add-default-route": "yes"},)),
        "to 0.0.0.0/0 by ether2): that may come up with ether2",
    ),
    "the DHCP clients are not read": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(dhcp=RuntimeError("not permitted")),
        "to 0.0.0.0/0 by ether2): that may come up with ether2",
    ),
    "a PPPoE client with a default route": (
        SWITCH,
        "create",
        "*9",
        ON,
        _a_line_that_is_off,
        "to 0.0.0.0/0 by pppoe-out1): that may come up with pppoe-out1",
    ),
    "a VLAN switched on by its edit": (
        VLAN,
        "update",
        "*A",
        {"disabled": "false"},
        _its_vlan_is_off,
        "to 198.51.100.0/24 by mgmt): that may come up with mgmt",
    ),
    "it is on already": (
        SWITCH,
        "create",
        "*2",
        ON,
        lambda router: router.addresses.append(
            {"address": "198.51.100.1/24", "interface": "ether2"}
        ),
        "",
    ),
    "its address is of another network": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(("10.9.0.2/30", "ether2")),
        "",
    ),
    "its address is off": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(
            more=lambda router: router.addresses.append(
                {"address": "198.51.100.1/24", "interface": "ether2", "disabled": "true"}
            )
        ),
        "",
    ),
    "that static route is off": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(("10.9.0.2/30", "ether2"), routes=({**BY_A_NEIGHBOUR, "disabled": "true"},)),
        "",
    ),
    "the VLAN on it stays off": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(
            ("198.51.100.1/24", "iot"),
            more=lambda router: _a_vlan_on_it(router, disabled="true"),
        ),
        "",
    ),
    "its DHCP client adds a farther default route": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(
            dhcp=(
                {
                    "interface": "ether2",
                    "add-default-route": "yes",
                    "default-route-distance": "10",
                },
            )
        ),
        "",
    ),
    "its DHCP client adds no default route": (
        SWITCH,
        "create",
        "*2",
        ON,
        _off(dhcp=({"interface": "ether2", "add-default-route": "no"},)),
        "",
    ),
}


@pytest.mark.parametrize("name", SWITCHED_ON)
async def test_an_interface_switched_on_brings_its_routes_back(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E713: the same address or default route made by hand asked first; switched on with
    its interface it took the answers to FreeSDN over without a word. E754: not found were a
    route that comes back by another one, and one by the other end of a point to point
    address; E757: a VRRP or MACVLAN interface on it, and a PPP client."""
    feature, operation, target, payload, setup, named = SWITCHED_ON[name]
    setup(router)
    change = await _stage(db_session, controller, feature, operation, payload, target)
    if named:
        words = await _refused(db_session, change)
        assert router.writes == []
        assert named in words and "confirmed=true" in words, words
        assert change.status == "pending"
    applied = await _apply(db_session, change, confirmed=bool(named))
    assert applied.status == "applied"
    assert router.writes


@pytest.mark.parametrize("menu", ["get_routes", "get_ip_addresses", "get_interfaces"])
async def test_an_interface_is_not_switched_on_unasked_when_its_routes_are_not_read(
    db_session: Any, controller: Any, router: Router, menu: str
) -> None:
    """E713: what is not read is not ruled out."""
    _off()(router)

    async def refused() -> list[dict[str, Any]]:
        raise RuntimeError("not permitted")

    setattr(router, menu, refused)
    change = await _stage(db_session, controller, SWITCH, "create", ON, "*2")
    words = await _refused(db_session, change)
    assert "FreeSDN could not read the" in words and "confirmed=true" in words, words
    assert router.writes == []


@pytest.mark.parametrize("name", UNREAD)
async def test_a_table_the_router_does_not_give_asks_only_when_it_could_decide(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E529: what FreeSDN cannot read it cannot rule out, and the question names it. Every
    unread table asked, also one that had nothing to say about the change."""
    menu, feature, payload, said = UNREAD[name]

    async def refused(**_kw: Any) -> list[dict[str, Any]]:
        raise RuntimeError("not permitted")

    setattr(router, menu, refused)
    change = await _stage(db_session, controller, feature, "create", payload, None)
    if said is None:
        assert (await _apply(db_session, change)).status == "applied"
        return
    words = await _refused(db_session, change)
    assert said in words, words
    assert "confirmed=true" in words and "not permitted" not in words
    assert router.writes == []


#: Which table is not read, where FreeSDN comes in, and what is said (None: not asked).
BRIDGE_UNREAD: dict[str, tuple[str, Callable[[Router], None], str | None]] = {
    "the bridges, behind one": ("get_bridge_interfaces", _behind_a_vlan, "the bridges"),
    "the bridges, behind none": ("get_bridge_interfaces", _nothing, None),
    "the VLANs": ("get_vlan_interfaces", _behind_a_vlan, "the VLAN interfaces"),
    "the interfaces": ("get_interfaces", _behind_a_vlan, "the interfaces"),
    "the routes": ("get_routes", _behind_a_vlan, "the routes"),
}


@pytest.mark.parametrize("name", BRIDGE_UNREAD)
async def test_a_bridge_edit_asks_about_what_was_not_read_when_it_could_decide(
    db_session: Any, controller: Any, router: Router, name: str
) -> None:
    """E592: which bridge FreeSDN comes in by, if any, is in four tables."""
    menu, setup, said = BRIDGE_UNREAD[name]
    setup(router)
    reads = {"rows": True}

    async def refused_once(*_a: Any, **_kw: Any) -> list[dict[str, Any]]:
        if reads.pop("rows", None):
            raise RuntimeError("not permitted")
        return list(router.bridges)

    setattr(router, menu, refused_once)
    change = await _stage(
        db_session, controller, BRIDGE, "update", {"vlan-filtering": "true"}, "*B1"
    )
    if said is None:
        assert (await _apply(db_session, change)).status == "applied"
        return
    words = await _refused(db_session, change)
    assert f"could not read {said}" in words, words
    assert router.writes == []


async def test_a_bridge_edit_asks_when_freesdn_comes_in_over_ipv6(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E592: a frame the bridge drops is dropped for IPv6 too; the rules of the other
    questions are IPv4 only."""
    router.host = "2001:db8::1"
    rule = await _stage(db_session, controller, RULE, "create", _drop(protocol="tcp"), None)
    assert (await _apply(db_session, rule)).status == "applied"
    change = await _stage(
        db_session, controller, BRIDGE, "update", {"vlan-filtering": "true"}, "*B1"
    )
    assert "could not tell whether" in await _refused(db_session, change)


async def test_only_the_list_a_rule_names_is_read(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E529: a drop for one list read every address list there is, block lists of a
    hundred thousand entries with them, for each rule change."""
    _blocks_a_list(router)
    change = await _stage(
        db_session, controller, RULE, "create", _drop(**{"src-address-list": "!mgmt"}), None
    )
    assert (await _apply(db_session, change)).status == "applied"
    assert router.lists_read == ["mgmt"]


async def test_a_list_too_long_to_look_through_is_asked_about(
    db_session: Any, controller: Any, router: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E529: every entry of a list is compared; past a sensible number it is not judged,
    and the question says why."""
    monkeypatch.setattr(reach, "MOST_ROWS", 50, raising=False)
    router.lists += [
        {".id": f"*{n:X}", "list": "blocked", "address": f"203.0.113.{n}"} for n in range(100, 200)
    ]
    change = await _stage(
        db_session, controller, RULE, "create", _drop(**{"src-address-list": "blocked"}), None
    )
    assert "the address list blocked (more than 50 rows)" in await _refused(db_session, change)
    assert router.writes == []


async def test_the_next_change_goes_on_past_one_that_asks(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E529: "Apply all" sends one change after the other. One that asks holds neither the
    router nor the changes behind it."""
    asks = await _stage(db_session, controller, RULE, "create", _drop(protocol="tcp"), None)
    plain = await _stage(db_session, controller, RULE, "create", _drop(protocol="udp"), None)
    assert "confirmed=true" in await _refused(db_session, asks)
    assert (await _apply(db_session, plain)).status == "applied"
    assert (await _apply(db_session, asks, confirmed=True)).status == "applied"


@pytest.mark.parametrize(
    ("menu", "target"),
    [
        ("get_wireguard_peers", "*2"),
        ("get_active_sessions", "*2"),
        ("get_routes", "*1"),
        ("get_routing_rules", "*1"),
        ("get_firewall_mangle_rules", "*1"),
    ],
)
async def test_a_peer_is_not_ended_on_what_was_not_read(
    db_session: Any, controller: Any, router: Router, menu: str, target: str
) -> None:
    """E258: confirmed, the end of a WireGuard peer is sent only when FreeSDN knows it
    does not come in through it; a confirmation is not that answer."""
    _behind_a_tunnel(router)
    if menu == "get_firewall_mangle_rules":
        _marks("prerouting")(router)

    async def refused() -> list[dict[str, Any]]:
        raise RuntimeError("busy")

    setattr(router, menu, refused)
    change = await _stage(db_session, controller, PEER, "delete", {}, target)
    words = await _refused(db_session, change, confirmed=True)
    assert "try again" in words and "confirmed=true" not in words
    assert router.writes == []
    delattr(router, menu)
    if target == "*2":
        assert (await _apply(db_session, change, confirmed=True)).status == "applied"


async def test_without_a_source_every_match_on_one_is_in_doubt(
    db_session: Any, controller: Any, router: Router
) -> None:
    """E529: a router that shows no session of FreeSDN's leaves its address unknown."""

    async def nobody() -> list[dict[str, Any]]:
        return []

    router.get_active_sessions = nobody  # type: ignore[method-assign]
    change = await _stage(
        db_session, controller, RULE, "create", _drop(**{"src-address": "203.0.113.0/24"}), None
    )
    try:
        await _apply(db_session, change)
    except HTTPException as exc:
        assert exc.status_code == 409 and "could not tell" in exc.detail
    assert router.writes == []
    assert change.status == "pending"


@pytest.mark.parametrize("confirmed", [False, True])
@pytest.mark.parametrize(
    ("payload", "why"),
    [
        ({"certificate": "imported-ca"}, "has no private key for HTTPS"),
        ({"certificate": "gone"}, "which the router does not have"),
        ({"certificate": "untold", "port": "8443"}, "moving it to another port"),
    ],
    ids=["no-key", "not-there", "and-another-port"],
)
async def test_a_certificate_that_surely_ends_its_https_is_refused_confirmed_or_not(
    db_session: Any,
    controller: Any,
    router: Router,
    payload: dict[str, Any],
    why: str,
    confirmed: bool,
) -> None:
    """Review of dc4d29284: refused with the reason, and with no question a confirmation
    would answer. The change stays pending: the certificate can be put on the router and the
    same change applied."""
    change = await _stage(db_session, controller, SERVICE, "update", payload, "www-ssl")
    words = await _refused(db_session, change, confirmed=confirmed)
    assert why in words and "confirmed=true" not in words
    assert router.writes == []

    if payload == {"certificate": "gone"}:
        router.certificates.append({".id": "*9", "name": "gone", "private-key": "true"})
        assert (await _apply(db_session, change)).status == "applied"


async def test_a_secret_in_a_reason_is_hidden_and_the_question_still_reads(
    db_session: Any, controller: Any, router: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the reason holds the router's words. Judged with the rest, one that spoke of a
    certificate hid the question too, and one with a secret must stay hidden."""
    said = AsyncMock(return_value=f"the rule *5 (comment password={OLD_KEY}) drops it")
    monkeypatch.setitem(reach._JUDGES, (RULE, "create"), said)
    change = await _stage(db_session, controller, RULE, "create", _drop(), None)
    words = await _refused(db_session, change)
    assert OLD_KEY not in words and "may contain a credential" in words
    assert "could cut FreeSDN off" in words and "confirmed=true" in words


IPSEC = "mikrotik.vpn.ipsec."


def _behind_ipsec(router: Router) -> None:
    """FreeSDN's network is at the other end of an IPsec tunnel, ``office``; ``branch`` is
    another one."""
    router.policies = [
        {".id": "*1", "src-address": "0.0.0.0/0", "dst-address": "0.0.0.0/0", "template": "true"},
        {
            **{".id": "*2", "src-address": "192.0.2.0/24", "dst-address": "198.51.100.0/24"},
            **{"tunnel": "true", "action": "encrypt", "level": "require"},
            **{"peer": "office", "proposal": "strong"},
        },
        {
            **{".id": "*3", "src-address": "192.0.2.0/24", "dst-address": "203.0.113.0/24"},
            **{"tunnel": "true", "action": "encrypt", "level": "require"},
            **{"peer": "branch", "proposal": "default"},
        },
    ]
    router.ipsec = {
        "peers": [
            {".id": "*1", "name": "office", "profile": "strong"},
            {".id": "*2", "name": "branch", "profile": "default"},
        ],
        "identities": [{".id": "*1", "peer": "office"}, {".id": "*2", "peer": "branch"}],
        "profiles": [{".id": "*1", "name": "strong"}, {".id": "*2", "name": "default"}],
        "proposals": [{".id": "*1", "name": "strong"}, {".id": "*2", "name": "default"}],
    }


_IPSEC_EDITS: list[tuple[str, dict[str, Any], str]] = [
    ("policy", {"disabled": True}, "which this changes"),
    ("policy", {"dst-address": "203.0.113.128/25"}, "which this changes"),
    ("peer", {"address": "203.0.113.9"}, "which ends at this peer"),
    ("identity", {"secret": NEW_KEY}, "whose peer this signs in"),
    ("profile", {"hash-algorithm": "sha512"}, "whose peer uses this profile"),
    ("proposal", {"auth-algorithms": "sha512"}, "which uses this proposal"),
]


@pytest.mark.parametrize(
    ("kind", "payload", "said"),
    _IPSEC_EDITS,
    ids=["off", "moved", *(edit[0] for edit in _IPSEC_EDITS[2:])],
)
async def test_an_edit_of_the_ipsec_tunnel_it_comes_in_by_asks(
    db_session: Any, controller: Any, router: Router, kind: str, payload: Any, said: str
) -> None:
    """E1375: switched off or given another key, the tunnel fell and FreeSDN with it."""
    _behind_ipsec(router)
    own, other = ("*2", "*3") if kind == "policy" else ("*1", "*2")
    change = await _stage(db_session, controller, IPSEC + kind, "update", payload, own)

    text = await _refused(db_session, change)

    assert "FreeSDN's own connection goes through the IPsec policy 192.0.2.0/24" in text
    assert said in text and "confirmed=true" in text and router.writes == []
    await _apply(db_session, change, confirmed=True)
    assert [name for name, _ in router.writes] == [f"update_ipsec_{kind}"]

    # The other tunnel's is nothing to ask about.
    change = await _stage(db_session, controller, IPSEC + kind, "update", payload, other)
    await _apply(db_session, change)
    assert len(router.writes) == 2


@pytest.mark.parametrize("kind", ["policy", "peer", "identity", "profile", "proposal"])
async def test_an_ipsec_edit_is_no_question_where_freesdn_comes_another_way(
    db_session: Any, controller: Any, router: Router, kind: str
) -> None:
    _behind_ipsec(router)
    router.policies.pop(1)
    payload = next(p for k, p, _ in _IPSEC_EDITS if k == kind)
    target = "*3" if kind == "policy" else "*2"
    change = await _stage(db_session, controller, IPSEC + kind, "update", payload, target)

    await _apply(db_session, change)

    assert len(router.writes) == 1


async def test_ipsec_policies_that_cannot_be_read_are_asked_about(
    db_session: Any, controller: Any, router: Router
) -> None:
    router.policies = MikroTikAPIError("no", error_code=500)
    change = await _stage(
        db_session, controller, IPSEC + "peer", "update", {"address": "203.0.113.9"}, "*1"
    )

    text = await _refused(db_session, change)

    assert "could not read the IPsec policies" in text and router.writes == []
