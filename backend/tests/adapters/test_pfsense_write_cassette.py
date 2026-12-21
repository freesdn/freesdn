# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""pfSense writes (REST API v2), replayed from recordings of a REAL lab firewall.

Same idea as ``test_opnsense_write_cassette.py``: each scenario is a whole write
lifecycle on the device (create, apply, read back, change, delete, apply, read
again). Rules and aliases go through the client exactly as the staged appliers do
(``services/adapter_pfsense_firewall.py``: ``force=True`` inside the apply window,
the staged ``pfsense.firewall.apply`` = ``POST /firewall/apply``); the rule toggle
and the VLAN use the adapter entry points the gateway UI, the distribution engine
and the network module call. pfSense addresses objects by list position, so every
change re-reads the list first and targets ``?id=N``; replay compares that query
as well as the body, so a write aimed at another object fails here.

RECORD ONLY AGAINST A DISPOSABLE LAB FIREWALL (a VM; take a snapshot first), with
FREESDN_RECORD_WRITES set to the same host as FREESDN_RECORD_HOST (see
``require_lab_write_target``). Objects are named ``fsdn_cassette*`` / "FreeSDN
cassette", use TEST-NET addresses and VLAN 3999, and are removed again; a leftover
from an interrupted recording is removed first. The VLAN scenario also assigns and
removes an interface (OPTn), as FreeSDN does.

Absent cassettes skip (public CI). The fake-firewall test records and replays every
scenario against the contract tests' in-memory pfSense REST API.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx
import pytest

from app.adapters.apply_context import apply_window
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.adapters.test_pfsense_v2_contract import FakePfSense
from tests.fixtures_harness import use_cassette

ALIAS_NAME = "fsdn_cassette_alias"
ALIAS = {
    "name": ALIAS_NAME,
    "type": "host",
    "descr": "FreeSDN cassette (safe to delete)",
    "address": ["192.0.2.10"],
    "detail": ["FreeSDN cassette"],
}
RULE_DESCRIPTION = "FreeSDN cassette rule (safe to delete)"
#: The mark a distribution's VLAN carries (one of its own each time on a real box), fixed
#: so a recording replays with the bodies it sent.
VLAN_MARK = "f5d1ab"


@pytest.fixture(autouse=True)
def _fixed_vlan_mark(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.adapters.pfsense import adapter as pf

    monkeypatch.setattr(pf, "_made_mark", lambda: VLAN_MARK)


VLAN_TAG = 3999


def _rule() -> dict[str, Any]:
    """The rule as the gateway UI's create route translates it (disabled, TEST-NET)."""
    from app.modules.firewall.gateway_service import GatewayService
    from app.modules.firewall.models import GatewayVendor

    return GatewayService._translate_rule_to_vendor(
        GatewayVendor.PFSENSE,
        {
            "action": "allow",
            "protocol": "tcp",
            "interface": "lan",
            "source_address": "192.0.2.10",
            "dest_address": "192.0.2.20",
            "dest_port": "443",
            "description": RULE_DESCRIPTION,
            "enabled": False,
        },
    )


async def rule_lifecycle(adapter: Any) -> None:
    client = adapter._api

    async def ours() -> list[dict[str, Any]]:
        return [r for r in await client.get_firewall_rules() if r.get("descr") == RULE_DESCRIPTION]

    leftovers = await ours()
    for leftover in leftovers:
        await client.delete_firewall_rule(int(leftover["tracker"]), force=True)
    if leftovers:
        await client.apply_firewall_changes(force=True)

    added = await client.add_firewall_rule(_rule(), force=True)
    tracker = added.get("tracker") if isinstance(added, dict) else None
    assert tracker not in (None, ""), added  # pfSense assigns the tracker on create
    await client.apply_firewall_changes(force=True)
    created = await client.get_firewall_rule(int(tracker))
    assert created.get("descr") == RULE_DESCRIPTION
    assert created.get("disabled") is True, created  # created disabled, held disabled

    toggled = await adapter.toggle_firewall_rule(int(tracker), True)
    assert toggled.success, toggled.error
    assert not (await client.get_firewall_rule(int(tracker))).get("disabled")

    await client.delete_firewall_rule(int(tracker), force=True)
    await client.apply_firewall_changes(force=True)
    assert await ours() == []


async def alias_lifecycle(adapter: Any) -> None:
    client = adapter._api

    async def ours() -> list[dict[str, Any]]:
        return [a for a in await client.get_aliases() if a.get("name") == ALIAS_NAME]

    if await ours():
        await client.delete_alias(ALIAS_NAME, force=True)
    added = await client.add_alias(ALIAS, force=True)
    assert isinstance(added, dict) and added.get("name") == ALIAS_NAME, added
    await client.apply_firewall_changes(force=True)
    found = await ours()
    assert len(found) == 1 and "192.0.2.10" in json.dumps(found[0])

    await client.delete_alias(ALIAS_NAME, force=True)
    await client.apply_firewall_changes(force=True)
    assert await ours() == []


async def vlan_lifecycle(adapter: Any) -> None:
    client = adapter._api

    async def ours() -> list[dict[str, Any]]:
        return [v for v in await client.get_vlans() if str(v.get("tag")) == str(VLAN_TAG)]

    if await ours():
        cleared = await adapter.delete_vlan(VLAN_TAG)
        assert cleared.success, cleared.error
    created = await adapter.create_vlan(VLAN_TAG, name="fsdn-cassette")
    assert created.success, created.error
    found = await ours()
    assert len(found) == 1 and found[0].get("if") == created.data["parent"]
    assigned = [i for i in await client.get_interfaces() if i.get("if") == created.data["vlan_if"]]
    assert len(assigned) == 1, assigned  # FreeSDN assigns the VLAN an interface

    # The VLAN page's rename: the VLAN and its interface take the new name.
    renamed = await adapter.update_vlan(str(VLAN_TAG), {"name": "fsdn-cassette 2"})
    assert renamed.success, renamed.error
    [vlan] = await ours()
    assert vlan.get("descr") == "fsdn-cassette 2" and vlan.get("if") == created.data["parent"]
    [iface] = [i for i in await client.get_interfaces() if i.get("if") == created.data["vlan_if"]]
    assert iface.get("descr") == "fsdn_cassette_2" and iface.get("id") == assigned[0].get("id")

    deleted = await adapter.delete_vlan(VLAN_TAG)
    assert deleted.success, deleted.error
    assert await ours() == []
    assert [
        i for i in await client.get_interfaces() if i.get("if") == created.data["vlan_if"]
    ] == []


# ---- gateway page objects: written as the page writes them -------------------
#
# The body is the gateway API's shape run through ``vendor_body`` and the row is
# addressed by the ``uuid`` the page holds (``refs.row_ref``), exactly as
# ``GatewayService.{create,update,delete}_live_*`` do inside the staged write.

PF_DESCRIPTION = "FreeSDN cassette port forward (safe to delete)"
PORT_FORWARD_PAGE = {
    "interface": "wan",
    "protocol": "tcp",
    "source_net": "192.0.2.0/24",  # TEST-NET: no real source matches
    "destination_port": "18443",
    "target_ip": "10.251.2.30",
    "target_port": "443",
    "description": PF_DESCRIPTION,
    "enabled": False,
}
HOST_OVERRIDE_PAGE = {
    "hostname": "fsdn-cassette",
    "domain": "example.com",
    "server": "192.0.2.40",
    "description": "FreeSDN cassette host override (safe to delete)",
}
STATIC_MAPPING_PAGE = {
    "interface": "lan",
    "mac_address": "00:00:5e:00:53:01",  # documentation MAC range (RFC 7042)
    "ip_address": "10.251.2.250",  # the lab LAN, outside its DHCP pool
    "hostname": "fsdn-cassette",
    "description": "FreeSDN cassette static mapping (safe to delete)",
}
STATIC_ROUTE_PAGE = {
    "network": "198.51.100.0/24",  # TEST-NET-2
    "gateway": "WANGW",  # the lab pfSense's WAN gateway
    "description": "FreeSDN cassette static route (safe to delete)",
    "enabled": True,
}


async def _rows(adapter: Any, read: str, table: str, match: Callable[[dict], bool]) -> list:
    from app.modules.firewall.gateway_tables import table_rows

    result = await getattr(adapter, read)()
    assert result.success, result.error
    return [r for r in table_rows(result.data, table, vendor="pfsense") if match(r)]


def _body(kind: str, page: dict[str, Any]) -> dict[str, Any]:
    from app.modules.firewall.gateway_bodies import vendor_body

    return vendor_body("pfsense", kind, page)


async def port_forward_lifecycle(adapter: Any) -> None:
    client = adapter._api

    async def ours() -> list[dict[str, Any]]:
        return await _rows(
            adapter,
            "get_port_forwards",
            "port_forwards",
            lambda r: r.get("descr") == PF_DESCRIPTION,
        )

    async def rules() -> Counter[tuple[Any, Any, Any]]:
        listed = await client.get_firewall_rules()
        return Counter(
            (r.get("tracker"), r.get("descr"), r.get("associated_rule_id")) for r in listed
        )

    # pfSense links a pass rule to a port forward by ``associated_rule_id``
    # ("nat_..."), described "Associated rule for port forward rule nat_...".
    for leftover in await ours():
        cleared = await adapter.delete_port_forward(leftover["uuid"])
        assert cleared.success, cleared.error
    # A linked rule no forward points at any more, aimed at this scenario's
    # target, is a leftover too (an edit that unlinked it, or an interrupted run).
    linked_now = {p.get("associated_rule_id") for p in await client.get_port_forwards()}
    for r in await client.get_firewall_rules():
        link = str(r.get("associated_rule_id") or "")
        if (
            link.startswith("nat_")
            and link not in linked_now
            and r.get("destination") == PORT_FORWARD_PAGE["target_ip"]
        ):
            await client.delete_firewall_rule(int(r["tracker"]), force=True)
    before = await rules()

    created = await adapter.create_port_forward(_body("port_forward", PORT_FORWARD_PAGE))
    assert created.success, created.error
    [row] = await ours()
    assert row.get("source") == "192.0.2.0/24", row
    assert str(row.get("destination_port")) == "18443", row
    assert row.get("target") == "10.251.2.30" and str(row.get("local_port")) == "443", row
    assert row.get("disabled") is True, row  # created disabled, held disabled
    added = list((await rules() - before).elements())
    assert len(added) == 1, added  # the GUI default: one linked pass rule
    assert added[0][2] == row.get("associated_rule_id"), (added, row)

    edited = await adapter.update_port_forward(
        row["uuid"], _body("port_forward", {**PORT_FORWARD_PAGE, "target_port": "8443"})
    )
    assert edited.success, edited.error
    [row] = await ours()
    assert str(row.get("local_port")) == "8443", row
    assert row.get("source") == "192.0.2.0/24" and row.get("disabled") is True, row
    added = list((await rules() - before).elements())
    assert len(added) == 1, added  # an edit must not add a second linked rule
    assert added[0][2] == row.get("associated_rule_id"), (added, row)

    deleted = await adapter.delete_port_forward(row["uuid"])
    assert deleted.success, deleted.error
    assert await ours() == []
    left = list((await rules() - before).elements())
    assert left == [], left  # no pass rule left behind by its port forward


async def host_override_lifecycle(adapter: Any) -> None:
    def match(r: dict[str, Any]) -> bool:
        return r.get("host") == "fsdn-cassette" and r.get("domain") == "example.com"

    async def ours() -> list[dict[str, Any]]:
        return await _rows(adapter, "get_dns_overrides", "overrides", match)

    for leftover in await ours():
        cleared = await adapter.delete_dns_override(leftover["uuid"])
        assert cleared.success, cleared.error

    created = await adapter.create_dns_override(_body("dns_override", HOST_OVERRIDE_PAGE))
    assert created.success, created.error
    [row] = await ours()
    assert "192.0.2.40" in json.dumps(row.get("ip")), row

    edited = await adapter.update_dns_override(
        row["uuid"], _body("dns_override", {**HOST_OVERRIDE_PAGE, "server": "192.0.2.41"})
    )
    assert edited.success, edited.error
    [row] = await ours()
    assert "192.0.2.41" in json.dumps(row.get("ip")) and "192.0.2.40" not in json.dumps(row), row

    deleted = await adapter.delete_dns_override(row["uuid"])
    assert deleted.success, deleted.error
    assert await ours() == []


async def static_mapping_lifecycle(adapter: Any) -> None:
    def match(r: dict[str, Any]) -> bool:
        return str(r.get("mac", "")).lower() == "00:00:5e:00:53:01"

    async def ours() -> list[dict[str, Any]]:
        return await _rows(adapter, "get_dhcp_static_mappings", "static_mappings", match)

    for leftover in await ours():
        cleared = await adapter.delete_dhcp_static_mapping(leftover["uuid"])
        assert cleared.success, cleared.error

    created = await adapter.create_dhcp_static_mapping(
        _body("dhcp_static_mapping", STATIC_MAPPING_PAGE)
    )
    assert created.success, created.error
    [row] = await ours()
    assert row.get("ipaddr") == "10.251.2.250" and row.get("parent_id") == "lan", row

    edited = await adapter.update_dhcp_static_mapping(
        row["uuid"],
        _body("dhcp_static_mapping", {**STATIC_MAPPING_PAGE, "ip_address": "10.251.2.251"}),
    )
    assert edited.success, edited.error
    [row] = await ours()
    assert row.get("ipaddr") == "10.251.2.251", row

    deleted = await adapter.delete_dhcp_static_mapping(row["uuid"])
    assert deleted.success, deleted.error
    assert await ours() == []


async def static_route_lifecycle(adapter: Any) -> None:
    def match(r: dict[str, Any]) -> bool:
        return str(r.get("network")) == "198.51.100.0/24"

    async def ours() -> list[dict[str, Any]]:
        return await _rows(adapter, "get_static_routes", "routes", match)

    for leftover in await ours():
        cleared = await adapter.delete_static_route(leftover["uuid"])
        assert cleared.success, cleared.error

    created = await adapter.create_static_route(_body("static_route", STATIC_ROUTE_PAGE))
    assert created.success, created.error
    [row] = await ours()
    assert row.get("gateway") == "WANGW" and not row.get("disabled"), row

    edited = await adapter.update_static_route(
        row["uuid"], _body("static_route", {**STATIC_ROUTE_PAGE, "enabled": False})
    )
    assert edited.success, edited.error
    [row] = await ours()
    assert row.get("disabled") is True and row.get("gateway") == "WANGW", row

    deleted = await adapter.delete_static_route(row["uuid"])
    assert deleted.success, deleted.error
    assert await ours() == []


EDIT_DESCRIPTION = "FreeSDN cassette rule edit (safe to delete)"
EDITED_DESCRIPTION = "FreeSDN cassette rule edited (safe to delete)"


async def rule_edit_lifecycle(adapter: Any) -> None:
    """The rules tab: create, edit and delete through the adapter, with the
    bodies the gateway page sends (an edit names only the fields it changes)."""
    from app.modules.firewall.gateway_service import GatewayService
    from app.modules.firewall.schemas import GatewayRulePushRequest

    client = adapter._api
    mine = (EDIT_DESCRIPTION, EDITED_DESCRIPTION)

    async def ours() -> list[dict[str, Any]]:
        return [r for r in await client.get_firewall_rules() if r.get("descr") in mine]

    for leftover in await ours():
        cleared = await adapter.delete_firewall_rule(int(leftover["tracker"]))
        assert cleared.success, cleared.error

    created = await adapter.create_firewall_rule({**_rule(), "descr": EDIT_DESCRIPTION})
    assert created.success, created.error
    tracker = int(created.data["tracker"])

    edit = GatewayRulePushRequest(
        action="allow", dest_port="8443", description=EDITED_DESCRIPTION
    ).model_dump(exclude_unset=True)
    body = GatewayService._translate_rule_to_vendor("pfsense", edit, update=True)
    edited = await adapter.update_firewall_rule(tracker, body)
    assert edited.success, edited.error
    row = await client.get_firewall_rule(tracker)
    assert row.get("descr") == EDITED_DESCRIPTION and row.get("destination_port") == "8443", row
    # What the edit did not name stays as it was: still disabled, same match.
    assert row.get("disabled") is True and row.get("destination") == "192.0.2.20", row

    deleted = await adapter.delete_firewall_rule(tracker)
    assert deleted.success, deleted.error
    assert await ours() == []


ALIAS_EDIT_PAGE = {
    "name": "fsdn_cassette_edit",
    "alias_type": "host",
    "content": ["192.0.2.60"],
    "description": "FreeSDN cassette alias edit (safe to delete)",
}


async def alias_edit_lifecycle(adapter: Any) -> None:
    """The aliases tab: create, edit and delete through the adapter by the
    row's reference, with the page's bodies."""

    def match(r: dict[str, Any]) -> bool:
        return r.get("name") == ALIAS_EDIT_PAGE["name"]

    async def ours() -> list[dict[str, Any]]:
        return await _rows(adapter, "get_aliases", "aliases", match)

    for leftover in await ours():
        cleared = await adapter.delete_alias(leftover["uuid"])
        assert cleared.success, cleared.error

    created = await adapter.create_alias(_body("alias", ALIAS_EDIT_PAGE))
    assert created.success, created.error
    [row] = await ours()
    assert "192.0.2.60" in json.dumps(row.get("address")), row

    two = {**ALIAS_EDIT_PAGE, "content": ["192.0.2.60", "192.0.2.61"]}
    edited = await adapter.update_alias(row["uuid"], _body("alias", two))
    assert edited.success, edited.error
    [row] = await ours()
    assert "192.0.2.61" in json.dumps(row.get("address")), row

    deleted = await adapter.delete_alias(row["uuid"])
    assert deleted.success, deleted.error
    assert await ours() == []


DOMAIN_OVERRIDE_PAGE = {
    "domain": "fsdn-cassette.example.com",
    "server": "192.0.2.50",
    "description": "FreeSDN cassette domain override (safe to delete)",
}


async def domain_override_lifecycle(adapter: Any) -> None:
    def match(r: dict[str, Any]) -> bool:
        return r.get("domain") == DOMAIN_OVERRIDE_PAGE["domain"]

    async def ours() -> list[dict[str, Any]]:
        return await _rows(adapter, "get_dns_domain_overrides", "domain_overrides", match)

    for leftover in await ours():
        cleared = await adapter.delete_dns_domain_override(leftover["uuid"])
        assert cleared.success, cleared.error

    created = await adapter.create_dns_domain_override(
        _body("dns_domain_override", DOMAIN_OVERRIDE_PAGE)
    )
    assert created.success, created.error
    [row] = await ours()
    assert "192.0.2.50" in json.dumps(row.get("ip")), row

    edited = await adapter.update_dns_domain_override(
        row["uuid"], _body("dns_domain_override", {**DOMAIN_OVERRIDE_PAGE, "server": "192.0.2.51"})
    )
    assert edited.success, edited.error
    [row] = await ours()
    assert "192.0.2.51" in json.dumps(row.get("ip")) and "192.0.2.50" not in json.dumps(row), row

    deleted = await adapter.delete_dns_domain_override(row["uuid"])
    assert deleted.success, deleted.error
    assert await ours() == []


SERVICE = "ntpd"  # NTP clock sync: harmless to restart on the lab box


async def service_lifecycle(adapter: Any) -> None:
    """The services tab: a name the box does not have changes nothing (404); a
    real service is restarted and is running again."""
    missing = await adapter.restart_service("fsdnbogus")
    assert not missing.success and missing.error_code == "NOT_FOUND", missing

    restarted = await adapter.restart_service(SERVICE)
    assert restarted.success, restarted.error
    listed = await adapter._api.get_services()
    assert [s.get("status") for s in listed if s.get("name") == SERVICE] == [True], listed


async def service_stop_start_lifecycle(adapter: Any) -> None:
    """The services tab's Stop and Start: the box reports the service stopped,
    then running again."""
    client = adapter._api

    async def status() -> list[Any]:
        return [s.get("status") for s in await client.get_services() if s.get("name") == SERVICE]

    if await status() == [False]:  # left stopped by an interrupted recording
        restarted = await adapter.start_service(SERVICE)
        assert restarted.success, restarted.error

    stopped = await adapter.stop_service(SERVICE)
    assert stopped.success, stopped.error
    assert await status() == [False]
    started = await adapter.start_service(SERVICE)
    assert started.success, started.error
    assert await status() == [True]


async def reboot_call(adapter: Any) -> None:
    """The System tab's Reboot: pfREST answers before the box goes down. A
    recording holds only the call and that answer; the lab box was seen going
    away and coming back with every service running (PLAN-27.01, section 2)."""
    done = await adapter.reboot_device()
    assert done.success, done.error
    assert done.message == "Reboot initiated"


async def halt_call(adapter: Any) -> None:
    """The System tab's Halt: pfREST answers before the OS halts. The lab VM
    stays powered after a halt and needs a power cycle (PLAN-27.01, section 2)."""
    done = await adapter.halt_device()
    assert done.success, done.error
    assert done.message == "Halt initiated"


DISTRIBUTED_ALIAS = f"FreeSdn_VLAN{VLAN_TAG}_net"


async def distribution_lifecycle(adapter: Any) -> None:
    """What the network distribution engine does on a pfSense brain for a VLAN
    with DHCP (tiers 1 and 2: its calls, with its arguments), then its undo,
    most recent first. pfSense drops an interface's DHCP server with the
    interface (lab 2.8.1), so nothing is left."""
    client = adapter._api
    scope_if = f"vlan{VLAN_TAG}"

    async def vlans() -> list[dict[str, Any]]:
        return [v for v in await client.get_vlans() if str(v.get("tag")) == str(VLAN_TAG)]

    async def aliases() -> list[dict[str, Any]]:
        return [a for a in await client.get_aliases() if a.get("name") == DISTRIBUTED_ALIAS]

    async def servers(iface: str) -> list[dict[str, Any]]:
        return [s for s in await client.get_dhcp_servers() if s.get("id") == iface]

    if await aliases():
        cleared = await adapter.delete_alias(name=DISTRIBUTED_ALIAS)
        assert cleared.success, cleared.error
    if await vlans():
        cleared = await adapter.delete_vlan_interface(vlan_id=VLAN_TAG)
        assert cleared.success, cleared.error

    made = await adapter.create_vlan_interface(
        vlan_id=VLAN_TAG,
        name="fsdn-cassette",
        subnet="192.0.2.0/24",  # TEST-NET
        gateway_ip="192.0.2.1",
        description="[FreeSdn:managed] fsdn-cassette",
    )
    assert made.success, made.error
    [iface] = [i for i in await client.get_interfaces() if i.get("if") == made.data["vlan_if"]]
    assert iface.get("ipaddr") == "192.0.2.1" and int(iface.get("subnet")) == 24, iface

    scope = await adapter.create_dhcp_scope(
        interface=scope_if,
        range_start="192.0.2.100",
        range_end="192.0.2.150",
        gateway="192.0.2.1",
        subnet="192.0.2.0/24",
    )
    assert scope.success, scope.error
    [server] = await servers(iface["id"])
    assert server.get("enable") is True, server
    assert (server.get("range_from"), server.get("range_to")) == ("192.0.2.100", "192.0.2.150")
    assert server.get("gateway") == "192.0.2.1", server

    alias = await adapter.create_alias(
        name=DISTRIBUTED_ALIAS,
        type="network",
        members=["192.0.2.0/24"],
        description="[FreeSdn:managed] fsdn-cassette subnet",
    )
    assert alias.success, alias.error
    [row] = await aliases()
    assert row.get("address") == ["192.0.2.0/24"], row

    # The engine's undo, most recent first.
    undone = await adapter.delete_alias(name=DISTRIBUTED_ALIAS)
    assert undone.success, undone.error
    undone = await adapter.delete_dhcp_scope(interface=scope_if)
    assert undone.success, undone.error
    [server] = await servers(iface["id"])
    assert server.get("enable") is False, server  # pfSense keeps one per interface
    undone = await adapter.delete_vlan_interface(vlan_id=VLAN_TAG)
    assert undone.success, undone.error
    assert await aliases() == [] and await vlans() == []
    assert [i for i in await client.get_interfaces() if i.get("if") == made.data["vlan_if"]] == []
    assert await servers(iface["id"]) == []


async def distribution_undo(adapter: Any) -> None:
    """The distribution engine's undo by what its creates answered (gate 10 piece 8):
    the VLAN removed by its parent, its own description and its assignment, the DHCP
    server by the interface it stood for, its range and the VLAN's description. On the
    lab box each check passes for what FreeSDN made itself."""
    from app.modules.gateway.services.distribution_service import _made_item, _made_scope

    client = adapter._api
    scope_if = f"vlan{VLAN_TAG}"

    async def vlans() -> list[dict[str, Any]]:
        return [v for v in await client.get_vlans() if str(v.get("tag")) == str(VLAN_TAG)]

    async def servers(iface: str) -> list[dict[str, Any]]:
        return [s for s in await client.get_dhcp_servers() if s.get("id") == iface]

    if await vlans():
        cleared = await adapter.delete_vlan_interface(vlan_id=VLAN_TAG)
        assert cleared.success, cleared.error

    made = await adapter.create_vlan_interface(
        vlan_id=VLAN_TAG,
        name="fsdn-cassette",
        subnet="192.0.2.0/24",  # TEST-NET
        gateway_ip="192.0.2.1",
        description="[FreeSdn:managed] fsdn-cassette",
    )
    assert made.success, made.error
    scope = await adapter.create_dhcp_scope(
        interface=scope_if,
        range_start="192.0.2.100",
        range_end="192.0.2.150",
        gateway="192.0.2.1",
        subnet="192.0.2.0/24",
    )
    assert scope.success, scope.error
    item, dhcp = _made_item(made), _made_scope(scope)
    assert item is not None and dhcp is not None, (made.data, scope.data)
    assert item["descr"] == f"[FreeSdn:managed] fsdn-cassette #{VLAN_MARK}", item
    assert (dhcp["server"], dhcp["real_if"]) == (item["interface_id"], made.data["vlan_if"])
    assert dhcp["range"] == "192.0.2.100-192.0.2.150", dhcp

    off = await adapter.delete_dhcp_scope(scope_if, **dhcp)
    assert off.success, off.error
    [server] = await servers(item["interface_id"])
    assert server.get("enable") is False, server
    gone = await adapter.delete_vlan(
        VLAN_TAG,
        parent_if=item["parent"],
        descr=item["descr"],
        assigned_as=item["interface_id"],
    )
    assert gone.success, gone.error
    assert await vlans() == []
    assert await servers(item["interface_id"]) == []


Scenario = Callable[[Any], Awaitable[None]]
SCENARIOS: list[tuple[str, Scenario]] = [
    ("rule_lifecycle", rule_lifecycle),
    ("alias_lifecycle", alias_lifecycle),
    ("vlan_lifecycle", vlan_lifecycle),
    ("port_forward_lifecycle", port_forward_lifecycle),
    ("host_override_lifecycle", host_override_lifecycle),
    ("static_mapping_lifecycle", static_mapping_lifecycle),
    ("static_route_lifecycle", static_route_lifecycle),
    ("rule_edit_lifecycle", rule_edit_lifecycle),
    ("alias_edit_lifecycle", alias_edit_lifecycle),
    ("domain_override_lifecycle", domain_override_lifecycle),
    ("service_lifecycle", service_lifecycle),
    ("service_stop_start_lifecycle", service_stop_start_lifecycle),
    ("distribution_lifecycle", distribution_lifecycle),
    ("distribution_undo", distribution_undo),
    ("reboot_call", reboot_call),
    ("halt_call", halt_call),
]
# The apply call each lifecycle makes after a write (the lab cassettes show it);
# None: the lifecycle loads nothing (a service restart acts at once).
_APPLY: dict[str, str | None] = {
    "host_override_lifecycle": "/services/dns_resolver/apply",
    "static_mapping_lifecycle": "/services/dhcp_server/apply",
    "distribution_undo": "/services/dhcp_server/apply",
    "static_route_lifecycle": "/routing/apply",
    "domain_override_lifecycle": "/services/dns_resolver/apply",
    "service_lifecycle": None,
    "service_stop_start_lifecycle": None,
    "reboot_call": None,
    "halt_call": None,
}


async def _adapter() -> Any:
    # Gateways hand pfSense api_key/api_secret over as username/password; both
    # present = a local pfSense user over HTTP Basic. Builds https://{host}:{port}/api/v2.
    return await cassette_adapter(
        "pfsense",
        host="pfsense.invalid",
        username="replay",
        password="replay",
        port=443,
        use_ssl=True,
        verify_ssl=False,
    )


async def _run(name: str, scenario: Scenario) -> None:
    with use_cassette(f"pfsense/write_{name}", verify_ssl=False):
        async with await _adapter() as adapter:
            with apply_window():
                await scenario(adapter)


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_write_lifecycle_replays(name: str, scenario: Scenario) -> None:
    require_lab_write_target()
    await _run(name, scenario)


# ---- the scenarios against an in-memory pfSense (runs in CI) -----------------


@dataclass
class _LabPfSense(FakePfSense):
    """The contract tests' fake, plus what pfSense itself adds on create."""

    next_tracker: int = 1764835200
    next_link: int = 0

    def _route(self, method: str, path: str, params: dict[str, str], body: Any):
        if method == "POST" and path == "/firewall/rule":
            self.next_tracker += 1
            body = {**body, "tracker": self.next_tracker}
        if path == "/firewall/nat/port_forward":
            self._link_rule(method, params, body)
        if method == "POST" and path == "/interface/vlan":
            body = {**body, "vlanif": f"{body['if']}.{body['tag']}"}
        if method == "GET" and path == "/system/version":
            return 200, {"version": "2.8.1-RELEASE", "base": "15.0"}
        if method == "POST" and path == "/status/service":
            self.services[int(body["id"])]["status"] = body.get("action") != "stop"
        if method == "DELETE" and path == "/interface":
            # pfSense drops the interface's DHCP server with it (lab 2.8.1).
            self.keyed.get("/services/dhcp_servers", {}).pop(params["id"], None)
        return super()._route(method, path, params, body)

    def _link_rule(self, method: str, params: dict[str, str], body: Any) -> None:
        """pfSense's linked pass rule: added for ``associated_rule_id: "new"`` on
        create, removed with its port forward. A PATCH stores what it is sent,
        "new" included (the lab box did), which unlinks the rule."""
        rules = self.indexed.setdefault("/firewall/rules", [])
        if method == "POST" and body.get("associated_rule_id") == "new":
            self.next_link += 1
            self.next_tracker += 1
            link = f"nat_{self.next_link:013x}.00000001"
            body["associated_rule_id"] = link
            rules.append(
                {
                    "interface": body.get("interface"),
                    "protocol": body.get("protocol"),
                    "source": body.get("source"),
                    "destination": body.get("target"),
                    "destination_port": body.get("local_port"),
                    "disabled": bool(body.get("disabled")),
                    "descr": f"Associated rule for port forward rule {link}",
                    "associated_rule_id": link,
                    "tracker": self.next_tracker,
                }
            )
        if method == "DELETE":
            forwards = self.indexed.get("/firewall/nat/port_forwards", [])
            i = int(params["id"])
            link = forwards[i].get("associated_rule_id") if i < len(forwards) else None
            if str(link or "").startswith("nat_"):
                rules[:] = [r for r in rules if r.get("associated_rule_id") != link]


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_scenarios_record_and_replay_against_a_fake_firewall(
    name: str, scenario: Scenario, tmp_path, monkeypatch
) -> None:
    box = _LabPfSense()
    box.keyed["/interfaces"] = {
        "wan": {"if": "vtnet0", "descr": "WAN"},
        "lan": {"if": "vtnet1", "descr": "LAN"},
    }
    box.services = [
        {"name": "unbound", "description": "DNS Resolver", "enabled": True, "status": True},
        {"name": SERVICE, "description": "NTP clock sync", "enabled": True, "status": True},
    ]
    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setenv("FREESDN_RECORD_HOST", "pfsense.lab.invalid")
    monkeypatch.setenv("FREESDN_RECORD_USERNAME", "lab-user")
    monkeypatch.setenv("FREESDN_RECORD_PASSWORD", "lab-secret")
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(box))

    monkeypatch.delenv("FREESDN_RECORD_WRITES", raising=False)
    with pytest.raises(pytest.skip.Exception, match="never production"):
        require_lab_write_target()
    monkeypatch.setenv("FREESDN_RECORD_WRITES", "pfsense.lab.invalid")

    await _run(name, scenario)
    assert not any(box.indexed.values())  # the lifecycle cleaned up
    assert set(box.keyed["/interfaces"]) == {"wan", "lan"}
    assert not box.keyed.get("/services/dhcp_servers")
    assert all(s["status"] for s in box.services)
    assert set(box.keyed["/interfaces"]) == {"wan", "lan"}
    apply = _APPLY.get(name, "/firewall/apply")
    if name != "vlan_lifecycle" and apply is not None:
        assert ("POST", apply) in box.writes()
    assert not any(box.static_mappings.values())
    saved = (tmp_path / "pfsense" / f"write_{name}.json").read_text(encoding="utf-8")
    assert "lab-secret" not in saved

    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")
    await _run(name, scenario)  # replay: same calls, same bodies and targets, no device
