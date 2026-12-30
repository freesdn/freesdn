# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""pfSense gateway rows are edited and deleted by what they are, not where they sit.

pfSense REST API v2 numbers aliases, host and domain overrides, DHCP static
mappings, port forwards and static routes by list position. The gateway pages
sent that position as the row id, so an alias delete looked for an alias called
"3", and host override, domain override, DHCP mapping, port forward and route
edits or deletes were not supported at all. Rows now carry a reference built from
their identifying fields (``refs.row_ref``); the adapter resolves it against a
fresh list right before the write. The fake box shifts ids like pfSense does.
Values are synthetic (documentation ranges).
"""

from __future__ import annotations

import base64
from typing import Any

import pytest

from app.adapters.pfsense import client as client_mod
from app.adapters.pfsense import refs
from app.modules.firewall.gateway_bodies import vendor_body
from app.modules.firewall.gateway_tables import table_rows
from tests.adapters.test_pfsense_v2_contract import FakePfSense, make_adapter

HOSTS = "/services/dns_resolver/host_overrides"
DOMAINS = "/services/dns_resolver/domain_overrides"
FORWARDS = "/firewall/nat/port_forwards"
ROUTES = "/routing/static_routes"
ALIASES = "/firewall/aliases"


@pytest.fixture
def writes_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: False)


@pytest.fixture
def read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: True)


def _host(host: str, ip: str = "192.0.2.20") -> dict[str, Any]:
    return {"host": host, "domain": "lab.invalid", "ip": [ip], "descr": "", "aliases": []}


def _forward(port: str, target: str) -> dict[str, Any]:
    return {
        "interface": "wan",
        "protocol": "tcp",
        "source": "any",
        "destination": "wan:ip",
        "destination_port": port,
        "target": target,
        "local_port": port,
        "descr": "",
    }


def _route(network: str, gateway: str = "LAN_GW") -> dict[str, Any]:
    return {"network": network, "gateway": gateway, "descr": "", "disabled": False}


def _refs(box: FakePfSense, path: str, table: str) -> list[str]:
    """The references the gateway table hands the page for the box's rows."""
    rows = [{**o, "id": i} for i, o in enumerate(box.indexed[path])]
    return [r["uuid"] for r in table_rows(rows, table, vendor="pfsense")]


def _shift(box: FakePfSense, path: str) -> None:
    """Another admin deletes the first row after the page was loaded: every
    later row's REST API v2 id moves down by one."""
    box.indexed[path].pop(0)


# ── references ───────────────────────────────────────────────────────────


def test_a_reference_round_trips_and_is_url_safe() -> None:
    ref = refs.row_ref("overrides", {"host": "nas", "domain": "lab.invalid", "id": 4})
    assert ref is not None and ref.startswith(refs.PREFIX)
    assert set(ref[len(refs.PREFIX) :]) <= set(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    )
    assert refs.decode(ref, "overrides") == {"host": "nas", "domain": "lab.invalid"}
    forward = refs.row_ref("port_forwards", {**_forward("443", "192.0.2.50"), "interface": ["wan"]})
    assert refs.decode(forward)["interface"] == "wan"


@pytest.mark.parametrize(
    "value",
    [
        "3",
        "pfref.",
        "pfref.!!!",
        refs.PREFIX + "W10",  # []
        refs.encode({"id": 3}),
        refs.PREFIX + base64.urlsafe_b64encode(b'{"host":true}').decode().rstrip("="),
        refs.PREFIX + "A" * 2000,
        None,
        7,
    ],
)
def test_anything_freesdn_did_not_make_is_refused(value: Any) -> None:
    with pytest.raises(refs.RefError):
        refs.decode(value)


def test_a_reference_names_its_table() -> None:
    with pytest.raises(refs.RefError):
        refs.decode(refs.row_ref("aliases", {"name": "a"}), "overrides")


def test_only_pfsense_rows_get_a_reference() -> None:
    rows = [_host("nas"), {**_host("www"), "uuid": "kept"}]
    pf = table_rows(rows, "overrides", vendor="pfsense")
    assert refs.decode(pf[0]["uuid"], "overrides") == {"host": "nas", "domain": "lab.invalid"}
    assert pf[1]["uuid"] == "kept"
    assert all("uuid" not in r for r in table_rows(rows[:1], "overrides", vendor="opnsense"))
    assert "uuid" not in table_rows([{"x": 1}], "overrides", vendor="pfsense")[0]


# ── writes by reference ──────────────────────────────────────────────────


async def test_a_host_override_edit_hits_the_row_the_operator_saw(writes_on) -> None:
    box = FakePfSense(indexed={HOSTS: [_host("a"), _host("nas"), _host("z")]})
    ref = _refs(box, HOSTS, "overrides")[1]
    _shift(box, HOSTS)  # "nas" moves from id 1 to id 0
    body = vendor_body(
        "pfsense",
        "dns_override",
        {"hostname": "nas", "domain": "lab.invalid", "server": "192.0.2.99", "description": "x"},
    )
    result = await make_adapter(box).update_dns_override(ref, body)
    assert result.success, result.error
    assert box.indexed[HOSTS][0]["ip"] == ["192.0.2.99"]
    assert box.indexed[HOSTS][1]["ip"] == ["192.0.2.20"]  # "z" untouched
    assert ("POST", "/services/dns_resolver/apply") in box.writes()


async def test_a_host_override_delete_by_reference(writes_on) -> None:
    box = FakePfSense(indexed={HOSTS: [_host("a"), _host("nas")]})
    ref = _refs(box, HOSTS, "overrides")[1]
    result = await make_adapter(box).delete_dns_override(ref)
    assert result.success, result.error
    assert [o["host"] for o in box.indexed[HOSTS]] == ["a"]


async def test_a_list_position_is_refused_before_any_request(writes_on) -> None:
    box = FakePfSense(indexed={HOSTS: [_host("a"), _host("nas")]})
    adapter = make_adapter(box)
    for result in (
        await adapter.delete_dns_override("1"),
        await adapter.update_static_route("0", {"descr": "x"}),
        await adapter.delete_port_forward("0"),
        await adapter.delete_dns_domain_override("0"),
    ):
        assert not result.success and result.error_code == "INVALID_IDENTIFIER"
    assert box.calls == []


async def test_domain_overrides_create_edit_and_delete(writes_on) -> None:
    box = FakePfSense(
        indexed={DOMAINS: [{"domain": "old.invalid", "ip": "192.0.2.1", "descr": ""}]}
    )
    adapter = make_adapter(box)
    api = {"domain": "corp.invalid", "server": "192.0.2.53@5353", "description": "corp"}
    created = await adapter.create_dns_domain_override(
        vendor_body("pfsense", "dns_domain_override", api)
    )
    assert created.success, created.error
    assert box.indexed[DOMAINS][1] == {
        "domain": "corp.invalid",
        "ip": "192.0.2.53@5353",
        "descr": "corp",
    }
    read = await adapter.get_dns_domain_overrides()
    ref = table_rows(read.data, "domain_overrides", vendor="pfsense")[1]["uuid"]
    _shift(box, DOMAINS)
    edited = await adapter.update_dns_domain_override(ref, {"descr": "renamed"})
    assert edited.success, edited.error
    assert box.indexed[DOMAINS] == [
        {"domain": "corp.invalid", "ip": "192.0.2.53@5353", "descr": "renamed"}
    ]
    deleted = await adapter.delete_dns_domain_override(ref)
    assert deleted.success, deleted.error
    assert box.indexed[DOMAINS] == []


async def test_dhcp_static_mapping_create_edit_and_delete(writes_on) -> None:
    box = FakePfSense()
    adapter = make_adapter(box)
    api = {
        "mac_address": "02:00:00:00:00:01",
        "ip_address": "192.0.2.40",
        "hostname": "printer",
        "description": None,
        "interface": "opt1",
    }
    created = await adapter.create_dhcp_static_mapping(
        vendor_body("pfsense", "dhcp_static_mapping", api)
    )
    assert created.success, created.error
    assert box.static_mappings["opt1"][0]["ipaddr"] == "192.0.2.40"
    rows = (await adapter.get_dhcp_static_mappings("opt1")).data
    ref = table_rows(rows, "static_mappings", vendor="pfsense")[0]["uuid"]
    assert refs.decode(ref) == {"mac": "02:00:00:00:00:01", "parent_id": "opt1"}
    edited = await adapter.update_dhcp_static_mapping(ref, {"ipaddr": "192.0.2.41"})
    assert edited.success, edited.error
    assert box.static_mappings["opt1"][0]["ipaddr"] == "192.0.2.41"
    moved = await adapter.update_dhcp_static_mapping(ref, {"parent_id": "lan"})
    assert not moved.success
    deleted = await adapter.delete_dhcp_static_mapping(ref)
    assert deleted.success, deleted.error
    assert box.static_mappings["opt1"] == []


async def test_a_port_forward_edit_and_delete_by_reference(writes_on) -> None:
    box = FakePfSense(
        indexed={FORWARDS: [_forward("22", "192.0.2.5"), _forward("443", "192.0.2.50")]}
    )
    ref = _refs(box, FORWARDS, "port_forwards")[1]
    _shift(box, FORWARDS)
    adapter = make_adapter(box)
    edited = await adapter.update_port_forward(ref, {"descr": "web"})
    assert edited.success, edited.error
    assert box.indexed[FORWARDS] == [{**_forward("443", "192.0.2.50"), "descr": "web"}]
    deleted = await adapter.delete_port_forward(ref)
    assert deleted.success, deleted.error
    assert box.indexed[FORWARDS] == []


async def test_a_port_forward_edit_keeps_its_linked_rule(writes_on) -> None:
    """The gateway page's port forward body asks for a linked rule ("new"),
    right for a create. On a PATCH the lab pfSense 2.8 stored the word itself,
    unlinking the forward from its rule and leaving the rule behind."""
    linked = {**_forward("443", "192.0.2.50"), "associated_rule_id": "nat_5f0c1a2b3c4d5.1"}
    box = FakePfSense(indexed={FORWARDS: [linked]})
    ref = _refs(box, FORWARDS, "port_forwards")[0]
    adapter = make_adapter(box)
    api = {
        "interface": "wan",
        "protocol": "tcp",
        "destination_port": "443",
        "target_ip": "192.0.2.50",
        "target_port": "8443",
        "description": "web",
        "enabled": True,
    }
    body = vendor_body("pfsense", "port_forward", api)
    assert body["associated_rule_id"] == "new"
    edited = await adapter.update_port_forward(ref, body)
    assert edited.success, edited.error
    row = box.indexed[FORWARDS][0]
    assert row["associated_rule_id"] == "nat_5f0c1a2b3c4d5.1"
    assert (row["local_port"], row["descr"]) == ("8443", "web")
    patched = [c for c in box.calls if c.method == "PATCH"]
    assert patched and "associated_rule_id" not in patched[-1].body


async def test_static_routes_create_edit_delete_and_apply(writes_on) -> None:
    box = FakePfSense(indexed={ROUTES: [_route("203.0.113.0/24")]})
    adapter = make_adapter(box)
    api = {"network": "198.51.100.0/24", "gateway": "LAN_GW", "description": "lab", "enabled": True}
    created = await adapter.create_static_route(vendor_body("pfsense", "static_route", api))
    assert created.success, created.error
    assert box.indexed[ROUTES][1] == {**_route("198.51.100.0/24"), "descr": "lab"}
    ref = _refs(box, ROUTES, "routes")[1]
    _shift(box, ROUTES)
    edited = await adapter.update_static_route(ref, {"disabled": True})
    assert edited.success, edited.error
    assert box.indexed[ROUTES] == [{**_route("198.51.100.0/24"), "descr": "lab", "disabled": True}]
    deleted = await adapter.delete_static_route(ref)
    assert deleted.success, deleted.error
    assert box.indexed[ROUTES] == []
    assert box.writes().count(("POST", "/routing/apply")) == 3


async def test_two_rows_alike_that_differ_are_a_conflict_not_a_guess(writes_on) -> None:
    """Two that are the same in every field are no guess (E1600, test_pfsense_routes_and_twins)."""
    other = {**_route("198.51.100.0/24"), "descr": "other"}
    box = FakePfSense(indexed={ROUTES: [_route("198.51.100.0/24"), other]})
    ref = _refs(box, ROUTES, "routes")[0]
    result = await make_adapter(box).delete_static_route(ref)
    assert not result.success and result.error_code == "CONFLICT"
    assert len(box.indexed[ROUTES]) == 2


async def test_a_row_gone_from_the_box_is_not_found(writes_on) -> None:
    box = FakePfSense(indexed={ROUTES: []})
    ref = refs.row_ref("routes", _route("198.51.100.0/24"))
    result = await make_adapter(box).delete_static_route(ref)
    assert not result.success and result.error_code == "NOT_FOUND"


async def test_an_alias_delete_by_reference_deletes_by_name(writes_on) -> None:
    box = FakePfSense(
        indexed={ALIASES: [{"name": "a", "type": "host"}, {"name": "lab", "type": "host"}]}
    )
    ref = _refs(box, ALIASES, "aliases")[1]
    adapter = make_adapter(box)
    assert (await adapter.update_alias(ref, {"name": "lab", "descr": "x"})).success
    assert (await adapter.delete_alias(ref)).success
    assert [a["name"] for a in box.indexed[ALIASES]] == ["a"]


async def test_read_only_refuses_before_the_write(read_only) -> None:
    box = FakePfSense(indexed={ROUTES: [_route("198.51.100.0/24")]})
    ref = _refs(box, ROUTES, "routes")[0]
    result = await make_adapter(box).delete_static_route(ref)
    assert not result.success and result.error_code == "READ_ONLY"
    assert box.writes() == []
