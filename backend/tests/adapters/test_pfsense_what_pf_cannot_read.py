# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What pfSense stores and its firewall cannot load is refused before it is written.

Measured on the lab's pfSense 2.8.1 on 2027-01-02 with every field that FreeSDN sends for a
rule, a port forward and an alias, about 900 accepted rows. These are all that were left.
"""

from __future__ import annotations

import contextlib
import inspect
import re
from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.pfsense.adapter import PfSenseAdapter
from app.adapters.pfsense.client import PfSenseClient, PfSenseRefusedError
from tests.adapters.test_pfsense_v2_contract import (
    FakePfSense,
    _rule,
    make_client,
    writes_on,  # noqa: F401 - fixture
)

pytestmark = pytest.mark.usefixtures("writes_on")
ICMP = {"type": "block", "interface": ["wan"], "protocol": "icmp", "ipprotocol": "inet6"}
WEB = {"interface": "wan", "ipprotocol": "inet", "protocol": "tcp", "source": "any"}
WEB |= {"destination": "wan:ip", "destination_port": "8443"}
FORWARD = {**WEB, "target": "192.0.2.20", "local_port": "443", "descr": "web", "disabled": False}
KEY = {"interface": "wan", "protocol": "tcp", "destination_port": "8443"}


def _box(rule: dict[str, Any] | None = None, **more: Any) -> FakePfSense:
    return FakePfSense(
        indexed={
            "/firewall/rules": [_rule(100, "one", **(rule or {}))],
            "/firewall/nat/port_forwards": [dict(FORWARD)],
            "/firewall/aliases": [
                {"name": "web", "type": "port", "address": ["443"]},
                {"name": "none", "type": "port", "address": []},
                {"name": "blank", "type": "port", "address": [""]},
                {"name": "outer", "type": "port", "address": ["none", "blank"]},
                {"name": "mixed", "type": "port", "address": ["none", "443"]},
                {"name": "round", "type": "port", "address": ["round", "80"]},
                {"name": "service", "type": "port", "address": ["http", "443"]},
                {"name": "hosts", "type": "host", "address": []},
            ],
        },
        **more,
    )


@pytest.mark.parametrize("version", ["inet6", "inet46"])
@pytest.mark.parametrize("types", [["trace"], ["echoreq", "trace"], "trace"])
async def test_an_icmp_type_of_ipv4_is_refused_in_a_rule_for_ipv6(version: str, types: Any) -> None:
    box = _box()
    with pytest.raises(PfSenseRefusedError, match="The ICMP type trace is for IPv4 only") as no:
        await make_client(box).add_firewall_rule(
            {**ICMP, "ipprotocol": version, "icmptype": types}, force=True
        )
    assert no.value.status_code == 409
    assert box.writes() == []


@pytest.mark.parametrize(
    "fields",
    [
        {"ipprotocol": "inet", "icmptype": ["trace"]},
        {"icmptype": ["any"]},
        {"icmptype": ["echoreq", "unreach", "routersol"]},
        {"icmptype": None},
        {"protocol": "tcp", "icmptype": ["trace"]},
        {"icmptype": ["trace"], "disabled": True},
    ],
)
async def test_other_icmp_rules_are_written(fields: dict[str, Any]) -> None:
    box = _box()
    await make_client(box).add_firewall_rule({**ICMP, **fields}, force=True)
    assert box.writes() == [("POST", "/firewall/rule")]


async def test_an_edit_is_checked_as_the_rule_would_be_after_it() -> None:
    box = _box({**ICMP, "ipprotocol": "inet", "icmptype": ["trace"]})
    client = make_client(box)
    with pytest.raises(PfSenseRefusedError, match="for IPv4 only"):
        await client.update_firewall_rule(100, {"ipprotocol": "inet46"}, force=True)
    assert box.writes() == []
    await client.update_firewall_rule(100, {"ipprotocol": "inet6", "icmptype": ["any"]}, force=True)
    assert box.writes() == [("PATCH", "/firewall/rule")]


@pytest.mark.parametrize("ports", [[], [""], [" "], "", None])
async def test_the_last_port_of_an_alias_stays(ports: Any) -> None:
    box = _box()
    client = make_client(box)
    with pytest.raises(PfSenseRefusedError, match="A port alias needs at least one port"):
        await client.update_alias("web", {"address": ports}, force=True)
    assert box.writes() == []
    # One that never had a port is in no rule that loads, and a new one in none at all.
    await client.add_alias({"name": "new", "type": "port", "address": ports}, force=True)
    await client.update_alias("none", {"address": ports, "descr": "later"}, force=True)
    assert len(box.writes()) == 2


async def test_other_aliases_are_written() -> None:
    box = _box()
    client = make_client(box)
    await client.add_alias({"name": "new", "type": "port", "address": ["80"]}, force=True)
    await client.add_alias({"name": "later", "type": "host", "address": []}, force=True)
    await client.update_alias("none", {"address": ["22"]}, force=True)
    await client.update_alias("web", {"descr": "the web"}, force=True)
    assert len(box.writes()) == 4


@pytest.mark.parametrize("alias", ["none", "blank", "outer"])
@pytest.mark.parametrize("field", ["source_port", "destination_port"])
async def test_a_rule_or_forward_that_names_an_empty_one_is_refused(field: str, alias: str) -> None:
    box = _box()
    client = make_client(box)
    said = f"The port alias {alias} holds no port. pfSense would store this and then "
    with pytest.raises(PfSenseRefusedError, match=said + "load no change of its rules"):
        await client.add_port_forward({**FORWARD, field: alias}, force=True)
    with pytest.raises(PfSenseRefusedError, match=said + "load no change of its rules"):
        await client.update_port_forward(KEY, {field: alias}, force=True)
    with pytest.raises(PfSenseRefusedError, match=said + "leave this rule out of its rules"):
        await client.add_firewall_rule({**WEB, "type": "pass", field: alias}, force=True)
    with pytest.raises(PfSenseRefusedError, match=said + "leave this rule out of its rules"):
        await client.update_firewall_rule(100, {"protocol": "tcp", field: alias}, force=True)
    assert box.writes() == []


async def test_an_empty_one_as_the_target_port_is_written() -> None:
    box = _box()
    await make_client(box).add_port_forward(
        {**FORWARD, "destination_port": "81", "local_port": "none"}, force=True, apply=False
    )
    assert box.writes() == [("POST", "/firewall/nat/port_forward")]


@pytest.mark.parametrize(
    "port", ["web", "mixed", "round", "service", "nosuch", "443", "80:90", "none_disabled"]
)
async def test_what_loads_is_written(port: str) -> None:
    box = _box()
    off = {"disabled": True, "destination_port": "none"} if port == "none_disabled" else {}
    await make_client(box).add_firewall_rule(
        {**WEB, "type": "pass", "destination_port": port, **off}, force=True
    )
    assert box.writes() == [("POST", "/firewall/rule")]


async def test_a_range_that_ends_above_65535_at_the_target_is_refused() -> None:
    box = _box()
    client = make_client(box)
    past = {"destination_port": "8900:8910", "local_port": "65530"}
    with pytest.raises(PfSenseRefusedError, match="would end at port 65540, above 65535"):
        await client.add_port_forward({**FORWARD, **past}, force=True)
    with pytest.raises(PfSenseRefusedError, match="Nothing was written"):
        await client.update_port_forward(KEY, past, force=True)
    assert box.writes() == []
    loads = (
        ("8900:8905", "65530"),
        ("8444", "65535"),
        ("web", "65535"),
        ("80:90", "web"),
        ("80:91", ""),
        ("80:92", None),
        ("web:93", "65535"),
        ("", "65535"),
        (None, "65535"),
    )
    for number, (outside, inside) in enumerate(loads):
        body = {**FORWARD, "source": f"192.0.2.{number + 30}"}
        body |= {"destination_port": outside, "local_port": inside}
        await client.add_port_forward(body, force=True, apply=False)
    await client.add_port_forward({**FORWARD, **past, "disabled": True}, force=True, apply=False)
    assert len(box.writes()) == 10


async def test_a_service_name_is_refused_as_target_port_with_proxy_reflection_only() -> None:
    box = _box()
    client = make_client(box)
    named = {**FORWARD, "destination_port": "81", "local_port": "service"}
    with pytest.raises(PfSenseRefusedError, match="begins with the name of a service .http."):
        await client.add_port_forward({**named, "natreflection": "enable"}, force=True)
    assert box.writes() == []
    for number, mode in enumerate((None, "disable", "purenat")):
        body = {**named, "destination_port": str(82 + number), "natreflection": mode}
        await client.add_port_forward(body, force=True, apply=False)
    assert len(box.writes()) == 3


async def test_aliases_that_cannot_be_read_do_not_stop_the_write() -> None:
    box = _box(errors={("GET", "/firewall/aliases"): (403, "no")})
    await make_client(box).add_firewall_rule(
        {**WEB, "type": "pass", "destination_port": "none"}, force=True
    )
    assert box.writes() == [("POST", "/firewall/rule")]


GATEWAYS = {
    "/routing/gateways": [
        {"name": "WAN4", "ipprotocol": "inet"},
        {"name": "WAN6", "ipprotocol": "inet6"},
    ],
    "/routing/gateway/groups": [{"name": "BOTH4", "ipprotocol": "inet"}],
    "/status/gateways": [
        {"name": "WAN_DHCP", "srcip": "192.0.2.2"},
        {"name": "WAN_DHCP6", "srcip": "fe80::1%igb0"},
        {"name": "DOWN", "srcip": ""},
    ],
}


@pytest.mark.parametrize(
    ("gateway", "version", "said"),
    [
        ("WAN4", "inet6", "is for IPv4, and this rule is for IPv6"),
        ("WAN4", "inet46", "is for IPv4, and this rule is for IPv4 and IPv6"),
        ("WAN6", "inet", "is for IPv6, and this rule is for IPv4"),
        ("BOTH4", "inet6", "is for IPv4, and this rule is for IPv6"),
        ("WAN_DHCP", "inet46", "is for IPv4, and this rule is for IPv4 and IPv6"),
        ("WAN_DHCP6", "inet", "is for IPv6, and this rule is for IPv4"),
    ],
)
async def test_a_gateway_of_another_version_is_refused(
    gateway: str, version: str, said: str
) -> None:
    box = _box({**WEB, "gateway": gateway, "ipprotocol": "inet"}, reads=GATEWAYS)
    client = make_client(box)
    rule = {**WEB, "type": "pass", "gateway": gateway, "ipprotocol": version}
    with pytest.raises(PfSenseRefusedError, match=f"The gateway {gateway} {said}"):
        await client.add_firewall_rule(rule, force=True)
    with pytest.raises(PfSenseRefusedError, match=said):
        await client.update_firewall_rule(100, {"ipprotocol": version}, force=True)
    assert box.writes() == []


@pytest.mark.parametrize(
    ("gateway", "version"),
    [
        ("WAN4", "inet"),
        ("WAN6", "inet6"),
        ("BOTH4", "inet"),
        ("WAN_DHCP6", "inet6"),
        ("DOWN", "inet6"),
        ("NOSUCH", "inet46"),
    ],
)
async def test_a_gateway_of_its_version_is_written(gateway: str, version: str) -> None:
    box = _box(reads=GATEWAYS)
    rule = {**WEB, "type": "pass", "gateway": gateway, "ipprotocol": version}
    await make_client(box).add_firewall_rule(rule, force=True)
    assert box.writes() == [("POST", "/firewall/rule")]


async def test_gateways_that_cannot_be_read_do_not_stop_the_write() -> None:
    box = _box(errors={("GET", path): (403, "no") for path in GATEWAYS})
    rule = {**WEB, "type": "pass", "gateway": "WAN4", "ipprotocol": "inet6"}
    await make_client(box).add_firewall_rule(rule, force=True)
    assert box.writes() == [("POST", "/firewall/rule")]


#: What a field can be: left out, empty, an alias, the name of none, a number, an odd sign.
VALUES = [..., None, "", " ", [], [None], [""], "web", "none", "nosuch", 0, 443, "80:", ":", "²"]


@pytest.mark.parametrize("value", VALUES, ids=repr)
async def test_no_check_fails_on_a_field_left_out_empty_or_of_another_form(value: Any) -> None:
    ports = ("source_port", "destination_port", "local_port")
    fields = (*ports, "gateway", "icmptype", "ipprotocol", "protocol", "natreflection", "disabled")
    for field in fields:
        rule, gateway = {**WEB, "type": "pass"}, {**ICMP, "gateway": "WAN4"}
        for whole in (FORWARD, rule, gateway, {"type": "pass"}):
            row = {**whole, field: value}
            if value is ...:
                del row[field]
            box = _box(reads=GATEWAYS)
            client = make_client(box)
            write = client.add_port_forward if "target" in whole else client.add_firewall_rule
            try:
                await write(row, force=True)
            except PfSenseRefusedError as refused:
                assert refused.status_code == 409
                assert box.writes() == []
    for field in ("type", "address", "name"):
        alias = {"name": "new", "type": "port", "address": ["80"], field: value}
        if value is ...:
            del alias[field]
        box = _box()
        await make_client(box).add_alias(alias, force=True)
        with contextlib.suppress(PfSenseRefusedError):
            await make_client(box).update_alias("web", {**alias, "name": "web"}, force=True)


def test_no_other_method_writes_one_without_the_checks() -> None:
    writes = re.compile(r"self\.(post|patch)\(\s*\"/firewall/(rule|alias|nat/port_forward)\"")
    checks = re.compile(r"_refuse_port_alias\(|_refuse_empty_ports\(")
    found = {
        name: bool(checks.search(source))
        for name, method in inspect.getmembers(PfSenseClient, inspect.isfunction)
        if not name.startswith("__") and writes.search(source := inspect.getsource(method))
    }
    kinds = ("firewall_rule", "alias", "port_forward")
    checked = {f"{do}_{kind}": True for do in ("add", "update") for kind in kinds}
    # A new alias harms nothing: whatever names it is looked at.
    assert found == {**checked, "add_alias": False}


@pytest.mark.parametrize("name", ["guests", "Guests", "GUESTS"])
async def test_a_vlan_does_not_get_the_name_of_an_alias(name: str) -> None:
    """pfSense writes the interface into its rules in capitals, where the alias already is."""
    box = _box()
    box.indexed["/firewall/aliases"].append({"name": "GUESTS", "type": "host"})
    adapter = PfSenseAdapter(host="192.0.2.1", username="key", password="secret")
    adapter._api = make_client(box)
    adapter._others_wait = AsyncMock(return_value=None)  # type: ignore[method-assign]
    refused = await adapter.create_vlan_interface(30, name=name, parent_if="igb1")
    assert (refused.success, refused.error_code) == (False, "CONFLICT")
    assert "has an alias named GUESTS" in str(refused.error)
    assert "Nothing was written" in str(refused.error)
    assert box.writes() == []


async def test_other_names_of_an_interface_are_free() -> None:
    box = _box()
    box.indexed["/firewall/aliases"].append({"name": "GUESTS", "type": "host"})
    for name in ("", "guests2", "web_", "VLAN30"):
        await make_client(box).refuse_name_of_an_alias(name)
