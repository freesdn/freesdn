# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What OPNsense saves and its firewall cannot load is refused before it is written.

Measured on the lab's OPNsense 26.7 on 2027-01-02 with every field that FreeSDN sends for a
rule, a port forward and a source NAT, about 5,800 accepted rows. These are all that were left.
"""

from __future__ import annotations

import inspect
import re
from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import NotInEffectError, OPNsenseClient

HELD = "0e9d8c7b-6a5f-4e3d-9c2b-1a0f9e8d7c6b"
RULE = {
    "enabled": "1",
    "action": "block",
    "interface": "wan",
    "ipprotocol": "inet",
    "protocol": "TCP",
    "source_net": "any",
    "destination_net": "any",
}
FORWARD = {
    "disabled": "0",
    "interface": "wan",
    "ipprotocol": "inet",
    "protocol": "tcp",
    "source": {"network": "any", "port": ""},
    "destination": {"network": "wanip", "port": "8443"},
    "target": "web_servers",
    "local-port": "443",
}
NAT = {**RULE, "target": "", "protocol": "any"}
KINDS = {
    "rule": ("filter", RULE, "firewall_rule"),
    "forward": ("d_nat", FORWARD, "port_forward_rule"),
    "nat": ("source_nat", NAT, "source_nat_rule"),
}
BAD = [
    ("rule", {"protocol": "IPV6-ICMP"}, "needs a rule for IPv6 only"),
    ("rule", {"protocol": "ipv6-icmp", "ipprotocol": "inet46"}, "::/0 for all of them"),
    ("forward", {"target": "any"}, "needs an address or an alias as its target"),
    ("forward", {"poolopts": "bitmask"}, "bitmask needs an address or a network"),
    ("forward", {"poolopts": "bitmask", "target": "lanip"}, "bitmask needs an address"),
    *[
        (kind, {field: tag}, f"cannot use {re.escape(tag[:70])} as a tag")
        for kind in KINDS
        for field in ("tag", "tagged")
        for tag in ("any", "pass", "in", "1", "a,b", "a!b", "$x", "-a", "x" * 64)
    ],
]
GOOD = [
    ("rule", {"protocol": "IPV6-ICMP", "ipprotocol": "inet6"}),
    ("rule", {"protocol": "ICMP"}),
    ("nat", {"protocol": "IPV6-ICMP"}),
    ("forward", {"poolopts": "bitmask", "target": "192.0.2.0/28"}),
    ("forward", {"poolopts": "round-robin"}),
    ("forward", {"target": "192.0.2.5"}),
    *[
        (kind, {field: tag})
        for kind in KINDS
        for field in ("tag", "tagged")
        for tag in ("", "office", "Any", "a-b", "a_b", "a.b", "a:b", "1a", "x" * 63)
    ],
]


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)


def _answered(row: dict[str, Any]) -> dict[str, Any]:
    """The row as a getter answers it: a choice is the list of its options."""
    choices = {"ipprotocol", "protocol", "poolopts"} & set(row)
    return {
        **row,
        **{k: {row[k]: {"value": row[k], "selected": 1}, "x": {"selected": 0}} for k in choices},
    }


def _client(held: dict[str, Any]) -> tuple[OPNsenseClient, list[str]]:
    client = OPNsenseClient(host="192.0.2.1", api_key="k", api_secret="s")
    sent: list[str] = []

    async def request(method: str, path: str, **_: Any) -> dict[str, Any]:
        if method == "GET":
            return {"rule": _answered(held)}
        sent.append(path)
        return {"result": "saved", "uuid": HELD}

    client._request = AsyncMock(side_effect=request)  # type: ignore[method-assign]
    client._refuse_unused_source_nat = AsyncMock()  # type: ignore[method-assign]
    return client, sent


@pytest.mark.parametrize(("kind", "fields", "said"), BAD)
async def test_it_is_refused_and_not_written(kind: str, fields: dict[str, Any], said: str) -> None:
    _, good, name = KINDS[kind]
    client, sent = _client(good)
    for row in ({**good, **fields}, {**good, **fields, "enabled": "0", "disabled": "1"}):
        with pytest.raises(NotInEffectError, match=said) as refused:
            await getattr(client, f"add_{name}")(row, force=True)
        assert refused.value.status_code == 409
    with pytest.raises(NotInEffectError, match="Nothing was written"):
        await getattr(client, f"update_{name}")(HELD, fields, force=True)
    assert sent == []


@pytest.mark.parametrize(("kind", "fields"), GOOD)
async def test_what_loads_is_written(kind: str, fields: dict[str, Any]) -> None:
    path, good, name = KINDS[kind]
    client, sent = _client(good)
    await getattr(client, f"add_{name}")({**good, **fields}, force=True)
    await getattr(client, f"update_{name}")(HELD, fields, force=True)
    assert sent == [f"/api/firewall/{path}/addRule", f"/api/firewall/{path}/setRule/{HELD}"]


@pytest.mark.parametrize(
    ("kind", "bad", "off"),
    [
        ("rule", {"protocol": "IPV6-ICMP"}, {"enabled": "0"}),
        ("forward", {"target": "any"}, {"disabled": "1"}),
        ("nat", {"tag": "any"}, {"enabled": "0"}),
    ],
)
async def test_one_that_is_there_can_be_switched_off_or_repaired(
    kind: str, bad: dict[str, Any], off: dict[str, Any]
) -> None:
    _, good, name = KINDS[kind]
    client, sent = _client({**good, **bad})
    update = getattr(client, f"update_{name}")
    with pytest.raises(NotInEffectError):
        await update(HELD, {"log": "1"}, force=True)
    assert sent == []
    await update(HELD, off, force=True)
    await update(HELD, {k: good.get(k, "") for k in bad}, force=True)
    assert len(sent) == 2


async def test_the_page_says_why_a_rule_was_refused() -> None:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    adapter._api = _client(RULE)[0]
    adapter._restore_point = AsyncMock(return_value=None)  # type: ignore[method-assign]
    made = await adapter.create_firewall_rule({**RULE, "protocol": "IPV6-ICMP"})
    changed = await adapter.update_firewall_rule(HELD, {"tag": "any"})
    for result, said in ((made, "needs a rule for IPv6 only"), (changed, "as a tag")):
        assert (result.success, result.error_code) == (False, "CONFLICT")
        assert said in str(result.error) and "Nothing was written" in str(result.error)


def _with_groups(held: dict[str, Any]) -> tuple[OPNsenseClient, list[str]]:
    client, sent = _client(held)
    client.get_aliases = AsyncMock(  # type: ignore[method-assign]
        side_effect=lambda name: {"rows": [{"name": name}] if "guests" in name else []}
    )
    return client, sent


async def test_a_source_nat_for_ipv6_to_an_interface_group_is_refused() -> None:
    client, sent = _with_groups({**NAT, "target": "guests"})
    six = {"ipprotocol": "inet6"}
    with pytest.raises(NotInEffectError, match="guests is an interface group") as refused:
        await client.add_source_nat_rule({**NAT, **six, "target": "guests"}, force=True)
    assert refused.value.status_code == 409
    with pytest.raises(NotInEffectError, match="take the address of an interface instead"):
        await client.update_source_nat_rule(HELD, six, force=True)
    assert sent == []


@pytest.mark.parametrize(
    "fields",
    [
        {"target": "guests"},
        {"ipprotocol": "inet6", "target": "wanip"},
        {"ipprotocol": "inet6", "target": "lan"},
        {"ipprotocol": "inet6", "target": ""},
        {"ipprotocol": "inet6", "target": "web_servers"},
        {"ipprotocol": "inet6", "target": "2001:db8::9"},
    ],
)
async def test_other_targets_of_a_source_nat_are_written(fields: dict[str, Any]) -> None:
    client, sent = _with_groups(NAT)
    await client.add_source_nat_rule({**NAT, **fields}, force=True)
    await client.update_source_nat_rule(HELD, fields, force=True)
    assert len(sent) == 2


async def test_one_to_a_group_that_is_there_can_be_changed_otherwise() -> None:
    client, sent = _with_groups({**NAT, "ipprotocol": "inet6", "target": "guests"})
    same = {"ipprotocol": "inet6", "target": "guests", "description": "new"}
    await client.update_source_nat_rule(HELD, same, force=True)
    await client.update_source_nat_rule(HELD, {"target": "wanip"}, force=True)
    assert len(sent) == 2


#: What a field can be: left out, empty, another form, an alias, the name of a pf word.
VALUES = [..., None, "", " ", [], {}, {"x": {"selected": 0}}, 0, 1, "web_servers", "any", "bitmask"]


@pytest.mark.parametrize("value", VALUES, ids=repr)
@pytest.mark.parametrize("kind", KINDS)
async def test_no_check_fails_on_a_field_left_out_empty_or_of_another_form(
    kind: str, value: Any
) -> None:
    _, good, name = KINDS[kind]
    for field in (*good, "tag", "tagged", "poolopts", "enabled", "disabled"):
        row = {**good, field: value}
        if value is ...:
            row.pop(field)
        client, _sent = _client(good)
        try:
            await getattr(client, f"add_{name}")(row, force=True)
        except NotInEffectError as refused:
            assert refused.status_code == 409
            assert _sent == []


def test_no_other_method_writes_one_without_the_check() -> None:
    writes = re.compile(r"firewall/(filter|d_nat|source_nat)(/(add|set)Rule\w*)?\"")
    found = {
        name: "_refuse_what_pf_cannot_read(" in source
        for name, method in inspect.getmembers(OPNsenseClient, inspect.isfunction)
        if not name.startswith("__") and writes.search(source := inspect.getsource(method))
    }

    names = [name for *_, name in KINDS.values()]
    assert found == {f"{do}_{name}": True for do in ("add", "update") for name in names}
