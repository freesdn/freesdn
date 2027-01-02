# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An edit made from a row the firewall has changed since is refused (project decision D5).

An edit dialog sent what it read, and apply wrote it whatever the device held by then, so a
change made on the firewall in between was overwritten (a port forward edit sends the whole
form). For firewall rules, port forwards and source NAT, the dialog may now send the row it
opened (``opened``): just before the write the gateway list the page read is read again,
and a row changed, gone or found twice since answers 409 with nothing written. RouterOS's
traffic counters and a row's place in its list (pfSense's REST API v2 ``id``, an anonymous
OpenWrt section's ``uci_name``) are not a change. An edit without ``opened`` is written as
before. Addresses are documentation ranges.
"""

from __future__ import annotations

import copy
import json
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder
from pydantic import ValidationError

from app.adapters.base import AdapterResult
from app.modules.firewall import gateway_api
from app.modules.firewall.gateway_service import GatewayService, UnreadableGatewayList
from app.modules.firewall.schemas import (
    GatewayRuleUpdateRequest,
    PortForwardUpdateRequest,
    SourceNATRuleUpdateRequest,
)

OPN_RULE = {"uuid": "u-1", "description": "web", "source_net": "any", "destination_port": "443"}
# RouterOS's REST rows carry only ``.id`` (recorded: mikrotik/write_firewall_gateway_clears).
MT_RULE = {".id": "*1", "chain": "forward", "action": "accept", "comment": "web"}
PF_RULES = [
    {"id": 0, "tracker": 1700000001, "type": "pass", "descr": "first"},
    {"id": 1, "tracker": 1700000002, "type": "pass", "descr": "web"},
]
PORT_FORWARD = {
    "uuid": "pf-1",
    "interface": "wan",
    "protocol": "tcp",
    "destination_port": "8443",
    "target_ip": "192.0.2.50",
    "target_port": "443",
    "description": "web",
}
SOURCE_NAT = {"uuid": "sn-1", "interface": "wan", "source_net": "192.0.2.0/24", "target": ""}


class _Adapter:
    """Lists answer from ``rows``; every other call is a write, recorded."""

    def __init__(self, rows: dict[str, Any], *, reads_fail: bool = False) -> None:
        self.rows = rows
        self.reads_fail = reads_fail
        self.reads: list[str] = []
        self.writes: list[tuple[str, tuple[Any, ...]]] = []

    def __getattr__(self, name: str):
        async def call(*args: Any, **_kw: Any) -> Any:
            if name in ("get_firewall_rules", "get_port_forwards", "get_nat_rules"):
                self.reads.append(name)
                if self.reads_fail:
                    return AdapterResult.fail("the firewall did not answer")
                return AdapterResult.ok(copy.deepcopy(self.rows[name]))
            self.writes.append((name, args))
            return AdapterResult.ok({})

        return call


def _service(monkeypatch, vendor: str, adapter: _Adapter, *, real_result: bool = False):
    service = GatewayService(db=None)  # type: ignore[arg-type]
    gateway = SimpleNamespace(id=uuid4(), vendor=vendor)

    async def get_gw(*_a: Any) -> Any:
        return gateway

    async def gateway_write(*_a: Any, perform, **_kw: Any) -> Any:
        return await perform(gateway, adapter)

    monkeypatch.setattr(service, "_get_gw", get_gw)
    monkeypatch.setattr(service, "_gateway_write", gateway_write)
    if not real_result:
        monkeypatch.setattr(service, "_write_result", lambda result: result)
    return service, gateway


def _as_page(gateway: Any, kind: str, data: Any) -> list[dict[str, Any]]:
    """The rows exactly as the page got them."""
    return GatewayService._page_rows(gateway, kind, copy.deepcopy(data))


# ─── firewall rules ──────────────────────────────────────────────────────────


async def test_an_unchanged_rule_is_written(monkeypatch) -> None:
    adapter = _Adapter({"get_firewall_rules": {"rows": [OPN_RULE]}})
    service, gw = _service(monkeypatch, "opnsense", adapter)
    (opened,) = _as_page(gw, "firewall_rule", {"rows": [OPN_RULE]})

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), "u-1", {"description": "web 2"}, opened=opened
    )

    assert result.success
    assert [name for name, _ in adapter.writes] == ["update_firewall_rule"]


async def test_a_rule_changed_on_the_firewall_is_a_409_and_nothing_is_written(
    monkeypatch,
) -> None:
    now = {**OPN_RULE, "destination_port": "8443"}
    adapter = _Adapter({"get_firewall_rules": {"rows": [now]}})
    service, gw = _service(monkeypatch, "opnsense", adapter, real_result=True)
    (opened,) = _as_page(gw, "firewall_rule", {"rows": [OPN_RULE]})

    with pytest.raises(HTTPException) as refused:
        await service.update_live_firewall_rule(
            uuid4(), uuid4(), "u-1", {"description": "web 2"}, opened=opened
        )

    assert refused.value.status_code == 409
    assert "changed on the firewall since you opened it (destination_port)" in str(
        refused.value.detail
    )
    assert adapter.writes == []


@pytest.mark.parametrize(
    "rows",
    [
        [],  # deleted on the firewall
        [OPN_RULE, {**OPN_RULE, "description": "copy"}],  # two rows answer to the id
    ],
)
async def test_a_rule_gone_or_doubled_is_a_409(monkeypatch, rows: list[Any]) -> None:
    adapter = _Adapter({"get_firewall_rules": {"rows": rows}})
    service, gw = _service(monkeypatch, "opnsense", adapter)
    (opened,) = _as_page(gw, "firewall_rule", {"rows": [OPN_RULE]})

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), "u-1", {"description": "x"}, opened=opened
    )

    assert (result.success, result.error_code) == (False, "CONFLICT")
    assert "no longer on the firewall as you opened it" in result.error
    assert adapter.writes == []


async def test_a_checked_edit_does_not_read_the_whole_configuration(monkeypatch) -> None:
    """E211: up to 25.x the rules list also reads the old rules page's from config.xml, all
    of it. The check of an edit downloaded that too, for a rule of the API, which it does
    not hold. A rule with another id (the old page's) may be in it."""

    class _Asked(_Adapter):
        async def get_firewall_rules(self, **how: Any) -> Any:
            self.reads.append(str(how))
            return AdapterResult.ok(copy.deepcopy(self.rows["get_firewall_rules"]))

    uuid = "0b5cc7a0-6e15-4c5a-9a59-7f2a1c3d4e5f"
    for vendor_id, asked in ((uuid, "{'legacy_fallback': False}"), ("u-1", "{}")):
        rows = {"rows": [{**OPN_RULE, "uuid": vendor_id}]}
        adapter = _Asked({"get_firewall_rules": rows})
        service, gw = _service(monkeypatch, "opnsense", adapter)
        (opened,) = _as_page(gw, "firewall_rule", rows)

        result = await service.update_live_firewall_rule(
            uuid4(), uuid4(), vendor_id, {"description": "web 2"}, opened=opened
        )

        assert result.success, result.error
        assert adapter.reads == [asked]


async def test_a_list_that_cannot_be_read_writes_nothing(monkeypatch) -> None:
    adapter = _Adapter({}, reads_fail=True)
    service, _ = _service(monkeypatch, "opnsense", adapter)

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), "u-1", {"description": "x"}, opened=dict(OPN_RULE)
    )

    assert not result.success and "Could not read the firewall rules" in result.error
    assert adapter.writes == []


async def test_without_the_row_opened_nothing_is_read_and_the_edit_is_written(
    monkeypatch,
) -> None:
    adapter = _Adapter({})
    service, _ = _service(monkeypatch, "opnsense", adapter)

    result = await service.update_live_firewall_rule(uuid4(), uuid4(), "u-1", {"description": "x"})

    assert result.success and adapter.reads == []
    assert [name for name, _ in adapter.writes] == ["update_firewall_rule"]


@pytest.mark.parametrize("comment", ["web", "changed on the router"])
async def test_a_routeros_rule_is_found_by_its_dot_id_and_its_counters_are_not_a_change(
    monkeypatch, comment: str
) -> None:
    then = {**MT_RULE, "bytes": "1200", "packets": "10", "invalid": "true"}
    now = {**MT_RULE, "comment": comment, "bytes": "98000", "packets": "731", "invalid": "false"}
    adapter = _Adapter({"get_firewall_rules": [now]})
    service, gw = _service(monkeypatch, "mikrotik", adapter)
    (opened,) = _as_page(gw, "firewall_rule", [then])

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), "*1", {"description": "web 2"}, opened=opened
    )

    if comment == "web":
        assert result.success, result.error
        assert [name for name, _ in adapter.writes] == ["update_firewall_rule"]
    else:
        assert (result.success, result.error_code) == (False, "CONFLICT")
        assert "(comment)" in result.error
        assert adapter.writes == []


async def test_a_routeros_row_is_named_by_dot_id_before_any_other_id(monkeypatch) -> None:
    row = {**MT_RULE, "id": "7", "uuid": "not-routeros"}
    adapter = _Adapter({"get_firewall_rules": [row]})
    service, gw = _service(monkeypatch, "mikrotik", adapter)
    (opened,) = _as_page(gw, "firewall_rule", [row])

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), "*1", {"description": "x"}, opened=opened
    )

    assert result.success, result.error


async def test_only_routeros_top_level_counters_are_left_out(monkeypatch) -> None:
    """RouterOS rows are flat: a ``bytes`` inside a nested value is not its counter."""
    then = {**MT_RULE, "bytes": "1", "extra": {"bytes": "1"}}
    now = {**MT_RULE, "bytes": "2", "extra": {"bytes": "2"}}
    adapter = _Adapter({"get_firewall_rules": [now]})
    service, gw = _service(monkeypatch, "mikrotik", adapter)
    (opened,) = _as_page(gw, "firewall_rule", [then])

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), "*1", {"description": "x"}, opened=opened
    )

    assert (result.success, result.error_code) == (False, "CONFLICT")
    assert "(extra)" in result.error


async def test_counters_are_a_change_on_a_vendor_that_does_not_count(monkeypatch) -> None:
    then = {**OPN_RULE, "bytes": "1200"}
    adapter = _Adapter({"get_firewall_rules": {"rows": [{**OPN_RULE, "bytes": "5"}]}})
    service, gw = _service(monkeypatch, "opnsense", adapter)
    (opened,) = _as_page(gw, "firewall_rule", {"rows": [then]})

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), "u-1", {"description": "x"}, opened=opened
    )

    assert (result.success, result.error_code) == (False, "CONFLICT")
    assert "(bytes)" in result.error


@pytest.mark.parametrize(
    ("then", "now", "changed"),
    [
        ({"log": None}, {}, True),  # a key gone is not a key set to null
        ({}, {"log": None}, True),
        ({"log": False}, {"log": 0}, True),  # false is not 0
        ({"log": True}, {"log": 1}, True),
        ({"sequence": 1}, {"sequence": 1.0}, False),  # one number, as a browser sends it
        ({"ports": ["80", "443"]}, {"ports": ["443", "80"]}, True),
        ({"extra": {"a": None}}, {"extra": {}}, True),
        ({"extra": {"a": [1, False]}}, {"extra": {"a": [1.0, False]}}, False),
    ],
)
async def test_the_comparison_is_strict_json(
    monkeypatch, then: dict[str, Any], now: dict[str, Any], changed: bool
) -> None:
    adapter = _Adapter({"get_firewall_rules": {"rows": [{**OPN_RULE, **now}]}})
    service, _ = _service(monkeypatch, "opnsense", adapter)

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), "u-1", {"description": "x"}, opened={**OPN_RULE, **then}
    )

    if changed:
        assert (result.success, result.error_code) == (False, "CONFLICT")
        assert adapter.writes == []
    else:
        assert result.success, result.error


async def test_the_row_as_the_page_got_it_in_json_is_unchanged(monkeypatch) -> None:
    """The dialog sends back what the browser parsed: dates as text, nested values."""
    row = {
        **OPN_RULE,
        "updated_at": datetime(2026, 12, 16, 8, 0, tzinfo=UTC),
        "schedule": {"days": [1, 2], "enabled": False},
        "ref": UUID("00000000-0000-4000-8000-000000000001"),
    }
    adapter = _Adapter({"get_firewall_rules": {"rows": [row]}})
    service, gw = _service(monkeypatch, "opnsense", adapter)
    (page_row,) = _as_page(gw, "firewall_rule", {"rows": [row]})
    opened = json.loads(json.dumps(jsonable_encoder(page_row)))

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), "u-1", {"description": "x"}, opened=opened
    )

    assert result.success, result.error


async def test_a_reply_that_cannot_be_read_is_not_an_empty_list(monkeypatch) -> None:
    adapter = _Adapter({"get_firewall_rules": None})
    service, gw = _service(monkeypatch, "opnsense", adapter)

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), "u-1", {"description": "x"}, opened=dict(OPN_RULE)
    )

    assert not result.success and "Could not read the firewall rules" in result.error
    assert adapter.writes == []
    with pytest.raises(UnreadableGatewayList):
        GatewayService._page_rows(gw, "firewall_rule", None)


async def test_a_code_error_while_reading_the_list_is_not_a_failed_read(monkeypatch) -> None:
    """Only a reply that is not a list reads as "could not read"; a bug raises."""
    adapter = _Adapter({"get_firewall_rules": {"rows": [OPN_RULE]}})
    service, _ = _service(monkeypatch, "opnsense", adapter)

    def broken(*_a: Any) -> Any:
        raise TypeError("a bug")

    monkeypatch.setattr(GatewayService, "_page_rows", staticmethod(broken))

    with pytest.raises(TypeError, match="a bug"):
        await service.update_live_firewall_rule(
            uuid4(), uuid4(), "u-1", {"description": "x"}, opened=dict(OPN_RULE)
        )
    assert adapter.writes == []


async def test_a_pfsense_rule_moved_in_the_list_is_not_a_change(monkeypatch) -> None:
    """The first rule was removed on the firewall: the web rule's v2 ``id`` went 1 to 0."""
    now = [{**PF_RULES[1], "id": 0}]
    adapter = _Adapter({"get_firewall_rules": now})
    service, gw = _service(monkeypatch, "pfsense", adapter)
    opened = _as_page(gw, "firewall_rule", PF_RULES)[1]

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), "1700000002", {"description": "web 2"}, opened=opened
    )

    assert result.success, result.error


TWINS = [  # two EasyRule rules made in one second share a tracker
    {"id": 0, "tracker": 1700000009, "type": "block", "interface": "wan", "descr": "a"},
    {"id": 1, "tracker": 1700000009, "type": "pass", "interface": "wan", "descr": "b"},
]


@pytest.mark.parametrize("survivor_changed", [False, True])
async def test_a_pfsense_rule_named_by_rule_ref_is_found_after_its_twin_is_gone(
    monkeypatch, survivor_changed: bool
) -> None:
    """The page named the second twin by ``rule_ref``. The first was deleted on the
    firewall: the second no longer shares its tracker, so it has no ``rule_ref`` (and its
    ``id`` went 1 to 0), but the adapter still finds it by the reference's fields."""
    survivor = {**TWINS[1], "id": 0}
    if survivor_changed:
        survivor["descr"] = "changed on the firewall"
    adapter = _Adapter({"get_firewall_rules": [survivor]})
    service, gw = _service(monkeypatch, "pfsense", adapter)
    opened = _as_page(gw, "firewall_rule", TWINS)[1]
    assert opened["rule_ref"].startswith("pfref.")

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), opened["rule_ref"], {"description": "x"}, opened=opened
    )

    if survivor_changed:
        assert (result.success, result.error_code) == (False, "CONFLICT")
        assert "(descr)" in result.error
        assert adapter.writes == []
    else:
        assert result.success, result.error
        assert len(adapter.writes) == 1


@pytest.mark.parametrize(
    ("now", "written"),
    [
        (TWINS, True),  # both twins still there, unchanged
        ([TWINS[0], {**TWINS[1], "type": "reject"}], False),  # a field of the reference moved
    ],
)
async def test_a_pfsense_rule_named_by_rule_ref_while_its_twin_stays(
    monkeypatch, now: list[dict[str, Any]], written: bool
) -> None:
    adapter = _Adapter({"get_firewall_rules": now})
    service, gw = _service(monkeypatch, "pfsense", adapter)
    opened = _as_page(gw, "firewall_rule", TWINS)[1]

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), opened["rule_ref"], {"description": "x"}, opened=opened
    )

    if written:
        assert result.success, result.error
        assert len(adapter.writes) == 1
    else:
        assert (result.success, result.error_code) == (False, "CONFLICT")
        assert "no longer on the firewall as you opened it" in result.error
        assert adapter.writes == []


async def test_the_time_pfsense_makes_up_at_a_read_is_no_change(monkeypatch) -> None:
    """E1598: pfREST 2.11.1 gives a rule without a stored record (an EasyRule, the default
    rules) the time of each read as its ``updated_time``: every edit of one was refused."""
    then = [{**row, "created_time": 1764800000, "updated_time": 1764800000} for row in PF_RULES]
    now = [{**row, "created_time": 1764800060, "updated_time": 1764800060} for row in PF_RULES]
    adapter = _Adapter({"get_firewall_rules": now})
    service, gw = _service(monkeypatch, "pfsense", adapter)

    result = await service.update_live_firewall_rule(
        uuid4(),
        uuid4(),
        "1700000002",
        {"description": "web 2"},
        opened=_as_page(gw, "firewall_rule", then)[1],
    )

    assert result.success, result.error


async def test_a_pfsense_rule_changed_is_still_a_change(monkeypatch) -> None:
    now = [PF_RULES[0], {**PF_RULES[1], "type": "block"}]
    adapter = _Adapter({"get_firewall_rules": now})
    service, gw = _service(monkeypatch, "pfsense", adapter)
    opened = _as_page(gw, "firewall_rule", PF_RULES)[1]

    result = await service.update_live_firewall_rule(
        uuid4(), uuid4(), "1700000002", {"description": "web 2"}, opened=opened
    )

    assert (result.success, result.error_code) == (False, "CONFLICT")
    assert "(type)" in result.error


# ─── NAT ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("method", "kind", "read", "row", "edit"),
    [
        (
            "update_live_port_forward",
            "port_forward",
            "get_port_forwards",
            PORT_FORWARD,
            {k: v for k, v in PORT_FORWARD.items() if k != "uuid"},
        ),
        (
            "update_live_source_nat_rule",
            "source_nat",
            "get_nat_rules",
            SOURCE_NAT,
            {"target": "203.0.113.7"},
        ),
    ],
)
@pytest.mark.parametrize("changed", [False, True])
async def test_a_nat_row_changed_since_it_was_opened_is_not_overwritten(
    monkeypatch,
    method: str,
    kind: str,
    read: str,
    row: dict[str, Any],
    edit: dict[str, Any],
    changed: bool,
) -> None:
    now = {**row, "interface": "opt1"} if changed else row
    adapter = _Adapter({read: {"rows": [now]}})
    service, gw = _service(monkeypatch, "opnsense", adapter)
    (opened,) = _as_page(gw, kind, {"rows": [row]})

    result = await getattr(service, method)(uuid4(), uuid4(), row["uuid"], edit, opened=opened)

    if changed:
        assert (result.success, result.error_code) == (False, "CONFLICT")
        assert "(interface)" in result.error
        assert adapter.writes == []
    else:
        assert result.success, result.error
        assert len(adapter.writes) == 1


async def test_an_openwrt_row_moved_in_its_section_list_is_not_a_change(monkeypatch) -> None:
    """An earlier anonymous redirect was deleted: this one's ``uci_name`` (its position)
    went from @redirect[1] to @redirect[0]; its id, made from its options, stayed."""
    row = {"id": "fwd-3f2a", "uci_name": "@redirect[1]", "src_dport": "8443", "name": ""}
    adapter = _Adapter({"get_port_forwards": [{**row, "uci_name": "@redirect[0]"}]})
    service, gw = _service(monkeypatch, "openwrt", adapter)
    (opened,) = _as_page(gw, "port_forward", [row])

    result = await service.update_live_port_forward(
        uuid4(), uuid4(), "fwd-3f2a", {"destination_port": "9443"}, opened=opened
    )

    assert result.success, result.error


async def test_an_openwrt_source_nat_row_moved_in_its_section_list_is_not_a_change(
    monkeypatch,
) -> None:
    row = {"id": "snat-9c1e", "uci_name": "@nat[2]", "src": "lan", "target": "SNAT"}
    adapter = _Adapter({"get_nat_rules": [{**row, "uci_name": "@nat[1]"}]})
    service, gw = _service(monkeypatch, "openwrt", adapter)
    (opened,) = _as_page(gw, "source_nat", [row])

    result = await service.update_live_source_nat_rule(
        uuid4(), uuid4(), "snat-9c1e", {"target": "MASQUERADE"}, opened=opened
    )

    assert result.success, result.error


async def test_a_routeros_nat_row_is_found_by_its_dot_id(monkeypatch) -> None:
    row = {".id": "*7", "chain": "srcnat", "action": "masquerade", "bytes": "10"}
    adapter = _Adapter({"get_nat_rules": [{**row, "bytes": "999"}]})
    service, gw = _service(monkeypatch, "mikrotik", adapter)
    (opened,) = _as_page(gw, "source_nat", [row])

    result = await service.update_live_source_nat_rule(
        uuid4(), uuid4(), "*7", {"comment": "x"}, opened=opened
    )

    assert result.success, result.error


# ─── the routes ──────────────────────────────────────────────────────────────


class _Svc:
    def __init__(self) -> None:
        self.calls: list[tuple[dict[str, Any], Any]] = []

    async def _record(self, *args: Any, opened: Any = None, **_kw: Any) -> dict[str, Any]:
        self.calls.append((args[-1], opened))
        return {"success": True}

    update_live_firewall_rule = _record
    update_live_port_forward = _record
    update_live_source_nat_rule = _record


async def test_the_routes_pass_the_row_opened_apart_from_the_edit() -> None:
    svc = _Svc()
    user = SimpleNamespace(organization_id=uuid4())
    await gateway_api.update_firewall_rule(
        uuid4(),
        "u-1",
        GatewayRuleUpdateRequest(description="web 2", opened=OPN_RULE),
        user,
        svc,  # type: ignore[arg-type]
    )
    edit = {k: v for k, v in PORT_FORWARD.items() if k != "uuid"}
    await gateway_api.update_port_forward(
        uuid4(), "pf-1", PortForwardUpdateRequest(**edit, opened=PORT_FORWARD), user, svc
    )
    await gateway_api.update_source_nat_rule(
        uuid4(),
        "sn-1",
        SourceNATRuleUpdateRequest(target="203.0.113.7", opened=SOURCE_NAT),
        user,
        svc,
    )
    await gateway_api.update_source_nat_rule(
        uuid4(), "sn-1", SourceNATRuleUpdateRequest(target="203.0.113.7"), user, svc
    )

    (rule, rule_opened), (forward, forward_opened), (snat, snat_opened), (_, none) = svc.calls
    assert (rule, rule_opened) == ({"description": "web 2"}, OPN_RULE)
    assert "opened" not in forward and forward_opened == PORT_FORWARD
    assert "opened" not in snat and snat_opened == SOURCE_NAT
    assert none is None


def test_a_rule_edit_naming_only_the_row_opened_names_nothing() -> None:
    with pytest.raises(ValidationError, match="names nothing to change"):
        GatewayRuleUpdateRequest(opened=OPN_RULE)


# ─── D5-M1: an OpenWrt option the row's own fields leave out ─────────────────

OPENWRT_DNAT = {
    ".type": "redirect",
    ".name": "web",
    "name": "web",
    "target": "DNAT",
    "src": "wan",
    "dest": "lan",
    "proto": "tcp",
    "src_dport": "8443",
    "dest_ip": "192.168.1.10",
    "dest_port": "443",
}
OPENWRT_SNAT = {
    ".type": "redirect",
    ".name": "out",
    "name": "out",
    "target": "SNAT",
    "src": "lan",
    "dest": "wan",
    "src_ip": "192.168.1.0/24",
    "src_dip": "203.0.113.5",
    "proto": "all",
}
OPENWRT_RULE = {
    ".type": "rule",
    ".name": "ssh_in",
    "name": "ssh in",
    "src": "wan",
    "proto": "tcp",
    "dest_port": "22",
    "target": "ACCEPT",
}


def _openwrt(section: dict[str, Any]) -> tuple[Any, Any]:
    """The real OpenWrt adapter on a fake UCI holding one named redirect."""
    from tests.adapters.test_openwrt_section_identity import FakeUci, _adapter

    fake = FakeUci({"firewall": [copy.deepcopy(section)]})
    return fake, _adapter(fake)


@pytest.mark.parametrize(
    ("read", "key"),
    [
        ("get_port_forwards", "port_forwards"),
        ("get_nat_rules", "rules"),
        ("get_source_nat_rules", "rules"),
        ("get_firewall_rules", "rules"),
    ],
)
async def test_an_openwrt_rule_or_nat_row_carries_every_uci_option(read: str, key: str) -> None:
    section = {**OPENWRT_DNAT, "src_mac": ["aa:bb:cc:dd:ee:ff"], "reflection": "0"}
    if read == "get_source_nat_rules":
        section = OPENWRT_SNAT
    elif read == "get_firewall_rules":
        section = {**OPENWRT_RULE, "icmp_type": ["echo-request"], "limit": "10/sec"}
    _fake, adapter = _openwrt(section)

    (row,) = (await getattr(adapter, read)()).data[key]

    assert row["uci_options"] == {k: v for k, v in section.items() if not k.startswith(".")}


@pytest.mark.parametrize(
    ("section", "kind", "read", "method", "edit", "option", "value"),
    [
        pytest.param(
            OPENWRT_DNAT,
            "port_forward",
            "get_port_forwards",
            "update_live_port_forward",
            {"description": "web2"},
            "dest",
            "dmz",
            id="port forward, destination zone",
        ),
        pytest.param(
            OPENWRT_DNAT,
            "port_forward",
            "get_port_forwards",
            "update_live_port_forward",
            {"description": "web2"},
            "src_mac",
            ["aa:bb:cc:dd:ee:ff"],
            id="port forward, source MAC",
        ),
        pytest.param(
            OPENWRT_DNAT,
            "port_forward",
            "get_port_forwards",
            "update_live_port_forward",
            {"description": "web2"},
            "reflection",
            "0",
            id="port forward, reflection",
        ),
        pytest.param(
            OPENWRT_SNAT,
            "source_nat",
            "get_nat_rules",
            "update_live_source_nat_rule",
            {"source_net": "192.168.2.0/24"},
            "ipset",
            "office",
            id="source NAT, ipset",
        ),
        # No firewall rule case: the gateway page refuses OpenWrt rule edits (501, the
        # form has no zones), so none reaches the check; its rows carry uci_options for
        # when it does.
    ],
)
@pytest.mark.parametrize("changed", [False, True])
async def test_an_openwrt_option_the_row_leaves_out_is_still_a_change(
    monkeypatch,
    section: dict[str, Any],
    kind: str,
    read: str,
    method: str,
    edit: dict[str, Any],
    option: str,
    value: Any,
    changed: bool,
) -> None:
    """A named section's id is its name, so only its options show a change made in
    LuCI after the page opened it (D5-M1); an anonymous section's id moves with its
    options already."""
    fake, adapter = _openwrt(section)
    service, gw = _service(monkeypatch, "openwrt", adapter)
    (opened,) = _as_page(gw, kind, (await getattr(adapter, read)()).data)
    if changed:
        fake.packages["firewall"][0][option] = value

    result = await getattr(service, method)(uuid4(), uuid4(), opened["id"], edit, opened=opened)

    if changed:
        assert (result.success, result.error_code) == (False, "CONFLICT")
        assert "(uci_options)" in result.error
        assert fake.commits == []
    else:
        assert result.success, result.error
        assert fake.commits == ["firewall"]
