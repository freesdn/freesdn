# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The vendor tabs' staged writes refuse what the device would read wrongly.

MikroTik: a filter toggle sent ``"false"`` as text switched the rule on
(``bool("false")``). OPNsense: its filter and WireGuard APIs ignore a field
they do not have, so a rule or peer staged with FreeSDN's names lost its
restriction. OpenWrt: a port forward edit dropped its new inside zone.
Gateway rule edits: an explicit null on a match field now clears it, and a
clear the vendor body cannot send is refused while the device still holds
the value.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.modules.firewall.gateway_service import GatewayService
from app.services.adapter_mikrotik_firewall import GatewayMikrotikFirewallService
from app.services.adapter_opnsense_firewall import GatewayOpnsenseFirewallService
from app.services.adapter_opnsense_vpn import GatewayOpnsenseVpnService

# A MikroTik rule edit staged by this version says it names only what changed.
_CHANGED_ONLY = {"_edit_format": "changed_fields"}


def _change(feature: str, operation: str, payload: dict[str, Any], target: str | None = None):
    return SimpleNamespace(
        feature=feature,
        operation=operation,
        payload=payload,
        target_id=target,
        controller_id=uuid4(),
        organization_id=uuid4(),
    )


def _wire(svc: Any, client: Any) -> Any:
    async def resolve(*_a: Any, **_kw: Any) -> Any:
        return MagicMock()

    async def get_client(*_a: Any, **_kw: Any) -> Any:
        return client

    svc._get_controller = resolve
    svc._resolve_controller_or_gateway = resolve
    svc._get_client = get_client
    return svc


def _mikrotik(rules: list[dict[str, Any]]) -> tuple[Any, MagicMock]:
    client = MagicMock()
    client.get_firewall_filter_rules = AsyncMock(return_value=rules)
    client.enable_firewall_filter_rule = AsyncMock(return_value={"ok": True})
    client.disable_firewall_filter_rule = AsyncMock(return_value={"ok": True})
    client.move_firewall_filter_rule = AsyncMock(return_value={"ok": True})
    return _wire(GatewayMikrotikFirewallService(MagicMock()), client), client


@pytest.mark.parametrize(
    ("sent", "method"),
    [
        (False, "disable"),
        ("false", "disable"),
        (" FALSE ", "disable"),
        (True, "enable"),
        ("true", "enable"),
    ],
)
async def test_a_mikrotik_toggle_reads_enabled_strictly(sent: Any, method: str) -> None:
    svc, client = _mikrotik([{".id": "*1"}])
    change = _change("mikrotik.firewall.filter_toggle", "create", {"enabled": sent}, "*1")
    await svc.build_applier(change)(change)
    getattr(client, f"{method}_firewall_filter_rule").assert_awaited_once()
    other = "enable" if method == "disable" else "disable"
    getattr(client, f"{other}_firewall_filter_rule").assert_not_awaited()


@pytest.mark.parametrize("sent", [None, "no", "0", 1, "off", ""])
async def test_a_mikrotik_toggle_without_a_clear_answer_is_refused(sent: Any) -> None:
    svc, client = _mikrotik([{".id": "*1"}])
    payload = {} if sent is None else {"enabled": sent}
    change = _change("mikrotik.firewall.filter_toggle", "create", payload, "*1")
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 400
    client.enable_firewall_filter_rule.assert_not_awaited()
    client.disable_firewall_filter_rule.assert_not_awaited()


def _opnsense(svc_cls: Any) -> tuple[Any, MagicMock]:
    client = MagicMock()
    for name in (
        "add_firewall_rule",
        "update_firewall_rule",
        "add_wireguard_peer",
        "update_wireguard_peer",
        "add_wireguard_server",
        "update_wireguard_server",
    ):
        setattr(client, name, AsyncMock(return_value={"result": "saved"}))
    client.get_firewall_rules = AsyncMock(return_value={"rows": [{"uuid": "r-1"}]})
    client.close = AsyncMock(return_value=None)
    return _wire(svc_cls(MagicMock()), client), client


@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize(
    "payload",
    [
        {"action": "pass", "source_address": "192.0.2.0/24"},
        {"disabled": "1"},
        {"enabled": "1", "extra": "x"},
    ],
)
async def test_an_opnsense_staged_rule_with_a_field_opnsense_lacks_is_refused(
    operation: str, payload: dict[str, Any]
) -> None:
    svc, client = _opnsense(GatewayOpnsenseFirewallService)
    target = "r-1" if operation == "update" else None
    change = _change("opnsense.firewall.rule", operation, payload, target)
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 400
    assert "nothing was written" in str(refused.value.detail)
    client.add_firewall_rule.assert_not_awaited()
    client.update_firewall_rule.assert_not_awaited()


async def test_an_opnsense_staged_rule_in_its_own_names_is_written() -> None:
    svc, client = _opnsense(GatewayOpnsenseFirewallService)
    rule = {
        "enabled": "0",
        "action": "block",
        "interface": "wan",
        "direction": "in",
        "ipprotocol": "inet",
        "protocol": "TCP",
        "source_net": "192.0.2.0/24",
        "destination_net": "any",
        "destination_port": "22",
        "description": "ssh",
    }
    change = _change("opnsense.firewall.rule", "create", rule)
    await svc.build_applier(change)(change)
    assert client.add_firewall_rule.await_args.args[0] == rule


@pytest.mark.parametrize(
    "feature", ["opnsense.vpn.wireguard.peer", "opnsense.vpn.wireguard.server"]
)
@pytest.mark.parametrize("operation", ["create", "update"])
async def test_an_opnsense_wireguard_entry_in_freesdns_names_is_refused(
    feature: str, operation: str
) -> None:
    svc, client = _opnsense(GatewayOpnsenseVpnService)
    target = "w-1" if operation == "update" else None
    change = _change(feature, operation, {"name": "p", "tunnel_address": "10.9.0.2/32"}, target)
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 400 and "tunnel_address" in str(refused.value.detail)
    for name in (
        "add_wireguard_peer",
        "update_wireguard_peer",
        "add_wireguard_server",
        "update_wireguard_server",
    ):
        getattr(client, name).assert_not_awaited()


async def test_an_opnsense_wireguard_peer_in_its_own_names_is_written() -> None:
    svc, client = _opnsense(GatewayOpnsenseVpnService)
    peer = {"enabled": "1", "name": "p", "pubkey": "k", "tunneladdress": "10.9.0.2/32"}
    change = _change("opnsense.vpn.wireguard.peer", "update", peer, "w-1")
    await svc.build_applier(change)(change)
    assert client.update_wireguard_peer.await_args.args[1] == peer


async def test_an_openwrt_port_forward_edit_writes_its_new_zone(monkeypatch) -> None:
    adapter = OpenWRTAdapter.__new__(OpenWRTAdapter)
    sent: dict[str, Any] = {}

    async def uci_update(_config, _type, _uuid, values, _service, **_kw) -> Any:
        sent.update(values)
        return SimpleNamespace(success=True)

    monkeypatch.setattr(adapter, "_uci_update", uci_update, raising=False)
    await adapter.update_port_forward("u-1", {"dest": "dmz", "enabled": True})
    assert (sent["dest"], sent["enabled"]) == ("dmz", "1")


def test_a_gateway_rule_edit_clears_a_match_field_sent_as_null() -> None:
    body = GatewayService._translate_rule_to_vendor(
        "opnsense",
        {"source_address": None, "dest_port": None, "action": None, "protocol": None},
        update=True,
    )
    assert body == {"source_net": "any", "destination_port": ""}


async def test_mikrotik_reordering_is_paused_before_any_move() -> None:
    svc, client = _mikrotik([{".id": "*1"}, {".id": "*2"}])
    svc._resolve_controller_or_gateway = AsyncMock(side_effect=AssertionError("connected"))
    change = _change("mikrotik.firewall.filter_reorder", "update", {"order": ["*2", "*1"]})
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 400 and "paused" in str(refused.value.detail)
    client.move_firewall_filter_rule.assert_not_awaited()


def _rule_adapter(device_rule: Any, *, read_ok: bool = True) -> MagicMock:
    adapter = MagicMock()
    read = SimpleNamespace(success=read_ok, data=device_rule)
    adapter.get_firewall_rule = AsyncMock(return_value=read)
    adapter.update_firewall_rule = AsyncMock(side_effect=AssertionError("the check writes"))
    return adapter


async def _check(vendor: str, device_rule: Any, payload: dict[str, Any], *, read_ok=True):
    adapter = _rule_adapter(device_rule, read_ok=read_ok)
    gw = SimpleNamespace(vendor=vendor)
    refusal, body = await GatewayService._check_rule_edit(gw, adapter, "5", payload)
    return refusal, body, adapter


@pytest.mark.parametrize(
    ("vendor", "field", "device_rule"),
    [
        ("mikrotik", "source_address", {".id": "*5", "src-address": "10.0.0.0/24"}),
        ("mikrotik", "dest_port", {".id": "*5", "dst-port": "443"}),
        ("pfsense", "source_port", {"id": 5, "source_port": "1024-65535"}),
        ("pfsense", "dest_port", {"id": 5, "destination": {"address": "10.0.0.1", "port": "22"}}),
    ],
)
async def test_a_clear_the_vendor_cannot_send_is_refused_while_the_device_holds_it(
    vendor: str, field: str, device_rule: dict[str, Any]
) -> None:
    refusal, _body, _adapter = await _check(vendor, device_rule, {field: None})
    assert refusal is not None and refusal.success is False
    assert refusal.error_code == "NOT_SUPPORTED"
    assert "nothing was written" in (refusal.error or "")


async def test_clearing_a_match_the_rule_never_had_edits_the_rest() -> None:
    payload = {"source_address": None, "source_port": "", "description": "web"}
    refusal, body, _adapter = await _check("mikrotik", {".id": "*5", "action": "drop"}, payload)
    assert refusal is None and body == {"comment": "web"}


async def test_a_rule_edit_is_refused_when_the_rule_cannot_be_read() -> None:
    refusal, _body, _adapter = await _check("pfsense", None, {"dest_port": None}, read_ok=False)
    assert refusal is not None and "nothing was written" in (refusal.error or "")


async def test_an_opnsense_clear_is_sent_without_a_read() -> None:
    refusal, body, adapter = await _check("opnsense", {}, {"source_address": None})
    adapter.get_firewall_rule.assert_not_awaited()
    assert refusal is None and body == {"source_net": "any"}


async def test_a_pfsense_address_clear_is_sent_as_any_without_a_read() -> None:
    refusal, body, adapter = await _check("pfsense", {}, {"dest_address": None})
    adapter.get_firewall_rule.assert_not_awaited()
    assert refusal is None and body == {"dst": "any"}


async def test_a_refused_clear_reaches_no_device_write() -> None:
    svc = GatewayService(MagicMock())
    svc._refuse_zoneless_rule = AsyncMock()
    adapter = _rule_adapter({".id": "*5", "src-address": "10.0.0.0/24"})
    adapter.update_firewall_rule = AsyncMock()
    gw = SimpleNamespace(vendor="mikrotik")

    async def gateway_write(*_a: Any, perform: Any, **_kw: Any) -> Any:
        return await perform(gw, adapter)

    svc._gateway_write = gateway_write
    with pytest.raises(HTTPException) as refused:
        await svc.update_live_firewall_rule(uuid4(), uuid4(), "*5", {"source_address": None})
    assert refused.value.status_code == 501
    adapter.update_firewall_rule.assert_not_awaited()


@pytest.mark.parametrize("cleared", [None, ""])
async def test_a_mikrotik_rule_edit_that_empties_a_match_is_refused(cleared: Any) -> None:
    svc, client = _mikrotik([{".id": "*1"}])
    client.update_firewall_filter_rule = AsyncMock(return_value={"ok": True})
    change = _change(
        "mikrotik.firewall.filter_rule",
        "update",
        {"src-address": cleared, **_CHANGED_ONLY},
        target="*1",
    )
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 400 and "nothing was written" in refused.value.detail
    client.update_firewall_filter_rule.assert_not_awaited()


async def test_a_mikrotik_rule_edit_may_empty_its_comment() -> None:
    svc, client = _mikrotik([{".id": "*1"}])
    client.update_firewall_filter_rule = AsyncMock(return_value={"ok": True})
    change = _change(
        "mikrotik.firewall.filter_rule", "update", {"comment": "", **_CHANGED_ONLY}, target="*1"
    )
    await svc.build_applier(change)(change)
    client.update_firewall_filter_rule.assert_awaited_once_with("*1", {"comment": ""}, force=True)


@pytest.mark.parametrize(
    ("ids", "deleted"),
    [
        (["1", "3"], ["3", "1"]),
        (["3", "1", "3"], ["3", "1"]),
        (["2", "10", "9"], ["10", "9", "2"]),
    ],
)
async def test_a_pfsense_bulk_delete_goes_from_the_highest_position(ids, deleted) -> None:
    svc = GatewayService(MagicMock())
    seen: list[str] = []
    adapter = MagicMock()

    async def delete(rid: str) -> Any:
        seen.append(rid)
        return SimpleNamespace(success=True)

    adapter.delete_firewall_rule = delete
    adapter.apply_firewall_changes = AsyncMock(return_value=SimpleNamespace(success=True))
    gw = SimpleNamespace(id=uuid4(), vendor="pfsense")

    async def gateway_write(*_a: Any, perform: Any, **_kw: Any) -> Any:
        return await perform(gw, adapter)

    svc._gateway_write = gateway_write
    out = await svc.bulk_rule_operation(uuid4(), uuid4(), "delete", ids)
    assert seen == deleted and out["total"] == len(deleted)


async def test_other_bulk_operations_keep_the_order_given() -> None:
    from app.modules.firewall.gateway_service import _bulk_order

    assert _bulk_order("opnsense", "delete", ["b", "a", "b"]) == ["b", "a"]
    assert _bulk_order("pfsense", "disable", ["1", "3"]) == ["1", "3"]


def test_fabric_block_ip_stages_a_block_unless_told_reject() -> None:
    from app.modules.firewall.module import _block_ip_payload

    staged = _block_ip_payload({"controller_id": "x", "source_net": " 203.0.113.9 "})
    assert staged["action"] == "block" and staged["interface"] == "wan"
    assert staged["source_net"] == "203.0.113.9"
    assert _block_ip_payload({"source_net": "203.0.113.9", "action": "reject"})["action"] == (
        "reject"
    )


@pytest.mark.parametrize(
    "payload",
    [
        {"source_net": "203.0.113.9", "action": "pass"},
        {"source_net": "any"},
        {"source_net": ""},
        {},
    ],
)
def test_fabric_block_ip_refuses_a_pass_or_no_source(payload: dict[str, Any]) -> None:
    from app.modules.firewall.module import _block_ip_payload

    with pytest.raises(ValueError):
        _block_ip_payload(payload)


# ---- 26.12.0 review ------------------------------------------------


@pytest.mark.parametrize(
    ("operation", "payload"),
    [
        # A "Block a source IP" change staged before 26.12.0: no action.
        ("create", {"source_net": "203.0.113.9", "interface": "wan"}),
        ("create", {"action": "", "source_net": "203.0.113.9"}),
        ("create", {"action": "allow", "source_net": "203.0.113.9"}),
        ("update", {"action": None}),
    ],
)
async def test_an_opnsense_rule_without_a_real_action_is_refused(
    operation: str, payload: dict[str, Any]
) -> None:
    svc, client = _opnsense(GatewayOpnsenseFirewallService)
    target = "r-1" if operation == "update" else None
    change = _change("opnsense.firewall.rule", operation, payload, target)
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 400 and "as pass" in refused.value.detail
    client.add_firewall_rule.assert_not_awaited()
    client.update_firewall_rule.assert_not_awaited()


async def test_an_opnsense_rule_edit_may_leave_the_action_out() -> None:
    svc, client = _opnsense(GatewayOpnsenseFirewallService)
    change = _change("opnsense.firewall.rule", "update", {"description": "web"}, "r-1")
    await svc.build_applier(change)(change)
    client.update_firewall_rule.assert_awaited_once_with("r-1", {"description": "web"}, force=True)


@pytest.mark.parametrize("mark", [None, "whole_form", ""])
async def test_a_mikrotik_rule_edit_staged_by_an_older_freesdn_is_refused(
    mark: str | None,
) -> None:
    svc, client = _mikrotik([{".id": "*1"}])
    client.update_firewall_filter_rule = AsyncMock(return_value={"ok": True})
    payload: dict[str, Any] = {"comment": "x", "action": "accept"}
    if mark is not None:
        payload["_edit_format"] = mark
    change = _change("mikrotik.firewall.filter_rule", "update", payload, target="*1")
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 409 and "older FreeSDN" in refused.value.detail
    client.update_firewall_filter_rule.assert_not_awaited()


@pytest.mark.parametrize(
    ("device_rule", "refused"),
    [
        ({".id": "*5", "action": "accept", "protocol": "tcp"}, True),
        ({".id": "*5", "action": "accept"}, False),
    ],
)
async def test_a_mikrotik_edit_to_any_protocol_is_checked_on_the_router(
    device_rule: dict[str, Any], refused: bool
) -> None:
    refusal, body, adapter = await _check(
        "mikrotik", device_rule, {"action": "block", "protocol": "any"}
    )
    adapter.get_firewall_rule.assert_awaited_once()
    assert (refusal is not None) is refused
    if refused:
        assert "protocol" in (refusal.error or "") and "nothing was written" in refusal.error
    else:
        assert body == {"action": "drop"}


@pytest.mark.parametrize("vendor", ["opnsense", "pfsense"])
async def test_any_protocol_is_sent_where_the_body_can_say_it(vendor: str) -> None:
    refusal, body, adapter = await _check(vendor, {}, {"protocol": "any"})
    adapter.get_firewall_rule.assert_not_awaited()
    assert refusal is None and "protocol" in body


async def test_a_null_protocol_names_nothing() -> None:
    refusal, body, adapter = await _check("mikrotik", {}, {"protocol": None, "description": "x"})
    adapter.get_firewall_rule.assert_not_awaited()
    assert refusal is None and body == {"comment": "x"}


@pytest.mark.parametrize("key", ["src_port", "dst_port"])
async def test_a_pfsense_port_read_in_the_model_spelling_counts(key: str) -> None:
    field = "source_port" if key == "src_port" else "dest_port"
    refusal, _body, _adapter = await _check("pfsense", {"id": 5, key: "22"}, {field: None})
    assert refusal is not None and refusal.error_code == "NOT_SUPPORTED"


@pytest.mark.parametrize(
    ("call", "args"),
    [
        ("toggle_live_firewall_rule", ("3", False)),
        ("update_live_firewall_rule", ("3", {"description": "x"})),
        ("delete_vendor_rule", ("3",)),
        ("bulk_rule_operation", ("delete", ["1", "3"])),
    ],
)
async def test_pfsense_rule_changes_by_position_are_paused(
    call: str, args: tuple[Any, ...], monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.services.device_writes as device_writes

    written = AsyncMock(side_effect=AssertionError("staged or written"))
    monkeypatch.setattr(device_writes, "write_through_staging", written)
    svc = GatewayService(MagicMock())
    svc._get_gw = AsyncMock(return_value=SimpleNamespace(id=uuid4(), vendor="pfsense"))
    with pytest.raises(Exception) as refused:
        await getattr(svc, call)(uuid4(), uuid4(), *args)
    assert "paused" in str(refused.value)
    written.assert_not_awaited()


async def test_a_pfsense_rule_create_is_not_paused(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.services.device_writes as device_writes

    written = AsyncMock(return_value=SimpleNamespace(success=True, data={}, error=None))
    monkeypatch.setattr(device_writes, "write_through_staging", written)
    svc = GatewayService(MagicMock())
    svc._get_gw = AsyncMock(
        return_value=SimpleNamespace(id=uuid4(), vendor="pfsense", org_id=uuid4(), site_id=None)
    )
    await svc._gateway_write(
        uuid4(),
        uuid4(),
        feature="firewall_rule",
        operation="create",
        payload={},
        perform=AsyncMock(),
    )
    written.assert_awaited_once()
