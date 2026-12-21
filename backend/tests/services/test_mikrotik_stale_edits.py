# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A MikroTik rule edit staged from a rule the router changed since is not applied (D5).

The MikroTik tab stages a rule edit as the fields the operator changed; it is applied
later, maybe hours later. The tab may send the rule as it read it (``_opened``, the row
of its list, which passes through ``redact_secrets``): when the change is applied the
rule is read again, and a rule that differs (traffic counters aside) answers 409 with
nothing written. ``_opened`` never reaches the router and goes only with a rule edit.
An edit without it is applied as before. Rows are RouterOS's REST shape (``.id``,
dashed names, values as text), as recorded in mikrotik/write_firewall_gateway_clears.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.core.redaction import redact_secrets
from app.services.adapter_mikrotik_firewall import GatewayMikrotikFirewallService
from tests.services.test_mikrotik_edit_format import _MARK, _stage

RULE = {
    ".id": "*1",
    "chain": "input",
    "action": "accept",
    "protocol": "tcp",
    "dst-port": "22",
    "comment": "ssh",
    "disabled": "false",
    "dynamic": "false",
    "invalid": "false",
    "bytes": "1200",
    "packets": "10",
}
NAT = {
    ".id": "*7",
    "chain": "dstnat",
    "action": "dst-nat",
    "to-addresses": "192.0.2.50",
    "to-ports": "443",
    "bytes": "0",
    "packets": "0",
}


def _applier(
    feature: str, operation: str, payload: dict[str, Any], live: list[dict[str, Any]]
) -> tuple[Any, Any, Any]:
    svc = GatewayMikrotikFirewallService(MagicMock())
    client = MagicMock()
    for name in (
        "update_firewall_filter_rule",
        "add_firewall_filter_rule",
        "update_firewall_nat_rule",
    ):
        setattr(client, name, AsyncMock(return_value={"ok": True}))
    client.get_firewall_filter_rules = AsyncMock(return_value=live)
    client.get_firewall_nat_rules = AsyncMock(return_value=live)

    async def _resolve(*_a: Any, **_kw: Any) -> Any:
        return MagicMock()

    async def _client(*_a: Any, **_kw: Any) -> Any:
        return client

    svc._resolve_controller_or_gateway = _resolve  # type: ignore[method-assign]
    svc._get_client = _client  # type: ignore[method-assign]
    change = SimpleNamespace(
        feature=feature,
        operation=operation,
        payload=payload,
        target_id=live[0][".id"] if live and operation != "create" else None,
        controller_id=uuid4(),
        organization_id=uuid4(),
    )
    return svc, client, change


def _opened(row: dict[str, Any]) -> dict[str, Any]:
    """The row as the tab got it from its list."""
    return redact_secrets(dict(row))


async def test_an_unchanged_rule_is_written_without_the_row_it_opened() -> None:
    live = [{**RULE, "bytes": "98000", "packets": "731"}]  # traffic passed meanwhile
    edit = {"comment": "ssh admin", **_MARK, "_opened": _opened(RULE)}
    svc, client, change = _applier("mikrotik.firewall.filter_rule", "update", edit, live)

    await svc.build_applier(change)(change)

    client.update_firewall_filter_rule.assert_awaited_once_with(
        "*1", {"comment": "ssh admin"}, force=True
    )


@pytest.mark.parametrize(
    "now",
    [
        {**RULE, "action": "drop"},  # the field the edit leaves alone
        {**RULE, "comment": "ssh from the office"},  # the field the edit changes
        {k: v for k, v in RULE.items() if k != "dst-port"},  # a match removed
        {**RULE, "src-address": "198.51.100.0/24"},  # a match added
    ],
)
async def test_a_rule_changed_on_the_router_is_a_409_and_nothing_is_written(
    now: dict[str, Any],
) -> None:
    edit = {"comment": "ssh admin", **_MARK, "_opened": _opened(RULE)}
    svc, client, change = _applier("mikrotik.firewall.filter_rule", "update", edit, [now])

    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)

    assert refused.value.status_code == 409
    assert "changed on the router since you opened it" in refused.value.detail
    client.update_firewall_filter_rule.assert_not_awaited()


async def test_the_409_names_what_changed() -> None:
    edit = {"comment": "x", **_MARK, "_opened": _opened(RULE)}
    svc, _, change = _applier(
        "mikrotik.firewall.filter_rule", "update", edit, [{**RULE, "action": "drop"}]
    )

    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)

    assert "(action)" in refused.value.detail


async def test_a_value_the_list_masks_is_compared_masked() -> None:
    """The tab's list masks secret-named values; the live rule is compared masked too."""
    row = {**RULE, "password": "kept on the router"}
    edit = {"comment": "x", **_MARK, "_opened": _opened(row)}
    assert edit["_opened"]["password"] != row["password"]
    svc, client, change = _applier("mikrotik.firewall.filter_rule", "update", edit, [row])

    await svc.build_applier(change)(change)

    client.update_firewall_filter_rule.assert_awaited_once()


@pytest.mark.parametrize("changed", [False, True])
async def test_a_nat_rule_edit_is_checked_the_same_way(changed: bool) -> None:
    now = {**NAT, "to-ports": "8443"} if changed else {**NAT, "bytes": "5"}
    edit = {"comment": "web", **_MARK, "_opened": _opened(NAT)}
    svc, client, change = _applier("mikrotik.firewall.nat_rule", "update", edit, [now])

    if changed:
        with pytest.raises(HTTPException) as refused:
            await svc.build_applier(change)(change)
        assert refused.value.status_code == 409 and "(to-ports)" in refused.value.detail
        client.update_firewall_nat_rule.assert_not_awaited()
    else:
        await svc.build_applier(change)(change)
        client.update_firewall_nat_rule.assert_awaited_once_with(
            "*7", {"comment": "web"}, force=True
        )


@pytest.mark.parametrize("changed", [False, True])
async def test_a_mangle_rule_edit_is_checked_the_same_way(changed: bool) -> None:
    rule = {".id": "*3", "chain": "prerouting", "action": "mark-connection", "bytes": "9"}
    now = {**rule, "action": "mark-packet"} if changed else {**rule, "bytes": "90"}
    edit = {"comment": "qos", **_MARK, "_opened": _opened(rule)}
    svc, client, change = _applier("mikrotik.firewall.mangle_rule", "update", edit, [now])
    client.get_firewall_mangle_rules = AsyncMock(return_value=[now])
    client.update_firewall_mangle_rule = AsyncMock(return_value={"ok": True})

    if changed:
        with pytest.raises(HTTPException) as refused:
            await svc.build_applier(change)(change)
        assert refused.value.status_code == 409 and "(action)" in refused.value.detail
        client.update_firewall_mangle_rule.assert_not_awaited()
    else:
        await svc.build_applier(change)(change)
        client.update_firewall_mangle_rule.assert_awaited_once_with(
            "*3", {"comment": "qos"}, force=True
        )


async def test_a_clear_on_a_rule_changed_since_writes_nothing() -> None:
    """A clear goes through PATCH plus unset (``apply_rule_edit``), not the update call."""
    edit = {"dst-port": "", **_MARK, "_opened": _opened(RULE)}
    svc, client, change = _applier(
        "mikrotik.firewall.filter_rule", "update", edit, [{**RULE, "action": "drop"}]
    )
    client.patch = AsyncMock(return_value={"ok": True})
    client.unset_firewall_rule_property = AsyncMock(return_value={"ok": True})

    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)

    assert refused.value.status_code == 409
    client.patch.assert_not_awaited()
    client.unset_firewall_rule_property.assert_not_awaited()
    client.update_firewall_filter_rule.assert_not_awaited()


async def test_an_address_list_create_never_sends_the_marker_to_the_router() -> None:
    """Staging refuses it there; a row staged before that is cleaned too."""
    body = {"list": "blocked", "address": "203.0.113.9", "_opened": {"list": "blocked"}}
    svc, client, change = _applier("mikrotik.firewall.address_list", "create", body, [])
    client.add_firewall_address_list = AsyncMock(return_value={"ok": True})

    await svc.build_applier(change)(change)

    client.add_firewall_address_list.assert_awaited_once_with("blocked", "203.0.113.9", force=True)


async def test_an_edit_without_the_row_it_opened_is_applied_as_before() -> None:
    edit = {"comment": "ssh admin", **_MARK}
    svc, client, change = _applier(
        "mikrotik.firewall.filter_rule", "update", edit, [{**RULE, "action": "drop"}]
    )

    await svc.build_applier(change)(change)

    client.update_firewall_filter_rule.assert_awaited_once_with(
        "*1", {"comment": "ssh admin"}, force=True
    )


async def test_a_staged_opened_that_is_not_one_object_writes_nothing() -> None:
    edit = {"comment": "x", **_MARK, "_opened": "*1"}
    svc, client, change = _applier("mikrotik.firewall.filter_rule", "update", edit, [RULE])

    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)

    assert refused.value.status_code == 400
    client.update_firewall_filter_rule.assert_not_awaited()


async def test_a_create_never_sends_the_marker_to_the_router() -> None:
    """The stage route refuses it on a create; a row staged before that is cleaned."""
    body = {"chain": "input", "action": "accept", "_opened": {"chain": "input"}}
    svc, client, change = _applier("mikrotik.firewall.filter_rule", "create", body, [])

    await svc.build_applier(change)(change)

    client.add_firewall_filter_rule.assert_awaited_once_with(
        {"chain": "input", "action": "accept"}, force=True
    )


# ─── staging ─────────────────────────────────────────────────────────────────


async def test_a_rule_edit_is_staged_with_the_row_it_opened(monkeypatch) -> None:
    opened = {**_opened(RULE), "src-address": ""}  # an empty value in the row is not a clear
    staged = await _stage(
        "mikrotik.firewall.filter_rule",
        "update",
        {"comment": "x", **_MARK, "_opened": opened},
        monkeypatch,
    )

    assert staged == [{"comment": "x", **_MARK, "_opened": opened}]


@pytest.mark.parametrize(
    ("feature", "operation", "opened"),
    [
        ("mikrotik.firewall.filter_rule", "create", {"chain": "input"}),
        ("mikrotik.firewall.filter_rule", "delete", {"chain": "input"}),
        ("mikrotik.firewall.address_list", "update", {"list": "x"}),
        ("mikrotik.firewall.filter_rule", "update", "*1"),
        ("mikrotik.firewall.filter_rule", "update", [RULE]),
    ],
)
async def test_the_row_opened_is_refused_where_it_does_not_belong(
    feature: str, operation: str, opened: Any, monkeypatch
) -> None:
    payload = {"comment": "x", **_MARK, "_opened": opened}

    with pytest.raises(HTTPException) as refused:
        await _stage(feature, operation, payload, monkeypatch)

    assert refused.value.status_code == 400
    assert '"_opened"' in refused.value.detail
