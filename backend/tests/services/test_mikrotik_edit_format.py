# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik rule edits say they name only the fields to change.

26.12.0 stages a MikroTik rule edit as the fields the operator changed; older
versions, and a page loaded before the upgrade, sent the whole form, the
action included, so applying one could undo a change made on the router since.
The page marks its edits (``_edit_format``); the endpoint refuses an unmarked
rule edit and the applier refuses an unmarked row, and the mark never reaches
the router.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services.adapter_mikrotik_firewall import (
    CHANGED_FIELDS,
    EDIT_FORMAT_FIELD,
    GatewayMikrotikFirewallService,
)

_MARK = {EDIT_FORMAT_FIELD: CHANGED_FIELDS}


async def _stage(
    feature: str, operation: str, payload: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> list[dict[str, Any]]:
    import app.api.v1.endpoints.adapter_mikrotik_firewall as endpoint
    from app.schemas.gateway_vpn import PendingChangeRequest

    staged: list[dict[str, Any]] = []

    async def stage_change(_self: Any, **kw: Any) -> Any:
        staged.append(kw["payload"])
        return SimpleNamespace()

    monkeypatch.setattr(endpoint.GatewayMikrotikFirewallService, "stage_change", stage_change)
    monkeypatch.setattr(
        endpoint.PendingChangeResponse, "from_model", classmethod(lambda _cls, m: m)
    )
    user = SimpleNamespace(organization_id=uuid4(), id=uuid4())
    await endpoint.stage_mikrotik_firewall_change(
        uuid4(),
        feature,
        operation,
        PendingChangeRequest(payload=payload, target_id="*1"),
        user,
        AsyncMock(),
    )
    return staged


@pytest.mark.parametrize(
    "feature",
    [
        "mikrotik.firewall.filter_rule",
        "mikrotik.firewall.nat_rule",
        "mikrotik.firewall.mangle_rule",
    ],
)
async def test_an_edit_from_a_page_loaded_before_the_upgrade_is_refused(
    feature: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    whole_form = {"comment": "ssh", "action": "accept", "chain": "input", "src-address": ""}
    with pytest.raises(HTTPException) as refused:
        await _stage(feature, "update", whole_form, monkeypatch)
    assert refused.value.status_code == 400
    assert "reload the page" in refused.value.detail


async def test_a_marked_edit_is_staged_with_its_mark(monkeypatch: pytest.MonkeyPatch) -> None:
    staged = await _stage(
        "mikrotik.firewall.filter_rule", "update", {"comment": "ssh", **_MARK}, monkeypatch
    )
    assert staged == [{"comment": "ssh", **_MARK}]


@pytest.mark.parametrize(
    ("feature", "operation"),
    [
        ("mikrotik.firewall.filter_rule", "create"),
        ("mikrotik.firewall.filter_rule", "delete"),
        ("mikrotik.firewall.address_list", "update"),
    ],
)
async def test_only_rule_edits_need_the_mark(
    feature: str, operation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    staged = await _stage(feature, operation, {"comment": "x"}, monkeypatch)
    assert staged == [{"comment": "x"}]


def _applier(payload: dict[str, Any], operation: str = "update") -> tuple[Any, Any, Any]:
    svc = GatewayMikrotikFirewallService(MagicMock())
    client = MagicMock()
    client.update_firewall_filter_rule = AsyncMock(return_value={"ok": True})
    client.add_firewall_filter_rule = AsyncMock(return_value={"ok": True})
    client.get_firewall_filter_rules = AsyncMock(return_value=[{".id": "*1"}])

    async def _resolve(*_a: Any, **_kw: Any) -> Any:
        return MagicMock()

    async def _client(*_a: Any, **_kw: Any) -> Any:
        return client

    svc._resolve_controller_or_gateway = _resolve  # type: ignore[method-assign]
    svc._get_client = _client  # type: ignore[method-assign]
    change = SimpleNamespace(
        feature="mikrotik.firewall.filter_rule",
        operation=operation,
        payload=payload,
        target_id="*1" if operation != "create" else None,
        controller_id=uuid4(),
        organization_id=uuid4(),
    )
    return svc, client, change


async def test_the_mark_never_reaches_the_router() -> None:
    svc, client, change = _applier({"comment": "ssh", **_MARK})
    await svc.build_applier(change)(change)
    client.update_firewall_filter_rule.assert_awaited_once_with(
        "*1", {"comment": "ssh"}, force=True
    )


async def test_an_unmarked_staged_edit_is_refused_at_apply() -> None:
    svc, client, change = _applier({"comment": "ssh", "action": "accept"})
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 409 and "older FreeSDN" in refused.value.detail
    client.update_firewall_filter_rule.assert_not_awaited()
