# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Staged firewall changes keep the order and the state the operator asked for.

MikroTik reorder: each rule was moved before the next one in the list, front
to back, before that next one had been placed: from A, B, C the order B, C, A
came out C, B, A, so a pass rule could overtake the block meant to stop it.
OPNsense: its filter model has ``enabled`` and ignores ``disabled``, so a rule
staged with ``disabled`` went live when the change was applied.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services.adapter_mikrotik_firewall import GatewayMikrotikFirewallService
from app.services.adapter_opnsense_firewall import GatewayOpnsenseFirewallService


def _change(feature: str, operation: str, payload: dict[str, Any], target: str | None = None):
    return SimpleNamespace(
        feature=feature,
        operation=operation,
        payload=payload,
        target_id=target,
        controller_id=uuid4(),
        organization_id=uuid4(),
    )


def _wire(svc: Any, client: Any) -> None:
    async def resolve(*_a: Any, **_kw: Any) -> Any:
        return MagicMock()

    async def get_client(*_a: Any, **_kw: Any) -> Any:
        return client

    svc._get_controller = resolve
    svc._resolve_controller_or_gateway = resolve
    svc._get_client = get_client


@pytest.mark.parametrize(
    ("start", "wanted"),
    [
        (["A", "B", "C"], ["B", "C", "A"]),
        (["A", "B", "C"], ["C", "A", "B"]),
        (["A", "B", "C", "D"], ["D", "B", "A", "C"]),
        (["A", "B", "C"], ["A", "B", "C"]),
    ],
)
async def test_a_mikrotik_reorder_lands_in_the_order_asked(start, wanted) -> None:
    chain = list(start)

    async def move(rid: str, before: str | None, *, force: bool) -> dict[str, Any]:
        # RouterOS /move: the rule goes just before ``destination``, or last.
        chain.remove(rid)
        chain.insert(chain.index(before) if before else len(chain), rid)
        return {"ok": True}

    client = MagicMock()
    client.move_firewall_filter_rule = AsyncMock(side_effect=move)
    client.get_firewall_filter_rules = AsyncMock(return_value=[{".id": r} for r in start])
    svc = GatewayMikrotikFirewallService(MagicMock())
    _wire(svc, client)
    change = _change("mikrotik.firewall.filter_reorder", "update", {"order": wanted})
    # 26.12.0 pauses reordering (stale or partial orders, moves that fail half
    # way); the last-to-first placement stays for when it comes back.
    with pytest.raises(HTTPException):
        await svc.build_applier(change)(change)
    assert chain == start
    client.move_firewall_filter_rule.assert_not_awaited()


@pytest.mark.parametrize("operation", ["create", "update"])
async def test_an_opnsense_rule_staged_with_disabled_is_refused(operation: str) -> None:
    client = MagicMock()
    client.add_firewall_rule = AsyncMock()
    client.update_firewall_rule = AsyncMock()
    client.get_firewall_rules = AsyncMock(return_value={"rows": [{"uuid": "r-1"}]})
    client.close = AsyncMock(return_value=None)
    svc = GatewayOpnsenseFirewallService(MagicMock())
    _wire(svc, client)
    target = "r-1" if operation == "update" else None
    change = _change("opnsense.firewall.rule", operation, {"disabled": "1"}, target)
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 400 and "enabled" in str(refused.value.detail)
    client.add_firewall_rule.assert_not_awaited()
    client.update_firewall_rule.assert_not_awaited()
