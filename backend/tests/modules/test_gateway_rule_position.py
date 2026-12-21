# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A gateway rule's position (OPNsense ``sequence``).

Seen on the lab's OPNsense 26.7: a new rule goes after every existing one
(the last sequence plus 100), so a block rule made from the gateway page did
nothing for traffic an earlier rule already passed. The rule form now takes an
optional position, sent to OPNsense as ``sequence``; a vendor that would drop
it is refused before anything is staged.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.schemas import GatewayRulePushRequest


def _new(**fields: Any) -> dict[str, Any]:
    return GatewayRulePushRequest(action="deny", **fields).model_dump()


def _edit(**fields: Any) -> dict[str, Any]:
    return GatewayRulePushRequest(action="deny", **fields).model_dump(exclude_unset=True)


def test_a_new_opnsense_rule_takes_its_position() -> None:
    body = GatewayService._translate_rule_to_vendor("opnsense", _new(sequence=100))
    assert body["sequence"] == "100"


def test_without_a_position_opnsense_chooses() -> None:
    body = GatewayService._translate_rule_to_vendor("opnsense", _new())
    assert "sequence" not in body


def test_an_edit_that_moves_a_rule_sends_only_the_move() -> None:
    body = GatewayService._translate_rule_to_vendor("opnsense", {"sequence": 50}, update=True)
    assert body == {"sequence": "50"}
    # An edit that does not name a position leaves the rule where it is.
    body = GatewayService._translate_rule_to_vendor(
        "opnsense", _edit(description="web"), update=True
    )
    assert "sequence" not in body


@pytest.mark.parametrize("bad", [0, -1, 1_000_000])
def test_a_position_outside_opnsenses_range_is_refused(bad: int) -> None:
    with pytest.raises(ValidationError):
        GatewayRulePushRequest(action="deny", sequence=bad)


def _service(vendor: str) -> tuple[GatewayService, AsyncMock]:
    svc = GatewayService(SimpleNamespace())  # type: ignore[arg-type]
    gw = SimpleNamespace(id=uuid4(), vendor=vendor)

    async def _get_gw(*_a: Any, **_k: Any) -> Any:
        return gw

    svc._get_gw = _get_gw  # type: ignore[method-assign]
    write = AsyncMock(side_effect=AssertionError("nothing may be staged"))
    svc._gateway_write = write  # type: ignore[method-assign]
    return svc, write


@pytest.mark.parametrize("vendor", ["pfsense", "mikrotik"])
async def test_a_position_another_vendor_would_drop_is_refused(vendor: str) -> None:
    svc, write = _service(vendor)
    with pytest.raises(HTTPException) as refused:
        await svc.push_firewall_rule(uuid4(), uuid4(), _new(sequence=100))
    assert refused.value.status_code == 501
    assert "OPNsense only" in refused.value.detail
    with pytest.raises(HTTPException):
        await svc.update_live_firewall_rule(uuid4(), uuid4(), "r-1", {"sequence": 100})
    write.assert_not_awaited()


async def test_other_vendors_without_a_position_are_not_refused() -> None:
    svc, write = _service("pfsense")
    with pytest.raises(AssertionError, match="nothing may be staged"):
        await svc.push_firewall_rule(uuid4(), uuid4(), _new())
    write.assert_awaited_once()


async def test_opnsense_with_a_position_reaches_the_write() -> None:
    svc, write = _service("opnsense")
    with pytest.raises(AssertionError, match="nothing may be staged"):
        await svc.push_firewall_rule(uuid4(), uuid4(), _new(sequence=100))
    write.assert_awaited_once()
    assert write.await_args.kwargs["payload"]["sequence"] == 100
