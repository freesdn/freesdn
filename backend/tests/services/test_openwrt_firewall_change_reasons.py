# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What Pending changes and the gateway page say of an OpenWrt firewall change that the router
did not load (E2017): a change that was taken back was answered and kept as one of unknown
outcome, because the router had taken its writes."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import HTTPException

from app.adapters.exceptions import leaves_outcome_unknown
from app.services.adapter_openwrt_firewall import GatewayOpenWrtFirewallService
from app.services.adapter_staging import AdapterStagingService
from tests.adapters.test_openwrt_alias_vlan_writes import _writable
from tests.adapters.test_openwrt_refused_rules_are_taken_back import RULE, _Box, _on
from tests.services.test_apply_change_outcome_unknown import _row, _write, scope, writable

__all__ = ["_writable", "scope", "writable"]

OLDER = {".type": "rule", "name": "older", "target": "NOT A TARGET"}


async def _applied(db_session: Any, scope: Any, box: _Box, rule: dict[str, Any]) -> HTTPException:
    """The answer to a staged rule that is applied from Pending changes and fails."""
    service = GatewayOpenWrtFirewallService(db_session)

    async def _router(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(id=scope.ctrl.id)

    async def _adapter(*_args: Any, **_kwargs: Any) -> Any:
        return _on(box)

    service._resolve_controller_or_gateway = _router  # type: ignore[method-assign]
    service._get_adapter = _adapter  # type: ignore[method-assign]
    staging = AdapterStagingService(db_session)
    change = await staging.stage_change(
        organization_id=scope.org.id,
        controller_id=scope.ctrl.id,
        site_id=scope.site.id,
        feature="openwrt.firewall.rule",
        operation="create",
        payload=rule,
        actor_id=None,
    )
    with pytest.raises(HTTPException) as told:
        await staging.apply_change(
            change.id, force=True, confirmed=True, applier=service.build_applier(change)
        )
    return told.value


@pytest.mark.parametrize(
    ("there", "poison", "status", "words"),
    [
        ([], ("dest_port", "7788"), 400, "FreeSDN took it back"),
        ([OLDER], ("target", "NOT A TARGET"), 409, "was there before"),
    ],
)
async def test_a_change_that_was_taken_back_is_a_refusal_with_its_reason(
    db_session, scope, writable, there, poison, status, words
) -> None:
    org_id = scope.org.id
    box = _Box(*there)
    box.poison = poison
    told = await _applied(db_session, scope, box, RULE)
    assert (told.status_code, leaves_outcome_unknown(told)) == (status, False), told.detail
    assert words in str(told.detail)
    row = await _row(db_session, org_id)
    assert row.status == "failed"
    assert words in row.failure_reason and "UNKNOWN" not in row.failure_reason
    assert list(box.config["firewall"].values()) == there


async def test_a_change_that_stays_on_the_router_is_unresolved_with_its_reason(
    db_session, scope, writable
) -> None:
    org_id = scope.org.id
    box = _Box()
    box.poison, box.fails_at = ("dest_port", "7788"), "delete"
    told = await _applied(db_session, scope, box, RULE)
    assert leaves_outcome_unknown(told)
    row = await _row(db_session, org_id)
    assert row.status == "reconciliation_required"
    assert "could not take the change back: correct or delete it" in row.failure_reason
    assert "could not take the change back: correct or delete it" in str(told.detail)


async def test_the_gateway_page_gets_the_refusal_of_a_change_that_was_taken_back(
    db_session, scope, writable
) -> None:
    org_id = scope.org.id
    box = _Box()
    box.poison = ("name", "office")

    async def _alias() -> Any:
        return await _on(box).create_alias({"name": "office", "content": ["192.0.2.5"]})

    result = await _write(db_session, scope, _alias)
    assert (result.success, result.error_code) == (False, "INVALID_CONFIG"), result.error
    assert (await _row(db_session, org_id)).status == "failed"
    assert not box.config["firewall"]
