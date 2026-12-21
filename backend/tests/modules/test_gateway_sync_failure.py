# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A failed gateway sync answers 502 with the reason, and keeps its record.

``POST /firewall/gateways/{id}/sync`` answered 200 with ``{"status": "failed",
"error": ...}`` when the gateway could not be read, and had no response model, so the
UI read a failure as done (UI review, 2026-12-08). Now it answers as the gateway
writes do: 502 with the reason. The service has recorded the failure by then (the sync
log, the gateway's FAILED status), and a raised error rolls the request's session
back, so the route commits that record first.
"""

from __future__ import annotations

from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.core.dependencies import CurrentUser
from app.models.core import User
from app.modules.firewall import gateway_api
from app.modules.firewall.schemas import GatewaySyncResponse


class _Service:
    def __init__(self, result: dict) -> None:
        self.result = result
        self.db = AsyncMock()

    async def trigger_sync(self, *_a: object, **_k: object) -> dict:
        return dict(self.result)


def _user() -> CurrentUser:
    user = User(
        id=uuid4(),
        email="admin@example.invalid",
        organization_id=uuid4(),
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=["firewall.manage_rules"])


async def test_a_failed_sync_is_a_502_with_the_reason_and_keeps_its_record() -> None:
    svc = _Service({"status": "failed", "duration_ms": 812, "error": "Connection refused"})
    with pytest.raises(HTTPException) as caught:
        await gateway_api.trigger_sync(uuid4(), _user(), svc, None)
    assert caught.value.status_code == 502
    assert caught.value.detail == "The gateway sync failed: Connection refused"
    svc.db.commit.assert_awaited_once()


async def test_a_failure_without_a_reason_still_says_it_failed() -> None:
    svc = _Service({"status": "failed", "duration_ms": 5, "error": None})
    with pytest.raises(HTTPException) as caught:
        await gateway_api.trigger_sync(uuid4(), _user(), svc, None)
    assert caught.value.detail == "The gateway sync failed."


async def test_a_finished_sync_matches_its_response_model() -> None:
    done = {
        "status": "success",
        "duration_ms": 140,
        "full_sync_requested": True,
        "full_sync_performed": False,
        "hostname": "opnsense",
        "version": "26.7",
    }
    svc = _Service(done)
    answer = await gateway_api.trigger_sync(uuid4(), _user(), svc, None)
    assert GatewaySyncResponse.model_validate(answer).full_sync_performed is False
    svc.db.commit.assert_not_awaited()


@pytest.mark.parametrize("path", ["/bulk/reboot", "/bulk/provision"])
def test_the_bulk_phone_routes_declare_their_answer(path: str) -> None:
    from app.modules.voip.api import fleet_router
    from app.modules.voip.schemas import PhoneBulkOperationResponse

    route = next(r for r in fleet_router.routes if getattr(r, "path", "").endswith(path))
    assert route.response_model is PhoneBulkOperationResponse
