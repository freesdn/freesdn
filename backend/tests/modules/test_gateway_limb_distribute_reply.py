# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The limb distribution reply says which limbs failed, and a retry can name them.

``distribute_to_limbs`` reports ``partial_failure`` and ``failed_devices`` so the
operator sees an incomplete site and retries only the limbs that refused, with
``device_ids``. The route's reply model left both fields out (the reply read as a
clean run) and its request had no ``device_ids``, so the targeted retry could not be
asked for (gate 10 follow-up).
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.modules.gateway.api import reconciliation_api as api
from app.modules.gateway.services.reconciliation_service import DistributeResult


@pytest.fixture
def route(monkeypatch):
    monkeypatch.setattr(api, "_org_id", lambda _user: uuid4())
    monkeypatch.setattr(api, "assert_can_access_site", lambda *_a, **_k: None)
    failed = str(uuid4())
    svc = SimpleNamespace(
        distribute_to_limbs=AsyncMock(
            return_value=DistributeResult(
                distributed=1,
                failed=1,
                partial_failure=True,
                failed_devices=[failed],
                errors=["limb refused VLAN 30"],
            )
        )
    )
    roles = SimpleNamespace(get_role_map=AsyncMock(return_value=SimpleNamespace()))
    return svc, roles, failed


async def test_the_reply_names_the_failed_limbs(route) -> None:
    svc, roles, failed = route

    reply = await api.distribute_to_limbs(
        uuid4(), api.DistributeRequest(vlan_ids=[30]), SimpleNamespace(), svc, roles
    )

    assert reply.partial_failure is True
    assert reply.failed_devices == [failed]
    assert reply.failed == 1
    shown = reply.model_dump()
    assert shown["partial_failure"] is True and shown["failed_devices"] == [failed]


async def test_a_retry_reaches_only_the_limbs_it_names(route) -> None:
    svc, roles, failed = route

    await api.distribute_to_limbs(
        uuid4(),
        api.DistributeRequest.model_validate({"vlan_ids": [30], "device_ids": [failed]}),
        SimpleNamespace(),
        svc,
        roles,
    )

    sent = svc.distribute_to_limbs.await_args.kwargs
    assert [str(d) for d in sent["device_ids"]] == [failed]


def test_an_empty_retry_list_is_refused_not_read_as_every_limb() -> None:
    with pytest.raises(ValidationError):
        api.DistributeRequest.model_validate({"device_ids": []})
    assert api.DistributeRequest().device_ids is None
