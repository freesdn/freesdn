# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A VLAN distribution rollback, and a retry of a removal, are paused.

Found in review for 26.12.0: a rollback removed the VLAN by its number and name on
the devices, not what the distribution created, so it could remove a VLAN that
was there before (MikroTik reports an existing VLAN as created, and its bridge
row can carry other VLANs), follow a gateway edited to point at new hardware,
run for a failed distribution through the API, or run again from a completed
removal. A retry of a failed removal ran a fresh distribution. Both refuse now
with nothing written; the device is never contacted.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.modules.gateway.api import distribution_api as api


class _Svc:
    def __init__(self, record: Any) -> None:
        self.record = record
        self.called: list[str] = []

    async def get_distribution(self, _record_id: Any, *, org_id: Any) -> Any:
        return self.record

    async def retract_vlan(self, *args: Any, **kwargs: Any) -> Any:
        self.called.append("retract_vlan")

    async def distribute_vlan(self, *args: Any, **kwargs: Any) -> Any:
        self.called.append("distribute_vlan")


def _record(action: str, status: str) -> Any:
    return SimpleNamespace(id=uuid4(), site_id=uuid4(), action=action, status=status)


USER = SimpleNamespace(id=uuid4(), organization_id=uuid4())


@pytest.fixture(autouse=True)
def _site_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(api, "assert_can_access_site", lambda *_a, **_k: None)


@pytest.mark.parametrize(
    ("action", "status"),
    [("create", "completed"), ("create", "failed"), ("delete", "completed")],
)
async def test_a_rollback_removes_nothing(action: str, status: str) -> None:
    svc = _Svc(_record(action, status))
    with pytest.raises(HTTPException) as refused:
        await api.rollback_distribution(uuid4(), USER, svc)
    assert refused.value.status_code == 400
    assert "Nothing was removed" in refused.value.detail
    assert svc.called == []


async def test_a_rollback_of_an_unknown_record_is_still_a_404() -> None:
    with pytest.raises(HTTPException) as missing:
        await api.rollback_distribution(uuid4(), USER, _Svc(None))
    assert missing.value.status_code == 404


async def test_only_a_failed_distribution_is_retried() -> None:
    svc = _Svc(_record("create", "completed"))
    with pytest.raises(HTTPException) as refused:
        await api.retry_distribution(uuid4(), USER, svc, canon=None, roles=None)
    assert refused.value.status_code == 400
    assert "Only a failed distribution" in refused.value.detail
    assert svc.called == []


async def test_a_failed_removal_is_not_retried_as_a_distribution() -> None:
    svc = _Svc(_record("delete", "failed"))
    with pytest.raises(HTTPException) as refused:
        await api.retry_distribution(uuid4(), USER, svc, canon=None, roles=None)
    assert refused.value.status_code == 400
    assert "Nothing was written" in refused.value.detail
    assert svc.called == []
