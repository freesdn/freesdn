# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Queued changes to one object reach the device in the order they were made.

Two edits of one object applied newest first leave the older values on the device.
A Pending Changes drawer left open across the 26.12.0 upgrade still applied newest
first, and "Apply all" reads only the latest 500 rows, so the order cannot rest on
the page. ``apply_change`` refuses a queued change while an older change to the same
object (controller, feature, target, vendor site) is pending or being applied; the
refused change stays pending.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException

import app.core.runtime_flags as rf
from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.staging import AdapterPendingChange
from app.services.adapter_staging import AdapterStagingService

_T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)


@pytest_asyncio.fixture
async def scope(db_session):
    org = Organization(name="apply-order", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="c", site_id=site.id, controller_type="unifi", host="127.0.0.1", port=443
    )
    other = Controller(
        name="d", site_id=site.id, controller_type="unifi", host="127.0.0.2", port=443
    )
    db_session.add_all([ctrl, other])
    await db_session.commit()
    return SimpleNamespace(org=org, site=site, ctrl=ctrl, other=other)


async def _row(db_session, scope, minutes: int, **over: Any) -> AdapterPendingChange:
    values: dict[str, Any] = {
        "organization_id": scope.org.id,
        "controller_id": scope.ctrl.id,
        "site_id": scope.site.id,
        "feature": "dns.override",
        "operation": "update",
        "target_id": "host-1",
        "payload": {"value": minutes},
        "status": "pending",
        "created_at": _T0 + timedelta(minutes=minutes),
    }
    values.update(over)
    row = AdapterPendingChange(**values)
    db_session.add(row)
    await db_session.commit()
    return row


class _Device:
    def __init__(self) -> None:
        self.writes: list[Any] = []

    async def __call__(self, change: AdapterPendingChange) -> dict[str, Any]:
        self.writes.append(change.payload["value"])
        return {"ok": True}


async def _apply(db_session, row: AdapterPendingChange, device: _Device) -> AdapterPendingChange:
    return await AdapterStagingService(db_session).apply_change(
        row.id, force=True, confirmed=True, applier=device
    )


async def _status(db_session, row: AdapterPendingChange) -> str:
    await db_session.refresh(row)
    return row.status


async def test_the_newer_change_waits_for_the_older_one(db_session, scope) -> None:
    older = await _row(db_session, scope, 1)
    newer = await _row(db_session, scope, 2)
    device = _Device()

    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, newer, device)
    assert refused.value.status_code == 409
    assert "older change to the same dns.override (host-1)" in refused.value.detail
    assert "apply or discard it first" in refused.value.detail
    assert str(older.id) in refused.value.detail
    assert device.writes == []
    assert await _status(db_session, newer) == "pending"

    await _apply(db_session, older, device)
    await _apply(db_session, newer, device)
    assert device.writes == [1, 2]


async def test_a_discarded_or_finished_older_change_holds_nothing(db_session, scope) -> None:
    for status in ("discarded", "failed", "applied", "reconciliation_required"):
        await _row(db_session, scope, 1, status=status, target_id=f"host-{status}")
        newer = await _row(db_session, scope, 2, target_id=f"host-{status}")
        await _apply(db_session, newer, _Device())
        assert await _status(db_session, newer) == "applied", status


async def test_an_older_change_being_applied_holds_the_newer_one(db_session, scope) -> None:
    await _row(db_session, scope, 1, status="applying")
    newer = await _row(db_session, scope, 2)
    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, newer, _Device())
    assert refused.value.status_code == 409
    assert "is being applied now" in refused.value.detail
    assert await _status(db_session, newer) == "pending"


@pytest.mark.parametrize(
    "other",
    [
        {"target_id": "host-2"},
        {"feature": "dns.domain_override"},
        {"controller": "other"},
        {"omada_site_id": "site-b"},
    ],
)
async def test_another_object_holds_nothing(db_session, scope, other: dict[str, Any]) -> None:
    over = dict(other)
    if over.pop("controller", None):
        over["controller_id"] = scope.other.id
    await _row(db_session, scope, 1, **over)
    newer = await _row(db_session, scope, 2)
    await _apply(db_session, newer, _Device())
    assert await _status(db_session, newer) == "applied"


async def test_the_same_vendor_site_is_the_same_object(db_session, scope) -> None:
    await _row(db_session, scope, 1, omada_site_id="site-a")
    newer = await _row(db_session, scope, 2, omada_site_id="site-a")
    with pytest.raises(HTTPException) as refused:
        await _apply(db_session, newer, _Device())
    assert refused.value.status_code == 409


async def test_an_older_change_never_waits_for_a_newer_one(db_session, scope) -> None:
    older = await _row(db_session, scope, 1)
    await _row(db_session, scope, 2)
    device = _Device()
    await _apply(db_session, older, device)
    assert device.writes == [1]


async def test_changes_staged_together_are_not_ordered(db_session, scope) -> None:
    first = await _row(db_session, scope, 1)
    second = await _row(db_session, scope, 1)
    device = _Device()
    await _apply(db_session, second, device)
    await _apply(db_session, first, device)
    assert device.writes == [1, 1]


async def test_a_change_without_a_target_is_not_held(db_session, scope) -> None:
    await _row(db_session, scope, 1, operation="create", target_id=None)
    newer = await _row(db_session, scope, 2, operation="create", target_id=None)
    await _apply(db_session, newer, _Device())
    assert await _status(db_session, newer) == "applied"


async def test_a_direct_write_is_not_held(db_session, scope) -> None:
    # A write the request makes itself is never queued, so it is not ordered
    # against the queue (the drawer applies queued rows oldest first).
    await _row(db_session, scope, 1)
    calls: list[str] = []

    async def _perform() -> dict[str, Any]:
        calls.append("write")
        return {"ok": True}

    await AdapterStagingService(db_session).apply_now(
        organization_id=scope.org.id,
        controller_id=scope.ctrl.id,
        site_id=scope.site.id,
        feature="dns.override",
        operation="update",
        target_id="host-1",
        payload={"value": 3},
        perform=_perform,
        force=True,
        actor_id=None,
    )
    assert calls == ["write"]
