# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An applied write is recorded applied when its audit flush fails (G10-17).

The audit's savepoint first flushes the caller's state; a failure there is outside the
savepoint: the transaction is rolled back and the change row expired. The values the
recovery records were read from that row after the audit, which raised before the
recovery ran: the row stayed ``applying``, and the sweep later marked a write the
device had accepted as failed.
"""

from __future__ import annotations

import contextlib
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.models.core import Organization
from app.services.audit import AuditService
from tests.services.test_apply_change_outcome_unknown import (  # noqa: F401
    _device_took_a_write,
    _row,
    _write,
    scope,
    writable,
)


async def test_an_acknowledged_write_is_applied_when_its_audit_flush_fails(
    db_session,
    scope,  # noqa: F811
    writable,  # noqa: F811
    monkeypatch,
) -> None:
    org_id, taken_slug = scope.org.id, scope.org.slug

    async def _audit_flush_fails(self: AuditService, **_kwargs: Any) -> None:
        # A row the database refuses, flushed outside any savepoint: the whole
        # transaction rolls back and every row it held is expired.
        self.db.add(Organization(id=uuid4(), name="dup", slug=taken_slug))
        with contextlib.suppress(Exception):
            await self.db.flush()

    monkeypatch.setattr(AuditService, "log", _audit_flush_fails)

    async def _accepted() -> AdapterResult:
        await _device_took_a_write()
        return AdapterResult.ok({"id": "made-on-the-device"})

    with pytest.raises(Exception):  # noqa: B017 - the failed commit, raised after recovery
        await _write(db_session, scope, _accepted)

    row = await _row(db_session, org_id)
    assert row.status == "applied"
    assert row.applied_at is not None
    assert "made-on-the-device" in str(row.applied_response)
    assert "recovered to 'applied'" in (row.failure_reason or "")


async def test_an_acknowledged_write_is_applied_when_its_audit_call_raises(
    db_session,
    scope,  # noqa: F811
    writable,  # noqa: F811
    monkeypatch,
) -> None:
    """The audit call itself raises from that failed flush: its handler logged a value
    read from the expired row, which raised past the recovery, so the row stayed
    ``applying``."""
    org_id, taken_slug = scope.org.id, scope.org.slug

    async def _audit_raises(self: AuditService, **_kwargs: Any) -> None:
        self.db.add(Organization(id=uuid4(), name="dup", slug=taken_slug))
        await self.db.flush()

    monkeypatch.setattr(AuditService, "log", _audit_raises)

    async def _accepted() -> AdapterResult:
        await _device_took_a_write()
        return AdapterResult.ok({"id": "made-on-the-device"})

    with pytest.raises(Exception):  # noqa: B017 - the failed commit, raised after recovery
        await _write(db_session, scope, _accepted)

    row = await _row(db_session, org_id)
    assert row.status == "applied"
    assert "made-on-the-device" in str(row.applied_response)
    assert "recovered to 'applied'" in (row.failure_reason or "")
