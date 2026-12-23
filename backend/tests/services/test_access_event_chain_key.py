# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The door events' chain after AUDIT_HMAC_KEY was set (E545): the events stored before
are signed with SECRET_KEY, and the check called the first of them modified."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.core.config import settings
from app.modules.access_control import service as access
from app.modules.access_control.models import AccessEvent


def _events(monkeypatch: pytest.MonkeyPatch, *keys: str | None) -> list[Any]:
    rows: list[Any] = []
    for number, key in enumerate(keys):
        monkeypatch.setattr(settings, "AUDIT_HMAC_KEY", key)
        event = AccessEvent(
            id=uuid4(),
            event_type="access_granted",
            timestamp=datetime.now(UTC) + timedelta(seconds=number),
        )
        event.prev_hash = rows[-1].row_hmac if rows else None
        event.row_hmac = access._compute_event_hmac(event.prev_hash, event)
        rows.append(event)
    return rows


async def _check(rows: list[Any]) -> dict[str, Any]:
    result = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: rows))
    db: Any = SimpleNamespace(execute=AsyncMock(return_value=result))
    return await access.AccessControlService(db, uuid4()).validate_event_chain()


async def test_events_from_before_the_key_was_set_are_still_checked(monkeypatch) -> None:
    rows = _events(monkeypatch, None, None, "new-key")
    assert (await _check(rows))["valid"] is True
    rows[0].event_type = "access_denied"
    answer = await _check(rows)
    assert (answer["valid"], answer["broken_at"]) == (False, str(rows[0].id))


async def test_an_event_after_the_change_needs_the_new_key(monkeypatch) -> None:
    rows = _events(monkeypatch, None, "new-key", None)
    monkeypatch.setattr(settings, "AUDIT_HMAC_KEY", "new-key")
    answer = await _check(rows)
    assert (answer["valid"], answer["broken_at"]) == (False, str(rows[2].id))
