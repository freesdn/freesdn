# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The phone health check hands every adopted phone to the rotation (R4).

It read at most 2,000 phones per lifecycle state, by name, before the rotation ordered
them (B37): a phone past the first 2,000 names was never polled, run after run. The check
now reads them all in pages; the rotation and the poll budget decide which are reached in
one run.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.core.crypto import encrypt_credential
from app.modules.voip import tasks
from tests.modules.test_voip_health_check_rotation import _MemRotation
from tests.modules.test_voip_phone_polling import _FakeSession

_LOGIN = {"web_password": encrypt_credential("pw")}


def _phones(count: int, state: str) -> list[Any]:
    return [
        SimpleNamespace(
            id=uuid4(),
            name=f"{state}-{n:05d}",
            ip_address=f"10.{n // 65536}.{n // 256 % 256}.{n % 256}",
            vendor="grandstream",
            settings=dict(_LOGIN),
            mac_address="00:0b:82:00:00:01",
            status="online",
            last_seen=None,
            lifecycle_state=state,
        )
        for n in range(count)
    ]


class _Service:
    """VoIPService.list_phones: by name, a page at ``offset``, and the total."""

    by_state: dict[str, list[Any]] = {}
    pages: list[tuple[str, int, int]] = []
    overlap = 0

    def __init__(self, _session: Any) -> None:
        pass

    async def list_phones(
        self, *, site_id: Any = None, lifecycle_state: Any = None, limit: int = 50, offset: int = 0
    ) -> tuple[list[Any], int]:
        rows = sorted(self.by_state.get(lifecycle_state, []), key=lambda p: p.name)
        self.pages.append((lifecycle_state, limit, offset))
        start = max(0, offset - self.overlap) if offset else 0
        return rows[start : offset + limit], len(rows)

    async def update_phone(self, *_a: Any, **_k: Any) -> None:
        return None


@pytest.fixture
def polled(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    import app.db.session as db_session
    import app.modules.voip.service as voip_service

    _Service.by_state, _Service.pages, _Service.overlap = {}, [], 0
    monkeypatch.setattr(db_session, "celery_session_factory", _FakeSession)
    monkeypatch.setattr(voip_service, "VoIPService", _Service)
    rotation = _MemRotation()
    monkeypatch.setattr(tasks, "_phone_rotation", lambda: rotation, raising=False)
    handed: list[Any] = []

    async def _poll(candidates: list, _budget: float) -> dict[int, Any]:
        handed.extend(c[0] for c in candidates)
        return {}

    monkeypatch.setattr(tasks, "_poll_phones", _poll)
    return handed


def test_a_phone_past_the_first_2000_names_is_handed_to_the_rotation(polled) -> None:
    """Fails on the old check: 2,000 of the 2,003 managed phones, never the last names."""
    managed, onboarding = _phones(2003, "managed"), _phones(2, "onboarding")
    _Service.by_state = {"managed": managed, "onboarding": onboarding}

    result = tasks.health_check()

    assert result["total"] == 2005
    assert {p.id for p in polled} == {p.id for p in managed + onboarding}
    assert len(polled) == 2005


def test_a_phone_two_pages_showed_is_polled_once(polled) -> None:
    """A page boundary that showed a phone twice (a phone added before it) hands it to
    the rotation once."""
    managed = _phones(2005, "managed")
    _Service.by_state = {"managed": managed}
    _Service.overlap = 3

    tasks.health_check()

    assert len(polled) == 2005
    assert {p.id for p in polled} == {p.id for p in managed}
    assert [(limit, offset) for state, limit, offset in _Service.pages if state == "managed"] == [
        (tasks.ADOPTED_PHONE_PAGE, 0),
        (tasks.ADOPTED_PHONE_PAGE, tasks.ADOPTED_PHONE_PAGE),
    ]
