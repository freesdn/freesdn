# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A phone reboot the phone or read-only mode refused is reported as not done.

a Grandstream reboot refused in read-only
mode returns a failed result; the single-phone task still answered "success" and the
bulk task counted it as succeeded.
"""

from __future__ import annotations

import contextlib
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.modules.voip import tasks


@pytest.fixture
def refused(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    from app.db import session as db_session_module
    from app.modules.voip.service import VoIPService
    from app.services import device_writes

    answer: dict[str, Any] = {"result": AdapterResult.fail(error="no", error_code="READ_ONLY")}
    session = MagicMock()

    async def _execute(*_a: Any, **_k: Any) -> Any:
        return SimpleNamespace(scalar_one_or_none=lambda: None)

    session.execute = _execute

    @contextlib.asynccontextmanager
    async def _factory() -> Any:
        yield session

    async def _phone(_self: Any, _pid: Any) -> Any:
        return SimpleNamespace(
            id=uuid4(),
            ip_address="192.0.2.30",
            mac_address="aa:bb:cc:dd:ee:30",
            site_id=None,
            vendor="grandstream",
        )

    async def _audited(*_a: Any, **_k: Any) -> Any:
        return answer["result"]

    monkeypatch.setattr(db_session_module, "celery_session_factory", _factory)
    monkeypatch.setattr(VoIPService, "get_phone", _phone)
    monkeypatch.setattr(tasks, "_phone_creds", lambda _phone: ("admin", "pw"))
    monkeypatch.setattr(tasks, "_phone_adapter", lambda *_a: MagicMock())
    monkeypatch.setattr(tasks, "_get_adapter", lambda *_a, **_k: MagicMock())
    monkeypatch.setattr(device_writes, "audited_device_action", _audited)
    return answer


def test_a_refused_reboot_is_not_reported_as_done(refused) -> None:
    result = tasks.reboot_phone(str(uuid4()))

    assert result["status"] == "error"
    assert result["error"] == "Reboot refused (READ_ONLY)"


def test_a_reboot_without_an_answer_is_not_called_refused(refused) -> None:
    """E1505: the phone may be restarting."""
    refused["result"] = AdapterResult.fail(error="no answer", error_code="OUTCOME_UNKNOWN")

    result = tasks.reboot_phone(str(uuid4()))

    assert result["status"] == "error"
    assert result["error"] == "It is not known whether the phone took the reboot"


def test_an_accepted_reboot_is_still_done(refused) -> None:
    refused["result"] = AdapterResult.ok(message="rebooting")

    assert tasks.reboot_phone(str(uuid4()))["status"] == "success"
