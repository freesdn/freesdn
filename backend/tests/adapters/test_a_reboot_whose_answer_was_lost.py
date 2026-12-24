# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1184: a router that restarts at once often sends no answer to the reboot.

FreeSDN said "The reboot was refused" (MikroTik) or answered a plain failure (OpenWrt),
and kept no audit record of a reboot that may have been made. The adapters and their
clients are the real ones; only the wire is replaced.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import select

import app.core.runtime_flags as rf
from app.adapters.base import OUTCOME_UNKNOWN, AdapterResult
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.models.core import Organization
from app.models.security_audit import AuditLogRecord
from app.services.device_writes import audited_device_action

Answer = Callable[[httpx.Request], httpx.Response]


def _mikrotik(answer: Answer) -> Any:
    adapter = MikroTikAdapter(host="192.0.2.14", username="u", password="p")
    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(answer)
    )
    return adapter


def _openwrt(answer: Answer) -> Any:
    adapter = OpenWRTAdapter(host="192.0.2.15", username="u", password="p")
    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(answer)
    )
    # Logged in a moment ago.
    adapter._api._session_id = "0" * 32
    adapter._api._session_time = time.monotonic()
    return adapter


def _no_answer(request: httpx.Request) -> httpx.Response:
    raise httpx.ReadTimeout("no answer", request=request)


def _not_reached(request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("no route", request=request)


def _refused(request: httpx.Request) -> httpx.Response:
    if request.url.path != "/ubus":
        return httpx.Response(400, json={"error": 400, "message": "not allowed"})
    # ubus status 6: permission denied.
    return httpx.Response(200, json={"id": json.loads(request.content)["id"], "result": [6]})


async def _reboot(db: Any, monkeypatch: pytest.MonkeyPatch, adapter: Any) -> tuple[Any, int]:
    """The reboot's result as the page gets it, and the number of its audit records."""
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    org = Organization(name="reboots", slug=uuid4().hex)
    db.add(org)
    await db.commit()
    try:
        result: AdapterResult = await audited_device_action(
            db,
            action="reboot_device",
            target_type="gateway",
            target_id=uuid4(),
            target_name="router",
            organization_id=org.id,
            actor_id=None,
            perform=adapter.reboot_device,
        )
    finally:
        await adapter._api._client.aclose()
    records = await db.scalars(
        select(AuditLogRecord.id).where(
            AuditLogRecord.organization_id == org.id,
            AuditLogRecord.action == "device_action:reboot_device",
        )
    )
    return result, len(records.all())


@pytest.mark.parametrize("router", [_mikrotik, _openwrt])
async def test_a_reboot_without_an_answer_may_have_been_made(
    db_session: Any, monkeypatch: pytest.MonkeyPatch, router: Any
) -> None:
    result, records = await _reboot(db_session, monkeypatch, router(_no_answer))

    assert (result.success, result.error_code) == (False, OUTCOME_UNKNOWN)
    assert "may be restarting" in result.error and "refused" not in result.error
    assert records == 1


@pytest.mark.parametrize("answer", [_not_reached, _refused])
@pytest.mark.parametrize("router", [_mikrotik, _openwrt])
async def test_a_reboot_that_was_not_made_is_a_plain_failure(
    db_session: Any, monkeypatch: pytest.MonkeyPatch, router: Any, answer: Answer
) -> None:
    """The other half: refused, or never sent. Nothing happened, so nothing is recorded."""
    result, records = await _reboot(db_session, monkeypatch, router(answer))

    assert result.success is False
    assert result.error_code != OUTCOME_UNKNOWN and "may be restarting" not in result.error
    assert records == 0
