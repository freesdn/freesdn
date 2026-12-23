# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An error's text in an event is judged where events go out (SORT E88).

An event reaches the browser, webhooks, plugins and automations. An error text in it can
be a device's own words, which may quote a login.
"""

from __future__ import annotations

import json
from typing import Any

from app.core.events import Event, EventBus, EventCategory
from app.core.url_secrets import REPLY_TEXT_HIDDEN


async def _published(payload: dict[str, Any], monkeypatch: Any) -> tuple[dict[str, Any], Any]:
    """What this process's subscribers get, and what goes to the other processes."""
    bus = EventBus()
    local: list[Event] = []
    remote: list[str] = []

    async def _dispatch(event: Event) -> None:
        local.append(event)

    async def _fan_out(channel: str, body: str) -> int:
        remote.append(body)
        return 1

    monkeypatch.setattr(bus, "_dispatch_local", _dispatch)
    monkeypatch.setattr(bus, "_fan_out", _fan_out)
    event = Event(event_type="x.failed", category=EventCategory.SYSTEM, payload=payload)
    await bus.publish(event, fanout_required=True)
    return local[0].payload, json.loads(remote[0])["payload"]


async def test_an_error_text_that_may_hold_a_credential_is_hidden(monkeypatch: Any) -> None:
    quoted = "GET https://admin:hunter2@10.0.0.1/ failed"
    for name in ("error", "failure_reason", "last_error", "reason", "detail", "error_message"):
        local, remote = await _published({name: quoted}, monkeypatch)
        assert local == remote == {name: REPLY_TEXT_HIDDEN}


async def test_error_texts_inside_lists_and_records_are_judged_too(monkeypatch: Any) -> None:
    local, remote = await _published(
        {
            "result": {"errors": ["site a: timed out", "password=hunter2"]},
            "devices": [{"name": "sw1", "error": "token=abc"}],
        },
        monkeypatch,
    )
    assert local == remote
    assert "hunter2" not in json.dumps(remote) and "abc" not in json.dumps(remote)
    assert remote["result"]["errors"][0] == "site a: timed out"
    assert remote["devices"][0]["name"] == "sw1"


async def test_what_is_nested_too_deep_to_judge_is_hidden(monkeypatch: Any) -> None:
    deep: dict[str, Any] = {"error": "password=hunter2"}
    for _ in range(40):
        deep = {"inner": deep}
    local, remote = await _published({"device_id": "d1", "result": deep}, monkeypatch)
    assert local == remote and remote["device_id"] == "d1"
    assert "hunter2" not in json.dumps(remote) and REPLY_TEXT_HIDDEN in json.dumps(remote)


async def test_everything_else_is_sent_as_it_is(monkeypatch: Any) -> None:
    payload = {
        "device_id": "d1",
        "name": "password: reset desk",
        "reason": "manual",
        "error": None,
        "errors": [],
        "count": 3,
    }
    local, remote = await _published(dict(payload), monkeypatch)
    assert local == remote == payload
