# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What an automation's AI step sends to the provider holds no secret (E482): the prompt
itself is looked at, as it leaves for the provider. Real PostgreSQL.
"""

from __future__ import annotations

import contextlib
from typing import Any

import pytest

from app.services import automation_llm
from tests.modules.ai.test_ai_chat_answers import counter, server, warnings, world

__all__ = ["counter", "server", "warnings", "world"]

HIDDEN = "hunter2-canary"


async def _prompt(world: Any, monkeypatch: pytest.MonkeyPatch, data: Any, *paths: str) -> str:
    from app.modules.ai.governance import governance

    sent: dict[str, Any] = {}

    async def _execute(**kwargs: Any) -> dict[str, Any]:
        sent["text"] = governance._build_structured_prompt(
            kwargs["operation"], kwargs["input_data"]
        )
        return {"result": "ok"}

    @contextlib.asynccontextmanager
    async def _session() -> Any:
        yield world.db

    monkeypatch.setattr(governance, "execute_structured", _execute)
    monkeypatch.setattr("app.db.async_session_factory", _session)
    answer = await automation_llm.handle_llm_summarize(
        {
            "input_fields": list(paths),
            "__context__": {"organization_id": world.org.id, "trigger_data": data},
        }
    )
    assert answer.get("summary") == "ok", answer
    return str(sent["text"])


@pytest.mark.parametrize(
    "path",
    [
        "password",
        "device.password",
        "controller.api_key",
        "controller.apiKey",
        "controller.api-key",
        "auth.access_token",
        "webhook.auth_token",
        "integration.webhookToken",
        "integration.api-token",
        "ticket",
        "certificate",
        "ticket.password",
        "certificate.private_key",
        "certificate.key",
        "certificate.pem",
        "certificate.value",
        "certificate.files.key",
        "certificate.name.key",
        "ticket.value",
        "Ticket.Key",
        "wireguard.private_key",
        "snmp.community",
        "wifi.psk",
        "devices.0.password",
        "credentials.user",
    ],
)
async def test_a_path_that_names_a_secret_is_not_sent(world, monkeypatch, path) -> None:
    """E482: only its first part was compared with the blocked names."""
    data: Any = HIDDEN
    for part in reversed(path.split(".")):
        data = {part: data}
    text = await _prompt(world, monkeypatch, {**data, "name": "core-sw1"}, path, "name")
    assert HIDDEN not in text
    assert "core-sw1" in text


async def test_what_a_ticket_or_a_certificate_says_is_sent(world, monkeypatch) -> None:
    """Both names also name a secret, so an event about one could not be summarized."""
    data = {
        "ticket": {"title": "Printer offline", "priority": "high"},
        "certificate": {"expires_at": "2027-02-10"},
        "stream": {"profile_token": "profile_1"},
    }
    paths = [f"{name}.{key}" for name, fields in data.items() for key in fields]
    text = await _prompt(world, monkeypatch, data, *paths)
    for path in paths:
        name, key = path.split(".")
        assert f"{path}: {data[name][key]}" in text


@pytest.mark.parametrize(
    "value",
    [
        {"name": "core-sw1", "login": {"password": HIDDEN}},
        [{"name": "core-sw1", "apiKey": HIDDEN}],
        {"name": "core-sw1", "url": f"rtsp://admin:{HIDDEN}@192.0.2.5/live"},
    ],
)
async def test_the_secrets_inside_a_value_are_hidden(world, monkeypatch, value) -> None:
    text = await _prompt(world, monkeypatch, {"device": value}, "device")
    assert HIDDEN not in text
    assert "core-sw1" in text


async def test_a_text_that_may_hold_a_credential_is_hidden(world, monkeypatch) -> None:
    data = {"message": f"login failed, password={HIDDEN}", "device": {"status": "offline"}}
    text = await _prompt(world, monkeypatch, data, "message", "device.status")
    assert HIDDEN not in text
    assert "device.status: offline" in text
