# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A read the Omada controller refuses is not answered as "there is none" (E1399).

The firmware list, the firmware history, the controller's own log, the check of all devices
and the PoE schedules turned every error into an empty list. No lab controller serves the
history or the log, and both routes answered 200 with nothing in it.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.omada.exceptions import OmadaConnectionError, OmadaUnsupportedEndpointError
from app.api.v1.endpoints import controllers, switches

READS = [
    "get_firmware_list",
    "get_firmware_upgrade_log",
    "get_controller_logs",
    "batch_firmware_check",
    "get_poe_schedules",
]
ROUTES = ["get_firmware_list", "get_firmware_upgrade_log", "get_controller_logs"]


def _omada(read: str, answer: Any) -> OmadaAdapter:
    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id="site-1")
    adapter._ensure_site_id = AsyncMock(return_value="site-1")  # type: ignore[method-assign]
    side = {"side_effect": answer} if isinstance(answer, Exception) else {"return_value": answer}
    setattr(adapter._client, read, AsyncMock(**side))
    return adapter


@pytest.mark.parametrize("read", READS)
async def test_a_failed_read_is_not_an_empty_list(read: str) -> None:
    with pytest.raises(OmadaConnectionError):
        await getattr(_omada(read, OmadaConnectionError("no answer")), read)()


@pytest.mark.parametrize("read", READS)
async def test_an_empty_list_stays_an_empty_list(read: str) -> None:
    assert await getattr(_omada(read, []), read)() == []


class _Open:
    """The adapter as the routes use it, without a sign-in."""

    def __init__(self, inner: OmadaAdapter) -> None:
        self._inner = inner

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def __aenter__(self) -> _Open:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        return None


async def _ask(monkeypatch: pytest.MonkeyPatch, route: str, answer: Any) -> Any:
    async def _resolve(*_a: Any, **_k: Any) -> Any:
        return SimpleNamespace(type="omada"), _Open(_omada(route, answer))

    monkeypatch.setattr(controllers, "_get_controller_and_adapter", _resolve)
    more = {"limit": 100} if route == "get_controller_logs" else {}
    return await getattr(controllers, route)(
        uuid4(), session=AsyncMock(), current_user=SimpleNamespace(), **more
    )


@pytest.mark.parametrize("route", ROUTES)
async def test_the_route_says_what_the_controller_does_not_serve(monkeypatch, route) -> None:
    with pytest.raises(HTTPException) as refused:
        await _ask(monkeypatch, route, OmadaUnsupportedEndpointError("Unsupported request path."))
    assert refused.value.status_code == 501
    assert "omada" in str(refused.value.detail)


@pytest.mark.parametrize("route", ROUTES)
async def test_the_route_says_when_the_controller_did_not_answer(monkeypatch, route) -> None:
    with pytest.raises(HTTPException) as failed:
        await _ask(monkeypatch, route, OmadaConnectionError("no answer"))
    assert failed.value.status_code == 502


@pytest.mark.parametrize("route", ROUTES)
async def test_the_route_answers_none_when_there_is_none(monkeypatch, route) -> None:
    assert await _ask(monkeypatch, route, []) == []


async def test_the_poe_page_is_told_that_the_schedules_were_not_read(monkeypatch) -> None:
    async def _switch(*_a: Any, **_k: Any) -> Any:
        return SimpleNamespace(id=uuid4())

    async def _adapter(*_a: Any, **_k: Any) -> Any:
        return _Open(
            _omada("get_poe_schedules", OmadaUnsupportedEndpointError("Unsupported request path."))
        )

    monkeypatch.setattr(switches, "_get_switch", _switch)
    monkeypatch.setattr(switches, "_get_adapter_for_device", _adapter)
    monkeypatch.setattr(switches, "_org_id", lambda _user: uuid4())
    # The app's own handler answers this 501 (``capability_not_supported``).
    with pytest.raises(OmadaUnsupportedEndpointError):
        await switches.get_switch_poe_schedules(
            str(uuid4()), session=AsyncMock(), _user=SimpleNamespace()
        )
