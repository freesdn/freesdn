# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Gateway service ``_get_client`` error propagation
=================================================

Regression guard for the offline-controller **500-vs-502** bug.

``GatewayServiceBase._get_client`` builds the vendor adapter via the shared
pool. When the controller is unreachable the pool's ``get_or_create_shared``
raises ``AdapterConnectionError``. That typed exception MUST propagate so the
central handler in ``app.core.middleware`` maps it to **502 Bad Gateway**
(``tests/test_adapter_exception_mapping.py`` locks that status mapping).

The historical bug: a broad ``except Exception`` swallowed the
``AdapterConnectionError`` and the fallback path then called the *async*
``get_adapter`` synchronously with a mis-named ``controller_type=`` kwarg —
raising ``TypeError`` → the generic handler → an opaque **500** for *every*
offline controller (the gateway UI showed only "could not load" blobs). The
fallback was therefore dead code that fired on every unreachable connect.

These tests pin the fix:

1. A typed ``AdapterError`` from the pool re-raises unchanged (→ 502/504).
2. The pool-internal-bug fallback awaits ``get_adapter(adapter_type=...)``
   with the correct signature (and never the old ``controller_type=``).
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.pool import adapter_pool
from app.models.core import Controller
from app.services.adapter_base import GatewayServiceBase


def _omada_controller() -> Controller:
    """A minimal, local-mode Omada controller (creds in the config JSONB)."""
    return Controller(
        id=uuid4(),
        site_id=uuid4(),
        name="omada-down",
        controller_type="omada",
        host="10.0.0.1",
        port=443,
        use_ssl=True,
        verify_ssl=False,
        status="unknown",
        config={
            "username": "admin",
            "password": "plain-pw",
            "connection_mode": "local",
        },
    )


def _service() -> GatewayServiceBase:
    svc = GatewayServiceBase.__new__(GatewayServiceBase)
    svc.db = MagicMock()
    svc.staging = MagicMock()
    # Isolate the unit from host DNS / SSRF pinning — irrelevant to the
    # exception-propagation behaviour under test, and keeps it offline.
    svc._pin_controller_host = AsyncMock(  # type: ignore[method-assign]
        side_effect=lambda controller: controller.host
    )
    return svc


@pytest.mark.asyncio
async def test_unreachable_controller_reraises_adapter_connection_error(monkeypatch) -> None:
    """Pool raises ``AdapterConnectionError`` (offline controller) → it must
    propagate unchanged so the central handler returns 502 — NOT be swallowed
    by the broad ``except`` and turned into a TypeError-driven 500."""
    svc = _service()

    async def _boom(**kwargs):
        raise AdapterConnectionError("controller unreachable", adapter_id="omada")

    monkeypatch.setattr(adapter_pool, "get_or_create_shared", _boom)

    with pytest.raises(AdapterConnectionError):
        await svc._get_client(_omada_controller())


@pytest.mark.asyncio
async def test_pool_internal_bug_falls_back_with_correct_get_adapter_signature(
    monkeypatch,
) -> None:
    """A NON-adapter error from the pool (a genuine pool bug) falls back to a
    direct adapter. The fallback must AWAIT ``app.adapters.get_adapter`` and
    pass ``adapter_type=`` — never the historical, guaranteed-TypeError
    ``controller_type=``."""
    svc = _service()

    async def _pool_bug(**kwargs):
        raise RuntimeError("pool machinery exploded")

    monkeypatch.setattr(adapter_pool, "get_or_create_shared", _pool_bug)
    monkeypatch.setattr(adapter_pool, "adopt", AsyncMock())

    fake_client = SimpleNamespace(tag="fallback-client")
    fake_adapter = SimpleNamespace(_connected=True, client=fake_client)
    get_adapter_mock = AsyncMock(return_value=fake_adapter)
    monkeypatch.setattr("app.services.adapter_base.get_adapter", get_adapter_mock)

    client = await svc._get_client(_omada_controller())

    assert client is fake_client
    get_adapter_mock.assert_awaited_once()
    kwargs = get_adapter_mock.await_args.kwargs
    assert kwargs["adapter_type"] == "omada"
    assert "controller_type" not in kwargs


@pytest.mark.parametrize("change", ["host", "reach_revision"])
async def test_a_pooled_adapter_is_bound_to_the_settings_it_was_built_with(
    monkeypatch, change
) -> None:
    """the pool handed out a connection by
    controller id alone, so after a save moved the controller (in another process), a
    write that passed the reach check went to the old address. Each lookup names the
    settings it builds with; the pool retires a connection built with others."""
    svc = _service()
    seen: list[str | None] = []

    async def _shared(**kwargs):
        seen.append(kwargs.get("settings_key"))
        return SimpleNamespace(_connected=True, client=SimpleNamespace())

    monkeypatch.setattr(adapter_pool, "get_or_create_shared", _shared)
    controller = _omada_controller()
    controller.reach_revision = 1
    await svc._get_client(controller)
    await svc._get_client(controller)
    setattr(controller, change, "10.0.0.2" if change == "host" else 2)
    await svc._get_client(controller)

    assert None not in seen
    assert seen[0] == seen[1] != seen[2]
    assert "plain-pw" not in str(seen)


async def test_a_pooled_adapter_is_bound_to_the_address_it_connects_to(monkeypatch) -> None:
    """a controller saved by name with TLS
    verification off connects to the address the name resolved to. The name's DNS
    answer changed, the saved settings did not, and the pool handed out the connection
    to the old address."""
    svc = _service()
    seen: list[str | None] = []

    async def _shared(**kwargs):
        seen.append(kwargs.get("settings_key"))
        return SimpleNamespace(_connected=True, client=SimpleNamespace())

    monkeypatch.setattr(adapter_pool, "get_or_create_shared", _shared)
    svc._pin_controller_host = AsyncMock(  # type: ignore[method-assign]
        side_effect=["192.0.2.10", "192.0.2.10", "192.0.2.20"]
    )
    controller = _omada_controller()
    for _ in range(3):
        await svc._get_client(controller)

    assert seen[0] == seen[1] != seen[2]


async def test_a_fallback_adapter_is_adopted_with_its_settings(monkeypatch) -> None:
    """the fallback adapter was adopted with no
    settings key, so keyed lookups never reused it and logged in again beside it."""
    svc = _service()
    asked: list[str | None] = []

    async def _pool_bug(**kwargs):
        asked.append(kwargs.get("settings_key"))
        raise RuntimeError("pool machinery exploded")

    adopt = AsyncMock()
    monkeypatch.setattr(adapter_pool, "get_or_create_shared", _pool_bug)
    monkeypatch.setattr(adapter_pool, "adopt", adopt)
    fallback = SimpleNamespace(_connected=True, client=SimpleNamespace())
    monkeypatch.setattr("app.services.adapter_base.get_adapter", AsyncMock(return_value=fallback))

    await svc._get_client(_omada_controller())

    assert asked and asked[0] is not None
    assert adopt.await_args.kwargs["settings_key"] == asked[0]
