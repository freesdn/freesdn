# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A plugin route's own 404 is an answer, a plain ``def`` route runs (E405), and a reset
reaches every API worker and the metric (E423). The reset goes through a real Valkey.
"""

from __future__ import annotations

import threading
import time

import httpx
import pytest
from fastapi import APIRouter, FastAPI, HTTPException

from app.core import metrics
from app.plugins import supervision
from app.plugins.loader import _supervise_router
from app.plugins.supervision import PluginState, PluginSupervisor

PLUGIN = "route-probe"


@pytest.fixture
def sup(monkeypatch: pytest.MonkeyPatch) -> PluginSupervisor:
    from app.plugins import loader

    fresh = PluginSupervisor()
    monkeypatch.setattr(loader, "supervisor", fresh)
    monkeypatch.setattr(supervision, "supervisor", fresh)
    return fresh


def _client() -> httpx.AsyncClient:
    router = APIRouter()

    @router.get("/missing/{code}")
    async def missing(code: int) -> dict[str, str]:
        raise HTTPException(status_code=code, detail="the plugin says no")

    @router.get("/plain")
    def plain(word: str = "hi") -> dict[str, object]:
        return {"word": word, "main_thread": threading.current_thread() is threading.main_thread()}

    @router.get("/plain-missing")
    def plain_missing() -> dict[str, str]:
        raise HTTPException(status_code=404, detail="gone")

    _supervise_router(router, PLUGIN)
    app = FastAPI()
    app.include_router(router)
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False), base_url="http://t"
    )


@pytest.mark.parametrize("path", ["/missing/404", "/missing/422", "/plain-missing"])
async def test_a_plugins_own_refusal_does_not_quarantine_it(sup, path) -> None:
    """E405: five 404s in a row, and every route of the plugin answered 503."""
    async with _client() as client:
        codes = [(await client.get(path)).status_code for _ in range(8)]
    assert set(codes) == {404 if "404" in path or "plain" in path else 422}
    health = sup.health(PLUGIN).snapshot()
    assert health["state"] == PluginState.HEALTHY.value
    assert health["operations"]["route"]["errors"] == 0


async def test_a_plugins_server_error_still_counts(sup) -> None:
    async with _client() as client:
        codes = [(await client.get("/missing/500")).status_code for _ in range(8)]
    assert codes[0] == 500
    health = sup.health(PLUGIN).snapshot()
    assert health["operations"]["route"]["errors"] >= 5
    assert health["state"] == PluginState.QUARANTINED.value


async def test_a_plain_def_route_answers_from_the_threadpool(sup) -> None:
    """E405: its result was awaited, so every call of it was a 500."""
    async with _client() as client:
        reply = await client.get("/plain", params={"word": "there"})
    assert reply.status_code == 200
    assert reply.json() == {"word": "there", "main_thread": False}


# ── E423 ─────────────────────────────────────────────────────────────────────


async def _quarantine(sup: PluginSupervisor, plugin_id: str = PLUGIN) -> None:
    for _ in range(10):
        try:
            async with sup.guard(plugin_id, "event"):
                raise RuntimeError("always")
        except Exception:  # noqa: BLE001, S110 - the failures are the point
            pass
    assert sup.health(plugin_id).snapshot()["state"] == PluginState.QUARANTINED.value


def _metric() -> float:
    return metrics.plugin_quarantined.labels(plugin_id=PLUGIN)._value.get()


async def test_a_reset_on_one_worker_reaches_the_others(sup, monkeypatch) -> None:
    """E423: each worker has its own record, and only the one that served the request
    lifted the quarantine."""
    here, there = PluginSupervisor(), sup
    await _quarantine(here)
    await _quarantine(there)
    here.reset(PLUGIN)
    await supervision.share_reset(PLUGIN)
    await supervision.apply_shared_resets()  # the other worker's pass
    assert there.health(PLUGIN).snapshot()["state"] == PluginState.HEALTHY.value

    # One quarantined after the reset is not lifted by it.
    time.sleep(0.01)
    there.reset(PLUGIN)
    await _quarantine(there)
    await supervision.apply_shared_resets()
    assert there.health(PLUGIN).snapshot()["state"] == PluginState.QUARANTINED.value


async def test_the_quarantine_metric_comes_down(sup) -> None:
    """E423: it was only ever set to 1, so the dashboard showed a plugin that ran."""
    await _quarantine(sup)
    assert _metric() == 1
    sup.reset(PLUGIN)
    assert _metric() == 0

    await _quarantine(sup)
    sup.health(PLUGIN).quarantined_until = time.monotonic() - 1  # it ran out
    await supervision.apply_shared_resets()
    assert _metric() == 0
