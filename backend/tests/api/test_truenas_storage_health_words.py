# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The Storage page, the health job and the events call the same things critical (E278).

Each had its own list of TrueNAS alert levels, and none knew EMERGENCY, the highest: the
page showed such an appliance as "ok". An ALERT was an error on the page and no event; a
pool that is UNAVAIL was "warning" on the page and "error" for the monitor.

Nor did any of them look at TrueNAS's own ``healthy`` flag, and a pool state none of them
knew was "ok" (E512).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.truenas.adapter import TrueNASAdapter
from app.adapters.truenas.models import Pool
from app.api.v1.endpoints import controllers
from app.modules.storage.health import summarize_health
from app.modules.storage.providers import _TrueNASProvider
from tests.api.test_truenas_storage_unused_disks import _InventoryAdapter


class _Nas(_InventoryAdapter):
    def __init__(self, status: str, levels: list[str], healthy: bool | None = None) -> None:
        super().__init__(None)
        self._status = status
        self._levels = levels
        self._healthy = status == "ONLINE" if healthy is None else healthy

    async def get_pools(self) -> list[Pool]:
        return [Pool(name="tank", status=self._status, healthy=self._healthy, topology={})]

    async def get_alerts(self) -> list[dict[str, Any]]:
        return [{"level": level, "klass": "X", "message": "m"} for level in self._levels]


async def _health(
    monkeypatch: pytest.MonkeyPatch, status: str, *levels: str, healthy: bool | None = None
) -> dict[str, Any]:
    ctrl = SimpleNamespace(id=uuid4(), type="truenas", name="nas", host="nas.lab")

    async def _fake(*_args: Any) -> tuple[Any, Any]:
        return ctrl, _Nas(status, list(levels), healthy)

    monkeypatch.setattr(controllers, "_get_controller_and_adapter", _fake)
    body = await controllers.get_controller_storage(ctrl.id, None, None)  # type: ignore[arg-type]
    return dict(body["health"])


@pytest.mark.parametrize(
    ("status", "levels", "word", "critical"),
    [
        ("ONLINE", ["EMERGENCY"], "error", 1),
        ("ONLINE", ["ALERT"], "error", 1),
        ("ONLINE", ["CRITICAL", "WARNING"], "error", 1),
        ("ONLINE", ["ERROR"], "warning", 1),
        ("ONLINE", ["WARNING"], "warning", 0),
        ("ONLINE", ["INFO"], "ok", 0),
        ("UNAVAIL", [], "error", 0),
        ("DEGRADED", [], "warning", 0),
        ("ONLINE", [], "ok", 0),
    ],
)
async def test_the_page_s_words(
    status: str, levels: list[str], word: str, critical: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E278."""
    health = await _health(monkeypatch, status, *levels)
    assert (health["status"], health["critical_alert_count"]) == (word, critical)


@pytest.mark.parametrize(
    ("status", "healthy"),
    [("ONLINE", False), ("SUSPENDED", False), ("SUSPENDED", True), ("UNKNOWN", True), ("", True)],
)
async def test_only_a_healthy_online_pool_is_ok(
    status: str, healthy: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E512: a warning on the page, in the appliance's own status and for the monitor,
    which names the pool and its state. Each said ok."""
    assert (await _health(monkeypatch, status, healthy=healthy))["status"] == "warning"

    adapter = TrueNASAdapter(host="192.0.2.9", api_key="k", verify_ssl=False)
    raw = {"id": 1, "name": "tank", "status": status, "healthy": healthy}
    adapter._api = _Pools([raw])
    assert (await adapter.get_device_status("nas"))["status"] == "warning"

    summary = summarize_health(await adapter.get_pools(), [], {})
    assert summary["status"] == "warning"
    assert summary["degraded_pools"] == ["tank"]


class _Pools:
    """An appliance that answers with these pools."""

    def __init__(self, pools: list[dict[str, Any]]) -> None:
        self._rows = pools

    async def list_pools(self) -> list[dict[str, Any]]:
        return self._rows

    async def get_system_info(self) -> dict[str, Any]:
        return {"version": "25.10.8"}


class _Unread:
    """An appliance whose alerts cannot be read just now."""

    async def list_pools(self) -> list[Any]:
        return []

    async def list_alerts(self) -> list[dict[str, Any]]:
        raise RuntimeError("socket closed")

    async def disconnect(self) -> None:
        return None


async def test_a_failed_alert_read_is_not_no_alerts(monkeypatch: pytest.MonkeyPatch) -> None:
    """E279: the monitor hears that the alerts were not read (None) and keeps what it knew;
    it got an empty list. The page's own read is the same one (E265)."""
    adapter = TrueNASAdapter(host="192.0.2.9", api_key="k", verify_ssl=False)
    adapter._api = _Unread()

    async def build(_ctrl: Any) -> TrueNASAdapter:
        return adapter

    monkeypatch.setattr("app.services.adapter_truenas_storage.build_truenas_adapter", build)
    assert await adapter.get_alerts() is None
    reading = await _TrueNASProvider().read(SimpleNamespace())
    assert reading.alerts is None
