# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The Collector page shows the receivers of the process that actually listens.

Found on the lab (2026-12-10): with the dedicated ``collector`` container receiving,
``/collector/status`` read the API process's own manager, which does not listen in
that deployment, and the page said every receiver was stopped. The runner now
publishes its state to Valkey each poll, and the endpoint reports it while fresh.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from app.modules.collector import api as collector_api
from app.modules.collector import run as collector_run


class _Valkey:
    store: dict[str, tuple[str, int | None]] = {}

    async def set(self, key, value, ex=None):
        self.store[key] = (value, ex)

    async def get(self, key):
        item = self.store.get(key)
        return item[0] if item else None

    async def aclose(self):
        return None


@pytest.fixture
def valkey(monkeypatch):
    _Valkey.store = {}
    monkeypatch.setattr("app.core.redis_client.get_async_redis", lambda **_kw: _Valkey())
    return _Valkey.store


def _manager(running: bool):
    services = {
        "syslog": {"running": running, "port": 514 if running else None, "rejected": 0},
        "snmp_trap": {"running": running, "port": 162 if running else None, "rejected": 0},
        "netflow": {"running": False, "port": None, "rejected": 0, "dropped": 0},
    }
    return SimpleNamespace(status=lambda: services, event_stats=lambda: {"published": 3})


_ADMIN = SimpleNamespace(has_permission=lambda _perm: True)


async def test_the_runner_publishes_its_receivers_with_an_expiry(valkey):
    await collector_run._publish_status(_manager(True))
    raw, ttl = valkey[collector_run.STATUS_KEY]
    data = json.loads(raw)
    assert data["services"]["syslog"] == {"running": True, "port": 514, "rejected": 0}
    assert data["events"] == {"published": 3}
    assert ttl == collector_run.STATUS_TTL_SECONDS
    assert ttl > collector_run._POLL_INTERVAL_SECONDS


async def test_the_page_shows_the_listening_process(valkey, monkeypatch):
    """The API's own manager says stopped; the runner says running: the runner wins."""
    monkeypatch.setattr(
        "app.modules.collector.services.manager.get_collector_manager", lambda: _manager(False)
    )
    await collector_run._publish_status(_manager(True))
    body = await collector_api.collector_status(current_user=_ADMIN)
    assert body["services"]["syslog"]["running"] is True
    assert body["services"]["snmp_trap"]["port"] == 162
    assert body["events"] == {"published": 3}


async def test_without_a_runner_the_api_receivers_are_reported(valkey, monkeypatch):
    monkeypatch.setattr(
        "app.modules.collector.services.manager.get_collector_manager", lambda: _manager(False)
    )
    body = await collector_api.collector_status(current_user=_ADMIN)
    assert body["services"]["syslog"]["running"] is False
