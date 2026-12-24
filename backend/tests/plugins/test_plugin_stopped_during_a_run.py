# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A plugin turned off, updated or removed while its schedule runs (E930).

The stop took the runtime's context away under the run: it went on, broke at its next
SDK call, and the failure was recorded as the plugin's and counted towards its quarantine.
Now the stop ends the run.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.plugins.loader import plugin_loader
from app.plugins.scheduler import _Key, plugin_scheduler
from app.plugins.schema import PluginManifest
from app.plugins.sdk import FreeSDNPlugin
from app.plugins.supervision import supervisor
from tests.plugins.test_plugin_schedule_run_lease import (
    SCHEDULE,
    SharedValkey,
    _until,
    enabled_schedule,  # noqa: F401 - autouse, here as there
    preserve_health_status,  # noqa: F401 - autouse, here as there
)

MANIFEST = PluginManifest(
    id="stop-probe",
    name="Stop probe",
    version="1.0.0",
    class_name="Scanner",
    schedules=[SCHEDULE],
)


class Scanner(FreeSDNPlugin):
    """Uses its SDK context after a wait, as a plugin does between two vendor calls."""

    def __init__(self) -> None:
        super().__init__()
        self._plugin_manifest_data = MANIFEST
        self.ctx = SimpleNamespace(settings={"site": "HQ"})  # type: ignore[assignment]
        self.started = 0
        self.finished = 0
        self.answer = asyncio.Event()

    async def scan(self) -> None:
        self.started += 1
        await self.answer.wait()
        assert self.ctx.settings["site"]
        self.finished += 1


@pytest.fixture
def running(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    """The appliance's own scheduler and loader, with one plugin of two organizations."""
    plugin_id = "stop-probe-" + uuid4().hex[:8]
    orgs = uuid4(), uuid4()
    monkeypatch.setattr(plugin_scheduler, "_redis", SharedValkey())
    monkeypatch.setattr(plugin_scheduler, "_inflight", type(plugin_scheduler._inflight)())
    monkeypatch.setattr(plugin_loader, "_active", {(plugin_id, org): Scanner() for org in orgs})
    yield SimpleNamespace(id=plugin_id, orgs=orgs)
    for org in orgs:
        plugin_scheduler._stats.pop(_Key(plugin_id, org, SCHEDULE.name).tuple(), None)


def _last(plugin: Any, org: UUID) -> dict[str, Any]:
    return plugin_scheduler.stats(plugin.id, org)["probe"]


@pytest.mark.parametrize("stop", ["organization", "everywhere", "replaced"])
async def test_a_stop_ends_the_run_and_does_not_blame_the_plugin(running: Any, stop: str) -> None:
    """E930, for each way a runtime is taken out: a disable for the organization, an
    update or uninstall, and a start another one overtook."""
    org = running.orgs[0]
    runtime = plugin_loader.get_active_for_org(running.id, org)
    assert isinstance(runtime, Scanner)
    await plugin_scheduler._tick()
    await _until(lambda: runtime.started == 1)
    runs = list(plugin_scheduler._inflight)

    if stop == "organization":
        assert await plugin_loader.stop_for_org(running.id, org) is True
    elif stop == "everywhere":
        await plugin_loader.stop_plugin_everywhere(running.id)
    else:
        assert plugin_loader.detach_if_current(running.id, org, runtime)
        await plugin_loader.finish_stop(running.id, org, runtime)
    assert runtime.ctx is None
    runtime.answer.set()  # the vendor's answer comes after the stop

    await _until(lambda: _recorded(running, org))
    last = _last(running, org)
    assert last["last"]["status"] == "cancelled"
    assert "turned off" in last["last"]["error"]
    assert last["failures"] == 0
    assert supervisor.health(running.id).op("schedule").errors == 0
    assert runtime.finished == 0
    await _release(running, runs)


def _recorded(plugin: Any, org: UUID) -> bool:
    return "probe" in plugin_scheduler.stats(plugin.id, org)


async def _release(plugin: Any, runs: list[Any]) -> None:
    for (plugin_id, _org), runtime in plugin_loader.get_active().items():
        if plugin_id == plugin.id:
            runtime.answer.set()  # type: ignore[attr-defined]
    await asyncio.gather(*runs, return_exceptions=True)


async def test_another_organizations_run_goes_on(running: Any) -> None:
    here, there = running.orgs
    stopped = plugin_loader.get_active_for_org(running.id, here)
    other = plugin_loader.get_active_for_org(running.id, there)
    assert isinstance(stopped, Scanner) and isinstance(other, Scanner)
    await plugin_scheduler._tick()
    await _until(lambda: other.started == 1)
    runs = list(plugin_scheduler._inflight)

    await plugin_loader.stop_for_org(running.id, here)
    stopped.answer.set()
    other.answer.set()
    await asyncio.gather(*runs, return_exceptions=True)
    assert other.finished == 1
    assert _last(running, there)["last"]["status"] == "ok"


async def test_the_next_runtime_can_run_the_schedule(running: Any) -> None:
    """The ended run leaves neither its lease nor its place behind."""
    org = running.orgs[0]
    first = plugin_loader.get_active_for_org(running.id, org)
    assert isinstance(first, Scanner)
    await plugin_scheduler._tick()
    await _until(lambda: first.started == 1)
    runs = list(plugin_scheduler._inflight)
    await plugin_loader.stop_for_org(running.id, org)
    first.answer.set()
    await _until(lambda: _recorded(running, org))

    key = _Key(running.id, org, SCHEDULE.name)
    assert key.tuple() not in plugin_scheduler._running
    assert await plugin_scheduler._take_lease(key), "the lease outlived its run"
    await _release(running, runs)


async def test_a_runtime_stopped_during_the_claim_is_not_run(
    running: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The claim and the lease are awaited: a stop in between left a run to start on a
    runtime without its context."""
    org = running.orgs[0]
    runtime = plugin_loader.get_active_for_org(running.id, org)
    assert isinstance(runtime, Scanner)
    take = plugin_scheduler._take_lease

    async def stopped_meanwhile(key: _Key) -> str | None:
        lease = await take(key)
        if key.organization_id == org:
            await plugin_loader.stop_for_org(running.id, org)
        return lease

    monkeypatch.setattr(plugin_scheduler, "_take_lease", stopped_meanwhile)
    await plugin_scheduler._tick()
    runs = list(plugin_scheduler._inflight)
    await asyncio.sleep(0.05)
    assert runtime.started == 0
    for run in runs:
        run.cancel()
    await asyncio.gather(*runs, return_exceptions=True)
