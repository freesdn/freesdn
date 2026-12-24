# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""SORT F8: a plugin's new version installed on one API worker ran on the others only
after a restart. Their reconcile pass loaded a plugin only when it was not loaded at all,
so it went on starting the code it had loaded before. A pass now loads the code again
where the version in the database, or the install on disk, is not the one this worker
loaded: the old runtimes stop (their on_stop after the plugin's lifecycle lock), and the
new code starts.

The worker is a real :class:`PluginLoader`. The database is a stand-in holding the one
plugin row, and "another worker" is the test putting new files and a new row in place.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import FastAPI

from app.models.core import Organization
from app.models.plugins import InstalledPlugin
from app.plugins import loader as loader_module
from app.plugins import reconcile
from app.plugins.loader import PluginLoader
from app.plugins.reconcile import reconcile_plugins

PLUGIN = "reload-probe"

CODE = """
from app.plugins.sdk import FreeSDNPlugin


class ReloadProbe(FreeSDNPlugin):
    CODE = "{code}"

    async def on_stop(self, organization_id, db=None):
        self.stopped = True
        await super().on_stop(organization_id, db)
"""


class _Result:
    def __init__(self, rows: list[tuple[Any, ...]]) -> None:
        self._rows = rows

    def all(self) -> list[tuple[Any, ...]]:
        return list(self._rows)

    def one_or_none(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    def scalar_one_or_none(self) -> Any:
        return self._rows[0][0] if self._rows else None

    def scalars(self) -> _Result:
        return _Result([row[0] for row in self._rows])


class _Session:
    """The plugin's row as the last change left it (None: no row), one active
    organization, and none that turned the plugin off."""

    def __init__(self, row: SimpleNamespace | None, organization_id: UUID) -> None:
        self.row = row
        self.organization_id = organization_id

    async def execute(self, statement: Any) -> _Result:
        described = statement.column_descriptions
        entity = described[0]["entity"]
        if entity is InstalledPlugin:
            if self.row is None:
                return _Result([])
            if described[0]["name"] == "InstalledPlugin":
                return _Result([(self.row,)])
            return _Result([tuple(getattr(self.row, item["name"]) for item in described)])
        if entity is Organization:
            return _Result([(self.organization_id,)])
        return _Result([])

    async def commit(self) -> None:
        return None


def _install(root: Path, version: str, code: str) -> Path:
    """What an install on another worker leaves: a new directory, made beside the one
    before and put in its place."""
    directory = root / PLUGIN
    candidate = root / f".{PLUGIN}-candidate"
    candidate.mkdir()
    manifest = {"id": PLUGIN, "name": PLUGIN, "version": version, "class_name": "ReloadProbe"}
    (candidate / "plugin.yaml").write_text(json.dumps(manifest), encoding="utf-8")
    (candidate / "plugin.py").write_text(CODE.format(code=code), encoding="utf-8")
    previous = root / f".{PLUGIN}-previous"
    if directory.exists():
        directory.rename(previous)
    candidate.rename(directory)
    if previous.exists():
        shutil.rmtree(previous)
    return directory


@pytest.fixture(autouse=True)
def _no_failures_remembered(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reconcile, "_failed_at", {})
    monkeypatch.setattr(reconcile, "_slow", {})
    monkeypatch.setattr(reconcile, "_running", set())


@pytest.fixture
def reused_numbers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every directory put in place takes the numbers of the one before, as a new one
    can once the old one is gone: only the version or a forget tells them apart."""
    monkeypatch.setattr(loader_module, "install_identity", lambda _plugin_dir: (1, 1))


@pytest_asyncio.fixture
async def worker(tmp_path: Path) -> SimpleNamespace:
    """A worker that loaded version 1.0.0 and runs it for one organization."""
    organization_id = uuid4()
    directory = _install(tmp_path, "1.0.0", "v1")
    row = SimpleNamespace(
        plugin_id=PLUGIN,
        is_active=True,
        status="installed",
        version="1.0.0",
        plugin_dir=str(directory),
    )
    db = _Session(row, organization_id)
    loader = PluginLoader()
    await loader.load_plugin(PLUGIN, db)  # type: ignore[arg-type]
    first = await loader.start_for_org(PLUGIN, organization_id, db)  # type: ignore[arg-type]
    return SimpleNamespace(
        loader=loader, db=db, row=row, org=organization_id, first=first, root=tmp_path
    )


async def _pass(worker: SimpleNamespace) -> dict[str, int]:
    return await reconcile_plugins(worker.db, FastAPI(), worker.loader)  # type: ignore[arg-type]


def _running(worker: SimpleNamespace) -> Any:
    return worker.loader.get_active_for_org(PLUGIN, worker.org)


async def test_a_new_version_installed_on_another_worker_runs_here(worker) -> None:
    _install(worker.root, "2.0.0", "v2")
    worker.row.version = "2.0.0"

    counts = await _pass(worker)

    assert _running(worker).CODE == "v2"
    assert worker.first.CODE == "v1" and getattr(worker.first, "stopped", False) is True
    assert counts == {"stopped": 1, "started": 1, "failed": 0}
    # Loaded once: the next pass finds what it loaded and changes nothing.
    running = _running(worker)
    assert await _pass(worker) == {"stopped": 0, "started": 0, "failed": 0}
    assert _running(worker) is running


async def test_the_same_version_uploaded_again_runs_here_too(worker) -> None:
    _install(worker.root, "1.0.0", "v1-again")

    counts = await _pass(worker)

    assert _running(worker).CODE == "v1-again"
    assert counts == {"stopped": 1, "started": 1, "failed": 0}


async def test_a_pass_with_nothing_new_changes_nothing(worker) -> None:
    assert await _pass(worker) == {"stopped": 0, "started": 0, "failed": 0}
    assert _running(worker) is worker.first


async def test_the_old_runtimes_on_stop_runs_after_the_plugins_lock(
    worker, monkeypatch: pytest.MonkeyPatch
) -> None:
    held: list[bool] = []
    finish_stop = worker.loader.finish_stop

    async def recorded(plugin_id: str, organization_id: Any, runtime: Any, db: Any = None) -> None:
        held.append(worker.loader.lifecycle_lock(plugin_id).locked())
        await finish_stop(plugin_id, organization_id, runtime, db)

    monkeypatch.setattr(worker.loader, "finish_stop", recorded)
    _install(worker.root, "2.0.0", "v2")
    worker.row.version = "2.0.0"

    await _pass(worker)

    assert held == [False]


async def test_an_upgrade_under_way_on_another_worker_is_left_to_it(worker, monkeypatch) -> None:
    monkeypatch.setattr(loader_module, "PLUGIN_DIR", worker.root)
    _install(worker.root, "2.0.0", "v2")
    worker.row.version = "2.0.0"
    worker.row.status = "upgrading"

    # The lock on the folder that the other worker holds while its update runs.
    async with loader_module._update_under_way():
        assert await _pass(worker) == {"stopped": 0, "started": 0, "failed": 0}
    assert worker.row.status == "upgrading"
    assert _running(worker) is worker.first


async def test_a_plugin_whose_request_is_under_way_here_is_not_reloaded(worker) -> None:
    _install(worker.root, "2.0.0", "v2")
    worker.row.version = "2.0.0"
    lock = worker.loader.lifecycle_lock(PLUGIN)
    await lock.acquire()
    try:
        assert await _pass(worker) == {"stopped": 0, "started": 0, "failed": 0}
    finally:
        lock.release()
    assert _running(worker) is worker.first


async def test_a_new_version_that_cannot_load_here_leaves_the_old_one_running(
    worker, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [1000.0]
    monkeypatch.setattr(reconcile.time, "monotonic", lambda: now[0])
    directory = _install(worker.root, "2.0.0", "v2")
    (directory / "plugin.py").write_text("def broken(:\n", encoding="utf-8")
    worker.row.version = "2.0.0"

    assert await _pass(worker) == {"stopped": 0, "started": 0, "failed": 1}
    assert _running(worker) is worker.first

    now[0] += reconcile.RECONCILE_SECONDS
    assert await _pass(worker) == {"stopped": 0, "started": 0, "failed": 0}

    _install(worker.root, "2.0.1", "v2")
    worker.row.version = "2.0.1"
    now[0] += reconcile.RETRY_FAILED_SECONDS
    assert await _pass(worker) == {"stopped": 1, "started": 1, "failed": 0}
    assert _running(worker).CODE == "v2"


@pytest.mark.parametrize("left", ["uninstalled", "error"])
async def test_uninstalled_and_installed_again_at_the_same_version_runs_the_new_code(
    reused_numbers, worker, left: str
) -> None:
    """Its new directory can take the old one's numbers: the worker forgets what it
    loaded once it reads the plugin uninstalled, or left in error by a failed
    upgrade."""
    worker.row.status = left
    worker.row.is_active = False
    shutil.rmtree(worker.root / PLUGIN)

    assert (await _pass(worker))["stopped"] == 1
    assert _running(worker) is None

    _install(worker.root, "1.0.0", "v1-reinstalled")
    worker.row.status = "installed"
    worker.row.is_active = True

    assert await _pass(worker) == {"stopped": 0, "started": 1, "failed": 0}
    assert _running(worker).CODE == "v1-reinstalled"


async def test_a_plugin_whose_row_is_gone_is_forgotten_too(reused_numbers, worker) -> None:
    row = worker.db.row
    worker.db.row = None

    await _pass(worker)

    assert _running(worker) is None
    _install(worker.root, "1.0.0", "v1-again")
    worker.db.row = row
    assert await _pass(worker) == {"stopped": 0, "started": 1, "failed": 0}
    assert _running(worker).CODE == "v1-again"


async def test_a_plugin_disabled_and_enabled_again_is_not_loaded_again(
    reused_numbers, worker
) -> None:
    """Its files did not change: forgetting it would restart it for nothing."""
    worker.row.status = "disabled"
    worker.row.is_active = False
    assert (await _pass(worker))["stopped"] == 1

    worker.row.status = "installed"
    worker.row.is_active = True
    assert await _pass(worker) == {"stopped": 0, "started": 1, "failed": 0}
    assert type(_running(worker)) is type(worker.first)
