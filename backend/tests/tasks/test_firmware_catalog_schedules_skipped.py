# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The scheduled firmware check runs no catalog schedule while no executor is connected.

Each due schedule got a queued job that failed without trying a device, every period,
for as long as the schedule stayed on (SORT B44). The check now runs none of them and
says once how many enabled schedules it leaves.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.services.firmware import PersistentFirmwareService as Service
from app.tasks import firmware as firmware_tasks


class _Result:
    def __init__(self, rows: list[Any], count: int) -> None:
        self._rows, self._count = rows, count

    def scalars(self) -> Any:
        return SimpleNamespace(all=lambda: list(self._rows))

    def scalar_one(self) -> int:
        return self._count


class _Session:
    """Two enabled schedules, one of them due; the first list read (the old check's
    backfill of schedules with no next run) finds none."""

    def __init__(self, due: Any) -> None:
        self.due = due
        self.lists = 0

    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def execute(self, _statement: Any, *_args: Any, **_kwargs: Any) -> _Result:
        self.lists += 1
        return _Result([] if self.lists == 1 else [self.due], 2)

    async def commit(self) -> None:
        return None


@pytest.fixture
def check(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    due = SimpleNamespace(id="schedule-1")
    run: list[Any] = []
    dispatched: list[Any] = []

    async def run_now(_session: Any, schedule_id: Any) -> Any:
        run.append(schedule_id)
        return SimpleNamespace(id="job-1")

    monkeypatch.setattr(firmware_tasks, "AsyncSessionLocal", lambda: _Session(due))
    monkeypatch.setattr(firmware_tasks, "_SKIP_SAID", [], raising=False)
    monkeypatch.setattr(Service, "run_schedule_now", run_now)
    monkeypatch.setattr(
        firmware_tasks.run_firmware_upgrade, "delay", lambda job_id: dispatched.append(job_id)
    )
    said: list[str] = []

    def warning(message: str, *args: Any, **_kwargs: Any) -> None:
        said.append(message % args)

    monkeypatch.setattr(
        firmware_tasks,
        "logger",
        SimpleNamespace(warning=warning, info=lambda *_a, **_k: None, error=warning),
    )
    return SimpleNamespace(run=run, dispatched=dispatched, said=said)


def test_a_due_catalog_schedule_is_not_run(check: SimpleNamespace) -> None:
    first = firmware_tasks.check_scheduled_upgrades.run()
    second = firmware_tasks.check_scheduled_upgrades.run()

    assert check.run == [] and check.dispatched == []
    assert first == second == {"checked": 0, "triggered": 0, "skipped": 2}
    # Said once by this process, not every five minutes.
    assert len([line for line in check.said if "catalog schedule" in line]) == 1
