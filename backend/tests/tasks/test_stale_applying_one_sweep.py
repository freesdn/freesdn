# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""One scheduled sweep recovers stale ``applying`` rows (SORT B45).

Two minute-by-minute tasks swept the same rows: the shared one, which gives an apply that
sends a large file (a Proxmox ISO upload) two hours, and an older Omada-named one with five
minutes for every feature and an operator explanation of its own, so it took over an
upload still under way. The older one is no longer scheduled; a message for it that an
older beat queued runs the shared sweep.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.core.celery_app import celery_app
from app.services.adapter_staging import AdapterStagingService
from app.tasks import maintenance

SWEEPS = {
    "app.tasks.maintenance.cleanup_stale_applying_changes",
    "app.tasks.maintenance.reap_stuck_omada_pending_changes",
}


class _Session:
    """Records any statement a task runs itself (the shared sweep is replaced)."""

    def __init__(self) -> None:
        self.statements: list[Any] = []

    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def execute(self, statement: Any, *_args: Any, **_kwargs: Any) -> Any:
        self.statements.append(statement)
        return SimpleNamespace(rowcount=0)

    async def commit(self) -> None:
        return None

    async def rollback(self) -> None:
        return None


@pytest.fixture
def sweep(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    session = _Session()
    asked: list[Any] = []

    async def shared(_self: Any, organization_id: Any = None) -> int:
        asked.append(organization_id)
        return 0

    monkeypatch.setattr(maintenance, "AsyncSessionLocal", lambda: session)
    monkeypatch.setattr(AdapterStagingService, "_recover_stale_applying", shared)
    return SimpleNamespace(session=session, asked=asked)


def test_one_scheduled_entry_sweeps_stale_applying_rows() -> None:
    beat = celery_app.conf.beat_schedule
    entries = [name for name, entry in beat.items() if entry.get("task") in SWEEPS]

    assert entries == ["cleanup-stale-applying-changes"]


def test_a_queued_omada_reap_runs_the_shared_sweep(sweep: SimpleNamespace) -> None:
    """Every organization's, as the scheduled task runs it, and nothing of its own; run
    again, it asks the shared sweep again (which finds nothing more to move)."""
    first = maintenance.reap_stuck_omada_pending_changes.run(max_age_minutes=5)
    second = maintenance.reap_stuck_omada_pending_changes.run()

    assert sweep.asked == [None, None]
    assert sweep.session.statements == []
    assert first == second == {"success": True, "recovered": 0}


def test_the_scheduled_sweep_is_the_shared_one(sweep: SimpleNamespace) -> None:
    assert maintenance.cleanup_stale_applying_changes.run() == {
        "success": True,
        "recovered": 0,
    }
    assert sweep.asked == [None]
    assert sweep.session.statements == []
