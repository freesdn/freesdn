"""A restore cancelled after its job was saved marks the job failed (baseline B21).

asyncio.CancelledError is no Exception: the restore's ``except Exception`` never saw the
monthly validation's per-org timeout, and the dry run's job read in_progress for good
while the validation reported a timeout.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.modules.backup.models import BackupStatus
from app.services.backup import BackupService


class _Session:
    def __init__(self) -> None:
        self.added: list[Any] = []
        self.statements: list[Any] = []
        self.commits = 0
        self.bind = object()

    def add(self, obj: Any) -> None:
        if getattr(obj, "id", None) is None:
            obj.id = uuid4()
        self.added.append(obj)

    async def commit(self) -> None:
        self.commits += 1

    async def refresh(self, _obj: Any) -> None:
        return None

    async def rollback(self) -> None:
        return None

    async def execute(self, statement: Any) -> None:
        self.statements.append(statement)

    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False


def _service(monkeypatch: pytest.MonkeyPatch, fresh: _Session) -> tuple[BackupService, Any]:
    request_session = _Session()
    svc = BackupService(request_session)  # type: ignore[arg-type]
    backup = SimpleNamespace(id=uuid4(), status=BackupStatus.COMPLETED, include_secrets=False)
    reading = asyncio.Event()

    async def _get(_backup_id: Any, _organization_id: Any) -> Any:
        return backup

    async def _load(_backup: Any) -> Any:
        reading.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(svc, "get_backup_for_organization", _get)
    monkeypatch.setattr(svc, "_load_catalogue_artifact", _load)
    monkeypatch.setattr(svc, "_fresh_session", lambda: fresh, raising=False)
    return svc, (request_session, reading)


@pytest.mark.parametrize("dry_run", [True, False])
async def test_a_timed_out_restore_marks_its_job_failed_in_a_fresh_session(
    monkeypatch: pytest.MonkeyPatch, dry_run: bool
) -> None:
    fresh = _Session()
    svc, (request_session, reading) = _service(monkeypatch, fresh)

    with pytest.raises(TimeoutError):
        await asyncio.wait_for(
            svc.restore_from_backup(uuid4(), organization_id=uuid4(), dry_run=dry_run),
            timeout=0.2,
        )

    assert reading.is_set()
    (job,) = request_session.added
    (statement,) = fresh.statements
    params = statement.compile().params
    assert params["status"] == "failed"
    assert job.id in params.values()
    assert params["completed_at"] is not None
    assert "stopped before it finished" in params["error_message"]
    assert ("No configuration was applied" in params["error_message"]) is dry_run
    assert fresh.commits == 1


async def test_a_cancellation_still_propagates_when_the_job_cannot_be_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _Broken(_Session):
        async def execute(self, statement: Any) -> None:
            raise OSError("database gone")

    svc, (_request_session, reading) = _service(monkeypatch, _Broken())
    task = asyncio.create_task(
        svc.restore_from_backup(uuid4(), organization_id=uuid4(), dry_run=True)
    )
    await reading.wait()
    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task
