# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Evidence exports leave one process of their worker to the other jobs (E1205).

An export runs for up to four hours and nothing limited how many ran at once. On lite one
worker with two processes runs every job, so two legal holds stopped the alerts, the
notifications and the backups until the first of them was done. A worker with one process
exports too, and lets its other waiting jobs go before the next export.

Real PostgreSQL and real lock files; the recorder is the double of
``test_evidence_window_coverage.py``.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import signal
import subprocess
import sys
import tempfile
import time
from collections import deque
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from celery.concurrency import prefork, solo
from celery.signals import celeryd_after_setup

from app.core.celery_app import celery_app
from app.tasks import cameras as cam_tasks
from tests.tasks.test_evidence_export_once import _interrupted, needs_ffprobe, sent
from tests.tasks.test_evidence_window_coverage import CLIP, _hold, _Recorder, evidence

__all__ = ["evidence", "sent"]  # the fixtures, used by name below

BACKEND = Path(__file__).resolve().parents[2]


@pytest.fixture
def worker(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[Callable[..., None]]:
    """Celery starts a worker: what it tells the application before it makes processes."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path_factory.mktemp("worker")))

    def starts(processes: int, pool: Any = prefork.TaskPool) -> None:
        told = SimpleNamespace(
            app=celery_app, pool_cls=pool, concurrency=processes, min_concurrency=processes
        )
        for _, answer in celeryd_after_setup.send(sender="w@test", instance=told, conf=None):
            assert not isinstance(answer, Exception), answer

    yield starts
    starts(1, solo.TaskPool)


class _Export:
    """An export at work on the recorder, until it is let go."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.running = 0
        self.go_on = asyncio.Event()
        export = self

        async def slow(self: Any, **_kw: Any) -> Any:
            export.running += 1
            data = CLIP.read_bytes()
            yield data[:16384]
            await asyncio.wait_for(export.go_on.wait(), 20)
            yield data[16384:]

        monkeypatch.setattr(_Recorder, "stream_clip_watermarked", slow)

    async def start(self, archive_id: Any) -> asyncio.Task[Any]:
        """Its run, once the recorder sends or the run has ended without asking it."""
        before = self.running
        run = asyncio.create_task(cam_tasks._archive_evidence(archive_id))
        for _ in range(400):
            if run.done() or self.running > before:
                return run
            await asyncio.sleep(0.05)
        raise AssertionError("the export neither started nor ended")


async def _two_holds(db_session: Any) -> tuple[Any, Any]:
    first, second = await _hold(db_session, seconds=6), await _hold(db_session, seconds=6)
    first.created_at = datetime.now(UTC) - timedelta(minutes=2)
    second.created_at = datetime.now(UTC) - timedelta(minutes=1)
    await db_session.flush()
    return first, second


@needs_ffprobe
async def test_a_second_hold_waits_and_starts_when_the_first_is_done(
    db_session,
    evidence: Path,
    sent: list[str],
    worker: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on the old task: both exports ran, so a worker with two processes had none left.
    The second hold says that it waits, without a file whose age could give it up."""
    worker(2)
    first, second = await _two_holds(db_session)
    export = _Export(monkeypatch)

    run = await export.start(first.id)
    turned_away = await export.start(second.id)

    assert export.running == 1  # the other process is free again at once
    assert turned_away.result()["status"] == "waiting"
    await db_session.refresh(second)
    assert second.status == "pending"
    assert {p.name.split(".")[0] for p in evidence.iterdir()} == {str(first.id)}
    assert sent == []  # nothing is sent for a slot that is not there

    export.go_on.set()
    assert (await asyncio.wait_for(run, 30))["status"] == "ready"
    assert sent == [str(second.id)]  # at once, not with the next sweep, and once

    assert (await cam_tasks._archive_evidence(second.id))["status"] == "ready"
    assert sent == [str(second.id)]  # nobody waits any more


async def test_a_worker_with_more_processes_runs_more_exports(
    db_session,
    evidence: Path,
    sent: list[str],
    worker: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Three processes: two exports, and the third hold waits."""
    worker(3)
    holds = [*await _two_holds(db_session), await _hold(db_session, seconds=6)]
    export = _Export(monkeypatch)

    runs = [await export.start(hold.id) for hold in holds]

    assert export.running == 2
    assert [run.done() for run in runs] == [False, False, True]
    assert runs[2].result()["status"] == "waiting"
    for run in runs[:2]:
        run.cancel()
    await asyncio.gather(*runs[:2], return_exceptions=True)


async def test_a_hold_cut_off_earlier_is_not_given_up_while_it_waits(
    db_session,
    evidence: Path,
    sent: list[str],
    worker: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Its worker died, and a queue of exports is before it: the time after which the sweep
    gives an export up is for one that fails each time, not for one that is not tried."""
    worker(2)
    first = await _hold(db_session, seconds=6)
    cut_off = await _interrupted(db_session, evidence, age=timedelta(hours=47))
    export = _Export(monkeypatch)
    run = await export.start(first.id)

    assert (await cam_tasks._archive_evidence(cut_off.id))["status"] == "waiting"

    monkeypatch.setattr(cam_tasks, "_EVIDENCE_GIVE_UP_AFTER", timedelta(hours=1))
    assert (await cam_tasks._sweep_interrupted_evidence())["given_up"] == 0
    await db_session.refresh(cut_off)
    assert cut_off.status == "archiving"
    assert sent == [str(cut_off.id)]
    run.cancel()
    await asyncio.gather(run, return_exceptions=True)


async def test_an_export_past_its_time_limit_lets_the_next_one_start(
    db_session,
    evidence: Path,
    sent: list[str],
    worker: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    worker(2)
    first, second = await _two_holds(db_session)
    export = _Export(monkeypatch)
    run = await export.start(first.id)

    run.cancel()  # what the time limit does
    with pytest.raises(asyncio.CancelledError):
        await run

    await db_session.refresh(first)
    assert first.status == "failed"
    assert sent == [str(second.id)]
    with cam_tasks._export_slot() as free:
        assert free


@needs_ffprobe
async def test_a_process_that_dies_leaves_its_slot(
    db_session, evidence: Path, sent: list[str], worker: Callable[..., None]
) -> None:
    """The export of another process of this worker, killed: nothing has to clean up."""
    worker(2)
    arch = await _hold(db_session, seconds=6)
    program = (
        "import fcntl, os, sys, time\n"
        "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\n"
        "fcntl.flock(fd, fcntl.LOCK_EX)\n"
        "print('exporting', flush=True)\n"
        "time.sleep(60)\n"
    )
    other = subprocess.Popen(  # noqa: S603 - this interpreter, a fixed program
        [sys.executable, "-c", program, cam_tasks._export_slots[0]], stdout=subprocess.PIPE
    )
    try:
        assert other.stdout is not None
        assert other.stdout.readline().strip() == b"exporting"
        assert (await cam_tasks._archive_evidence(arch.id))["status"] == "waiting"
    finally:
        other.kill()
        other.communicate()

    assert (await cam_tasks._archive_evidence(arch.id))["status"] == "ready"


async def test_two_exports_that_fall_over_do_not_send_each_other(
    db_session,
    evidence: Path,
    sent: list[str],
    worker: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Their holds stay unfinished, so each would be the other's next one, without a pause."""
    worker(2)
    first, _second = await _two_holds(db_session)

    async def falls_over(_nvr: Any) -> Any:
        raise RuntimeError("the database went away")

    monkeypatch.setattr(cam_tasks, "_pinned_nvr_host", falls_over)
    with pytest.raises(RuntimeError):
        await cam_tasks._archive_evidence(first.id)

    assert sent == []


async def test_a_pool_without_processes_is_not_limited(
    db_session,
    evidence: Path,
    sent: list[str],
    worker: Callable[..., None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Nothing says how many jobs it runs at once: as before."""
    worker(2, solo.TaskPool)
    export = _Export(monkeypatch)

    runs = [await export.start(hold.id) for hold in await _two_holds(db_session)]

    assert export.running == 2
    for run in runs:
        run.cancel()
    await asyncio.gather(*runs, return_exceptions=True)
    assert sent == []


class _OneProcess:
    """The queues of a worker with one process, which it empties in turn as Celery does."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.queues: dict[str, deque[Any]] = {q.name: deque() for q in celery_app.conf.task_queues}
        self.done: list[str] = []
        monkeypatch.setattr(cam_tasks.archive_evidence, "apply_async", self.send)

    def send(self, args: list[Any], queue: str = "metrics", **_kw: Any) -> None:
        self.queues[queue].append(args)

    async def works(self) -> list[str]:
        """What it finished, in order, until nothing waits."""
        export = cam_tasks.archive_evidence.run.__wrapped__
        for _ in range(200):
            waiting = [queue for queue in self.queues.values() if queue]
            if not waiting:
                return self.done
            for queue in waiting:
                job = queue.popleft()
                if isinstance(job, str):
                    self.done.append(job)
                    continue
                result = await export(None, *job)
                if result["status"] == "ready" and "skipped" not in result:
                    self.done.append(job[0])
        raise AssertionError(f"the holds go round without end: {self.queues}")


@needs_ffprobe
async def test_the_other_jobs_of_one_process_go_before_the_next_export(
    db_session, evidence: Path, worker: Callable[..., None], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on the old task: with one process, the second hold started after one other job,
    so an alert behind that one waited for up to four hours more."""
    worker(1)
    first, second = await _two_holds(db_session)
    process = _OneProcess(monkeypatch)
    process.send([str(first.id)])
    process.send([str(second.id)])
    others = [f"{name} {n}" for name in process.queues for n in range(5)]
    for job in others:
        process.queues[job.split()[0]].append(job)

    done = await process.works()

    assert done.index(str(first.id)) < 5  # it did not wait: no export was before it
    assert done[-1] == str(second.id)
    assert sorted(done) == sorted([*others, str(first.id), str(second.id)])

    # Nothing else waits: a hold placed now does not wait for the sweep either.
    third = await _hold(db_session, seconds=6)
    process.send([str(third.id)])
    assert (await process.works())[-1] == str(third.id)


@needs_ffprobe
async def test_one_process_exports_every_hold_of_a_batch(
    db_session, evidence: Path, worker: Callable[..., None], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each has its own message, and each export that ends sends one more: all are exported,
    once, and the messages come to an end."""
    worker(1)
    holds = [*await _two_holds(db_session), *await _two_holds(db_session)]
    process = _OneProcess(monkeypatch)
    for hold in holds:
        process.send([str(hold.id)])

    done = await process.works()

    assert sorted(done) == sorted(str(hold.id) for hold in holds)


async def test_the_other_jobs_keep_an_export_waiting_for_an_hour_at_most(
    db_session, evidence: Path, worker: Callable[..., None], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The worker cannot keep up, so the hold's turn does not come: footage goes first then."""
    worker(1)
    first, second = await _two_holds(db_session)
    process = _OneProcess(monkeypatch)
    await cam_tasks._archive_evidence(first.id)
    assert (await cam_tasks._archive_evidence(second.id))["status"] == "waiting"
    await db_session.refresh(second)
    assert second.status == "pending"
    assert not (evidence / f"{second.id}.lock").exists()

    ended = Path(f"{cam_tasks._export_slots[0]}-ended")
    before = time.time() - 3601
    os.utime(ended, (before, before))

    assert (await cam_tasks._archive_evidence(second.id))["status"] != "waiting"
    assert process.queues["metrics"]


async def test_one_process_gives_up_only_a_hold_that_fails_each_time(
    db_session, evidence: Path, worker: Callable[..., None], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A hold that was cut off has its two days again when another export went before it, not
    when its own runs, which take their worker down each time, are all there were."""
    worker(1)
    first = await _hold(db_session, seconds=6)
    cut_off = await _interrupted(db_session, evidence, age=timedelta(hours=47))
    lock = evidence / f"{cut_off.id}.lock"
    _OneProcess(monkeypatch)
    await cam_tasks._archive_evidence(first.id)

    assert (await cam_tasks._archive_evidence(cut_off.id))["status"] == "waiting"
    ended = Path(f"{cam_tasks._export_slots[0]}-ended").stat().st_mtime
    assert lock.stat().st_mtime == pytest.approx(ended, abs=0.01)

    later = ended + 600  # its next run began, and took the worker down
    os.utime(lock, (later, later))
    assert (await cam_tasks._archive_evidence(cut_off.id))["status"] == "waiting"
    assert lock.stat().st_mtime == pytest.approx(later, abs=0.01)


@pytest.mark.parametrize(
    ("processes", "told"), [(3, "2 slots"), (1, "1 slots default metrics")]
)
def test_each_process_of_a_real_worker_knows_the_slots(
    tmp_path: Path, processes: int, told: str
) -> None:
    """Celery itself starts the worker here. Fails when the signal comes after the processes
    were made, or without the number of them and the queues."""
    out = tmp_path / "processes"
    program = (
        "import os, sys\n"
        "from celery.signals import worker_process_init\n"
        "from app.core.celery_app import celery_app\n"
        "from app.tasks import cameras\n"
        "@worker_process_init.connect(weak=False)\n"
        "def tell(**_):\n"
        "    with open(sys.argv[1], 'a') as out:\n"
        "        said = [f'{len(cameras._export_slots)} slots', *cameras._queues_between]\n"
        "        out.write(f'{os.getpid()} {\" \".join(said)}\\n')\n"
        "celery_app.worker_main(['worker', '--pool=prefork', '--concurrency=' + sys.argv[2],\n"
        "    '-Q', 'metrics,default', '--without-gossip', '--without-mingle'])\n"
    )
    # No Valkey: it would register its queues there, for other tests to find.
    alone = {
        "CELERY_BROKER_URL": "memory://",
        "CELERY_RESULT_BACKEND": "cache+memory://",
        "REDIS_URL": "redis://127.0.0.1:1/0",
    }
    log = (tmp_path / "log").open("wb")
    started = subprocess.Popen(  # noqa: S603 - this interpreter, a fixed program
        [sys.executable, "-c", program, str(out), str(processes)],
        cwd=BACKEND,
        env={**os.environ, **alone, "TMPDIR": str(tmp_path)},
        stdout=log,
        stderr=log,
        start_new_session=True,
    )
    try:
        until = time.monotonic() + 90
        while time.monotonic() < until and started.poll() is None:
            if out.exists() and out.read_text().count("\n") >= processes:
                break
            time.sleep(0.2)
    finally:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(started.pid, signal.SIGKILL)  # its processes too
        started.wait(20)
        log.close()

    said = [line.split(" ", 1) for line in out.read_text().splitlines()] if out.exists() else []
    assert [what for _, what in said] == [told] * processes, (tmp_path / "log").read_text()[-3000:]
    assert len({pid for pid, _ in said}) == processes
