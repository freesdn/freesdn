# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A legal hold is exported once, and a sealed file is never touched again (E159).

The broker can hand the export task out more than once: its worker died, or the message
stayed unacknowledged for longer than the broker's visibility timeout. The second run
never looked at the hold's status. It opened the same file for writing, so it truncated
the clip the first run was still writing or had already sealed, and when its own export
failed (the recorder had overwritten the footage meanwhile) it deleted the file and marked
the hold failed: the only copy was gone.

Real PostgreSQL; the recorder is the double of ``test_evidence_window_coverage.py``.
"""

from __future__ import annotations

import asyncio
import os
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from app.tasks import cameras as cam_tasks
from tests.tasks.test_evidence_window_coverage import CLIP, _hold, _Recorder, evidence

__all__ = ["evidence"]  # the fixture, used by name below

needs_ffprobe = pytest.mark.skipif(shutil.which("ffprobe") is None, reason="ffprobe not installed")


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The exports the sweep sends to the queue."""
    out: list[str] = []
    monkeypatch.setattr(
        cam_tasks.archive_evidence,
        "apply_async",
        lambda args, **_kw: out.append(args[0]),
    )
    return out


def _fails(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """The recorder no longer has the footage."""
    asked: list[int] = []

    async def gone(self: Any, **_kw: Any) -> Any:
        asked.append(1)
        raise RuntimeError("the recorder has no footage for this window")
        yield b""  # an async generator, as the real one

    monkeypatch.setattr(_Recorder, "stream_clip_watermarked", gone)
    return asked


@needs_ffprobe
async def test_a_second_delivery_of_a_sealed_hold_leaves_it_alone(
    db_session, evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on the old task: the sealed file was deleted and the hold marked failed."""
    arch = await _hold(db_session, seconds=6)
    await cam_tasks._archive_evidence(arch.id)
    await db_session.refresh(arch)
    assert arch.status == "ready", arch.error
    sealed = (arch.sha256, arch.file_size, arch.completed_at)
    asked = _fails(monkeypatch)

    await cam_tasks._archive_evidence(arch.id)

    await db_session.refresh(arch)
    assert asked == []  # the recorder was not asked again
    assert arch.status == "ready"
    assert (arch.sha256, arch.file_size, arch.completed_at) == sealed
    assert Path(arch.file_path).read_bytes() == CLIP.read_bytes()
    assert [p.name for p in evidence.iterdir()] == [Path(arch.file_path).name]


@needs_ffprobe
async def test_a_second_delivery_during_the_export_does_not_start(
    db_session, evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on the old task: the second run opened the file the first was writing."""
    arch = await _hold(db_session, seconds=6)
    writing, go_on = asyncio.Event(), asyncio.Event()
    exports: list[int] = []

    async def slow(self: Any, **_kw: Any) -> Any:
        exports.append(1)
        data = CLIP.read_bytes()
        yield data[:16384]
        writing.set()
        await asyncio.wait_for(go_on.wait(), 20)
        yield data[16384:]

    monkeypatch.setattr(_Recorder, "stream_clip_watermarked", slow)
    first = asyncio.create_task(cam_tasks._archive_evidence(arch.id))
    await asyncio.wait_for(writing.wait(), 20)
    second = asyncio.create_task(cam_tasks._archive_evidence(arch.id))
    done, _ = await asyncio.wait({second}, timeout=5)
    # On its way under a temporary name: an unfinished clip never has the hold's own.
    names = {p.suffix for p in evidence.iterdir()}
    go_on.set()
    result = await asyncio.wait_for(first, 30)

    assert done and second.result()["status"] == "already running"
    assert exports == [1]
    assert ".mp4" not in names
    assert result["status"] == "ready"
    await db_session.refresh(arch)
    assert arch.file_size == len(CLIP.read_bytes())


async def _interrupted(
    db_session, evidence: Path, *, age: timedelta = timedelta(0), idle: timedelta = timedelta(0)
) -> Any:
    """A hold as a killed worker leaves it: archiving, half a clip, nobody at work. The
    first run began ``age`` ago, the last one ``idle`` ago."""
    arch = await _hold(db_session, seconds=6)
    arch.status = "archiving"
    await db_session.flush()
    (evidence / f"{arch.id}.mp4.part").write_bytes(b"half a clip")
    lock = evidence / f"{arch.id}.lock"
    lock.touch()
    now = datetime.now(UTC)
    os.utime(lock, ((now - idle).timestamp(), (now - age).timestamp()))
    return arch


@needs_ffprobe
async def test_an_export_whose_worker_died_is_started_again_and_finishes(
    db_session, evidence: Path, sent: list[str]
) -> None:
    """The hold does not stay "archiving" for good: the claim went with its worker."""
    arch = await _interrupted(db_session, evidence)

    swept = await cam_tasks._sweep_interrupted_evidence()

    assert swept == {"restarted": 1, "given_up": 0}
    assert sent == [str(arch.id)]
    assert (await cam_tasks._archive_evidence(arch.id))["status"] == "ready"
    await db_session.refresh(arch)
    assert Path(arch.file_path).read_bytes() == CLIP.read_bytes()
    assert [p.name for p in evidence.iterdir()] == [Path(arch.file_path).name]


async def _never_started(db_session, *, age: timedelta = timedelta(0)) -> Any:
    """A hold as the API leaves it when its message does not reach a worker."""
    arch = await _hold(db_session, seconds=6)
    arch.created_at = datetime.now(UTC) - age
    await db_session.flush()
    return arch


@needs_ffprobe
async def test_a_hold_that_never_started_is_started_by_the_sweep(
    db_session, evidence: Path, sent: list[str]
) -> None:
    """E1206: the first message was lost (the broker was down, or emptied by a restart). The
    sweep looked at "archiving" only, so the hold stayed "pending" for good and the recorder
    overwrote the footage. However long the workers were away, it is started, not given up."""
    arch = await _never_started(db_session, age=timedelta(days=3))

    swept = await cam_tasks._sweep_interrupted_evidence()

    assert swept == {"restarted": 1, "given_up": 0}
    assert sent == [str(arch.id)]
    assert (await cam_tasks._archive_evidence(arch.id))["status"] == "ready"
    # Its first message turns up after all: nothing is exported again, or sent again.
    assert (await cam_tasks._archive_evidence(arch.id))["skipped"] is True
    assert (await cam_tasks._sweep_interrupted_evidence())["restarted"] == 0


async def test_the_sweep_does_not_give_up_a_hold_that_waits_for_its_turn(
    db_session, evidence: Path, sent: list[str]
) -> None:
    """Exports are slow, so a batch queues for days: asking again is all the sweep does."""
    arch = await _never_started(db_session)
    for _ in range(3):
        await cam_tasks._sweep_interrupted_evidence()

    assert sent == [str(arch.id)] * 3
    assert list(evidence.iterdir()) == []  # nothing marks it as begun
    await db_session.refresh(arch)
    assert arch.status == "pending"


async def test_a_pending_hold_whose_run_dies_each_time_is_given_up(
    db_session, evidence: Path, sent: list[str]
) -> None:
    """E1206: a run that ends before it says "archiving" leaves the hold pending too."""
    arch = await _interrupted(db_session, evidence, age=timedelta(days=3))
    arch.status = "pending"
    await db_session.flush()

    swept = await cam_tasks._sweep_interrupted_evidence()

    assert swept == {"restarted": 0, "given_up": 1}
    await db_session.refresh(arch)
    assert arch.status == "failed"
    assert "place the hold again" in arch.error


async def test_a_folder_that_cannot_be_written_does_not_stop_the_sweep(
    db_session, evidence: Path, sent: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1206: the first hold ended the sweep, so the ones behind it were not looked at. Each
    is sent, and its run puts the reason on the hold."""
    from app.core.config import settings

    first = await _interrupted(db_session, evidence)
    second = await _never_started(db_session, age=-timedelta(minutes=1))
    (evidence / "file").write_text("not a folder")
    monkeypatch.setattr(settings, "EVIDENCE_DIR", str(evidence / "file"))

    swept = await cam_tasks._sweep_interrupted_evidence()

    assert swept == {"restarted": 2, "given_up": 0}
    assert sent == [str(first.id), str(second.id)]


async def test_the_sweep_leaves_a_running_export_alone(
    db_session, evidence: Path, sent: list[str]
) -> None:
    arch = await _interrupted(db_session, evidence)
    with cam_tasks._evidence_claim(arch.id) as claim:
        assert claim is not None  # a worker has it
        swept = await cam_tasks._sweep_interrupted_evidence()

    assert swept == {"restarted": 0, "given_up": 0}
    assert sent == []
    await db_session.refresh(arch)
    assert arch.status == "archiving"


async def test_an_export_that_never_finishes_is_given_up(
    db_session, evidence: Path, sent: list[str]
) -> None:
    """One that takes its worker down each time ends as failed, which can be deleted."""
    arch = await _interrupted(db_session, evidence, age=timedelta(days=3))

    swept = await cam_tasks._sweep_interrupted_evidence()

    assert swept == {"restarted": 0, "given_up": 1}
    assert sent == []
    await db_session.refresh(arch)
    assert arch.status == "failed"
    assert "interrupted" in arch.error
    assert list(evidence.iterdir()) == []


async def test_days_without_a_worker_do_not_give_up_an_export_that_was_cut_off(
    db_session, evidence: Path, sent: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1290: all workers were down for three days. The first sweep gave up the hold that was
    being exported then, although nothing had tried it since. It is tried again, however
    long that takes; only when that run is cut off as well is it given up."""
    days = timedelta(days=3)
    arch = await _interrupted(db_session, evidence, age=days, idle=days - timedelta(hours=1))

    for _ in range(2):  # the message of the first sweep expired in a busy queue
        assert await cam_tasks._sweep_interrupted_evidence() == {"restarted": 1, "given_up": 0}
    assert sent == [str(arch.id)] * 2

    async def dies(_archive_id: Any, _claim: Any) -> Any:
        raise RuntimeError("the worker is gone")

    monkeypatch.setattr(cam_tasks, "_export_evidence", dies)
    with pytest.raises(RuntimeError):
        await cam_tasks._archive_evidence(arch.id)

    assert await cam_tasks._sweep_interrupted_evidence() == {"restarted": 0, "given_up": 1}
    await db_session.refresh(arch)
    assert arch.status == "failed"


async def test_an_export_past_its_time_limit_says_so(
    db_session, evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on the old task: the time limit cancels the run, which no handler caught, so
    the hold stayed "archiving" and could be neither downloaded nor deleted."""
    arch = await _hold(db_session, seconds=6)
    writing = asyncio.Event()

    async def endless(self: Any, **_kw: Any) -> Any:
        yield b"x" * 2048
        writing.set()
        await asyncio.sleep(20)

    monkeypatch.setattr(_Recorder, "stream_clip_watermarked", endless)
    run = asyncio.create_task(cam_tasks._archive_evidence(arch.id))
    await asyncio.wait_for(writing.wait(), 20)
    run.cancel()
    with pytest.raises(asyncio.CancelledError):
        await run

    await db_session.refresh(arch)
    assert arch.status == "failed"
    assert "time limit" in arch.error
    assert list(evidence.iterdir()) == []


async def test_an_evidence_folder_that_cannot_be_written_fails_the_hold(
    db_session, evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.config import settings

    (evidence / "file").write_text("not a folder")
    monkeypatch.setattr(settings, "EVIDENCE_DIR", str(evidence / "file"))
    arch = await _hold(db_session, seconds=6)

    result = await cam_tasks._archive_evidence(arch.id)

    assert result["status"] == "failed"
    await db_session.refresh(arch)
    assert arch.status == "failed"
    assert "evidence folder" in arch.error
