"""The camera alert sweep fits its limits and reaches every source (baseline B36).

It listened to every recorder, then every camera without one, four at a time, about
5 s each: 100 quiet cameras took about 125 s, past the task's 60/120 s limits and the
30 s cadence, and the same late cameras were reached late or never.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.tasks import cameras as cam_tasks


class _MemRotation:
    def __init__(self) -> None:
        self.at: dict[str, int] = {}
        self.clock = 0

    async def order(self, targets: list, key: Any = str) -> list:
        return sorted(targets, key=lambda t: (key(t) in self.at, self.at.get(key(t), 0)))

    async def visited(self, targets: Any, key: Any = str, *, at: Any = None) -> None:
        self.clock += 1
        for target in targets:
            self.at[key(target)] = self.clock


@pytest.fixture
def sources(monkeypatch):
    nvrs = [uuid4() for _ in range(2)]
    cameras = [uuid4() for _ in range(30)]
    heard: list[tuple[str, UUID, float]] = []
    rotation = _MemRotation()

    class _Ctx:
        async def __aenter__(self):
            return None

        async def __aexit__(self, *_exc):
            return False

    async def _nvr_ids(_session, _model):
        return list(nvrs)

    async def _camera_ids(_session, _model):
        return list(cameras)

    async def _listen_nvr(nvr_id):
        heard.append(("nvr", nvr_id, time.monotonic()))
        await asyncio.sleep(0.1)
        return {"nvr_id": str(nvr_id), "ingested": 1}

    async def _listen_camera(camera_id):
        heard.append(("camera", camera_id, time.monotonic()))
        await asyncio.sleep(0.1)
        return {"camera_id": str(camera_id), "ingested": 0}

    monkeypatch.setattr(cam_tasks, "AsyncSessionLocal", lambda: _Ctx())
    monkeypatch.setattr(cam_tasks, "_polled_nvr_ids", _nvr_ids)
    monkeypatch.setattr(cam_tasks, "_polled_standalone_camera_ids", _camera_ids)
    monkeypatch.setattr(cam_tasks, "_ingest_nvr_alerts", _listen_nvr)
    monkeypatch.setattr(cam_tasks, "_ingest_standalone_camera_alerts", _listen_camera)
    # raising=False: on the old sweep these names did not exist; the tests then fail on
    # what the sweep did, not on the patch.
    monkeypatch.setattr(cam_tasks, "_alert_rotation", lambda: rotation, raising=False)
    monkeypatch.setattr(cam_tasks, "_alert_sweep_budget", lambda: 0.15, raising=False)
    return nvrs, cameras, heard, rotation


async def test_a_sweep_starts_no_listen_past_its_budget(sources):
    """Fails on the old sweep: 32 sources at 0.1 s, four at a time, took 0.8 s."""
    _, _, heard, _ = sources
    began = time.monotonic()

    result = await cam_tasks._ingest_all_nvr_alerts()

    assert time.monotonic() - began < 0.45
    assert len(heard) == 8 and result["left"] == 24
    assert result["nvrs_polled"] + result["cameras_polled"] == 8


async def test_recorders_are_not_always_listened_to_first(sources):
    """Fails on the old sweep: every recorder came before any camera, every sweep."""
    nvrs, cameras, heard, rotation = sources
    for nvr_id in nvrs:
        rotation.at[f"nvr:{nvr_id}"] = 1

    await cam_tasks._ingest_all_nvr_alerts()

    assert [kind for kind, _, _ in heard[:4]] == ["camera"] * 4


async def test_every_source_is_reached_within_a_few_sweeps(sources):
    nvrs, cameras, heard, _ = sources
    reached: set[UUID] = set()

    # Eight a sweep (two waves of four); eight sweeps leave room for a late wave.
    for _ in range(8):
        heard.clear()
        await cam_tasks._ingest_all_nvr_alerts()
        reached |= {source_id for _, source_id, _ in heard}

    assert reached == set(nvrs) | set(cameras)


async def test_a_listen_turned_away_stays_first(sources, monkeypatch):
    nvrs, cameras, heard, rotation = sources
    busy = cameras[0]

    async def _listen_camera(camera_id):
        heard.append(("camera", camera_id, time.monotonic()))
        if camera_id == busy:
            return {"camera_id": str(camera_id), "skipped": True, "reason": "busy"}
        await asyncio.sleep(0.1)
        return {"camera_id": str(camera_id), "ingested": 0}

    monkeypatch.setattr(cam_tasks, "_ingest_standalone_camera_alerts", _listen_camera)
    await cam_tasks._ingest_all_nvr_alerts()

    assert f"camera:{busy}" not in rotation.at
