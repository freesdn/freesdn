# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The camera health poll locks the recorder before its cameras, as the NVR sync does.

The sync locks the NVR row, then its cameras; the health poll's write locked the
cameras, then the NVR. A sync and a poll of the same recorder at once could each wait
for the other's lock, and Postgres ended one of them with a deadlock (the sync
answered 500). Database-free: the session records the order of its locks.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.modules.cameras.models import NVR, Camera
from app.tasks import cameras as camera_tasks


class _Session:
    def __init__(self) -> None:
        self.locks: list[str] = []

    async def __aenter__(self) -> _Session:
        return self

    async def __aexit__(self, *_a: Any) -> bool:
        return False

    def add(self, _obj: Any) -> None:
        return None

    async def execute(self, stmt: Any) -> Any:
        if stmt._for_update_arg is not None:
            self.locks.extend(t.name for t in stmt.get_final_froms())
        return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: []))

    async def get(self, model: Any, _id: Any, with_for_update: bool = False) -> Any:
        if with_for_update:
            self.locks.append(model.__tablename__)
        return None

    async def commit(self) -> None:
        return None


async def test_the_health_poll_locks_the_recorder_before_its_cameras(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = _Session()
    monkeypatch.setattr(camera_tasks, "AsyncSessionLocal", lambda: session)

    await camera_tasks._record_camera_health(uuid4(), uuid4(), [], {uuid4(): True})

    assert session.locks == [NVR.__tablename__, Camera.__tablename__]
