# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An API process does not sync the devices when it starts (E1898).

It is replaced every 1,000 requests, and each new one read all devices of all modules and
their firmware. With 1,000 devices nobody got an answer from it for up to 2.6 seconds. A
worker does it now, once per start of the server.
"""

from __future__ import annotations

import inspect
from typing import Any

import pytest

from app.core import redis_client
from app.core.celery_app import celery_app
from app.services import device_sync


class _Valkey:
    def __init__(self) -> None:
        self.kept: dict[str, int] = {}
        self.closed = 0

    def set(self, key: str, _value: str, *, nx: bool, ex: int) -> bool | None:
        assert nx
        if key in self.kept:
            return None
        self.kept[key] = ex
        return True

    def close(self) -> None:
        self.closed += 1


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, dict[str, Any]]]:
    tasks: list[tuple[str, dict[str, Any]]] = []
    monkeypatch.setattr(celery_app, "send_task", lambda name, **kw: tasks.append((name, kw)))
    return tasks


def test_the_processes_of_one_start_ask_once(
    monkeypatch: pytest.MonkeyPatch, sent: list[tuple[str, dict[str, Any]]]
) -> None:
    valkey = _Valkey()
    monkeypatch.setattr(redis_client, "get_sync_redis", lambda: valkey)

    for _ in range(3):
        device_sync.request_sync_after_start()

    assert sent == [("sync.sync_module_devices", {"queue": "sync"})]
    assert list(valkey.kept.values()) == [15 * 60]
    assert valkey.closed == 3


def test_the_task_of_a_start_and_of_a_module_exist(
    monkeypatch: pytest.MonkeyPatch, sent: list[tuple[str, dict[str, Any]]]
) -> None:
    import app.tasks.sync  # noqa: F401  registers them

    monkeypatch.setattr(redis_client, "get_sync_redis", _Valkey)

    device_sync.request_sync_after_start()
    device_sync._dispatch_device_registry_sync("cameras")

    assert sent[1] == (
        "sync.sync_module_incremental",
        {"queue": "sync", "args": ["cameras"], "countdown": device_sync.DEBOUNCE_SECONDS},
    )
    assert all(name in celery_app.tasks for name, _options in sent)


def test_the_start_of_the_api_reads_no_devices() -> None:
    from app import main

    source = inspect.getsource(main.lifespan)

    assert "to_thread(request_sync_after_start)" in source
    assert "sync_all" not in source
    assert "check_updates" not in source
