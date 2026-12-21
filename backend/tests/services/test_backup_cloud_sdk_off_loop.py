"""Cloud backup SDK calls run off the event loop (baseline review B39).

The Google Drive and Dropbox SDKs block on their HTTP; called from the backends' async
methods they held the event loop, and every request of the API worker waited on the
storage provider.
"""

from __future__ import annotations

import asyncio
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from app.services.backup import DropboxStorageBackend, GoogleDriveStorageBackend

STALL = 0.3


class _Call:
    def __init__(self, answer: Any, seen: list[str], name: str) -> None:
        self.answer, self.seen, self.name = answer, seen, name

    def execute(self) -> Any:
        self.seen.append(f"{self.name} on {threading.current_thread().name}")
        time.sleep(STALL)
        return self.answer


class _Files:
    def __init__(self, seen: list[str]) -> None:
        self.seen = seen

    def create(self, **_kw: Any) -> _Call:
        return _Call({"id": "f1"}, self.seen, "create")

    def delete(self, **_kw: Any) -> _Call:
        return _Call(None, self.seen, "delete")

    def get(self, **_kw: Any) -> _Call:
        return _Call({"id": "f1", "size": "42"}, self.seen, "get")


def _drive(seen: list[str]) -> GoogleDriveStorageBackend:
    backend = GoogleDriveStorageBackend({})
    backend._service = SimpleNamespace(files=lambda: _Files(seen))
    return backend


class _Dropbox:
    def __init__(self, seen: list[str]) -> None:
        self.seen = seen

    def _stall(self, name: str) -> None:
        self.seen.append(f"{name} on {threading.current_thread().name}")
        time.sleep(STALL)

    def files_upload(self, *_a: Any, **_kw: Any) -> None:
        self._stall("upload")

    def files_delete_v2(self, *_a: Any) -> None:
        self._stall("delete")

    def files_get_metadata(self, *_a: Any) -> Any:
        self._stall("metadata")
        return SimpleNamespace(size=42)

    def files_download(self, *_a: Any) -> Any:
        self._stall("download")
        return None, SimpleNamespace(content=b"dump")


def _dropbox(seen: list[str]) -> DropboxStorageBackend:
    backend = DropboxStorageBackend.__new__(DropboxStorageBackend)
    backend.folder_path = "/freesdn-backups"
    backend.dbx = _Dropbox(seen)
    return backend


async def _ticks_during(work: Any) -> tuple[Any, int]:
    """Run ``work`` and count how often the event loop got to a 10 ms ticker meanwhile."""
    ticks = 0
    done = asyncio.Event()

    async def _ticker() -> None:
        nonlocal ticks
        while not done.is_set():
            await asyncio.sleep(0.01)
            ticks += 1

    ticker = asyncio.create_task(_ticker())
    try:
        result = await work
    finally:
        done.set()
        await ticker
    return result, ticks


@pytest.mark.parametrize(
    ("make", "call", "expected"),
    [
        (_drive, lambda b: b.delete("gdrive://f1"), True),
        (_drive, lambda b: b.exists("gdrive://f1"), True),
        (_drive, lambda b: b.get_size("gdrive://f1"), 42),
        (_dropbox, lambda b: b.delete("dropbox:///freesdn-backups/x"), True),
        (_dropbox, lambda b: b.exists("dropbox:///freesdn-backups/x"), True),
        (_dropbox, lambda b: b.get_size("dropbox:///freesdn-backups/x"), 42),
        (_dropbox, lambda b: b.load("dropbox:///freesdn-backups/x"), b"dump"),
    ],
    ids=[
        "drive-delete",
        "drive-exists",
        "drive-size",
        "dropbox-delete",
        "dropbox-exists",
        "dropbox-size",
        "dropbox-load",
    ],
)
async def test_a_slow_provider_call_leaves_the_event_loop_free(
    make: Any, call: Any, expected: Any
) -> None:
    seen: list[str] = []
    result, ticks = await _ticks_during(call(make(seen)))

    assert result == expected
    assert ticks >= 10, "the event loop was held while the provider answered"
    assert seen and all("MainThread" not in step for step in seen)


async def test_a_drive_upload_runs_off_the_loop_and_names_its_file() -> None:
    seen: list[str] = []
    path, ticks = await _ticks_during(_drive(seen).save("b1", b"dump", "backup.tar.gz"))

    assert path == "gdrive://f1"
    assert ticks >= 10


async def test_one_backends_calls_go_one_at_a_time() -> None:
    """The SDK clients are not thread-safe: two calls on one backend take turns."""
    seen: list[str] = []
    backend = _dropbox(seen)
    began = time.monotonic()

    await asyncio.gather(backend.delete("dropbox://a"), backend.delete("dropbox://b"))

    assert time.monotonic() - began >= 2 * STALL * 0.9
    assert len(seen) == 2
