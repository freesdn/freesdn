# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1204: a bundle of sealed clips stops nobody else, and leaves no half file behind.

The archive was copied together inside the event loop: for some gigabytes of clips the
process answered no other request. It had a name in the folder of the clips, so a worker
killed on the way, or a browser gone before the end, left it there for good.

Real PostgreSQL and files; no recorder is involved.
"""

from __future__ import annotations

import asyncio
import io
import os
import threading
import zipfile
from pathlib import Path
from typing import Any

import pytest

from app.modules.cameras import api
from tests.security.test_camera_footage_record_and_connection import held

__all__ = ["held"]


async def _sent(reply: Any) -> tuple[dict[bytes, bytes], bytes]:
    """The headers and the body a browser gets."""
    messages: list[Any] = []

    async def receive() -> Any:
        await asyncio.Event().wait()

    async def send(message: Any) -> None:
        messages.append(message)

    await reply({"type": "http", "method": "GET", "path": "/", "headers": []}, receive, send)
    assert messages[0]["status"] == 200
    return dict(messages[0]["headers"]), b"".join(m.get("body", b"") for m in messages[1:])


async def test_others_are_answered_and_no_archive_lies_beside_the_clips(
    held: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    copying, answered = threading.Event(), threading.Event()
    answered_meanwhile: list[bool] = []
    beside: list[list[str]] = []
    folder: Path = held.clip.parent
    copy_in = zipfile.ZipFile.open

    def slowly(*args: Any, **kwargs: Any) -> Any:
        copying.set()
        answered_meanwhile.append(answered.wait(3))
        beside.append(os.listdir(folder))
        return copy_in(*args, **kwargs)

    async def another_request() -> None:
        while not copying.is_set():
            await asyncio.sleep(0.01)
        answered.set()

    monkeypatch.setattr(zipfile.ZipFile, "open", slowly)
    other = asyncio.create_task(another_request())
    reply = await api.download_evidence_bundle(held.user, held.db, str(held.hold.id))
    headers, body = await _sent(reply)
    await other
    monkeypatch.undo()

    assert answered_meanwhile[0], "nobody else was answered while the clips were copied"
    assert beside[0] == ["sealed.mp4"], "a worker killed now leaves this archive behind"
    assert os.listdir(folder) == ["sealed.mp4"]
    assert headers[b"content-length"] == str(len(body)).encode()
    assert headers[b"content-disposition"] == b'attachment; filename="evidence_bundle.zip"'
    with zipfile.ZipFile(io.BytesIO(body)) as bundle:
        clip, manifest = bundle.namelist()
        assert bundle.read(clip) == b"sealed clip"
        assert manifest == "MANIFEST.txt"
        said = bundle.read(manifest).decode()
        assert f"{clip}\n  camera : Gate\n" in said
        assert "\n  clock  : not recorded\n" in said


async def test_the_manifest_says_what_makes_the_hour_of_a_clip_doubtful(held: Any) -> None:
    """E1747: only a page of FreeSDN had it, and the bundle goes to somebody else."""
    note = "Its daylight-saving time could not be read"
    held.hold.recorder_clock = {"recorder_clock_note": note}
    await held.db.commit()
    reply = await api.download_evidence_bundle(held.user, held.db, str(held.hold.id))
    _headers, body = await _sent(reply)
    with zipfile.ZipFile(io.BytesIO(body)) as bundle:
        assert f"\n  clock  : {note}\n" in bundle.read("MANIFEST.txt").decode()
