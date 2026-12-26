# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Private, immutable upload sources bound to durable operation IDs.

The persistent upload volume is shared by API and workers. No user-controlled
server path is accepted. Crash orphans are retained for explicit maintenance;
never delete a pending operation's source just because it is old.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import shutil
import stat
import tempfile
import time
from pathlib import Path
from typing import BinaryIO
from uuid import UUID

from fastapi import HTTPException
from starlette.datastructures import UploadFile

from app.core.config import settings
from app.models.staging import AdapterPendingChange

MAX_BYTES = 4 * 1024**3
RESERVE_BYTES = 64 * 1024**2


#: A file an upload is receiving or copying (``incoming-``) is written to as the bytes
#: arrive; one untouched for a day was left by a worker that stopped mid-upload.
ABANDONED_SECONDS = 24 * 3600


def sweep_abandoned(root: Path) -> int:
    """Remove the ``incoming-`` files in ``root`` untouched for ``ABANDONED_SECONDS``."""
    cutoff = time.time() - ABANDONED_SECONDS
    removed = 0
    with os.scandir(root) as entries:
        for entry in entries:
            if not entry.name.startswith("incoming-"):
                continue
            try:
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISREG(info.st_mode) and info.st_mtime < cutoff:
                    os.unlink(entry.path)
                    removed += 1
            except FileNotFoundError:
                continue
    return removed


#: A running upload's hold on the upload volume (``reserve-<bytes>-...``, SORT row 113):
#: what it may still write, counted by every later upload's capacity check. Its file is
#: locked for as long as its request runs; one whose lock can be taken was left by a
#: process that stopped, and is removed. Kept beside the uploads, on their volume, and
#: checked under ``.lock`` there.
_RESERVATION_PREFIX = "reserve-"


def reservations(root: Path) -> Path:
    """The directory of the running uploads' reservations, beside ``root``."""
    where = root.parent / "reservations-v1"
    where.mkdir(mode=0o700, exist_ok=True)
    return where


class Reservation:
    """A held reservation of the upload volume; :meth:`release` ends it."""

    def __init__(self, fd: int, path: str) -> None:
        self._fd: int | None = fd
        self._path = path

    def release(self) -> None:
        """End the hold; never raises, and a second call does nothing. The lock goes
        with the descriptor: an unlink refused (a volume gone read-only) left it open,
        held until the process ended, and the error replaced the request's own answer
        (12-18 review). A file left unlocked is removed by the next reservation."""
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            os.unlink(self._path)
        except FileNotFoundError:
            pass
        except OSError:
            import logging

            logging.getLogger(__name__).warning(
                "An upload reservation could not be removed; the next upload removes it"
            )
        finally:
            try:
                os.close(fd)
            except OSError:
                pass


def _release_late(work: asyncio.Future[Reservation | None]) -> None:
    if work.cancelled() or work.exception() is not None:
        return
    held = work.result()
    if held is not None:
        held.release()


async def hold(root: Path, need: int) -> Reservation | None:
    """:func:`reserve` in a worker thread. A request cancelled meanwhile (its client
    gone) stopped waiting, but the thread went on and took the reservation, which
    nothing released: its locked file held the space until the process ended (12-18
    review). The thread's reservation is now released when it finishes."""
    work = asyncio.ensure_future(asyncio.to_thread(reserve, root, need))
    try:
        return await asyncio.shield(work)
    except asyncio.CancelledError:
        work.add_done_callback(_release_late)
        raise


def reserve(root: Path, need: int) -> Reservation | None:
    """Hold ``need`` bytes of the upload volume for an upload about to be read, or None
    when its free space, less what the running uploads hold, cannot take them. Each
    upload checked the free space alone, so two at once both went on and filled the
    volume mid-upload (SORT row 113). Shared by every API process on the volume."""
    import fcntl

    where = reservations(root)
    lock = os.open(where / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with os.scandir(where) as entries:
            names = [e.name for e in entries if e.name.startswith(_RESERVATION_PREFIX)]
        held = 0
        for name in names:
            try:
                size = int(name.split("-", 2)[1])
            except (IndexError, ValueError):
                continue
            path = os.path.join(where, name)
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            except FileNotFoundError:
                continue
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                held += size  # its upload is running
            else:
                # Its upload stopped without ending it, or ended it between the open and
                # the lock: the path is then gone, and the error failed this upload
                # (12-18 review, Medium).
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(path)
            finally:
                os.close(fd)
        if shutil.disk_usage(root).free - held < need:
            return None
        fd, path = tempfile.mkstemp(prefix=f"{_RESERVATION_PREFIX}{need}-", dir=where)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return Reservation(fd, path)
    finally:
        os.close(lock)


def _root() -> Path:
    root = Path(settings.PROXMOX_UPLOAD_DIR) / "reviewed-v1"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise HTTPException(503, detail="Private upload directory ownership or permissions invalid")
    return root


def _path(change_id: UUID, checksum: str) -> Path:
    # Both inputs are validated before this helper; no path supplied by clients.
    import re

    if not isinstance(change_id, UUID) or not re.fullmatch(r"[a-f0-9]{64}", checksum):
        raise HTTPException(400, detail="Invalid upload source identity")
    return _root() / f"{change_id.hex}-{checksum}.blob"


def open_verified(change_id: UUID, checksum: str, size: int) -> BinaryIO:
    path = _path(change_id, checksum)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        handle = os.fdopen(fd, "rb")
        try:
            info = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
                or info.st_size != size
            ):
                raise ValueError("source metadata")
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
            if digest != checksum:
                raise ValueError("source checksum")
            handle.seek(0)
            return handle
        except BaseException:
            handle.close()
            raise
    except (OSError, ValueError):
        raise HTTPException(
            409, detail="Upload source missing or changed; do not retry an uncertain operation"
        ) from None


async def spool(file: UploadFile, change_id: UUID, size: int) -> str:
    if type(size) is not int or not 0 < size <= MAX_BYTES:
        raise HTTPException(413, detail="Upload must contain 1 byte to 4 GiB")
    root = _root()
    if shutil.disk_usage(root).free < size + RESERVE_BYTES:
        raise HTTPException(507, detail="Insufficient local upload capacity")
    fd, name = tempfile.mkstemp(prefix="incoming-", dir=root)
    checksum = hashlib.sha256()
    count = 0
    try:
        with os.fdopen(fd, "wb") as handle:
            while chunk := await file.read(1024**2):
                count += len(chunk)
                if count > size or count > MAX_BYTES:
                    raise HTTPException(413, detail="Upload size differs from reviewed size")
                if shutil.disk_usage(root).free < len(chunk) + RESERVE_BYTES:
                    raise HTTPException(507, detail="Insufficient local upload capacity")
                checksum.update(chunk)
                # Disk I/O stays off the event loop. A cancelled request must
                # finish the outstanding write before closing its descriptor.
                task = asyncio.create_task(asyncio.to_thread(handle.write, chunk))
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError:
                    await task
                    raise
            if count != size:
                raise HTTPException(400, detail="Upload size differs from reviewed size")
            handle.flush()
            os.fsync(handle.fileno())
        digest = checksum.hexdigest()
        final = _path(change_id, digest)
        try:
            os.link(name, final, follow_symlinks=False)
        except FileExistsError:
            with open_verified(change_id, digest, size):
                pass
        os.unlink(name)
        # Persist the directory entry before committing a DB reference to it.
        directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return digest
    finally:
        Path(name).unlink(missing_ok=True)


def day_old_sources() -> dict[UUID, list[Path]]:
    """The complete files stored more than a day ago, by the change that should name them."""
    cutoff = time.time() - ABANDONED_SECONDS
    found: dict[UUID, list[Path]] = {}
    for path in _root().glob("*-*.blob"):
        with contextlib.suppress(FileNotFoundError, ValueError):
            if path.lstat().st_mtime < cutoff:
                found.setdefault(UUID(hex=path.name.split("-")[0]), []).append(path)
    return found


def remove(change_id: UUID, checksum: str) -> None:
    # Only called for the exact operation's source after a durable terminal or
    # uncertain dispatch receipt, or when no saved change names it (its upload was
    # refused). No recursive deletion or arbitrary paths.
    _path(change_id, checksum).unlink(missing_ok=True)


async def cleanup_committed(change: AdapterPendingChange) -> None:
    """Best-effort cleanup after the dispatch/discard receipt is committed.

    Failure to unlink must never rewrite an acknowledged provider outcome.
    Unknown/applying crash orphans still need operator maintenance.
    """
    from app.services.hypervisor_storage_operations import is_reviewed_storage, validated_plan

    if not is_reviewed_storage(change) or getattr(change, "status", None) not in {
        "applied",
        "failed",
        "discarded",
        "reconciliation_required",
    }:
        return
    try:
        plan = validated_plan(change)
        if plan["checksum"]:
            await asyncio.to_thread(remove, change.id, plan["checksum"])
    except Exception:
        import logging

        logging.getLogger(__name__).warning("Committed storage upload source requires cleanup")
