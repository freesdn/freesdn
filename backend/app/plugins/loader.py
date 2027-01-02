# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Plugin Loader
=============================

Handles install, upgrade, uninstall, and runtime loading of third-party
plugins from the filesystem plugin directory.

Plugin directory layout::

    /data/plugins/
        acme-monitoring/
            plugin.yaml
            plugin.py
            requirements.txt
            .venv/              (isolated virtualenv per plugin)
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import fcntl
import importlib.util
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import timedelta
from io import BytesIO
from pathlib import Path
from types import CodeType
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID, uuid4

from fastapi import Depends, FastAPI, HTTPException, Request, UploadFile, status
from fastapi.routing import APIRoute
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from starlette.routing import WebSocketRoute

from app import __version__ as CORE_VERSION
from app.core.config import settings
from app.core.middleware import invalidate_route_cache
from app.core.url_secrets import exception_text, reply_text
from app.plugins.scheduler import plugin_scheduler
from app.plugins.schema import PluginManifest
from app.plugins.sdk import (
    FreeSDNPlugin,
    RequestRefused,
    bind_plugin_session,
    bind_request_caller,
    bind_request_plugin_runtime,
    reset_request_caller,
    reset_request_plugin_runtime,
)
from app.plugins.supervision import PluginNotReady, supervisor

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.models.plugins import InstalledPlugin

logger = logging.getLogger(__name__)

#: Shown instead of an install address that may still hold a credential.
INSTALL_SOURCE_HIDDEN = "(hidden: the address held a credential)"

#: What a worker records of a plugin's code once the plugin was uninstalled: whatever
#: is installed next is loaded again there (SORT F8).
_FORGOTTEN: tuple[str, tuple[int, int] | None] = ("", None)


def install_identity(plugin_dir: Path) -> tuple[int, int] | None:
    """Which install of a plugin is on disk: each install puts a new directory in place,
    made while the one before is still there, so its device and inode numbers tell
    them apart. None when it cannot be read."""
    try:
        found = os.stat(plugin_dir)
    except OSError:
        return None
    return found.st_dev, found.st_ino


def shown_install_source(source: str | None) -> str | None:
    """Where a plugin was installed from, as stored and as shown to administrators.

    A download address can carry a login or a signed query (``?token=``, a cloud
    storage signature) that no administrator should read back, and none of it is
    needed to say where the plugin came from (security review 2026-12-12: it was
    stored and returned as given). A web address keeps its scheme, host, port and
    path; any other source (``marketplace:<slug>``) is kept as it is. Whatever may
    still hold a credential is hidden whole (``app/core/url_secrets.py``).
    """
    from app.core.redaction import _key_is_sensitive
    from app.core.url_secrets import may_hold_credential

    if not source:
        return None
    text = source
    try:
        parts = urlsplit(source)
        host, port = parts.hostname, parts.port
    except ValueError:
        return INSTALL_SOURCE_HIDDEN
    if parts.scheme.lower() in ("http", "https") and host:
        netloc = f"[{host}]" if ":" in host else host
        if port is not None:
            netloc = f"{netloc}:{port}"
        text = urlunsplit((parts.scheme.lower(), netloc, parts.path, "", ""))
    if may_hold_credential(text, _key_is_sensitive):
        return INSTALL_SOURCE_HIDDEN
    return text


PLUGIN_DIR = Path(os.getenv("PLUGIN_DIR", "/data/plugins"))
MAX_ZIP_SIZE = 50 * 1024 * 1024
MAX_UNCOMPRESSED_SIZE = 200 * 1024 * 1024


class PluginLoadError(Exception):
    """Raised when a plugin fails to load."""

    #: The status of the reply that names it.
    http_status = 400


class PluginBeingUpdated(PluginLoadError):
    """An update of the plugin is under way, on this worker or another."""

    http_status = 409

    def __init__(self, plugin_id: str) -> None:
        super().__init__(
            f"'{plugin_id}' is being updated. An update that was cut off is undone by itself, "
            "within a minute as a rule and after 15 minutes at the latest. If this stays "
            "longer, restart the API. Only if that does not help, uninstall the plugin and "
            "install it again: that can delete the plugin's data."
        )


class PluginAlreadyCurrent(PluginLoadError):
    """An update to the version that is installed, and whose files are in place."""

    http_status = 409


def _version_tuple(value: str) -> tuple[int, ...] | None:
    """Parse a dotted version into comparable ints, or None if it is not one.

    Tolerant on purpose: a trailing suffix like "1.2.0-beta" compares on its
    numeric head. Returns None for anything with no leading number at all,
    which the caller treats as "cannot judge" rather than "incompatible".
    """
    parts: list[int] = []
    for chunk in str(value).strip().split("."):
        digits = ""
        for ch in chunk:
            if ch.isdigit():
                digits += ch
            else:
                break
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts) or None


def version_order(value: str) -> tuple[Any, ...] | None:
    """What says which of two plugin versions is the newer one, or None as above.

    A pre-release stands before the version it leads to, and after the pre-releases before
    it: 1.2.0-beta.2, 1.2.0-beta.10, 1.2.0. By the numbers alone 1.2.0-beta.2 was newer than
    1.2.0, and whoever had it was refused the finished version (E1752). 1.2 and 1.2.0 are
    the same version.
    """
    numbers, dash, rest = str(value).strip().partition("+")[0].partition("-")
    head = _version_tuple(numbers)
    if head is None:
        return None
    names = [(0, int(n), "") if n.isdecimal() else (1, 0, n) for n in rest.split(".")]
    while len(head) > 1 and head[-1] == 0:
        head = head[:-1]
    return (head, 0 if dash else 1, names if dash else [])


def _check_core_compatibility(manifest: PluginManifest) -> None:
    """Refuse a plugin that declares it needs a newer core than this one.

    install_plugin has advertised "Check FreeSDN core version compatibility" as
    step 2 since it was written, and never did it: min_core_version was parsed
    into the manifest schema and then read by nobody. A plugin declaring
    min_core_version 99.0.0 installed cleanly on core 26.08.2, and the operator
    found out when it failed at runtime against an API that did not exist yet.

    Fails OPEN on an unparseable version. This is a compatibility hint from the
    author, not a security control, and refusing to install a working plugin
    because its metadata has an unusual version string would trade a real
    failure for a cosmetic one.
    """
    required_raw = getattr(manifest, "min_core_version", None)
    if not required_raw:
        return
    required = _version_tuple(required_raw)
    current = _version_tuple(CORE_VERSION)
    if required is None or current is None:
        logger.warning(
            "Plugin %s declares min_core_version=%r which cannot be compared "
            "against core %r; allowing the install.",
            manifest.id,
            required_raw,
            CORE_VERSION,
        )
        return
    # Compare on the shorter length so 26.8 and 26.8.2 do not disagree.
    width = min(len(required), len(current))
    if current[:width] < required[:width]:
        raise PluginLoadError(
            f"Plugin '{manifest.id}' requires FreeSDN {required_raw} or newer, "
            f"but this instance is {CORE_VERSION}."
        )


async def _read_plugin_source(source: Any) -> bytes:
    """Return the archive bytes for a plugin install, from bytes or an upload.

    Test for BYTES, not for UploadFile.

    ``isinstance(source, UploadFile)`` looks correct and is not. FastAPI's
    UploadFile is a SUBCLASS of starlette's, and the multipart parser hands the
    endpoint a ``starlette.datastructures.UploadFile`` -- so an isinstance check
    against the fastapi child is always False. Every uploaded archive therefore
    skipped the streaming read, fell through to the raw object, and died on
    ``len(raw)`` with "object of type 'UploadFile' has no len()". Plugin install
    by upload, the primary install path, returned 500 for every file.

    Duck-typing on the bytes side is the durable fix: anything that is not
    already bytes is treated as an async file-like, which covers both UploadFile
    classes and any future replacement.
    """
    if isinstance(source, bytes | bytearray):
        raw = bytes(source)
        if len(raw) > MAX_ZIP_SIZE:
            raise PluginLoadError(
                f"Plugin archive too large ({len(raw)} bytes). "
                f"Maximum size is {MAX_ZIP_SIZE // (1024 * 1024)} MB."
            )
        return raw

    if not hasattr(source, "read"):
        raise PluginLoadError(f"Unsupported plugin source type: {type(source).__name__}")

    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await source.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        # Checked per chunk so an oversized upload is refused while it streams,
        # rather than after the whole thing is already in memory.
        if total > MAX_ZIP_SIZE:
            raise PluginLoadError(
                f"Plugin archive too large ({total} bytes). "
                f"Maximum size is {MAX_ZIP_SIZE // (1024 * 1024)} MB."
            )
        chunks.append(chunk)
    return b"".join(chunks)


class _UpgradeHookSession:
    """The upgrade's session as ``on_upgrade`` gets it, inside the hook's savepoint.

    Its ``commit`` only flushes: what the hook wrote is committed with the upgrade. A
    hook that committed the session itself and then raised kept what it wrote, though
    the warning said it was rolled back (SORT F7). Its ``rollback`` ends the
    hook with an error, so the savepoint takes back what the hook wrote: the session's
    own rollback took back the whole upgrade transaction. ``close`` does nothing (the
    session is the upgrade's). Everything else is the session's."""

    def __init__(self, session: AsyncSession, hook: str = "on_upgrade") -> None:
        self._session = session
        self._hook = hook

    async def commit(self) -> None:
        await self._session.flush()

    async def rollback(self) -> None:
        change = self._hook.removeprefix("on_")
        raise RuntimeError(
            f"{self._hook} cannot roll back the {change}'s transaction; raise instead, and "
            "what the hook wrote is rolled back"
        )

    async def close(self) -> None:
        return None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._session, name)


#: How a hook ended. "timed out" is a TimeoutError of its own, of a request it made, say;
#: "cut off" is the end of the time it has here.
HookEnd = Literal["done", "raised", "timed out", "cut off"]
#: After these the session is rolled back: the caller reads again what it needs.
_ROLLED_BACK = ("timed out", "cut off")


async def _run_hook(
    plugin_id: str,
    hook: str,
    db: AsyncSession,
    call: Callable[[_UpgradeHookSession], Awaitable[Any]],
    *,
    timeout: float | None = None,
) -> HookEnd:
    """Run ``hook`` in a savepoint: one that raised has what it wrote rolled back, and is
    logged. ``timeout`` instead of the supervisor's.

    After one that was cut off the session is rolled back, and what the caller read must
    be read again: cut off inside a query, the hook takes the connection with it,
    savepoint and all, and whatever came after it in the request ended in a 500. So after
    one that timed out by itself, which may have cut off its own query."""
    from sqlalchemy import text

    end: HookEnd = "done"
    try:
        async with db.begin_nested():
            try:
                async with supervisor.guard(
                    plugin_id, "lifecycle", timeout=timeout, record_only=True
                ) as limit:
                    await call(_UpgradeHookSession(db, hook))
                    # A hook that caught its cancellation and returned was "done", with
                    # half its work: no timeout is raised for it.
                    if limit.expired():
                        raise TimeoutError
            except TimeoutError:
                end = "cut off" if limit.expired() else "timed out"
                raise
            # A hook that caught its own database error leaves the transaction aborted, and
            # a savepoint cannot be released then, only rolled back: the install or the
            # uninstall ended in a 500, at every attempt (E1005). This fails in its place.
            await db.execute(text("SELECT 1"))
    except Exception as exc:
        if end == "done":
            end = "raised"
        why = "did not finish in time" if end == "cut off" else str(exc) or type(exc).__name__
        logger.warning("Plugin %s %s raised: %s", plugin_id, hook, why)
    if end in _ROLLED_BACK:
        await db.rollback()
    return end


async def run_upgrade_hook(
    plugin_id: str,
    plugin_instance: Any,
    from_version: str,
    db: AsyncSession,
    *,
    timeout: float | None = None,
) -> HookEnd:
    """Run ``on_upgrade`` in a savepoint: a hook that raised has what it wrote rolled
        back. The route commits the session before the plugin starts (an unsigned install's
        audit row), so a raised hook's partial writes were kept, even when the start then
        failed (12-18 recheck, Medium). The hook gets the session through
        :class:`_UpgradeHookSession`: its own commit or rollback reached past the savepoint
    . The caller undoes the upgrade unless the hook is done (E983)."""
    return await _run_hook(
        plugin_id,
        "on_upgrade",
        db,
        lambda session: plugin_instance.on_upgrade(from_version, session),
        timeout=timeout,
    )


async def run_install_hook(plugin_id: str, plugin_instance: Any, db: AsyncSession) -> HookEnd:
    """Run ``on_install`` in a savepoint, as :func:`run_upgrade_hook` runs its hook. A
    database error in it is logged and the install goes on, but it had ended the install's
    transaction, so the commit that followed failed: 500, at every attempt (E404)."""
    return await _run_hook(plugin_id, "on_install", db, plugin_instance.on_install)


async def run_uninstall_hook(
    plugin_id: str, plugin_instance: Any, db: AsyncSession, *, timeout: float | None = None
) -> HookEnd:
    """Run ``on_uninstall`` in a savepoint, as :func:`run_install_hook` runs its hook. A
    database error in it was logged and the uninstall went on, but it had ended the
    transaction: the files were deleted and the commit then failed, so the plugin stayed
    listed as installed without them (E902)."""
    return await _run_hook(
        plugin_id, "on_uninstall", db, plugin_instance.on_uninstall, timeout=timeout
    )


#: How long the on_stop hooks of a plugin being updated or uninstalled may run, all
#: together, before they are cancelled; and how long the cancelled ones get to end. Half of
#: the web server's 60 s for an answer in all (frontend/nginx, ``proxy_read_timeout``): at 60
#: the page was told that an update had failed which then succeeded.
STOP_HOOK_SECONDS = 25.0
STOP_CANCEL_SECONDS = 5.0

#: How long an uninstall's hooks may run in all: on_uninstall gets what the on_stop hooks
#: left of it. Each with its own limit, two that hang took the web server's whole 60 s.
UNINSTALL_HOOK_SECONDS = 50.0

#: How long the on_start of the version before may run, for all organizations together, when
#: a failed update puts it back. It runs under the plugin's lifecycle lock. The on_start of a
#: version just installed has as long, in the same request.
START_AGAIN_SECONDS = 30.0

#: How long an update's hooks may run in all: on_stop, on_upgrade (the supervisor's 30 s at
#: most) and the on_start after them, of the new version or, when the update is undone, of
#: the one before. It has its share in any case.
#: Each with its own limit they took 90 s, and the page never got the answer (E982). The
#: on_stop hooks have what the other two leave: cut off, they cost the plugin its clean-up,
#: a step that is cut off costs the update.
UPGRADE_HOOK_SECONDS = 50.0
UPGRADE_STOP_SECONDS = 10.0
START_AGAIN_SHARE = 10.0


#: What the locks are on: a file in the plugin folder, not the folder. On NFS a lock on a
#: folder is one inside that host only, and another host with the same folder undid an update
#: that ran; one on a file opened for writing is the server's (E1025). It is never deleted: a
#: lock on a deleted file is seen by nobody. A plugin's id cannot begin with a dot.
LOCK_FILE = ".updates.lock"

#: What is answered where that lock cannot be had at all, unlike one that somebody else holds:
#: a file system without locks, or a lock file this process may not write.
_NO_FILE_LOCKS = {
    errno.EACCES,
    errno.EBADF,
    errno.EINVAL,
    errno.ENOLCK,
    errno.EOPNOTSUPP,
    errno.EPERM,
    errno.EROFS,
}

#: There an update counts as cut off once it is this old. None that goes on is: installing
#: its Python dependencies takes 210 s at most, its hooks 50 s.
UNDO_WITHOUT_LOCKS_AFTER = timedelta(minutes=15)


def _open_lock_file() -> int:
    PLUGIN_DIR.mkdir(parents=True, exist_ok=True)
    return os.open(PLUGIN_DIR / LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)


@contextlib.asynccontextmanager
async def _update_under_way() -> AsyncIterator[None]:
    """Hold a shared lock on :data:`LOCK_FILE` for as long as an update runs, its way back
    included: any API process sees by it that the update goes on
    (:meth:`PluginLoader.undo_interrupted_updates`). An uninstall holds it too, so that no
    files are put back under it. The kernel lets go of it when the process ends, however
    it ends."""
    lock = None
    try:
        with contextlib.suppress(OSError):  # without locks here, the update's age tells
            lock = _open_lock_file()
            # In a thread: a start-up that is at it holds the lock for a moment.
            await asyncio.to_thread(fcntl.flock, lock, fcntl.LOCK_SH)
        yield
    finally:
        if lock is not None:
            os.close(lock)


def _holds(folder: Path, plugin_id: str, version: str) -> bool:
    """Whether ``folder`` has the files of this version of the plugin."""
    try:
        found = PluginManifest.from_yaml(str(folder / "plugin.yaml"))
    except Exception:
        return False
    return (found.id, found.version) == (plugin_id, version)


def _put_back(plugin_id: str, version: str) -> bool:
    """The files of ``version`` in their place: an update that ended with its process had
    not come to them, or set them aside (the newest such folder; one from an older failure
    may be there too). False when they are gone."""
    plugin_dir = PLUGIN_DIR / plugin_id
    aside = sorted(PLUGIN_DIR.glob(f".{plugin_id}-rollback-*"), key=lambda d: -d.stat().st_mtime)
    if not _holds(plugin_dir, plugin_id, version):
        previous = (folder / "previous" for folder in aside)
        kept = next((folder for folder in previous if _holds(folder, plugin_id, version)), None)
        if kept is None:
            return False
        if plugin_dir.exists():
            shutil.rmtree(plugin_dir)
        kept.rename(plugin_dir)
    for folder in aside:
        if not (folder / "previous").exists():  # nothing but a copy of the new version
            shutil.rmtree(folder, ignore_errors=True)
    return True


class PluginStartSuperseded(PluginLoadError):
    """A stop came while the plugin's on_start ran (a disable, an upgrade, an
    uninstall): the start was undone and nothing was published. The stop wins."""


class PluginStartTooSlow(Exception):
    """An on_start did not finish within the time its request has for it. It was cut off and
    nothing was published; nothing is broken either, and the next reconcile pass starts the
    plugin again, without a request that waits for it."""


@contextlib.asynccontextmanager
async def _start_limit(plugin_id: str, until: float | None) -> AsyncIterator[None]:
    """Cut the body off at ``until`` (the event loop's time; None: not at all) with a
    :class:`PluginStartTooSlow`."""
    limit = asyncio.timeout_at(until)
    try:
        async with limit:
            yield
            if limit.expired():  # it caught its cancellation and returned
                raise TimeoutError
    except TimeoutError as exc:
        if not limit.expired():
            raise
        raise PluginStartTooSlow(f"Plugin '{plugin_id}' did not start in time") from exc


class _UpgradeStepNotDone(PluginLoadError):
    """An on_upgrade that raised or did not finish: the update is undone."""


class _Undone(Exception):
    """A start that failed or was overtaken, unbound and left for its on_stop."""

    def __init__(self, runtime: FreeSDNPlugin, error: BaseException) -> None:
        super().__init__(str(error))
        self.runtime = runtime
        self.error = error


class PluginLoader:
    """Manages the lifecycle of third-party FreeSDN plugins."""

    def __init__(self) -> None:
        self._loaded: dict[str, FreeSDNPlugin] = {}
        self._plugin_classes: dict[str, type[FreeSDNPlugin]] = {}
        #: plugin_id -> the version (as the database said) and the directory
        #: (:func:`install_identity`) of the code loaded here: a pass of
        #: app.plugins.reconcile compares them with what is installed now and loads the
        #: plugin again where another worker installed a new version (SORT F8).
        self._loaded_from: dict[str, tuple[str, tuple[int, int] | None]] = {}
        self._active: dict[tuple[str, UUID], FreeSDNPlugin] = {}
        #: One start per plugin and organization at a time (start_for_org).
        self._start_guards: dict[tuple[str, UUID], asyncio.Lock] = {}
        #: How many stops each plugin and organization, and each plugin everywhere,
        #: has seen: a start that a stop overtook is not published.
        self._stop_marks: dict[tuple[str, UUID], int] = {}
        self._plugin_stop_marks: dict[str, int] = {}
        #: When the time of a plugin's last install is up, all its hooks together (start_until).
        self._hooks_until: dict[str, float] = {}
        #: Said once that no lock can be had on the lock file (undo_interrupted_updates).
        self._said_no_locks = False
        #: The runtimes (their ``id``) whose on_stop runs now, and its session (finish_stop).
        self._stopping: dict[int, AsyncSession | None] = {}
        # Track sys.path entries added per plugin for cleanup
        self._plugin_paths: dict[str, list[str]] = {}
        self._registered_routes: set[str] = set()
        #: plugin_id -> its routes as they were mounted (``_route_shape``), so an
        #: upgrade can tell what goes on running as it was.
        self._route_shape: dict[str, frozenset[tuple[str, str, Any]]] = {}
        #: plugins whose mounted route TABLE no longer matches their code.
        #: Method bodies reload in place; paths do not.
        self._restart_required: set[str] = set()
        #: plugin_id -> get_router source as it was when mounted.
        self._router_source: dict[str, str | None] = {}
        #: plugin_id -> the template object its MOUNTED routes are closed over,
        #: kept across an uninstall. FastAPI cannot unmount a route, so after an
        #: uninstall the handlers are still in the app and still bound to that
        #: object; dropping the only reference to it left a REINSTALL unable to
        #: reach the thing it had to update.
        self._orphaned_template: dict[str, FreeSDNPlugin] = {}
        # Populated by load_all_plugins(): plugin_ids the DB reports as active
        # whose package is not on disk. Read by the lifespan to degrade the
        # subsystem rather than let them look healthy while doing nothing.
        self.missing_on_disk: list[str] = []
        # NOTE: per-plugin lifecycle mutex. Install / upgrade /
        # uninstall / enable / disable for the same plugin_id must NOT
        # interleave — concurrent ZIP extraction into the same dir, or a
        # ``stop_plugin_everywhere`` racing with ``install``, can leave the
        # filesystem and ``_loaded`` map in inconsistent states (half-deleted
        # venvs, stale class refs, orphaned sys.path entries). One
        # ``asyncio.Lock`` per plugin_id, lazily created. We also guard
        # creation of the lock-table itself with a single ``_locks_lock``
        # so two concurrent first-time lookups can't both create a Lock
        # for the same plugin_id.
        self._lifecycle_locks: dict[str, asyncio.Lock] = {}
        self._locks_lock = asyncio.Lock()

    def lifecycle_lock(self, plugin_id: str) -> asyncio.Lock:
        """Public accessor for the per-plugin lifecycle lock.

        Callers (e.g. enable/disable endpoints) should
        ``async with plugin_loader.lifecycle_lock(plugin_id):`` around any
        sequence of loader operations they want to be atomic with install /
        upgrade / uninstall. Note: the underlying lock is non-reentrant —
        callers MUST NOT re-acquire it from within an already-held block.
        """
        # Synchronous variant of _lock_for: safe to call without await since
        # both dicts use simple GIL-protected reads; the rare miss is
        # resolved by the async path the first time _lock_for is called for
        # this plugin (e.g. during install). For endpoint code paths the
        # plugin already exists, so the lock is virtually always present.
        lock = self._lifecycle_locks.get(plugin_id)
        if lock is None:
            lock = asyncio.Lock()
            self._lifecycle_locks[plugin_id] = lock
        return lock

    async def _lock_for(self, plugin_id: str) -> asyncio.Lock:
        """Return (creating if needed) the per-plugin lifecycle lock.

        Lazily allocates one ``asyncio.Lock`` per plugin_id. The double-
        check pattern inside the ``_locks_lock`` critical section ensures
        two coroutines that race on the same brand-new plugin still share
        a single Lock.
        """
        lock = self._lifecycle_locks.get(plugin_id)
        if lock is not None:
            return lock
        async with self._locks_lock:
            lock = self._lifecycle_locks.get(plugin_id)
            if lock is None:
                lock = asyncio.Lock()
                self._lifecycle_locks[plugin_id] = lock
            return lock

    # ── Installation ─────────────────────────────────────────────────────────

    async def install_plugin(
        self,
        source: bytes | UploadFile,
        db: AsyncSession,
        installed_by_id: Any,
        source_url: str | None = None,
        *,
        expected_plugin_id: str | None = None,
        expected_version: str | None = None,
        before_mutation: Callable[[], Awaitable[None]] | None = None,
        keep_disabled: bool = False,
        upgrade_from: str | None = None,
        refuse_version: str | None = None,
    ) -> InstalledPlugin:
        """
        Install a plugin from a ZIP archive (``keep_disabled``: an upgrade of a plugin
        turned off for everyone leaves it off, as an install over one does;
        ``upgrade_from``: the version an upgrade replaces, for its on_upgrade).

        1. Extract to temp dir, parse plugin.yaml, validate
        2. Check FreeSDN core version compatibility
        3. Create isolated venv, pip install python_dependencies
        4. Copy to PLUGIN_DIR/{plugin_id}/
        5. Load plugin class, call plugin.on_install(db), or on_upgrade for an upgrade
        6. Register in DB
        """
        from sqlalchemy import select

        from app.models.plugins import InstalledPlugin

        raw = await _read_plugin_source(source)

        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            try:
                with zipfile.ZipFile(BytesIO(raw)) as zf:
                    # Check total uncompressed size (zip bomb protection)
                    total_size = sum(zi.file_size for zi in zf.infolist())
                    if total_size > MAX_UNCOMPRESSED_SIZE:
                        raise PluginLoadError(
                            f"Plugin archive uncompressed size too large "
                            f"({total_size} bytes). Maximum is "
                            f"{MAX_UNCOMPRESSED_SIZE // (1024 * 1024)} MB."
                        )

                    # Check for path traversal (zip-slip) before extraction
                    tmp_resolved = tmp.resolve()
                    for member in zf.namelist():
                        target = (tmp / member).resolve()
                        try:
                            target.relative_to(tmp_resolved)
                        except ValueError as exc:
                            raise PluginLoadError(
                                f"ZIP contains path traversal entry: {member}"
                            ) from exc
                        # The loader puts its packages on the import path: only the one
                        # made here from the hash-pinned list may be there (E1348).
                        if ".venv" in target.parts:
                            raise PluginLoadError(
                                "The plugin package brings its own .venv folder. Leave it out "
                                "and name the packages under python_dependencies."
                            )
                    zf.extractall(tmp)
            except zipfile.BadZipFile as exc:
                raise PluginLoadError(f"Invalid ZIP file: {exc}") from exc

            # Find plugin.yaml — may be at root or inside a single subdirectory
            manifest_path = tmp / "plugin.yaml"
            if not manifest_path.exists():
                subdirs = [d for d in tmp.iterdir() if d.is_dir()]
                if len(subdirs) == 1:
                    manifest_path = subdirs[0] / "plugin.yaml"
                    tmp = subdirs[0]

            if not manifest_path.exists():
                raise PluginLoadError("No plugin.yaml found in ZIP archive")

            manifest = PluginManifest.from_yaml(str(manifest_path))
            # An upgrade must never install a different plugin and strand the
            # requested row at "upgrading". Check before destination writes,
            # dependency installation, plugin imports, or lifecycle hooks.
            if expected_plugin_id is not None and manifest.id != expected_plugin_id:
                raise PluginLoadError(
                    f"Plugin archive ID '{manifest.id}' does not match "
                    f"upgrade target '{expected_plugin_id}'"
                )
            # The signed marketplace offer binds the manifest version as well
            # as the archive checksum. A publisher packaging mistake must not
            # install a different version than the operator selected.
            if expected_version is not None and manifest.version != expected_version:
                raise PluginLoadError(
                    f"Plugin archive version '{manifest.version}' does not match "
                    f"requested version '{expected_version}'"
                )
            _check_core_compatibility(manifest)
            if manifest.version == refuse_version:
                raise PluginAlreadyCurrent(
                    f"'{manifest.id}' is already on {manifest.version}. To install changed "
                    "code, give it a new version in plugin.yaml."
                )
            if manifest.python_dependencies and not settings.PLUGIN_ALLOW_RUNTIME_PYTHON_DEPS:
                raise PluginLoadError(
                    "Plugin declares python_dependencies but runtime dependency "
                    "installs are disabled by policy"
                )
            if upgrade_from is None:
                # The status alone: the row itself would stay in this session as it is now,
                # and be what the check under the lock below sees after the wait for it.
                there = await db.scalar(
                    select(InstalledPlugin.status).where(InstalledPlugin.plugin_id == manifest.id)
                )
                if there in ("disabled", "error"):
                    # Its tables are those of the version before. Installed over it, the new
                    # files got neither on_install nor on_upgrade, so its database changes
                    # never ran (E1247). As an update, one whose step fails is undone too.
                    return await self.upgrade_plugin(
                        manifest.id,
                        raw,
                        db,
                        installed_by_id,
                        expected_version=expected_version,
                        before_mutation=before_mutation,
                        source_url=source_url,
                    )
            plugin_dest = PLUGIN_DIR / manifest.id

            # NOTE: serialise lifecycle operations from this point
            # on — everything below mutates the filesystem destination,
            # ``_loaded``, ``_plugin_paths`` and ``_plugin_classes``, all of
            # which must be observed atomically per plugin_id. The lock is
            # acquired INSIDE the TemporaryDirectory context so that ``tmp``
            # remains valid for the ``shutil.copytree(tmp, plugin_dest)``
            # below.
            lifecycle_lock = await self._lock_for(manifest.id)
            async with lifecycle_lock:
                if before_mutation is not None:
                    await before_mutation()
                # Check if already installed (upgrade path)
                existing_db = await _get_installed_plugin(db, manifest.id)
                if existing_db and existing_db.status == "installed":
                    raise PluginLoadError(
                        f"Plugin '{manifest.id}' is already installed. "
                        "Use upgrade_plugin() to upgrade."
                    )
                if existing_db and existing_db.status == "upgrading" and upgrade_from is None:
                    raise PluginBeingUpdated(manifest.id)
                # A ZIP over a plugin turned off for everyone switched it on again.
                keep_disabled = keep_disabled or (
                    existing_db is not None and existing_db.status == "disabled"
                )
                step_limit = supervisor.DEFAULT_TIMEOUT_SECONDS

                PLUGIN_DIR.mkdir(parents=True, exist_ok=True)
                async with self._preserve_installation(manifest.id, plugin_dest, db) as (
                    candidate,
                    promote,
                ):
                    shutil.copytree(tmp, candidate)
                    if expected_plugin_id is not None:
                        # Only validated archives reach shutdown; prior files stay
                        # recoverable until the install transaction commits.
                        clock = asyncio.get_running_loop().time
                        step_limit = clock() + UPGRADE_HOOK_SECONDS - START_AGAIN_SHARE
                        await self.stop_plugin_everywhere(
                            manifest.id, db, seconds=UPGRADE_STOP_SECONDS
                        )
                        step_limit = min(step_limit - clock(), supervisor.DEFAULT_TIMEOUT_SECONDS)
                    promote()

                    # Install python dependencies into isolated venv (in thread to avoid
                    # blocking the event loop) only when explicitly enabled.
                    if manifest.python_dependencies:
                        began = asyncio.get_running_loop().time()
                        await _await_python_deps(plugin_dest, manifest.python_dependencies)
                        # Not the hooks' time: the start after it had its share only.
                        took = asyncio.get_running_loop().time() - began
                        self._hooks_until[manifest.id] += took

                    # Load the plugin class
                    plugin_instance, plugin_cls, added_paths = _load_plugin_class(
                        plugin_dest, manifest
                    )
                    _refuse_unguarded_routes(plugin_dest, manifest, plugin_cls)
                    self._plugin_paths[manifest.id] = added_paths
                    self._plugin_classes[manifest.id] = plugin_cls

                    # Reinstalling over a plugin whose routes are already mounted:
                    # let the EXISTING template adopt the new code, so the handlers
                    # closed over it start running the upgrade immediately. Records
                    # whether a restart is still needed for a changed route table.
                    self._restart_required.discard(manifest.id)
                    if manifest.id in self._registered_routes:
                        # The object the mounted handlers are closed over. Normally
                        # that is the live template; after an uninstall ``_loaded``
                        # no longer has it, because uninstall drops the entry while
                        # DELIBERATELY keeping ``_registered_routes`` (FastAPI cannot
                        # unmount, and forgetting would mount a second copy of every
                        # route). Reading ``_loaded`` directly therefore raised
                        # KeyError and turned every install-uninstall-reinstall into
                        # a 500 -- for any plugin that had ever served a request.
                        bound = self.mounted_template(manifest.id)
                        if bound is None:
                            # Routes are mounted and nothing here can reach what they
                            # point at. Say so rather than report a live upgrade.
                            self._restart_required.add(manifest.id)
                        else:
                            self._loaded[manifest.id] = bound
                            if not self.adopt_new_code(manifest.id, plugin_instance):
                                self._restart_required.add(manifest.id)
                            # Keep serving the object the routes point at.
                            plugin_instance = self._loaded[manifest.id]
                        self._orphaned_template.pop(manifest.id, None)

                    # Call on_install lifecycle hook: on a first install (or one after an
                    # uninstall, whose on_uninstall may have dropped what it made) only.
                    # It ran at every upgrade too and seeded its rows again (E404).
                    if existing_db is None or existing_db.status == "uninstalled":
                        if await run_install_hook(manifest.id, plugin_instance, db) in _ROLLED_BACK:
                            # Its rollback took back what was read here.
                            existing_db = await _get_installed_plugin(db, manifest.id)
                    elif upgrade_from is not None:
                        # Before the new version is committed: from then on the reconciler
                        # of any worker starts it, and it did while this hook still ran.
                        # Without the step it is not installed: nothing would say later
                        # that it is missing, and from which version it has to go. One
                        # that raised was only logged, and the reply said upgraded (E983).
                        step = await run_upgrade_hook(
                            manifest.id, plugin_instance, upgrade_from, db, timeout=step_limit
                        )
                        if step != "done":
                            why = "failed (the server log gives the reason)"
                            if step == "cut off":
                                why = f"did not finish within {round(step_limit, 1):g} s"
                            raise _UpgradeStepNotDone(f"its upgrade step (on_upgrade) {why}")
                    # A hook may take its time, and a rollback gives up what this locked.
                    if before_mutation is not None:
                        await before_mutation()

                    # Save to DB
                    # Register in memory (must happen before any return)
                    self._loaded[manifest.id] = plugin_instance
                    self._loaded_from[manifest.id] = (
                        manifest.version,
                        install_identity(plugin_dest),
                    )

                    if upgrade_from is not None:
                        # Read again, and locked until the commit below: a disable (or an
                        # enable) on another worker while the hooks ran was written over
                        # with what the row said before the update (E984).
                        existing_db = await _get_installed_plugin(db, manifest.id, for_update=True)
                        if existing_db is not None and existing_db.status != "upgrading":
                            keep_disabled = existing_db.status == "disabled"

                    if existing_db:
                        # Everything a new row gets: the plugin kept its old name,
                        # author and source, so an unsigned ZIP installed over an
                        # uninstalled marketplace plugin still read as from there (E422).
                        existing_db.name = manifest.name
                        existing_db.version = manifest.version
                        existing_db.description = manifest.description
                        existing_db.author = manifest.author
                        existing_db.license = manifest.license
                        existing_db.homepage = manifest.homepage
                        existing_db.installed_by = installed_by_id
                        existing_db.installed_from = shown_install_source(source_url)
                        existing_db.plugin_dir = str(plugin_dest)
                        # A plugin turned off for everyone stays off (E424).
                        existing_db.status = "disabled" if keep_disabled else "installed"
                        existing_db.is_active = not keep_disabled
                        existing_db.manifest_cache = manifest.model_dump()
                        await db.commit()
                        return existing_db
                    else:
                        record = InstalledPlugin(
                            plugin_id=manifest.id,
                            name=manifest.name,
                            version=manifest.version,
                            description=manifest.description,
                            author=manifest.author,
                            license=manifest.license,
                            homepage=manifest.homepage,
                            installed_by=installed_by_id,
                            installed_from=shown_install_source(source_url),
                            plugin_dir=str(plugin_dest),
                            is_active=True,
                            status="installed",
                            manifest_cache=manifest.model_dump(),
                        )
                        db.add(record)
                        await db.flush()
                        await db.refresh(record)
                        await db.commit()

                    return record

    @contextlib.asynccontextmanager
    async def _preserve_installation(
        self,
        plugin_id: str,
        plugin_dest: Path,
        db: AsyncSession,
    ) -> AsyncIterator[tuple[Path, Callable[[], None]]]:
        """Keep the prior package and runtime state until installation commits.

        The caller holds the per-plugin lifecycle lock. This recovers handled
        request failures; it is not a durable cross-process/crash transaction
        and cannot undo side effects a trusted plugin commits in its own hooks.
        """
        if plugin_dest.is_symlink() or (plugin_dest.exists() and not plugin_dest.is_dir()):
            raise PluginLoadError("The plugin destination must be a real directory")
        rollback_root = Path(tempfile.mkdtemp(prefix=f".{plugin_id}-rollback-", dir=PLUGIN_DIR))
        candidate = rollback_root / "candidate"
        previous = rollback_root / "previous"
        maps = (
            "_loaded",
            "_loaded_from",
            "_plugin_classes",
            "_plugin_paths",
            "_orphaned_template",
            "_router_source",
        )
        saved = {
            name: (plugin_id in getattr(self, name), getattr(self, name).get(plugin_id))
            for name in maps
        }
        templates = {}
        for name in ("_loaded", "_orphaned_template"):
            obj = saved[name][1]
            if obj is not None:
                templates[id(obj)] = (obj, obj.__class__, dict(obj.__dict__))
        previous_runtimes = {
            org: runtime for (pid, org), runtime in self._active.items() if pid == plugin_id
        }
        previous_restart = plugin_id in self._restart_required
        import_paths = set(sys.path)
        promoted = previous_moved = False
        retain_recovery = False
        now = asyncio.get_running_loop().time
        self._hooks_until[plugin_id] = now() + UPGRADE_HOOK_SECONDS

        def promote() -> None:
            nonlocal promoted, previous_moved
            if plugin_dest.exists():
                plugin_dest.rename(previous)
                previous_moved = True
            candidate.rename(plugin_dest)
            promoted = True

        try:
            yield candidate, promote
        except BaseException as original_error:
            # Roll back the failed SQL transaction before old hooks see it.
            try:
                await db.rollback()
            except BaseException:
                retain_recovery = True
                logger.exception("Could not roll back plugin %s database transaction", plugin_id)
            try:
                if promoted:
                    shutil.rmtree(plugin_dest)
                if previous_moved:
                    previous.rename(plugin_dest)
                for name, (present, value) in saved.items():
                    target = getattr(self, name)
                    if present:
                        target[plugin_id] = value
                    else:
                        target.pop(plugin_id, None)
                for obj, cls, attrs in templates.values():
                    obj.__class__ = cls
                    obj.__dict__.clear()
                    obj.__dict__.update(attrs)
                if previous_restart:
                    self._restart_required.add(plugin_id)
                else:
                    self._restart_required.discard(plugin_id)
                # Remove only paths this attempted plugin load introduced;
                # another plugin may have loaded while a hook was awaiting I/O.
                prefix = str(plugin_dest / ".venv") + os.sep
                sys.path[:] = [
                    path for path in sys.path if path in import_paths or not path.startswith(prefix)
                ]
            except BaseException:
                retain_recovery = True
                logger.exception("Could not restore plugin %s files or code", plugin_id)
            if not retain_recovery:
                start_until = self.start_until(plugin_id)
                for org_id, runtime in previous_runtimes.items():
                    if self._active.get((plugin_id, org_id)) is runtime:
                        continue
                    if id(runtime) in self._stopping:
                        # Its on_stop goes on though it was cancelled, and what a start gives
                        # this runtime, the SDK's on_stop at its end takes away again. The
                        # reconciler starts a new one.
                        logger.warning(
                            "Plugin %s: on_stop for org %s still runs; the next reconcile pass "
                            "starts the version before",
                            plugin_id,
                            org_id,
                        )
                        setattr(original_error, "plugin_starts_later", True)  # noqa: B010
                        continue
                    limit = asyncio.timeout_at(start_until)
                    try:
                        # Reuse the prior instance so its in-memory counters
                        # survive; recreate contexts/subscriptions closed by stop.
                        runtime._init_context(org_id, db)
                        async with limit:
                            await runtime.on_start(org_id, db)
                            await db.commit()  # what it wrote, as after any start
                        runtime.bind_event_subscriptions()
                        self._active[(plugin_id, org_id)] = runtime
                        # As a normal start does: what on_start registered stays hidden
                        # until then, and the restored version ran without its AI
                        # tools, triggers and actions until a restart (E403).
                        self._publish_bridges(plugin_id, runtime)
                        setattr(original_error, "plugin_runs_again", True)  # noqa: B010
                    except BaseException:
                        slow = limit.expired()
                        self._release_bridges(plugin_id, runtime)
                        # What it wrote until then went with the next organization's commit.
                        # Cut off in a query, it took the connection with it.
                        with contextlib.suppress(BaseException):
                            await db.rollback()
                        with contextlib.suppress(BaseException):
                            await self._run_stop_hooks(
                                plugin_id, [(org_id, runtime)], now() + STOP_CANCEL_SECONDS
                            )
                        if slow:
                            # Nothing is broken: its files and its row are back. The
                            # reconciler starts it, and the organizations after this one,
                            # without holding the plugin's lifecycle lock for it.
                            logger.warning(
                                "Plugin %s: the version before did not start again in time for "
                                "org %s; the next reconcile pass starts it",
                                plugin_id,
                                org_id,
                            )
                            setattr(original_error, "plugin_starts_later", True)  # noqa: B010
                            break
                        retain_recovery = True
                        logger.exception(
                            "Could not restore plugin %s runtime for org %s", plugin_id, org_id
                        )
            if retain_recovery:
                # The upgrade caller must not advertise a restored healthy row
                # when any part of recovery failed. Keep recoverable old files, and
                # tell it where: they go when the plugin was uninstalled meanwhile.
                setattr(original_error, "plugin_recovery_files", rollback_root)  # noqa: B010
                with contextlib.suppress(BaseException):
                    left = max(0.0, self._hooks_until[plugin_id] - now())
                    await self.stop_plugin_everywhere(plugin_id, db, seconds=left)
                logger.error(
                    "Plugin %s recovery incomplete; retained files at %s", plugin_id, rollback_root
                )
            raise
        finally:
            if not retain_recovery:
                try:
                    shutil.rmtree(rollback_root)
                except OSError:
                    # Do not turn an already committed install into a reported
                    # failure merely because removing its old directory failed.
                    logger.warning(
                        "Plugin %s rollback-directory cleanup failed at %s",
                        plugin_id,
                        rollback_root,
                        exc_info=True,
                    )

    def start_until(self, plugin_id: str) -> float:
        """When (the event loop's time) the on_start that follows an install is cut off, for
        all organizations together. It has what the install's other hooks left of their time,
        and its share in any case: without a limit, the page got no answer about an update
        that was done (E1021). That share is what a plugin has when the API starts, too."""
        now = asyncio.get_running_loop().time()
        left = self._hooks_until.get(plugin_id, now) - now
        return now + min(START_AGAIN_SECONDS, max(START_AGAIN_SHARE, left))

    @_update_under_way()
    async def uninstall_plugin(
        self,
        plugin_id: str,
        db: AsyncSession,
        *,
        before_mutation: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        """
        Remove a plugin.

        1. Call on_uninstall lifecycle hook
        2. Remove from memory
        3. Set the plugin dir aside
        4. Mark DB record as uninstalled
        5. Delete the plugin dir, or put it back when 4 could not be committed
        """
        # NOTE: serialise per-plugin lifecycle (see install_plugin).
        lifecycle_lock = await self._lock_for(plugin_id)
        async with lifecycle_lock:
            if before_mutation is not None:
                await before_mutation()
            record = await _get_installed_plugin(db, plugin_id)
            if not record:
                raise PluginLoadError(f"Plugin '{plugin_id}' is not installed")

            now = asyncio.get_running_loop().time
            hooks_until = now() + UNINSTALL_HOOK_SECONDS
            await self.stop_plugin_everywhere(plugin_id, db)

            # Call lifecycle hook if loaded
            plugin_instance = self._loaded.get(plugin_id)
            if plugin_instance:
                left = min(supervisor.DEFAULT_TIMEOUT_SECONDS, hooks_until - now())
                ended = await run_uninstall_hook(plugin_id, plugin_instance, db, timeout=left)
                if ended in _ROLLED_BACK:
                    record = await _get_installed_plugin(db, plugin_id)
                    if not record:
                        raise PluginLoadError(f"Plugin '{plugin_id}' is not installed")

                if plugin_id in self._registered_routes:
                    # Its handlers are still mounted and still closed over this
                    # object, so a later reinstall has to be able to update it.
                    self._orphaned_template[plugin_id] = plugin_instance
                del self._loaded[plugin_id]
                self._loaded_from.pop(plugin_id, None)
                self._plugin_classes.pop(plugin_id, None)
                # A reinstall deserves a clean slate: carrying a quarantine
                # across an uninstall would keep punishing the replacement for
                # what its predecessor did.
                supervisor.reset(plugin_id)
                # NOT discarded. FastAPI cannot unmount a route, so after an
                # uninstall the plugin's routes are still in the app; forgetting
                # that made a REINSTALL mount a SECOND copy of every one of
                # them. FastAPI serves the first match, which is the ORIGINAL
                # handler, so the reinstalled plugin kept running its old code
                # while the UI showed the new version -- and each cycle grew the
                # route table permanently.
                #
                # Leaving the entry is safe: plugin_route_guard already answers
                # 410 for a plugin that is not active for the caller's
                # organization, which is exactly what an uninstalled one is.

            # Clean up sys.path entries added for this plugin
            for p in self._plugin_paths.pop(plugin_id, []):
                with contextlib.suppress(ValueError):
                    sys.path.remove(p)

            record.status = "uninstalled"
            record.is_active = False
            await db.flush()

            # Remove directory, once the removal is recorded: deleted before it, a commit
            # that failed left a plugin listed as installed without its files (E902). It is
            # renamed before it, not deleted after it under its own name: from the commit on
            # another worker may install the plugin again, into that directory.
            plugin_dir = Path(record.plugin_dir)
            doomed = plugin_dir
            if plugin_dir.exists():
                aside = plugin_dir.with_name(f".{plugin_dir.name}-removed-{uuid4().hex}")
                try:
                    doomed = plugin_dir.rename(aside)
                except OSError:
                    logger.warning(
                        "Plugin %s: its directory could not be set aside", plugin_id, exc_info=True
                    )
            try:
                await db.commit()
            except BaseException:
                if doomed != plugin_dir:
                    doomed.rename(plugin_dir)
                raise
            if doomed.exists():
                shutil.rmtree(doomed, ignore_errors=True)

    @_update_under_way()
    async def upgrade_plugin(
        self,
        plugin_id: str,
        source: bytes | UploadFile,
        db: AsyncSession,
        installed_by_id: Any,
        *,
        expected_version: str | None = None,
        before_mutation: Callable[[], Awaitable[None]] | None = None,
        source_url: str | None = None,
    ) -> InstalledPlugin:
        """Upgrade an installed plugin to a new version (``source_url``: where it came
        from; None for an uploaded archive). One whose on_upgrade raises or does not
        finish is undone, as one that cannot be loaded is."""

        if before_mutation is not None:
            await before_mutation()
        # Locked until the commit below: of two updates on two workers the second finds
        # "upgrading". Both went on, and when the first was then undone its old files
        # stood under the row of the second.
        existing = await _get_installed_plugin(db, plugin_id, for_update=True)
        if not existing:
            raise PluginLoadError(f"Plugin '{plugin_id}' is not installed")
        if existing.status == "upgrading":
            raise PluginBeingUpdated(plugin_id)
        if existing.status == "uninstalled":
            # Its files are gone and its row is only a memory: an upgrade put it back in
            # use without the install it needs.
            raise PluginLoadError(f"Plugin '{plugin_id}' was uninstalled. Install it again first.")

        from_version = existing.version

        # Re-install overtop (install_plugin handles this).
        #
        # The "upgrading" marker is COMMITTED before the install runs, so if the
        # install raises -- a corrupt archive, a failed manifest validation, a
        # bad signature -- the exception used to propagate with the row still
        # reading "upgrading". Nothing ever set it back. load_all_plugins only
        # loads rows whose status is "installed", so the plugin was silently
        # dropped at every subsequent startup: a single bad upload permanently
        # disabled a working plugin, and the only visible symptom was that it
        # stopped existing.
        previous_status = existing.status
        previous_active = existing.is_active
        previous_manifest = existing.manifest_cache
        # A script that sends an update again after a 5xx (the plugin was updated and did not
        # start) made the whole update again. Taken where there is something to repair: a
        # plugin in "error", one turned off, one whose files are gone or do not load here: not
        # when the API started, or not in place of an older version (:meth:`forget_code`). An
        # older version still loaded here is no sign of it: the update may have been made on
        # another worker a moment ago, and be the one that is sent again.
        in_place = (
            _holds(PLUGIN_DIR / plugin_id, plugin_id, from_version)
            and self._loaded_from.get(plugin_id, _FORGOTTEN) != _FORGOTTEN
        )
        current = from_version if previous_status == "installed" and in_place else None
        existing.status = "upgrading"
        await db.commit()

        try:
            record = await self.install_plugin(
                source,
                db,
                installed_by_id,
                source_url,
                expected_plugin_id=plugin_id,
                expected_version=expected_version,
                before_mutation=before_mutation,
                keep_disabled=previous_status == "disabled",
                upgrade_from=from_version,
                refuse_version=current,
            )
        except BaseException as original_error:
            # Put the row back the way we found it, then let the caller see the
            # real error. Best-effort: a rollback failure must not mask the
            # original exception.
            state: str | None = None  # what the version before is now, once it is back
            broken = False  # it is not: the plugin is in "error"
            try:
                await db.rollback()
                # Only a row that still says "upgrading" is this update's to put back. The
                # lifecycle lock is this worker's own, and released by now: a disable or an
                # uninstall that came meanwhile was written over, and the plugin ran again,
                # or read "error" without its files (E984). Locked until the commit, so that
                # none comes in between. A runtime started again for a plugin that is off
                # now is stopped by the reconciler, as after any change on another worker.
                stale = await _get_installed_plugin(db, plugin_id, for_update=True)
                if stale is not None:
                    kept_files = getattr(original_error, "plugin_recovery_files", None)
                    if stale.status == "upgrading":
                        # One turned off for everyone stays so: in "error", the update that
                        # repaired it switched it on. An upload repairs it as it is, off.
                        broken = kept_files is not None and previous_status != "disabled"
                        stale.status = "error" if broken else previous_status
                        stale.is_active = False if kept_files is not None else previous_active
                        stale.version = from_version
                        stale.manifest_cache = previous_manifest
                    elif stale.status != "uninstalled" and _holds(
                        PLUGIN_DIR / plugin_id, plugin_id, from_version
                    ):
                        # An uninstall elsewhere ended the "upgrading", and an install there
                        # went through. The files of this version are back in its place, so
                        # the row says so too.
                        stale.version = from_version
                        stale.manifest_cache = previous_manifest
                    left_as = str(stale.status)
                    await db.commit()
                    if left_as == "uninstalled":
                        # Nobody comes back for these. The plugin's own folder is not
                        # touched: the uninstall took it, and a new install may be there.
                        if kept_files is not None:
                            shutil.rmtree(kept_files, ignore_errors=True)
                    elif kept_files is None:
                        state = left_as
            except Exception:
                broken = False
                logger.error(
                    "Could not restore plugin %s to status=%r after a failed upgrade; "
                    "it may need to be re-enabled by hand",
                    plugin_id,
                    previous_status,
                    exc_info=True,
                )
            if state is not None and isinstance(original_error, _UpgradeStepNotDone):
                if state == "installed":
                    # What this worker knows: the plugin may run on the others.
                    now = "is back, but is not running on this worker yet"
                    if getattr(original_error, "plugin_starts_later", False):
                        now = "is back and starts again shortly"
                    elif getattr(original_error, "plugin_runs_again", False):
                        now = "runs again"
                elif state == previous_status:
                    now = "is back as it was"
                else:
                    now = f"is back, and was {state} meanwhile"
                raise PluginLoadError(
                    f"{original_error}, so the update was undone. Version {from_version} {now}."
                ) from original_error
            if broken and isinstance(original_error, _UpgradeStepNotDone):
                raise PluginLoadError(
                    f"{original_error}, and version {from_version} could not be started again. "
                    "The plugin is in error and turned off for everyone: enable it to try "
                    "again, or update it."
                ) from original_error
            raise

        return record

    # ── Loading at startup ────────────────────────────────────────────────────

    async def undo_interrupted_updates(self, db: AsyncSession) -> None:
        """Put back the version before of a plugin whose update ended with its API process:
        its row said "upgrading" for good, with the new files in place and without their
        upgrade step (E987). A start does it, and a reconcile pass for what a start left.
        Nothing is touched while an update or an uninstall runs in any API process, or
        another one is at this: each holds a lock on :data:`LOCK_FILE`, and this raises
        BlockingIOError. Where there are no such locks, only an update is undone that is too
        old to go on (:data:`UNDO_WITHOUT_LOCKS_AFTER`); the lock on its row keeps two
        processes from undoing it together."""
        from sqlalchemy import func, select

        from app.models.plugins import InstalledPlugin

        interrupted = select(InstalledPlugin).where(InstalledPlugin.status == "upgrading")
        if not (await db.execute(interrupted)).scalars().all():
            return
        lock = None
        try:
            try:
                lock = _open_lock_file()
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno not in _NO_FILE_LOCKS:
                    raise
                if not self._said_no_locks:
                    self._said_no_locks = True
                    logger.warning(
                        "No lock can be had on %s (%s): a plugin update that was cut off is "
                        "undone %d minutes after it began, not at once",
                        PLUGIN_DIR / LOCK_FILE,
                        exc.strerror,
                        UNDO_WITHOUT_LOCKS_AFTER.total_seconds() // 60,
                    )
                interrupted = interrupted.where(
                    InstalledPlugin.updated_at < func.now() - UNDO_WITHOUT_LOCKS_AFTER
                )
            now = interrupted.with_for_update().execution_options(populate_existing=True)
            for row in (await db.execute(now)).scalars().all():
                back = _put_back(row.plugin_id, row.version)
                # An update leaves is_active as it was until it is done.
                row.status = ("installed" if row.is_active else "disabled") if back else "error"
                row.is_active = row.is_active and back
                logger.error(
                    "Plugin %s: its update ended with the API process. %s",
                    row.plugin_id,
                    f"Version {row.version} is back."
                    if back
                    else f"Version {row.version} is gone: update the plugin again, or uninstall "
                    "it and install it again.",
                )
            await db.commit()
        finally:
            if lock is not None:
                os.close(lock)

    async def load_all_plugins(self, db: AsyncSession) -> list[FreeSDNPlugin]:
        """Called at app startup. Load all active installed plugins from DB."""
        from sqlalchemy import select

        from app.models.plugins import InstalledPlugin

        try:
            await self.undo_interrupted_updates(db)
        except BlockingIOError:
            logger.info("Interrupted plugin updates are left to a later pass: one still runs")
        except Exception:
            await db.rollback()
            logger.exception("An interrupted plugin update could not be undone")

        result = await db.execute(
            select(InstalledPlugin).where(
                InstalledPlugin.is_active,
                InstalledPlugin.status == "installed",
            )
        )
        records = result.scalars().all()

        loaded = []
        # Plugins the database says are installed and active but whose files are
        # not on disk. That is not a warning-and-carry-on situation: the routes
        # are gone, on_event never fires, and the UI still shows the plugin as
        # running. The lifespan reads this to degrade the subsystem so /health
        # says so out loud.
        self.missing_on_disk = []
        for record in records:
            plugin_dir = Path(record.plugin_dir)
            if not plugin_dir.exists():
                logger.warning(
                    "Plugin %s is active in the database but its files are missing at %s. "
                    "It will NOT run. This is what an ephemeral PLUGIN_DIR looks like after "
                    "a container is recreated; check that /data/plugins is on a named volume.",
                    record.plugin_id,
                    plugin_dir,
                )
                self.missing_on_disk.append(record.plugin_id)
                continue
            try:
                manifest = PluginManifest.from_yaml(str(plugin_dir / "plugin.yaml"))
                lifecycle_lock = await self._lock_for(manifest.id)
                async with lifecycle_lock:
                    identity = install_identity(plugin_dir)
                    plugin_instance, plugin_cls, added_paths = _load_plugin_class(
                        plugin_dir, manifest
                    )
                    self._loaded[manifest.id] = plugin_instance
                    self._plugin_classes[manifest.id] = plugin_cls
                    self._plugin_paths[manifest.id] = added_paths
                    self._loaded_from[manifest.id] = (record.version, identity)
                loaded.append(plugin_instance)
                logger.info("Loaded plugin %s@%s", manifest.id, manifest.version)
            except Exception as exc:
                logger.error("Failed to load plugin %s: %s", record.plugin_id, exc, exc_info=True)

        return loaded

    def restart_required(self, plugin_id: str) -> bool:
        """Does this plugin need an API restart to serve its current code?

        False for the ordinary case now that code reloads in place. True only
        when the new version changed its route table, because paths were fixed
        when the router was mounted.
        """
        return plugin_id in self._restart_required

    def mounted_template(self, plugin_id: str) -> FreeSDNPlugin | None:
        """The object this plugin's MOUNTED route handlers are closed over.

        Normally the live template. After an uninstall it is the orphan: the
        handlers are still in the app -- FastAPI cannot unmount a route -- and
        still bound to the object that was loaded then, while ``_loaded`` has
        dropped it. A reinstall has to update THAT object, so it must be able to
        find it; reading ``_loaded`` directly raised KeyError and made every
        install-uninstall-reinstall cycle a 500 for any plugin that had ever
        served a request.

        None means the routes are mounted and nothing here can reach what they
        point at, which is the one case that genuinely needs a restart.
        """
        return self._loaded.get(plugin_id) or self._orphaned_template.get(plugin_id)

    def register_plugin_routes(
        self, app: FastAPI, plugin_id: str, *, replace: bool = False
    ) -> None:
        """Mount a loaded plugin's API routes into the running FastAPI app.

        ``replace`` is accepted and deliberately does nothing to the route
        TABLE -- see :meth:`adopt_new_code`, which is what actually makes an
        upgrade take effect.
        """
        if plugin_id in self._registered_routes and not replace:
            return
        if plugin_id in self._registered_routes:
            return
        plugin = self._loaded.get(plugin_id)
        if not plugin:
            return
        router = plugin.get_router()
        # One installed before these were refused (E1282, E1592): the rest of it goes on.
        for routes, route, path in _unguarded_routes(router):
            routes.remove(route)
            logger.warning(
                "Plugin %s: its %s %s is left out. FreeSDN serves only routes of a plugin that "
                "are HTTP routes of FastAPI, as nothing asks for a login at any other",
                plugin_id,
                "WebSocket route" if isinstance(route, WebSocketRoute) else "route",
                path,
            )
        if router.routes:
            prefix = self.get_route_prefix(plugin_id)
            # Before the supervisor wraps the handlers: their source would be read from
            # this file. And now, for the reason that is given for the source below.
            self._route_shape[plugin_id] = _route_shape(router)
            _supervise_router(router, plugin_id)
            app.include_router(
                router,
                prefix=prefix,
                tags=[plugin.manifest.name],
                dependencies=[Depends(self._build_route_guard(plugin_id))],
            )
            self._registered_routes.add(plugin_id)
            # Captured NOW, while the old file is still on disk. Reading it
            # later is too late: an upgrade replaces plugin.py at the same
            # path, so inspect.getsource on the OLD class returns the NEW
            # file and every comparison says "unchanged".
            self._router_source[plugin_id] = _source_of(plugin.__class__.get_router)
            # The trailing-slash normalizer caches the route table on first
            # request and would never see these. Without this, a plugin
            # installed into a running instance answers /my-plugin/ and 404s on
            # /my-plugin -- and the scaffold's own nav_items path is the bare
            # form, so the first thing an author clicks after installing is the
            # one spelling that fails.
            invalidate_route_cache()
            logger.info("Registered routes for plugin %s at %s", plugin_id, prefix)

    def adopt_new_code(self, plugin_id: str, new_instance: FreeSDNPlugin) -> bool:
        """Make already-mounted routes run the NEW version's code.

        A plugin's REST handlers are closures over the TEMPLATE instance built
        when the plugin was first loaded. Reinstalling or upgrading replaced the
        files and built a new template, but the mounted closures still pointed
        at the old object: new code on disk, new version in the UI, old
        behaviour on every endpoint. The only advertised remedy was "restart the
        API", which on an appliance means dropping every other plugin, every
        websocket and every in-flight request to pick up a one-line fix.

        The fix is to let the EXISTING object adopt the new class, rather than
        trying to re-point the routes at a new object. Rebinding ``__class__``
        keeps the identity every closure already captured while sending method
        lookup to the new code, so the handlers are running the upgrade the
        moment this returns.

        Route removal was the other candidate and was rejected on purpose:
        fastapi wraps every ``include_router`` in an opaque ``_IncludedRouter``
        whose children are not reachable as ``.routes``, so unmounting means
        reaching into internals that this codebase has already been bitten by
        once across a version bump.

        Returns True when the reload is COMPLETE. It is not complete when the
        new version changed its route table: paths and methods were fixed at
        mount time, so an added, removed or renamed endpoint still needs a
        restart. Callers report that rather than leave it to be discovered.
        """
        old = self._loaded.get(plugin_id)
        if old is None or old is new_instance:
            return True

        # What reloads and what does not, measured rather than assumed:
        #
        #   METHOD bodies reload. Verified live -- a settings method changed to
        #   return 777 and then 888 was picked up on the next request each time,
        #   with no restart.
        #
        #   ROUTE HANDLER bodies do NOT. ``get_router`` builds its handlers as
        #   closures once, at mount time, and rebinding the class does not
        #   rewrite a function object that already exists.
        #
        # So the question that decides whether a restart is still needed is
        # narrow and answerable: did ``get_router`` itself change, or a route that
        # it takes from elsewhere: another method, or a router inside (E1620)?
        mounted_source = self._router_source.get(plugin_id)
        changed_routes = _get_router_changed(
            mounted_source, new_instance.__class__
        ) or self.routes_changed(plugin_id, new_instance)

        try:
            old.__class__ = new_instance.__class__
            # Carry the new instance's freshly-initialised state across, then
            # restore the bindings the running object owns: ctx and event
            # subscriptions belong to THIS object's lifecycle, and replacing
            # them would orphan live subscriptions.
            ctx = getattr(old, "_ctx", None)
            subs = getattr(old, "_event_subscription_ids", None)
            old.__dict__.update(
                {k: v for k, v in new_instance.__dict__.items() if not k.startswith("_ctx")}
            )
            if ctx is not None:
                old._ctx = ctx
            if subs is not None:
                old._event_subscription_ids = subs
        except TypeError:
            # Incompatible layout (a plugin using __slots__, say). Nothing is
            # broken; the reload just did not happen.
            logger.warning(
                "Plugin %s could not adopt new code in place; a restart is required",
                plugin_id,
            )
            return False

        if not changed_routes:
            # Handlers are equivalent, so what is mounted now matches this
            # version. Refresh the baseline or the next upgrade compares
            # against a version nobody is running.
            self._router_source[plugin_id] = _source_of(new_instance.__class__.get_router)
        logger.info("Plugin %s adopted new code without a restart", plugin_id)
        if changed_routes:
            logger.info(
                "Plugin %s changed its routes; its HTTP handlers still need a restart",
                plugin_id,
            )
            return False
        return True

    def routes_changed(self, plugin_id: str, plugin: FreeSDNPlugin) -> bool:
        """Would this version need a restart to serve its routes?"""
        before = self._route_shape.get(plugin_id)
        if before is None:
            return False
        try:
            return _route_shape(plugin.get_router()) != before
        except Exception:  # noqa: BLE001
            return True

    def unregister_plugin_routes(self, plugin_id: str) -> None:
        """FastAPI route removal is restart-only; keep an explicit no-op stub.

        Removing routes would mean walking into ``_IncludedRouter``, whose
        children fastapi does not expose. :meth:`adopt_new_code` reloads the
        code behind the existing routes instead, which covers everything except
        a changed route TABLE.
        """
        logger.debug("Plugin route unregistration requested for %s (restart required)", plugin_id)

    def code_changed(self, plugin_id: str, version: str, plugin_dir: str | Path) -> bool:
        """Is the code loaded here for ``plugin_id`` not what is installed now: another
        version in the database, another install on disk (:func:`install_identity`), or
        the plugin was uninstalled since (:meth:`forget_code`)? False when nothing is
        loaded here, or it was loaded without either recorded."""
        loaded_from = self._loaded_from.get(plugin_id)
        if loaded_from is None or plugin_id not in self._loaded:
            return False
        return loaded_from != (version, install_identity(Path(plugin_dir)))

    def loaded_code(self) -> dict[str, tuple[str, tuple[int, int] | None]]:
        """What :meth:`code_changed` compares, for each plugin loaded here."""
        return dict(self._loaded_from)

    def forget_code(self, plugin_id: str) -> None:
        """The plugin was uninstalled on another worker: what is installed next is loaded
        again here, the same version in a directory that took the old one's numbers
        too. Or the version installed there cannot be loaded here: the same version may be
        sent again, to repair it (:meth:`upgrade_plugin`)."""
        if plugin_id in self._loaded:
            self._loaded_from[plugin_id] = _FORGOTTEN

    def reload_code(
        self, plugin_id: str, version: str, plugin_dir: str | Path
    ) -> list[tuple[UUID, FreeSDNPlugin]]:
        """Load the code another worker installed for ``plugin_id`` in place of the code
        loaded here, as an install does on its own worker (mounted routes adopt it), and
        take out the runtimes that run the old code (:meth:`detach_everywhere`; a start
        under way is undone). Returns them for :meth:`finish_stop`, which the caller runs
        after releasing the plugin's lifecycle lock, held for this call.

        Neither on_install nor on_upgrade runs: they ran where it was installed. Raises,
        changing nothing here, when the new code cannot be loaded."""
        directory = Path(plugin_dir)
        identity = install_identity(directory)
        manifest = PluginManifest.from_yaml(str(directory / "plugin.yaml"))
        if manifest.id != plugin_id:
            raise PluginLoadError(f"The files installed for '{plugin_id}' are another plugin's")
        plugin_instance, plugin_cls, added_paths = _load_plugin_class(directory, manifest)
        detached = self.detach_everywhere(plugin_id)
        kept = self._plugin_paths.get(plugin_id, [])
        self._plugin_paths[plugin_id] = kept + [path for path in added_paths if path not in kept]
        self._plugin_classes[plugin_id] = plugin_cls
        self._loaded[plugin_id] = self._behind_mounted_routes(plugin_id, plugin_instance)
        self._loaded_from[plugin_id] = (version, identity)
        if manifest.version != version:
            logger.warning(
                "Plugin %s: the database says version %s, its files here are %s",
                plugin_id,
                version,
                manifest.version,
            )
        return detached

    def _behind_mounted_routes(self, plugin_id: str, loaded: FreeSDNPlugin) -> FreeSDNPlugin:
        """The template to go on with after ``loaded``: where the plugin's routes are mounted,
        the one they are closed over, which takes over the new code. As an install does on
        its own worker."""
        self._restart_required.discard(plugin_id)
        if plugin_id not in self._registered_routes:
            return loaded
        bound = self.mounted_template(plugin_id)
        self._orphaned_template.pop(plugin_id, None)
        if bound is None:
            self._restart_required.add(plugin_id)
            return loaded
        self._loaded[plugin_id] = bound
        if not self.adopt_new_code(plugin_id, loaded):
            self._restart_required.add(plugin_id)
        return bound

    async def load_plugin(self, plugin_id: str, db: AsyncSession) -> FreeSDNPlugin:
        """Load a single installed plugin into memory. Whatever is wrong with its files is a
        :class:`PluginLoadError`: an enable tells by it that the plugin needs a repair, and
        left one with a broken plugin.yaml or a refused import "installed" (E951)."""
        from app.plugins.sandbox import PluginSecurityError

        record = await _get_installed_plugin(db, plugin_id)
        if not record or record.status == "uninstalled":
            raise PluginLoadError(f"Plugin '{plugin_id}' is not installed")

        plugin_dir = Path(record.plugin_dir)
        if not plugin_dir.exists():
            # Deliberately no absolute path: this is the one PluginLoadError
            # that carried one, and these messages are surfaced to the caller.
            logger.error("Plugin directory missing for %s: %s", plugin_id, plugin_dir)
            raise PluginLoadError(
                f"Plugin files for '{plugin_id}' are missing on disk. Reinstall the plugin."
            )

        try:
            manifest = PluginManifest.from_yaml(str(plugin_dir / "plugin.yaml"))
        except Exception as exc:
            # The reason names the server's path: for the log, not for the caller.
            logger.error("Plugin %s: its plugin.yaml cannot be read", plugin_id, exc_info=True)
            raise PluginLoadError(
                f"The plugin.yaml of '{plugin_id}' is missing or not valid. Reinstall the plugin."
            ) from exc
        # Serialize the load + registry mutation under the per-plugin lifecycle
        # lock so a concurrent install/upgrade/uninstall of the same plugin can't
        # interleave and corrupt the _loaded/_plugin_classes/_plugin_paths maps.
        lifecycle_lock = await self._lock_for(plugin_id)
        async with lifecycle_lock:
            identity = install_identity(plugin_dir)
            try:
                plugin_instance, plugin_cls, added_paths = _load_plugin_class(plugin_dir, manifest)
            except PluginSecurityError as exc:
                raise PluginLoadError(str(exc)) from exc
            # Uninstalled here and installed again on another worker: the routes mounted
            # here stayed with the old code (E933).
            plugin_instance = self._behind_mounted_routes(plugin_id, plugin_instance)
            self._loaded[plugin_id] = plugin_instance
            self._plugin_classes[plugin_id] = plugin_cls
            self._plugin_paths[plugin_id] = added_paths
            self._loaded_from[plugin_id] = (record.version, identity)
        logger.info("Loaded plugin %s@%s", manifest.id, manifest.version)
        return plugin_instance

    async def start_for_org(
        self,
        plugin_id: str,
        organization_id: UUID,
        db: AsyncSession,
        *,
        marks: tuple[int, int] | None = None,
        created: list[tuple[UUID, FreeSDNPlugin]] | None = None,
        until: float | None = None,
    ) -> FreeSDNPlugin:
        """Start a loaded plugin for a specific organization. ``created`` gets the
        organization and the runtime when this call made it (not one already running). At
        ``until`` (the event loop's time) it gives up with :class:`PluginStartTooSlow`.

        One start per plugin and organization at a time: a route's start and the
        reconciler's (app.plugins.reconcile) could both find it not running and both
        run its on_start, leaving a second runtime subscribed to its events.

        A stop counted after ``marks`` (:meth:`stop_marks` as the caller read them when
        it decided to start) undoes this start. Without them they are read here, before
        this start waits behind another of the same plugin and organization: read after
        that wait, they missed a disable made while the other one ran, and this start
        then published a runtime for the disabled organization."""
        key = (plugin_id, organization_id)
        if marks is None:
            marks = self.stop_marks(plugin_id, organization_id)
        existing = self._active.get(key)
        if existing is not None:
            return existing
        guard = self._start_guards.setdefault(key, asyncio.Lock())
        async with _start_limit(plugin_id, until):
            await guard.acquire()
        try:
            existing = self._active.get(key)
            if existing is not None:
                return existing
            if self.stop_marks(plugin_id, organization_id) != marks:
                raise PluginStartSuperseded(f"Plugin '{plugin_id}' was stopped before it started")
            try:
                runtime = await self._start_for_org(plugin_id, organization_id, db, marks, until)
            except _Undone as caught:
                undone = caught
            else:
                if created is not None:
                    created.append((organization_id, runtime))
                return runtime
        finally:
            guard.release()
        if isinstance(undone.error, PluginStartSuperseded):
            # It had started, and is stopped now: its on_stop finds what its on_start wrote.
            with contextlib.suppress(Exception):
                await db.commit()
        # What a failed on_start wrote until then goes: the next commit kept it. Cut off in a
        # query, it took the connection with it.
        with contextlib.suppress(Exception):
            await db.rollback()
        # Its on_stop runs with this start's lock released: one that never returned
        # held every later start of the plugin for the organization, an enable's too
        # Its bridge registrations were taken back before it, its own only.
        # A request waits for it, or the start of the whole API: it has the time a disable
        # gives it, or what the start left of its own, and is given up when it goes on.
        now = asyncio.get_running_loop().time()
        stopped_by = now + STOP_HOOK_SECONDS
        if until is not None:
            stopped_by = max(until, now + STOP_CANCEL_SECONDS)
        await self._run_stop_hooks(plugin_id, [(organization_id, undone.runtime)], stopped_by)
        # A stop that found this start under way left the plugin-wide cleanup to it
        # with no runtime of the plugin left, it runs now.
        self._clean_bridges_if_unused(plugin_id)
        raise undone.error

    async def _start_for_org(
        self,
        plugin_id: str,
        organization_id: UUID,
        db: AsyncSession,
        marks: tuple[int, int],
        until: float | None,
    ) -> FreeSDNPlugin:
        key = (plugin_id, organization_id)
        template = self._loaded.get(plugin_id)
        plugin_cls = self._plugin_classes.get(plugin_id)
        if template is None or plugin_cls is None:
            raise PluginLoadError(f"Plugin '{plugin_id}' is not loaded")

        runtime_instance = plugin_cls()
        runtime_instance._plugin_dir = template._plugin_dir
        runtime_instance._plugin_manifest_data = template._plugin_manifest_data

        # Build the org-scoped SDK before invoking plugin code so plugins that
        # forget super().on_start() still get a working context.
        runtime_instance._init_context(organization_id, db)
        try:
            async with _start_limit(plugin_id, until):
                await runtime_instance.on_start(organization_id, db)
            runtime_instance.bind_event_subscriptions()
            # A stop that came while on_start ran found nothing published to stop:
            # published now, this runtime ran on for an organization that turned the
            # plugin off, or beside the version an upgrade started.
            if self.stop_marks(plugin_id, organization_id) != marks:
                raise PluginStartSuperseded(f"Plugin '{plugin_id}' was stopped while it started")
        except Exception as error:
            # Unbound at once, before its on_stop (run by start_for_org): an on_stop
            # that never returned left the undone runtime subscribed, claiming events
            # ahead of the runtime that replaced it.
            with contextlib.suppress(Exception):
                runtime_instance.unbind_event_subscriptions()
            # And its bridge registrations taken back now, its own only: after its
            # on_stop, a tool it registered stayed callable while on_stop hung, and the
            # cleanup removed another start's tools registered meanwhile; plugin-wide
            # and before it, another organization's (rounds 7 and 8).
            self._release_bridges(plugin_id, runtime_instance)
            raise _Undone(runtime_instance, error) from error
        except BaseException:
            # Cancelled (the request that started it went away): its registrations
            # stayed behind, never shown and never taken back.
            with contextlib.suppress(Exception):
                runtime_instance.unbind_event_subscriptions()
            self._release_bridges(plugin_id, runtime_instance)
            raise
        self._active[key] = runtime_instance
        # Its triggers, actions and AI tools are shown now, not as on_start registered
        # them: a start that hung or was undone replaced a working runtime's tool, and
        # a disable of it left that tool callable.
        self._publish_bridges(plugin_id, runtime_instance)
        logger.info("Started plugin %s for org %s", plugin_id, organization_id)
        return runtime_instance

    def detach_for_org(self, plugin_id: str, organization_id: UUID) -> FreeSDNPlugin | None:
        """The half of a stop that awaits nothing: the stop is counted (a start under way
        is undone), the runtime leaves the active map, its event subscriptions are
        unbound and, with no other runtime of the plugin left, so are its bridges.
        Returns the runtime for :meth:`finish_stop`, or None when none was running.

        The subscriptions are unbound here, not left to on_stop: an on_stop that raised,
        never returned or did not call the SDK's on_stop left them bound, with no runtime
        left in the map for a later stop to find."""
        key = (plugin_id, organization_id)
        # Counted even with nothing running: a start under way is undone.
        self._stop_marks[key] = self._stop_marks.get(key, 0) + 1
        runtime_instance = self._active.pop(key, None)
        if runtime_instance is None:
            return None
        unbind = getattr(runtime_instance, "unbind_event_subscriptions", None)
        if unbind is not None:
            try:
                unbind()
            except Exception:
                logger.warning(
                    "Plugin %s: its event subscriptions could not be unbound",
                    plugin_id,
                    exc_info=True,
                )
        self._release_bridges(plugin_id, runtime_instance)
        self._clean_bridges_if_unused(plugin_id)
        plugin_scheduler.cancel_runs_of(runtime_instance)
        return runtime_instance

    def _clean_bridges_if_unused(self, plugin_id: str) -> None:
        """Whatever else the plugin registered (not by a runtime) goes with its last
        runtime, unless a start of it is under way: that start's own registrations
        would go with it; that start checks again when it ends."""
        starting = any(
            guard.locked()
            for (guarded_plugin_id, _), guard in self._start_guards.items()
            if guarded_plugin_id == plugin_id
        )
        if starting or any(active_plugin_id == plugin_id for active_plugin_id, _ in self._active):
            return
        try:
            from app.plugins.bridges import ai_bridge, automation_bridge

            automation_bridge.unregister_plugin(plugin_id)
            ai_bridge.unregister_plugin_tools(plugin_id)
        except Exception as exc:
            logger.debug("Bridge cleanup for %s: %s", plugin_id, exc)

    @staticmethod
    def _publish_bridges(plugin_id: str, runtime: object) -> None:
        """Show the bridge registrations ``runtime`` made: its start succeeded."""
        try:
            from app.plugins.bridges import ai_bridge, automation_bridge

            automation_bridge.publish_owner(plugin_id, runtime)
            ai_bridge.publish_owner(plugin_id, runtime)
        except Exception as exc:  # noqa: BLE001 - a start never fails on its bridges
            logger.warning("Bridge publication for %s: %s", plugin_id, exc)

    @staticmethod
    def _release_bridges(plugin_id: str, runtime: object) -> None:
        """Take back the bridge registrations ``runtime`` made (its triggers, actions
        and AI tools); an entry another runtime registered too stays, as that one's."""
        try:
            from app.plugins.bridges import ai_bridge, automation_bridge

            automation_bridge.unregister_owner(plugin_id, runtime)
            ai_bridge.unregister_owner(plugin_id, runtime)
        except Exception as exc:  # noqa: BLE001 - a stop never fails on its bridges
            logger.debug("Bridge cleanup for %s: %s", plugin_id, exc)

    async def finish_stop(
        self,
        plugin_id: str,
        organization_id: UUID,
        runtime_instance: FreeSDNPlugin,
        db: AsyncSession | None = None,
    ) -> None:
        """The other half of a stop: the plugin's own on_stop. The runtime's context goes
        with it in any case: an on_stop that raised, or was cut off, before it called the
        SDK's left it, and a task the plugin had started worked on with it, beside the
        version an update started next.

        The SDK works in ``db`` too. It took the session of the start, which is one for all
        plugins when the API starts: of two stops at the same time, one lost what it wrote."""
        self._stopping[id(runtime_instance)] = db
        bound = contextlib.nullcontext() if db is None else bind_plugin_session(db)
        try:
            with bound:
                await runtime_instance.on_stop(organization_id, db)
        finally:
            self._stopping.pop(id(runtime_instance), None)
            runtime_instance.ctx = None
        logger.info("Stopped plugin %s for org %s", plugin_id, organization_id)

    async def give_up_stop(self, plugin_id: str, runtime: FreeSDNPlugin) -> None:
        """An on_stop goes on though it was cancelled: it loses the runtime's context and
        its database connection, which it kept until it ended by itself. A few disables of
        such a plugin left the API without connections (E986). The connection is dropped,
        not returned: a query of the hook may run on it. The session is one that stays
        closed (``close_resets_only=False``), or the hook's next query took another."""
        runtime.ctx = None
        logger.error("Plugin %s: an on_stop goes on though it was cancelled", plugin_id)
        db = self._stopping.get(id(runtime))
        if db is not None:
            try:
                await db.invalidate()
            except Exception:
                logger.warning(
                    "Plugin %s: that on_stop keeps its database connection",
                    plugin_id,
                    exc_info=True,
                )

    async def take_back(self, plugin_id: str, made: list[tuple[UUID, FreeSDNPlugin]]) -> None:
        """Stop the runtimes a start ``made`` when what their on_start wrote could not be
        committed: a duplicate that it added shows only there, and they were published by
        then. They ran on while the start was reported as failed. Not one that was taken out
        meanwhile. Their on_stop has the time a disable gives it."""
        taken = [each for each in made if self.detach_if_current(plugin_id, *each)]
        if taken:
            until = asyncio.get_running_loop().time() + STOP_HOOK_SECONDS
            await self._run_stop_hooks(plugin_id, taken, until)

    async def stop_for_org(
        self,
        plugin_id: str,
        organization_id: UUID,
        db: AsyncSession | None = None,
    ) -> bool:
        """Stop a running plugin instance for a specific organization."""
        runtime_instance = self.detach_for_org(plugin_id, organization_id)
        if runtime_instance is None:
            return False
        await self.finish_stop(plugin_id, organization_id, runtime_instance, db)
        return True

    def detach_everywhere(self, plugin_id: str) -> list[tuple[UUID, FreeSDNPlugin]]:
        """The half of a stop everywhere that awaits nothing (:meth:`detach_for_org` for
        each organization it runs for, the plugin-wide stop counted too): a caller holding
        the plugin's lifecycle lock takes the runtimes out under it and runs their
        :meth:`finish_stop` after releasing it. Returns what was running."""
        self._plugin_stop_marks[plugin_id] = self._plugin_stop_marks.get(plugin_id, 0) + 1
        detached: list[tuple[UUID, FreeSDNPlugin]] = []
        for active_plugin_id, org_id in list(self._active):
            if active_plugin_id != plugin_id:
                continue
            runtime_instance = self.detach_for_org(plugin_id, org_id)
            if runtime_instance is not None:
                detached.append((org_id, runtime_instance))
        return detached

    async def stop_plugin_everywhere(
        self,
        plugin_id: str,
        db: AsyncSession | None = None,
        *,
        seconds: float | None = None,
    ) -> None:
        """Stop a plugin for every org it is currently active in.

        An on_stop that raises is logged, and one that has not returned after
        :data:`STOP_HOOK_SECONDS` is cancelled, as a disable's is: raised here, it refused
        every update of the plugin, and one that hung kept the plugin's lifecycle lock
        for good (E903). Every runtime is taken out first (:meth:`detach_everywhere`), so
        none runs on beside the version an update starts next. That is done again after the
        hooks, until nothing is left: a start may have been published while they ran. The
        time is for all of it together, ``seconds`` when that is less.

        Each hook gets a session of its own, as a disable's does, not ``db``: an error in
        it, or its cancellation, ended the transaction of the caller."""
        limit = STOP_HOOK_SECONDS if seconds is None else min(seconds, STOP_HOOK_SECONDS)
        until = asyncio.get_running_loop().time() + limit
        while detached := self.detach_everywhere(plugin_id):
            await self._run_stop_hooks(plugin_id, detached, until)

    async def stop_all_plugins(self) -> None:
        """Stop what runs here when the API ends, as an update stops a plugin: each on_stop in
        a session of its own, which is committed. They shared one that never was, and what
        they wrote was lost. All plugins together, in an update's time: what is stopped after
        them must end within gunicorn's 62 s, of which open requests may take 30."""
        running = {plugin_id for plugin_id, _ in self._active}
        stops = [
            self.stop_plugin_everywhere(plugin_id, seconds=UPGRADE_STOP_SECONDS)
            for plugin_id in running
        ]
        await asyncio.gather(*stops)

    async def _run_stop_hooks(
        self, plugin_id: str, detached: list[tuple[UUID, FreeSDNPlugin]], until: float
    ) -> None:
        """The on_stop of each runtime in ``detached``, all together, cancelled at ``until``
        (the event loop's time)."""
        now = asyncio.get_running_loop().time
        hooks = {
            asyncio.create_task(self._stop_hook(plugin_id, org_id, runtime)): (org_id, runtime)
            for org_id, runtime in detached
        }
        try:
            _, late = await asyncio.wait(hooks, timeout=max(0.0, until - now()))
            for hook in late:
                logger.warning(
                    "Plugin %s: on_stop for org %s did not return in time; cancelled",
                    plugin_id,
                    hooks[hook][0],
                )
                hook.cancel()
            if late:
                # At least a moment, for those of a start published after ``until``.
                grace = max(0.5, until + STOP_CANCEL_SECONDS - now())
                _, stuck = await asyncio.wait(late, timeout=grace)
                for hook in stuck:
                    await self.give_up_stop(plugin_id, hooks[hook][1])
        finally:
            for hook in hooks:
                hook.cancel()  # nothing for one that ended; the others when this wait is cancelled

    async def _stop_hook(
        self, plugin_id: str, organization_id: UUID, runtime: FreeSDNPlugin
    ) -> None:
        """One on_stop in its own session. Its failure is logged: the plugin is off either
        way."""
        from app.db import async_session_factory

        try:
            async with async_session_factory(close_resets_only=False) as stop_db:
                await self.finish_stop(plugin_id, organization_id, runtime, stop_db)
                await stop_db.commit()
        except Exception:  # noqa: BLE001 - a hook's failure does not undo the stop
            logger.warning(
                "Plugin %s: on_stop failed for org %s", plugin_id, organization_id, exc_info=True
            )

    def stop_marks(self, plugin_id: str, organization_id: UUID) -> tuple[int, int]:
        """How many stops were counted for this plugin and organization, and for the
        plugin everywhere: a start compares them before it publishes its runtime."""
        return (
            self._stop_marks.get((plugin_id, organization_id), 0),
            self._plugin_stop_marks.get(plugin_id, 0),
        )

    def stop_marks_of(self, plugin_id: str) -> Callable[[UUID], tuple[int, int]]:
        """The stop counts of ``plugin_id`` as they stand now, for any organization: a
        start decided now compares an organization's later counts with these. An enable
        reads them under the plugin's lifecycle lock, before it lists the organizations:
        read by each start after the lock was released, they already counted a disable
        committed meanwhile, and the start ran the disabled plugin."""
        counted = {
            organization_id: count
            for (counted_plugin, organization_id), count in self._stop_marks.items()
            if counted_plugin == plugin_id
        }
        everywhere = self._plugin_stop_marks.get(plugin_id, 0)

        def marks(organization_id: UUID) -> tuple[int, int]:
            return (counted.get(organization_id, 0), everywhere)

        return marks

    def detach_if_current(self, plugin_id: str, organization_id: UUID, runtime: object) -> bool:
        """Take ``runtime`` out if it is still the organization's running one: unbound
        and its bridges taken back, as a stop's. Counts no stop, so a start under way
        (a newer enable's) goes on. Its on_stop is the caller's
        (:meth:`finish_stop`)."""
        key = (plugin_id, organization_id)
        if self._active.get(key) is not runtime:
            return False
        del self._active[key]
        unbind = getattr(runtime, "unbind_event_subscriptions", None)
        if unbind is not None:
            with contextlib.suppress(Exception):
                unbind()
        self._release_bridges(plugin_id, runtime)
        self._clean_bridges_if_unused(plugin_id)
        plugin_scheduler.cancel_runs_of(runtime)
        return True

    def is_active_for_org(self, plugin_id: str, organization_id: UUID) -> bool:
        """Return whether the plugin is running for the given organization."""
        return (plugin_id, organization_id) in self._active

    def has_any_active(self, plugin_id: str) -> bool:
        """Return whether the plugin is running for any organization."""
        return any(active_plugin_id == plugin_id for active_plugin_id, _ in self._active)

    def get_active_for_org(self, plugin_id: str, organization_id: UUID) -> FreeSDNPlugin | None:
        """Return the active plugin runtime for the given org, if any."""
        return self._active.get((plugin_id, organization_id))

    def get_any_active(self, plugin_id: str) -> FreeSDNPlugin | None:
        """Return any active runtime for the plugin."""
        for (active_plugin_id, _), plugin in self._active.items():
            if active_plugin_id == plugin_id:
                return plugin
        return None

    def discover_installed_plugins(self) -> list[str]:
        """Scan PLUGIN_DIR for valid plugin directories."""
        if not PLUGIN_DIR.exists():
            return []
        result = []
        for d in PLUGIN_DIR.iterdir():
            if d.is_dir() and (d / "plugin.yaml").exists():
                result.append(d.name)
        return result

    def get_loaded(self) -> dict[str, FreeSDNPlugin]:
        """Return map of currently-loaded plugin instances."""
        return dict(self._loaded)

    def get_active(self) -> dict[tuple[str, UUID], FreeSDNPlugin]:
        """Return map of active per-organization plugin runtime instances."""
        return dict(self._active)

    def get_route_prefix(self, plugin_id: str) -> str:
        """Return the mounted API prefix for the plugin."""
        plugin = self._loaded.get(plugin_id)
        if plugin is None:
            return f"/api/v1/{plugin_id}"
        return f"/api/v1{plugin.manifest.api_prefix or '/' + plugin_id}"

    def _match_public_route(
        self,
        plugin_id: str,
        request_path: str,
        method: str,
    ) -> bool:
        """Return True iff the request targets a manifest-declared public route."""
        from app.plugins.public_auth import normalize_public_route_path

        plugin = self._loaded.get(plugin_id)
        if plugin is None:
            return False

        manifest_data = plugin._plugin_manifest_data
        public_routes = getattr(manifest_data, "public_routes", []) or []
        if not public_routes:
            return False

        prefix = self.get_route_prefix(plugin_id)
        if not request_path.startswith(prefix):
            return False

        local_path = request_path[len(prefix) :] or "/"
        normalized_local_path = normalize_public_route_path(local_path)
        normalized_method = method.upper()
        for public_route in public_routes:
            if (
                normalized_local_path == normalize_public_route_path(public_route.path)
                and normalized_method in public_route.methods
            ):
                return True
        return False

    def plugin_with_public_route(self, request_path: str, method: str) -> str | None:
        """The plugin that takes this call without a sign-in, by its signature."""
        return next(
            (p for p in self._loaded if self._match_public_route(p, request_path, method)), None
        )

    def _build_route_guard(self, plugin_id: str) -> Any:
        """Build a request-scoped guard for plugin routes.

        FastAPI cannot fully remove plugin routes at runtime, so mounted routes
        must refuse traffic when a plugin is globally disabled or when the
        authenticated caller's organization no longer has an active runtime.
        """

        from app.core.dependencies import get_current_user_optional
        from app.db import get_session
        from app.plugins.public_auth import verify_public_plugin_request

        async def plugin_route_guard(
            request: Request,
            session: Any = Depends(get_session),
            current_user: Any = Depends(get_current_user_optional),
        ) -> Any:
            # Refuse a quarantined plugin's routes before doing any work. Its
            # handlers are the code that got it quarantined; running them again
            # on every request is exactly what the budget exists to stop. 503
            # with Retry-After, because this is temporary by construction and a
            # caller should know when to come back.
            from app.plugins.supervision import PluginState, supervisor

            health = supervisor.health(plugin_id)
            if health.state is PluginState.QUARANTINED:
                import time as _time

                retry_after = max(1, int(health.quarantined_until - _time.monotonic()))
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=(
                        f"Plugin '{plugin_id}' is temporarily quarantined after repeated "
                        f"failures ({health.quarantine_reason or 'unknown'})."
                    ),
                    headers={"Retry-After": str(retry_after)},
                )

            runtime: FreeSDNPlugin | None = None
            if current_user and getattr(current_user, "organization_id", None):
                runtime = self.get_active_for_org(plugin_id, current_user.organization_id)
                if runtime is None:
                    raise HTTPException(
                        status_code=status.HTTP_410_GONE,
                        detail="Plugin is not active for this organization",
                    )
            elif current_user:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Plugin routes require organization context",
                )
            else:
                if not self._match_public_route(plugin_id, request.url.path, request.method):
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Authentication required for this plugin route",
                    )
                public_request = await verify_public_plugin_request(
                    request,
                    session,
                    plugin_id,
                )
                runtime = self.get_active_for_org(plugin_id, public_request.organization_id)
                if runtime is None:
                    raise HTTPException(
                        status_code=status.HTTP_410_GONE,
                        detail="Plugin is not active for this organization",
                    )

            if runtime is None and not self.has_any_active(plugin_id):
                raise HTTPException(
                    status_code=status.HTTP_410_GONE,
                    detail="Plugin is disabled or unavailable",
                )

            if runtime is None:
                yield
                return

            token = bind_request_plugin_runtime(runtime)
            # bind the authenticated caller so privileged SDK ops run with
            # plugin ∩ caller authority (confused-deputy guard). Public/HMAC routes
            # have no current_user → caller stays unbound (plugin authority).
            caller_token = bind_request_caller(current_user) if current_user else None
            # (site-grant): this route guard authenticates via
            # get_current_user_optional, which (unlike get_current_user) does NOT
            # publish the caller into current_user_var — so the SDK's site-grant
            # primitives (site_ids_for_request / assert_site_access_for_request)
            # would no-op and a SITE-LIMITED operator could read/mutate sibling-
            # site devices and alerts through a plugin route. Publish the caller
            # here so those primitives enforce the per-user site grant; reset in
            # finally. Public/HMAC/automation routes have no current_user → the
            # contextvar stays unbound (plugin acts with its own authority).
            from app.core.audit_context import name_audit_caller
            from app.core.dependencies import request_need
            from app.core.site_access import current_user_var, request_need_var

            site_token = current_user_var.set(current_user) if current_user else None
            if current_user:
                name_audit_caller(current_user)
            # The level its grant must allow, as the core's auth dependency records it:
            # a plugin route checked every site at the default, a read, so a read grant
            # changed what it could see (S3).
            need_token = request_need_var.set(request_need(request)) if current_user else None
            try:
                # Its own session for the duration of the request. Every SDK
                # object used to share the one captured at on_start, so two
                # overlapping calls into a plugin raced on a single asyncpg
                # connection and one failed with "concurrent operations are not
                # permitted". Not the REQUEST's session: the SDK commits its own
                # writes, and committing the request's would land a half-finished
                # request transaction.
                from app.plugins.sdk import plugin_session_scope

                async with plugin_session_scope():
                    yield
            finally:
                reset_request_plugin_runtime(token)
                if caller_token is not None:
                    reset_request_caller(caller_token)
                if site_token is not None:
                    current_user_var.reset(site_token)
                if need_token is not None:
                    request_need_var.reset(need_token)

        return plugin_route_guard


# ── Module-level singleton ────────────────────────────────────────────────────


def _source_of(func: Any) -> str | None:
    """The source of a function, read fresh from disk.

    ``linecache`` memoises by filename and a plugin upgrade replaces the file at
    the same path, so without invalidating it ``getsource`` happily returns the
    previous version's lines.
    """
    import inspect
    import linecache

    try:
        path = inspect.getsourcefile(func)
        if path:
            linecache.checkcache(path)
        return inspect.getsource(func)
    except (OSError, TypeError):
        return None


def _get_router_changed(mounted_source: str | None, new_cls: type) -> bool:
    """Did the plugin's ``get_router`` change since its routes were mounted?

    The one thing an in-place code swap cannot fix. Rebinding ``__class__``
    redirects method lookup on the existing object, so methods reload; the route
    handlers are function objects ``get_router`` already produced, and those
    keep running whatever they were compiled from.

    Compared against source captured at MOUNT time, not against the old class:
    an upgrade overwrites plugin.py at the same path, so reading the old class's
    source afterwards returns the new file and every comparison reports
    "unchanged" -- which is exactly the under-report that would tell an operator
    no restart was needed while their endpoints served old handlers.

    Unknown source counts as changed. Over-reporting a restart is recoverable;
    under-reporting it means running old code believing you upgraded.
    """
    if mounted_source is None:
        return True
    new_source = _source_of(new_cls.get_router)
    if new_source is None:
        return True
    return mounted_source != new_source


def _names_in(code: CodeType) -> set[str]:
    """The names a function uses, and the functions made inside it."""
    names = set(code.co_names)
    for part in code.co_consts:
        if isinstance(part, CodeType):
            names |= _names_in(part)
    return names


def _all_it_runs(handler: Any) -> frozenset[Any]:
    """The source of a route's handler, with its decorators, and of what it uses from the
    plugin's file: functions, classes and plain values. A route goes on with all of them as
    they were when it was mounted (E1637). A source that cannot be read equals none, as in
    ``_get_router_changed``."""
    import inspect

    found: set[Any] = set()
    seen: set[int] = set()
    todo = [handler]
    while todo:
        func = todo.pop()
        inner = inspect.unwrap(func)
        if id(inner) in seen:
            continue
        seen.add(id(inner))
        found.add(_source_of(func) or object())
        scope = getattr(inner, "__globals__", {})
        code = getattr(inner, "__code__", None)
        used = [(name, scope.get(name)) for name in (_names_in(code) if code else ())]
        while used:
            name, value = used.pop()
            if isinstance(value, (str, bytes, int, float, tuple, frozenset)):
                found.add((name, repr(value)))
            elif getattr(value, "__module__", None) != inner.__module__ or id(value) in seen:
                continue
            elif inspect.isfunction(value):
                todo.append(value)
            elif inspect.isclass(value):
                seen.add(id(value))
                # As written (Python 3.14 has them in a function of the class, found below):
                # one may name what only a type checker imports, and reading it then failed.
                found.add((name, repr(vars(value).get("__annotations__"))))
                used += [
                    (f"{name}.{key}", item)
                    for key, item in vars(value).items()
                    if key != "__firstlineno__"  # lines added above a class change nothing
                ]
    return frozenset(found)


def _route_shape(router: Any, prefix: str = "") -> frozenset[tuple[str, str, Any]]:
    """The path, the method and what the handler runs (``_all_it_runs``) of each route of a
    router and of the routers included in it.

    Compared before and after an upgrade: a route is mounted once, with its path and the
    function that answers it, whichever method made it (E1620).
    """
    shape: set[tuple[str, str, Any]] = set()
    for route in getattr(router, "routes", None) or []:
        inner = getattr(route, "original_router", None)
        if inner is not None:
            within = getattr(getattr(route, "include_context", None), "prefix", None)
            shape |= _route_shape(inner, prefix + (within or ""))
        elif isinstance(route, APIRoute):  # no other one is mounted
            runs = _all_it_runs(route.endpoint)
            shape |= {(prefix + route.path, method, runs) for method in route.methods or ()}
    return frozenset(shape)


def _routes_within(router: Any) -> Iterator[tuple[list[Any], Any]]:
    """Every route of a router and of the routers included in it, each with the list that it
    stands in. Those of a router that is included twice come twice."""
    routes = getattr(router, "routes", None) or []
    for route in list(routes):
        # ``include_router`` puts one entry there that holds the router.
        inner = getattr(route, "original_router", None)
        if inner is None:
            yield routes, route
        else:
            yield from _routes_within(inner)


def _unguarded_routes(router: Any) -> list[tuple[list[Any], Any, str]]:
    """The routes that the route guard does not protect: all but the HTTP routes of FastAPI,
    each with the list that it stands in and its path (of a ``Host`` its name)."""
    found = {
        id(route): (
            routes,
            route,
            str(getattr(route, "path", "") or getattr(route, "host", "") or "/"),
        )
        for routes, route in _routes_within(router)
        if not isinstance(route, APIRoute)
    }
    return list(found.values())


def _refuse_unguarded_routes(
    plugin_dir: Path, manifest: PluginManifest, plugin_cls: type[FreeSDNPlugin]
) -> None:
    """Refuse to install a plugin with a route that the route guard does not protect.

    The guard is a dependency of FastAPI for HTTP requests. A WebSocket route of FastAPI broke
    off at every call with an error in the server log only (E1282). Starlette's own routes and
    what is mounted have no dependencies, so they answered without a login (E1592). Opening
    WebSocket routes needs a guard that checks the Origin too.
    """
    # Not the template: a router that it keeps would have every route twice at the mount.
    probe = plugin_cls()
    probe._plugin_dir = plugin_dir
    probe._plugin_manifest_data = manifest
    try:
        refused = _unguarded_routes(probe.get_router())
    except Exception:  # noqa: BLE001 - the mount calls it again, and reports that
        return
    sockets = [path for _, route, path in refused if isinstance(route, WebSocketRoute)]
    others = [path for _, route, path in refused if not isinstance(route, WebSocketRoute)]
    why = []
    if sockets:
        why.append(
            f"Plugin '{manifest.id}' has a WebSocket route ({', '.join(sockets)}). FreeSDN "
            "serves only HTTP routes of a plugin. Its author has to take that out, and can let "
            "the page ask an HTTP route again every few seconds instead"
        )
    if others:
        why.append(
            f"Plugin '{manifest.id}' has a route that is not one of FastAPI's own "
            f"({', '.join(others)}), and nothing would ask for a login there. Its author has to "
            "make it with @router.get, @router.post or the like, not with add_route, mount or "
            "host"
        )
    if why:
        raise PluginLoadError(". ".join(why))


def _supervise_router(router: Any, plugin_id: str) -> None:
    """Route every plugin endpoint through the supervisor.

    Wrapping happens BEFORE ``include_router`` on purpose: FastAPI builds each
    route's dependant by inspecting the endpoint's signature, and
    ``functools.wraps`` sets ``__wrapped__`` so ``inspect.signature`` follows
    through to the original. Wrapping afterwards would leave the dependant
    pointing at the unwrapped callable and the supervision would simply not run.

    The route guard already REFUSES a quarantined plugin before any work. This
    is the other half: it observes the OUTCOME, so route failures count toward
    the same budget as event failures. Without it a plugin could 500 on every
    request indefinitely and never be quarantined, because nothing was counting.

    An ``HTTPException`` below 500 is the plugin's answer, not its failure: five 404s
    in a row quarantined a healthy plugin for two minutes (E405). Nor is it one that the
    SDK refused what a person asked for (:class:`RequestRefused`). That was a 500, and a
    person without the right had the plugin paused for everybody (E1040). A plain ``def``
    endpoint runs in the threadpool, where FastAPI runs one; its result was awaited, so
    every call of it failed. The routes of a router inside are among them (E1593).
    """
    import functools
    import inspect

    from starlette.concurrency import run_in_threadpool
    from starlette.exceptions import HTTPException as AnyHTTPException

    for _, route in _routes_within(router):
        endpoint = getattr(route, "endpoint", None)
        if endpoint is None or getattr(endpoint, "__freesdn_supervised__", False):
            continue

        @functools.wraps(endpoint)
        async def supervised(
            *args: Any,
            __endpoint: Any = endpoint,
            __path: str = getattr(route, "path", ""),
            **kwargs: Any,
        ) -> Any:
            answer: AnyHTTPException | None = None
            result: Any = None
            try:
                async with supervisor.guard(plugin_id, "route"):
                    try:
                        if inspect.iscoroutinefunction(__endpoint):
                            result = await __endpoint(*args, **kwargs)
                        else:
                            result = await run_in_threadpool(__endpoint, *args, **kwargs)
                            if inspect.isawaitable(result):
                                result = await result
                    except AnyHTTPException as exc:
                        if exc.status_code >= 500:
                            raise
                        answer = exc
                    except RequestRefused as exc:
                        said = reply_text(exc)
                        logger.info("Plugin %s: route %s refused: %r", plugin_id, __path, said)
                        answer = HTTPException(status_code=exc.http_status, detail=said)
            except PluginNotReady as exc:
                # 503, not 500. The platform did not break -- the thing this
                # plugin talks to is unavailable, and a caller told "internal
                # server error" goes looking for a bug in FreeSDN. Retry-After
                # carries the supervisor's own backoff, so a client that honours
                # it stops asking at exactly the rate the platform intends.
                retry = supervisor.health(plugin_id).retry_after
                headers = {"Retry-After": str(int(retry))} if retry else None
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=reply_text(
                        f"Plugin '{plugin_id}' is waiting on a dependency: {exception_text(exc)}"
                    ),
                    headers=headers,
                ) from exc
            if answer is not None:
                raise answer
            return result

        supervised.__freesdn_supervised__ = True  # type: ignore[attr-defined]
        route.endpoint = supervised


plugin_loader = PluginLoader()


# ── Internal helpers ──────────────────────────────────────────────────────────


async def _get_installed_plugin(
    db: AsyncSession, plugin_id: str, *, for_update: bool = False
) -> InstalledPlugin | None:
    from sqlalchemy import select

    from app.models.plugins import InstalledPlugin

    query = select(InstalledPlugin).where(InstalledPlugin.plugin_id == plugin_id)
    if for_update:
        # As it stands now, not as this session read it earlier.
        query = query.with_for_update().execution_options(populate_existing=True)
    result = await db.execute(query)
    return result.scalar_one_or_none()


def _validate_python_lock(text: str, deps: list[str]) -> None:
    """Accept only complete, hash-pinned wheel requirements from one index.

    A plugin lock is data: recursive files, URLs and installer options must not
    override the operator's package index or execute code before plugin review.
    """
    if len(text.encode("utf-8")) > 1024 * 1024:
        raise PluginLoadError("Plugin requirements.txt exceeds the 1 MiB limit.")
    names: set[str] = set()
    logical = text.replace("\\\r\n", " ").replace("\\\n", " ")
    for line in logical.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = line.split(" #", 1)[0].rstrip()
        parts = re.split(r"\s+(?=--hash=)", line, maxsplit=1)
        if len(parts) != 2 or not re.fullmatch(
            r"--hash=sha256:[0-9a-fA-F]{64}(?:\s+--hash=sha256:[0-9a-fA-F]{64})*",
            parts[1],
        ):
            raise PluginLoadError("Each dependency requires an exact version and SHA-256 hashes.")
        try:
            requirement = Requirement(parts[0])
        except InvalidRequirement as exc:
            raise PluginLoadError(
                "Invalid plugin requirement; installer options are forbidden."
            ) from exc
        pins = list(requirement.specifier)
        if requirement.url or len(pins) != 1 or pins[0].operator != "==" or "*" in pins[0].version:
            raise PluginLoadError(
                "Plugin dependencies must use exact index versions, not URLs or ranges."
            )
        names.add(canonicalize_name(requirement.name))
    if not names:
        raise PluginLoadError("Plugin requirements.txt is empty.")
    for dep in deps:
        try:
            name = canonicalize_name(Requirement(dep).name)
        except InvalidRequirement as exc:
            raise PluginLoadError("Invalid dependency in plugin manifest.") from exc
        if name not in names:
            raise PluginLoadError("A manifest dependency is missing from requirements.txt.")


async def _await_python_deps(plugin_dir: Path, deps: list[str]) -> None:
    """Keep the destination owned until the dependency worker stops writing.

    Cancelling a to_thread await does not stop its underlying thread. The
    caller holds the plugin lifecycle lock and may restore the old directory
    as soon as this function raises, so cancellation must wait for the worker.
    Repeated cancellation still propagates after the worker completes. The
    installer's command timeouts remain in force; this is not crash recovery.
    """
    worker = asyncio.create_task(asyncio.to_thread(_install_python_deps, plugin_dir, deps))
    try:
        await asyncio.shield(worker)
    except asyncio.CancelledError:
        while not worker.done():
            try:
                await asyncio.shield(worker)
            except asyncio.CancelledError:
                continue
            except Exception:
                # Preserve the caller's cancellation, while retrieving a
                # worker failure before the filesystem rollback can begin.
                break
        if not worker.cancelled():
            with contextlib.suppress(Exception):
                worker.result()
        raise


def _install_python_deps(plugin_dir: Path, deps: list[str]) -> None:
    """Install reviewed hash-pinned wheels without shipping pip in the runtime.

    Runtime dependency installation remains opt-in. uv installs into an isolated
    pip-free venv; configuration files, inherited installer settings, source
    builds, transitive resolution and Python downloads cannot change this policy.
    """
    shipped_req = plugin_dir / "requirements.txt"
    if not shipped_req.is_file() or shipped_req.is_symlink():
        raise PluginLoadError("Plugin requires a regular requirements.txt with SHA-256 pins.")
    if shipped_req.stat().st_size > 1024 * 1024:
        raise PluginLoadError("Plugin requirements.txt exceeds the 1 MiB limit.")
    try:
        lock_text = shipped_req.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise PluginLoadError("Cannot read the plugin dependency lock.") from exc
    _validate_python_lock(lock_text, deps)
    installer = shutil.which("uv")
    if installer is None:
        raise PluginLoadError(
            "The supported uv installer is missing from this FreeSDN environment."
        )
    venv_dir = plugin_dir / ".venv"
    python = venv_dir / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("UV_", "PIP_")) and key not in {"VIRTUAL_ENV", "CONDA_PREFIX"}
    }
    try:
        subprocess.run(
            [sys.executable, "-m", "venv", "--without-pip", str(venv_dir)],
            check=True,
            capture_output=True,
            timeout=30,
            env=env,
        )
        # Install exactly the bytes that passed validation, even if the plugin
        # directory changes while the installer runs. The temporary directory is
        # private to this process user and removed on success or failure.
        with tempfile.TemporaryDirectory(prefix="freesdn-plugin-lock-") as temporary:
            verified_lock = Path(temporary) / "requirements.txt"
            verified_lock.write_text(lock_text, encoding="utf-8")
            verified_lock.chmod(0o600)
            subprocess.run(
                [
                    installer,
                    "--no-config",
                    "--no-cache",
                    "--no-python-downloads",
                    "pip",
                    "install",
                    "--python",
                    str(python),
                    "--require-hashes",
                    "--no-deps",
                    "--only-binary",
                    ":all:",
                    "--default-index",
                    settings.PLUGIN_PYPI_INDEX_URL,
                    "-r",
                    str(verified_lock),
                    "--quiet",
                ],
                check=True,
                capture_output=True,
                timeout=180,
                env=env,
            )
    except (subprocess.SubprocessError, OSError) as exc:
        # Installer output can contain private index credentials or untrusted
        # requirement contents. Keep it out of API responses and application logs.
        logger.warning("Plugin dependency installation failed (%s)", type(exc).__name__)
        raise PluginLoadError(
            "Plugin dependency installation failed; verify the wheel lock and index."
        ) from exc
    logger.info("Installed verified Python dependencies for plugin at %s", plugin_dir)


def _load_plugin_class(
    plugin_dir: Path,
    manifest: PluginManifest,
) -> tuple[FreeSDNPlugin, type[FreeSDNPlugin], list[str]]:
    """Dynamically import the plugin's entry point and instantiate the class.

    Plugin code is loaded behind a load-time import-hygiene guard that
    refuses imports of OS/process/network modules and trims the plugin's
    builtins (no raw ``exec``/``eval``/``__import__``/``open``). See
    ``sandbox.py`` for what this does and does not protect against — it is
    tripwire-level hygiene, not a real security sandbox. Plugins run in
    the same Python process as the backend and must only be installed
    from trusted sources.
    """
    from app.plugins.sandbox import (
        PluginSecurityError,
        explain_missing_name,
        plugin_import_guard,
        restrict_plugin_builtins,
    )
    from app.plugins.sdk_alias import install_freesdn_sdk_alias

    # Validate entry_point does not escape plugin directory
    entry_path = (plugin_dir / manifest.entry_point).resolve()
    plugin_dir_resolved = plugin_dir.resolve()
    try:
        entry_path.relative_to(plugin_dir_resolved)
    except ValueError as exc:
        raise PluginLoadError(
            f"Entry point '{manifest.entry_point}' escapes plugin directory"
        ) from exc
    if not entry_path.exists():
        # The manifest name is the author's own string and is the actionable
        # half; the absolute server path is not, and these messages now reach an
        # API response rather than only a log.
        logger.error("Entry point %r not found for plugin in %s", manifest.entry_point, plugin_dir)
        raise PluginLoadError(
            f"Entry point '{manifest.entry_point}' is not present in the plugin package"
        )

    # Add plugin venv site-packages to sys.path if it exists
    # Append (not insert) to avoid shadowing core application modules
    added_paths: list[str] = []
    venv_site = plugin_dir / ".venv" / "lib"
    if venv_site.exists():
        for sp in venv_site.glob("python*/site-packages"):
            sp_str = str(sp)
            if sp_str not in sys.path:
                sys.path.append(sp_str)
                added_paths.append(sp_str)

    # Load the module behind the load-time import-hygiene guard.
    # This is NOT a security boundary — see sandbox.py.
    spec = importlib.util.spec_from_file_location(
        f"freesdn_plugin_{manifest.id}",
        entry_path,
    )
    if not spec or not spec.loader:
        raise PluginLoadError(f"Failed to create module spec for {entry_path}")

    mod = importlib.util.module_from_spec(spec)

    # Restrict builtins BEFORE executing module code
    restrict_plugin_builtins(mod, manifest.id)

    # Alias `freesdn_sdk` -> the runtime impls so a plugin authored against the
    # published dev SDK (`from freesdn_sdk import FreeSDNPlugin`) loads + gets
    # the real BaseModule-backed base + injected ctx.
    install_freesdn_sdk_alias()

    try:
        with plugin_import_guard(manifest.id):
            spec.loader.exec_module(mod)
    except PluginSecurityError:
        raise  # Re-raise security violations as-is
    except NameError as exc:
        raise PluginLoadError(
            explain_missing_name(exc, manifest.id) or f"Failed to load plugin {manifest.id}: {exc}"
        ) from exc
    except Exception as exc:
        raise PluginLoadError(f"Failed to load plugin {manifest.id}: {exc}") from exc

    cls = getattr(mod, manifest.class_name, None)
    if cls is None:
        raise PluginLoadError(f"Class '{manifest.class_name}' not found in {entry_path}")
    if not issubclass(cls, FreeSDNPlugin):
        raise PluginLoadError(f"Class '{manifest.class_name}' must extend FreeSDNPlugin")

    # Constructing the instance runs the plugin's __init__, which is plugin code
    # under the same restricted builtins as the module body -- and was NOT
    # covered by the handling above, so a withheld builtin used in __init__
    # surfaced as a bare "name 'type' is not defined" from an install endpoint.
    try:
        instance = cls()
    except NameError as exc:
        raise PluginLoadError(
            explain_missing_name(exc, manifest.id)
            or f"Failed to construct {manifest.class_name}: {exc}"
        ) from exc
    except Exception as exc:
        raise PluginLoadError(f"Failed to construct {manifest.class_name}: {exc}") from exc
    instance._plugin_dir = plugin_dir
    instance._plugin_manifest_data = manifest
    return instance, cls, added_paths
