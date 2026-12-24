# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Each API worker brings its running plugins in line with the database.

A plugin install, enable, disable or uninstall changed only the worker that served the
request: with the default two workers, a plugin disabled on one kept running on the
other (its routes answering, its hooks and subscriptions live) until a restart, and one
enabled on one stayed off on the other, its routes answering 410 there (12-18,
High). Every worker now reads the plugin rows every :data:`RECONCILE_SECONDS`: a runtime
whose plugin is no longer installed and active, whose organization turned it off, or
whose organization is no longer active is stopped; an installed, active plugin is loaded
and started for each active organization that has not turned it off.

A plugin whose lifecycle lock is held here (an install, upgrade, uninstall, enable or
disable under way on this worker), or whose row says an upgrade is under way, is left to
that request until a later pass. A load or start that failed is tried again at most every
:data:`RETRY_FAILED_SECONDS`, so a broken plugin is not started every pass.

A plugin whose version in the database, or whose install on disk, is not the one this
worker loaded (a new version installed on another worker) is loaded again: its runtimes
are taken out under its lifecycle lock, their on_stop runs after it, and the starts that
follow run the new code. Neither on_install nor on_upgrade runs again; they ran where it
was installed. The new version ran on the other workers only after a restart (SORT F8).
A plugin uninstalled on another worker (or left in error by a failed upgrade there) is
loaded again whenever it is installed next, the same version too: its new directory
can take the old one's numbers.
One that cannot be loaded here leaves the code loaded before running, and is tried again
after :data:`RETRY_FAILED_SECONDS`.

Each stop and start is decided on the rows as they stand under the plugin's lifecycle
lock, not on the pass's first read: an enable or disable on this worker commits under
that lock, so it is either seen or comes after the decision. A pass that read a plugin as
enabled, then waited, started it after a disable had stopped it. Neither hook
runs under the lock (an on_start held it, and every disable with it, for as long as it
ran,): a stop takes the runtime out under the lock and its on_stop runs after; a
start runs after it with the stop marks read under it, so a stop counted since undoes it.

Each hook runs in its own session, and the pass waits for an on_start at most
:data:`STEP_SECONDS`: one that has not returned by then goes on by itself, its plugin and
organization skipped by later passes until it ends. A hook that never returned held back
every later pass, and with it every stop on this worker, and kept the pass's database
connection. The pass's own reads are committed before any hook runs.
Each on_start still running keeps its own connection, so a pass starts no plugin while
:data:`MAX_SLOW_HOOKS` of them run; the next pass tries again (SORT F60).
An on_stop has the time a disable gives it, and is then cancelled and given up as there:
its plugin is off, and nothing waits for it.

An update that ended with its API process is undone by a pass too, when the start of an API
process could not do it.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
import time
from collections.abc import AsyncIterator, Callable, Coroutine
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.plugins.loader import STOP_CANCEL_SECONDS, STOP_HOOK_SECONDS, PluginStartSuperseded
from app.plugins.supervision import apply_shared_resets

logger = logging.getLogger(__name__)

#: How often each worker reads the plugin rows.
RECONCILE_SECONDS = 15.0
#: How long a failed load or start waits before this worker tries it again.
RETRY_FAILED_SECONDS = 600.0
#: How long a pass waits for one plugin's on_start before going on.
STEP_SECONDS = 60.0
#: How many hooks may run on past their passes, each holding a database connection,
#: before a pass starts no more plugins: several stalled on_starts drained the pool.
MAX_SLOW_HOOKS = 3

#: (plugin id, organization id or None for a load) -> when it last failed here.
_failed_at: dict[tuple[str, Any], float] = {}
#: The key of an interrupted update that could not be undone.
_UNDO = ("", None)
#: (plugin id, organization id) -> its hook, still running after its pass went on.
_slow: dict[tuple[str, Any], asyncio.Task[Any]] = {}
#: Every hook still running after its pass went on, one by one: two of one plugin and
#: organization are one key in :data:`_slow`, the newer in the older's place. Counted by
#: key, three stalled hooks read as one and a pass started more, and the shutdown cancelled
#: only the newer.
_running: set[asyncio.Task[Any]] = set()

Sessions = Callable[[], contextlib.AbstractAsyncContextManager[AsyncSession]]


class _StepSlow(Exception):
    """The hook did not return within :data:`STEP_SECONDS`; it goes on by itself."""


def _may_try(key: tuple[str, Any]) -> bool:
    failed = _failed_at.get(key)
    return failed is None or time.monotonic() - failed >= RETRY_FAILED_SECONDS


def _settled(key: tuple[str, Any], task: asyncio.Task[Any]) -> None:
    """A hook that outlived its pass ended: its key is free again, and a failure waits
    like any other."""
    _running.discard(task)
    if _slow.get(key) is task:
        del _slow[key]
    if task.cancelled():
        return
    error = task.exception()
    if error is None or isinstance(error, PluginStartSuperseded):
        return
    _failed_at[key] = time.monotonic()
    logger.warning(
        "Plugin %s for org %s: its hook failed after its pass went on",
        key[0],
        key[1],
        exc_info=error,
    )


async def _bounded(key: tuple[str, Any], work: Coroutine[Any, Any, Any]) -> Any:
    """Run one hook, waiting for it at most :data:`STEP_SECONDS`."""
    task = asyncio.ensure_future(work)
    try:
        done, _ = await asyncio.wait({task}, timeout=STEP_SECONDS)
    except asyncio.CancelledError:
        task.cancel()
        raise
    if task not in done:
        _slow[key] = task
        _running.add(task)
        task.add_done_callback(lambda finished: _settled(key, finished))
        raise _StepSlow
    return task.result()


def _shared(db: AsyncSession) -> Sessions:
    """Without a session factory (the tests), the hooks get the pass's session."""

    @contextlib.asynccontextmanager
    async def _same() -> AsyncIterator[AsyncSession]:
        yield db

    return _same


async def _read_now(
    db: AsyncSession, plugin_id: str, organization_ids: list[Any]
) -> tuple[str | None, set[Any]]:
    """The plugin's status as it stands now (None when its row is gone), and which of
    ``organization_ids`` it should run for."""
    from app.models.core import Organization
    from app.models.plugins import InstalledPlugin, PluginOrganizationState

    row = (
        await db.execute(
            select(InstalledPlugin.is_active, InstalledPlugin.status).where(
                InstalledPlugin.plugin_id == plugin_id
            )
        )
    ).one_or_none()
    if row is None:
        return None, set()
    status = str(row[1])
    if not row[0] or status != "installed" or not organization_ids:
        return status, set()
    active = {
        found[0]
        for found in (
            await db.execute(
                select(Organization.id).where(
                    Organization.id.in_(organization_ids),
                    Organization.is_active.is_(True),
                    Organization.deleted_at.is_(None),
                )
            )
        ).all()
    }
    turned_off = {
        found[0]
        for found in (
            await db.execute(
                select(PluginOrganizationState.organization_id).where(
                    PluginOrganizationState.plugin_id == plugin_id,
                    PluginOrganizationState.is_enabled.is_(False),
                    PluginOrganizationState.organization_id.in_(organization_ids),
                )
            )
        ).all()
    }
    return status, active - turned_off


async def _read_code(db: AsyncSession, plugin_id: str) -> tuple[str, str] | None:
    """The version and directory of the plugin as installed now, while it is installed
    and active (None otherwise)."""
    from app.models.plugins import InstalledPlugin

    row = (
        await db.execute(
            select(
                InstalledPlugin.is_active,
                InstalledPlugin.status,
                InstalledPlugin.version,
                InstalledPlugin.plugin_dir,
            ).where(InstalledPlugin.plugin_id == plugin_id)
        )
    ).one_or_none()
    if row is None or not row[0] or str(row[1]) != "installed":
        return None
    return str(row[2]), str(row[3])


async def _start(
    loader: Any, sessions: Sessions, plugin_id: str, organization_id: Any, marks: Any
) -> None:
    made: list[tuple[Any, Any]] = []
    try:
        async with sessions() as step_db:
            await loader.start_for_org(
                plugin_id, organization_id, step_db, marks=marks, created=made
            )
            await step_db.commit()  # what on_start wrote
    except Exception:
        if made:  # it was published, and what it wrote could not be committed
            await loader.take_back(plugin_id, made)
        raise


async def _stop(
    loader: Any, sessions: Sessions, plugin_id: str, organization_id: Any, runtime: Any
) -> None:
    try:
        async with sessions() as step_db:
            await loader.finish_stop(plugin_id, organization_id, runtime, step_db)
            await step_db.commit()  # what on_stop wrote, as an update's stop keeps it
    except Exception:
        logger.warning(
            "Plugin %s: on_stop failed for org %s", plugin_id, organization_id, exc_info=True
        )


async def _finish_stop(
    loader: Any, sessions: Sessions, plugin_id: str, organization_id: Any, runtime: Any
) -> None:
    """A detached runtime's on_stop, with the time a disable gives it. Then it is cancelled,
    and given up when it goes on: left to itself it kept its database connection on every
    worker but the one that served the disable, and three of them held back every start."""
    stop = asyncio.ensure_future(_stop(loader, sessions, plugin_id, organization_id, runtime))
    try:
        if (await asyncio.wait({stop}, timeout=STOP_HOOK_SECONDS))[0]:
            return
        logger.warning(
            "Plugin %s: on_stop for org %s did not return in time; cancelled",
            plugin_id,
            organization_id,
        )
        stop.cancel()
        if not (await asyncio.wait({stop}, timeout=STOP_CANCEL_SECONDS))[0]:
            await loader.give_up_stop(plugin_id, runtime)
    finally:
        stop.cancel()  # nothing for one that ended; for this pass cancelled while it waits


async def reconcile_plugins(
    db: AsyncSession, app: Any, loader: Any, sessions: Sessions | None = None
) -> dict[str, int]:
    """One pass: stop what the database turned off, start what it turned on. Returns
    how many runtimes were stopped and started, and how many starts failed. Each hook
    gets a session from ``sessions`` (the pass's own ``db`` without one)."""
    from app.models.core import Organization
    from app.models.plugins import InstalledPlugin, PluginOrganizationState

    hook_sessions = sessions if sessions is not None else _shared(db)
    stop_sessions: Sessions = hook_sessions
    if isinstance(sessions, async_sessionmaker):
        # One that is given up gets no other connection (PluginLoader.give_up_stop).
        stop_sessions = functools.partial(sessions, close_resets_only=False)
    # Taken before the rows are read: code loaded here since (by a request on this
    # worker) is not what a row read below as uninstalled was about.
    code_before = loader.loaded_code()
    rows = (
        await db.execute(
            select(
                InstalledPlugin.plugin_id,
                InstalledPlugin.is_active,
                InstalledPlugin.status,
                InstalledPlugin.version,
                InstalledPlugin.plugin_dir,
            )
        )
    ).all()
    wanted = {row[0] for row in rows if row[1] and row[2] == "installed"}
    upgrading = {row[0] for row in rows if row[2] == "upgrading"}
    gone = {row[0] for row in rows if row[2] in ("uninstalled", "error")}
    installed_as = {row[0]: (str(row[3]), str(row[4])) for row in rows}
    organizations = {
        row[0]
        for row in (
            await db.execute(
                select(Organization.id).where(
                    Organization.is_active.is_(True), Organization.deleted_at.is_(None)
                )
            )
        ).all()
    }
    turned_off = {
        (row[0], row[1])
        for row in (
            await db.execute(
                select(
                    PluginOrganizationState.plugin_id, PluginOrganizationState.organization_id
                ).where(PluginOrganizationState.is_enabled.is_(False))
            )
        ).all()
    }
    await db.commit()
    if upgrading and _may_try(_UNDO):
        # An API process that started while another update ran left the row of one that was
        # cut off "upgrading", and nothing came back to it until the next start. This pass
        # leaves these plugins alone all the same; the next one starts what is back.
        try:
            await loader.undo_interrupted_updates(db)
        except BlockingIOError:
            pass  # it still runs, or another process is at this
        except Exception:
            _failed_at[_UNDO] = time.monotonic()
            logger.warning("An interrupted plugin update could not be undone", exc_info=True)
            await db.rollback()
    counts = {"stopped": 0, "started": 0, "failed": 0}
    # The hooks still running from earlier passes, taken with the active runtimes: a
    # slow start that published while the stops below were awaited left the active
    # snapshot and the running hooks both, and ran on until another pass.
    slow_before = [key for key in list(_slow) if key[1] is not None]
    held_back = False

    def busy(plugin_id: str) -> bool:
        return plugin_id in upgrading or bool(loader.lifecycle_lock(plugin_id).locked())

    # Uninstalled (or left in error) on another worker: what is installed next is loaded
    # again here, the same version in a directory with the old one's numbers too, unless
    # a request on this worker loaded it since the snapshot above.
    loaded = loader.get_loaded()
    for plugin_id in sorted(loaded):
        if plugin_id in installed_as and plugin_id not in gone:
            continue
        if not busy(plugin_id) and (
            loader.loaded_code().get(plugin_id) == code_before.get(plugin_id)
        ):
            loader.forget_code(plugin_id)

    # A new version installed on another worker: its code is loaded again and its
    # runtimes taken out under the lock; their on_stop runs after it, and the starts
    # below run the new code (SORT F8).
    for plugin_id in sorted(wanted):
        if plugin_id not in loaded or busy(plugin_id) or not _may_try((plugin_id, None)):
            continue
        if not loader.code_changed(plugin_id, *installed_as[plugin_id]):
            continue
        detached: list[tuple[Any, Any]] = []
        async with loader.lifecycle_lock(plugin_id):
            now = await _read_code(db, plugin_id)
            await db.commit()
            if now is None or not loader.code_changed(plugin_id, *now):
                continue
            try:
                detached = loader.reload_code(plugin_id, *now)
            except Exception:
                loader.forget_code(plugin_id)
                counts["failed"] += 1
                _failed_at[(plugin_id, None)] = time.monotonic()
                logger.warning(
                    "Plugin %s: version %s could not be loaded here; the code loaded "
                    "before runs on",
                    plugin_id,
                    now[0],
                    exc_info=True,
                )
                continue
            logger.info(
                "Plugin %s: version %s, installed on another worker, loaded here",
                plugin_id,
                now[0],
            )
        for organization_id, runtime in detached:
            counts["stopped"] += 1
            await _finish_stop(loader, stop_sessions, plugin_id, organization_id, runtime)

    for plugin_id, organization_id in list(loader.get_active()):
        key = (plugin_id, organization_id)
        if busy(plugin_id) or key in _slow:
            continue
        if (
            plugin_id in wanted
            and organization_id in organizations
            and (plugin_id, organization_id) not in turned_off
        ):
            continue
        async with loader.lifecycle_lock(plugin_id):
            status, keep = await _read_now(db, plugin_id, [organization_id])
            await db.commit()
            if status == "upgrading" or organization_id in keep:
                continue
            runtime = loader.detach_for_org(plugin_id, organization_id)
        if runtime is None:
            continue
        counts["stopped"] += 1
        logger.info(
            "Plugin %s stopped for org %s: turned off on another worker",
            plugin_id,
            organization_id,
        )
        await _finish_stop(loader, stop_sessions, plugin_id, organization_id, runtime)

    # A hook that outlived its pass, for an organization the plugin is now off in: its
    # stop is counted, so a start among them undoes itself when its on_start returns.
    # Skipped while it ran, a start then published a runtime for the plugin a disable
    # on another worker had turned off. One that published since is stopped.
    for key in slow_before:
        plugin_id, organization_id = key
        if busy(plugin_id) or (
            plugin_id in wanted and organization_id in organizations and key not in turned_off
        ):
            continue
        async with loader.lifecycle_lock(plugin_id):
            status, keep = await _read_now(db, plugin_id, [organization_id])
            await db.commit()
            if status == "upgrading" or organization_id in keep:
                continue
            runtime = loader.detach_for_org(plugin_id, organization_id)
        if runtime is None:
            continue
        counts["stopped"] += 1
        await _finish_stop(loader, stop_sessions, plugin_id, organization_id, runtime)

    for plugin_id in sorted(wanted):
        if busy(plugin_id):
            continue
        targets = [
            organization_id
            for organization_id in organizations
            if (plugin_id, organization_id) not in turned_off
            and not loader.is_active_for_org(plugin_id, organization_id)
            and (plugin_id, organization_id) not in _slow
            and _may_try((plugin_id, organization_id))
        ]
        if not targets or not _may_try((plugin_id, None)):
            continue
        try:
            if plugin_id not in loader.get_loaded():
                await loader.load_plugin(plugin_id, db)
            # Every pass, not only after a load (a second call changes nothing): a load
            # whose routes failed was never registered again, and the plugin ran here
            # with its routes missing until a restart.
            loader.register_plugin_routes(app, plugin_id)
        except Exception:
            counts["failed"] += 1
            _failed_at[(plugin_id, None)] = time.monotonic()
            logger.warning("Plugin %s could not be loaded here", plugin_id, exc_info=True)
            continue
        _failed_at.pop((plugin_id, None), None)
        async with loader.lifecycle_lock(plugin_id):
            _status, keep = await _read_now(db, plugin_id, targets)
            marks = {
                organization_id: loader.stop_marks(plugin_id, organization_id)
                for organization_id in keep
            }
            await db.commit()
        for organization_id in targets:
            if organization_id not in keep:
                continue
            if len(_running) >= MAX_SLOW_HOOKS:
                if not held_back:
                    held_back = True
                    logger.warning(
                        "%d plugin hooks still running here; starting no more this pass",
                        len(_running),
                    )
                break
            key = (plugin_id, organization_id)
            work = _start(loader, hook_sessions, plugin_id, organization_id, marks[organization_id])
            try:
                await _bounded(key, work)
            except PluginStartSuperseded:
                # A stop came after the decision: the next pass reads what it left.
                continue
            except _StepSlow:
                logger.warning(
                    "Plugin %s: on_start for org %s still running after %.0f s; going on",
                    plugin_id,
                    organization_id,
                    STEP_SECONDS,
                )
                continue
            except Exception:
                counts["failed"] += 1
                _failed_at[key] = time.monotonic()
                logger.warning(
                    "Plugin %s could not be started for org %s",
                    plugin_id,
                    organization_id,
                    exc_info=True,
                )
                continue
            _failed_at.pop(key, None)
            counts["started"] += 1
            logger.info(
                "Plugin %s started for org %s: turned on on another worker",
                plugin_id,
                organization_id,
            )
    return counts


async def run_plugin_reconciler(app: Any) -> None:
    """Reconcile every :data:`RECONCILE_SECONDS` until cancelled; a pass that fails is
    logged and the next one runs. A hook still running when it is cancelled is
    cancelled with it (the shutdown then stops what is running)."""
    from app.db import async_session_factory
    from app.plugins.loader import plugin_loader

    try:
        while True:
            await asyncio.sleep(RECONCILE_SECONDS)
            try:
                await apply_shared_resets()
            except Exception:
                logger.warning("Plugin supervision resets could not be read", exc_info=True)
            try:
                async with async_session_factory() as db:
                    await reconcile_plugins(db, app, plugin_loader, async_session_factory)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.warning("Plugin reconcile pass failed", exc_info=True)
    finally:
        for task in list(_running):
            task.cancel()
