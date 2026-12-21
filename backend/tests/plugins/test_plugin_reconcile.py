# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Each API worker brings its running plugins in line with the database (12-18,
High): a plugin turned on or off on one worker was changed only there until a restart.
With the default two workers, a disabled plugin kept running on the other one, and an
enabled one answered 410 there."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator, Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from sqlalchemy import delete, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.core import Organization
from app.models.plugins import InstalledPlugin, PluginOrganizationState
from app.plugins import reconcile
from app.plugins.loader import PluginLoader, PluginLoadError
from app.plugins.reconcile import reconcile_plugins


class _HookedLock:
    """A lifecycle lock that lets a test commit something just before the reconciler
    holds it: a request on this worker that got the lock first."""

    def __init__(self, lock: asyncio.Lock, before: Callable[[], Awaitable[None]]) -> None:
        self._lock = lock
        self._before = before

    def locked(self) -> bool:
        return self._lock.locked()

    async def __aenter__(self) -> None:
        await self._before()
        await self._lock.acquire()

    async def __aexit__(self, *_exc: object) -> None:
        self._lock.release()


class _Loader:
    """What the reconciler asks of the loader, recorded."""

    def __init__(self, active: list[tuple[str, UUID]], loaded: set[str]) -> None:
        self.active: dict[tuple[str, UUID], Any] = {key: object() for key in active}
        self.loaded = set(loaded)
        self.locks: dict[str, asyncio.Lock] = {}
        self.started: list[tuple[str, UUID]] = []
        self.start_calls: list[tuple[str, UUID]] = []
        self.stopped: list[tuple[str, UUID]] = []
        self.loads: list[str] = []
        self.routes: list[str] = []
        self.failing: set[str] = set()
        self.route_failures: set[str] = set()
        self.slow_starts: set[tuple[str, UUID]] = set()
        self.sessions_seen: list[Any] = []
        self.marks: dict[tuple[str, UUID], int] = {}
        self.before_lock: dict[str, Callable[[], Awaitable[None]]] = {}
        self.while_loading: Callable[[str], Awaitable[None]] | None = None
        # Loaded here at another version or install than the one installed now.
        self.changed: set[str] = set()
        self.reloads: list[tuple[str, str, str]] = []
        self.forgotten: set[str] = set()
        # Set, the slow starts return (each one that waited, and each one after).
        self.release_starts = asyncio.Event()

    def lifecycle_lock(self, plugin_id: str) -> Any:
        lock = self.locks.setdefault(plugin_id, asyncio.Lock())
        before = self.before_lock.get(plugin_id)
        return lock if before is None else _HookedLock(lock, before)

    def get_active(self) -> dict[tuple[str, UUID], Any]:
        return dict(self.active)

    def get_loaded(self) -> dict[str, Any]:
        return {plugin_id: object() for plugin_id in self.loaded}

    def is_active_for_org(self, plugin_id: str, organization_id: UUID) -> bool:
        return (plugin_id, organization_id) in self.active

    def stop_marks(self, plugin_id: str, organization_id: UUID) -> tuple[int, int]:
        return (self.marks.get((plugin_id, organization_id), 0), 0)

    def detach_for_org(self, plugin_id: str, organization_id: UUID) -> Any:
        key = (plugin_id, organization_id)
        self.marks[key] = self.marks.get(key, 0) + 1
        self.stopped.append(key)
        return self.active.pop(key, None)

    async def finish_stop(
        self, _plugin_id: str, _organization_id: UUID, _runtime: Any, db: Any
    ) -> None:
        self.sessions_seen.append(db)

    async def stop_for_org(self, plugin_id: str, organization_id: UUID, db: Any) -> bool:
        runtime = self.detach_for_org(plugin_id, organization_id)
        if runtime is not None:
            await self.finish_stop(plugin_id, organization_id, runtime, db)
        return runtime is not None

    async def load_plugin(self, plugin_id: str, _db: Any) -> None:
        if self.while_loading is not None:
            await self.while_loading(plugin_id)
        if plugin_id in self.failing:
            raise PluginLoadError("files missing")
        self.loads.append(plugin_id)
        self.loaded.add(plugin_id)

    def code_changed(self, plugin_id: str, _version: str, _plugin_dir: str) -> bool:
        return plugin_id in self.changed or plugin_id in self.forgotten

    def loaded_code(self) -> dict[str, Any]:
        return {}

    def forget_code(self, plugin_id: str) -> None:
        self.forgotten.add(plugin_id)

    def reload_code(
        self, plugin_id: str, version: str, plugin_dir: str
    ) -> list[tuple[UUID, Any]]:
        self.reloads.append((plugin_id, version, plugin_dir))
        self.changed.discard(plugin_id)
        self.forgotten.discard(plugin_id)
        running = [key for key in self.active if key[0] == plugin_id]
        return [(key[1], self.detach_for_org(*key)) for key in running]

    def register_plugin_routes(self, _app: Any, plugin_id: str) -> None:
        if plugin_id in self.route_failures:
            raise RuntimeError("the route table refused them")
        self.routes.append(plugin_id)

    async def start_for_org(
        self, plugin_id: str, organization_id: UUID, db: Any, **_kwargs: Any
    ) -> None:
        self.start_calls.append((plugin_id, organization_id))
        self.sessions_seen.append(db)
        if (plugin_id, organization_id) in self.slow_starts:
            await self.release_starts.wait()
        self.started.append((plugin_id, organization_id))
        self.active[(plugin_id, organization_id)] = object()


@pytest.fixture(autouse=True)
def _no_failures_remembered(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reconcile, "_failed_at", {})
    monkeypatch.setattr(reconcile, "_slow", {}, raising=False)
    monkeypatch.setattr(reconcile, "_running", set(), raising=False)


@pytest_asyncio.fixture
async def world(db_session: AsyncSession) -> SimpleNamespace:
    tag = uuid4().hex[:8]
    a = Organization(name="A", slug=f"reconcile-a-{tag}")
    b = Organization(name="B", slug=f"reconcile-b-{tag}")
    closed = Organization(name="Closed", slug=f"reconcile-c-{tag}", is_active=False)
    db_session.add_all([a, b, closed])
    await db_session.flush()
    on, off, bad, moving = f"on-{tag}", f"off-{tag}", f"bad-{tag}", f"moving-{tag}"
    for plugin_id, active, status in [
        (on, True, "installed"),
        (off, False, "disabled"),
        (bad, True, "installed"),
        (moving, True, "upgrading"),
    ]:
        db_session.add(
            InstalledPlugin(
                plugin_id=plugin_id,
                name=plugin_id,
                version="1.0.0",
                plugin_dir=f"/data/plugins/{plugin_id}",
                is_active=active,
                status=status,
            )
        )
    # B turned the plugin off for itself, and the bad one too.
    db_session.add(PluginOrganizationState(plugin_id=on, organization_id=b.id, is_enabled=False))
    db_session.add(PluginOrganizationState(plugin_id=bad, organization_id=b.id, is_enabled=False))
    await db_session.flush()
    return SimpleNamespace(
        a=a.id,
        b=b.id,
        closed=closed.id,
        on=on,
        off=off,
        bad=bad,
        moving=moving,
        mine={a.id, b.id, closed.id},
    )


def _mine(pairs: list[tuple[str, UUID]], world: SimpleNamespace) -> set[tuple[str, UUID]]:
    return {pair for pair in pairs if pair[1] in world.mine}


async def test_a_runtime_turned_off_on_another_worker_is_stopped(db_session, world) -> None:
    loader = _Loader(
        active=[
            (world.off, world.a),  # disabled for every organization
            (world.on, world.a),  # still wanted
            (world.on, world.b),  # B turned it off
            (world.on, world.closed),  # the organization is no longer active
        ],
        loaded={world.on, world.off},
    )

    counts = await reconcile_plugins(db_session, None, loader)

    assert _mine(loader.stopped, world) == {
        (world.off, world.a),
        (world.on, world.b),
        (world.on, world.closed),
    }
    assert (world.on, world.a) in loader.active
    assert counts["stopped"] >= 3


async def test_a_plugin_turned_on_on_another_worker_is_started_here(db_session, world) -> None:
    loader = _Loader(active=[], loaded=set())
    loader.failing.add(world.bad)

    counts = await reconcile_plugins(db_session, None, loader)

    assert loader.loads.count(world.on) == 1 and world.on in loader.routes
    started = _mine(loader.started, world)
    assert (world.on, world.a) in started
    # Not for the organization that turned it off, nor for a closed one.
    assert (world.on, world.b) not in started and (world.on, world.closed) not in started
    assert not any(pair[0] == world.off for pair in loader.started)
    # A plugin that cannot be loaded here holds back no other.
    assert not any(pair[0] == world.bad for pair in loader.started)
    assert counts["failed"] >= 1


async def test_a_plugin_whose_request_is_under_way_here_is_left_to_it(db_session, world) -> None:
    loader = _Loader(active=[(world.off, world.a)], loaded=set())
    await loader.lifecycle_lock(world.on).acquire()
    await loader.lifecycle_lock(world.off).acquire()

    await reconcile_plugins(db_session, None, loader)

    assert not any(pair[0] in {world.on, world.off} for pair in loader.started + loader.stopped)
    assert world.on not in loader.loads


async def test_a_plugin_upgrading_on_another_worker_is_left_to_it(db_session, world) -> None:
    loader = _Loader(active=[(world.moving, world.a)], loaded={world.moving})

    await reconcile_plugins(db_session, None, loader)

    assert (world.moving, world.a) in loader.active
    assert not any(pair[0] == world.moving for pair in loader.started + loader.stopped)


async def test_a_new_version_installed_on_another_worker_is_loaded_here(
    db_session, world
) -> None:
    """SORT F8: a new version installed on another worker ran here only after a
    restart. The pass reads the version and directory the row holds, loads the code
    again under the plugin's lock and starts it; one upgrading is left to it."""
    loader = _Loader(
        active=[(world.on, world.a), (world.moving, world.a)],
        loaded={world.on, world.moving},
    )
    loader.changed.update({world.on, world.moving})

    counts = await reconcile_plugins(db_session, None, loader)

    assert (world.on, "1.0.0", f"/data/plugins/{world.on}") in loader.reloads
    assert (world.on, world.a) in loader.stopped and (world.on, world.a) in loader.started
    assert not any(reload[0] == world.moving for reload in loader.reloads)
    assert (world.moving, world.a) in loader.active
    assert counts["stopped"] >= 1


async def test_a_failed_load_waits_before_it_is_tried_again(
    db_session, world, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [1000.0]
    monkeypatch.setattr(reconcile.time, "monotonic", lambda: now[0])
    loader = _Loader(active=[], loaded=set())
    loader.failing.add(world.bad)
    tries: list[str] = []
    load = loader.load_plugin

    async def counted(plugin_id: str, db: Any) -> None:
        tries.append(plugin_id)
        await load(plugin_id, db)

    loader.load_plugin = counted  # type: ignore[method-assign]

    await reconcile_plugins(db_session, None, loader)
    now[0] += reconcile.RECONCILE_SECONDS
    await reconcile_plugins(db_session, None, loader)
    assert tries.count(world.bad) == 1

    now[0] += reconcile.RETRY_FAILED_SECONDS
    await reconcile_plugins(db_session, None, loader)
    assert tries.count(world.bad) == 2


async def test_a_second_pass_changes_nothing(db_session, world) -> None:
    loader = _Loader(active=[], loaded=set())
    loader.failing.add(world.bad)
    await reconcile_plugins(db_session, None, loader)
    started = list(loader.started)

    await reconcile_plugins(db_session, None, loader)

    assert not _mine(loader.started[len(started) :], world)
    assert not _mine(loader.stopped, world)


async def test_one_start_per_plugin_and_organization_at_a_time() -> None:
    """The reconciler and a route could both find a plugin not running and both run its
    on_start: a second runtime stayed subscribed to its events."""
    calls: list[int] = []

    class _Plugin:
        def _init_context(self, _org: Any, _db: Any) -> None:
            pass

        async def on_start(self, _org: Any, _db: Any) -> None:
            calls.append(1)
            await asyncio.sleep(0.05)

        def bind_event_subscriptions(self) -> None:
            pass

    loader = PluginLoader()
    template = SimpleNamespace(_plugin_dir="/data/plugins/demo", _plugin_manifest_data={})
    loader._loaded["demo"] = template  # type: ignore[assignment]
    loader._plugin_classes["demo"] = _Plugin  # type: ignore[assignment]
    org = uuid4()

    first, second = await asyncio.gather(
        loader.start_for_org("demo", org, None),  # type: ignore[arg-type]
        loader.start_for_org("demo", org, None),  # type: ignore[arg-type]
    )

    assert calls == [1]
    assert first is second is loader.get_active_for_org("demo", org)


class _SlowPlugin:
    """A plugin whose on_start waits for the test, and that records its stops."""

    def __init__(self) -> None:
        self.entered = asyncio.Event()
        self.go_on = asyncio.Event()
        self.stops = 0
        self.bound = False

    def _init_context(self, _org: Any, _db: Any) -> None:
        pass

    async def on_start(self, _org: Any, _db: Any) -> None:
        self.entered.set()
        await self.go_on.wait()

    def bind_event_subscriptions(self) -> None:
        self.bound = True

    def unbind_event_subscriptions(self) -> None:
        self.bound = False

    async def on_stop(self, _org: Any, _db: Any) -> None:
        self.stops += 1
        self.bound = False


def _slow_loader() -> tuple[PluginLoader, _SlowPlugin]:
    plugin = _SlowPlugin()
    loader = PluginLoader()
    loader._loaded["demo"] = SimpleNamespace(  # type: ignore[assignment]
        _plugin_dir="/data/plugins/demo", _plugin_manifest_data={}
    )
    loader._plugin_classes["demo"] = lambda: plugin  # type: ignore[assignment]
    return loader, plugin


@pytest.mark.parametrize("stop", ["organization", "everywhere"])
async def test_a_stop_met_while_on_start_ran_wins(stop: str) -> None:
    """A disable for the organization (or an upgrade's stop) committed while on_start
    ran found nothing published to stop; the start then published a runtime that ran
    on for the disabled organization, or beside the upgrade's version."""
    loader, plugin = _slow_loader()
    org = uuid4()

    starting = asyncio.create_task(loader.start_for_org("demo", org, None))  # type: ignore[arg-type]
    await plugin.entered.wait()
    if stop == "organization":
        assert await loader.stop_for_org("demo", org, None) is False
    else:
        await loader.stop_plugin_everywhere("demo", None)
    plugin.go_on.set()

    with pytest.raises(reconcile.PluginStartSuperseded):
        await starting
    assert loader.get_active_for_org("demo", org) is None
    assert plugin.stops == 1 and not plugin.bound


async def test_a_stop_for_another_organization_does_not_undo_a_start() -> None:
    loader, plugin = _slow_loader()
    org = uuid4()

    starting = asyncio.create_task(loader.start_for_org("demo", org, None))  # type: ignore[arg-type]
    await plugin.entered.wait()
    await loader.stop_for_org("demo", uuid4(), None)
    plugin.go_on.set()

    assert await starting is loader.get_active_for_org("demo", org)
    assert plugin.stops == 0 and plugin.bound


async def test_a_start_a_stop_overtook_is_not_a_failure(db_session, world) -> None:
    loader = _Loader(active=[], loaded=set())
    loader.failing.add(world.bad)

    async def overtaken(plugin_id: str, organization_id: UUID, _db: Any, **_kwargs: Any) -> None:
        raise reconcile.PluginStartSuperseded("stopped while it started")

    loader.start_for_org = overtaken  # type: ignore[method-assign]

    counts = await reconcile_plugins(db_session, None, loader)

    assert counts["failed"] == 1  # the bad plugin's load only
    assert not any(key[1] is not None for key in reconcile._failed_at)


async def test_the_reply_shows_the_state_without_writing_it(db_session) -> None:
    """Set on the session's row, the install's last commit wrote "disabled" back over
    an enable committed since."""
    from sqlalchemy import select, text

    from app.api.v1.endpoints import plugins as plugins_endpoint

    plugin_id = "shown-" + uuid4().hex[:8]
    record = InstalledPlugin(
        plugin_id=plugin_id,
        name=plugin_id,
        version="1.0.0",
        plugin_dir=f"/data/plugins/{plugin_id}",
        is_active=True,
        status="installed",
    )
    db_session.add(record)
    await db_session.flush()

    plugins_endpoint._show_state(record, (False, "disabled"))
    # The enable another request committed meanwhile.
    await db_session.execute(
        text(
            "UPDATE core.installed_plugins SET is_active = true, status = 'installed' "
            "WHERE plugin_id = :id"
        ),
        {"id": plugin_id},
    )
    await db_session.flush()

    assert (record.is_active, record.status) == (False, "disabled")
    stored = (
        await db_session.execute(
            select(InstalledPlugin.is_active, InstalledPlugin.status).where(
                InstalledPlugin.plugin_id == plugin_id
            )
        )
    ).one()
    assert tuple(stored) == (True, "installed")


async def test_a_plugin_disabled_while_the_pass_waited_is_not_started(db_session, world) -> None:
    """A pass read the plugin as enabled, then waited (here on its load); a disable
    committed meanwhile, and the pass started the plugin from its first read."""
    loader = _Loader(active=[], loaded=set())
    loader.failing.add(world.bad)

    async def disabled_meanwhile(plugin_id: str) -> None:
        if plugin_id == world.on:
            await db_session.execute(
                update(InstalledPlugin)
                .where(InstalledPlugin.plugin_id == world.on)
                .values(is_active=False, status="disabled")
            )

    loader.while_loading = disabled_meanwhile

    await reconcile_plugins(db_session, None, loader)

    assert world.on in loader.loads
    assert not any(pair[0] == world.on for pair in loader.started)


async def test_a_plugin_enabled_before_the_stop_is_decided_is_not_stopped(
    db_session, world
) -> None:
    """The same race the other way: an enable on this worker committed after the pass
    read the plugin as disabled, and the pass stopped what the enable started."""
    loader = _Loader(active=[(world.off, world.a)], loaded={world.off})

    async def enabled_meanwhile() -> None:
        await db_session.execute(
            update(InstalledPlugin)
            .where(InstalledPlugin.plugin_id == world.off)
            .values(is_active=True, status="installed")
        )

    loader.before_lock[world.off] = enabled_meanwhile

    await reconcile_plugins(db_session, None, loader)

    assert (world.off, world.a) in loader.active
    assert (world.off, world.a) not in loader.stopped


async def test_a_hook_that_never_returns_holds_back_no_later_pass(
    db_session, world, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One on_start that never returned held every later pass here, and with them every
    stop of another plugin on this worker."""
    monkeypatch.setattr(reconcile, "STEP_SECONDS", 0.05, raising=False)
    loader = _Loader(active=[], loaded=set())
    loader.failing.add(world.bad)
    loader.slow_starts.add((world.on, world.a))

    await asyncio.wait_for(reconcile_plugins(db_session, None, loader), 5)
    # Another plugin turned off meanwhile: the next pass still runs and stops it, and
    # leaves the start under way alone.
    loader.active[(world.off, world.a)] = object()
    await asyncio.wait_for(reconcile_plugins(db_session, None, loader), 5)

    assert (world.off, world.a) in loader.stopped
    assert loader.start_calls.count((world.on, world.a)) == 1
    assert (world.on, world.a) not in loader.started
    reconcile._slow.pop((world.on, world.a)).cancel()
    await asyncio.sleep(0)


async def test_each_hook_gets_its_own_session_and_no_read_stays_open(db_session, world) -> None:
    """The pass's reads held a connection across every plugin hook. Each
    hook's session is one of its own (F61: the factory yielded one object every time,
    so two hooks sharing a session passed too)."""
    loader = _Loader(active=[(world.off, world.a)], loaded=set())
    loader.failing.add(world.bad)
    made: list[object] = []
    reads_open: list[bool] = []

    @contextlib.asynccontextmanager
    async def sessions() -> AsyncIterator[Any]:
        reads_open.append(db_session.in_transaction())
        made.append(object())
        yield made[-1]

    await reconcile_plugins(db_session, None, loader, sessions)  # type: ignore[arg-type]

    assert (world.off, world.a) in loader.stopped and (world.on, world.a) in loader.started
    seen = loader.sessions_seen
    # A stop and a start at least, each with a session the factory made for it alone.
    assert len(seen) >= 2
    assert all(any(hook is one for one in made) for hook in seen)
    assert len({id(hook) for hook in seen}) == len(seen)
    assert reads_open and not any(reads_open)


async def test_routes_that_failed_are_registered_on_a_later_pass(
    db_session, world, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A load whose routes failed was never registered again: the next pass found the
    plugin loaded and started it with its routes missing until a restart."""
    loader = _Loader(active=[], loaded=set())
    loader.failing.add(world.bad)
    loader.route_failures.add(world.on)

    await reconcile_plugins(db_session, None, loader)
    assert not any(pair[0] == world.on for pair in loader.started)

    monkeypatch.setattr(reconcile, "RETRY_FAILED_SECONDS", 0.0)
    loader.route_failures.clear()
    await reconcile_plugins(db_session, None, loader)

    assert world.on in loader.routes
    assert (world.on, world.a) in loader.started


async def test_an_on_stop_that_raises_leaves_no_subscription_bound() -> None:
    """The runtime left the active map before its on_stop ran: an on_stop that raised
    (or never called the SDK's) left its subscriptions bound, with nothing left for a
    later stop to find."""
    loader, plugin = _slow_loader()
    org = uuid4()
    plugin.go_on.set()
    await loader.start_for_org("demo", org, None)  # type: ignore[arg-type]
    assert plugin.bound

    async def refusing(_org: Any, _db: Any) -> None:
        raise RuntimeError("on_stop failed")

    plugin.on_stop = refusing  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await loader.stop_for_org("demo", org, None)

    assert not plugin.bound
    assert loader.get_active_for_org("demo", org) is None


async def test_a_start_waiting_behind_another_is_undone_by_a_stop_met_meanwhile() -> None:
    """Start A ran on_start, start B waited behind it, and a disable came: A undid
    itself, then B read the stop marks after the disable and published a runtime for
    the disabled organization."""
    loader, plugin = _slow_loader()
    org = uuid4()

    first = asyncio.create_task(loader.start_for_org("demo", org, None))  # type: ignore[arg-type]
    await plugin.entered.wait()
    second = asyncio.create_task(loader.start_for_org("demo", org, None))  # type: ignore[arg-type]
    await asyncio.sleep(0)
    assert await loader.stop_for_org("demo", org, None) is False
    plugin.go_on.set()

    for start in (first, second):
        with pytest.raises(reconcile.PluginStartSuperseded):
            await start
    assert loader.get_active_for_org("demo", org) is None
    assert not plugin.bound


async def test_a_slow_start_for_a_plugin_turned_off_since_is_undone(
    db_session, world, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A start that outlived its pass was skipped by every later pass while it ran: a
    disable on another worker meanwhile was never counted against it, and it published
    a runtime for the disabled plugin once its on_start returned."""
    monkeypatch.setattr(reconcile, "STEP_SECONDS", 0.05, raising=False)
    loader = _Loader(active=[], loaded=set())
    loader.failing.add(world.bad)
    loader.slow_starts.add((world.on, world.a))
    await asyncio.wait_for(reconcile_plugins(db_session, None, loader), 5)
    assert (world.on, world.a) in reconcile._slow

    await db_session.execute(
        update(InstalledPlugin)
        .where(InstalledPlugin.plugin_id == world.on)
        .values(is_active=False, status="disabled")
    )
    await asyncio.wait_for(reconcile_plugins(db_session, None, loader), 5)

    # Its stop is counted: the start compares the counts once its on_start returns.
    assert loader.marks.get((world.on, world.a), 0) == 1
    reconcile._slow.pop((world.on, world.a)).cancel()
    await asyncio.sleep(0)


async def test_a_slow_start_still_wanted_is_left_alone(
    db_session, world, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(reconcile, "STEP_SECONDS", 0.05, raising=False)
    loader = _Loader(active=[], loaded=set())
    loader.failing.add(world.bad)
    loader.slow_starts.add((world.on, world.a))
    await asyncio.wait_for(reconcile_plugins(db_session, None, loader), 5)
    await asyncio.wait_for(reconcile_plugins(db_session, None, loader), 5)

    assert loader.marks.get((world.on, world.a), 0) == 0
    assert loader.start_calls.count((world.on, world.a)) == 1
    reconcile._slow.pop((world.on, world.a)).cancel()
    await asyncio.sleep(0)


async def test_an_undone_start_unbinds_before_its_on_stop_runs() -> None:
    """A start a stop overtook awaited its on_stop before it unbound its subscriptions:
    an on_stop that never returned left the undone runtime subscribed, claiming events
    ahead of the runtime that replaced it."""
    loader, plugin = _slow_loader()
    org = uuid4()
    bound_in_on_stop: list[bool] = []
    release = asyncio.Event()

    async def held(_org: Any, _db: Any) -> None:
        bound_in_on_stop.append(plugin.bound)
        await release.wait()

    plugin.on_stop = held  # type: ignore[method-assign]
    starting = asyncio.create_task(loader.start_for_org("demo", org, None))  # type: ignore[arg-type]
    await plugin.entered.wait()
    assert await loader.stop_for_org("demo", org, None) is False
    plugin.go_on.set()
    for _ in range(50):
        if bound_in_on_stop:
            break
        await asyncio.sleep(0)

    assert bound_in_on_stop == [False]
    release.set()
    with pytest.raises(reconcile.PluginStartSuperseded):
        await starting


async def test_counts_read_when_a_start_was_decided_undo_it_after_a_later_stop() -> None:
    """An enable reads the stop counts under the plugin's lock; a disable after that, and
    before the start, undoes the start."""
    loader, plugin = _slow_loader()
    org = uuid4()
    decided = loader.stop_marks_of("demo")
    await loader.stop_plugin_everywhere("demo", None)
    plugin.go_on.set()

    with pytest.raises(reconcile.PluginStartSuperseded):
        await loader.start_for_org("demo", org, None, marks=decided(org))  # type: ignore[arg-type]
    assert loader.get_active_for_org("demo", org) is None
    # Read by the start itself, the counts already held that stop.
    await loader.start_for_org("demo", org, None)  # type: ignore[arg-type]
    assert loader.get_active_for_org("demo", org) is not None


class _ReleasedLoader(_Loader):
    """A slow start the test lets finish while the pass awaits another plugin's stop."""

    def __init__(self, active: list[tuple[str, UUID]], loaded: set[str]) -> None:
        super().__init__(active, loaded)
        self.release = asyncio.Event()

    async def start_for_org(
        self, plugin_id: str, organization_id: UUID, db: Any, **_kwargs: Any
    ) -> None:
        self.start_calls.append((plugin_id, organization_id))
        if (plugin_id, organization_id) in self.slow_starts:
            await self.release.wait()
        self.started.append((plugin_id, organization_id))
        self.active[(plugin_id, organization_id)] = object()

    async def finish_stop(
        self, plugin_id: str, organization_id: UUID, runtime: Any, db: Any
    ) -> None:
        self.release.set()
        for _ in range(10):
            await asyncio.sleep(0)
        await super().finish_stop(plugin_id, organization_id, runtime, db)


async def test_a_slow_start_that_publishes_during_the_stops_is_still_stopped(
    db_session, world, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The active runtimes and the running hooks were taken apart: a slow start that
    published while the pass awaited another plugin's stop was in neither, and ran on
    for the disabled plugin until another pass."""
    monkeypatch.setattr(reconcile, "STEP_SECONDS", 0.05, raising=False)
    loader = _ReleasedLoader(active=[], loaded=set())
    loader.failing.add(world.bad)
    loader.slow_starts.add((world.on, world.a))
    await asyncio.wait_for(reconcile_plugins(db_session, None, loader), 5)
    assert (world.on, world.a) in reconcile._slow

    await db_session.execute(
        update(InstalledPlugin)
        .where(InstalledPlugin.plugin_id == world.on)
        .values(is_active=False, status="disabled")
    )
    loader.active[(world.off, world.a)] = object()
    await asyncio.wait_for(reconcile_plugins(db_session, None, loader), 5)

    assert (world.on, world.a) in loader.started
    assert (world.on, world.a) not in loader.active


async def test_an_undone_start_whose_on_stop_hangs_holds_back_no_later_start() -> None:
    """An undone start held its start lock through its on_stop: one that never returned
    held every later start of the plugin for the organization, an enable's too
."""
    loader, plugin = _slow_loader()
    org = uuid4()
    release = asyncio.Event()

    async def held(_org: Any, _db: Any) -> None:
        await release.wait()

    plugin.on_stop = held  # type: ignore[method-assign]
    first = asyncio.create_task(loader.start_for_org("demo", org, None))  # type: ignore[arg-type]
    await plugin.entered.wait()
    assert await loader.stop_for_org("demo", org, None) is False
    plugin.go_on.set()
    for _ in range(10):
        await asyncio.sleep(0)

    second = await asyncio.wait_for(loader.start_for_org("demo", org, None), 2)  # type: ignore[arg-type]
    assert loader.get_active_for_org("demo", org) is second
    release.set()
    with pytest.raises(reconcile.PluginStartSuperseded):
        await first


async def test_no_start_while_too_many_hooks_still_run(
    db_session, world, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each hook that outlived its pass kept its own database connection, and several
    stalled on_starts drained the pool (SORT F60): while the cap is reached a
    pass starts nothing, and a pass after one ended starts what waited."""
    monkeypatch.setattr(reconcile, "STEP_SECONDS", 0.05, raising=False)
    monkeypatch.setattr(reconcile, "MAX_SLOW_HOOKS", 1, raising=False)
    loader = _Loader(active=[], loaded=set())
    loader.failing.add(world.bad)
    loader.slow_starts.add((world.on, world.a))
    await asyncio.wait_for(reconcile_plugins(db_session, None, loader), 5)
    assert (world.on, world.a) in reconcile._slow

    # B turns the plugin on for itself: a start is owed there, and held back.
    await db_session.execute(
        delete(PluginOrganizationState).where(
            PluginOrganizationState.plugin_id == world.on,
            PluginOrganizationState.organization_id == world.b,
        )
    )
    await asyncio.wait_for(reconcile_plugins(db_session, None, loader), 5)
    assert (world.on, world.b) not in loader.start_calls

    # A's start ends, as a hook does: the slot is free once it settled, and the pass
    # after it starts what waited. A is running then, so no organization order can
    # make the pass stall on A again (cancelled, A stayed owed,).
    loader.release_starts.set()
    await _until_no_hook_runs()
    assert (world.on, world.a) in loader.started
    assert reconcile._slow == {}
    await asyncio.wait_for(reconcile_plugins(db_session, None, loader), 5)
    assert (world.on, world.b) in loader.started


class _SlowStopLoader(_Loader):
    """A loader whose on_stop for the pairs in ``slow_stops`` waits for the test."""

    def __init__(self, active: list[tuple[str, UUID]], loaded: set[str]) -> None:
        super().__init__(active, loaded)
        self.slow_stops: set[tuple[str, UUID]] = set()
        self.release_stops = asyncio.Event()

    async def finish_stop(
        self, plugin_id: str, organization_id: UUID, runtime: Any, db: Any
    ) -> None:
        await super().finish_stop(plugin_id, organization_id, runtime, db)
        if (plugin_id, organization_id) in self.slow_stops:
            await self.release_stops.wait()


async def _until_no_hook_runs() -> None:
    for _ in range(200):
        if not reconcile._running:
            return
        await asyncio.sleep(0.01)
    raise AssertionError("a hook still runs")


async def test_two_hooks_of_one_plugin_and_organization_count_as_two(
    db_session, world, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slow on_stop still ran when an enable here started a replacement for the same
    plugin and organization; turned off on another worker, the replacement's slow stop
    took the first one's place in the map the cap counted. Two stalled hooks read as one,
    and the pass started more (High)."""
    monkeypatch.setattr(reconcile, "STEP_SECONDS", 0.05, raising=False)
    monkeypatch.setattr(reconcile, "MAX_SLOW_HOOKS", 2, raising=False)
    loader = _SlowStopLoader(active=[(world.on, world.a), (world.on, world.b)], loaded={world.on})
    loader.failing.add(world.bad)
    loader.slow_stops.add((world.on, world.b))
    # B turned the plugin off: its runtime is stopped here, and the on_stop stalls.
    await asyncio.wait_for(reconcile_plugins(db_session, None, loader), 5)
    assert (world.on, world.b) in reconcile._slow

    # An enable here started a replacement for B meanwhile, and A's runtime has gone:
    # the next pass stops the replacement (its on_stop stalls too) and owes A a start.
    loader.active[(world.on, world.b)] = object()
    loader.active.pop((world.on, world.a))
    await asyncio.wait_for(reconcile_plugins(db_session, None, loader), 5)

    assert len(reconcile._running) == 2
    assert (world.on, world.a) not in loader.start_calls

    loader.release_stops.set()
    await _until_no_hook_runs()
    assert reconcile._slow == {}


async def test_the_reconciler_cancels_every_hook_still_running_when_it_stops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keyed by plugin and organization, the newer of two slow hooks took the older's
    place: the shutdown cancelled the newer only, and the older ran on."""
    monkeypatch.setattr(reconcile, "STEP_SECONDS", 0.01, raising=False)
    monkeypatch.setattr(reconcile, "RECONCILE_SECONDS", 3600.0, raising=False)
    key = ("demo", uuid4())
    hooks: list[asyncio.Task[Any]] = []

    async def stalls() -> None:
        hooks.append(asyncio.current_task())  # type: ignore[arg-type]
        await asyncio.Event().wait()

    for _ in range(2):
        with pytest.raises(reconcile._StepSlow):
            await reconcile._bounded(key, stalls())
    assert len(hooks) == 2

    reconciler = asyncio.create_task(reconcile.run_plugin_reconciler(None))
    await asyncio.sleep(0)
    reconciler.cancel()
    with pytest.raises(asyncio.CancelledError):
        await reconciler
    for _ in range(5):
        await asyncio.sleep(0)

    assert [hook.cancelled() for hook in hooks] == [True, True]
    assert reconcile._running == set()
    assert reconcile._slow == {}


async def test_an_install_a_failed_upgrade_left_unstarted_is_started_by_a_pass(
    db_session, world
) -> None:
    """SORT F6: an install that read its row as upgrading (an upgrade under
    way, its archive not yet checked) left the start to that upgrade, which failed and
    put the row back to installed: neither request started the plugin. A pass leaves a
    plugin alone while its row says upgrading, and starts it once the row says installed
    again."""
    loader = _Loader(active=[], loaded=set())

    await reconcile_plugins(db_session, None, loader)
    assert not any(pair[0] == world.moving for pair in loader.start_calls)

    await db_session.execute(
        update(InstalledPlugin)
        .where(InstalledPlugin.plugin_id == world.moving)
        .values(status="installed")
    )
    await db_session.flush()
    await reconcile_plugins(db_session, None, loader)

    assert (world.moving, world.a) in _mine(loader.started, world)
