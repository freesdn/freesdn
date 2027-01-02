# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
import gc
import time
from collections.abc import AsyncGenerator, Callable

import pytest
import pytest_asyncio
from fastapi.dependencies import models as dependency_models
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import create_test_engine, get_session
from app.main import app


@pytest.hookimpl(trylast=True)
def pytest_collection_finish():
    # What is loaded by now, the application, the test modules and the collected tests, stays
    # until the end of the run: no full collection has to go through it again (E788).
    gc.collect()
    gc.freeze()


@pytest.hookimpl(hookwrapper=True, tryfirst=True)
def pytest_runtest_protocol():
    yield
    # Run after fixture teardown and pytest's release of item.funcargs. FastAPI's
    # bounded classifier caches otherwise retain per-case dependency closures,
    # including completed sessions and entire owned application graphs. Clearing
    # only these test-process caches leaves production caching, GC and request
    # deadlines unchanged while allowing finished fixtures to be collected.
    dependency_models._is_gen_callable_cached.cache_clear()
    dependency_models._is_async_gen_callable_cached.cache_clear()
    dependency_models._is_coroutine_callable_cached.cache_clear()
    # The full collection that is nearly due is done here, between two tests. Late in a run it
    # takes seconds, up to 3.3 s in a CI part, and a sign-in that falls into one that long is
    # answered 503: the limiter gives Valkey 2 s (E788). It is due after ten of the younger
    # generation, which this counts.
    if gc.get_count()[2] >= 5:
        gc.collect()


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession]:
    """Provide an isolated AsyncSession for request/DB integration tests."""
    engine = create_test_engine()
    # An outer connection transaction survives application Session.commit().
    # Each session transaction uses a savepoint, so teardown can roll back all
    # request writes instead of leaking committed fixtures into later runs.
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            try:
                async with AsyncSession(
                    bind=connection,
                    expire_on_commit=False,
                    autoflush=False,
                    join_transaction_mode="create_savepoint",
                ) as session:
                    yield session
            finally:
                await transaction.rollback()
    finally:
        await engine.dispose()
    # The app code under test (the security audit-trail writes in the auth
    # endpoints) calls the GLOBAL ``async_session_factory()`` directly — its
    # connections pool on the global engine bound to THIS test's event loop.
    # Dispose it here too, otherwise those pooled connections surface as
    # "Event loop is closed" when a later test's (new) loop finalizes them.
    from app.db.session import engine as _global_engine

    await _global_engine.dispose()


@pytest_asyncio.fixture
async def async_client(db_session: AsyncSession) -> AsyncGenerator[AsyncClient]:
    """HTTPX client bound to the app with the test session injected."""

    async def _override_get_session() -> AsyncGenerator[AsyncSession]:
        yield db_session

    app.dependency_overrides[get_session] = _override_get_session
    transport = ASGITransport(app=app)
    try:
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            yield client
    finally:
        app.dependency_overrides.pop(get_session, None)


@pytest.fixture(autouse=True)
def _setup_code_supplied(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Treat the first-run setup code as supplied, like an operator who has it.

    Setup tests exercise the wizard itself; the code check that guards it is
    tested end to end in tests/api/test_setup_code.py, which opts out with the
    ``real_setup_code`` marker.
    """
    if request.node.get_closest_marker("real_setup_code"):
        return

    async def _accepted(_supplied: object) -> None:
        return None

    monkeypatch.setattr("app.setup.api.verify_setup_code", _accepted)


@pytest.fixture
def loopback_devices_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let FreeSDN's outbound HTTP clients reach a test server on this machine.

    Since 26.11.3 they refuse loopback at connect time (it would reach
    FreeSDN's own services). Tests that serve a device, identity provider or
    download on 127.0.0.1 use this; link-local and cloud-metadata addresses
    stay refused.
    """
    import ipaddress

    from app.core import http_client

    original = http_client._refuse_target

    def refuse(ip: str) -> bool:
        address = ipaddress.ip_address(ip.strip("[]"))
        mapped = getattr(address, "ipv4_mapped", None)
        if (mapped or address).is_loopback:
            return False
        return original(ip)

    monkeypatch.setattr(http_client, "_refuse_target", refuse)


@pytest.fixture(autouse=True)
def _health_is_asked_anew_in_each_test(monkeypatch: pytest.MonkeyPatch) -> None:
    """The health routes keep their answer for a second, and a lock belongs to one loop."""
    from app.api.v1.endpoints import health

    monkeypatch.setattr(health, "_answers", {}, raising=False)
    monkeypatch.setattr(health, "_asking", {}, raising=False)


@pytest.fixture(autouse=True)
def _backup_files_may_live_in_the_temp_dir(monkeypatch: pytest.MonkeyPatch) -> None:
    """Allow the system temp dir as a local backup root, as an operator would.

    Local backup storage is confined to /data/backups plus the server setting
    BACKUP_LOCAL_EXTRA_ROOTS. Tests keep their backup files under pytest's
    tmp_path, which lives in the system temp dir, so the test environment adds
    that root through the same setting. Tests of the confinement itself set
    their own value.
    """
    import tempfile

    from app.core.config import settings

    monkeypatch.setattr(settings, "BACKUP_LOCAL_EXTRA_ROOTS", tempfile.gettempdir())


@pytest.fixture(autouse=True)
def _backup_archives_are_not_judged_against_the_real_modules(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Run each test with the backup completeness check off.

    It is on in every real process: an archive is complete only when every real
    module's contributor collected. Backup tests register their own contributors.
    The check's own tests switch it on.
    """
    import app.services.backup_contributors.completeness as completeness

    monkeypatch.setattr(completeness, "_required", False)


@pytest.fixture(scope="session", autouse=True)
def _slot_store_is_bound_before_any_test_stubs_redis() -> None:
    """Bind the shared slot/lock client to the real Valkey once, up front.

    ``celery_app._get_solo_redis`` caches the first client it builds. Several
    tests replace ``redis_client.get_sync_redis`` with a stub while a poller
    runs; if that poller's device slot were the first caller, the stub would
    become every later test's slot store.
    """
    from app.core.celery_app import _get_solo_redis

    _get_solo_redis()


@pytest.fixture(autouse=True)
def _device_slots_are_private_to_each_test(monkeypatch: pytest.MonkeyPatch) -> None:
    """Give every test its own device-slot namespace in Valkey.

    Slots are keyed by device address, and tests reuse the same documentation
    addresses (192.0.2.1, 10.0.0.1) all over the suite. A test that fails while
    holding a slot would otherwise make an unrelated later test see that device
    as busy until the lease expired.
    """
    import uuid

    from app.core import device_slot
    from app.services import device_live_read

    run = uuid.uuid4().hex
    monkeypatch.setattr(device_slot, "_PREFIX", f"freesdn:devslot:test-{run}:")
    # Remembered live answers too: a page read in one test must never be
    # served as "as of" data in another that reuses the same URL.
    monkeypatch.setattr(device_live_read, "_CACHE_PREFIX", f"freesdn:liveread:test-{run}:")


@pytest.fixture(autouse=True)
def _a_faked_read_only_switch_is_not_refreshed_from_the_stores(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A test that fakes the read-only decision is not refreshed from the real stores.

    The gates read the switch again before they act (``refresh_adapter_read_only``),
    which reads Valkey and Postgres and may write them (a refill, a promotion). A test
    that replaced the decision (``is_adapter_read_only`` or the staging service's
    ``is_read_only``) has nothing to learn from that read, and could leave values in the
    shared stores for the next test (RO-1). A test of the refresh itself
    fakes the stores instead and keeps the real decision, so its refresh still runs.
    """
    import app.core.runtime_flags as rf
    from app.services.adapter_staging import AdapterStagingService

    real_refresh = rf.refresh_adapter_read_only
    real_decision = rf.is_adapter_read_only
    real_gate = AdapterStagingService.__dict__["is_read_only"]

    async def _refresh() -> None:
        if (
            rf.is_adapter_read_only is not real_decision
            or AdapterStagingService.__dict__["is_read_only"] is not real_gate
        ):
            return
        await real_refresh()

    monkeypatch.setattr(rf, "refresh_adapter_read_only", _refresh)
    # A test that fails a forced read leaves the switch unverified for the next test.
    monkeypatch.setattr(rf, "_unverified_after", None)


@pytest.fixture(autouse=True)
def _device_write_records_join_the_test_transaction(monkeypatch: pytest.MonkeyPatch) -> None:
    """Write staging-ledger rows and device-action audit records in the caller's session.

    In production they get a session of their own (app.services.device_writes
    .ledger_session), so the chokepoint's commits never commit the request's own
    changes early. A test's data lives in the db_session fixture's uncommitted
    outer transaction, which another connection cannot see, so here the record
    joins that transaction instead. test_device_writes_ledger_session.py covers
    the production path.
    """
    import contextlib

    import app.services.device_writes as device_writes

    monkeypatch.setattr(
        device_writes, "ledger_session_factory", lambda db: contextlib.nullcontext(db)
    )


class _MemoryStore:
    """The few Valkey calls the login backoff makes, in memory, for one test. A key
    set with ``ex`` (or given one by ``expire``) is gone after it, as in Valkey: a
    store that kept it hid every expiry from the tests (row 126)."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.data: dict[str, str] = {}
        self.until: dict[str, float] = {}
        self._clock = clock

    def _live(self, key: str) -> bool:
        if key in self.until and self._clock() >= self.until[key]:
            self.data.pop(key, None)
            self.until.pop(key, None)
        return key in self.data

    def get(self, key: str) -> str | None:
        return self.data.get(key) if self._live(key) else None

    def set(self, key: str, value: str, ex: int | None = None, nx: bool = False) -> bool | None:
        if nx and self._live(key):
            return None
        self.data[key] = value
        self.until.pop(key, None)
        if ex is not None:
            self.until[key] = self._clock() + ex
        return True

    def delete(self, key: str) -> None:
        self.data.pop(key, None)
        self.until.pop(key, None)

    def incr(self, key: str) -> int:
        self._live(key)
        self.data[key] = str(int(self.data.get(key) or 0) + 1)
        return int(self.data[key])

    def expire(self, key: str, seconds: int) -> bool:
        if not self._live(key):
            return False
        self.until[key] = self._clock() + seconds
        return True


@pytest.fixture(autouse=True)
def _login_backoff_in_memory(monkeypatch):
    """Each test starts with no refused logins: app/core/login_backoff.py keeps them in
    Valkey across processes, and tests reuse the same fake hosts and credentials."""
    from app.core import login_backoff as lb

    store = _MemoryStore()
    monkeypatch.setattr(lb.login_backoff, "_redis_factory", lambda: store)
    return store
