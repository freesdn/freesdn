"""A UniFi controller's pages share one session with the console.

A UniFi OS console limits logins. The controller pages' routes built an adapter per
request and logged in each time: on 2026-12-12 the lab console answered 401 to every
login after one page's eight routes had logged in within three seconds. Those routes
now take the console's shared session from the adapter pool, as the UniFi module's own
routes do, and a refused login is not tried a second time with a fresh adapter.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from app.adapters.pool import adapter_pool
from app.adapters.unifi.client import UniFiClient
from app.adapters.unifi.exceptions import UniFiAuthError
from app.api.v1.endpoints import controllers
from app.core.crypto import encrypt_credential
from app.core.dependencies import CurrentUser, get_current_active_user
from app.db import get_session
from app.models.core import Controller, Organization, Site, User
from app.services.device_live_read import DeviceReadTurnMiddleware

# Routes a UniFi controller answers 501 after logging in (lab sweep 2026-12-12).
ROUTES = ["captive-portal", "health", "hotspot", "hotspot/vouchers"]


@pytest_asyncio.fixture
async def unifi(db_session):
    org = Organization(name="one session", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="one session", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    user = User(
        id=uuid4(),
        organization_id=org.id,
        email=f"session-{uuid4().hex[:8]}@example.test",
        hashed_password="synthetic",
        role="super_admin",
        is_active=True,
    )
    ctrl = Controller(
        name="unifi console",
        site_id=site.id,
        controller_type="unifi",
        host="192.0.2.71",
        port=11443,
        config={"username": "admin", "password": encrypt_credential("synthetic")},
    )
    db_session.add(ctrl)
    await db_session.flush()
    try:
        yield user, ctrl
    finally:
        await adapter_pool.close_controller_connections(str(ctrl.id))


def _client(db_session, user) -> AsyncClient:
    from app.api.v1.deps import get_db

    app = FastAPI()
    app.add_middleware(DeviceReadTurnMiddleware)
    app.include_router(controllers.router, prefix="/controllers")

    async def session():
        yield db_session

    app.dependency_overrides[get_current_active_user] = lambda: CurrentUser(user, ["*"])
    app.dependency_overrides[get_session] = session
    app.dependency_overrides[get_db] = session
    return AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://ui.test"
    )


async def test_a_page_of_routes_logs_in_once(db_session, unifi, monkeypatch) -> None:
    user, ctrl = unifi
    logins: list[str] = []

    async def _login(self: UniFiClient) -> bool:
        # What a 200 from /api/auth/login leaves behind (_attempt_login).
        logins.append(self.username)
        self.is_unifi_os = True
        self._authenticated = True
        self._auth_generation += 1
        return True

    monkeypatch.setattr(UniFiClient, "_do_login", _login)
    async with _client(db_session, user) as client:
        answers = [(await client.get(f"/controllers/{ctrl.id}/{r}")).status_code for r in ROUTES]

    assert answers == [501] * len(ROUTES)
    assert logins == ["admin"]


async def test_a_refused_login_is_not_tried_again_with_another_adapter(
    db_session, unifi, monkeypatch
) -> None:
    user, ctrl = unifi
    logins: list[str] = []

    async def _refused(self: UniFiClient) -> bool:
        logins.append(self.username)
        raise UniFiAuthError("UniFi credentials rejected", adapter_id="unifi")

    monkeypatch.setattr(UniFiClient, "_do_login", _refused)
    async with _client(db_session, user) as client:
        answer = await client.get(f"/controllers/{ctrl.id}/health")

    assert answer.status_code != 200
    assert logins == ["admin"]


async def test_a_session_is_not_handed_out_after_the_address_changes(
    db_session, unifi, monkeypatch
) -> None:
    """a session in the pool was reused whatever the
    controller's settings had become. One logged in with an earlier address is not."""
    from app.api.v1.endpoints.unifi_deps import shared_unifi_adapter

    _user, ctrl = unifi
    hosts: list[str] = []

    async def _login(self: UniFiClient) -> bool:
        hosts.append(self.host)
        self.is_unifi_os = True
        self._authenticated = True
        self._auth_generation += 1
        return True

    monkeypatch.setattr(UniFiClient, "_do_login", _login)
    first = await shared_unifi_adapter(ctrl)
    assert await shared_unifi_adapter(ctrl) is first
    ctrl.host = "192.0.2.72"
    await db_session.flush()  # saved
    moved = await shared_unifi_adapter(ctrl)

    assert moved is not first
    assert hosts == ["192.0.2.71", "192.0.2.72"]


async def test_a_login_that_did_not_take_is_not_handed_out(db_session, unifi, monkeypatch) -> None:
    """a connect that answered False was kept as a
    healthy session and the route logged in again; it is refused and not kept."""
    import pytest

    from app.adapters.exceptions import AdapterConnectionError
    from app.adapters.unifi.adapter import UniFiAdapter
    from app.api.v1.endpoints.unifi_deps import shared_unifi_adapter

    _user, ctrl = unifi

    tries: list[int] = []

    async def _counted(self: UniFiAdapter) -> bool:
        tries.append(1)
        return False

    monkeypatch.setattr(UniFiAdapter, "connect", _counted)
    with pytest.raises(AdapterConnectionError):
        await shared_unifi_adapter(ctrl)
    pooled = adapter_pool._connections.get(str(ctrl.id), [])  # noqa: SLF001
    assert [c for c in pooled if c.is_healthy] == []
    assert tries == [1]  # one login, not a second one on the same adapter


def _logins_by_host(monkeypatch, hosts: list[str]) -> None:
    async def _login(self: UniFiClient) -> bool:
        hosts.append(self.host)
        self.is_unifi_os = True
        self._authenticated = True
        self._auth_generation += 1
        return True

    monkeypatch.setattr(UniFiClient, "_do_login", _login)


async def test_the_gateway_takes_the_pages_session_with_the_controllers_site(
    db_session, unifi, monkeypatch
) -> None:
    """the gateway services built their
    own pooled UniFi adapter with the default site, so whichever path logged in first
    set the site a staged write went to. They take the pages' one session now."""
    from app.api.v1.endpoints.unifi_deps import shared_unifi_adapter
    from app.services.adapter_unifi_common import GatewayUniFiServiceBase

    _user, ctrl = unifi
    ctrl.config = {**ctrl.config, "site": "branch"}
    await db_session.flush()  # saved
    hosts: list[str] = []
    _logins_by_host(monkeypatch, hosts)

    through_gateway = await GatewayUniFiServiceBase(db_session)._get_adapter(ctrl)  # noqa: SLF001
    through_pages = await shared_unifi_adapter(ctrl)

    assert through_gateway is through_pages
    assert through_gateway._default_site == "branch"  # noqa: SLF001
    assert hosts == ["192.0.2.71"]


async def _saved_elsewhere(db_session, ctrl, **values) -> None:
    """A save by another request (in this API worker or another): the row changes in
    the database, the row this request loaded does not, and no pool is told."""
    from sqlalchemy import update

    await db_session.execute(
        update(Controller)
        .where(Controller.id == ctrl.id)
        .values(**values)
        .execution_options(synchronize_session=False)
    )


async def test_a_request_with_older_settings_leaves_the_current_session_alone(
    db_session, unifi, monkeypatch
) -> None:
    """a
    request that read the controller before a save retired the current session and put
    one with the old address in its place. It is refused before it takes a session or
    logs in, though the save went through another API worker and this one's pool was
    never told."""
    from app.adapters.pool import SettingsChangedError
    from app.api.v1.endpoints import unifi_deps
    from app.services.adapter_unifi_common import GatewayUniFiServiceBase

    _user, ctrl = unifi
    hosts: list[str] = []
    _logins_by_host(monkeypatch, hosts)
    first = await unifi_deps.shared_unifi_adapter(ctrl)

    await _saved_elsewhere(db_session, ctrl, host="192.0.2.72")
    with pytest.raises(SettingsChangedError):
        await unifi_deps.shared_unifi_adapter(ctrl)  # still holding 192.0.2.71
    assert hosts == ["192.0.2.71"]  # no second login with the old address
    pooled = adapter_pool._connections[str(ctrl.id)]  # noqa: SLF001
    assert [c.adapter for c in pooled if c.is_healthy] == [first]

    await db_session.refresh(ctrl)
    current = await unifi_deps.shared_unifi_adapter(ctrl)
    through_gateway = await GatewayUniFiServiceBase(db_session)._get_adapter(ctrl)  # noqa: SLF001
    assert through_gateway is current is not first
    assert hosts == ["192.0.2.71", "192.0.2.72"]


# ─── piece US ───────────────────────────────────────────────────────────────


async def test_the_client_keeps_the_consoles_name(db_session, unifi, monkeypatch) -> None:
    """the helper resolved the name and gave the
    client an address, so a console behind a name-routed proxy got the wrong Host."""
    from app.api.v1.endpoints.unifi_deps import shared_unifi_adapter
    from app.core import security_utils

    _user, ctrl = unifi
    ctrl.host = "console.lab.test"
    await db_session.flush()  # saved
    monkeypatch.setattr(
        security_utils,
        "resolve_and_pin_host",
        lambda host, **_kw: "192.0.2.80" if host == "console.lab.test" else host,
    )
    _logins_by_host(monkeypatch, [])

    client = (await shared_unifi_adapter(ctrl))._api  # noqa: SLF001

    assert client.base_url.endswith("//192.0.2.80:11443")
    assert client._client.headers["host"] == "console.lab.test:11443"  # noqa: SLF001


async def test_a_failed_login_again_leaves_a_newer_session_alone(
    db_session, unifi, monkeypatch
) -> None:
    """a session that failed to log in again
    retired every session of the controller, a newer one put in meanwhile too."""
    from app.adapters.exceptions import AdapterConnectionError
    from app.api.v1.endpoints import unifi_deps

    _user, ctrl = unifi
    _logins_by_host(monkeypatch, [])
    old = await unifi_deps.shared_unifi_adapter(ctrl)
    newer: dict[str, object] = {}

    async def again(*_args, **_kwargs):
        # Another request saves new settings and takes a session meanwhile.
        ctrl.host = "192.0.2.72"
        await db_session.flush()
        newer["adapter"] = await unifi_deps.shared_unifi_adapter(ctrl)
        raise AdapterConnectionError("the console did not answer")

    old._connected = False  # noqa: SLF001 — its session lapsed
    monkeypatch.setattr(old, "connect", again)
    with pytest.raises(AdapterConnectionError):
        await unifi_deps.shared_unifi_adapter(ctrl)

    pooled = adapter_pool._connections[str(ctrl.id)]  # noqa: SLF001
    assert [c.adapter for c in pooled if c.is_healthy] == [newer["adapter"]]


async def test_the_fallback_session_is_left_to_the_pool(db_session, unifi, monkeypatch) -> None:
    """when the pool failed, the
    fresh adapter was handed out and nothing closed it."""
    from app.api.v1.endpoints import unifi_deps

    _user, ctrl = unifi
    _logins_by_host(monkeypatch, [])

    async def broken(*_args, **_kwargs):
        raise RuntimeError("a pool bug")

    monkeypatch.setattr(adapter_pool, "get_or_create_shared", broken)
    adapter = await unifi_deps.shared_unifi_adapter(ctrl)

    pooled = adapter_pool._connections[str(ctrl.id)]  # noqa: SLF001
    assert [c.adapter for c in pooled] == [adapter]
    assert adapter._pool_managed is True  # noqa: SLF001


async def test_saving_the_controller_retires_its_sessions(db_session, unifi, monkeypatch) -> None:
    """A save through the controller page retires the sessions this API worker holds
    for the controller (another worker's are refused by the helper's database check)."""
    from app.api.v1.endpoints.unifi_deps import shared_unifi_adapter

    user, ctrl = unifi
    _logins_by_host(monkeypatch, [])
    await shared_unifi_adapter(ctrl)
    async with _client(db_session, user) as http:
        answer = await http.patch(f"/controllers/{ctrl.id}", json={"name": "renamed"})
    assert answer.status_code == 200, answer.text

    pooled = adapter_pool._connections[str(ctrl.id)]  # noqa: SLF001
    assert [c for c in pooled if c.is_healthy] == []


# ─── piece US (US-3) ────────────────────────────────────────────────────────


async def test_a_save_while_the_login_is_outstanding_refuses_the_session(
    db_session, unifi, monkeypatch
) -> None:
    """the settings were checked before the login;
    a save while it was outstanding left the request with the old session, pooled as
    healthy. The helper asks again once the session is ready."""
    import asyncio

    from app.adapters.pool import SettingsChangedError
    from app.api.v1.endpoints import unifi_deps

    _user, ctrl = unifi
    started, release = asyncio.Event(), asyncio.Event()

    async def _slow_login(self: UniFiClient) -> bool:
        started.set()
        await release.wait()
        self.is_unifi_os = True
        self._authenticated = True
        self._auth_generation += 1
        return True

    monkeypatch.setattr(UniFiClient, "_do_login", _slow_login)
    request = asyncio.create_task(unifi_deps.shared_unifi_adapter(ctrl))
    await started.wait()
    await _saved_elsewhere(db_session, ctrl, host="192.0.2.72")
    release.set()

    with pytest.raises(SettingsChangedError):
        await request
    pooled = adapter_pool._connections.get(str(ctrl.id), [])  # noqa: SLF001
    assert [c for c in pooled if c.is_healthy] == []


async def test_the_time_of_a_save_orders_nothing(db_session, unifi, monkeypatch) -> None:
    """``updated_at`` is the time a transaction
    started, so two overlapping saves can commit out of its order; a pool that ordered
    requests by it refused the current settings. The row's settings decide, not its
    time."""
    from datetime import UTC, datetime

    from app.adapters.pool import SettingsChangedError
    from app.api.v1.endpoints import unifi_deps

    _user, ctrl = unifi
    hosts: list[str] = []
    _logins_by_host(monkeypatch, hosts)
    await _saved_elsewhere(db_session, ctrl, updated_at=datetime(2030, 1, 1, tzinfo=UTC))
    await db_session.refresh(ctrl)
    await unifi_deps.shared_unifi_adapter(ctrl)

    # The later save of the two committed last, with the earlier time.
    stale_host = ctrl.host
    await _saved_elsewhere(
        db_session, ctrl, host="192.0.2.72", updated_at=datetime(2000, 1, 1, tzinfo=UTC)
    )
    with pytest.raises(SettingsChangedError):
        await unifi_deps.shared_unifi_adapter(ctrl)  # holds the superseded row, later time
    await db_session.refresh(ctrl)
    await unifi_deps.shared_unifi_adapter(ctrl)

    assert hosts == [stale_host, "192.0.2.72"]
