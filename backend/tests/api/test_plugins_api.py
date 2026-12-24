# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient

from app.api.v1.endpoints import plugins as plugins_endpoint
from app.core.dependencies import CurrentUser, get_current_active_user
from app.db import get_session
from app.models.core import User


class _ScalarResult:
    def __init__(self, record: object | None) -> None:
        self._record = record

    def scalar_one_or_none(self) -> object | None:
        return self._record

    def one_or_none(self) -> object | None:
        return self._record


class _FakePluginsSession:
    def __init__(self, plugin: object | None, *, user: User) -> None:
        self._plugin = plugin
        self._user = user
        self.commits = 0
        self.authority_reads = 0

    async def execute(self, query: object) -> _ScalarResult:
        # The endpoint tests still fake SQL; the production authority check is
        # not replaced. Give its scalar account read the same authenticated
        # actor, and reject an unexpected actor query instead of returning a
        # plugin object for every SELECT. Real JWT/API-key and PostgreSQL wait
        # behavior is qualified separately by the queued-authority cases.
        descriptions = query.column_descriptions
        if all(column["entity"] is User for column in descriptions):
            assert {column["name"] for column in descriptions} == {
                "token_version", "role", "organization_id", "hashed_password",
                "is_active", "deleted_at",
            }
            assert query.compile().params == {"id_1": self._user.id}
            self.authority_reads += 1
            return _ScalarResult(self._user)
        return _ScalarResult(self._plugin)

    async def commit(self) -> None:
        self.commits += 1



def _row_now(state_of: Any, version: str = "1.0.0") -> Any:
    """A _plugin_row_now fake from a (is_active, status) fake: the row with a version."""

    async def _row(*args: object) -> tuple[bool, str, str] | None:
        state = await state_of(*args)
        return None if state is None else (state[0], state[1], version)

    return _row

def _fake_current_user(
    *, organization_id: object | None = None, role: str = "org_admin",
) -> CurrentUser:
    # Authentication itself is overridden in these endpoint unit tests. Use
    # the actual context shape consumed by the real mutation boundary check;
    # this is not a claim that a synthetic token passed JWT authentication.
    user = User(
        id=uuid4(), email="admin@example.com", full_name="Plugin Admin",
        role=role, organization_id=organization_id, token_version=17,
        hashed_password="!fixture-context-only", is_active=True,
        is_verified=True, deleted_at=None,
    )
    return CurrentUser(
        user, permissions=[], token_claims={
            "tv": 17, "exp": (datetime.now(UTC) + timedelta(minutes=5)).timestamp(),
        },
    )


def _build_plugin(*, public_routes: list[dict[str, object]] | None = None, is_active: bool = True, status: str = "installed") -> SimpleNamespace:
    return SimpleNamespace(
        plugin_id="demo-plugin",
        name="Demo Plugin",
        version="1.0.0",
        description="demo",
        author="tests",
        license="Proprietary",
        homepage="https://example.com",
        plugin_dir="/data/plugins/demo-plugin",
        manifest_cache={"public_routes": public_routes or []},
        installed_from=None,
        is_active=is_active,
        status=status,
    )


@pytest.fixture
def plugins_app() -> FastAPI:
    app = FastAPI()
    app.include_router(plugins_endpoint.router, prefix="/plugins")
    yield app
    app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_public_auth_status_endpoint_returns_routes_and_secret_presence(
    plugins_app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    org_id = uuid4()
    plugin = _build_plugin(
        public_routes=[{"path": "/webhook", "methods": ["POST"]}],
    )
    user = _fake_current_user(organization_id=org_id)
    session = _FakePluginsSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session

    async def _fake_get_public_secret(_session: object, _plugin_id: str, _org_id: object) -> str | None:
        return "configured-secret"

    monkeypatch.setattr(plugins_endpoint, "get_public_webhook_secret", _fake_get_public_secret)

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.get("/plugins/demo-plugin/public-auth")

    assert response.status_code == 200
    assert response.json()["has_secret"] is True
    assert response.json()["public_routes"] == [{"path": "/webhook", "methods": ["POST"]}]


@pytest.mark.asyncio
async def test_rotate_public_auth_secret_endpoint_returns_secret_and_commits(
    plugins_app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    org_id = uuid4()
    plugin = _build_plugin(
        public_routes=[{"path": "/webhook", "methods": ["POST"]}],
    )
    user = _fake_current_user(organization_id=org_id)
    session = _FakePluginsSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session

    async def _fake_rotate_secret(_session: object, _plugin_id: str, _org_id: object) -> str:
        return "new-public-secret"

    async def _fake_audit(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(plugins_endpoint, "rotate_public_webhook_secret", _fake_rotate_secret)
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_lifecycle", _fake_audit)

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.post("/plugins/demo-plugin/public-auth/rotate-secret")

    assert response.status_code == 200
    assert response.json()["secret"] == "new-public-secret"
    assert session.commits == 1


@pytest.mark.asyncio
async def test_org_disable_endpoint_stops_runtime_and_returns_disabled(
    plugins_app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    org_id = uuid4()
    plugin = _build_plugin()
    user = _fake_current_user(organization_id=org_id)
    session = _FakePluginsSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session

    calls: dict[str, object] = {}

    async def _fake_set_org_state(
        _session: object,
        plugin_id: str,
        organization_id: object,
        *,
        is_enabled: bool,
    ) -> None:
        calls["set_state"] = (plugin_id, organization_id, is_enabled)

    runtime = object()

    def _fake_detach_for_org(plugin_id: str, organization_id: object) -> object:
        calls["stop"] = (plugin_id, organization_id)
        return runtime

    async def _fake_finish(plugin_id: str, organization_id: object, stopped: object) -> None:
        calls["on_stop"] = (plugin_id, organization_id, stopped)

    async def _fake_audit(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(plugins_endpoint, "_set_org_plugin_enabled", _fake_set_org_state)
    monkeypatch.setattr(plugins_endpoint.plugin_loader, "detach_for_org", _fake_detach_for_org)
    monkeypatch.setattr(plugins_endpoint, "_finish_stop_apart", _fake_finish)
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_lifecycle", _fake_audit)

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.post("/plugins/demo-plugin/disable")

    assert response.status_code == 200
    assert response.json()["status"] == "disabled"
    assert calls["set_state"] == ("demo-plugin", org_id, False)
    assert calls["stop"] == ("demo-plugin", org_id)
    assert calls["on_stop"] == ("demo-plugin", org_id, runtime)
    assert session.commits == 1
    assert session.authority_reads == 1


@pytest.mark.asyncio
async def test_org_enable_endpoint_requires_global_plugin_to_be_enabled(
    plugins_app: FastAPI,
) -> None:
    org_id = uuid4()
    plugin = _build_plugin(is_active=False, status="disabled")
    user = _fake_current_user(organization_id=org_id)
    session = _FakePluginsSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.post("/plugins/demo-plugin/enable")

    assert response.status_code == 409
    assert "globally disabled" in response.json()["detail"]
    assert session.authority_reads == 1


@pytest.mark.asyncio
async def test_org_enable_endpoint_starts_runtime_when_global_plugin_is_enabled(
    plugins_app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    org_id = uuid4()
    plugin = _build_plugin()
    user = _fake_current_user(organization_id=org_id)
    session = _FakePluginsSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session

    calls: dict[str, object] = {}

    async def _fake_set_org_state(
        _session: object,
        plugin_id: str,
        organization_id: object,
        *,
        is_enabled: bool,
    ) -> None:
        calls["set_state"] = (plugin_id, organization_id, is_enabled)

    async def _fake_start_for_org(
        plugin_id: str,
        organization_id: object,
        _session: object,
        _app: object | None = None,
        **_kwargs: object,
    ) -> None:
        calls["start"] = (plugin_id, organization_id)

    async def _fake_audit(*_args: object, **_kwargs: object) -> None:
        return None

    async def _installed(*_args: object) -> tuple[bool, str]:
        return (True, "installed")

    async def _none_turned_off(*_args: object) -> set[object]:
        return set()

    monkeypatch.setattr(plugins_endpoint, "_set_org_plugin_enabled", _fake_set_org_state)
    monkeypatch.setattr(plugins_endpoint, "_start_plugin_for_org", _fake_start_for_org)
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_lifecycle", _fake_audit)
    monkeypatch.setattr(plugins_endpoint, "_plugin_row_now", _row_now(_installed))
    monkeypatch.setattr(plugins_endpoint, "_get_disabled_org_ids", _none_turned_off)

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.post("/plugins/demo-plugin/enable")

    assert response.status_code == 200
    assert response.json()["status"] == "installed"
    assert calls["set_state"] == ("demo-plugin", org_id, True)
    assert calls["start"] == ("demo-plugin", org_id)
    assert session.commits == 1
    assert session.authority_reads == 1


async def test_an_org_enable_a_disable_overtook_answers_disabled(
    plugins_app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The enable's start was overtaken by a disable, which left the plugin stopped;
    the reply still said installed and active."""
    org_id = uuid4()
    plugin = _build_plugin()
    user = _fake_current_user(organization_id=org_id)
    session = _FakePluginsSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session

    async def _fake_set_org_state(*_args: object, **_kwargs: object) -> None:
        return None

    async def _overtaken_start(*_args: object, **_kwargs: object) -> bool:
        return False

    async def _fake_audit(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(plugins_endpoint, "_set_org_plugin_enabled", _fake_set_org_state)
    async def _installed(*_args: object) -> tuple[bool, str]:
        return (True, "installed")

    async def _turned_off_here(*_args: object) -> set[object]:
        return {org_id}

    monkeypatch.setattr(plugins_endpoint, "_plugin_row_now", _row_now(_installed))
    monkeypatch.setattr(plugins_endpoint, "_get_disabled_org_ids", _turned_off_here)
    monkeypatch.setattr(plugins_endpoint, "_start_plugin_for_org", _overtaken_start)
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_lifecycle", _fake_audit)

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.post("/plugins/demo-plugin/enable")

    assert response.status_code == 200
    assert response.json()["status"] == "disabled"
    assert response.json()["is_active"] is False


@pytest.mark.parametrize(
    ("state", "running", "status"),
    [
        (None, False, "uninstalled"),
        ((False, "upgrading"), False, "upgrading"),
        # The upgrade started its version for the organization again.
        ((True, "installed"), True, "installed"),
        # An uninstall still in its hook: the row says installed, nothing runs.
        ((True, "installed"), False, "disabled"),
    ],
    ids=["uninstalled", "upgrading", "upgraded", "uninstalling"],
)
async def test_an_org_enable_another_change_overtook_answers_what_won(
    plugins_app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
    state: tuple[bool, str] | None,
    running: bool,
    status: str,
) -> None:
    """An uninstall or an upgrade overtakes an enable's start too; the reply said
    disabled for each, also where the upgrade had started its version for the
    organization again."""
    monkeypatch.setattr(
        plugins_endpoint.plugin_loader, "is_active_for_org", lambda *_args: running
    )
    org_id = uuid4()
    plugin = _build_plugin()
    user = _fake_current_user(organization_id=org_id)
    session = _FakePluginsSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session

    async def _noop(*_args: object, **_kwargs: object) -> None:
        return None

    async def _overtaken_start(*_args: object, **_kwargs: object) -> bool:
        return False

    async def _state(*_args: object) -> tuple[bool, str] | None:
        return state

    async def _none_turned_off(*_args: object) -> set[object]:
        return set()

    monkeypatch.setattr(plugins_endpoint, "_set_org_plugin_enabled", _noop)
    monkeypatch.setattr(plugins_endpoint, "_start_plugin_for_org", _overtaken_start)
    monkeypatch.setattr(plugins_endpoint, "_plugin_row_now", _row_now(_state))
    monkeypatch.setattr(plugins_endpoint, "_get_disabled_org_ids", _none_turned_off)
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_lifecycle", _noop)

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.post("/plugins/demo-plugin/enable")

    assert response.status_code == 200
    assert response.json()["status"] == status
    assert response.json()["is_active"] is (status == "installed")


async def test_a_global_enable_a_disable_overtook_before_its_starts_answers_what_won(
    plugins_app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A disable committed after the enable released the plugin's lock, before its
    starts: each start read the stop counts after that disable, started the plugin, and
    the reply said active (High)."""
    org_id = uuid4()
    plugin = _build_plugin()
    user = _fake_current_user(organization_id=None, role="super_admin")
    session = _FakePluginsSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session
    loader = plugins_endpoint.plugin_loader
    started: list[object] = []

    async def _orgs_while_a_disable_lands(_session: object) -> list[object]:
        # The disable, on this worker: its stop is counted, with nothing running yet.
        await loader.stop_plugin_everywhere("demo-plugin", None)
        return [org_id]

    async def _none_turned_off(*_args: object) -> set[object]:
        return set()

    async def _start(
        plugin_id: str,
        organization_id: object,
        _db: object,
        *,
        marks: object = None,
        created: object = None,
        until: object = None,
    ) -> None:
        # As the loader does: counts not given are read now.
        if marks is None:
            marks = loader.stop_marks(plugin_id, organization_id)
        if loader.stop_marks(plugin_id, organization_id) != marks:
            raise plugins_endpoint.PluginStartSuperseded("stopped before it started")
        started.append(organization_id)

    async def _disabled(*_args: object) -> tuple[bool, str]:
        return (False, "disabled")

    async def _noop(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(loader, "get_loaded", lambda: {"demo-plugin": object()})
    monkeypatch.setattr(loader, "register_plugin_routes", lambda *_a, **_k: None)
    monkeypatch.setattr(loader, "start_for_org", _start)
    monkeypatch.setattr(plugins_endpoint, "_get_active_org_ids", _orgs_while_a_disable_lands)
    monkeypatch.setattr(plugins_endpoint, "_get_disabled_org_ids", _none_turned_off)
    monkeypatch.setattr(plugins_endpoint, "_plugin_row_now", _row_now(_disabled))
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_lifecycle", _noop)

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.post("/plugins/demo-plugin/enable")

    assert response.status_code == 200
    assert started == []
    assert response.json()["status"] == "disabled"
    assert response.json()["is_active"] is False


@pytest.mark.asyncio
async def test_install_plugin_from_url_is_disabled_by_policy_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user = _fake_current_user(organization_id=uuid4(), role="super_admin")
    request = SimpleNamespace(app=None, headers={})
    session = SimpleNamespace()

    monkeypatch.setattr(plugins_endpoint.settings, "PLUGIN_ENABLE_DIRECT_URL_INSTALLS", False)

    with pytest.raises(HTTPException) as exc_info:
        await plugins_endpoint.install_plugin_from_url(
            plugins_endpoint.PluginInstallFromUrl(url="https://plugins.example.com/demo.zip"),
            request,
            user,
            session,
        )

    assert exc_info.value.status_code == 403
    assert "disabled by policy" in str(exc_info.value.detail)


async def test_a_global_enable_a_disable_on_another_worker_overtook_answers_disabled(
    plugins_app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A disable committed on another worker counts no stop here: the enable's starts
    ran the plugin it had turned off, and the reply said active (High)."""
    plugin = _build_plugin()
    user = _fake_current_user(organization_id=None, role="super_admin")
    session = _FakePluginsSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session
    stopped: list[str] = []

    async def _started_everywhere(*_args: object, **_kwargs: object) -> bool:
        return True

    async def _disabled(*_args: object) -> tuple[bool, str]:
        return (False, "disabled")

    async def _stop_everywhere(plugin_id: str, _db: object = None) -> None:
        stopped.append(plugin_id)

    async def _noop(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(plugins_endpoint, "_start_plugin_everywhere", _started_everywhere)
    monkeypatch.setattr(plugins_endpoint, "_plugin_row_now", _row_now(_disabled))
    monkeypatch.setattr(
        plugins_endpoint.plugin_loader, "stop_plugin_everywhere", _stop_everywhere
    )
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_lifecycle", _noop)

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.post("/plugins/demo-plugin/enable")

    assert response.status_code == 200
    assert response.json()["status"] == "disabled"
    assert response.json()["is_active"] is False
    # Left to the reconciler: the enable's own stops raced newer changes.
    assert stopped == []


class _UpgradedSession(_FakePluginsSession):
    """The plugin row as an upgrade left it: a later version than the session's copy."""

    async def execute(self, query: object) -> _ScalarResult:
        columns = getattr(query, "column_descriptions", None) or []
        if len(columns) == 1 and columns[0].get("name") == "version":
            return _ScalarResult("9.9.9")
        return await super().execute(query)


async def test_an_enable_an_upgrade_overtook_answers_the_version_now_installed(
    plugins_app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The reply and its audit named the version read before the upgrade that overtook
    the enable and started its own version."""
    org_id = uuid4()
    plugin = _build_plugin()
    assert plugin.version != "9.9.9"
    user = _fake_current_user(organization_id=org_id)
    session = _UpgradedSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session
    audited: list[object] = []

    async def _noop(*_args: object, **_kwargs: object) -> None:
        return None

    async def _audit(*_args: object, **kwargs: object) -> None:
        audited.append(kwargs.get("version"))

    async def _started(*_args: object, **_kwargs: object) -> bool:
        return True

    async def _installed(*_args: object) -> tuple[bool, str]:
        return (True, "installed")

    async def _none_turned_off(*_args: object) -> set[object]:
        return set()

    monkeypatch.setattr(plugins_endpoint, "_set_org_plugin_enabled", _noop)
    monkeypatch.setattr(plugins_endpoint, "_start_plugin_for_org", _started)
    monkeypatch.setattr(plugins_endpoint, "_plugin_row_now", _row_now(_installed, "9.9.9"))
    monkeypatch.setattr(plugins_endpoint, "_get_disabled_org_ids", _none_turned_off)
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_lifecycle", _audit)

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.post("/plugins/demo-plugin/enable")

    assert response.status_code == 200
    assert response.json()["version"] == "9.9.9"
    assert response.json()["status"] == "installed"
    assert audited == ["9.9.9"]


@pytest.mark.parametrize("scope", ["global", "organization"])
async def test_an_enable_an_upgrade_overtook_stops_nothing(
    plugins_app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
    scope: str,
) -> None:
    """An enable that read the row as upgrading stopped the plugin everywhere: the
    version the upgrade had just started, or the working one while its archive was
    still being checked (High)."""
    org_id = uuid4()
    plugin = _build_plugin()
    if scope == "global":
        user = _fake_current_user(organization_id=None, role="super_admin")
    else:
        user = _fake_current_user(organization_id=org_id)
    session = _FakePluginsSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session
    stops: list[str] = []

    async def _noop(*_args: object, **_kwargs: object) -> None:
        return None

    async def _started(*_args: object, **_kwargs: object) -> bool:
        return True

    async def _upgrading(*_args: object) -> tuple[bool, str]:
        return (False, "upgrading")

    async def _none_turned_off(*_args: object) -> set[object]:
        return set()

    async def _stop(*_args: object, **_kwargs: object) -> bool:
        stops.append("stop")
        return True

    monkeypatch.setattr(plugins_endpoint, "_set_org_plugin_enabled", _noop)
    monkeypatch.setattr(plugins_endpoint, "_start_plugin_for_org", _started)
    monkeypatch.setattr(plugins_endpoint, "_start_plugin_everywhere", _started)
    monkeypatch.setattr(plugins_endpoint, "_plugin_row_now", _row_now(_upgrading))
    monkeypatch.setattr(plugins_endpoint, "_get_disabled_org_ids", _none_turned_off)
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_lifecycle", _noop)
    monkeypatch.setattr(plugins_endpoint.plugin_loader, "stop_for_org", _stop)
    monkeypatch.setattr(plugins_endpoint.plugin_loader, "stop_plugin_everywhere", _stop)

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.post("/plugins/demo-plugin/enable")

    assert response.status_code == 200
    assert response.json()["status"] == "upgrading"
    assert stops == []


@pytest.mark.parametrize("status_now", ["uninstalled", "disabled"])
async def test_an_enable_overtaken_by_a_turn_off_takes_back_what_it_started(
    plugins_app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
    status_now: str,
) -> None:
    """Answered as turned off, the runtime the enable had just started ran on, its
    routes callable, until the reconciler's pass reached this worker, or for good while
    another organization's stop held the plugin (High). Only what its own start
    made is taken back, and no stop is counted (a newer enable's start goes on)."""
    org_id = uuid4()
    plugin = _build_plugin()
    user = _fake_current_user(organization_id=org_id)
    session = _FakePluginsSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session
    made = object()
    detached: list[tuple[object, object]] = []
    finished: list[object] = []

    async def _noop(*_args: object, **_kwargs: object) -> None:
        return None

    async def _start(*_args: object, created: list[Any], **_kwargs: object) -> bool:
        created.append((org_id, made))
        return True

    async def _row(*_args: object) -> tuple[bool, str, str] | None:
        return None if status_now == "uninstalled" else (True, "installed", "1.0.0")

    async def _turned_off(*_args: object) -> set[object]:
        return {org_id} if status_now == "disabled" else set()

    def _detach(_plugin_id: str, organization_id: object, runtime: object) -> bool:
        detached.append((organization_id, runtime))
        return True

    async def _finish(_plugin_id: str, _org: object, runtime: object) -> None:
        finished.append(runtime)

    monkeypatch.setattr(plugins_endpoint, "_set_org_plugin_enabled", _noop)
    monkeypatch.setattr(plugins_endpoint, "_start_plugin_for_org", _start)
    monkeypatch.setattr(plugins_endpoint, "_plugin_row_now", _row)
    monkeypatch.setattr(plugins_endpoint, "_get_disabled_org_ids", _turned_off)
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_lifecycle", _noop)
    monkeypatch.setattr(plugins_endpoint.plugin_loader, "detach_if_current", _detach)
    monkeypatch.setattr(plugins_endpoint, "_finish_stop_apart", _finish)

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.post("/plugins/demo-plugin/enable")

    assert response.status_code == 200
    assert response.json()["status"] == status_now
    assert detached == [(org_id, made)]
    for _ in range(5):
        await asyncio.sleep(0)
    assert finished == [made]


def test_a_detach_takes_only_the_runtime_still_running_and_counts_no_stop() -> None:
    from app.plugins.loader import PluginLoader

    loader = PluginLoader()
    org_id = uuid4()
    mine, newer = SimpleNamespace(), SimpleNamespace()
    loader._active[("demo", org_id)] = newer  # type: ignore[assignment]
    marks = loader.stop_marks("demo", org_id)

    assert loader.detach_if_current("demo", org_id, mine) is False
    assert loader._active[("demo", org_id)] is newer
    assert loader.detach_if_current("demo", org_id, newer) is True
    assert ("demo", org_id) not in loader._active
    assert loader.stop_marks("demo", org_id) == marks


class _StoppingRuntime:
    """A running plugin whose on_stop records whether the plugin's lifecycle lock was
    held and which session it got, or raises."""

    def __init__(self, raises: bool = False) -> None:
        self.raises = raises
        self.seen: list[tuple[bool, object]] = []

    async def on_stop(self, _organization_id: object, db: object) -> None:
        held = plugins_endpoint.plugin_loader.lifecycle_lock("demo-plugin").locked()
        self.seen.append((held, db))
        if self.raises:
            raise RuntimeError("on_stop failed")


def _running(monkeypatch: pytest.MonkeyPatch, org_id: object, runtime: object) -> None:
    """``runtime`` as the loader's only running plugin, the stop counts fresh."""
    loader = plugins_endpoint.plugin_loader
    monkeypatch.setattr(loader, "_active", {("demo-plugin", org_id): runtime})
    monkeypatch.setattr(loader, "_stop_marks", {})
    monkeypatch.setattr(loader, "_plugin_stop_marks", {})


@pytest.mark.parametrize("scope", ["global", "organization"])
async def test_a_disable_runs_on_stop_after_the_lock_in_its_own_session(
    plugins_app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
    scope: str,
) -> None:
    """SORT F37: the disable ran each on_stop under the plugin's lifecycle lock, with
    the request's session: a hook that hung held every enable, disable, upgrade and
    reconcile pass of the plugin, and the request. It runs after the lock, in its own
    session; the runtime was taken out under the lock."""
    org_id = uuid4()
    plugin = _build_plugin()
    if scope == "global":
        user = _fake_current_user(organization_id=None, role="super_admin")
    else:
        user = _fake_current_user(organization_id=org_id)
    session = _FakePluginsSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session
    runtime = _StoppingRuntime()
    _running(monkeypatch, org_id, runtime)

    async def _noop(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(plugins_endpoint, "_set_org_plugin_enabled", _noop)
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_lifecycle", _noop)

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.post("/plugins/demo-plugin/disable")

    assert response.status_code == 200
    assert response.json()["status"] == "disabled"
    assert [held for held, _db in runtime.seen] == [False]
    assert runtime.seen[0][1] is not session
    assert not plugins_endpoint.plugin_loader.is_active_for_org("demo-plugin", org_id)


async def test_a_disable_whose_on_stop_raises_still_answers_disabled(
    plugins_app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The disable is committed and the runtime taken out before its on_stop runs: a
    hook that raised failed the request (500) while the plugin was off."""
    org_id = uuid4()
    plugin = _build_plugin()
    user = _fake_current_user(organization_id=org_id)
    session = _FakePluginsSession(plugin, user=user.user)
    plugins_app.dependency_overrides[get_current_active_user] = lambda: user
    plugins_app.dependency_overrides[get_session] = lambda: session
    runtime = _StoppingRuntime(raises=True)
    _running(monkeypatch, org_id, runtime)

    async def _noop(*_args: object, **_kwargs: object) -> None:
        return None

    monkeypatch.setattr(plugins_endpoint, "_set_org_plugin_enabled", _noop)
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_lifecycle", _noop)

    async with AsyncClient(
        transport=ASGITransport(app=plugins_app),
        base_url="http://testserver",
    ) as client:
        response = await client.post("/plugins/demo-plugin/disable")

    assert response.status_code == 200
    assert response.json()["status"] == "disabled"
    assert len(runtime.seen) == 1


async def test_an_on_stop_that_hangs_is_given_up(monkeypatch: pytest.MonkeyPatch) -> None:
    """Outside the lock still bounded: a hook that never returns ends the wait after
    STOP_HOOK_SECONDS, and the next one runs."""
    monkeypatch.setattr(plugins_endpoint, "STOP_HOOK_SECONDS", 0.05)
    stopped: list[str] = []

    class _Hangs:
        async def on_stop(self, _organization_id: object, _db: object) -> None:
            await asyncio.Event().wait()

    class _Ends:
        async def on_stop(self, _organization_id: object, _db: object) -> None:
            stopped.append("second")

    await asyncio.wait_for(
        plugins_endpoint._finish_stops("demo-plugin", [(uuid4(), _Hangs()), (uuid4(), _Ends())]),
        timeout=5,
    )

    assert stopped == ["second"]


def test_a_stop_everywhere_takes_out_only_this_plugins_runtimes_and_counts_it() -> None:
    from app.plugins.loader import PluginLoader

    loader = PluginLoader()
    a, b = uuid4(), uuid4()
    unbound: list[str] = []
    mine_a = SimpleNamespace(unbind_event_subscriptions=lambda: unbound.append("a"))
    mine_b = SimpleNamespace(unbind_event_subscriptions=lambda: unbound.append("b"))
    other = SimpleNamespace()
    loader._active = {("demo", a): mine_a, ("demo", b): mine_b, ("other", a): other}  # type: ignore[dict-item]

    detached = loader.detach_everywhere("demo")

    assert sorted(detached, key=lambda pair: str(pair[0])) == sorted(
        [(a, mine_a), (b, mine_b)], key=lambda pair: str(pair[0])
    )
    assert sorted(unbound) == ["a", "b"]
    assert list(loader._active) == [("other", a)]
    assert loader.stop_marks("demo", a) == (1, 1)
    assert loader.stop_marks("other", a) == (0, 0)
