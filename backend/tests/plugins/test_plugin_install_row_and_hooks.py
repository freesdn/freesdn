# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What an install, an upgrade and a failed upgrade leave behind (E403, E404, E422, E424,
E983, E984), an uninstall whose hook or commit fails (E902), a hook that hides its database
error (E1005), a stop that fails or hangs (E903, E986), a start that fails (E901), the way
out of a failed recovery (E904), an enable of a plugin whose files are refused (E951), the
time an update has (E982, E1021, E1026), one that ended with its process (E987, E1025), one
installed again on another worker (E933), a caller who may not (E1040), a WebSocket route
(E1282), a route without a guard (E1592), and the routes of a router inside (E1593).

The real loader, archives and files in a temporary folder, and PostgreSQL.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import fcntl
import json
import os
import stat
import time
import zipfile
from datetime import timedelta
from io import BytesIO
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import FastAPI, HTTPException, UploadFile
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app import main
from app.api.v1.endpoints import marketplace
from app.api.v1.endpoints import plugins as endpoints
from app.core.dependencies import CurrentUser, get_current_user_optional
from app.db import get_session
from app.db.session import async_session_factory, create_test_engine
from app.models.core import Organization, Site, User
from app.models.devices import Device
from app.models.marketplace import MarketplacePlugin
from app.models.plugins import InstalledPlugin
from app.models.security_audit import AuditLogRecord
from app.modules.ai.tools import TOOL_REGISTRY
from app.plugins import loader as loader_module
from app.plugins import reconcile
from app.plugins import sdk as sdk_module
from app.plugins.bridges import ai_bridge
from app.plugins.loader import PluginLoader, PluginLoadError
from app.plugins.reconcile import reconcile_plugins
from app.plugins.schema import PluginManifest
from app.plugins.sdk import AlertSDK, DeviceSDK

PLUGIN = "install-probe"
TOOL = f"plugin_{PLUGIN}_ask"

CODE = """
from sqlalchemy import text

from app.plugins.sdk import FreeSDNPlugin


class InstallProbe(FreeSDNPlugin):
    async def on_install(self, db):
        await db.execute(text("INSERT INTO install_calls VALUES ('{version}')"))
        {hook}

    async def on_start(self, organization_id, db=None):
        await super().on_start(organization_id, db)

        async def ask(**_kwargs):
            return {{"version": "{version}"}}

        self.register_ai_tool("ask", "d", {{}}, ask, permission="device:read")

{after}
"""


def _archive(version: str, *, hook: str = "pass", after: str = "", **manifest: Any) -> bytes:
    described = {
        "id": PLUGIN,
        "name": PLUGIN,
        "version": version,
        "class_name": "InstallProbe",
        **manifest,
    }
    out = BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("plugin.yaml", json.dumps(described))
        zf.writestr("plugin.py", CODE.format(version=version, hook=hook, after=after))
    return out.getvalue()


@pytest_asyncio.fixture
async def world(db_session, tmp_path, monkeypatch: pytest.MonkeyPatch):
    loader = PluginLoader()
    monkeypatch.setattr(loader_module, "PLUGIN_DIR", tmp_path / "plugins")
    monkeypatch.setattr(loader_module, "plugin_loader", loader)
    monkeypatch.setattr(endpoints, "plugin_loader", loader)
    org = Organization(name="plugins", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    person = User(
        email=f"{uuid4().hex[:8]}@example.com",
        username=uuid4().hex,
        organization_id=org.id,
        role="super_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add(person)
    await db_session.commit()
    await db_session.execute(text("CREATE TEMP TABLE install_calls (v text)"))
    await db_session.commit()
    try:
        yield SimpleNamespace(db=db_session, loader=loader, org=org, person=person)
    finally:
        ai_bridge.unregister_plugin_tools(PLUGIN)
        for key in [k for k in loader.get_active() if k[0] == PLUGIN]:
            loader.detach_for_org(*key)


def _folders() -> list[str]:
    """What the plugin folder has, but for the lock file, which stays."""
    names = sorted(entry.name for entry in loader_module.PLUGIN_DIR.iterdir())
    return [name for name in names if name != getattr(loader_module, "LOCK_FILE", None)]


async def _installed_calls(w) -> list[str]:
    return list((await w.db.execute(text("SELECT v FROM install_calls"))).scalars())


async def _row(w) -> InstalledPlugin:
    return (
        await w.db.execute(
            select(InstalledPlugin)
            .where(InstalledPlugin.plugin_id == PLUGIN)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


# ── E404 ─────────────────────────────────────────────────────────────────────


async def test_a_database_error_in_on_install_does_not_stop_the_install(world) -> None:
    """E404: the error was logged and the install went on, on a transaction the error
    had ended: 500, at every attempt."""
    w = world
    hook = 'await db.execute(text("SELECT * FROM no_such_table"))'
    await w.loader.install_plugin(_archive("1.0.0", hook=hook), w.db, w.person.id)
    row = await _row(w)
    assert (row.status, row.version) == ("installed", "1.0.0")
    # What the hook wrote before it failed is taken back with it.
    assert await _installed_calls(w) == []


async def test_on_install_runs_on_a_first_install_only(world) -> None:
    """E404: it ran at every upgrade too, and seeded its rows again."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, w.person.id)
    assert await _installed_calls(w) == ["1.0.0"]
    # After an uninstall, whose hook may have dropped what it made, it is one again.
    await w.loader.uninstall_plugin(PLUGIN, w.db)
    await w.loader.install_plugin(_archive("1.2.0"), w.db, w.person.id)
    assert await _installed_calls(w) == ["1.0.0", "1.2.0"]


# ── E1282 ────────────────────────────────────────────────────────────────────

LIVE = """
    def get_router(self):
        from fastapi import APIRouter, WebSocket

        router, inner = APIRouter(), APIRouter()

        @router.get("/state")
        async def state() -> dict:
            return {}

        async def live(websocket: WebSocket) -> None:
            await websocket.accept()
            await websocket.close()

        %s
        return router
"""
SOCKETS = {
    "FastAPI's": 'router.add_api_websocket_route("/live", live)',
    "Starlette's": 'router.add_websocket_route("/live", live)',
    "in a router inside": (
        'inner.add_api_websocket_route("/live", live); router.include_router(inner)'
    ),
}


@pytest.mark.parametrize("socket", SOCKETS.values(), ids=SOCKETS)
async def test_a_plugin_with_a_websocket_route_is_not_installed(world, socket) -> None:
    """E1282: it was installed without a word, and each call of the route broke off with an
    error in the server log."""
    w, person = world, world.person.id
    with pytest.raises(PluginLoadError, match=r"has a WebSocket route \(/live\)"):
        await w.loader.install_plugin(_archive("1.0.0", after=LIVE % socket), w.db, person)
    assert _folders() == []
    assert (await w.db.scalar(select(func.count()).select_from(InstalledPlugin))) == 0

    await w.loader.install_plugin(_archive("1.0.0", after=LIVE % "pass"), w.db, person)
    with pytest.raises(PluginLoadError, match=r"has a WebSocket route \(/live\)"):
        await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0", after=LIVE % socket), w.db, person)
    row = await _row(w)
    assert (row.status, row.version) == ("installed", "1.0.0")


@pytest.mark.parametrize("socket", SOCKETS.values(), ids=SOCKETS)
async def test_a_websocket_route_from_before_is_left_out(world, socket, caplog) -> None:
    """E1282: a plugin that is installed already keeps its HTTP routes. Starlette's own kind
    of WebSocket route has no guard, and answered without a login."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    code = CODE.format(version="1.0.0", hook="pass", after=LIVE % socket)
    (loader_module.PLUGIN_DIR / PLUGIN / "plugin.py").write_text(code)
    app = FastAPI()
    after_a_restart = PluginLoader()

    await after_a_restart.load_all_plugins(w.db)
    after_a_restart.register_plugin_routes(app, PLUGIN)

    client = TestClient(app)
    with pytest.raises(WebSocketDisconnect), client.websocket_connect(f"/api/v1/{PLUGIN}/live"):
        pass
    [said] = [r.getMessage() for r in caplog.records if "WebSocket route" in r.getMessage()]
    assert PLUGIN in said and "/live" in said
    app.dependency_overrides[get_session] = lambda: w.db
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as http:
        assert (await http.get(f"/api/v1/{PLUGIN}/state")).status_code == 401


# ── E1592 ────────────────────────────────────────────────────────────────────

OPEN = """
    def get_router(self):
        from fastapi import APIRouter, FastAPI
        from starlette.responses import PlainTextResponse
        from starlette.routing import Route

        router, inner, sub = APIRouter(), APIRouter(), FastAPI()
        inside = PlainTextResponse("inside")

        @router.get("/state")
        async def state() -> dict:
            return {}

        async def answer(request=None):
            return inside

        sub.get("/")(state)
        %s
        return router
"""
#: How a route is made, its name in the refusal, and an address that it answers.
UNGUARDED = {
    "add_route": ('router.add_route("/open", answer)', "/open", "/open"),
    "a Route": ('router.routes.append(Route("/open", answer))', "/open", "/open"),
    "a mounted answer": ('router.mount("/open", inside)', "/open", "/open/x"),
    "a mounted app": ('router.mount("/open", sub)', "/open", "/open/"),
    "a Host": ('router.host("t", inside)', "t", "/open"),
    "in a router included twice": (
        'inner.add_route("/open", answer); router.include_router(inner, prefix="/a"); '
        'router.include_router(inner, prefix="/b")',
        "/open",
        "/b/open",
    ),
}


@pytest.mark.parametrize(("route", "named", "_"), UNGUARDED.values(), ids=UNGUARDED)
async def test_a_plugin_with_a_route_without_a_guard_is_not_installed(
    world, route, named, _
) -> None:
    """E1592: only FastAPI's own routes take the guard that asks for the login."""
    w, person = world, world.person.id
    refused = rf"not one of FastAPI's own \({named}\), and nothing would ask for a login"
    with pytest.raises(PluginLoadError, match=refused):
        await w.loader.install_plugin(_archive("1.0.0", after=OPEN % route), w.db, person)
    assert _folders() == []
    assert (await w.db.scalar(select(func.count()).select_from(InstalledPlugin))) == 0

    await w.loader.install_plugin(_archive("1.0.0", after=OPEN % "pass"), w.db, person)
    with pytest.raises(PluginLoadError, match=refused):
        await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0", after=OPEN % route), w.db, person)
    row = await _row(w)
    assert (row.status, row.version) == ("installed", "1.0.0")


async def test_a_refusal_names_every_route_at_once(world) -> None:
    code = LIVE % (
        'router.add_websocket_route("/live", live); router.add_route("/a", state); '
        'router.mount("/b", state)'
    )
    with pytest.raises(PluginLoadError, match=r"WebSocket route \(/live\).* own \(/a, /b\)"):
        await world.loader.install_plugin(_archive("1.0.0", after=code), world.db, world.person.id)


@pytest.mark.parametrize(("route", "named", "address"), UNGUARDED.values(), ids=UNGUARDED)
async def test_a_route_without_a_guard_from_before_is_left_out(
    world, route, named, address, caplog
) -> None:
    """E1592: it answered everybody, without a login. The plugin keeps its other routes."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    code = CODE.format(version="1.0.0", hook="pass", after=OPEN % route)
    (loader_module.PLUGIN_DIR / PLUGIN / "plugin.py").write_text(code)
    app = FastAPI()
    app.dependency_overrides[get_session] = lambda: w.db
    after_a_restart = PluginLoader()

    await after_a_restart.load_all_plugins(w.db)
    after_a_restart.register_plugin_routes(app, PLUGIN)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as http:
        reply = await http.get(f"/api/v1/{PLUGIN}{address}")
        assert (reply.status_code, "inside" in reply.text) == (404, False)
        assert (await http.get(f"/api/v1/{PLUGIN}/state")).status_code == 401
    [said] = [r.getMessage() for r in caplog.records if "is left out" in r.getMessage()]
    assert f"Plugin {PLUGIN}: its route {named} is left out" in said


# ── E1593 ────────────────────────────────────────────────────────────────────

INSIDE = """
    def get_router(self):
        import asyncio

        from fastapi import APIRouter

        router, inner, innermost = APIRouter(), APIRouter(), APIRouter()

        @innermost.get("/breaks")
        async def breaks() -> dict:
            raise RuntimeError("always")

        @innermost.get("/hangs")
        async def hangs() -> dict:
            await asyncio.sleep(5)
            return {}

        @inner.get("/devices")
        async def devices() -> int:
            return len(await self.ctx.devices.list())

        inner.include_router(innermost, prefix="/deep")
        router.include_router(inner, prefix="/in")
        return router
"""


async def test_a_route_of_a_router_inside_counts_as_any_other(world, healthy, monkeypatch) -> None:
    """E1593: its failures and its time were nobody's: a plugin that broke at every request was
    never paused, and one that hung held the request for good."""
    w = world
    archive = _archive("1.0.0", after=INSIDE, permissions=DECLARED)
    async with await _served(w, archive, lambda: _person(w, "device:read")) as client:
        assert (await client.get("/in/devices")).json() == 0
        monkeypatch.setattr(healthy, "DEFAULT_TIMEOUT_SECONDS", 0.05)
        assert (await client.get("/in/deep/hangs")).status_code == 500
        routes = healthy.health(PLUGIN).snapshot()["operations"]["route"]
        assert (routes["calls"], routes["timeouts"]) == (2, 1)

        codes = [(await client.get("/in/deep/breaks")).status_code for _ in range(8)]
    assert (codes[0], codes[-1]) == (500, 503)
    assert healthy.health(PLUGIN).snapshot()["state"] == "quarantined"


async def test_a_router_inside_says_no_to_a_caller_who_may_not(world, healthy) -> None:
    """E1593: the SDK's refusal was a 500 there. The login was asked for all the time."""
    w, who = world, []
    archive = _archive("1.0.0", after=INSIDE, permissions=DECLARED)
    async with await _served(w, archive, lambda: who[0]) as client:
        who[:] = [None]
        assert (await client.get("/in/devices")).status_code == 401
        who[:] = [_person(w)]
        assert (await client.get("/in/devices")).status_code == 403


# ── E422 ─────────────────────────────────────────────────────────────────────


async def test_an_install_over_an_uninstalled_plugin_shows_what_it_is_now(world) -> None:
    """E422: the row kept the marketplace as its source, and the first plugin's name and
    author, for whatever was installed over it."""
    w = world
    await w.loader.install_plugin(
        _archive("1.0.0", name="Official", author="FreeSDN", license="Apache-2.0"),
        w.db,
        None,
        f"marketplace:{PLUGIN}",
    )
    await w.loader.uninstall_plugin(PLUGIN, w.db)
    await w.loader.install_plugin(
        _archive("9.0.0", name="Mine", author="Somebody", description="other"), w.db, w.person.id
    )
    row = await _row(w)
    assert (row.name, row.author, row.license, row.description) == (
        "Mine",
        "Somebody",
        "MIT",
        "other",
    )
    assert row.installed_from is None
    assert row.installed_by == w.person.id


# ── E424 ─────────────────────────────────────────────────────────────────────


async def test_an_upgrade_leaves_a_disabled_plugin_off(world) -> None:
    """E424: the upgrade turned it on for everyone."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    row = await _row(w)
    row.status, row.is_active = "disabled", False
    await w.db.commit()
    record = await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, w.person.id)
    assert (record.version, record.status, record.is_active) == ("1.1.0", "disabled", False)
    await endpoints._start_unless_disabled(PLUGIN, w.db, None, record, replace_routes=True)
    assert [k for k in w.loader.get_active() if k[0] == PLUGIN] == []


async def test_an_install_over_a_disabled_plugin_leaves_it_off(world) -> None:
    """A ZIP over one whose files are gone, as an upgrade (E424)."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    row = await _row(w)
    row.status, row.is_active = "disabled", False
    await w.db.commit()
    record = await w.loader.install_plugin(_archive("1.1.0"), w.db, w.person.id)
    assert (record.version, record.status, record.is_active) == ("1.1.0", "disabled", False)


async def _from_the_marketplace(
    w,
    monkeypatch,
    version: str,
    route: str = "install_from_marketplace",
    after: str = "",
    user: Any = None,
    offer: Any = None,
) -> dict[str, Any]:
    async def _yes(*_args: Any) -> None:
        return None

    async def _offer(*_args: Any) -> Any:
        return offer or SimpleNamespace(
            plugin_id=PLUGIN, latest_version=version, checksum_sha256="0", download_count=0
        )

    async def _bytes(_plugin: Any) -> bytes:
        return _archive(version, after=after)

    monkeypatch.setattr(marketplace, "is_unscoped_superuser", lambda _user: True)
    monkeypatch.setattr(marketplace, "capture_plugin_mutation_authority", lambda *_a: _yes)
    monkeypatch.setattr(marketplace, "_marketplace_mutation_check", lambda *_a: _yes)
    monkeypatch.setattr(marketplace, "_require_current_catalog", _yes)
    monkeypatch.setattr(marketplace, "_resolve_published", _offer)
    monkeypatch.setattr(marketplace, "_download_and_verify", _bytes)
    user = user or SimpleNamespace(id=w.person.id, organization_id=w.org.id)
    return await getattr(marketplace, route)(PLUGIN, SimpleNamespace(app=None), user, w.db)


def _runs_for(w) -> list[Any]:
    return [org for plugin, org in w.loader.get_active() if plugin == PLUGIN]


async def test_a_marketplace_install_runs_the_plugin(world, monkeypatch) -> None:
    """It wrote the files and the row and stopped there: nothing ran until a restart."""
    w = world
    answer = await _from_the_marketplace(w, monkeypatch, "1.0.0")
    assert (answer["status"], answer["version"]) == ("installed", "1.0.0")
    assert w.org.id in _runs_for(w)


async def test_a_marketplace_install_whose_start_fails_is_no_success(world, monkeypatch) -> None:
    async def _fails(*_args: Any, **_kwargs: Any) -> bool:
        raise RuntimeError("on_start")

    monkeypatch.setattr(endpoints, "_start_plugin_everywhere", _fails)
    with pytest.raises(HTTPException) as failed:
        await _from_the_marketplace(world, monkeypatch, "1.0.0")
    assert failed.value.status_code == 500


async def test_a_marketplace_install_over_a_disabled_plugin_leaves_it_off(
    world, monkeypatch
) -> None:
    """Its files were gone. The row stayed disabled, and the plugin ran for everyone while
    the reply said installed."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    row = await _row(w)
    row.status, row.is_active = "disabled", False
    await w.db.commit()
    answer = await _from_the_marketplace(w, monkeypatch, "1.1.0")
    assert (answer["status"], answer["version"]) == ("disabled", "1.1.0")
    assert _runs_for(w) == []
    assert (await _row(w)).status == "disabled"


async def test_an_upgrade_of_an_uninstalled_plugin_is_refused(world) -> None:
    """Its row was enough for one: it read "installed" again, and its on_install, which
    makes again what its on_uninstall dropped, did not run."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    await w.loader.uninstall_plugin(PLUGIN, w.db)
    with pytest.raises(PluginLoadError, match="Install it again first"):
        await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, w.person.id)
    row = await _row(w)
    assert (row.version, row.status) == ("1.0.0", "uninstalled")
    await w.loader.install_plugin(_archive("1.1.0"), w.db, w.person.id)
    assert (await _row(w)).status == "installed"


@pytest.mark.parametrize("action", ["enable_plugin", "disable_plugin"])
async def test_an_uninstalled_plugin_is_not_found(world, monkeypatch, action) -> None:
    """E424: enabled, it read "installed" with no files: it did not start, and the next
    install of it was refused as already installed."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    await w.loader.uninstall_plugin(PLUGIN, w.db)

    async def _allowed() -> None:
        return None

    monkeypatch.setattr(endpoints, "capture_plugin_mutation_authority", lambda *_a: _allowed)
    monkeypatch.setattr(endpoints, "_is_global_scope", lambda _user: True)
    user = SimpleNamespace(id=w.person.id, organization_id=w.org.id)
    with pytest.raises(HTTPException) as exc:
        await getattr(endpoints, action)(PLUGIN, SimpleNamespace(app=None), user, w.db)
    assert exc.value.status_code == 404
    assert (await _row(w)).status == "uninstalled"


# ── E403 ─────────────────────────────────────────────────────────────────────


async def test_a_failed_upgrade_brings_the_ai_tools_back(world) -> None:
    """E403: the old version ran again, but what its on_start had registered stayed
    hidden: no AI tools, triggers or actions until a restart."""
    w = world
    org, person = w.org.id, w.person.id  # the failed upgrade's rollback expires the rows
    await w.loader.install_plugin(_archive("1.0.0"), w.db, person)
    await w.loader.start_for_org(PLUGIN, org, w.db)
    assert TOOL in TOOL_REGISTRY

    broken = _archive("2.0.0", after='raise RuntimeError("broken build")')
    with pytest.raises(Exception, match="broken build"):
        await w.loader.upgrade_plugin(PLUGIN, broken, w.db, person)

    assert w.loader.is_active_for_org(PLUGIN, org)
    assert (await _row(w)).version == "1.0.0"
    assert TOOL in TOOL_REGISTRY
    assert await ai_bridge_answer() == {"version": "1.0.0"}


async def ai_bridge_answer() -> Any:
    return await TOOL_REGISTRY[TOOL].handler(user=None, db=None)


# ── E902 ─────────────────────────────────────────────────────────────────────

#: Methods of the plugin's class, added after its on_start.
BAD_SQL = 'await db.execute(text("SELECT * FROM no_such_table"))'


def _method(name: str, *body: str) -> str:
    args = {
        "on_install": "self, db",
        "on_upgrade": "self, from_version, db",
        "on_uninstall": "self, db",
    }.get(name, "self, organization_id, db=None")
    return "\n".join([f"    async def {name}({args}):", *(f"        {line}" for line in body)])


async def test_a_database_error_in_on_uninstall_does_not_undo_the_uninstall(world) -> None:
    """E902: it ended the uninstall's transaction. The files were deleted, the commit
    failed, and the plugin stayed listed as installed without files."""
    w = world
    hook = _method("on_uninstall", BAD_SQL)
    await w.loader.install_plugin(_archive("1.0.0", after=hook), w.db, w.person.id)
    folder = loader_module.PLUGIN_DIR / PLUGIN
    assert (folder / "plugin.yaml").is_file()

    await w.loader.uninstall_plugin(PLUGIN, w.db)

    row = await _row(w)
    assert (row.status, row.is_active) == ("uninstalled", False)
    assert _folders() == []


async def test_what_on_uninstall_writes_and_commits_goes_with_the_uninstall(world) -> None:
    """The hook still gets a session it can write with and call commit on (E902)."""
    w = world
    write = "await db.execute(text(\"INSERT INTO install_calls VALUES ('gone')\"))"
    hook = _method("on_uninstall", write, "await db.commit()")
    await w.loader.install_plugin(_archive("1.0.0", after=hook), w.db, w.person.id)
    await w.loader.uninstall_plugin(PLUGIN, w.db)
    assert await _installed_calls(w) == ["1.0.0", "gone"]


async def test_an_uninstall_that_cannot_be_recorded_keeps_the_files(world, monkeypatch) -> None:
    """E902: the files went before the commit, so one that failed left the row installed
    and nothing on disk."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)

    async def _lost() -> None:
        raise ConnectionError("the database went away")

    with monkeypatch.context() as patched:
        patched.setattr(w.db, "commit", _lost)
        with pytest.raises(ConnectionError):
            await w.loader.uninstall_plugin(PLUGIN, w.db)
    await w.db.rollback()

    assert (await _row(w)).status == "installed"
    assert _folders() == [PLUGIN]
    assert (loader_module.PLUGIN_DIR / PLUGIN / "plugin.py").is_file()


async def test_an_on_uninstall_cut_off_in_a_query_does_not_stop_the_uninstall(
    world, monkeypatch
) -> None:
    """E902: cut off at its time limit inside a query, it took the connection with it, and
    the savepoint: 500, at every attempt. A connection of its own here, not the test's,
    since it is lost."""
    w = world
    monkeypatch.setattr(loader_module.supervisor, "DEFAULT_TIMEOUT_SECONDS", 0.5)
    hangs = _method("on_uninstall", 'await db.execute(text("SELECT pg_sleep(5)"))')
    engine = create_test_engine()
    mine = InstalledPlugin.plugin_id == PLUGIN
    try:
        async with AsyncSession(engine, expire_on_commit=False, autoflush=False) as db:
            await w.loader.install_plugin(_archive("1.0.0", after=hangs), db, None)
            await w.loader.uninstall_plugin(PLUGIN, db)
        async with AsyncSession(engine) as db:
            row = (await db.execute(select(InstalledPlugin).where(mine))).scalar_one()
            assert (row.status, row.is_active) == ("uninstalled", False)
        assert _folders() == []
    finally:
        async with AsyncSession(engine) as db:
            await db.execute(delete(InstalledPlugin).where(mine))
            await db.commit()
        await engine.dispose()


async def test_an_uninstall_whose_hook_was_cut_off_is_recorded(world, monkeypatch) -> None:
    """The rollback after it expires the caller's row, which the audit row needs."""
    w = world
    monkeypatch.setattr(loader_module.supervisor, "DEFAULT_TIMEOUT_SECONDS", 0.2)
    monkeypatch.setattr(endpoints, "_require_plugin_platform_admin", lambda _user: None)
    _may_change_plugins(monkeypatch, everywhere=True)
    write = "await db.execute(text(\"INSERT INTO install_calls VALUES ('gone')\"))"
    hook = _method("on_uninstall", write, "import asyncio", "await asyncio.sleep(4)")
    await w.loader.install_plugin(_archive("1.0.0", after=hook), w.db, w.person.id)
    user = CurrentUser(w.person, permissions=[])
    await endpoints.uninstall_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
    await w.db.commit()  # as the request's session does at its end
    assert await _audited(w) == [("uninstall", "1.0.0")]
    assert (await _row(w)).status == "uninstalled"
    assert await _installed_calls(w) == ["1.0.0"]


WRITES = "await db.execute(text(\"INSERT INTO install_calls VALUES ('gone')\"))"
IS_CUT_OFF = (WRITES, "import asyncio", "await asyncio.sleep(4)")
CATCHES_ITS_CANCEL = (
    WRITES,
    "import asyncio",
    "try:",
    "    await asyncio.sleep(4)",
    "except asyncio.CancelledError:",
    "    pass",
)


@pytest.mark.parametrize("hook", ["on_install", "on_upgrade"])
async def test_a_hook_cut_off_in_a_query_leaves_a_plugin_that_works(
    world, monkeypatch, hook
) -> None:
    """E902, for the two other hooks: an on_install cut off in a query failed the install,
    at every attempt. After an on_upgrade the new version ran as if it had been upgraded:
    now the update is undone. A connection of its own here too."""
    w = world
    monkeypatch.setattr(loader_module.supervisor, "DEFAULT_TIMEOUT_SECONDS", 0.5)
    hangs = _method(hook, 'await db.execute(text("SELECT pg_sleep(5)"))')
    engine = create_test_engine()
    mine = InstalledPlugin.plugin_id == PLUGIN
    try:
        async with AsyncSession(engine, expire_on_commit=False, autoflush=False) as db:
            if hook == "on_upgrade":
                await w.loader.install_plugin(_archive("1.0.0"), db, None)
                with pytest.raises(PluginLoadError, match="so the update was undone"):
                    await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0", after=hangs), db, None)
            else:
                await w.loader.install_plugin(_archive("1.0.0", after=hangs), db, None)
        async with AsyncSession(engine) as db:
            row = (await db.execute(select(InstalledPlugin).where(mine))).scalar_one()
            assert (row.status, row.is_active, row.version) == ("installed", True, "1.0.0")
        manifest = json.loads((loader_module.PLUGIN_DIR / PLUGIN / "plugin.yaml").read_text())
        assert manifest["version"] == "1.0.0"
    finally:
        async with AsyncSession(engine) as db:
            await db.execute(delete(InstalledPlugin).where(mine))
            await db.commit()
        await engine.dispose()


@pytest.mark.parametrize("cut_off", [True, False])
@pytest.mark.parametrize("change", ["install", "upgrade"])
async def test_the_authority_is_checked_again_after_a_hook(
    world, monkeypatch, change, cut_off
) -> None:
    """A hook may run for 30 s, and the rollback after one that was cut off gives up what the
    first check had locked. An update whose step was cut off is undone in any case."""
    w = world
    person = w.person.id  # the rollback expires the rows
    checks: list[int] = []

    async def _check() -> None:
        checks.append(len(checks))
        # An update asks once more before it writes "upgrading".
        if len(checks) == (2 if change == "install" else 3):
            raise HTTPException(status_code=401, detail="revoked meanwhile")

    if change == "upgrade":
        await w.loader.install_plugin(_archive("1.0.0"), w.db, person)
    monkeypatch.setattr(loader_module.supervisor, "DEFAULT_TIMEOUT_SECONDS", 0.2)
    after = _method(f"on_{change}", *(IS_CUT_OFF if cut_off else IS_CUT_OFF[:1]))
    undone = change == "upgrade" and cut_off
    with pytest.raises(PluginLoadError if undone else HTTPException) as refused:
        if change == "install":
            archive = _archive("1.0.0", after=after)
            await w.loader.install_plugin(archive, w.db, person, before_mutation=_check)
        else:
            archive = _archive("1.1.0", after=after)
            await w.loader.upgrade_plugin(PLUGIN, archive, w.db, person, before_mutation=_check)
    assert ("undone" if undone else "revoked meanwhile") in str(refused.value)
    await w.db.rollback()
    rows = (await w.db.execute(select(InstalledPlugin.version, InstalledPlugin.status))).all()
    before = [("1.0.0", "installed")] if change == "upgrade" else []
    assert [tuple(row) for row in rows] == before
    assert await _installed_calls(w) == (["1.0.0"] if change == "upgrade" else [])
    assert _folders() == ([PLUGIN] if before else [])


async def _uploaded(w, monkeypatch, version: str, after: str, user: Any) -> Any:
    monkeypatch.setattr(endpoints, "_require_plugin_platform_admin", lambda _user: None)
    monkeypatch.setattr(endpoints, "_refuse_uploads_when_off", lambda: None)
    _may_change_plugins(monkeypatch, everywhere=True)
    file = UploadFile(BytesIO(_archive(version, after=after)))
    request = SimpleNamespace(app=None)
    return await endpoints.upgrade_plugin(PLUGIN, request, user, w.db, file=file)


NOTES_FROM = (
    "await db.execute(text('INSERT INTO install_calls VALUES (:v)'), {'v': 'from ' + from_version})"
)


RAISES = (WRITES, "raise RuntimeError('no column sla_minutes')")
ITS_OWN_TIMEOUT = (WRITES, "raise TimeoutError('the licence server did not answer')")
#: Its savepoint can no longer be released: what it wrote is lost all the same.
HIDES_AN_ERROR = (WRITES, "try:", f"    {BAD_SQL}", "except Exception:", "    pass")


@pytest.mark.parametrize("hook", ["on_install", "on_uninstall"])
async def test_a_hook_that_hides_its_database_error_does_not_stop_the_change(world, hook) -> None:
    """E1005: a hook that caught its own database error left the transaction aborted, and the
    install, or the uninstall, ended in a 500 at every attempt."""
    w = world
    after = _method(hook, *HIDES_AN_ERROR)
    await w.loader.install_plugin(_archive("1.0.0", after=after), w.db, w.person.id)
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == ("installed", True, "1.0.0")
    if hook == "on_uninstall":
        await w.loader.uninstall_plugin(PLUGIN, w.db)
        row = await _row(w)
        assert (row.status, row.is_active) == ("uninstalled", False)
        assert _folders() == []
    # What the hook wrote before the error is taken back with it.
    assert await _installed_calls(w) == ([] if hook == "on_install" else ["1.0.0"])


@pytest.mark.parametrize(
    ("step", "why"),
    [
        (IS_CUT_OFF, "did not finish within 0.2 s"),
        (RAISES, "failed (the server log gives the reason)"),
        (HIDES_AN_ERROR, "failed (the server log gives the reason)"),
        (CATCHES_ITS_CANCEL, "did not finish within 0.2 s"),
        (ITS_OWN_TIMEOUT, "failed (the server log gives the reason)"),
    ],
    ids=["cut off", "raises", "hides an error", "catches its cancel", "its own timeout"],
)
@pytest.mark.parametrize(
    ("route", "before"),
    [("marketplace", "installed"), ("upload", "installed"), ("upload", "disabled")],
)
async def test_an_update_whose_step_was_not_done_is_undone(
    world, monkeypatch, caplog, route, before, step, why
) -> None:
    """E902, and E983 for a step that raised: the reply said upgraded, and the new version ran
    without the step it needs. The version before is back as it was, and the next update does
    the step from that one. A step that hid its database error was undone, but with a 500.
    One that caught its cancellation and returned counted as done, with half its work.
    E1026: a TimeoutError of its own read as "did not finish"."""
    w = world
    org = w.org.id  # the rollback after the hook expires the rows
    user = CurrentUser(w.person, permissions=[])
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    if before == "installed":
        await w.loader.start_for_org(PLUGIN, org, w.db)
    else:
        row = await _row(w)
        row.status, row.is_active = "disabled", False
        await w.db.commit()

    async def _update(patched: Any, step: str, user: Any) -> Any:
        if route == "upload":
            return await _uploaded(w, patched, "1.1.0", step, user)
        return await _from_the_marketplace(
            w, patched, "1.1.0", route="upgrade_from_marketplace", after=step
        )

    with monkeypatch.context() as patched:
        patched.setattr(loader_module.supervisor, "DEFAULT_TIMEOUT_SECONDS", 0.2)
        with pytest.raises(HTTPException) as failed:
            await _update(patched, _method("on_upgrade", *step), user)
    assert failed.value.status_code == 400
    assert f"{why}, so the update was undone" in failed.value.detail
    # What the plugin raised is for the log only.
    assert "sla_minutes" not in failed.value.detail
    assert ("no column sla_minutes" in caplog.text) is (step is RAISES)
    now = "runs again" if before == "installed" else "is back as it was"
    assert f"Version 1.0.0 {now}." in failed.value.detail
    assert await _audited(w) == []
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == (before, before == "installed", "1.0.0")
    assert _runs_for(w) == ([org] if before == "installed" else [])
    assert await _installed_calls(w) == ["1.0.0"]

    await w.db.refresh(w.person)
    await w.db.refresh(w.org)
    await _update(monkeypatch, _method("on_upgrade", NOTES_FROM), user)
    row = await _row(w)
    assert (row.status, row.version) == (before, "1.1.0")
    assert await _installed_calls(w) == ["1.0.0", "from 1.0.0"]


async def test_what_an_on_install_cut_off_wrote_is_not_kept(world, monkeypatch) -> None:
    """One that caught its cancellation and returned counted as done: what it had written of
    its half was kept. It is taken back, as after one that did not catch it."""
    w = world
    monkeypatch.setattr(loader_module.supervisor, "DEFAULT_TIMEOUT_SECONDS", 0.2)
    hook = "\n        ".join(CATCHES_ITS_CANCEL)
    await w.loader.install_plugin(_archive("1.0.0", hook=hook), w.db, w.person.id)
    assert (await _row(w)).status == "installed"
    assert await _installed_calls(w) == []


async def test_an_on_install_that_times_out_by_itself_does_not_stop_the_install(world) -> None:
    """E1026: it may have cut off its own query, so the session is rolled back after it, as
    after one that was cut off, and the row of the plugin uninstalled before is read again."""
    w = world
    person = w.person.id
    await w.loader.install_plugin(_archive("1.0.0"), w.db, person)
    await w.loader.uninstall_plugin(PLUGIN, w.db)
    hook = "raise TimeoutError('the licence server did not answer')"
    record = await w.loader.install_plugin(_archive("1.1.0", hook=hook), w.db, person)
    assert (record.status, record.is_active, record.version) == ("installed", True, "1.1.0")
    assert await _installed_calls(w) == ["1.0.0"]


# ── E1021 ────────────────────────────────────────────────────────────────────

#: Slow for every organization but the first one it is started for, and told to stop then.
STARTS_SLOWLY = "\n".join(
    [
        "    starts, stops = [], []",
        _method(
            "on_start",
            "import asyncio",
            "await super().on_start(organization_id, db)",
            "self.starts.append(organization_id)",
            "if len(self.starts) > 1:",
            "    {wait}",
        ),
        _method("on_stop", "self.stops.append(organization_id)"),
    ]
)


@pytest.mark.parametrize(
    "wait",
    [
        ("await asyncio.sleep(1)",),
        ("try:", "    await asyncio.sleep(1)", "except asyncio.CancelledError:", "    pass"),
    ],
    ids=["is cut off", "catches its cancel"],
)
async def test_an_update_does_not_wait_for_a_slow_start(world, monkeypatch, wait) -> None:
    """E1021: the new version's on_start ran in the request without a limit, and after the web
    server's 60 s the page read that an update had failed which was done. It says what is
    done and what comes next; who runs already goes on, and a pass starts the others."""
    w = world
    orgs = await _runs_for_two(w, "")
    monkeypatch.setattr(loader_module, "START_AGAIN_SECONDS", 0.2)
    user = CurrentUser(w.person, permissions=[])
    slowly = STARTS_SLOWLY.replace("{wait}", "\n            ".join(wait))
    with pytest.raises(HTTPException) as failed:
        await _uploaded(w, monkeypatch, "1.1.0", slowly, user)
    assert failed.value.status_code == 500
    assert "is updated to 1.1.0, but it did not start in time" in failed.value.detail
    assert "It is started again in the background." in failed.value.detail
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == ("installed", True, "1.1.0")
    [first] = _runs_for(w)
    new = w.loader.get_active_for_org(PLUGIN, first)
    # The one that was cut off had its on_stop: what it had begun does not go on.
    assert new.starts[0] == first and new.stops == new.starts[1:] and len(new.stops) == 1

    await reconcile_plugins(w.db, FastAPI(), w.loader)
    assert set(orgs) <= set(_runs_for(w))
    assert w.loader.get_active_for_org(PLUGIN, first) is new


async def test_an_update_does_not_wait_for_another_start_of_it(world, monkeypatch) -> None:
    """E1021: a reconcile pass can be at the same start, without a limit."""
    w = world
    org = w.org.id
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    monkeypatch.setattr(loader_module, "START_AGAIN_SECONDS", 0.2)
    other = w.loader._start_guards.setdefault((PLUGIN, org), asyncio.Lock())
    await other.acquire()
    asyncio.get_running_loop().call_later(1, other.release)
    user = CurrentUser(w.person, permissions=[])
    with pytest.raises(HTTPException) as failed:
        await _uploaded(w, monkeypatch, "1.1.0", "", user)
    assert "is updated to 1.1.0, but it did not start in time" in failed.value.detail
    assert other.locked()


async def test_a_start_cut_off_in_a_query_leaves_a_session_that_works(world) -> None:
    """E1021: it takes the connection with it; its on_stop and the request go on."""
    w = world
    asks = "(await db.execute(text('SELECT 7'))).scalar()"
    after = "\n".join(
        [
            "    asked = []",
            _method("on_start", "await db.execute(text('SELECT pg_sleep(1)'))"),
            _method("on_stop", f"self.asked.append({asks})"),
        ]
    )
    await w.loader.install_plugin(_archive("1.0.0", after=after), w.db, w.person.id)
    async with async_session_factory() as own:
        until = asyncio.get_running_loop().time() + 0.2
        with pytest.raises(loader_module.PluginStartTooSlow):
            await w.loader.start_for_org(PLUGIN, w.org.id, own, until=until)
        assert (await own.execute(text("SELECT 1"))).scalar() == 1
    assert w.loader._plugin_classes[PLUGIN].asked == [7]
    assert _runs_for(w) == []


#: Notes the organization it starts for, and leaves the commit to the platform.
NOTES_ITS_START = (
    "await super().on_start(organization_id, db)",
    "await db.execute(text('INSERT INTO install_calls VALUES (:v)'), {'v': str(organization_id)})",
)


async def test_a_slow_start_keeps_what_the_ones_before_it_wrote(world, monkeypatch) -> None:
    """98672f423: the starts share the request's session, and the rollback after one that was
    cut off took along what the organization before it had written. That one runs, so its
    on_start is not done again."""
    w = world
    await _runs_for_two(w, "")
    monkeypatch.setattr(loader_module, "START_AGAIN_SECONDS", 0.5)
    on_start = (
        "import asyncio",
        *NOTES_ITS_START,
        "self.starts.append(organization_id)",
        "if len(self.starts) > 1:",
        "    await asyncio.sleep(1)",
    )
    after = "\n".join(["    starts = []", _method("on_start", *on_start)])
    user = CurrentUser(w.person, permissions=[])
    with pytest.raises(HTTPException, match="did not start in time"):
        await _uploaded(w, monkeypatch, "1.1.0", after, user)
    [first] = _runs_for(w)
    assert await _installed_calls(w) == ["1.0.0", str(first)]


@pytest.mark.parametrize("fails", ["raise RuntimeError('no licence')", BAD_SQL])
async def test_a_start_taken_back_keeps_what_its_stop_wrote(world, monkeypatch, fails) -> None:
    """The other side of the test above: a later organization's start fails, and those before
    it are stopped again. With their start kept and their stop lost, their notes were half
    done. cd3e1f51c: what the failed start had written was kept with them; after a database
    error in it only the first was stopped, and the others ran on."""
    w = world
    await _runs_for_two(w, "")
    w.db.add(Organization(name="plugins 3", slug=uuid4().hex))
    await w.db.commit()
    table = f"stop_notes_{uuid4().hex}"
    async with async_session_factory() as notes:
        await notes.execute(text(f"CREATE TABLE {table} (v text)"))
        await notes.commit()
    try:
        on_start = (
            *NOTES_ITS_START,
            "self.starts.append(1)",
            "if len(self.starts) == 3:",
            f"    {fails}",
        )
        note = f"INSERT INTO {table} VALUES (:v)"
        on_stop = f"await db.execute(text('{note}'), {{'v': str(organization_id)}})"
        after = ["    starts = []", _method("on_start", *on_start), _method("on_stop", on_stop)]
        user = CurrentUser(w.person, permissions=[])
        with pytest.raises(HTTPException, match="is updated to 1.1.0, but it did not start"):
            await _uploaded(w, monkeypatch, "1.1.0", "\n".join(after), user)
        await w.db.rollback()  # as the request's session is after an error
        assert _runs_for(w) == []
        installed, *started = await _installed_calls(w)
        assert (installed, len(started)) == ("1.0.0", 2)
        async with async_session_factory() as notes:
            kept = (await notes.execute(text(f"SELECT v FROM {table}"))).scalars().all()
        # The failed one's too: it is stopped as any other, in a session of its own.
        assert set(started) < set(kept) and len(kept) == 3
    finally:
        async with async_session_factory() as notes:
            # Stops in the request's session hold it until the test's end: it is left then.
            with contextlib.suppress(DBAPIError):
                await notes.execute(text("SET LOCAL lock_timeout = '2s'"))
                await notes.execute(text(f"DROP TABLE {table}"))
                await notes.commit()


async def test_what_a_failed_start_wrote_goes_though_its_stop_commits(world, monkeypatch) -> None:
    """cd3e1f51c: the SDK commits each of its writes. One in the on_stop after a failed start
    kept the half of what that start was to write."""
    w = world
    monkeypatch.setattr("app.db.async_session_factory", lambda **_: contextlib.nullcontext(w.db))
    on_start = _method("on_start", *NOTES_ITS_START, "raise RuntimeError('no licence')")
    hooks = "\n".join([on_start, _method("on_stop", WRITES, "await db.commit()")])
    await w.loader.install_plugin(_archive("1.0.0", after=hooks), w.db, w.person.id)
    with pytest.raises(RuntimeError, match="no licence"):
        await w.loader.start_for_org(PLUGIN, w.org.id, w.db)
    assert await _installed_calls(w) == ["1.0.0", "gone"]


async def test_what_a_failed_start_wrote_is_not_kept_by_the_next_one(world) -> None:
    """cd3e1f51c, on the way back from an update: the version before starts again for one
    organization after the other, and the commit of the second took along what the failed
    start of the first had written."""
    w = world
    person = w.person.id  # the failed update's rollback expires the rows
    on_start = (*NOTES_ITS_START, "self.starts.append(1)", "assert len(self.starts) != 3, 'no'")
    after = "\n".join(["    starts = []", _method("on_start", *on_start)])
    first, second = await _runs_for_two(w, after)
    new = _archive("1.1.0", after=_method("on_upgrade", *RAISES))
    with pytest.raises(PluginLoadError):
        await w.loader.upgrade_plugin(PLUGIN, new, w.db, person)
    calls = await _installed_calls(w)
    assert (calls.count(str(first)), calls.count(str(second))) == (1, 2)


async def test_a_slow_start_whose_stop_goes_on_does_not_hold_the_request(
    world, monkeypatch
) -> None:
    """98672f423: its on_stop was cancelled after 5 s and then waited for, however long it
    went on. Everywhere else such a hook is given up."""
    w = world
    monkeypatch.setattr(loader_module, "STOP_CANCEL_SECONDS", 0.2)
    slow = _method("on_start", "import asyncio", "await asyncio.sleep(1)")
    hooks = "\n".join([slow, _method("on_stop", *IGNORES_THE_CANCEL)])
    await w.loader.install_plugin(_archive("1.0.0", after=hooks), w.db, w.person.id)
    given_up = []
    give_up = w.loader.give_up_stop

    async def _give_up(plugin_id: str, runtime: Any) -> None:
        given_up.append(runtime)
        await give_up(plugin_id, runtime)

    monkeypatch.setattr(w.loader, "give_up_stop", _give_up)
    started = time.monotonic()
    until = asyncio.get_running_loop().time() + 0.2
    with pytest.raises(loader_module.PluginStartTooSlow):
        await w.loader.start_for_org(PLUGIN, w.org.id, w.db, until=until)
    assert time.monotonic() - started < 1.6
    assert [runtime.ctx for runtime in given_up] == [None]


async def test_an_organization_started_after_a_disable_is_stopped_though_the_next_is_slow(
    world, monkeypatch
) -> None:
    """98672f423: a start that was cut off skipped the second look at the row. A plugin that
    was turned off meanwhile ran on for the organizations before it, until the next pass."""
    w = world
    await _runs_for_two(w, "")
    monkeypatch.setattr(loader_module, "START_AGAIN_SECONDS", 0.2)
    start = endpoints._start_plugin_everywhere

    async def _disabled_meanwhile(*args: Any, **kwargs: Any) -> bool:
        try:
            return await start(*args, **kwargs)
        finally:
            await _set_on_another_worker(w, "disabled")

    monkeypatch.setattr(endpoints, "_start_plugin_everywhere", _disabled_meanwhile)
    slowly = STARTS_SLOWLY.replace("{wait}", "await asyncio.sleep(1)")
    user = CurrentUser(w.person, permissions=[])
    answer = await _uploaded(w, monkeypatch, "1.1.0", slowly, user)
    assert (answer.version, answer.status, answer.is_active) == ("1.1.0", "disabled", False)
    assert _runs_for(w) == []


async def test_the_dependencies_do_not_take_the_starts_time(world, monkeypatch) -> None:
    """98672f423: the clock of an update's hooks ran while its Python dependencies were
    installed, which takes minutes, and the start had 10 s instead of 30."""
    w = world
    loop = asyncio.get_running_loop()
    clock, later = loop.time, [0.0]

    async def _takes_two_minutes(*_args: Any) -> None:
        later[0] += 120

    monkeypatch.setattr(loop, "time", lambda: clock() + later[0])
    monkeypatch.setattr(loader_module.settings, "PLUGIN_ALLOW_RUNTIME_PYTHON_DEPS", True)
    monkeypatch.setattr(loader_module, "_await_python_deps", _takes_two_minutes)
    archive = _archive("1.0.0", python_dependencies=["tabulate==0.9.0"])
    await w.loader.install_plugin(archive, w.db, w.person.id)
    assert w.loader.start_until(PLUGIN) - loop.time() > 25


async def test_an_update_sent_again_is_refused(world, monkeypatch) -> None:
    """98672f423: a script sends an update again after a 5xx. The plugin was updated and only
    its start was slow, and the whole update was made again, its upgrade step too."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    monkeypatch.setattr(loader_module, "START_AGAIN_SECONDS", 0.2)
    step = _method("on_upgrade", NOTES_FROM)
    slow = "\n".join([step, _method("on_start", "import asyncio", "await asyncio.sleep(1)")])
    user = CurrentUser(w.person, permissions=[])
    replies = []
    for _ in range(2):
        with pytest.raises(HTTPException) as failed:
            await _uploaded(w, monkeypatch, "1.1.0", slow, user)
        replies.append((failed.value.status_code, failed.value.detail))
        await w.db.refresh(w.person)
    assert replies[0][0] == 500 and "is updated to 1.1.0, but" in replies[0][1]
    assert replies[1][0] == 409 and "is already on 1.1.0" in replies[1][1]
    assert await _installed_calls(w) == ["1.0.0", "from 1.0.0"]
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == ("installed", True, "1.1.0")
    assert _on_disk() == ("1.1.0", [PLUGIN])


@pytest.mark.parametrize("broken", ["error", "disabled", "files gone", "does not load"])
async def test_the_same_version_repairs_a_plugin(world, monkeypatch, broken) -> None:
    """The refusal above is for a plugin with nothing to repair. cd3e1f51c: it met one whose
    code is gone, but not its plugin.yaml, and which no start of the API could load."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    if broken == "files gone":
        loader_module.shutil.rmtree(loader_module.PLUGIN_DIR / PLUGIN)
    elif broken == "does not load":
        (loader_module.PLUGIN_DIR / PLUGIN / "plugin.py").unlink()
        w.loader._loaded.pop(PLUGIN)  # as after a restart
        w.loader._loaded_from.pop(PLUGIN)
    else:
        await _set_on_another_worker(w, broken)
        await _row(w)
    user = CurrentUser(w.person, permissions=[])
    answer = await _uploaded(w, monkeypatch, "1.0.0", "", user)
    expected = "disabled" if broken == "disabled" else "installed"
    assert (answer.version, answer.status) == ("1.0.0", expected)
    assert _on_disk() == ("1.0.0", [PLUGIN])


async def test_the_same_version_repairs_one_that_another_worker_cannot_load(
    world, monkeypatch
) -> None:
    """69d4db1a5: the worker went on with the version before, which counted as the new one
    loaded there. An update that is only sent again to it is still refused."""
    w = world
    monkeypatch.setattr(reconcile, "_failed_at", {})
    other = PluginLoader()
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    await other.load_plugin(PLUGIN, w.db)
    new = _archive("1.1.0")
    await w.loader.upgrade_plugin(PLUGIN, new, w.db, w.person.id)
    with pytest.raises(PluginLoadError, match="is already on 1.1.0"):
        await other.upgrade_plugin(PLUGIN, new, w.db, w.person.id)

    (loader_module.PLUGIN_DIR / PLUGIN / "plugin.py").write_text("not python")
    counts = await reconcile_plugins(w.db, FastAPI(), other)
    assert (counts["failed"], counts["started"]) == (1, 0)
    record = await other.upgrade_plugin(PLUGIN, new, w.db, w.person.id)
    assert (record.version, record.status) == ("1.1.0", "installed")
    runtime = await other.start_for_org(PLUGIN, w.org.id, w.db)
    assert runtime._plugin_manifest_data.version == "1.1.0"


def test_the_start_after_an_update_has_what_its_hooks_left(monkeypatch) -> None:
    """E1021: at most what a start has when an update is undone, and its share in any case."""
    loader, now = PluginLoader(), [1000.0]
    clock = SimpleNamespace(time=lambda: now[0])
    monkeypatch.setattr(loader_module.asyncio, "get_running_loop", lambda: clock)
    left = {45.0: 30.0, 22.0: 22.0, 3.0: 10.0, -200.0: 10.0}
    for hooks_have, start_has in left.items():
        loader._hooks_until[PLUGIN] = now[0] + hooks_have
        assert loader.start_until(PLUGIN) == now[0] + start_has
    assert loader_module.UPGRADE_HOOK_SECONDS + loader_module.STOP_CANCEL_SECONDS < 60


async def test_a_version_that_did_not_run_is_not_said_to_run_again(world) -> None:
    """A plugin whose on_start always fails, the usual reason to update it: after an update
    that was undone the page read that the version before runs again. Nor is it said that it
    did not run before: this worker does not know whether the others run it."""
    w = world
    person, org = w.person.id, w.org.id  # the failed update's rollback expires the rows
    await w.loader.install_plugin(_archive("1.0.0", after=NO_START), w.db, person)
    with pytest.raises(RuntimeError, match="no licence"):
        await w.loader.start_for_org(PLUGIN, org, w.db)
    new = _archive("1.1.0", after=_method("on_upgrade", *RAISES))
    with pytest.raises(PluginLoadError) as failed:
        await w.loader.upgrade_plugin(PLUGIN, new, w.db, person)
    assert "so the update was undone" in str(failed.value)
    says = "Version 1.0.0 is back, but is not running on this worker yet."
    assert str(failed.value).endswith(says)
    row = await _row(w)
    assert (row.status, row.version) == ("installed", "1.0.0")


async def test_an_update_that_could_not_be_undone_says_so(world, monkeypatch) -> None:
    """The step was cut off, and the version before does not start again: the plugin is in
    "error" and stops everywhere, and the page read only that the step had failed."""
    w = world
    person, org = w.person.id, w.org.id  # the rollback after the hook expires the rows
    starts_once = _method(
        "on_start",
        "self.starts = getattr(self, 'starts', 0) + 1",
        "if self.starts > 1:",
        "    raise RuntimeError('no licence')",
    )
    await w.loader.install_plugin(_archive("1.0.0", after=starts_once), w.db, person)
    await w.loader.start_for_org(PLUGIN, org, w.db)
    monkeypatch.setattr(loader_module.supervisor, "DEFAULT_TIMEOUT_SECONDS", 0.2)
    hook = _method("on_upgrade", *IS_CUT_OFF)
    with pytest.raises(PluginLoadError) as failed:
        await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0", after=hook), w.db, person)
    says = str(failed.value)
    assert "did not finish within 0.2 s, and version 1.0.0 could not be started again." in says
    assert "The plugin is in error and turned off for everyone" in says
    assert "undone" not in says
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == ("error", False, "1.0.0")


async def _set_on_another_worker(w, status: str) -> None:
    """A global enable or disable there: the objects read here do not see it."""
    await w.db.execute(
        update(InstalledPlugin)
        .where(InstalledPlugin.plugin_id == PLUGIN)
        .values(status=status, is_active=status == "installed")
        .execution_options(synchronize_session=False)
    )
    await w.db.commit()


@pytest.mark.parametrize(
    ("before", "meanwhile"), [("installed", "disabled"), ("disabled", "installed")]
)
async def test_an_update_leaves_what_another_worker_did_meanwhile(
    world, monkeypatch, before, meanwhile
) -> None:
    """E984, for an update that succeeds: a plugin disabled on another worker while its
    on_upgrade ran here read "installed" after it, though it was off; one enabled there read
    "disabled"."""
    w = world
    org, user = w.org.id, CurrentUser(w.person, permissions=[])
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    await _set_on_another_worker(w, before)
    hook = loader_module.run_upgrade_hook

    async def _meanwhile(*args: Any, **kwargs: Any) -> Any:
        await _set_on_another_worker(w, meanwhile)
        return await hook(*args, **kwargs)

    monkeypatch.setattr(loader_module, "run_upgrade_hook", _meanwhile)
    answer = await _uploaded(w, monkeypatch, "1.1.0", _method("on_upgrade", NOTES_FROM), user)
    on = meanwhile == "installed"
    assert (answer.status, answer.is_active, answer.version) == (meanwhile, on, "1.1.0")
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == (meanwhile, on, "1.1.0")
    assert (org in _runs_for(w)) is on
    assert await _installed_calls(w) == ["1.0.0", "from 1.0.0"]


@pytest.mark.parametrize("change", ["disable", "uninstall"])
async def test_a_failed_update_leaves_what_another_worker_did_meanwhile(
    world, monkeypatch, change
) -> None:
    """E984: the lifecycle lock is each worker's own. A plugin disabled on another worker
    while its update ran here ran again once that update failed; one uninstalled there read
    "error", and the folder with its old files stayed for good."""
    w = world
    person, org = w.person.id, w.org.id  # the rollback after the hook expires the rows
    await w.loader.install_plugin(_archive("1.0.0"), w.db, person)
    await w.loader.start_for_org(PLUGIN, org, w.db)
    hook = loader_module.run_upgrade_hook

    async def _meanwhile(*args: Any, **kwargs: Any) -> Any:
        if change == "uninstall":
            await PluginLoader().uninstall_plugin(PLUGIN, w.db)
        else:
            await _set_on_another_worker(w, "disabled")
        return await hook(*args, **kwargs)

    update = _archive("1.1.0", after=_method("on_upgrade", *IS_CUT_OFF))
    with monkeypatch.context() as patched:
        patched.setattr(loader_module, "run_upgrade_hook", _meanwhile)
        patched.setattr(loader_module.supervisor, "DEFAULT_TIMEOUT_SECONDS", 0.2)
        with pytest.raises(PluginLoadError) as failed:
            await w.loader.upgrade_plugin(PLUGIN, update, w.db, person)

    says = str(failed.value)
    row = await _row(w)
    folders = _folders()
    if change == "disable":
        assert (row.status, row.is_active, row.version) == ("disabled", False, "1.0.0")
        assert says.endswith("Version 1.0.0 is back, and was disabled meanwhile.")
        # Its files are back for the next enable.
        assert folders == [PLUGIN]
        manifest = json.loads((loader_module.PLUGIN_DIR / PLUGIN / "plugin.yaml").read_text())
        assert manifest["version"] == "1.0.0"
    else:
        assert (row.status, row.is_active) == ("uninstalled", False)
        assert says.endswith("did not finish within 0.2 s")
        assert folders == []
    # What runs here is stopped by the next pass, as after any change on another worker.
    await reconcile_plugins(w.db, FastAPI(), w.loader)
    assert _runs_for(w) == []
    if change == "uninstall":
        await w.loader.install_plugin(_archive("1.2.0"), w.db, person)
        await w.loader.start_for_org(PLUGIN, org, w.db)
        assert await ai_bridge_answer() == {"version": "1.2.0"}


async def _offered(w, version: str) -> MarketplacePlugin:
    """A row of the catalog, which a rollback expires as it does in the request."""
    offer = MarketplacePlugin(
        plugin_id=PLUGIN,
        slug=PLUGIN,
        name=PLUGIN,
        short_description="d",
        author_name="a",
        category="other",
        latest_version=version,
        min_core_version="1.0.0",
        download_url="https://plugins.example.com/p.zip",
        checksum_sha256="0" * 64,
        download_count=4,
    )
    w.db.add(offer)
    await w.db.commit()
    return offer


async def test_a_marketplace_install_whose_hook_was_cut_off_is_recorded(world, monkeypatch) -> None:
    """The rollback after it expires the caller's row and the catalog's, which the audit row
    and the download count need."""
    w = world
    org = w.org.id
    monkeypatch.setattr(loader_module.supervisor, "DEFAULT_TIMEOUT_SECONDS", 0.2)
    offer = await _offered(w, "1.0.0")
    user = CurrentUser(w.person, permissions=[])
    hook = _method("on_install", *IS_CUT_OFF)
    answer = await _from_the_marketplace(
        w, monkeypatch, "1.0.0", after=hook, user=user, offer=offer
    )
    assert (answer["status"], answer["version"]) == ("installed", "1.0.0")
    assert org in _runs_for(w)
    assert await _audited(w) == [("install", "1.0.0")]
    await w.db.refresh(offer)
    assert offer.download_count == 5
    assert await _installed_calls(w) == []


@pytest.mark.parametrize(
    "route", ["upload", "upgrade_from_marketplace", "install_from_marketplace"]
)
async def test_a_plugin_that_is_being_updated_is_not_changed(world, monkeypatch, route) -> None:
    """The lifecycle lock is each worker's own: a second update of a plugin went on beside the
    one that another worker ran. The page is told to wait and what helps when that does not:
    a restart, before an uninstall that can take the plugin's data."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    row = await _row(w)
    row.status = "upgrading"  # is_active stays, as an update leaves it
    await w.db.commit()
    user = CurrentUser(w.person, permissions=[])
    with pytest.raises(HTTPException) as refused:
        if route == "upload":
            await _uploaded(w, monkeypatch, "1.1.0", "", user)
        else:
            await _from_the_marketplace(w, monkeypatch, "1.1.0", route=route)
    assert refused.value.status_code == 409
    says = refused.value.detail
    assert "is being updated." in says
    assert 0 < says.index("restart the API") < says.index("uninstall the plugin")
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == ("upgrading", True, "1.0.0")
    manifest = json.loads((loader_module.PLUGIN_DIR / PLUGIN / "plugin.yaml").read_text())
    assert manifest["version"] == "1.0.0"


async def test_the_row_follows_the_files_that_an_undone_update_puts_back(
    world, monkeypatch
) -> None:
    """An uninstall on another worker ended the "upgrading" and an install there went through
    while this one's step ran. That was cut off and put its files back, and the row went on
    naming the other's version."""
    w = world
    person = w.person.id  # the rollback after the hook expires the rows
    await w.loader.install_plugin(_archive("1.0.0"), w.db, person)
    hook = loader_module.run_upgrade_hook
    other: list[Any] = []

    async def _meanwhile(*args: Any, **kwargs: Any) -> Any:
        if not other:
            other.append(PluginLoader())
            await other[0].uninstall_plugin(PLUGIN, w.db)
            await other[0].install_plugin(_archive("1.2.0"), w.db, person)
            assert (await _row(w)).version == "1.2.0"
        return await hook(*args, **kwargs)

    monkeypatch.setattr(loader_module, "run_upgrade_hook", _meanwhile)
    monkeypatch.setattr(loader_module.supervisor, "DEFAULT_TIMEOUT_SECONDS", 0.2)
    first = _archive("1.1.0", after=_method("on_upgrade", *IS_CUT_OFF))
    with pytest.raises(PluginLoadError, match="so the update was undone"):
        await w.loader.upgrade_plugin(PLUGIN, first, w.db, person)
    manifest = json.loads((loader_module.PLUGIN_DIR / PLUGIN / "plugin.yaml").read_text())
    row = await _row(w)
    assert (manifest["version"], row.version) == ("1.0.0", "1.0.0")
    assert (row.status, row.is_active) == ("installed", True)
    assert row.manifest_cache["version"] == "1.0.0"


async def test_no_worker_starts_the_new_version_before_its_upgrade_step(world) -> None:
    """E902: the row read "installed" while on_upgrade still ran, up to 30 s, and a reconcile
    pass, which comes every 15 s, started the new version on what it had not changed yet."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    seen = (
        'await db.execute(text("INSERT INTO install_calls SELECT status FROM '
        "core.installed_plugins WHERE plugin_id = 'install-probe'\"))"
    )
    hook = _method("on_upgrade", seen)
    record = await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0", after=hook), w.db, w.person.id)
    assert await _installed_calls(w) == ["1.0.0", "upgrading"]
    assert (record.status, record.is_active) == ("installed", True)


# ── E903 ─────────────────────────────────────────────────────────────────────


async def _runs_for_two(w, on_stop: str) -> list[Any]:
    second = Organization(name="plugins 2", slug=uuid4().hex)
    w.db.add(second)
    await w.db.commit()
    await w.loader.install_plugin(_archive("1.0.0", after=on_stop), w.db, w.person.id)
    orgs = [w.org.id, second.id]
    for org in orgs:
        await w.loader.start_for_org(PLUGIN, org, w.db)
    return orgs


@pytest.mark.parametrize("fails", ['raise RuntimeError("on_stop")', BAD_SQL])
@pytest.mark.parametrize("change", ["upgrade", "uninstall"])
async def test_a_plugin_whose_on_stop_fails_can_be_changed(world, change, fails) -> None:
    """E903: its on_stop refused every update of it, and every uninstall. Nothing of the
    old version may run on beside the new one: both organizations' runtimes are out."""
    w = world
    orgs = await _runs_for_two(w, _method("on_stop", fails))
    if change == "uninstall":
        await w.loader.uninstall_plugin(PLUGIN, w.db)
        assert (await _row(w)).status == "uninstalled"
        assert _runs_for(w) == []
        return
    await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, w.person.id)
    assert (await _row(w)).version == "1.1.0"
    assert _runs_for(w) == []
    for org in orgs:
        await w.loader.start_for_org(PLUGIN, org, w.db)
    assert sorted(_runs_for(w), key=str) == sorted(orgs, key=str)
    assert await ai_bridge_answer() == {"version": "1.1.0"}


async def test_a_plugin_whose_on_stop_hangs_can_be_updated(world, monkeypatch) -> None:
    """E903: it kept the plugin's lifecycle lock for as long as it hung, and with it every
    enable, disable and update. It is cancelled, so it does not go on beside the new
    version, and the hooks of all organizations share one wait."""
    w = world
    monkeypatch.setattr(loader_module, "STOP_HOOK_SECONDS", 0.3, raising=False)
    ended = "await db.execute(text('SELECT 1'))"
    hang = _method("on_stop", ended, "import asyncio", "await asyncio.sleep(4)")
    await _runs_for_two(w, hang)
    before = set(asyncio.all_tasks())

    started = time.monotonic()
    await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, w.person.id)

    assert time.monotonic() - started < 3
    assert (await _row(w)).version == "1.1.0"
    assert _runs_for(w) == []
    assert not w.loader.lifecycle_lock(PLUGIN).locked()
    assert [t for t in asyncio.all_tasks() - before if "_stop_hook" in repr(t)] == []


async def test_a_start_published_while_the_hooks_run_is_taken_out_too(world, monkeypatch) -> None:
    """E903: the hooks may now take their time; a runtime of the old version that started
    meanwhile would have run on beside the new one."""
    w = world
    orgs = await _runs_for_two(w, "")
    late = uuid4()
    finish = w.loader.finish_stop
    seen: list[Any] = []

    async def _finish(plugin_id: str, organization_id: Any, runtime: Any, db: Any = None) -> None:
        if not seen:
            await w.loader.start_for_org(plugin_id, late, None)
        seen.append(organization_id)
        await finish(plugin_id, organization_id, runtime, db)

    monkeypatch.setattr(w.loader, "finish_stop", _finish)
    await w.loader.stop_plugin_everywhere(PLUGIN, w.db)
    assert _runs_for(w) == []
    assert sorted(seen, key=str) == sorted([*orgs, late], key=str)


async def test_the_hooks_of_later_starts_share_the_same_time(world, monkeypatch) -> None:
    """E903: 30 s for all of them, half of what the web server waits for an answer: at its
    60 s the page was told that an update had failed which then succeeded. Each start that
    came while they hung got the whole time again."""
    assert loader_module.STOP_HOOK_SECONDS + loader_module.STOP_CANCEL_SECONDS <= 30
    w = world
    monkeypatch.setattr(loader_module, "STOP_HOOK_SECONDS", 1.0)
    await _runs_for_two(w, _method("on_stop", "import asyncio", "await asyncio.sleep(5)"))
    finish = w.loader.finish_stop
    late = [uuid4() for _ in range(3)]

    async def _finish(plugin_id: str, organization_id: Any, runtime: Any, db: Any = None) -> None:
        if late:
            await w.loader.start_for_org(plugin_id, late.pop(), None)
        await finish(plugin_id, organization_id, runtime, db)

    monkeypatch.setattr(w.loader, "finish_stop", _finish)
    started = time.monotonic()
    await w.loader.stop_plugin_everywhere(PLUGIN, w.db)
    assert time.monotonic() - started < 1.9
    assert late == [] and _runs_for(w) == []


WORKS_ON = "\n".join(
    [
        _method(
            "on_start",
            "import asyncio",
            "await super().on_start(organization_id, db)",
            "self.worker = asyncio.create_task(self.work())",
        ),
        "    async def work(self):",
        "        import asyncio",
        "        while self.ctx is not None:",
        "            await asyncio.sleep(0.01)",
    ]
)


@pytest.mark.parametrize(
    "on_stop",
    [
        ('raise RuntimeError("on_stop")',),
        ("import asyncio", "await asyncio.sleep(4)"),
        (
            "import asyncio",
            "try:",
            "    await asyncio.sleep(4)",
            "except asyncio.CancelledError:",
            "    await asyncio.sleep(1)",
        ),
    ],
    ids=["raises", "hangs", "ignores the cancel"],
)
async def test_a_task_of_the_old_version_ends_though_its_on_stop_failed(
    world, monkeypatch, on_stop
) -> None:
    """E903: an on_stop that did not come to the SDK's left the runtime its context, and a
    task the plugin had started worked on with it, beside the new version."""
    w = world
    monkeypatch.setattr(loader_module, "STOP_HOOK_SECONDS", 0.2)
    monkeypatch.setattr(loader_module, "STOP_CANCEL_SECONDS", 0.2)
    code = WORKS_ON + "\n" + _method("on_stop", *on_stop)
    await w.loader.install_plugin(_archive("1.0.0", after=code), w.db, w.person.id)
    await w.loader.start_for_org(PLUGIN, w.org.id, w.db)
    worker = w.loader.get_active_for_org(PLUGIN, w.org.id).worker
    try:
        await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, w.person.id)
        ended, _ = await asyncio.wait({worker}, timeout=0.5)
        assert ended == {worker}
        assert worker.exception() is None
    finally:
        worker.cancel()


async def test_a_version_that_does_not_start_again_does_not_hold_the_plugin(
    world, monkeypatch
) -> None:
    """A failed update puts the version before back under the plugin's lifecycle lock: its
    on_start, or the on_stop after it, that hung held the lock for good. Nothing is broken
    when only the time ran out: it was left in "error", off for everyone, and is started
    by the next reconcile pass, which holds no lock for it."""
    w = world
    person, org = w.person.id, w.org.id  # the failed update's rollback expires the rows
    for limit in ("START_AGAIN_SECONDS", "STOP_HOOK_SECONDS", "STOP_CANCEL_SECONDS"):
        monkeypatch.setattr(loader_module, limit, 0.2, raising=False)
    hangs_again = "\n".join(
        [
            _method(
                "on_start",
                "import asyncio",
                "self.starts = getattr(self, 'starts', 0) + 1",
                "await asyncio.sleep(3 if self.starts > 1 else 0)",
            ),
            _method("on_stop", "import asyncio", "await asyncio.sleep(3)"),
        ]
    )
    await w.loader.install_plugin(_archive("1.0.0", after=hangs_again), w.db, person)
    await w.loader.start_for_org(PLUGIN, org, w.db)

    broken = _archive("2.0.0", after='raise RuntimeError("broken build")')
    started = time.monotonic()
    with pytest.raises(Exception, match="broken build"):
        await w.loader.upgrade_plugin(PLUGIN, broken, w.db, person)

    assert time.monotonic() - started < 2.5
    assert not w.loader.lifecycle_lock(PLUGIN).locked()
    assert _runs_for(w) == []
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == ("installed", True, "1.0.0")
    assert _folders() == [PLUGIN]
    await reconcile_plugins(w.db, FastAPI(), w.loader)
    assert org in _runs_for(w)


async def test_a_runtime_whose_on_stop_still_runs_is_not_started_again(world, monkeypatch) -> None:
    """E903: a failed update started the same runtime again while its on_stop went on, though
    it was cancelled. At its end that one calls the SDK's, as the documentation says, which
    took the new context and the event subscriptions. A reconcile pass starts a new one."""
    w = world
    person, org = w.person.id, w.org.id  # the failed update's rollback expires the rows
    monkeypatch.setattr(loader_module, "STOP_HOOK_SECONDS", 0.2)
    monkeypatch.setattr(loader_module, "STOP_CANCEL_SECONDS", 0.2)
    on_stop = _method(
        "on_stop",
        "import asyncio",
        "now = asyncio.get_running_loop().time",
        "until = now() + 1.6",
        "while now() < until:",
        "    try:",
        "        await asyncio.sleep(until - now())",
        "    except asyncio.CancelledError:",
        "        pass",
        "await super().on_stop(organization_id, db)",
        "self.ended = True",
    )
    await w.loader.install_plugin(_archive("1.0.0", after=on_stop), w.db, person)
    await w.loader.start_for_org(PLUGIN, org, w.db)
    before = w.loader.get_active_for_org(PLUGIN, org)

    broken = _archive("2.0.0", after='raise RuntimeError("broken build")')
    with pytest.raises(Exception, match="broken build"):
        await w.loader.upgrade_plugin(PLUGIN, broken, w.db, person)
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == ("installed", True, "1.0.0")
    await reconcile_plugins(w.db, FastAPI(), w.loader)
    await asyncio.sleep(1.6)

    assert before.ended
    running = w.loader.get_active_for_org(PLUGIN, org)
    assert running is not None and running.ctx is not None


async def test_a_task_of_a_start_that_failed_ends(world) -> None:
    """E903: a start that failed is undone by its on_stop alone. One that raised left the
    runtime its context, and the task it had started worked on for a plugin that is off."""
    w = world
    starts = _method(
        "on_start",
        "import asyncio",
        "await super().on_start(organization_id, db)",
        "asyncio.create_task(self.work(), name='probe work')",
        'raise RuntimeError("no licence")',
    )
    works = WORKS_ON[WORKS_ON.index("    async def work(self):") :]
    code = "\n".join([starts, works, _method("on_stop", 'raise RuntimeError("on_stop")')])
    await w.loader.install_plugin(_archive("1.0.0", after=code), w.db, w.person.id)
    with pytest.raises(RuntimeError, match="no licence"):
        await w.loader.start_for_org(PLUGIN, w.org.id, w.db)
    [worker] = [task for task in asyncio.all_tasks() if task.get_name() == "probe work"]
    try:
        ended, _ = await asyncio.wait({worker}, timeout=0.5)
        assert ended == {worker}
    finally:
        worker.cancel()


IGNORES_THE_CANCEL = (
    "import asyncio",
    "try:",
    "    await asyncio.sleep(5)",
    "except asyncio.CancelledError:",
    "    await asyncio.sleep(2)",
)


@pytest.mark.parametrize(
    "on_stop",
    [("import asyncio", "await asyncio.sleep(5)"), IGNORES_THE_CANCEL],
    ids=["hangs", "ignores the cancel"],
)
async def test_a_disable_waits_once_for_all_its_hooks(world, monkeypatch, on_stop) -> None:
    """E903: 60 s for each organization, one after another. The web server gives up at 60 s,
    and the page was told that a disable had failed which stood."""
    assert endpoints.STOP_HOOK_SECONDS + loader_module.STOP_CANCEL_SECONDS <= 30
    w = world
    monkeypatch.setattr(endpoints, "STOP_HOOK_SECONDS", 1.0)
    monkeypatch.setattr(endpoints, "STOP_CANCEL_SECONDS", 0.3, raising=False)
    orgs = await _runs_for_two(w, _method("on_stop", *on_stop))
    runtimes = [w.loader.get_active_for_org(PLUGIN, org) for org in orgs]
    _may_change_plugins(monkeypatch, everywhere=True)
    user = CurrentUser(w.person, permissions=[])

    started = time.monotonic()
    answer = await endpoints.disable_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)

    assert time.monotonic() - started < 1.9
    assert (answer.status, answer.is_active) == ("disabled", False)
    assert _runs_for(w) == []
    assert [runtime.ctx for runtime in runtimes] == [None, None]


async def test_the_hooks_of_an_uninstall_share_one_limit(world, monkeypatch) -> None:
    """E903: on_stop and on_uninstall had 30 s each, together all of the web server's 60."""
    w = world
    limit = getattr(loader_module, "UNINSTALL_HOOK_SECONDS", 60.0)
    assert limit >= loader_module.STOP_HOOK_SECONDS + loader_module.STOP_CANCEL_SECONDS + 15
    monkeypatch.setattr(loader_module, "STOP_HOOK_SECONDS", 1.0)
    monkeypatch.setattr(loader_module, "UNINSTALL_HOOK_SECONDS", 1.5, raising=False)
    monkeypatch.setattr(loader_module.supervisor, "DEFAULT_TIMEOUT_SECONDS", 2.0)
    sleeps = ("import asyncio", "await asyncio.sleep(5)")
    hooks = "\n".join([_method("on_stop", *sleeps), _method("on_uninstall", *sleeps)])
    await _runs_for_two(w, hooks)
    started = time.monotonic()
    await w.loader.uninstall_plugin(PLUGIN, w.db)
    assert time.monotonic() - started < 2.6
    assert (await _row(w)).status == "uninstalled"
    assert limit < 60


# ── E901 ─────────────────────────────────────────────────────────────────────

NO_START = _method("on_start", 'raise RuntimeError("no licence")')


async def _audited(w) -> list[tuple[str, str]]:
    """The audit rows of the plugin that a request which failed leaves: its session is
    rolled back."""
    await w.db.rollback()
    rows = (
        await w.db.execute(
            select(AuditLogRecord.action, AuditLogRecord.extra_metadata).where(
                AuditLogRecord.resource_type == "plugin", AuditLogRecord.resource_name == PLUGIN
            )
        )
    ).all()
    return [(str(action), extra["plugin_version"]) for action, extra in rows]


@pytest.mark.parametrize("fails", [NO_START, _method("on_start", BAD_SQL)])
async def test_an_install_whose_start_fails_is_recorded(world, monkeypatch, fails) -> None:
    """E901: the plugin was installed and committed, no audit row said so, and the reply
    read as if nothing was installed."""
    w = world
    with pytest.raises(HTTPException) as failed:
        await _from_the_marketplace(w, monkeypatch, "1.0.0", after=fails)
    assert failed.value.status_code == 500
    assert "is installed, but it did not start" in failed.value.detail
    assert await _audited(w) == [("install", "1.0.0")]
    assert (await _row(w)).status == "installed"


async def test_an_update_whose_start_fails_is_recorded(world, monkeypatch) -> None:
    """E901, for the update."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    with pytest.raises(HTTPException) as failed:
        await _from_the_marketplace(
            w, monkeypatch, "1.1.0", route="upgrade_from_marketplace", after=NO_START
        )
    assert failed.value.status_code == 500
    assert "is updated to 1.1.0, but it did not start" in failed.value.detail
    assert await _audited(w) == [("upgrade", "1.1.0")]
    assert (await _row(w)).version == "1.1.0"


def _may_change_plugins(monkeypatch, *, everywhere: bool) -> None:
    async def _allowed() -> None:
        return None

    monkeypatch.setattr(endpoints, "capture_plugin_mutation_authority", lambda *_a: _allowed)
    monkeypatch.setattr(endpoints, "_is_global_scope", lambda _user: everywhere)
    monkeypatch.setattr(endpoints, "_require_org_admin", lambda _user: None)


@pytest.mark.parametrize("fails", [NO_START, _method("on_start", BAD_SQL)])
@pytest.mark.parametrize("everywhere", [True, False])
async def test_an_enable_whose_start_fails_is_recorded(
    world, monkeypatch, everywhere, fails
) -> None:
    """E901, for a plugin switched on for everyone and for one organization."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0", after=fails), w.db, w.person.id)
    if everywhere:
        row = await _row(w)
        row.status, row.is_active = "disabled", False
        await w.db.commit()
    _may_change_plugins(monkeypatch, everywhere=everywhere)
    user = CurrentUser(w.person, permissions=[])
    with pytest.raises(HTTPException) as failed:
        await endpoints.enable_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
    assert failed.value.status_code == 500
    assert "is switched on, but it did not start" in failed.value.detail
    assert await _audited(w) == [("enable", "1.0.0")]
    assert (await _row(w)).status == "installed"


# ── E904 ─────────────────────────────────────────────────────────────────────


async def _left_in_error(w) -> None:
    """As ``upgrade_plugin`` leaves the row when the version before could not be put back."""
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    row = await _row(w)
    row.status, row.is_active = "error", False
    await w.db.commit()


@pytest.mark.parametrize("version", ["1.0.0", "1.1.0"])
async def test_a_plugin_in_error_can_be_updated(world, monkeypatch, version) -> None:
    """E904: the update answered that it is not installed and must be installed first, which
    no page offers for a plugin it lists as installed. The registry may have no newer
    version than the one that is broken."""
    w = world
    await _left_in_error(w)
    answer = await _from_the_marketplace(w, monkeypatch, version, route="upgrade_from_marketplace")
    assert (answer["status"], answer["version"]) == ("upgraded", version)
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == ("installed", True, version)
    assert w.org.id in _runs_for(w)


async def test_an_enable_of_a_plugin_in_error_names_what_works(world, monkeypatch) -> None:
    """E904: a super admin of an organization was told that a super admin must enable it."""
    w = world
    await _left_in_error(w)
    _may_change_plugins(monkeypatch, everywhere=False)
    user = SimpleNamespace(id=w.person.id, organization_id=w.org.id)
    with pytest.raises(HTTPException) as refused:
        await endpoints.enable_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
    assert refused.value.status_code == 409
    assert "must enable it first" not in refused.value.detail
    assert "update it again" in refused.value.detail


async def test_an_update_that_is_refused_names_what_works(world, monkeypatch) -> None:
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    row = await _row(w)
    row.status, row.is_active = "uninstalled", False
    await w.db.commit()
    with pytest.raises(HTTPException) as refused:
        await _from_the_marketplace(w, monkeypatch, "1.1.0", route="upgrade_from_marketplace")
    assert refused.value.status_code == 404
    assert "Install it first" in refused.value.detail
    assert (await _row(w)).version == "1.0.0"


# ── E1247 ────────────────────────────────────────────────────────────────────


async def test_a_plugin_that_is_turned_off_is_updated_and_stays_off(world, monkeypatch) -> None:
    """E1247: the Marketplace refused to update a plugin turned off for everyone, so the old
    version had to be switched on for everyone first."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    row = await _row(w)
    row.status, row.is_active = "disabled", False
    await w.db.commit()
    answer = await _from_the_marketplace(
        w,
        monkeypatch,
        "1.1.0",
        route="upgrade_from_marketplace",
        after=_method("on_upgrade", NOTES_FROM),
    )
    assert (answer["status"], answer["version"]) == ("upgraded", "1.1.0")
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == ("disabled", False, "1.1.0")
    assert await _installed_calls(w) == ["1.0.0", "from 1.0.0"]
    assert _runs_for(w) == []

    with pytest.raises(HTTPException) as refused:
        await _from_the_marketplace(w, monkeypatch, "1.1.0", route="upgrade_from_marketplace")
    assert refused.value.status_code == 409
    assert "already on 1.1.0" in refused.value.detail


@pytest.mark.parametrize("before", ["disabled", "error"])
async def test_an_install_over_a_plugin_does_its_upgrade_step(world, monkeypatch, before) -> None:
    """E1247: the new files were put in place with neither on_install nor on_upgrade, so the
    plugin's database changes never ran and nothing said so. One whose step fails is undone,
    as an update is."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    row = await _row(w)
    row.status, row.is_active = before, False
    await w.db.commit()
    with monkeypatch.context() as patched, pytest.raises(HTTPException) as failed:
        await _from_the_marketplace(w, patched, "1.1.0", after=_method("on_upgrade", *RAISES))
    assert failed.value.status_code == 400
    assert "so the update was undone" in failed.value.detail
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == (before, False, "1.0.0")

    await w.db.refresh(w.person)
    await w.db.refresh(w.org)
    after = "disabled" if before == "disabled" else "installed"
    answer = await _from_the_marketplace(
        w, monkeypatch, "1.1.0", after=_method("on_upgrade", NOTES_FROM)
    )
    assert (answer["status"], answer["version"]) == (after, "1.1.0")
    assert await _installed_calls(w) == ["1.0.0", "from 1.0.0"]
    assert bool(_runs_for(w)) is (after == "installed")


@pytest.mark.parametrize("fails", [NO_START, _method("on_start", BAD_SQL)])
async def test_a_plugin_in_error_that_does_not_start_can_still_be_updated(
    world, monkeypatch, fails
) -> None:
    """E904: enabled for everyone, it read "installed" and did not start, and the update to
    the same version, which repairs it, was refused: already on it."""
    w = world
    org = w.org.id  # the failed enable's rollback expires the rows
    await w.loader.install_plugin(_archive("1.0.0", after=fails), w.db, w.person.id)
    row = await _row(w)
    row.status, row.is_active = "error", False
    await w.db.commit()
    with monkeypatch.context() as patched:
        _may_change_plugins(patched, everywhere=True)
        user = CurrentUser(w.person, permissions=[])
        with pytest.raises(HTTPException) as failed:
            await endpoints.enable_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
    assert failed.value.status_code == 500
    assert "is in error again (update it" in failed.value.detail
    assert await _audited(w) == [("enable", "1.0.0")]
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == ("error", False, "1.0.0")

    await w.db.refresh(w.person)
    await w.db.refresh(w.org)
    answer = await _from_the_marketplace(w, monkeypatch, "1.0.0", route="upgrade_from_marketplace")
    assert answer["status"] == "upgraded"
    assert (await _row(w)).status == "installed"
    assert org in _runs_for(w)


@pytest.mark.parametrize("damage", ["code", "files"])
async def test_a_disabled_plugin_that_cannot_be_loaded_can_be_updated(
    world, monkeypatch, damage
) -> None:
    """E904: turned off for everyone, then enabled when its code no longer loads, it read
    "installed", ran nowhere, and the update to the same version was refused."""
    w = world
    org = w.org.id  # the failed enable's rollback expires the rows
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    row = await _row(w)
    row.status, row.is_active = "disabled", False
    await w.db.commit()
    w.loader._loaded.pop(PLUGIN)  # as after a restart, which loads no disabled plugin
    folder = loader_module.PLUGIN_DIR / PLUGIN
    if damage == "code":
        (folder / "plugin.py").write_text('raise RuntimeError("damaged")', encoding="utf-8")
    else:
        loader_module.shutil.rmtree(folder)
    with monkeypatch.context() as patched:
        _may_change_plugins(patched, everywhere=True)
        user = CurrentUser(w.person, permissions=[])
        with pytest.raises(HTTPException) as failed:
            await endpoints.enable_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
    assert failed.value.status_code == 500
    assert "is in error (update it, or uninstall it" in failed.value.detail
    assert await _audited(w) == [("enable", "1.0.0")]
    row = await _row(w)
    assert (row.status, row.is_active) == ("error", False)

    await w.db.refresh(w.person)
    await w.db.refresh(w.org)
    answer = await _from_the_marketplace(w, monkeypatch, "1.0.0", route="upgrade_from_marketplace")
    assert answer["status"] == "upgraded"
    assert org in _runs_for(w)


async def test_an_enable_that_failed_leaves_what_came_meanwhile(world, monkeypatch) -> None:
    """Only the row as the enable left it goes back to "error": not one that an update has
    repaired while it started."""
    w = world
    await _left_in_error(w)
    _may_change_plugins(monkeypatch, everywhere=True)

    async def _overtaken(*_args: Any, **_kwargs: Any) -> bool:
        row = await _row(w)
        row.version = "1.1.0"
        await w.db.commit()
        raise RuntimeError("on_start")

    monkeypatch.setattr(endpoints, "_start_plugin_everywhere", _overtaken)
    user = CurrentUser(w.person, permissions=[])
    with pytest.raises(HTTPException):
        await endpoints.enable_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
    row = await _row(w)
    assert (row.status, row.version) == ("installed", "1.1.0")


@pytest.mark.parametrize(("before", "after"), [("disabled", "disabled"), ("installed", "error")])
async def test_a_failed_recovery_leaves_a_disabled_plugin_off(
    world, monkeypatch, before, after
) -> None:
    """E904: turned off for everyone, it became "error" when an update of it and the way
    back both failed, and the next update, which repaired it, switched it on."""
    w = world
    person = w.person.id  # the failed update's rollback expires the rows
    await w.loader.install_plugin(_archive("1.0.0"), w.db, person)
    row = await _row(w)
    row.status, row.is_active = before, before == "installed"
    await w.db.commit()

    remove = loader_module.shutil.rmtree

    def _denied(path: Any, *args: Any, **kwargs: Any) -> None:
        if path == loader_module.PLUGIN_DIR / PLUGIN:
            raise PermissionError(f"denied: {path}")
        remove(path, *args, **kwargs)

    broken = _archive("2.0.0", after='raise RuntimeError("broken build")')
    with monkeypatch.context() as patched:
        patched.setattr(loader_module.shutil, "rmtree", _denied)
        with pytest.raises(Exception, match="broken build"):
            await w.loader.upgrade_plugin(PLUGIN, broken, w.db, person)
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == (after, False, "1.0.0")

    record = await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, person)
    await endpoints._start_unless_disabled(PLUGIN, w.db, None, record, replace_routes=True)
    on = after == "error"
    assert (record.version, record.is_active) == ("1.1.0", on)
    assert record.status == ("installed" if on else "disabled")
    assert bool(_runs_for(w)) is on


# ── E951 ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("name", "damaged", "says"),
    [
        ("plugin.yaml", None, "The plugin.yaml of 'install-probe' is missing or not valid"),
        ("plugin.yaml", "id: [", "The plugin.yaml of 'install-probe' is missing or not valid"),
        ("plugin.py", "import os", "attempted to import blocked module: os"),
    ],
    ids=["no plugin.yaml", "invalid plugin.yaml", "refused import"],
)
async def test_an_enable_of_a_plugin_whose_files_are_refused_leaves_it_in_error(
    world, monkeypatch, name, damaged, says
) -> None:
    """E951: enabled for everyone it read "installed", ran nowhere, and the update to the same
    version, which repairs it, was refused. The page offers Enable for one in "error" too."""
    w = world
    org = w.org.id  # the failed enable's rollback expires the rows
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    await _set_on_another_worker(w, "disabled")
    w.loader._loaded.pop(PLUGIN)  # as after a restart, which loads no disabled plugin
    file = loader_module.PLUGIN_DIR / PLUGIN / name
    good = file.read_bytes()
    file.unlink()
    if damaged is not None:
        file.write_text(damaged, encoding="utf-8")
    _may_change_plugins(monkeypatch, everywhere=True)
    user, request = CurrentUser(w.person, permissions=[]), SimpleNamespace(app=None)
    with pytest.raises(HTTPException) as failed:
        await endpoints.enable_plugin(PLUGIN, request, user, w.db)
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == ("error", False, "1.0.0")
    assert failed.value.status_code == 500
    assert says in failed.value.detail
    assert "is in error (update it, or uninstall it" in failed.value.detail
    assert str(loader_module.PLUGIN_DIR) not in failed.value.detail

    file.write_bytes(good)
    await w.db.refresh(w.person)
    await w.db.refresh(w.org)
    answer = await endpoints.enable_plugin(PLUGIN, request, user, w.db)
    assert (answer.status, answer.is_active) == ("installed", True)
    assert org in _runs_for(w)


# ── E982 ─────────────────────────────────────────────────────────────────────


def _starts_again_after(seconds: float) -> str:
    return _method(
        "on_start",
        "import asyncio",
        "self.starts = getattr(self, 'starts', 0) + 1",
        f"await asyncio.sleep({seconds} if self.starts > 1 else 0)",
        "await super().on_start(organization_id, db)",
    )


async def test_the_hooks_of_an_update_share_one_limit(world, monkeypatch) -> None:
    """E982: on_stop, on_upgrade and the on_start of the version put back had 30 s each. The
    web server gives up at 60 s, so the page never got the answer. The old version, which
    has only its share left here, is started by the next reconcile pass."""
    w = world
    person, org = w.person.id, w.org.id  # the failed update's rollback expires the rows
    limits = {
        "STOP_HOOK_SECONDS": 1.0,
        "STOP_CANCEL_SECONDS": 0.2,
        "START_AGAIN_SECONDS": 1.2,
        "UPGRADE_HOOK_SECONDS": 1.8,
        "UPGRADE_STOP_SECONDS": 0.3,
        "START_AGAIN_SHARE": 0.4,
    }
    with monkeypatch.context() as patched:
        for name, seconds in limits.items():
            patched.setattr(loader_module, name, seconds, raising=False)
        patched.setattr(loader_module.supervisor, "DEFAULT_TIMEOUT_SECONDS", 1.2)
        hang = _method("on_stop", "import asyncio", "await asyncio.sleep(4)")
        old = _starts_again_after(4) + "\n" + hang
        await w.loader.install_plugin(_archive("1.0.0", after=old), w.db, person)
        await w.loader.start_for_org(PLUGIN, org, w.db)
        new = _archive("1.1.0", after=_method("on_upgrade", *IS_CUT_OFF))
        started = time.monotonic()
        with pytest.raises(PluginLoadError) as failed:
            await w.loader.upgrade_plugin(PLUGIN, new, w.db, person)
        took = time.monotonic() - started
        assert took < 2.9
        assert str(failed.value).endswith("Version 1.0.0 is back and starts again shortly.")
        row = await _row(w)
        assert (row.status, row.is_active, row.version) == ("installed", True, "1.0.0")
        assert _runs_for(w) == []
        await reconcile_plugins(w.db, FastAPI(), w.loader)
        assert _runs_for(w) == [org]

    # The real ones, with the wait for a hook that goes on though it was cancelled. A step
    # after such an on_stop still has most of the 30 s it is documented to have.
    m = loader_module
    assert m.UPGRADE_HOOK_SECONDS + m.STOP_CANCEL_SECONDS < 60
    stop = m.UPGRADE_STOP_SECONDS + m.STOP_CANCEL_SECONDS
    assert m.UPGRADE_HOOK_SECONDS - stop - m.START_AGAIN_SHARE >= 25


async def test_a_version_put_back_early_has_the_rest_of_the_time_to_start(
    world, monkeypatch
) -> None:
    """E982: one that is slow to start is not cut off at its share when the update failed at
    once: it runs again when the page gets the answer."""
    w = world
    person, org = w.person.id, w.org.id  # the failed update's rollback expires the rows
    monkeypatch.setattr(loader_module, "UPGRADE_HOOK_SECONDS", 10.0, raising=False)
    monkeypatch.setattr(loader_module, "START_AGAIN_SHARE", 0.1, raising=False)
    old = _archive("1.0.0", after=_starts_again_after(0.5))
    await w.loader.install_plugin(old, w.db, person)
    await w.loader.start_for_org(PLUGIN, org, w.db)
    new = _archive("1.1.0", after=_method("on_upgrade", *RAISES))
    with pytest.raises(PluginLoadError, match="Version 1.0.0 runs again.$"):
        await w.loader.upgrade_plugin(PLUGIN, new, w.db, person)
    assert _runs_for(w) == [org]


# ── E986 ─────────────────────────────────────────────────────────────────────

SLEEPS_ON = (
    "now = asyncio.get_running_loop().time",
    "until = now() + 2.5",
    "while now() < until:",
    "    try:",
    "        await asyncio.sleep(until - now())",
    "    except asyncio.CancelledError:",
    "        pass",
)
ASKS_ON = ("try:", "    await asyncio.sleep(5)", "except asyncio.CancelledError:", "    pass")
ASKS_THE_SDK = "settings.get('limit')"


async def _is_connected(pid: int) -> bool:
    engine = create_test_engine()
    here = text("SELECT count(*) FROM pg_stat_activity WHERE pid = :pid")
    for _ in range(20):
        async with engine.connect() as connection:
            if not await connection.scalar(here, {"pid": pid}):
                return False
        await asyncio.sleep(0.05)
    return True


@pytest.mark.parametrize(
    ("change", "goes_on", "query"),
    [
        ("disable", SLEEPS_ON, "db.execute(text('SELECT 1'))"),
        ("disable", ASKS_ON, "db.execute(text('SELECT pg_sleep(2)'))"),
        ("update", SLEEPS_ON, "db.execute(text('SELECT 1'))"),
        ("disable elsewhere", SLEEPS_ON, "db.execute(text('SELECT 1'))"),
        ("disable", SLEEPS_ON, ASKS_THE_SDK),
        ("disable elsewhere", SLEEPS_ON, ASKS_THE_SDK),
    ],
    ids=[
        "disable",
        "disable, in a query",
        "update",
        "disable elsewhere",
        "disable, through the SDK",
        "disable elsewhere, through the SDK",
    ],
)
async def test_an_on_stop_that_goes_on_loses_its_connection(
    world, monkeypatch, change, goes_on, query
) -> None:
    """E986: one that ignored its cancel kept its database connection until it ended by
    itself, and a few disables of such a plugin left the API without any. It gets no other
    one either. On the other workers, which a reconcile pass tells of the disable, it was
    not even cancelled. cd3e1f51c: through the SDK it went on in the session of its start."""
    w = world
    for module in (loader_module, endpoints, reconcile):
        monkeypatch.setattr(module, "STOP_HOOK_SECONDS", 0.2, raising=False)
        monkeypatch.setattr(module, "STOP_CANCEL_SECONDS", 0.2, raising=False)
    monkeypatch.setattr(reconcile, "STEP_SECONDS", 0.4)
    on_stop = _method(
        "on_stop",
        "import asyncio",
        "settings = self.ctx.settings",
        "self.pid = (await db.execute(text('SELECT pg_backend_pid()'))).scalar()",
        *goes_on,
        "try:",
        f"    await {query}",
        "    self.asked = 'answered'",
        "except Exception:",
        "    self.asked = 'refused'",
    )
    await w.loader.install_plugin(_archive("1.0.0", after=on_stop), w.db, w.person.id)
    await w.loader.start_for_org(PLUGIN, w.org.id, w.db)
    runtime = w.loader.get_active_for_org(PLUGIN, w.org.id)
    if change == "disable":
        _may_change_plugins(monkeypatch, everywhere=True)
        user = CurrentUser(w.person, permissions=[])
        await endpoints.disable_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
    elif change == "update":
        await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, w.person.id)
    else:
        await _set_on_another_worker(w, "disabled")
        await reconcile_plugins(w.db, FastAPI(), w.loader, async_session_factory)
    connected = await _is_connected(runtime.pid)
    for _ in range(80):
        if hasattr(runtime, "asked"):
            break
        await asyncio.sleep(0.05)
    assert (connected, runtime.asked) == (False, "refused")


@pytest.mark.parametrize("change", ["disable", "update", "disable elsewhere"])
async def test_what_an_on_stop_wrote_is_kept(world, monkeypatch, change) -> None:
    """E1026: its session was closed without a commit after a disable, on the worker that
    served it and on the others. After an update or an uninstall it was kept."""
    w = world
    async with async_session_factory() as notes:
        await notes.execute(text("CREATE TABLE stop_notes (v text)"))
        await notes.commit()
    try:
        on_stop = _method(
            "on_stop", "await db.execute(text(\"INSERT INTO stop_notes VALUES ('stopped')\"))"
        )
        await w.loader.install_plugin(_archive("1.0.0", after=on_stop), w.db, w.person.id)
        await w.loader.start_for_org(PLUGIN, w.org.id, w.db)
        if change == "disable":
            _may_change_plugins(monkeypatch, everywhere=True)
            user = CurrentUser(w.person, permissions=[])
            await endpoints.disable_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
        elif change == "update":
            await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, w.person.id)
        else:
            await _set_on_another_worker(w, "disabled")
            await reconcile_plugins(w.db, FastAPI(), w.loader, async_session_factory)
        async with async_session_factory() as notes:
            kept = list((await notes.execute(text("SELECT v FROM stop_notes"))).scalars())
        assert kept == ["stopped"]
    finally:
        async with async_session_factory() as notes:
            await notes.execute(text("DROP TABLE stop_notes"))
            await notes.commit()


async def test_what_an_on_start_wrote_after_an_undone_update_is_kept(world) -> None:
    """E1026, the other half: the update's last rollback took it along."""
    w = world
    org, person = w.org.id, w.person.id
    old = _archive("1.0.0", after=_method("on_start", *NOTES_ITS_START))
    await w.loader.install_plugin(old, w.db, person)
    await w.loader.start_for_org(PLUGIN, org, w.db)
    await w.db.rollback()  # of that start: what counts is the one after the update
    new = _archive("1.1.0", after=_method("on_upgrade", "raise RuntimeError('no')"))
    with pytest.raises(PluginLoadError, match="runs again"):
        await w.loader.upgrade_plugin(PLUGIN, new, w.db, person)
    assert _runs_for(w) == [org]
    assert await _installed_calls(w) == ["1.0.0", str(org)]


@pytest.mark.parametrize("started_by", ["a pass", "the API's start"])
async def test_what_an_on_start_wrote_is_kept(world, monkeypatch, started_by) -> None:
    """E1026, the other half: nothing committed it but an install or an enable, whose request
    did at its end."""
    w = world
    org, person = w.org.id, w.person.id
    async with async_session_factory() as notes:
        await notes.execute(text("CREATE TABLE start_notes (v text)"))
        await notes.commit()
    try:
        note = "await db.execute(text(\"INSERT INTO start_notes VALUES ('started')\"))"
        on_start = _method("on_start", "await super().on_start(organization_id, db)", note)
        await w.loader.install_plugin(_archive("1.0.0", after=on_start), w.db, person)
        if started_by == "a pass":
            await reconcile_plugins(w.db, FastAPI(), w.loader, async_session_factory)
        else:
            monkeypatch.setattr(main, "plugin_loader", w.loader)
            async with async_session_factory() as own:
                assert await main._start_plugin_for(PLUGIN, [org], own)
        assert org in _runs_for(w)
        async with async_session_factory() as notes:
            kept = (await notes.execute(text("SELECT v FROM start_notes"))).scalars()
            assert set(kept) == {"started"}
    finally:
        async with async_session_factory() as notes:
            await notes.execute(text("DROP TABLE start_notes"))
            await notes.commit()


async def test_one_failed_start_does_not_fail_the_next_when_the_api_starts(
    world, monkeypatch
) -> None:
    """They share a session, and nothing rolled it back after a database error."""
    w = world
    first = "\n".join(
        [
            "    starts = []",
            _method(
                "on_start",
                "self.starts.append(organization_id)",
                "wrong = 'no_such_table' if len(self.starts) == 1 else 'pg_class'",
                "await db.execute(text('SELECT 1 FROM ' + wrong + ' LIMIT 1'))",
            ),
        ]
    )
    await w.loader.install_plugin(_archive("1.0.0", after=first), w.db, w.person.id)
    monkeypatch.setattr(main, "plugin_loader", w.loader)
    orgs = [uuid4(), uuid4()]
    async with async_session_factory() as own:
        assert not await main._start_plugin_for(PLUGIN, orgs, own)
    assert _runs_for(w) == orgs[1:]


def test_routes_that_cannot_be_mounted_are_said_and_do_not_raise(monkeypatch) -> None:
    """At a start of the API the fault of one plugin ended the step that starts all of them."""

    class _Loader:
        def register_plugin_routes(self, _app: Any, plugin_id: str) -> None:
            if plugin_id == "faulty":
                raise NameError("Later")

    monkeypatch.setattr(main, "plugin_loader", _Loader())
    loaded = ["faulty", "sound"]
    assert [p for p in loaded if main._mount_plugin(FastAPI(), p)] == ["sound"]


async def test_an_on_stop_that_hangs_does_not_hold_the_end_of_the_api(world, monkeypatch) -> None:
    """One that hung kept every later step of the stop from running, until the process was
    killed."""
    w = world
    monkeypatch.setattr(loader_module, "UPGRADE_STOP_SECONDS", 0.2)
    monkeypatch.setattr(loader_module, "STOP_CANCEL_SECONDS", 0.2)
    await _runs_for_two(w, _method("on_stop", *IGNORES_THE_CANCEL))
    started = time.monotonic()
    await w.loader.stop_all_plugins()
    assert time.monotonic() - started < 1.6
    assert _runs_for(w) == []


async def test_what_an_on_stop_wrote_is_kept_when_the_api_ends(world) -> None:
    """E1026: all on_stop hooks shared one session there, which was closed without a commit."""
    w = world
    async with async_session_factory() as notes:
        await notes.execute(text("CREATE TABLE stop_notes (v text)"))
        await notes.commit()
    try:
        on_stop = _method(
            "on_stop", "await db.execute(text(\"INSERT INTO stop_notes VALUES ('stopped')\"))"
        )
        await _runs_for_two(w, on_stop)
        await w.loader.stop_all_plugins()
        assert _runs_for(w) == []
        async with async_session_factory() as notes:
            kept = list((await notes.execute(text("SELECT v FROM stop_notes"))).scalars())
        assert kept == ["stopped", "stopped"]
    finally:
        async with async_session_factory() as notes:
            await notes.execute(text("DROP TABLE stop_notes"))
            await notes.commit()


@pytest.mark.parametrize("change", ["the API ends", "disable"])
async def test_stops_at_the_same_time_do_not_share_a_session(world, monkeypatch, change) -> None:
    """cd3e1f51c: the SDK worked in the session of the start, one for all plugins when the API
    starts. Of two on_stop hooks that asked it something at the same time, one failed, and
    what it was to write was lost."""
    w = world
    async with async_session_factory() as notes:
        await notes.execute(text("CREATE TABLE stop_notes (v text)"))
        await notes.commit()
    try:
        on_stop = _method(
            "on_stop",
            "await self.ctx.settings.get('limit')",
            "await db.execute(text(\"INSERT INTO stop_notes VALUES ('stopped')\"))",
        )
        await _runs_for_two(w, on_stop)
        if change == "disable":
            _may_change_plugins(monkeypatch, everywhere=True)
            user = CurrentUser(w.person, permissions=[])
            await endpoints.disable_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
        else:
            await w.loader.stop_all_plugins()
        async with async_session_factory() as notes:
            kept = list((await notes.execute(text("SELECT v FROM stop_notes"))).scalars())
        assert kept == ["stopped", "stopped"]
    finally:
        async with async_session_factory() as notes:
            await notes.execute(text("DROP TABLE stop_notes"))
            await notes.commit()


@pytest.mark.parametrize("started_by", ["an enable", "a pass", "the API's start"])
async def test_a_start_whose_writes_cannot_be_committed_is_taken_back(
    world, monkeypatch, started_by
) -> None:
    """cd3e1f51c: a duplicate that on_start adds shows only in the commit, and the runtime was
    published before it. The start was reported as failed, and the plugin ran."""
    w = world
    org = w.org.id  # the failed start's rollback expires the rows
    hooks = [
        "    stops = []",
        _method("on_start", "db.add_all(self.twice())"),
        _method("on_stop", "self.stops.append(organization_id)"),
    ]
    await w.loader.install_plugin(_archive("1.0.0", after="\n".join(hooks)), w.db, w.person.id)
    plugin_class, slug = w.loader._plugin_classes[PLUGIN], uuid4().hex
    plugin_class.twice = staticmethod(lambda: [Organization(name=n, slug=slug) for n in "ab"])
    if started_by == "an enable":
        await _set_on_another_worker(w, "disabled")
        await _row(w)
        _may_change_plugins(monkeypatch, everywhere=True)
        user = CurrentUser(w.person, permissions=[])
        with pytest.raises(HTTPException, match="is switched on, but it did not start"):
            await endpoints.enable_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
    elif started_by == "a pass":
        counts = await reconcile_plugins(w.db, FastAPI(), w.loader, async_session_factory)
        assert (counts["started"], counts["failed"]) == (0, len(plugin_class.stops))
    else:
        monkeypatch.setattr(main, "plugin_loader", w.loader)
        async with async_session_factory() as own:
            assert not await main._start_plugin_for(PLUGIN, [org], own)
    assert _runs_for(w) == []
    assert org in plugin_class.stops


async def _more_organizations(w, count: int) -> list[Any]:
    more = [Organization(name=f"more {n}", slug=uuid4().hex) for n in range(count)]
    w.db.add_all(more)
    await w.db.commit()
    return [org.id for org in more]


@pytest.mark.parametrize("started_by", ["the API's start", "one enable", "an enable for everyone"])
async def test_a_failed_start_is_taken_back_though_the_rollback_fails(
    world, monkeypatch, started_by
) -> None:
    """69d4db1a5: a rollback that raised, as when the database goes away, came before the
    stop. The runtime ran on though its start was reported as failed, and when the API
    starts, no plugin after it was started."""
    w = world
    orgs = [w.org.id, *await _more_organizations(w, 2)]
    hooks = [
        "    starts = []",
        _method(
            "on_start",
            "self.starts.append(organization_id)",
            "if len(self.starts) == 2:",
            "    db.add_all(self.twice())",
        ),
    ]
    await w.loader.install_plugin(_archive("1.0.0", after="\n".join(hooks)), w.db, w.person.id)
    plugin_class, slug = w.loader._plugin_classes[PLUGIN], uuid4().hex
    plugin_class.twice = staticmethod(lambda: [Organization(name=n, slug=slug) for n in "ab"])
    monkeypatch.setattr(main, "plugin_loader", w.loader)
    rollback = w.db.rollback

    async def _rollback() -> None:
        await rollback()
        raise ConnectionError("the database went away")

    with monkeypatch.context() as patched:
        patched.setattr(w.db, "rollback", _rollback)
        if started_by == "the API's start":
            assert not await main._start_plugin_for(PLUGIN, orgs, w.db)
        elif started_by == "one enable":
            await endpoints._start_plugin_for_org(PLUGIN, orgs[0], w.db)
            with pytest.raises(IntegrityError):
                await endpoints._start_plugin_for_org(PLUGIN, orgs[1], w.db)
        else:
            with pytest.raises(IntegrityError):
                await endpoints._start_plugin_everywhere(PLUGIN, w.db)
    run = {
        "the API's start": [orgs[0], orgs[2]],
        "one enable": orgs[:1],
        "an enable for everyone": [],
    }
    assert _runs_for(w) == run[started_by]


async def test_an_enable_that_fails_stops_only_what_it_started(world, monkeypatch) -> None:
    """69d4db1a5: a plugin that ran already was stopped for the organizations before the one
    whose start failed, until the next reconcile pass."""
    w = world
    hooks = [
        "    starts, stops = [], []",
        _method(
            "on_start",
            "self.starts.append(organization_id)",
            "assert len(self.starts) != 4, 'no licence'",
        ),
        _method("on_stop", "self.stops.append(organization_id)"),
    ]
    orgs = await _runs_for_two(w, "\n".join(hooks))
    before = [w.loader.get_active_for_org(PLUGIN, org) for org in orgs]
    await _more_organizations(w, 2)
    _may_change_plugins(monkeypatch, everywhere=True)
    user = CurrentUser(w.person, permissions=[])
    with pytest.raises(HTTPException, match="is switched on, but it did not start"):
        await endpoints.enable_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
    assert [w.loader.get_active_for_org(PLUGIN, org) for org in orgs] == before
    # The one it started, and the one whose start failed.
    stops = before[0].stops
    assert len(stops) == 2 and not set(stops) & set(orgs)
    assert _runs_for(w) == orgs


@pytest.mark.parametrize(
    "hangs",
    [
        ("import asyncio", "await asyncio.sleep(4)"),
        ("raise RuntimeError('no licence')",),
    ],
    ids=["on_start", "the on_stop of a failed start"],
)
async def test_a_plugin_that_hangs_does_not_hold_the_start_of_the_api(
    world, monkeypatch, hangs
) -> None:
    """69d4db1a5: neither had a limit there, and nothing after it was started, the API's
    routes included. A reconcile pass starts what was cut off, and what was not reached."""
    w = world
    monkeypatch.setattr(loader_module, "START_AGAIN_SHARE", 0.3)
    monkeypatch.setattr(loader_module, "STOP_CANCEL_SECONDS", 0.2)
    orgs = [w.org.id, *await _more_organizations(w, 1)]
    on_start = (
        "self.starts.append(organization_id)",
        "if len(self.starts) == 1:",
        *(f"    {line}" for line in hangs),
    )
    hooks = [
        "    starts = []",
        _method("on_start", *on_start),
        _method("on_stop", *IGNORES_THE_CANCEL),
    ]
    await w.loader.install_plugin(_archive("1.0.0", after="\n".join(hooks)), w.db, w.person.id)
    w.loader._hooks_until.clear()  # as in a new process
    monkeypatch.setattr(main, "plugin_loader", w.loader)
    async with async_session_factory() as own:
        started = time.monotonic()
        assert not await main._start_plugin_for(PLUGIN, orgs, own)
        assert time.monotonic() - started < 1.8
        assert (await own.execute(text("SELECT 1"))).scalar() == 1  # for the next plugin
    assert _runs_for(w) == []
    await reconcile_plugins(w.db, FastAPI(), w.loader)
    assert set(orgs) <= set(_runs_for(w))


async def test_a_start_that_a_stop_overtook_is_stopped_as_any_other(world, monkeypatch) -> None:
    """69d4db1a5: its on_stop had no limit either. It still finds what its on_start wrote,
    and that is kept."""
    w = world
    monkeypatch.setattr(loader_module, "STOP_HOOK_SECONDS", 0.5)
    monkeypatch.setattr(loader_module, "STOP_CANCEL_SECONDS", 0.2)
    table = f"start_notes_{uuid4().hex}"
    async with async_session_factory() as notes:
        await notes.execute(text(f"CREATE TABLE {table} (v text)"))
        await notes.commit()
    try:
        found = f"(await db.execute(text('SELECT v FROM {table}'))).scalars().all()"
        write = f"await db.execute(text(\"INSERT INTO {table} VALUES ('started')\"))"
        hooks = [
            "    found = []",
            _method("on_start", write, "self.overtake(organization_id)"),
            _method("on_stop", f"self.found.extend({found})", *IGNORES_THE_CANCEL),
        ]
        archive = _archive("1.0.0", after="\n".join(hooks))
        await w.loader.install_plugin(archive, w.db, w.person.id)
        plugin_class = w.loader._plugin_classes[PLUGIN]
        plugin_class.overtake = staticmethod(lambda org: w.loader.detach_for_org(PLUGIN, org))
        async with async_session_factory() as own:
            started = time.monotonic()
            with pytest.raises(loader_module.PluginStartSuperseded):
                await w.loader.start_for_org(PLUGIN, w.org.id, own)
            assert time.monotonic() - started < 2
        assert plugin_class.found == ["started"]
        async with async_session_factory() as notes:
            kept = (await notes.execute(text(f"SELECT v FROM {table}"))).scalars().all()
        assert kept == ["started"]
    finally:
        async with async_session_factory() as notes:
            await notes.execute(text(f"DROP TABLE {table}"))
            await notes.commit()


# ── E1040 ────────────────────────────────────────────────────────────────────


@pytest.fixture
def healthy():
    """No failures counted before the test, or left after it."""
    loader_module.supervisor.reset(PLUGIN)
    yield loader_module.supervisor
    loader_module.supervisor.reset(PLUGIN)


#: Routes and an AI tool that use the SDK as their caller, or fail by themselves.
ASKS_AS_THE_CALLER = "\n".join(
    [
        "    def get_router(self):",
        "        from fastapi import APIRouter",
        "        router = APIRouter()",
        "        @router.post('/scan')",
        "        async def scan():",
        "            return len(await self.ctx.devices.list())",
        "        @router.post('/device')",
        "        async def device(data: dict):",
        "            return await self.ctx.devices.register_device(data)",
        "        @router.post('/alert')",
        "        async def alert(data: dict):",
        "            return await self.ctx.alerts.create(**data)",
        "        return router",
        _method(
            "on_start",
            "await super().on_start(organization_id, db)",
            "from fastapi import HTTPException",
            "async def ask(how='read', **_kwargs):",
            "    if how == 'times out':",
            "        raise TimeoutError('the licence server did not answer')",
            "    if how == 'other site':",
            "        raise HTTPException(status_code=404, detail='Not found')",
            "    return dict(devices=len(await self.ctx.devices.list()))",
            "self.register_ai_tool('ask', 'd', dict(), ask, permission='device:read')",
        ),
    ]
)


MAY = ["devices.read", "devices.register", "alerts.write"]
DECLARED = [{"code": code, "name": code} for code in MAY]


def _person(w, *permissions: str) -> CurrentUser:
    member = User(
        id=uuid4(), email="m@example.com", organization_id=w.org.id, role="viewer", is_active=True
    )
    return CurrentUser(member, permissions=list(permissions))


async def _served(w, archive: bytes, who: Any) -> AsyncClient:
    """The plugin's routes, used by whom ``who`` gives for each request."""
    await w.loader.install_plugin(archive, w.db, w.person.id)
    await w.loader.start_for_org(PLUGIN, w.org.id, w.db)
    app = FastAPI()
    app.dependency_overrides[get_current_user_optional] = who
    app.dependency_overrides[get_session] = lambda: w.db
    w.loader.register_plugin_routes(app, PLUGIN)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    return AsyncClient(transport=transport, base_url=f"http://test/api/v1/{PLUGIN}")


async def test_a_caller_who_may_not_does_not_switch_the_plugin_off(world, healthy) -> None:
    """E1040: the SDK's refusal was a 500 and a failure of the plugin. After five of them it
    was paused for everybody."""
    w = world
    archive = _archive("1.0.0", after=ASKS_AS_THE_CALLER, permissions=DECLARED)
    who = [_person(w)]
    async with await _served(w, archive, lambda: who[0]) as client:
        refused = [await client.post("/scan") for _ in range(7)]
        who[0] = _person(w, "device:read")
        allowed = await client.post("/scan")
    assert [reply.status_code for reply in refused] == [403] * 7
    assert "device:read" in refused[0].json()["detail"]
    assert (allowed.status_code, allowed.json()) == (200, 0)
    assert healthy.health(PLUGIN).snapshot()["operations"]["route"]["errors"] == 0


async def test_a_permission_the_plugin_did_not_declare_is_its_failure(world, healthy) -> None:
    w = world
    archive = _archive("1.0.0", after=ASKS_AS_THE_CALLER)
    async with await _served(w, archive, lambda: _person(w, "device:read")) as client:
        assert (await client.post("/scan")).status_code == 500
    assert healthy.health(PLUGIN).snapshot()["operations"]["route"]["errors"] == 1


@pytest.mark.parametrize(
    ("asked", "code", "says"),
    [
        ("a site elsewhere", 404, "site_id does not belong"),
        ("an unknown device", 404, "device_id does not belong"),
        ("a taken external id", 409, "already in use by another device"),
        ("one device too many", 409, "device limit"),
        ("a blocked address", 422, "in a blocked range"),
        ("much metadata", 422, "Metadata exceeds"),
        ("no site", 422, "site_id is required"),
        ("a site that is no id", 422, "site_id is not a UUID"),
        ("a wrong severity", 422, "Invalid severity"),
    ],
)
async def test_what_a_person_asks_for_in_vain_is_no_failure_of_the_plugin(
    world, healthy, monkeypatch: pytest.MonkeyPatch, caplog, asked, code, says
) -> None:
    """E1040: each was a 500 that counted, and after five the plugin was paused for everybody.
    In a background run the value is the plugin's own: it counts, as the plain error. E1094:
    a site_id that is no UUID was left out of it. cd3e1f51c: the log said nothing."""
    w = world
    caplog.set_level("INFO", logger=loader_module.logger.name)

    @contextlib.asynccontextmanager
    async def _this_session():
        # One of its own would not see the rows of this test.
        token = sdk_module._plugin_session.set(w.db)
        try:
            yield w.db
        finally:
            sdk_module._plugin_session.reset(token)

    async def _nothing(*_a, **_k) -> None:
        return None

    monkeypatch.setattr(sdk_module, "plugin_session_scope", _this_session)
    monkeypatch.setattr(AlertSDK, "_notify", _nothing)
    monkeypatch.setattr(AlertSDK, "_publish_fired", _nothing)
    other = Organization(name="plugins 2", slug=uuid4().hex)
    w.db.add(other)
    await w.db.flush()
    here, there = (Site(name="s", slug=uuid4().hex, organization_id=o.id) for o in (w.org, other))
    w.db.add_all([here, there])
    await w.db.flush()
    taken = {"a taken external id": (there, [1]), "one device too many": (here, range(2, 1002))}
    site, numbers = taken.get(asked, (here, []))
    w.db.add_all(
        Device(name="d", site_id=site.id, device_type="switch", external_id=f"plugin.{PLUGIN}:{n}")
        for n in numbers
    )
    await w.db.commit()
    route, data = "/device", {"external_id": f"plugin.{PLUGIN}:1", "site_id": str(here.id)}
    if asked in ("an unknown device", "a wrong severity"):
        route, data = "/alert", {"title": "t", "message": "m"}
    good = dict(data)
    data |= {
        "a site elsewhere": {"site_id": str(there.id)},
        "an unknown device": {"device_id": str(uuid4())},
        "a blocked address": {"ip_address": "127.0.0.1"},
        "much metadata": {"metadata": {"text": "x" * 1_000_000}},
        "no site": {"site_id": None},
        "a site that is no id": {"site_id": "main"},
        "a wrong severity": {"severity": "loud"},
    }.get(asked, {})

    archive = _archive("1.0.0", after=ASKS_AS_THE_CALLER, permissions=DECLARED)
    async with await _served(w, archive, lambda: _person(w, "*")) as client:
        if asked not in taken:  # the rest of it is in order
            assert (await client.post(route, json=good)).status_code == 200
        replies = [await client.post(route, json=data) for _ in range(7)]
    assert [reply.status_code for reply in replies] == [code] * 7
    assert says in replies[0].json()["detail"]
    logged = [line for line in caplog.messages if f"{PLUGIN}: route {route} refused" in line]
    assert len(logged) == 7 and says in logged[0]
    operations = healthy.health(PLUGIN).snapshot()["operations"]
    assert operations["route"]["errors"] == 0

    plain = ValueError if code == 422 else PermissionError
    with pytest.raises(plain, match=says) as failed:
        async with healthy.guard(PLUGIN, "schedule"):
            if route == "/device":
                await DeviceSDK(PLUGIN, MAY, w.org.id, w.db).register_device(data)
            else:
                await AlertSDK(PLUGIN, MAY, w.org.id, w.db).create(**data)
    assert failed.type is plain
    assert healthy.health(PLUGIN).snapshot()["operations"]["schedule"]["errors"] == 1


@pytest.mark.parametrize(
    ("how", "says", "errors"),
    [
        ("read", "Caller lacks the device:read permission", 0),
        ("other site", "Not found", 0),
        ("times out", "encountered an internal error", 1),
    ],
)
async def test_an_ai_tool_says_why_it_gave_no_answer(world, healthy, how, says, errors) -> None:
    """E1040: a refusal counted here as well, and the assistant was told of an internal
    error. E1026: a request of the tool that timed out at once was the tool's time limit."""
    w = world
    archive = _archive("1.0.0", after=ASKS_AS_THE_CALLER, permissions=DECLARED)
    await w.loader.install_plugin(archive, w.db, w.person.id)
    await w.loader.start_for_org(PLUGIN, w.org.id, w.db)
    answer = await TOOL_REGISTRY[TOOL].handler(user=_person(w), db=None, how=how)
    assert says in answer["error"]
    assert healthy.health(PLUGIN).snapshot()["operations"]["ai_tool"]["errors"] == errors


# ── E933 ─────────────────────────────────────────────────────────────────────


async def test_routes_run_the_version_installed_again_on_another_worker(world) -> None:
    """E933: uninstalled here, and installed in a newer version on another worker. The routes
    mounted here cannot be taken out, and they went on with the old version's code."""
    w = world
    served = "\n".join(
        [
            "    def get_router(self):",
            "        from fastapi import APIRouter",
            "        router = APIRouter()",
            "        @router.get('/version')",
            "        async def version():",
            "            return self.answer()",
            "        return router",
            "    def answer(self):",
            "        return '{version}'",
        ]
    )
    app = FastAPI()
    app.dependency_overrides[get_current_user_optional] = lambda: CurrentUser(
        w.person, permissions=[]
    )
    app.dependency_overrides[get_session] = lambda: w.db

    async def _answer() -> Any:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            return (await client.get(f"/api/v1/{PLUGIN}/version")).json()

    old, new = (_archive(v, after=served.format(version=v)) for v in ("1.0.0", "2.0.0"))
    await w.loader.install_plugin(old, w.db, w.person.id)
    await w.loader.start_for_org(PLUGIN, w.org.id, w.db)
    w.loader.register_plugin_routes(app, PLUGIN)
    assert await _answer() == "1.0.0"

    await w.loader.uninstall_plugin(PLUGIN, w.db)
    await PluginLoader().install_plugin(new, w.db, w.person.id)
    await reconcile_plugins(w.db, app, w.loader)
    assert await _answer() == "2.0.0"
    assert not w.loader.restart_required(PLUGIN)


# ── E1620 ────────────────────────────────────────────────────────────────────

IN_ANOTHER_METHOD = """
    def get_router(self):
        from fastapi import APIRouter
        router = APIRouter()
        self.more_routes(router)
        return router
    def more_routes(self, router):
        @router.get('/version')
        async def version():
            return '{version}'
"""
ANOTHER_PATH = """
    def get_router(self):
        from fastapi import APIRouter
        router = APIRouter()
        self.more_routes(router)
        return router
    def more_routes(self, router):
        for path in ('/version', '/only-{version}'):
            router.add_api_route(path, self.version)
    async def version(self):
        return self.answer()
    def answer(self):
        return '{version}'
"""
A_METHOD_ITSELF = """
    def get_router(self):
        from fastapi import APIRouter
        router = APIRouter()
        router.add_api_route('/version', self.version)
        return router
    async def version(self):
        return '{version}'
"""
IN_A_ROUTER_INSIDE = """
    def get_router(self):
        from fastapi import APIRouter
        router = APIRouter()
        router.include_router(self.inside())
        return router
    def inside(self):
        from fastapi import APIRouter
        router = APIRouter()
        @router.get('/version', tags=['{version}'])
        async def version():
            return self.answer()
        return router
    def answer(self):
        return '{version}'
"""
THE_PREFIX_INSIDE = """
    def get_router(self):
        from fastapi import APIRouter
        router = APIRouter()
        self.put_inside(router)
        return router
    def put_inside(self, router):
        from fastapi import APIRouter
        inside = APIRouter()
        inside.add_api_route('/version', self.version)
        router.include_router(inside)
        router.include_router(inside, prefix='/in-{version}')
    async def version(self):
        return self.answer()
    def answer(self):
        return '{version}'
"""
WHAT_A_ROUTE_CALLS = """
    def get_router(self):
        from fastapi import APIRouter
        router = APIRouter()
        self.more_routes(router)
        return router
    def more_routes(self, router):
        @router.get('/version')
        async def version():
            return self.answer()
    def answer(self):
        return '{version}'
"""
#: E1637: what a route uses of the plugin's file goes on as it was mounted, too.
A_ROUTE = """
    def get_router(self):
        from fastapi import APIRouter
        router = APIRouter()
        @router.get('/version')
        async def version():
            return {answer}
        return router
"""
A_FUNCTION = A_ROUTE.replace("{answer}", "outer()") + """
def outer():
    return inner()
def inner():
    return '{version}'
"""
A_VALUE = A_ROUTE.replace("{answer}", "ANSWER") + """
ANSWER = '{version}'
"""
A_CLASS = A_ROUTE.replace("{answer}", "Answer().text()") + """
class Answer:
    def text(self):
        return '{version}'
"""
UNUSED = A_ROUTE.replace("{answer}", "'1.0.0'") + """
def nobody():
    return '{version}'
"""
A_CLASS_FURTHER_DOWN = A_ROUTE.replace("{answer}", "Answer().text()") + """
{lines}class Answer:
    def text(self):
        return 'the same'
"""
A_DATACLASS = A_ROUTE.replace("{answer}", "Answer().said") + """
from dataclasses import dataclass
@dataclass
class Answer:
    said: str = '{said}'
"""
A_TYPE_NOT_IMPORTED = A_ROUTE.replace("{answer}", "Answer().text()") + """
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from datetime import datetime
class Answer:
    asked: datetime{of}
    def text(self):
        return 'the same'
"""


@pytest.mark.parametrize(
    ("code", "answers", "restart"),
    [
        pytest.param(A_FUNCTION, "1.0.0", True, id="a function of the file"),
        pytest.param(A_VALUE, "1.0.0", True, id="a value of the file"),
        pytest.param(A_CLASS, "1.0.0", True, id="a class of the file"),
        pytest.param(UNUSED, "1.0.0", False, id="what no route uses"),
        pytest.param(A_CLASS_FURTHER_DOWN, "the same", False, id="a class further down"),
        pytest.param(
            A_DATACLASS.replace("{said}", "the same"), "the same", False, id="the same dataclass"
        ),
        pytest.param(
            A_DATACLASS.replace("{said}", "{version}"), "1.0.0", True, id="another dataclass"
        ),
        pytest.param(
            A_TYPE_NOT_IMPORTED.replace("{of}", ""),
            "the same",
            False,
            id="a type for the checker only",
        ),
        pytest.param(
            A_TYPE_NOT_IMPORTED.replace("{of}", "['{version}']"),
            "the same",
            True,
            id="another type for the checker only",
        ),
        pytest.param(IN_ANOTHER_METHOD, "1.0.0", True, id="another method"),
        pytest.param(ANOTHER_PATH, "2.0.0", True, id="another path"),
        pytest.param(A_METHOD_ITSELF, "1.0.0", True, id="a method itself"),
        pytest.param(IN_A_ROUTER_INSIDE, "2.0.0", True, id="a router inside"),
        pytest.param(THE_PREFIX_INSIDE, "2.0.0", True, id="its prefix"),
        pytest.param(WHAT_A_ROUTE_CALLS, "2.0.0", False, id="what a route calls"),
    ],
)
async def test_an_update_says_when_an_old_route_still_runs(
    world, code: str, answers: str, restart: bool
) -> None:
    """E1620: only the text of ``get_router`` was compared, and the page said that no restart
    was needed while routes that another method makes went on as they were."""
    w = world
    app = FastAPI()
    app.dependency_overrides[get_current_user_optional] = lambda: CurrentUser(
        w.person, permissions=[]
    )
    app.dependency_overrides[get_session] = lambda: w.db

    async def put_in(version: str) -> tuple[Any, bool]:
        lines = "" if version == "1.0.0" else "# one more line\n"
        archive = _archive(version, after=code.format(version=version, lines=lines))
        if PLUGIN not in w.loader.get_loaded():
            await w.loader.install_plugin(archive, w.db, w.person.id)
        else:
            await w.loader.upgrade_plugin(PLUGIN, archive, w.db, w.person.id)
        await w.loader.start_for_org(PLUGIN, w.org.id, w.db)
        w.loader.register_plugin_routes(app, PLUGIN)
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            answer = (await client.get(f"/api/v1/{PLUGIN}/version")).json()
        return answer, w.loader.restart_required(PLUGIN)

    first = "1.0.0" if "'the same'" not in code else "the same"
    assert await put_in("1.0.0") == (first, False)
    assert await put_in("2.0.0") == (answers, restart)
    # The routes that run are still those of 1.0.0.
    assert await put_in("1.0.0") == (first, False)


# ── E987 ─────────────────────────────────────────────────────────────────────


def _on_disk() -> tuple[str, list[str]]:
    manifest = json.loads((loader_module.PLUGIN_DIR / PLUGIN / "plugin.yaml").read_text())
    return manifest["version"], _folders()


async def _killed_in_an_update(w, monkeypatch, at: str, before: str = "installed") -> Any:
    """What an API process that ends in the update to 1.1.0 leaves: its files at that point,
    and the row as the update had marked it. The id of the person who did it."""
    person = w.person.id  # the failed update's rollback expires the rows
    await w.loader.install_plugin(_archive("1.0.0"), w.db, person)
    await _set_on_another_worker(w, before)
    left = loader_module.PLUGIN_DIR.with_name("left")

    async def _ends(*_args: Any, **_kwargs: Any) -> None:
        loader_module.shutil.copytree(loader_module.PLUGIN_DIR, left)
        raise RuntimeError("the process ends")

    with monkeypatch.context() as patched:
        if at == "its step":
            patched.setattr(loader_module, "run_upgrade_hook", _ends)
        else:
            patched.setattr(w.loader, "stop_plugin_everywhere", _ends)
        with pytest.raises(Exception, match="the process ends"):
            await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, person)
    loader_module.shutil.rmtree(loader_module.PLUGIN_DIR)
    left.rename(loader_module.PLUGIN_DIR)
    row = await _row(w)
    row.status = "upgrading"
    await w.db.commit()
    return person


@pytest.mark.parametrize("before", ["installed", "disabled"])
@pytest.mark.parametrize("at", ["its stop", "its step"])
async def test_a_start_undoes_an_update_that_ended_with_its_process(
    world, monkeypatch, at, before
) -> None:
    """E987: the plugin read "upgrading" for good and ran nowhere, with the new version's
    files in place, whose upgrade step had not been done."""
    w = world
    person = await _killed_in_an_update(w, monkeypatch, at, before)
    assert _on_disk()[0] == ("1.1.0" if at == "its step" else "1.0.0")

    fresh = PluginLoader()
    loaded = await fresh.load_all_plugins(w.db)

    row = await _row(w)
    on = before == "installed"
    assert (row.status, row.is_active, row.version) == (before, on, "1.0.0")
    assert _on_disk() == ("1.0.0", [PLUGIN])
    assert len(loaded) == on
    # The next update does the step from the version that is there.
    new = _archive("1.1.0", after=_method("on_upgrade", NOTES_FROM))
    await fresh.upgrade_plugin(PLUGIN, new, w.db, person)
    assert await _installed_calls(w) == ["1.0.0", "from 1.0.0"]
    assert (await _row(w)).status == before


async def test_an_interrupted_update_whose_old_files_are_gone_is_an_error(
    world, monkeypatch, caplog
) -> None:
    """E987: "error", which can be updated again, and not the new version without its step."""
    w = world
    person = await _killed_in_an_update(w, monkeypatch, "its step")
    [aside] = loader_module.PLUGIN_DIR.glob(f".{PLUGIN}-rollback-*")
    loader_module.shutil.rmtree(aside)
    fresh = PluginLoader()
    assert await fresh.load_all_plugins(w.db) == []
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == ("error", False, "1.0.0")
    assert "Version 1.0.0 is gone: update the plugin again" in caplog.text
    record = await fresh.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, person)
    assert (record.status, record.version) == ("installed", "1.1.0")


async def test_a_start_leaves_an_update_that_goes_on_alone(world, monkeypatch) -> None:
    """E987: an API process that starts while another one updates a plugin sees the same row
    and the same files as after one that ended. It must not touch them."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    hook, seen = loader_module.run_upgrade_hook, []

    async def _another_starts(*args: Any, **kwargs: Any) -> Any:
        loaded = await PluginLoader().load_all_plugins(w.db)
        seen.append((loaded, (await _row(w)).status, _on_disk()[0], len(_on_disk()[1])))
        return await hook(*args, **kwargs)

    monkeypatch.setattr(loader_module, "run_upgrade_hook", _another_starts)
    record = await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, w.person.id)
    assert seen == [([], "upgrading", "1.1.0", 2)]
    assert (record.status, record.version) == ("installed", "1.1.0")
    assert _on_disk() == ("1.1.0", [PLUGIN])


async def test_two_starts_do_not_undo_the_same_update(world, monkeypatch) -> None:
    """E987: the API's processes start together. The one that comes second leaves it alone."""
    w = world
    await _killed_in_an_update(w, monkeypatch, "its step")
    first = os.open(loader_module.PLUGIN_DIR / loader_module.LOCK_FILE, os.O_RDWR | os.O_CREAT)
    try:
        fcntl.flock(first, fcntl.LOCK_EX)
        assert await PluginLoader().load_all_plugins(w.db) == []
        assert (await _row(w)).status == "upgrading"
        assert _on_disk()[0] == "1.1.0"
    finally:
        os.close(first)
    assert len(await PluginLoader().load_all_plugins(w.db)) == 1
    assert _on_disk() == ("1.0.0", [PLUGIN])


@pytest.mark.parametrize(
    "why", [errno.EBADF, errno.EINVAL, errno.ENOLCK, errno.EOPNOTSUPP, errno.EACCES, errno.EROFS]
)
async def test_an_interrupted_update_is_undone_without_file_locks(
    world, monkeypatch, caplog, why
) -> None:
    """E1025: a file system can refuse the lock. The undo failed at every try, and the plugin
    could not be updated any more. That refusal does not say whether the update goes on, so
    a young one is left alone."""
    w = world
    await _killed_in_an_update(w, monkeypatch, "its step")
    flock = fcntl.flock

    def _no_exclusive_lock(folder: int, operation: int) -> None:
        if operation & fcntl.LOCK_EX:
            raise OSError(why, os.strerror(why))
        flock(folder, operation)

    monkeypatch.setattr(loader_module.fcntl, "flock", _no_exclusive_lock)
    here = PluginLoader()
    for age, state in ((14, "upgrading"), (16, "installed")):
        await w.db.execute(
            update(InstalledPlugin)
            .where(InstalledPlugin.plugin_id == PLUGIN)
            .values(updated_at=func.now() - timedelta(minutes=age))
            .execution_options(synchronize_session=False)
        )
        await w.db.commit()
        assert len(await here.load_all_plugins(w.db)) == (state == "installed")
        assert (await _row(w)).status == state
        assert _on_disk()[0] == ("1.0.0" if state == "installed" else "1.1.0")
    assert caplog.text.count("No lock can be had") == 1


async def test_an_update_on_another_host_is_not_undone(world, monkeypatch) -> None:
    """E1025: two hosts with one plugin folder on NFS, where a lock on a folder is one inside
    that host. Neither saw the other's, and a pass undid an update that was running."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    flock = fcntl.flock

    def _as_on_nfs(locked: int, operation: int) -> None:
        if not stat.S_ISDIR(os.fstat(locked).st_mode):
            flock(locked, operation)

    monkeypatch.setattr(loader_module.fcntl, "flock", _as_on_nfs)
    async with loader_module._update_under_way():
        await _set_on_another_worker(w, "upgrading")
        with pytest.raises(BlockingIOError):
            await PluginLoader().undo_interrupted_updates(w.db)
        assert (await _row(w)).status == "upgrading"
    await PluginLoader().undo_interrupted_updates(w.db)
    assert (await _row(w)).status == "disabled"  # as the row above has it: not active


async def test_the_lock_file_is_no_plugin(world) -> None:
    """E1025: it stays in the folder, beside the plugins."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, w.person.id)
    assert (loader_module.PLUGIN_DIR / loader_module.LOCK_FILE).is_file()
    assert w.loader.discover_installed_plugins() == [PLUGIN]
    await w.loader.uninstall_plugin(PLUGIN, w.db)
    assert w.loader.discover_installed_plugins() == []
    assert await PluginLoader().load_all_plugins(w.db) == []
    with pytest.raises(ValidationError, match="String should match pattern"):
        PluginManifest(id=loader_module.LOCK_FILE, name="x", version="1.0.0", class_name="X")


async def _row_state(w) -> tuple[str, bool, str]:
    row = await _row(w)
    return row.status, row.is_active, row.version


@pytest.mark.parametrize("change", ["enable", "disable"])
async def test_a_switch_for_everyone_leaves_an_update_its_mark(world, monkeypatch, change) -> None:
    """A global enable or disable ended the "upgrading" of an update on another worker: a
    second one could start beside it, and what a cut-off one had left was not found by the
    next pass, so the new files stayed without their step. Here the update begins while the
    switch waits for its turn. Once it is undone, the switch goes through."""
    w = world
    await _killed_in_an_update(w, monkeypatch, "its step")
    await _set_on_another_worker(w, "installed")
    await w.db.refresh(w.person)
    await _row(w)  # as this session read it, before the lock
    _may_change_plugins(monkeypatch, everywhere=True)

    async def _an_update_begins() -> None:
        await w.db.execute(
            update(InstalledPlugin)
            .where(InstalledPlugin.plugin_id == PLUGIN)
            .values(status="upgrading")
            .execution_options(synchronize_session=False)
        )

    async def _switch() -> Any:
        user = CurrentUser(w.person, permissions=[])
        route = getattr(endpoints, f"{change}_plugin")
        return await route(PLUGIN, SimpleNamespace(app=None), user, w.db)

    with monkeypatch.context() as patched:
        patched.setattr(
            endpoints, "capture_plugin_mutation_authority", lambda *_a: _an_update_begins
        )
        with pytest.raises(HTTPException) as refused:
            await _switch()
    assert refused.value.status_code == 409
    assert "is being updated." in refused.value.detail
    assert "undone by itself, within a minute as a rule" in refused.value.detail
    assert await _row_state(w) == ("upgrading", True, "1.0.0")

    await reconcile_plugins(w.db, FastAPI(), w.loader)
    assert await _row_state(w) == ("installed", True, "1.0.0")
    assert _on_disk() == ("1.0.0", [PLUGIN])
    await w.db.refresh(w.person)
    answer = await _switch()
    on = change == "enable"
    assert (answer.status, answer.is_active) == ("installed" if on else "disabled", on)


async def test_an_organizations_own_switch_during_an_update(world, monkeypatch) -> None:
    """It can turn the plugin off for itself, which does not touch the update's mark. An
    enable was refused as "globally disabled, a super admin must enable it first"; no super
    admin can while the update runs."""
    w = world
    await _killed_in_an_update(w, monkeypatch, "its step")
    await w.db.refresh(w.person)
    _may_change_plugins(monkeypatch, everywhere=False)
    user = CurrentUser(w.person, permissions=[])
    answer = await endpoints.disable_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
    assert (answer.status, answer.is_active) == ("disabled", False)
    with pytest.raises(HTTPException) as refused:
        await endpoints.enable_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
    assert refused.value.status_code == 409
    assert "is being updated." in refused.value.detail
    assert await _row_state(w) == ("upgrading", True, "1.0.0")


async def test_an_interrupted_update_can_be_uninstalled(world, monkeypatch) -> None:
    """The way out that is left where no pass and no start undoes it."""
    w = world
    person = await _killed_in_an_update(w, monkeypatch, "its step")
    await w.db.refresh(w.person)
    _may_change_plugins(monkeypatch, everywhere=True)
    monkeypatch.setattr(endpoints, "_require_plugin_platform_admin", lambda _user: None)
    user = CurrentUser(w.person, permissions=[])
    await endpoints.uninstall_plugin(PLUGIN, SimpleNamespace(app=None), user, w.db)
    assert (await _row_state(w))[:2] == ("uninstalled", False)
    assert not (loader_module.PLUGIN_DIR / PLUGIN).exists()
    record = await w.loader.install_plugin(_archive("1.1.0"), w.db, person)
    assert (record.status, record.version) == ("installed", "1.1.0")


async def test_a_reconcile_pass_undoes_what_a_start_had_to_leave(world, monkeypatch) -> None:
    """The start of an API process leaves the row of an interrupted update alone while any
    other update runs. Nothing came back to it: the plugin was off until the next start."""
    w = world
    org = w.org.id
    await _killed_in_an_update(w, monkeypatch, "its step")
    here = PluginLoader()
    monkeypatch.setattr(loader_module, "plugin_loader", here)
    async with loader_module._update_under_way():  # of another plugin
        assert await here.load_all_plugins(w.db) == []
        await reconcile_plugins(w.db, FastAPI(), here)
        assert ((await _row(w)).status, _on_disk()[0]) == ("upgrading", "1.1.0")

    await reconcile_plugins(w.db, FastAPI(), here)
    row = await _row(w)
    assert (row.status, row.is_active, row.version) == ("installed", True, "1.0.0")
    assert _on_disk() == ("1.0.0", [PLUGIN])
    await reconcile_plugins(w.db, FastAPI(), here)
    assert here.get_active_for_org(PLUGIN, org) is not None
    here.detach_for_org(PLUGIN, org)
