# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""S3: a site grant is held to what the request needs.

A read grant let its holder change what it could see: ``assert_can_access_site``
asked only whether the site was in the grant set, and many routes that change a
site's devices, cameras, alerts or settings used it. The auth dependency now records
the level a request needs (``read`` for GET, HEAD and OPTIONS, ``write``
otherwise, a DELETE included); ``assert_can_access_site`` and ``can_reach_site`` hold
the grant to it, a POST that changes nothing says so (``changes_nothing``), a route
that removes a record says so (``removes_a_record``: an admin grant), and a site's own
settings need an admin grant. Pure unit tests: no database.
"""

from __future__ import annotations

import contextlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException

from app.core.site_access import (
    READ_ONLY_SITE,
    assert_can_access_site,
    can_reach_site,
    level_for_method,
    request_need_var,
)


def _user(
    levels: dict[UUID, str | None],
    *,
    role: str = "site_admin",
    permissions: list[str] | None = None,
):
    from app.core.dependencies import CurrentUser
    from app.models.core import User

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=uuid4(),
        role=role,
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(
        user=user,
        permissions=permissions or ["device:read", "device:write", "device:delete", "site:read"],
        accessible_site_ids=set(levels),
        site_access_levels=dict(levels),
    )


@pytest.fixture
def need():
    """Set the request's need as the auth dependency would, and put it back."""
    tokens = []

    def _set(level: str) -> None:
        tokens.append(request_need_var.set(level))

    yield _set
    for token in reversed(tokens):
        # A token set in an async test belongs to that test's own context, gone with it.
        with contextlib.suppress(ValueError):
            request_need_var.reset(token)


@pytest.mark.parametrize(
    ("method", "level"),
    [
        ("GET", "read"),
        ("head", "read"),
        ("OPTIONS", "read"),
        ("POST", "write"),
        ("PUT", "write"),
        ("PATCH", "write"),
        ("DELETE", "write"),
    ],
)
def test_a_request_needs_the_level_its_method_changes(method, level):
    assert level_for_method(method) == level


@pytest.mark.parametrize(
    ("grant", "level", "allowed"),
    [
        ("read", "read", True),
        ("read", "write", False),
        ("read", "admin", False),
        ("write", "write", True),
        ("write", "admin", False),
        ("admin", "admin", True),
        (None, "admin", True),  # a grant with no level has the role's reach
    ],
)
def test_a_grant_reaches_what_its_level_allows(need, grant, level, allowed):
    site = uuid4()
    user = _user({site: grant})
    need(level)
    assert can_reach_site(user, site) is allowed
    if allowed:
        assert_can_access_site(user, site)
    else:
        with pytest.raises(HTTPException) as caught:
            assert_can_access_site(user, site)
        assert caught.value.status_code == 403


def test_a_site_out_of_the_grant_is_still_not_found(need):
    user = _user({uuid4(): "admin"})
    need("read")
    with pytest.raises(HTTPException) as caught:
        assert_can_access_site(user, uuid4())
    assert caught.value.status_code == 404
    assert can_reach_site(user, uuid4()) is False


def test_an_org_admin_and_a_grant_less_user_are_not_held(need):
    need("admin")
    site = uuid4()
    assert can_reach_site(_user({}, role="operator"), site) is True
    assert can_reach_site(_user({site: "read"}, role="org_admin"), site) is True


def test_outside_a_request_nothing_is_needed_beyond_reading():
    site = uuid4()
    assert request_need_var.get() == "read"
    assert can_reach_site(_user({site: "read"}), site) is True


async def test_a_post_that_changes_nothing_needs_only_a_read_grant(need):
    from app.core.dependencies import changes_nothing, request_need

    request = SimpleNamespace(method="POST", state=SimpleNamespace())
    assert request_need(request) == "write"
    need("write")
    await changes_nothing(request)
    assert request_need_var.get() == "read"
    # Recorded again by the user's dependency after it, it is still a read.
    assert request_need(request) == "read"


@pytest.mark.parametrize(
    ("route", "path", "method"),
    [
        ("app.api.v1.endpoints.analytics", "/metrics/query", "POST"),
        ("app.api.v1.endpoints.controllers", "/{controller_id}/batch/firmware-check", "POST"),
        ("app.api.v1.endpoints.data", "/exports", "POST"),
        ("app.api.v1.endpoints.discovery", "/test-credentials", "POST"),
        ("app.api.v1.endpoints.vpn", "/preflight/site/{site_id}", "POST"),
        ("app.api.v1.endpoints.vpn", "/preflight/device/{device_id}", "POST"),
        ("app.modules.gateway.api.role_map_api", "/{site_id}/validate", "POST"),
    ],
)
def test_the_posts_that_change_nothing_say_so(route, path, method):
    import importlib

    from app.core.dependencies import changes_nothing

    router = importlib.import_module(route).router
    (found,) = [
        r
        for r in router.routes
        if getattr(r, "path", "").endswith(path) and method in getattr(r, "methods", set())
    ]
    assert any(d.dependency is changes_nothing for d in found.dependencies)


@pytest.mark.parametrize(
    ("route", "path", "method"),
    [
        ("app.api.v1.endpoints.controllers", "/{controller_id}/test", "POST"),
        ("app.api.v1.endpoints.firmware", "/devices/check", "POST"),
        ("app.api.v1.endpoints.vpn", "/sites/{site_id}/test", "POST"),
    ],
)
def test_the_posts_that_save_what_they_find_need_a_write_grant(route, path, method):
    """S3 follow-up: the controller and VPN tests save the status they find, and the
    firmware check syncs devices and saves their firmware status. Marked as changing
    nothing, a read grant at the site made them save; unmarked, a site they reach
    needs a write grant, as any POST's does."""
    import importlib

    from app.core.dependencies import changes_nothing

    router = importlib.import_module(route).router
    (found,) = [
        r
        for r in router.routes
        if getattr(r, "path", "").endswith(path) and method in getattr(r, "methods", set())
    ]
    assert not any(d.dependency is changes_nothing for d in found.dependencies)


# ── route families: a read grant changes nothing ────────────────────────────


async def test_a_read_grant_does_not_act_on_a_device(need):
    """Devices: an action (reboot, locate, upgrade ...) at a site the grant only reads
    is refused with a 403 before the device is contacted; read, it loads."""
    from app.api.v1.endpoints import devices

    site = uuid4()
    user = _user({site: "read"})
    device = SimpleNamespace(
        id=uuid4(),
        site_id=site,
        site=SimpleNamespace(organization_id=user.organization_id),
        deleted_at=None,
    )
    session = MagicMock()
    session.execute = AsyncMock(return_value=SimpleNamespace(scalar_one_or_none=lambda: device))
    need("write")
    with pytest.raises(HTTPException) as caught:
        await devices._load_device(device.id, user, session)
    assert (caught.value.status_code, caught.value.detail) == (403, READ_ONLY_SITE)
    need("read")
    assert await devices._load_device(device.id, user, session) is device


@pytest.mark.parametrize("action", ["lock_door", "unlock_door"])
async def test_a_read_grant_does_not_lock_or_open_a_door(need, monkeypatch, action):
    """Access control: a door at a site the grant only reads is neither locked nor
    opened (403); the service is never asked."""
    from app.modules.access_control import api

    site = uuid4()
    user = _user({site: "read"})
    door = SimpleNamespace(id=uuid4(), site_id=site)
    service = SimpleNamespace(
        get_door=AsyncMock(return_value=door),
        lock_door=AsyncMock(return_value={"ok": True}),
        unlock_door=AsyncMock(return_value={"ok": True}),
    )
    monkeypatch.setattr(api, "_get_service", lambda *_a, **_k: service)
    need("write")
    kwargs = {"door_id": door.id, "current_user": user, "session": MagicMock()}
    if action == "unlock_door":
        import inspect

        if "duration" in inspect.signature(api.unlock_door).parameters:
            kwargs["duration"] = 5
    with pytest.raises(HTTPException) as caught:
        await getattr(api, action)(**kwargs)
    assert caught.value.status_code == 403
    service.lock_door.assert_not_called()
    service.unlock_door.assert_not_called()


def test_a_write_grant_does_not_change_a_site_s_settings(need):
    """Sites: a site's own settings need an admin grant there."""
    site = uuid4()
    user = _user({site: "write"})
    need("write")
    with pytest.raises(HTTPException) as caught:
        assert_can_access_site(user, site, need="admin")
    assert caught.value.status_code == 403


# ── S3 reviews ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("route", "router_name", "path", "method"),
    [
        ("app.modules.cameras.api", "router", "/{camera_id}/stream-token", "POST"),
        ("app.modules.cameras.api", "router", "/{camera_id}/stream/hls/start", "POST"),
        ("app.modules.cameras.api", "router", "/{camera_id}/playback/hls/start", "POST"),
        ("app.modules.cameras.api", "router", "/{camera_id}/recordings/export", "POST"),
        ("app.modules.cameras.api", "router", "/recordings/search-cross-site", "POST"),
        ("app.modules.cameras.api", "nvr_router", "/{nvr_id}/recordings/search", "POST"),
        ("app.modules.cameras.api", "hls_router", "/{session_id}/heartbeat", "POST"),
        ("app.modules.cameras.api", "hls_router", "/{session_id}", "DELETE"),
        ("app.api.v1.endpoints.topology", "router", "/auto-layout/{site_id}", "POST"),
        (
            "app.api.v1.endpoints.adapter_omada_open_api",
            "router",
            "/{controller_id}/introspect",
            "POST",
        ),
    ],
)
def test_watching_and_previews_change_nothing(route, router_name, path, method):
    """a viewer was refused live view,
    playback and its heartbeat (403; stopping it needed an admin grant), recording
    searches, clip exports, the topology preview and the Omada token check: each a
    POST or DELETE that changes nothing on a device."""
    import importlib

    from app.core.dependencies import changes_nothing

    router = getattr(importlib.import_module(route), router_name)
    (found,) = [
        r
        for r in router.routes
        if getattr(r, "path", "").endswith(path) and method in getattr(r, "methods", set())
    ]
    assert any(d.dependency is changes_nothing for d in found.dependencies)


@pytest.mark.parametrize(
    ("route", "path"),
    [
        ("app.api.v1.endpoints.access_points", "/{ap_id}/forget"),
        ("app.api.v1.endpoints.devices", "/{device_id}/forget"),
        (
            "app.api.v1.endpoints.unifi_clients",
            "/{controller_id}/sites/{site}/clients/{mac}/forget",
        ),
    ],
)
def test_forgetting_a_device_or_client_says_so(route, path):
    import importlib

    from app.core.dependencies import removes_a_record

    router = importlib.import_module(route).router
    (found,) = [
        r
        for r in router.routes
        if getattr(r, "path", "").endswith(path) and "POST" in getattr(r, "methods", set())
    ]
    assert any(d.dependency is removes_a_record for d in found.dependencies)


async def test_a_post_that_forgets_needs_an_admin_grant(need):
    """a write grant forgot an access point (its
    configuration dropped) and a client through a POST; removing a record needs an admin
    grant."""
    from app.core.dependencies import removes_a_record, request_need

    request = SimpleNamespace(method="POST", state=SimpleNamespace())
    need("write")
    await removes_a_record(request)
    assert request_need_var.get() == request_need(request) == "admin"

    site = uuid4()
    with pytest.raises(HTTPException) as caught:
        assert_can_access_site(_user({site: "write"}), site)
    assert caught.value.status_code == 403
    assert_can_access_site(_user({site: "admin"}), site)


async def test_a_plugin_route_records_the_level_its_request_needs(monkeypatch):
    """the plugin route guard published the caller
    but not the level, so every site check in a plugin route asked only for a read
    grant, and a read grant created alerts through one."""
    from app.plugins import loader as loader_module
    from app.plugins import sdk
    from app.plugins.supervision import supervisor

    @contextlib.asynccontextmanager
    async def no_session():
        yield

    monkeypatch.setattr(sdk, "plugin_session_scope", no_session)
    monkeypatch.setattr(supervisor, "health", lambda _pid: SimpleNamespace(state=None))
    plugin_loader = loader_module.PluginLoader()
    monkeypatch.setattr(plugin_loader, "get_active_for_org", lambda *_a: object())
    guard = plugin_loader._build_route_guard("hello-world")  # noqa: SLF001

    seen = []
    before = request_need_var.set("admin")  # a level no request below records
    try:
        for method in ("POST", "GET"):
            request = SimpleNamespace(
                method=method, state=SimpleNamespace(), url=SimpleNamespace(path="/x")
            )
            steps = guard(request, session=None, current_user=_user({uuid4(): "read"}))
            await steps.__anext__()
            seen.append(request_need_var.get())
            await steps.aclose()
            # Put back after each request.
            assert request_need_var.get() == "admin", method
    finally:
        request_need_var.reset(before)
    assert seen == ["write", "read"]


async def test_through_fastapi_a_read_grant_changes_nothing_but_may_watch():
    """the level is recorded by the dependencies FastAPI
    resolves, whichever order a route lists them in; checked here through a real app
    and HTTP requests rather than by setting the level by hand."""
    from fastapi import Depends, FastAPI
    from httpx import ASGITransport, AsyncClient

    from app.core.dependencies import (
        changes_nothing,
        get_current_user_optional,
        removes_a_record,
        require_permissions,
    )

    site = uuid4()
    reader = _user({site: "read"})
    writer = _user({site: "write"})
    app = FastAPI()
    who = {"user": reader}
    app.dependency_overrides[get_current_user_optional] = lambda: who["user"]
    check = Depends(require_permissions("device:read"))

    @app.get("/look")
    async def look(user=check):
        assert_can_access_site(user, site)

    @app.post("/change")
    async def change(user=check):
        assert_can_access_site(user, site)

    @app.post("/watch", dependencies=[Depends(changes_nothing)])
    async def watch(user=check):
        assert_can_access_site(user, site)

    @app.post("/forget", dependencies=[Depends(removes_a_record)])
    async def forget(user=check):
        assert_can_access_site(user, site)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as http:
        looked = await http.get("/look")
        changed = await http.post("/change")
        watched = await http.post("/watch")
        who["user"] = writer
        forgot = await http.post("/forget")
        changed_by_writer = await http.post("/change")

    assert [looked.status_code, changed.status_code, watched.status_code] == [200, 403, 200]
    assert [forgot.status_code, changed_by_writer.status_code] == [403, 200]


# ── S3 reviews ────────────────────────────────────────────────────────


async def test_removing_a_setting_needs_a_write_grant_and_a_record_an_admin_one():
    """every DELETE needed an
    admin grant, so a write grant could no longer remove a VLAN, an ACL rule or a PoE
    schedule, though removing a setting on a device stays a write (26.11.3). Removing
    a record (a device, a controller, a camera) still needs an admin grant. Through a
    real app, with the marker before and after the user's dependency (Low 4)."""
    from fastapi import Depends, FastAPI
    from httpx import ASGITransport, AsyncClient

    from app.core.dependencies import (
        changes_nothing,
        get_current_user_optional,
        removes_a_record,
        require_permissions,
    )

    site = uuid4()
    users = {g: _user({site: g}) for g in ("read", "write", "admin")}
    app = FastAPI()
    who = {"user": users["read"]}
    app.dependency_overrides[get_current_user_optional] = lambda: who["user"]
    check = Depends(require_permissions("device:read"))

    @app.delete("/setting")
    async def remove_setting(user=check):
        assert_can_access_site(user, site)

    @app.delete("/record", dependencies=[Depends(removes_a_record)])
    async def remove_record(user=check):
        assert_can_access_site(user, site)

    @app.delete("/record-after", dependencies=[check, Depends(removes_a_record)])
    async def remove_record_after(user=check):
        assert_can_access_site(user, site)

    @app.post("/watch-after", dependencies=[check, Depends(changes_nothing)])
    async def watch_after(user=check):
        assert_can_access_site(user, site)

    codes = {}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as http:
        for grant, user in users.items():
            who["user"] = user
            codes[grant] = [
                (await http.delete("/setting")).status_code,
                (await http.delete("/record")).status_code,
                (await http.delete("/record-after")).status_code,
                (await http.post("/watch-after")).status_code,
            ]

    assert codes == {
        "read": [403, 403, 403, 200],
        "write": [200, 403, 403, 200],
        "admin": [200, 200, 200, 200],
    }


@pytest.mark.parametrize(
    ("route", "router_name", "path"),
    [
        ("app.api.v1.endpoints.devices", "router", "/{device_id}"),
        ("app.api.v1.endpoints.controllers", "router", "/{controller_id}"),
        ("app.modules.cameras.api", "router", "/{camera_id}"),
        ("app.modules.cameras.api", "nvr_router", "/{nvr_id}"),
    ],
)
def test_removing_a_record_says_so(route, router_name, path):
    import importlib

    from app.core.dependencies import removes_a_record

    router = getattr(importlib.import_module(route), router_name)
    (found,) = [
        r
        for r in router.routes
        if getattr(r, "path", "").endswith(path) and "DELETE" in getattr(r, "methods", set())
    ]
    assert any(d.dependency is removes_a_record for d in found.dependencies)


@pytest.mark.parametrize(
    ("route", "path"),
    [
        ("app.modules.hypervisor.api", "/nodes/{node}/tasks/{upid}/stop-review"),
        ("app.modules.hypervisor.api", "/nodes/{node}/storage/{storage}/review"),
        ("app.modules.hypervisor.api", "/backup/jobs/review"),
        ("app.modules.hypervisor.api", "/nodes/{node}/certificates/review"),
        ("app.modules.hypervisor.firewall_api", "/firewall/operations/review"),
    ],
)
def test_the_proxmox_reviews_change_nothing(route, path):
    """a site admin holding a read grant was refused the
    five Proxmox reviews (POSTs that read and preview, never write)."""
    import importlib

    from app.core.dependencies import changes_nothing

    router = importlib.import_module(route).router
    (found,) = [
        r
        for r in router.routes
        if getattr(r, "path", "").endswith(path) and "POST" in getattr(r, "methods", set())
    ]
    assert any(d.dependency is changes_nothing for d in found.dependencies)


# ── S3 ───────────────────────────────────────


async def test_testing_a_stored_credential_needs_a_write_grant_at_its_site():
    """POST /discovery/test-credentials changes nothing, but with a stored credential it
    sends the decrypted secret to the address the caller names: a read grant at the
    credential's site may not do that (403), a write grant may, as POST
    /credentials/{id}/test holds. Typed-in credentials name no site: they need a write
    grant on some site (b3). An org-level credential belongs to
    no site: it is tested only with ``settings:write``, as the credential CRUD holds
    (S3-2). Through the real router; the target (a metadata
    address) is refused after the grant check, so nothing is sent."""
    from fastapi import FastAPI
    from httpx import ASGITransport, AsyncClient

    from app.api.v1.endpoints.discovery import ORG_CREDENTIAL_TEST, router
    from app.core.dependencies import get_current_user_optional
    from app.core.site_access import UNSAVED_PROBE_READ_ONLY
    from app.db import get_session

    site = uuid4()
    perms = ["discovery:run", "discovery:write"]
    reader = _user({site: "read"}, permissions=perms)
    writer = _user({site: "write"}, permissions=perms)
    manager = _user({site: "read"}, permissions=[*perms, "settings:write"])
    stored = {"cred": SimpleNamespace(site_id=site, username="u", encrypted_password="")}

    async def _session():
        result = MagicMock()
        result.scalar_one_or_none.return_value = stored["cred"]
        session = MagicMock()
        session.execute = AsyncMock(return_value=result)
        yield session

    app = FastAPI()
    app.include_router(router, prefix="/discovery")
    who = {"user": reader}
    app.dependency_overrides[get_current_user_optional] = lambda: who["user"]
    app.dependency_overrides[get_session] = _session
    target = {"ip_address": "169.254.169.254"}
    by_id = {**target, "credential_id": str(uuid4())}
    inline = {**target, "username": "u", "password": "p"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as http:
        read_stored = await http.post("/discovery/test-credentials", json=by_id)
        read_inline = await http.post("/discovery/test-credentials", json=inline)
        stored["cred"] = SimpleNamespace(site_id=None, username="u", encrypted_password="")
        read_org_level = await http.post("/discovery/test-credentials", json=by_id)
        who["user"] = writer
        write_org_level = await http.post("/discovery/test-credentials", json=by_id)
        who["user"] = manager
        manage_org_level = await http.post("/discovery/test-credentials", json=by_id)
        stored["cred"] = SimpleNamespace(site_id=site, username="u", encrypted_password="")
        who["user"] = writer
        write_stored = await http.post("/discovery/test-credentials", json=by_id)
        write_inline = await http.post("/discovery/test-credentials", json=inline)

    assert read_stored.status_code == 403, read_stored.text
    assert read_stored.json()["detail"] == READ_ONLY_SITE
    # Past the grant check, the metadata address is refused before anything is sent.
    for reply in (read_org_level, write_org_level):
        assert reply.status_code == 403, reply.text
        assert reply.json()["detail"] == ORG_CREDENTIAL_TEST
    assert read_inline.status_code == 403, read_inline.text
    assert read_inline.json()["detail"] == UNSAVED_PROBE_READ_ONLY
    for reply in (write_inline, manage_org_level, write_stored):
        assert reply.status_code == 400, reply.text
        assert reply.json()["detail"].startswith("Invalid target")
