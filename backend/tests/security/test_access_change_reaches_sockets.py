# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1086: a person's open sockets follow a change of their access at once.

Signing out everywhere, a new password, a disabled or deleted account and a site taken away
all left the person's realtime sockets as they were until the next check, up to five
minutes later. Real rows and routes; two connection managers on the run's Valkey stand for
two API processes (see ``test_ws_control_fanout_valkey.py``), and A handles the request.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import WebSocketDisconnect
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.v1.endpoints import websocket as ws
from app.core.cookies import ACCESS_COOKIE
from app.core.dependencies import CurrentUser
from app.core.security import create_access_token
from app.db.session import create_test_engine, get_session
from app.main import app
from app.models.core import Organization, Site, User, UserSession, UserSiteAccess
from app.models.security_audit import SecurityEventRecord
from tests.account_helpers import PASSWORD, account, client_from, fresh_address
from tests.services.test_ws_control_fanout_valkey import _Socket, _until, processes

__all__ = ["processes"]


@pytest.fixture
async def people(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[SimpleNamespace]:
    """An administrator, a person with two sites, and another one, all committed."""
    engine = create_test_engine()
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async def database_session() -> AsyncIterator[AsyncSession]:
        async with factory() as session:
            try:
                yield session
                await session.commit()
            except BaseException:
                await session.rollback()
                raise

    monkeypatch.setitem(app.dependency_overrides, get_session, database_session)
    monkeypatch.setattr("app.db.session.audit_session_factory", factory)
    monkeypatch.setattr("app.db.async_session_factory", factory)
    async with factory() as seed:
        org = Organization(id=uuid4(), name="Open sockets", slug=uuid4().hex)
        seed.add(org)
        await seed.flush()
        sites = [
            Site(id=uuid4(), name=f"site {n}", slug=uuid4().hex, organization_id=org.id)
            for n in range(2)
        ]
        seed.add_all(sites)
        admin = await account(seed, org, "org_admin")
        person = await account(seed, org)
        other = await account(seed, org)
        seed.add_all([UserSiteAccess(user_id=person.id, site_id=site.id) for site in sites])
        await seed.commit()
    ids = [admin.id, person.id, other.id]
    try:
        yield SimpleNamespace(
            factory=factory, org=org, sites=sites, admin=admin, person=person, other=other
        )
    finally:
        async with factory() as cleanup:
            for rows in (
                delete(SecurityEventRecord).where(SecurityEventRecord.user_id.in_(ids)),
                delete(UserSiteAccess).where(UserSiteAccess.user_id.in_(ids)),
                delete(UserSession).where(UserSession.user_id.in_(ids)),
                delete(User).where(User.id.in_(ids)),
                delete(Site).where(Site.organization_id == org.id),
                delete(Organization).where(Organization.id == org.id),
            ):
                await cleanup.execute(rows)
            await cleanup.commit()
        await engine.dispose()


def _open(connections: ws.ConnectionManager, user: User, **fields: Any) -> ws.ConnectionInfo:
    cid = uuid4().hex
    info = ws.ConnectionInfo(
        websocket=_Socket(),
        user_id=str(user.id),
        organization_id=str(user.organization_id),
        token_version=user.token_version,
        role=user.role,
        **fields,
    )
    connections._connections[cid] = info
    connections._user_connections.setdefault(info.user_id, set()).add(cid)
    return info


async def _request(user: User, method: str, path: str, body: Any = None) -> None:
    token = create_access_token(subject=str(user.id), token_version=user.token_version)
    async with client_from(fresh_address()) as client:
        client.headers["Authorization"] = "Bearer " + token
        answer = await client.request(method, "/api/v1" + path, json=body)
    assert answer.status_code in (200, 204), answer.text


@pytest.mark.parametrize("change", ["everywhere", "password", "disabled", "deleted"])
async def test_ended_sessions_close_the_sockets_in_every_process(
    processes,  # noqa: F811
    people,
    change: str,
) -> None:
    p = people
    mine = [_open(processes.a, p.person), _open(processes.b, p.person)]
    theirs = _open(processes.b, p.other)
    new = {"current_password": PASSWORD, "new_password": "Another-Horse-7!"}
    await _request(
        *{
            "everywhere": (p.person, "POST", "/auth/logout-all"),
            "password": (p.person, "POST", "/auth/password", new),
            "disabled": (p.admin, "PATCH", f"/users/{p.person.id}", {"is_active": False}),
            "deleted": (p.admin, "DELETE", f"/users/{p.person.id}"),
        }[change]
    )

    assert await _until(lambda: all(info.websocket.closed_with == 1008 for info in mine)), [
        info.websocket.closed_with for info in mine
    ]
    assert mine[1].websocket.sent[0]["type"] == "session_revoked"
    assert processes.a._connections == {} and list(processes.b._connections.values()) == [theirs]
    assert theirs.websocket.closed_with is None


async def test_a_site_taken_away_is_gone_from_the_open_sockets(
    processes,  # noqa: F811
    people,
) -> None:
    """The person stays signed in: the sockets stay open, and go by the sites left."""
    p = people
    both = [str(site.id) for site in p.sites]
    mine = [
        _open(processes, p.person, is_site_limited=True, accessible_site_ids=list(both))
        for processes in (processes.a, processes.b)
    ]
    await _request(
        p.admin,
        "PUT",
        f"/organizations/{p.org.id}/site-access/bulk",
        {"user_id": str(p.person.id), "site_ids": both[:1]},
    )

    assert await _until(lambda: all(info.accessible_site_ids == both[:1] for info in mine))
    assert all(info.is_site_limited and info.websocket.closed_with is None for info in mine)


async def test_signing_out_one_device_closes_its_sockets_only(
    processes,  # noqa: F811
    people,
) -> None:
    p, now = people, datetime.now(UTC)
    phone, laptop = (
        UserSession(
            id=uuid4(),
            user_id=p.person.id,
            access_jti=uuid4().hex,
            created_at=now,
            expires_at=now + timedelta(days=1),
        )
        for _ in range(2)
    )
    async with p.factory() as db:
        db.add_all([phone, laptop])
        await db.commit()
    on_phone = _open(processes.b, p.person, session_id=phone.id)
    on_laptop = _open(processes.b, p.person, session_id=laptop.id)
    await _request(p.person, "DELETE", f"/auth/sessions/{phone.id}")

    assert await _until(lambda: on_phone.websocket.closed_with == 1008)
    assert on_laptop.websocket.closed_with is None


class _Browser(_Socket):
    """A browser signed in by its cookie, which says nothing and leaves when told to.
    ``at_frame``: it sends one frame first, and this happens just before it arrives."""

    def __init__(self, token: str, at_frame: Callable[[], None] | None = None) -> None:
        super().__init__()
        self.at_frame = at_frame
        self.cookies = {ACCESS_COOKIE: token}
        self.leaves = asyncio.Event()

    async def accept(self) -> None:
        return None

    async def receive_json(self) -> dict[str, Any]:
        if self.at_frame is None:
            await self.leaves.wait()
            raise WebSocketDisconnect
        at_frame, self.at_frame = self.at_frame, None
        await asyncio.sleep(0.05)
        at_frame()
        return {"type": "ping"}


def _a_site_goes(
    p: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, *, at_read: int
) -> tuple[ws.ConnectionManager, asyncio.Event]:
    """The connections of a process in which the person loses the second site while their
    sites are read for the ``at_read``-th time: what that read found is the state before,
    and the check of the change is over when it answers. The event: it has answered."""
    connections = ws.ConnectionManager()
    monkeypatch.setattr(ws, "manager", connections)
    monkeypatch.setattr(ws, "register_event_bus_forwarder", lambda: None)
    load, reads, answered = ws._load_ws_site_scope, 0, asyncio.Event()

    async def origin_ok(_websocket: Any) -> bool:
        return True

    async def a_site_goes_meanwhile(user_id: str, role: str | None) -> tuple[bool, list[str]]:
        nonlocal reads
        reads += 1
        found = await load(user_id, role)
        if reads == at_read:
            # No later check puts right what this one leaves.
            monkeypatch.setattr(ws, "_WS_REVALIDATION_INTERVAL_SECONDS", 300)
            async with p.factory() as db:
                gone = UserSiteAccess.site_id == p.sites[1].id
                await db.execute(delete(UserSiteAccess).where(gone))
                await db.commit()
            await connections.recheck_user_local(user_id)
            answered.set()
        return found

    monkeypatch.setattr(ws, "_validate_ws_origin", origin_ok)
    monkeypatch.setattr(ws, "_load_ws_site_scope", a_site_goes_meanwhile)
    return connections, answered


@pytest.mark.parametrize("speaks", [False, True])
async def test_a_change_during_the_regular_check_is_not_undone(
    people, monkeypatch: pytest.MonkeyPatch, speaks: bool
) -> None:
    """The check every few minutes, of a silent socket and of one that sends: the sites it
    had read before the change went over the new ones, until the next check."""
    p = people
    connections, answered = _a_site_goes(p, monkeypatch, at_read=2)
    monkeypatch.setattr(ws, "_WS_REVALIDATION_INTERVAL_SECONDS", 300 if speaks else 0.4)

    def the_check_falls_due() -> None:
        (info,) = connections._connections.values()
        info.revalidated_monotonic -= 300

    token = create_access_token(subject=str(p.person.id), token_version=p.person.token_version)
    browser = _Browser(token, the_check_falls_due if speaks else None)
    open_socket = asyncio.create_task(ws.websocket_endpoint(browser, token=None))
    try:
        await asyncio.wait_for(answered.wait(), timeout=5)
        (info,) = connections._connections.values()
        assert await _until(lambda: info.accessible_site_ids == [str(p.sites[0].id)])
        assert info.is_site_limited and browser.closed_with is None
    finally:
        browser.leaves.set()
        await asyncio.wait_for(open_socket, timeout=5)


async def test_the_later_of_two_changes_stands(people, monkeypatch: pytest.MonkeyPatch) -> None:
    """The check of the first change had read the sites before the second one."""
    p = people
    connections, _ = _a_site_goes(p, monkeypatch, at_read=1)
    both = [str(site.id) for site in p.sites]
    info = _open(connections, p.person, is_site_limited=True, accessible_site_ids=both)
    await connections.recheck_user_local(str(p.person.id))
    assert info.accessible_site_ids == both[:1]


@pytest.mark.parametrize("role", ["super_admin", "admin", "org_admin", "site_admin", "viewer"])
async def test_a_socket_is_limited_to_sites_when_a_request_is(people, role: str) -> None:
    """The role ``admin`` counts as an organization administrator in every request, but its
    sockets got the events of the granted sites alone."""
    p = people
    user = SimpleNamespace(id=p.person.id, role=role, organization_id=p.org.id, is_active=True)
    sites = {site.id for site in p.sites}
    request = CurrentUser(user, permissions=[], accessible_site_ids=sites)
    limited, found = await ws._load_ws_site_scope(str(p.person.id), role)
    assert limited is request.is_site_limited
    assert set(found) == ({str(site) for site in sites} if limited else set())


async def test_a_change_while_a_socket_opens_leaves_it_open(
    people, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The socket was registered without its sign-in's version, and checked before that was
    set it was closed as an ended session, for whoever had ever changed a password. It goes
    by the sites there are after the change."""
    p = people
    connections, _ = _a_site_goes(p, monkeypatch, at_read=1)
    token = create_access_token(subject=str(p.person.id), token_version=p.person.token_version)
    browser = _Browser(token)
    open_socket = asyncio.create_task(ws.websocket_endpoint(browser, token=None))
    try:
        assert await _until(lambda: browser.sent or browser.closed_with)
        assert (browser.sent[0]["type"], browser.closed_with) == ("connected", None)
        (info,) = connections._connections.values()
        assert info.accessible_site_ids == [str(p.sites[0].id)]
    finally:
        browser.leaves.set()
        await asyncio.wait_for(open_socket, timeout=5)


@pytest.mark.parametrize("valkey", ["refuses", "hangs"])
async def test_signing_out_does_not_wait_for_valkey(
    people, monkeypatch: pytest.MonkeyPatch, valkey: str
) -> None:
    """The other processes find out at their own check then; here it still is at once."""
    asked: list[dict[str, Any]] = []

    class _Bus:
        async def publish_control(self, payload: dict[str, Any]) -> None:
            asked.append(payload)
            if valkey == "refuses":
                raise ConnectionError("no Valkey")
            await asyncio.Event().wait()

    connections = ws.ConnectionManager()
    monkeypatch.setattr(ws, "manager", connections)
    monkeypatch.setattr("app.services.websocket_pubsub.get_ws_pubsub", lambda: _Bus())
    mine = _open(connections, people.person)
    started = time.monotonic()
    await _request(people.person, "POST", "/auth/logout-all")
    took = time.monotonic() - started

    assert await _until(lambda: mine.websocket.closed_with == 1008)
    assert took < connections._BROADCAST_SEND_TIMEOUT_SECONDS
    assert asked == [{"kind": "user_access_changed", "user_id": str(people.person.id)}]


async def test_the_sockets_are_checked_once_the_change_is_committed(
    people, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Checked before it, a socket would be found in order, and a new name ends nothing."""
    checked: list[str] = []

    async def recheck(user_id: str) -> None:
        checked.append(user_id)

    monkeypatch.setattr(ws.manager, "recheck_user", recheck, raising=False)
    async with people.factory() as db:
        person = await db.get_one(User, people.person.id)
        person.full_name = "Renamed"
        await db.commit()
        async with db.begin_nested():
            person.token_version += 1
        await asyncio.sleep(0.05)
        assert checked == []
        await db.commit()
        assert await _until(lambda: checked == [str(person.id)], seconds=2)
