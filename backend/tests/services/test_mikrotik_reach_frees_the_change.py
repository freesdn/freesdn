# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E529: FreeSDN looks at the router without holding the change's row, and not for ever.

The check that asks before a write could cut FreeSDN off reads several tables from the
router. It ran with the row locked (``SELECT ... FOR UPDATE``): a slow router held up every
other request for that change, a discard among them, for as long as the reads took, and
nothing said how long that may be. These run in real, separately committed PostgreSQL
transactions; the router is rows in memory (``test_mikrotik_reach``).
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI, HTTPException
from sqlalchemy import delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

import app.core.events as events
import app.services.adapter_mikrotik_reach as reach
import app.services.adapter_mikrotik_vpn as vpn
from app.api.v1.endpoints import adapter_omada_vpn
from app.core.dependencies import CurrentUser, get_current_user
from app.core.middleware import setup_exception_handlers
from app.db.models import Controller
from app.db.session import create_test_engine, get_session
from app.models.core import Organization, Site, User, UserRole
from app.models.staging import AdapterPendingChange
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_staging import AdapterStagingService
from tests.services.test_mikrotik_reach import (
    MGMT,
    PEER,
    RULE,
    Router,
    _apply,
    _behind_a_tunnel,
    _drop,
)

#: Not FreeSDN's way in, which the router's list ``mgmt`` says: applied without a question.
OTHERS = _drop(**{"src-address-list": "!mgmt"})


@pytest.fixture
def router(monkeypatch: pytest.MonkeyPatch) -> Router:
    box = Router()

    async def client(_self: Any, _controller: Any) -> Router:
        return box

    async def writable(_self: Any) -> bool:
        return False

    monkeypatch.setattr(GatewayServiceBase, "_get_client", client)
    monkeypatch.setattr(AdapterStagingService, "read_only_now", writable)
    monkeypatch.setattr(vpn, "_local_source_toward", lambda _router: None)
    return box


@pytest_asyncio.fixture
async def world() -> AsyncIterator[SimpleNamespace]:
    engine = create_test_engine()
    org_id: UUID | None = None
    try:
        async with AsyncSession(engine, expire_on_commit=False) as seed:
            org = Organization(name="reach", slug=uuid4().hex)
            seed.add(org)
            await seed.flush()
            org_id = org.id
            site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
            seed.add(site)
            await seed.flush()
            ctrl = Controller(
                name="r", site_id=site.id, controller_type="mikrotik", host=MGMT, port=443
            )
            seed.add(ctrl)
            await seed.commit()
        yield SimpleNamespace(engine=engine, org_id=org_id, ctrl_id=ctrl.id)
    finally:
        if org_id is not None:
            async with AsyncSession(engine) as cleanup:
                changes = AdapterPendingChange.organization_id == org_id
                await cleanup.execute(delete(AdapterPendingChange).where(changes))
                sites = select(Site.id).where(Site.organization_id == org_id)
                await cleanup.execute(delete(Controller).where(Controller.site_id.in_(sites)))
                await cleanup.execute(delete(Site).where(Site.organization_id == org_id))
                await cleanup.execute(delete(Organization).where(Organization.id == org_id))
                await cleanup.commit()
        await engine.dispose()


@pytest_asyncio.fixture
async def page(world: SimpleNamespace) -> AsyncIterator[httpx.AsyncClient]:
    """The pending changes' own routes, as the page calls them."""
    uid = uuid4()
    async with _session(world) as db:
        user = User(
            id=uid,
            organization_id=world.org_id,
            email=f"{uid}@example.invalid",
            username=str(uid),
            hashed_password="not-a-login",
            role=UserRole.ORG_ADMIN,
        )
        db.add(user)
        await db.commit()

    async def session() -> AsyncIterator[AsyncSession]:
        async with _session(world) as db:
            yield db

    app = FastAPI()
    setup_exception_handlers(app)
    app.include_router(adapter_omada_vpn.router)
    app.dependency_overrides[get_session] = session
    app.dependency_overrides[get_current_user] = lambda: CurrentUser(user, ["*"])
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client
    finally:
        async with _session(world) as db:
            await db.execute(delete(User).where(User.id == uid))
            await db.commit()


def _session(world: SimpleNamespace) -> AsyncSession:
    return AsyncSession(world.engine, expire_on_commit=False)


async def _stage(
    world: SimpleNamespace,
    payload: dict[str, Any],
    feature: str = RULE,
    operation: str = "create",
    target: str | None = None,
) -> UUID:
    async with _session(world) as db:
        change = await AdapterStagingService(db).stage_change(
            organization_id=world.org_id,
            controller_id=world.ctrl_id,
            feature=feature,
            operation=operation,
            payload=payload,
            target_id=target,
        )
        await db.commit()
        return change.id


async def _answer(world: SimpleNamespace, change_id: UUID, *, confirmed: bool = False) -> str:
    """Apply it as a request does: ``applied``, or the refusal's words."""
    async with _session(world) as db:
        change = await db.get_one(AdapterPendingChange, change_id)
        try:
            return str((await _apply(db, change, confirmed=confirmed)).status)
        except HTTPException as exc:
            await db.rollback()
            return f"{exc.status_code} {exc.detail}"


async def _status(world: SimpleNamespace, change_id: UUID) -> str:
    async with _session(world) as db:
        return str((await db.get_one(AdapterPendingChange, change_id)).status)


async def _listed(world: SimpleNamespace, page: httpx.AsyncClient) -> dict[str, Any]:
    """The one pending change, as the page reads it."""
    url = f"/gateway-vpn/changes/by-gateway/{world.ctrl_id}"
    reply = await page.get(url, params={"vendor": "mikrotik"})
    assert reply.status_code == 200, reply.text
    [change] = reply.json()
    return dict(change)


def _while_reading(router: Router, then: Callable[[], Awaitable[None]]) -> None:
    given = router.get_firewall_filter_rules

    async def read() -> list[dict[str, Any]]:
        await then()
        return await given()

    router.get_firewall_filter_rules = read  # type: ignore[method-assign]


async def test_the_row_is_free_while_the_router_is_read(
    world: SimpleNamespace, router: Router
) -> None:
    """E529: another request got no lock on it until every table was read."""
    change_id = await _stage(world, OTHERS)
    free: list[bool] = []

    async def look() -> None:
        async with _session(world) as other:
            row = await other.execute(
                select(AdapterPendingChange.id)
                .where(AdapterPendingChange.id == change_id)
                .with_for_update(skip_locked=True)
            )
            free.append(row.scalar_one_or_none() is not None)

    _while_reading(router, look)
    assert await _answer(world, change_id) == "applied"
    assert free == [True]


async def test_no_transaction_is_open_while_the_router_is_read(
    world: SimpleNamespace, router: Router
) -> None:
    """E529: the lookup of the router's row began one after the row was let go, and a slow
    router held a pooled database connection for as long as the reads took."""
    change_id = await _stage(world, OTHERS)
    open_: list[bool] = []
    async with _session(world) as db:

        async def look() -> None:
            open_.append(db.in_transaction())

        _while_reading(router, look)
        change = await db.get_one(AdapterPendingChange, change_id)
        assert (await _apply(db, change)).status == "applied"
    assert open_ == [False]


async def test_a_change_for_what_is_gone_is_announced_once_it_is_stored(
    world: SimpleNamespace, router: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E529: it was closed without the event the applier's failure has, so no rule and no
    open page learned of it."""
    moved = {"endpoint-address": "203.0.113.11"}
    change_id = await _stage(world, moved, PEER, "update", "*77")
    heard: list[tuple[str, dict[str, Any], str]] = []

    async def publish(event: Any) -> None:
        heard.append((event.event_type, event.payload, await _status(world, change_id)))

    monkeypatch.setattr(events, "get_event_bus", lambda: SimpleNamespace(publish=publish))
    answer = await _answer(world, change_id)
    assert answer == "404 The router no longer has the WireGuard peer *77. Nothing was changed"
    [(kind, payload, stored)] = heard
    assert (kind, stored) == ("controller.change.failed", "failed")
    assert payload["change_id"] == str(change_id) and payload["status"] == "failed"
    assert payload["failure_reason"] == answer.removeprefix("404 ")
    assert payload["http_status"] == 404


async def test_a_change_discarded_meanwhile_is_not_sent(
    world: SimpleNamespace, router: Router
) -> None:
    """E529: with the row let go, what another request made of it counts."""
    change_id = await _stage(world, OTHERS)

    async def discard() -> None:
        async with _session(world) as other:
            await other.execute(text("SET LOCAL lock_timeout = '1s'"))
            await other.execute(
                update(AdapterPendingChange)
                .where(AdapterPendingChange.id == change_id)
                .values(status="discarded")
            )
            await other.commit()

    _while_reading(router, discard)
    assert (await _answer(world, change_id)).startswith("409 Another request")
    assert router.writes == []
    assert await _status(world, change_id) == "discarded"


async def test_two_requests_for_one_change_send_it_once(
    world: SimpleNamespace, router: Router
) -> None:
    """A double click: both see it pending, and the row is let go in between."""
    change_id = await _stage(world, OTHERS)

    async def slowly() -> None:
        await asyncio.sleep(0.2)

    _while_reading(router, slowly)
    answers = await asyncio.gather(_answer(world, change_id), _answer(world, change_id))
    assert [a for a in answers if a == "applied"] == ["applied"], answers
    assert [name for name, _ in router.writes] == ["add_firewall_filter_rule"]


async def test_a_router_that_does_not_answer_in_time_is_asked_about(
    world: SimpleNamespace, router: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E529: the reads had no limit but each one's own. Confirmed, it is sent."""
    monkeypatch.setattr(reach, "CHECK_SECONDS", 0.3, raising=False)
    change_id = await _stage(world, OTHERS)

    async def stall() -> None:
        await asyncio.sleep(3)

    _while_reading(router, stall)
    words = await _answer(world, change_id)
    assert words.startswith("409 ") and "did not answer" in words and "confirmed=true" in words
    assert router.writes == []
    assert await _status(world, change_id) == "pending"
    assert await _answer(world, change_id, confirmed=True) == "applied"


async def test_one_slow_table_does_not_take_the_whole_time(
    world: SimpleNamespace, router: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E529: it counts as one the router did not give, so what does not hang on it is
    still judged."""
    monkeypatch.setattr(reach, "READ_SECONDS", 0.3, raising=False)

    async def stall() -> list[dict[str, Any]]:
        await asyncio.sleep(3)
        return []

    router.get_routes = stall  # type: ignore[method-assign]
    words = await _answer(world, await _stage(world, _drop(**{"in-interface": "ether2"})))
    assert "could not read the routes" in words
    assert await _answer(world, await _stage(world, OTHERS)) == "applied"


async def test_the_question_is_one_the_page_can_answer(
    world: SimpleNamespace, router: Router, page: httpx.AsyncClient
) -> None:
    """E529: it was a bare 409, which the page showed like any other conflict. The refusal
    says of itself that it is a question. The change does not: only the router's rows tell,
    and those of the next apply."""
    drop = _drop(protocol="tcp")
    change_id = await _stage(world, drop)
    before = await _listed(world, page)
    assert (before["requires_confirmation"], before["payload"]) == (False, drop)

    apply = f"/gateway-vpn/changes/{change_id}/apply"
    for _ in range(2):  # asked again, it is asked with the same words
        refused = await page.post(apply, json={"force": True})
        assert refused.status_code == 409, refused.text
        error = refused.json()["error"]
        assert error["type"] == "confirmation_required"
        assert "could cut FreeSDN off from this router: FreeSDN reaches" in error["message"]
        after = await _listed(world, page)
        assert (after["requires_confirmation"], after["payload"]) == (False, drop)
        assert (after["status"], after["failure_reason"]) == ("pending", None)
    assert router.writes == []

    applied = await page.post(apply, json={"force": True, "confirmed": True})
    assert (applied.status_code, applied.json()["status"]) == (200, "applied"), applied.text
    assert applied.json()["requires_confirmation"] is False
    assert router.writes == [("add_firewall_filter_rule", (drop,))]


async def test_a_change_asked_about_is_looked_at_again(
    world: SimpleNamespace, router: Router, page: httpx.AsyncClient
) -> None:
    """E529: the question was noted on the change, the page sent the confirmation at once
    from then on, and who opened it days later never saw why it asks. What the router says
    now counts: the reason is today's, and without one it is applied."""
    change_id = await _stage(world, _drop(**{"in-interface": "ether1"}))
    asked = await _answer(world, change_id)
    assert "confirmed=true" in asked and "could not read" not in asked
    async with _session(world) as db:
        assert "confirmed" not in (await db.get_one(AdapterPendingChange, change_id)).payload
    assert (await _listed(world, page))["requires_confirmation"] is False

    given = router.get_routes

    async def refused() -> list[dict[str, Any]]:
        raise RuntimeError("busy")

    router.get_routes = refused  # type: ignore[method-assign]
    words = await _answer(world, change_id)
    assert "could not read the routes" in words and "confirmed=true" in words
    assert router.writes == []

    router.get_routes = given  # type: ignore[method-assign]
    router.routes[0]["immediate-gw"] = "192.0.2.254%ether2"  # recabled meanwhile
    router.routes[1] |= {"gateway": "ether2", "immediate-gw": "ether2"}
    assert await _answer(world, change_id) == "applied"
    [(_, (sent,))] = router.writes
    assert "confirmed" not in sent


@pytest.mark.parametrize("tunnel", [True, False])
async def test_a_refusal_no_confirmation_answers_is_not_a_question(
    world: SimpleNamespace, router: Router, page: httpx.AsyncClient, tunnel: bool
) -> None:
    """E258: the end of FreeSDN's own peer, and "try again", are plain refusals: the page
    must not offer a confirmation that changes nothing."""
    if tunnel:
        _behind_a_tunnel(router)
        change_id = await _stage(world, {"disabled": "true"}, PEER, "update", "*1")
        body, said = {"force": True}, "make this change on the router itself"
    else:

        async def refused() -> list[dict[str, Any]]:
            raise RuntimeError("busy")

        router.get_wireguard_peers = refused  # type: ignore[method-assign]
        change_id = await _stage(world, {}, PEER, "delete", "*1")
        body, said = {"force": True, "confirmed": True}, "try again"
    reply = await page.post(f"/gateway-vpn/changes/{change_id}/apply", json=body)
    assert reply.status_code == 409
    assert said in reply.text
    assert "confirmation_required" not in reply.text and "confirmed=true" not in reply.text
    if tunnel:
        assert (await _listed(world, page))["requires_confirmation"] is False
    assert router.writes == []


async def test_the_end_of_a_peer_is_not_sent_when_the_time_is_up(
    world: SimpleNamespace, router: Router, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E258: confirmed, it is still refused until FreeSDN knows it does not come in
    through the peer."""
    monkeypatch.setattr(reach, "CHECK_SECONDS", 0.3, raising=False)

    async def stall() -> list[dict[str, Any]]:
        await asyncio.sleep(3)
        return []

    router.get_wireguard_peers = stall  # type: ignore[method-assign]
    change_id = await _stage(world, {}, PEER, "delete", "*2")
    words = await _answer(world, change_id, confirmed=True)
    assert "try again" in words and "confirmed=true" not in words
    assert router.writes == []
    assert await _status(world, change_id) == "pending"
