# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The extension routes of a PBX, from the request to what is left on it (E587, E439).

The PBX is the stand-in that writes as FreePBX does (``_freepbx_fake``); the adapter, its
client, the change's record and the notifications are the real ones.
"""

from __future__ import annotations

import asyncio
import copy
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

import app.core.runtime_flags as rf
import app.db as app_db
from app.adapters.exceptions import outcome_unknown_cause
from app.adapters.freepbx import rest_client
from app.adapters.freepbx.adapter import FreePBXAdapter
from app.api.v1.endpoints import adapter_omada_vpn as staged_changes
from app.core import device_slot
from app.core.middleware import RequestIDMiddleware, setup_exception_handlers
from app.core.url_secrets import REPLY_TEXT_HIDDEN
from app.models.core import Organization, Site, User, UserRole
from app.models.notification import InAppNotification
from app.models.staging import AdapterPendingChange
from app.modules.voip import adapter_factory
from app.modules.voip import api as voip_api
from app.modules.voip.models import PBX, Extension
from app.modules.voip.schemas import ExtensionCreate, ExtensionUpdate
from app.modules.voip.service import VoIPService
from app.services.adapter_freepbx_base import FreePBXServiceBase
from app.services.adapter_freepbx_extensions import FreePBXExtensionsService
from app.services.adapter_freepbx_inbound_routes import FreePBXInboundRoutesService
from app.services.adapter_staging import AdapterStagingService
from tests.adapters._freepbx_fake import FakeFreePbx, client_of


@pytest_asyncio.fixture
async def desk(db_session, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """Extension 7920 on a PBX, and the route that changes it."""
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(rest_client, "LOST_ANSWER_WAITS", (0, 0, 0, 0), raising=False)
    org, other = (Organization(name=n, slug=uuid4().hex) for n in ("ours", "theirs"))
    db_session.add_all([org, other])
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    pbx = PBX(site_id=site.id, name="Office", pbx_type="freepbx", ip_address="192.0.2.31")
    db_session.add(pbx)
    await db_session.flush()
    row = Extension(
        pbx_id=pbx.id,
        extension_number="7920",
        display_name="Desk",
        caller_id_name="Desk",
        caller_id_number="100",
        settings={"outboundcid": '"Desk" <100>', "emergency_cid": "5550100"},
    )
    db_session.add(row)
    await db_session.commit()

    box = FakeFreePbx()
    box.add_user("7920", name="Desk", outboundcid='"Desk" <100>', ringtimer=35)
    box.astdb.entries["7920/screen"] = "memory"

    def _adapter(*_a: Any) -> FreePBXAdapter:
        adapter = FreePBXAdapter(
            host="pbx.example.test", username="admin", password="x", read_only=False
        )
        client = client_of(box)
        client._api_available = True

        async def _nothing() -> bool:
            return True

        adapter._rest, adapter._ami = client, box.astdb  # type: ignore[assignment]
        adapter.connect = adapter.disconnect = _nothing  # type: ignore[assignment, method-assign]
        return adapter

    async def _client(*_a: Any) -> FreePBXAdapter:
        return _adapter()

    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", _adapter)
    monkeypatch.setattr(FreePBXExtensionsService, "_get_client", _client)
    monkeypatch.setattr(voip_api, "_set_org", lambda service, _user: service)
    svc = VoIPService(db_session, organization_id=org.id)

    async def _patch(**change: Any) -> Any:
        return await voip_api.update_pbx_extension(
            pbx.id, "7920", ExtensionUpdate(**change), SimpleNamespace(), svc
        )

    async def _changes() -> list[AdapterPendingChange]:
        rows = await db_session.scalars(
            select(AdapterPendingChange)
            .where(AdapterPendingChange.organization_id == org.id)
            .execution_options(populate_existing=True)
        )
        return list(rows)

    return SimpleNamespace(
        org=org, other=other, pbx=pbx, row=row, box=box, svc=svc, patch=_patch, changes=_changes
    )


#: Settings with free text.
_LONG = (
    "accountcode",
    "rvolume",
    "dialopts",
    "cidnum",
    "answermode",
    "intercom",
    "cwtone",
    "concurrency_limit",
    "cfringtimer",
    "screen",
)


async def _stage(
    desk: SimpleNamespace, db: AsyncSession, operation: str, payload: dict[str, Any]
) -> AdapterPendingChange:
    made = await FreePBXExtensionsService(db).stage_change(
        feature=f"pbx.extension.{operation}",
        operation=operation,
        payload=payload,
        controller_id=desk.pbx.id,
        organization_id=desk.org.id,
        target_id="7920",
    )
    await db.commit()
    return made


async def _staged(
    desk: SimpleNamespace, db: AsyncSession, operation: str, payload: dict[str, Any]
) -> AdapterPendingChange:
    """The change staged and applied, as from the pending changes page."""
    made = await _stage(desk, db, operation, payload)
    return await AdapterStagingService(db).apply_change(
        made.id,
        applier=FreePBXExtensionsService(db).build_applier(made),
        force=True,
        confirmed=True,
    )


async def _reply(call: Callable[[], Awaitable[Any]]) -> tuple[int, str]:
    """What the page reads after ``call`` failed: the error on its way through the app."""
    app = FastAPI()
    setup_exception_handlers(app)

    @app.post("/change")
    async def _change() -> None:
        await call()

    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://ui.test") as client:
        answer = await client.post("/change")
    return answer.status_code, answer.json()["error"]["message"]


async def test_a_renamed_extension_keeps_working(desk) -> None:
    """E587 (High): its phone could no longer log in."""
    expected = copy.deepcopy((desk.box.users, desk.box.devices, desk.box.astdb.entries))
    expected[0]["7920"]["name"] = "Lobby"
    await desk.patch(display_name="Lobby")
    assert (desk.box.users, desk.box.devices, desk.box.astdb.entries) == expected
    assert [change.status for change in await desk.changes()] == ["applied"]


@pytest.mark.parametrize(
    ("trouble", "status", "said"),
    [
        ("no AMI", 409, 'write permission "system"'),
        ("an emergency caller ID", 409, "does not touch emergency settings"),
        ("no such extension", 404, "lists no user for extension 7920"),
    ],
)
async def test_a_change_freesdn_does_not_make_gives_the_reason(
    desk, db_session, trouble, status, said
) -> None:
    """E587: the route said "PBX communication error", and 502."""
    if trouble == "no AMI":
        desk.box.astdb.connected = False
    elif trouble == "no such extension":
        desk.box.users.clear()
    else:
        desk.box.devices["7920"]["emergency_cid"] = "5550100"
    with pytest.raises(HTTPException) as refused:
        await desk.patch(display_name="Lobby")
    assert refused.value.status_code == status and said in refused.value.detail
    assert desk.box.writes == []
    assert [change.status for change in await desk.changes()] == ["failed"]
    await db_session.refresh(desk.row)
    assert desk.row.display_name == "Desk"


async def test_a_blank_number_alone_is_answered_with_the_reason(desk) -> None:
    """E439: PATCH {"caller_id_number": ""} was a 502. FreePBX has one value for both."""
    with pytest.raises(HTTPException) as refused:
        await desk.patch(caller_id_number="")
    assert refused.value.status_code == 422
    assert "both blank to clear it" in refused.value.detail
    assert desk.box.writes == []

    await desk.patch(caller_id_name="", caller_id_number="")
    assert desk.box.users["7920"]["outboundcid"] == ""


async def test_settings_a_client_only_sends_back_do_not_stop_a_change(desk, db_session) -> None:
    """E567: ``settings`` is FreeSDN's copy and is not sent to the PBX."""
    await desk.patch(display_name="Lobby", settings=dict(desk.row.settings))
    assert desk.box.users["7920"]["name"] == "Lobby"
    (change,) = await desk.changes()
    assert "settings" not in change.payload


@pytest.mark.parametrize("make", [False, True])
async def test_a_new_emergency_setting_is_refused_with_the_reason(desk, make) -> None:
    """E567: 422 with the text; it was a 502."""
    settings = {"emergency_cid": "5550199"}
    with pytest.raises(HTTPException) as refused:
        if make:
            body = ExtensionCreate(extension_number="7925", display_name="x", settings=settings)
            await voip_api.create_pbx_extension(desk.pbx.id, body, SimpleNamespace(), desk.svc)
        else:
            await desk.patch(display_name="Lobby", settings=settings)
    assert refused.value.status_code == 422
    assert "never changes emergency calling settings" in refused.value.detail
    assert desk.box.writes == []


def _stopped_while_gone(box: FakeFreePbx) -> None:
    """The change is stopped (a restart, a time limit) after a read found no user."""
    box.unanswered = [["gone"]]
    take, reads = box.graphql, []

    async def _stopped(query: str, variables: Any = None, **kwargs: Any) -> dict[str, Any]:
        if box.writes:
            reads.append(query)
        if len(reads) == 2:
            raise asyncio.CancelledError
        return await take(query, variables, **kwargs)

    box.graphql = _stopped  # type: ignore[method-assign]


async def _people(
    desk: SimpleNamespace, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> Callable[[str], Awaitable[dict[str, str]]]:
    """Users of two organizations; the answer gives, for a kind of notification about the
    desk's PBX, who has it, with its title and text."""
    people = {
        name: User(
            email=f"{uuid4().hex}@example.test",
            username=uuid4().hex,
            hashed_password="x",
            role=role.value,
            organization_id=org.id,
            is_active=active,
        )
        for name, role, org, active in (
            ("ours", UserRole.ORG_ADMIN, desk.org, True),
            ("super", UserRole.SUPER_ADMIN, desk.other, True),
            ("theirs", UserRole.ORG_ADMIN, desk.other, True),
            ("viewer", UserRole.VIEWER, desk.org, True),
            ("gone", UserRole.ORG_ADMIN, desk.org, False),
        )
    }
    db_session.add_all(people.values())
    await db_session.commit()
    ids = {person.id: name for name, person in people.items()}
    # Its own session, on the test's connection: another one does not see the test's rows.
    connection = await db_session.connection()
    monkeypatch.setattr(
        app_db,
        "async_session_factory",
        lambda: AsyncSession(bind=connection, join_transaction_mode="create_savepoint"),
    )

    async def _told(kind: str) -> dict[str, str]:
        notes = await db_session.scalars(
            select(InAppNotification).where(
                InAppNotification.data["kind"].astext == kind,
                InAppNotification.data["pbx_id"].astext == str(desk.pbx.id),
            )
        )
        return {ids[note.user_id]: f"{note.title}: {note.body}" for note in notes}

    return _told


@pytest.mark.parametrize("staged", [False, True])
@pytest.mark.parametrize("trouble", ["an error", "the later reads fail", "stopped"])
async def test_a_lost_extension_is_recorded_and_told_to_the_administrators(
    desk, db_session, monkeypatch, staged, trouble
) -> None:
    """E587: whoever made the change reads the answer; the others would hear it from the
    person whose phone is dead. Second review (High): after a lost answer a read that failed
    made it "it was not made", and nobody was told; nor when the change was stopped."""
    told = await _people(desk, db_session, monkeypatch)
    if trouble == "an error":
        desk.box.fails_half_way = 9
    elif trouble == "stopped":
        _stopped_while_gone(desk.box)
    else:
        desk.box.unanswered = [["gone", *["unread"] * 30]]

    with pytest.raises(asyncio.CancelledError if trouble == "stopped" else HTTPException) as failed:
        if staged:
            await _staged(desk, db_session, "update", {"name": "Lobby"})
        else:
            await desk.patch(display_name="Lobby")

    said = "removed the user of extension 7920 and did not write it again"
    if trouble != "stopped":
        assert failed.value.status_code == 502 and said in failed.value.detail
    (change,) = await desk.changes()
    assert change.status == "reconciliation_required" and said in change.failure_reason
    notes = await told("extension_user_lost")
    assert sorted(notes) == ["ours", "super"]
    assert all(said in note and "PBX Office lost an extension" in note for note in notes.values())


@pytest.mark.parametrize("staged", [False, True])
@pytest.mark.parametrize("answer", ["none", "an error"])
async def test_an_extension_nobody_could_read_after_the_change_is_told_to_the_administrators(
    desk, db_session, monkeypatch, staged, answer
) -> None:
    """E587, third review: its user may be gone, and only whoever made the change knew."""
    told = await _people(desk, db_session, monkeypatch)
    if answer == "none":
        desk.box.unanswered = [["unread"] * 30]
    else:
        desk.box.fails_half_way, desk.box.reads_lost = 1, 30
    with pytest.raises(HTTPException) as failed:
        if staged:
            await _staged(desk, db_session, "update", {"name": "Lobby"})
        else:
            await desk.patch(display_name="Lobby")
    said = "could not read the extension after it: its user may be missing"
    (change,) = await desk.changes()
    assert failed.value.status_code == 502 and said in failed.value.detail
    assert change.status == "reconciliation_required" and said in change.failure_reason
    notes = await told("extension_user_not_read")
    assert sorted(notes) == ["ours", "super"]
    title = "PBX Office may have lost an extension"
    assert all(said in note and title in note for note in notes.values())


@pytest.fixture
def through_the_api(desk, db_session, monkeypatch) -> Callable[..., Awaitable[Any]]:
    """The change made by one of the two routes, the staged one with a change that waits."""
    monkeypatch.setattr(staged_changes, "assert_can_access_site", lambda *_a, **_k: None)

    async def _serves_site(*_a: Any) -> None:
        return None

    monkeypatch.setattr(staged_changes, "_assert_controller_serves_site", _serves_site)

    async def _make(staged: bool, **change: Any) -> Any:
        if not staged:
            return await desk.patch(**(change or {"display_name": "Lobby"}))
        (change,) = await desk.changes()
        user = SimpleNamespace(
            id=None,
            organization_id=desk.org.id,
            is_site_limited=False,
            has_permission=lambda _name: True,
            has_min_role=lambda _role: True,
        )
        body = staged_changes.ApplyPendingChangeRequest(force=True)
        return await staged_changes.apply_change(change.id, body, user, db_session)  # type: ignore[arg-type]

    return _make


async def _stopped_by_a_restart(box: FakeFreePbx, call: Callable[[], Awaitable[Any]]) -> None:
    """``call`` as a request that FreeSDN's stop cancels at the first question after the
    write: uvicorn cancels the request's task once, and the middleware's cancel scope then
    cancels what runs in it again at every await."""
    app = FastAPI()
    app.add_middleware(RequestIDMiddleware)
    setup_exception_handlers(app)

    @app.post("/change")
    async def _change() -> None:
        await call()

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://ui.test") as client:
        request = asyncio.create_task(client.post("/change"))
        take = box.graphql

        async def _cancelled(query: str, variables: Any = None, **kwargs: Any) -> dict[str, Any]:
            if box.writes and not query.startswith("mutation") and not request.cancelling():
                request.cancel()
            await asyncio.sleep(0.01)
            return await take(query, variables, **kwargs)

        box.graphql = _cancelled  # type: ignore[method-assign]
        with pytest.raises(asyncio.CancelledError):
            await request
        box.graphql = take  # type: ignore[method-assign]


@pytest.mark.parametrize("staged", [False, True])
@pytest.mark.parametrize("trouble", ["none", "FreePBX adds no user", "nor the second time"])
async def test_a_restart_does_not_cut_a_change_short(
    desk, db_session, monkeypatch, through_the_api, staged, trouble
) -> None:
    """E587, third review (High): stopped while the user was gone, the change lost the put-back
    of the settings, the alert and the record, as each of their awaits was cancelled again.
    And nobody was left to write the user again."""
    told = await _people(desk, db_session, monkeypatch)
    before = copy.deepcopy((desk.box.users, desk.box.astdb.entries))
    desk.box.fails_half_way = {"none": 0, "FreePBX adds no user": 1}.get(trouble, 9)
    if staged:
        await _stage(desk, db_session, "update", {"name": "Lobby"})

    await _stopped_by_a_restart(desk.box, lambda: through_the_api(staged))

    (change,) = await desk.changes()
    if trouble == "none":
        before[0]["7920"]["name"] = "Lobby"
        assert (desk.box.users, desk.box.astdb.entries) == before
        assert change.status == "applied"
    elif trouble == "FreePBX adds no user":
        assert (desk.box.users, desk.box.astdb.entries) == before
        assert change.status == "failed"
        assert "the extension is not changed" in change.failure_reason
    else:
        said = "removed the user of extension 7920 and did not write it again"
        assert change.status == "reconciliation_required" and said in change.failure_reason
        assert sorted(await told("extension_user_lost")) == ["ours", "super"]
        assert desk.box.astdb.entries["7920/screen"] == "memory"
        return
    # The PBX's turn is free again.
    desk.box.fails_half_way = 0
    await desk.patch(display_name="Hall")
    assert desk.box.users["7920"]["name"] == "Hall"


async def _to_reload(desk: SimpleNamespace, db_session: AsyncSession) -> bool:
    """Whether the PBX page offers "Apply Config"."""
    settings = await db_session.scalar(select(PBX.settings).where(PBX.id == desk.pbx.id))
    return bool((settings or {}).get("needs_reload"))


@pytest.mark.parametrize("staged", [False, True])
@pytest.mark.parametrize("ends", ["stopped", "late"])
async def test_what_freesdn_shows_of_a_change_is_the_new_state(
    desk, db_session, monkeypatch, through_the_api, staged, ends
) -> None:
    """E587, fourth review: a staged change that FreeSDN's stop ran into was "applied", but the
    page offered no "Apply Config", and the edit form kept the old name and caller ID: the
    next change of one of them wrote the other back. After a slow change too the form did."""
    kept = {"emergency_cid": "5550100", "name": "Desk", "outboundcid": '"Desk" <100>'}
    desk.row.settings = dict(kept)
    await db_session.commit()
    if staged:
        change = {"name": "Lobby", "outboundcid": '"Hall" <200>'}
        await _stage(desk, db_session, "update", change)
    direct = {"display_name": "Lobby", "caller_id_name": "Hall", "caller_id_number": "200"}

    async def _make() -> Any:
        return await through_the_api(staged, **direct)

    if ends == "stopped":
        await _stopped_by_a_restart(desk.box, _make)
    else:
        monkeypatch.setattr(staged_changes, "request_time_left", lambda: 10.0)
        await _make()

    assert desk.box.users["7920"]["outboundcid"] == '"Hall" <200>'
    await db_session.refresh(desk.row)
    row = desk.row
    shown = (row.display_name, row.caller_id_name, row.caller_id_number)
    assert shown == ("Lobby", "Hall", "200")
    expected = {**kept, "name": "Lobby", "outboundcid": '"Hall" <200>'}
    assert {key: row.settings.get(key) for key in kept} == expected
    assert await _to_reload(desk, db_session)


@pytest.mark.parametrize("staged", [False, True])
@pytest.mark.parametrize(
    ("trouble", "to_reload"),
    [
        ("a setting not put back", True),
        ("the user is lost", False),
        ("as it was", False),
        ("refused", False),
    ],
)
async def test_a_change_that_failed_half_way_still_waits_for_a_reload(
    desk, db_session, monkeypatch, through_the_api, staged, trouble, to_reload
) -> None:
    """E587, fourth review: the new name was in FreePBX, and because one setting could not be
    put back the page offered no "Apply Config" for it."""
    await _people(desk, db_session, monkeypatch)
    if trouble == "a setting not put back":
        desk.box.astdb.refuses_after_the_first = "DBPut"
    elif trouble == "refused":
        desk.box.errors["updateCoreUser"] = "Not today"
    else:
        desk.box.fails_half_way = 9 if trouble == "the user is lost" else 1
    if staged:
        await _stage(desk, db_session, "update", {"name": "Lobby"})
    with pytest.raises(HTTPException):
        await through_the_api(staged)
    made = desk.box.users.get("7920", {}).get("name") == "Lobby"
    assert made is to_reload
    assert await _to_reload(desk, db_session) is to_reload


@pytest.mark.parametrize("staged", [False, True])
@pytest.mark.parametrize("trouble", ["settings not put back", "both answers lost", "one lost"])
async def test_an_extension_that_is_as_it_was_is_not_said_to_be_changed(
    desk, db_session, monkeypatch, staged, trouble
) -> None:
    """E587, third review: the record said "the extension is not changed" and "the change may
    already have been applied"."""
    monkeypatch.setattr(rest_client, "WRITE_OVER_SECONDS", 0)
    if trouble == "settings not put back":
        desk.box.fails_half_way = 1
        desk.box.astdb.refuses_after_the_first = "DBPut"
    else:
        desk.box.unanswered = [["gone"], *([["made"]] if trouble == "both answers lost" else [])]
    with pytest.raises(HTTPException) as failed:
        if staged:
            await _staged(desk, db_session, "update", {"name": "Lobby"})
        else:
            await desk.patch(display_name="Lobby")
    assert desk.box.users["7920"]["name"] == "Desk"
    (change,) = await desk.changes()
    assert (failed.value.status_code, change.status) == (502, "reconciliation_required")
    for text in (failed.value.detail, change.failure_reason):
        assert "the extension is not changed" in text
        assert "may already have been applied" not in text and "UNKNOWN" not in text


@pytest.mark.parametrize("staged", [False, True])
async def test_a_change_does_not_wait_for_ari(desk, db_session, monkeypatch, staged) -> None:
    """E587, third review: a firewalled ARI port, which no change uses, took eight seconds of
    the fourteen a change may begin in."""
    asked: list[str] = []
    made = VoIPService._adapter_from_pbx

    def _login(name: str) -> Callable[[], Awaitable[None]]:
        async def _connect() -> None:
            asked.append(name)

        return _connect

    def _adapter(*_a: Any) -> FreePBXAdapter:
        adapter = made(None, desk.pbx)  # type: ignore[arg-type]
        del adapter.connect
        for name in ("ami", "ari", "rest"):
            client = getattr(adapter, f"_{name}")
            monkeypatch.setattr(client, "connect", _login(name), raising=False)
        return adapter

    async def _adopt(*_a: Any, **_k: Any) -> None:
        return None

    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", _adapter)
    monkeypatch.setattr(adapter_factory, "build_freepbx_adapter_from_pbx", _adapter)
    monkeypatch.setattr(FreePBXExtensionsService, "_get_client", FreePBXServiceBase._get_client)
    monkeypatch.setattr("app.adapters.pool.adapter_pool.adopt", _adopt)
    if staged:
        await _staged(desk, db_session, "update", {"name": "Lobby"})
    else:
        await desk.patch(display_name="Lobby")
    assert desk.box.users["7920"]["name"] == "Lobby"
    assert sorted(asked) == ["ami", "rest"]


@pytest.mark.parametrize("staged", [False, True])
async def test_settings_not_put_back_are_named_to_whoever_made_the_change(
    desk, db_session, staged
) -> None:
    """E587: after a write the PBX took, the answer and the record were a general text, and
    nobody could set the value again by hand."""
    desk.box.astdb.refuses_after_the_first = "DBPut"

    with pytest.raises(HTTPException) as failed:
        if staged:
            await _staged(desk, db_session, "update", {"name": "Lobby"})
        else:
            await desk.patch(display_name="Lobby")

    said = 'Set them by hand on extension 7920: call screening (was "memory")'
    assert failed.value.status_code == 502 and said in failed.value.detail
    # The API shows the text of an error that is marked itself, and a general one for others.
    assert outcome_unknown_cause(failed.value) is failed.value
    (change,) = await desk.changes()
    assert change.status == "reconciliation_required" and said in change.failure_reason


@pytest.mark.parametrize("staged", [False, True])
async def test_the_settings_are_named_when_the_pbxs_own_words_are_hidden(
    desk, db_session, staged
) -> None:
    """E587, review: the write failed too, with a text that may hold a credential, and the
    answer and the record had neither. Second review: the app judged the whole text once
    more, and the page read only that it is hidden."""
    desk.box.astdb.refuses_after_the_first = "DBPut"
    desk.box.astdb.entries |= {"7920/pinless": "NOPASSWD", "7920/dialopts": "Ttr:5"}
    desk.box.complains["updateCoreUser"] = "SQLSTATE[HY000] password=hunter2"

    async def _make() -> None:
        if staged:
            await _staged(desk, db_session, "update", {"name": "Lobby"})
        else:
            await desk.patch(display_name="Lobby")

    status, answer = await _reply(_make)
    assert status == 502
    (change,) = await desk.changes()
    for text in (answer, change.failure_reason):
        assert 'call screening (was "memory"), pinless dialing (was "NOPASSWD")' in text
        assert 'Asterisk dial options (was "Ttr:5")' in text
        assert REPLY_TEXT_HIDDEN in text and "hunter2" not in text


@pytest.mark.parametrize("staged", [False, True])
async def test_a_long_list_of_settings_is_whole(desk, db_session, staged) -> None:
    """E587, second review: the answer names the record for the list, and the record cut it."""
    desk.box.astdb.refuses_after_the_first = "DBPut"
    long = {key: f"{key} {'x' * 90} end" for key in _LONG}
    desk.box.astdb.entries |= {f"7920/{key}": value for key, value in long.items()}

    async def _make() -> None:
        if staged:
            await _staged(desk, db_session, "update", {"name": "Lobby"})
        else:
            await desk.patch(display_name="Lobby")

    _, answer = await _reply(_make)
    (change,) = await desk.changes()
    for text in (answer, change.failure_reason):
        assert [value for value in long.values() if value not in text] == []


@pytest.mark.parametrize("staged", [False, True])
async def test_a_pin_that_was_probably_set_says_how_to_check_it(desk, db_session, staged) -> None:
    """E587, second review: "FreeSDN lost the PBX's answer", with the new PIN in place."""
    desk.box._mailbox("7920", "1111", name="Desk")
    desk.box.astdb.entries["7920/novmpw"] = "yes"
    desk.box.unanswered = [["made"]]

    def _go_on() -> None:
        if desk.box.writes:
            desk.box.go_on()

    desk.box.astdb.asked = _go_on

    async def _make() -> None:
        change = {"voicemail_enabled": True, "voicemail_pin": "4821"}
        if staged:
            await _staged(desk, db_session, "update", change)
        else:
            await desk.patch(**change)

    status, answer = await _reply(_make)
    (change,) = await desk.changes()
    assert (status, change.status) == (502, "reconciliation_required")
    for text in (answer, change.failure_reason):
        assert "the PIN was probably set. Check it: call *98" in text and "4821" not in text
    assert desk.box.astdb.entries["7920/novmpw"] == "yes"


@pytest.mark.parametrize("staged", [False, True])
async def test_a_change_whose_answer_was_lost_is_applied_once_the_pbx_shows_it(
    desk, db_session, staged
) -> None:
    """E587, review: recorded as unknown, with the settings reset after it."""
    desk.box.unanswered = [["", "gone", "made"]]
    if staged:
        await _staged(desk, db_session, "update", {"name": "Lobby"})
    else:
        await desk.patch(display_name="Lobby")
    assert desk.box.users["7920"]["name"] == "Lobby"
    assert desk.box.astdb.entries["7920/screen"] == "memory"
    assert [change.status for change in await desk.changes()] == ["applied"]


@pytest.mark.parametrize("staged", [False, True])
async def test_a_change_that_may_still_come_says_what_to_look_at(desk, db_session, staged) -> None:
    """E587, review."""
    desk.box.unanswered = [[]]
    with pytest.raises(HTTPException) as failed:
        if staged:
            await _staged(desk, db_session, "update", {"name": "Lobby"})
        else:
            await desk.patch(display_name="Lobby")
    (change,) = await desk.changes()
    assert (failed.value.status_code, change.status) == (502, "reconciliation_required")
    for text in (failed.value.detail, change.failure_reason):
        assert "FreePBX may still make this change" in text
        assert 'call screening (was "memory")' in text


@pytest.mark.parametrize("staged", [False, True])
async def test_a_change_that_is_stopped_says_that_nobody_checked_the_user(
    desk, db_session, staged
) -> None:
    """E587, review: the record had the general text of the sweep, some minutes later."""
    write = desk.box.graphql

    async def _stopped(query: str, variables: Any = None, **kwargs: Any) -> dict[str, Any]:
        answer = await write(query, variables, **kwargs)
        if query.startswith("mutation"):
            raise asyncio.CancelledError
        return answer

    desk.box.graphql = _stopped
    with pytest.raises(asyncio.CancelledError):
        if staged:
            await _staged(desk, db_session, "update", {"name": "Lobby"})
        else:
            await desk.patch(display_name="Lobby")
    (change,) = await desk.changes()
    assert change.status == "reconciliation_required"
    assert "did not check the user of extension 7920" in change.failure_reason
    assert 'call screening (was "memory")' in change.failure_reason
    assert "The outcome is UNKNOWN" in change.failure_reason


@pytest.mark.parametrize("staged", [False, True])
@pytest.mark.parametrize("unread", [False, True])
async def test_an_extension_with_an_emergency_caller_id_stays(
    desk, db_session, staged, unread
) -> None:
    """E587, review, project rule: a delete takes the emergency caller ID with it. Second
    review: when the read failed the answer was a 502 that did not say nothing was sent."""
    if unread:
        desk.box.errors["fetchExtension"] = "Internal server error"
    else:
        desk.box.devices["7920"]["emergency_cid"] = "5550100"
    with pytest.raises(HTTPException) as refused:
        if staged:
            await _staged(desk, db_session, "delete", {})
        else:
            await voip_api.delete_pbx_extension(desk.pbx.id, "7920", SimpleNamespace(), desk.svc)
    assert refused.value.status_code == 409
    assert "does not touch emergency settings" in refused.value.detail
    assert "Delete it in FreePBX" in refused.value.detail
    assert desk.box.writes == [] and "7920" in desk.box.users
    (change,) = await desk.changes()
    assert change.status == "failed" and "Delete it in FreePBX" in change.failure_reason
    await db_session.refresh(desk.row)
    assert desk.row.deleted_at is None


async def test_staged_and_direct_changes_take_the_turn_of_one_pbx(
    desk, db_session, monkeypatch
) -> None:
    """Review: after the PBX got another address, a staged change took the turn of the old
    one, and both could write at the same time."""
    await _staged(desk, db_session, "update", {"name": "Lobby"})  # makes the paired entry
    desk.pbx.ip_address = "192.0.2.99"
    await db_session.commit()
    turns: list[str | None] = []
    take = device_slot.acquire_write_turn

    async def _take(device: str | None, holder: str, **kwargs: Any) -> Any:
        turns.append(device)
        return await take(device, holder, **kwargs)

    monkeypatch.setattr(device_slot, "acquire_write_turn", _take)
    await _staged(desk, db_session, "update", {"name": "Desk"})
    await desk.patch(display_name="Lobby")
    assert turns == ["host:192.0.2.99"] * 2


async def test_a_route_change_with_a_blank_number_is_refused(desk, db_session, monkeypatch) -> None:
    """E580, second review: the route took the calls to every number. Refused when it is
    staged, and when a change staged before the upgrade is applied."""
    monkeypatch.setattr(
        FreePBXInboundRoutesService, "_get_client", FreePBXExtensionsService._get_client
    )
    desk.box.add_route("5550107911", destination="ext-group,600,1", description="Main")
    before = copy.deepcopy(desk.box.routes)
    service = FreePBXInboundRoutesService(db_session)

    async def _stage(number: str) -> AdapterPendingChange:
        return await service.stage_change(
            feature="pbx.inbound_route.update",
            operation="update",
            payload={"extension": number, "destination": "ext-group,600,1"},
            controller_id=desk.pbx.id,
            organization_id=desk.org.id,
            target_id="5550107911",
        )

    made = await _stage("5550107912")
    made.payload = {**made.payload, "extension": ""}  # as an older FreeSDN staged it
    await db_session.commit()
    with pytest.raises(HTTPException) as refused:
        await AdapterStagingService(db_session).apply_change(
            made.id, applier=service.build_applier(made), force=True
        )
    assert refused.value.status_code == 422
    assert "create a route without a number" in refused.value.detail
    assert desk.box.routes == before and desk.box.writes == []
    assert [change.status for change in await desk.changes()] == ["failed"]

    with pytest.raises(HTTPException) as refused:
        await _stage("")
    assert refused.value.status_code == 422
    assert "create a route without a number" in refused.value.detail


async def test_a_renamed_route_says_what_does_not_move_with_it(
    desk, db_session, monkeypatch
) -> None:
    """E580, review: the caller ID lookup and the fax detection of the route were gone, and
    the change read as applied."""
    monkeypatch.setattr(
        FreePBXInboundRoutesService, "_get_client", FreePBXExtensionsService._get_client
    )
    desk.box.add_route("5550107911", destination="ext-group,600,1", description="Main")
    service = FreePBXInboundRoutesService(db_session)
    made = await service.stage_change(
        feature="pbx.inbound_route.update",
        operation="update",
        payload={"extension": "5550107912", "destination": "ext-group,600,1"},
        controller_id=desk.pbx.id,
        organization_id=desk.org.id,
        target_id="5550107911",
    )
    await db_session.commit()
    applied = await AdapterStagingService(db_session).apply_change(
        made.id, applier=service.build_applier(made), force=True
    )
    assert set(desk.box.routes) == {("5550107912", "")}
    said = applied.applied_response["message"]
    assert "5550107911/ is now 5550107912/" in said
    assert "caller ID lookup, fax detection, language, call recording" in said


@pytest.mark.parametrize("staged", [False, True])
async def test_a_new_pin_says_what_freepbx_does_not_keep(desk, db_session, staged) -> None:
    """E587: a new PIN resets the options of the mailbox that FreePBX's API does not show, and
    the answer and the record said only that the extension is updated."""
    desk.box._mailbox("7920", "1111", name="Desk", email="desk@example.test", attach=True)
    if staged:
        change = {"voicemail_enabled": True, "voicemail_pin": "4821"}
        applied = await _staged(desk, db_session, "update", change)
        said = str(applied.applied_response)
    else:
        reply = await desk.patch(voicemail_enabled=True, voicemail_pin="4821")
        said = reply["message"]
    box = desk.box.mailboxes["7920"]
    assert (box["password"], box["email"], box["attach"]) == ("4821", "desk@example.test", "yes")
    assert "resets other mailbox options such as the message limit" in said
    assert "4821" not in said


@pytest.mark.parametrize("staged", [False, True])
async def test_a_deleted_extension_says_what_freepbx_keeps(desk, db_session, staged) -> None:
    """E589: FreePBX's API leaves the User Manager account it made for the extension, with
    its password, and nothing said so."""
    if staged:
        applied = await _staged(desk, db_session, "delete", {})
        said = str(applied.applied_response)
    else:
        reply = await voip_api.delete_pbx_extension(
            desk.pbx.id, "7920", SimpleNamespace(), desk.svc
        )
        said = reply["message"]
    assert desk.box.users == {}
    assert "User Manager account" in said and "remove it in FreePBX" in said
