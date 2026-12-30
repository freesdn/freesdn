# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the PBX page gets for calls, voicemail boxes, queues, trunks and an edited
extension.

* Active calls, voicemail boxes and queues read over AMI reached the page as Asterisk's
  own headers (``Channel``, ``Queue``): every column was "-" and Hang up named no channel
  (E436, E437). The synced cache holds such rows, so they are put right when read.
* A trunk set to register read "registered" with its provider down (E438).
* A rename must never clear the outbound caller ID on the PBX, and a cleared one must
  reach it (E439).
* A PBX could never be changed again once its controller entry was deleted (E539).

Header names as the lab PBX sent them (the ``freepbx/ami_*`` recordings). No recording has
a voicemail box: those names are Asterisk's documentation's. Real PostgreSQL; no PBX is
contacted.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.adapters.freepbx import adapter as freepbx_adapter
from app.adapters.freepbx.exceptions import AMIConnectionError
from app.adapters.freepbx.rest_client import FreePBXRestClient
from app.core.middleware import setup_exception_handlers
from app.models.core import Controller, Organization, Site
from app.modules.voip import api as voip_api
from app.modules.voip.models import PBX, Extension
from app.modules.voip.module import _fabric_active_calls_handler
from app.modules.voip.schemas import ActiveCallResponse, QueueResponse, VoicemailBoxResponse
from app.modules.voip.service import VoIPService
from app.services.adapter_freepbx_extensions import FreePBXExtensionsService
from tests.adapters._freepbx_fake import FakeFreePbx, client_of
from tests.adapters.test_freepbx_transport import _oauth_client
from tests.fixtures_harness.ami_cassette import AmiCassette

CALL = {
    "Event": "CoreShowChannel",
    "ActionID": "A2",
    "Channel": "PJSIP/7920-00000001",
    "ChannelState": "6",
    "ChannelStateDesc": "Up",
    "CallerIDNum": "7920",
    "CallerIDName": "Front Desk",
    "ConnectedLineNum": "<unknown>",
    "ConnectedLineName": "<unknown>",
    "AccountCode": "",
    "Context": "from-internal",
    "Exten": "7921",
    "Application": "Dial",
    "Duration": "00:01:05",
    "BridgeId": "",
}
SHOWN_CALL = {
    "channel": "PJSIP/7920-00000001",
    "caller_id_name": "Front Desk",
    "caller_id_num": "7920",
    "connected_line_name": None,
    "connected_line_num": None,
    "state": "Up",
    "application": "Dial",
    "duration": 65,
    "bridge_id": None,
    "context": "from-internal",
    "extension": "7921",
}
BOX = {
    "Event": "VoicemailUserEntry",
    "ActionID": "A3",
    "VMContext": "default",
    "VoiceMailbox": "7920",
    "Fullname": "Front Desk",
    "Email": "desk@example.test",
    "TimeZone": "central",
    "NewMessageCount": "3",
    "OldMessageCount": "1",
}
SHOWN_BOX = {
    "mailbox": "7920",
    "context": "default",
    "name": "Front Desk",
    "email": "desk@example.test",
    "new_messages": 3,
    "old_messages": 1,
    "settings": {"TimeZone": "central"},
}
QUEUE = {
    "Event": "QueueSummary",
    "Queue": "400",
    "LoggedIn": "2",
    "Available": "1",
    "Callers": "4",
    "HoldTime": "12",
    "TalkTime": "90",
    "LongestHoldTime": "33",
    "ActionID": "A4",
}
SHOWN_QUEUE = {
    "name": "400",
    "member_count": 2,
    "callers_waiting": 4,
    "holdtime": 12,
    "talk_time": 90,
    "settings": {"Available": "1", "LongestHoldTime": "33"},
}
GRID_QUEUE = {"extension": "401", "descr": "Support"}


def _lower(row: dict[str, Any]) -> dict[str, Any]:
    return {key.lower(): value for key, value in row.items()}


class _Pbx:
    """A PBX that answers its reads with ``rows``."""

    ami = SimpleNamespace(connected=True)

    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows

    async def connect(self) -> bool:
        return True

    async def disconnect(self) -> None:
        return None

    async def _read(self) -> AdapterResult:
        return AdapterResult.ok(self.rows)

    get_active_calls = list_queues = list_voicemail_boxes = list_trunks_with_details = _read

    async def get_trunk(self, _trunk_id: str) -> AdapterResult:
        return AdapterResult.fail("the PBX is off")

    async def update_extension(self, number: str, data: dict[str, Any], **_k: Any) -> AdapterResult:
        pbx = FakeFreePbx()
        pbx.add_user(number, name="Desk", outboundcid="<1>")
        await client_of(pbx).update_extension(number, data, astdb=pbx.astdb)
        self.rows.append(pbx.users[number])
        return AdapterResult.ok({"ok": True})


@pytest_asyncio.fixture
async def page(db_session, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """The PBX page's routes for one PBX; ``rows`` is what the PBX answers."""
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    org = Organization(name="pbx page", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    pbx = PBX(site_id=site.id, name="pbx", pbx_type="freepbx", ip_address="192.0.2.30", settings={})
    db_session.add(pbx)
    await db_session.commit()
    rows: list[dict[str, Any]] = []
    monkeypatch.setattr(VoIPService, "_adapter_from_pbx", lambda *_a: _Pbx(rows))
    monkeypatch.setattr(voip_api, "_set_org", lambda service, _user, **_k: service)
    svc = VoIPService(db_session, organization_id=org.id)

    async def _get(name: str, *args: Any) -> Any:
        return await getattr(voip_api, name)(pbx.id, *args, SimpleNamespace(), svc)

    async def _synced(**cache: Any) -> None:
        await db_session.execute(
            update(PBX).where(PBX.id == pbx.id).values(settings={"synced_cache": cache})
        )
        await db_session.commit()
        await db_session.refresh(pbx)

    return SimpleNamespace(get=_get, synced=_synced, rows=rows, pbx=pbx, org=org, svc=svc)


@pytest.mark.parametrize(
    ("sent", "seconds"), [("00:01:05", 65), ("65", 65), ("27:00:00", 97200), ("", 0)]
)
async def test_an_active_call_has_the_pages_names(page, sent, seconds) -> None:
    """E436."""
    page.rows += [{**CALL, "Duration": sent}, _lower({**CALL, "Duration": sent})]

    reply = await page.get("get_pbx_active_calls")

    assert reply == {"items": [{**SHOWN_CALL, "duration": seconds}] * 2, "total": 2}


async def test_the_dashboard_counts_calls_not_channels(page, monkeypatch) -> None:
    """E1509: a call between two phones has a channel for each and counted as two."""

    async def _states() -> list[Any]:
        return []

    async def _version() -> str:
        return "22.0.0"

    ami = SimpleNamespace(connected=True, get_extension_states=_states, get_version=_version)
    monkeypatch.setattr(_Pbx, "ami", ami)
    monkeypatch.setattr(_Pbx, "ari", SimpleNamespace(connected=False), raising=False)
    monkeypatch.setattr(_Pbx, "rest", SimpleNamespace(api_available=False), raising=False)
    await page.synced(trunks=[])
    first = [{**CALL, "Channel": f"PJSIP/{n}-1", "Linkedid": "1766.1"} for n in (7920, 7921)]
    page.rows += [*first, _lower({**CALL, "Linkedid": "1766.9"}), CALL]

    assert (await page.get("get_pbx_dashboard"))["active_calls"] == 3
    page.rows.clear()
    assert (await page.get("get_pbx_dashboard"))["active_calls"] == 0


async def test_an_inbound_route_shows_where_it_goes(page) -> None:
    """E443: the destination column was empty with an API application, which names it in
    another field; FreePBX's web page names it as the page does."""
    route = {"id": "5551234/", "extension": "5551234", "grppre": "Sales: "}
    api = {**route, "destinationConnection": "Extensions:201 Desk"}
    web = {**route, "destination": "from-did-direct,201,1"}
    await page.synced(dids=[api, web, route])

    reply = await page.get("list_pbx_dids")

    shown = [{**api, "destination": "Extensions:201 Desk"}, web, route]
    assert reply["items"] == shown
    assert (await page.svc.get_pbx_full_config(page.pbx.id))["dids"] == shown


async def test_an_automation_still_finds_amis_names(page, db_session) -> None:
    """E436: a saved automation that reads ``CallerIDNum`` found nothing after the change."""
    page.rows += [CALL]
    ctx = SimpleNamespace(
        db=db_session, organization_id=page.org.id, params={"pbx_id": str(page.pbx.id)}
    )

    told = await _fabric_active_calls_handler(ctx)

    assert told.success and told.output["count"] == 1
    (call,) = told.output["calls"]
    assert call == {**CALL, **SHOWN_CALL}


async def test_calls_without_ami_have_a_code_and_fill_no_log(page, monkeypatch, caplog) -> None:
    """E187: the page asks every five seconds, and each time was a 502 like any other and two
    error lines with a traceback."""
    monkeypatch.setattr(_Pbx, "ami", SimpleNamespace(connected=False))
    app = FastAPI()
    setup_exception_handlers(app)

    @app.get("/calls")
    async def _calls() -> Any:
        return await page.get("get_pbx_active_calls")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        reply = await client.get("/calls")

    error = reply.json()["error"]
    assert (reply.status_code, error["type"]) == (503, "ami_not_connected")
    assert "AMI is not connected" in error["message"]
    assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []


async def test_a_pbx_without_ami_is_logged_once_until_it_answers(monkeypatch, caplog) -> None:
    """E187: every connect logged it."""
    monkeypatch.setattr(freepbx_adapter, "_NOT_CONNECTED", set(), raising=False)
    answers = {"ami": True}

    async def _connected() -> bool:
        return True

    async def _ami() -> bool:
        if not answers["ami"]:
            raise AMIConnectionError("connection refused")
        return True

    async def _connect() -> list[str]:
        caplog.clear()
        adapter = freepbx_adapter.FreePBXAdapter(
            host="pbx.example.test", username="admin", password="x"
        )
        adapter._ami.connect, adapter._ari.connect = _ami, _connected  # type: ignore[method-assign]
        adapter._rest.connect = _connected  # type: ignore[method-assign]
        adapter._rest._api_available = True
        await adapter.connect()
        return [r.getMessage() for r in caplog.records if "FreePBX AMI" in r.getMessage()]

    with caplog.at_level(logging.INFO):
        assert await _connect() == []
        answers["ami"] = False
        (first,) = await _connect()
        assert "connect failed" in first and await _connect() == []
        answers["ami"] = True
        assert await _connect() == ["FreePBX AMI connected again"]
        assert await _connect() == []


@pytest.mark.parametrize("synced", [True, False])
async def test_a_voicemail_box_has_the_pages_names(page, synced) -> None:
    """E437: from the last sync's raw rows, and read from the PBX now."""
    raw = [BOX, _lower(BOX), SHOWN_BOX]
    page.rows += raw
    if synced:
        await page.synced(voicemail_boxes=raw)

    reply = await page.get("list_pbx_voicemail_boxes")

    first, second, third = reply["items"]
    assert first == third == SHOWN_BOX
    assert second == {**SHOWN_BOX, "settings": {"timezone": "central"}}


async def test_the_boxes_say_when_they_were_read(page) -> None:
    """Their message counts are as old as the last sync (E1763)."""
    before = datetime.now(UTC)
    page.rows.append(BOX)
    live = await page.get("list_pbx_voicemail_boxes")
    assert datetime.fromisoformat(live["read_at"]) >= before and live["read_error"] is None

    await page.synced(voicemail_boxes=[BOX], synced_at="2026-12-29T10:00:00+00:00")
    reply = await page.get("list_pbx_voicemail_boxes")
    assert (reply["read_at"], reply["read_error"]) == ("2026-12-29T10:00:00+00:00", None)

    failed = {"voicemail_boxes": "Voicemail: no answer"}
    await page.synced(
        voicemail_boxes=[BOX], synced_at="2026-12-29T11:00:00+00:00", section_errors=failed
    )
    reply = await page.get("list_pbx_voicemail_boxes")
    assert (reply["read_at"], reply["read_error"]) == (None, "Voicemail: no answer")
    assert reply["total"] == 1  # an earlier sync's


async def test_the_overview_counts_the_boxes_messages_and_names_the_last_sync(page) -> None:
    """The unread messages were counted in a list nothing fills, always 0; the last sync
    was the time the PBX last answered (E1763)."""
    reply = await page.get("get_pbx_dashboard")
    assert (reply["unread_voicemails"], reply["last_sync"]) == (None, None)

    await page.synced(
        voicemail_boxes=[BOX, _lower(BOX), SHOWN_BOX, {"mailbox": "7999"}],
        synced_at="2026-12-29T10:00:00+00:00",
    )
    reply = await page.get("get_pbx_dashboard")
    assert (reply["unread_voicemails"], reply["voicemail_boxes"]) == (9, 4)
    assert reply["last_sync"] == "2026-12-29T10:00:00+00:00" != reply["last_seen"]


@pytest.mark.parametrize("synced", [True, False])
async def test_a_queue_read_over_ami_has_the_pages_names(page, synced) -> None:
    """E437: its name was in ``Queue``. A row of FreePBX's web page stays as it is."""
    raw = [QUEUE, SHOWN_QUEUE, GRID_QUEUE]
    page.rows += raw
    if synced:
        await page.synced(queues=raw)

    reply = await page.get("list_pbx_queues")

    # Completed and abandoned calls are not in the summary: left out, never a made-up 0.
    assert reply == {"items": [SHOWN_QUEUE, SHOWN_QUEUE, GRID_QUEUE], "total": 3}


async def test_the_config_page_has_the_same_rows(page) -> None:
    """E437, E438."""
    await page.synced(
        voicemail_boxes=[BOX],
        queues=[QUEUE],
        trunks=[{"name": "carrier", "status": "registered"}],
    )
    config = await page.get("get_pbx_full_config")
    assert config["voicemail_boxes"] == [SHOWN_BOX]
    assert config["queues"] == [SHOWN_QUEUE]
    assert config["trunks"] == [{"name": "carrier", "status": "configured"}]


@pytest.mark.parametrize(
    ("recording", "event", "route", "schema"),
    [
        ("ami_hangup_transfer", "CoreShowChannel", "get_pbx_active_calls", ActiveCallResponse),
        ("ami_phone_to_phone", "CoreShowChannel", "get_pbx_active_calls", ActiveCallResponse),
        ("ami_reads", "QueueSummary", "list_pbx_queues", QueueResponse),
    ],
)
async def test_what_the_lab_pbx_sent_is_shown(page, recording, event, route, schema) -> None:
    """E436, E437: every row of the recordings gets its name and passes the reply's schema."""
    cassette = AmiCassette(f"freepbx/{recording}")
    if cassette.load_path is None:
        pytest.skip("no recording")
    cassette.load()
    heard = [dict(m["recv"]) for m in cassette.messages if "recv" in m]  # type: ignore[arg-type]
    page.rows += [row for row in heard if row.get("Event") == event]
    assert page.rows

    reply = await page.get(route)

    for raw, shown in zip(page.rows, reply["items"], strict=True):
        schema.model_validate(shown)
        assert set(shown) <= set(schema.model_fields)
        name = "channel" if schema is ActiveCallResponse else "name"
        assert shown[name] == raw["Channel" if name == "channel" else "Queue"]
        assert "<unknown>" not in shown.values()


def test_the_box_names_match_the_reply_schema() -> None:
    assert VoicemailBoxResponse(**SHOWN_BOX).model_dump() == SHOWN_BOX


# ── E438: a trunk's state ──────────────────────


@pytest.mark.parametrize(
    ("trunk", "status"),
    [
        ({"registration": "send"}, "configured"),
        ({"registration": "receive"}, "configured"),
        ({}, "configured"),
        ({"registration": "send", "disabled": "on"}, "disabled"),
    ],
)
async def test_a_trunks_configuration_is_not_its_registration(monkeypatch, trunk, status) -> None:
    """E438: "registered" and "online" came from the configuration alone."""
    client, _ = _oauth_client()

    async def _trunks(_self: Any) -> list[dict[str, Any]]:
        return [{"trunkid": "1", "name": "carrier", **trunk}]

    async def _page(_self: Any, _trunk_id: str) -> dict[str, Any]:
        return {}

    monkeypatch.setattr(FreePBXRestClient, "list_trunks", _trunks)
    monkeypatch.setattr(FreePBXRestClient, "get_trunk_pjsip_settings", _page)

    (listed,) = await client.list_trunks_with_details()
    one = await client.get_trunk("1")
    assert one is not None and (listed["status"], one["status"]) == (status, status)


async def test_a_trunk_synced_before_loses_the_made_up_state(page) -> None:
    """E438: the cache keeps the old word until the next sync."""
    await page.synced(
        trunks=[
            {"trunkid": str(n), "name": f"t{n}", "status": status}
            for n, status in enumerate(("registered", "online", "disabled"))
        ]
    )
    listed = (await page.get("list_pbx_trunks"))["items"]
    assert [trunk["status"] for trunk in listed] == ["configured", "configured", "disabled"]
    assert (await page.get("get_pbx_trunk_detail", "0"))["status"] == "configured"


# ── E1506: a trunk's login at its provider ─────────────────

_REGISTER = "4930123:pr0vider-secret@sip.example.com/4930123"
_TRUNK_PAGE = f"""
<input type="text" name="trunk_name" value="carrier">
<input type="text" class="form-control" name="register" id="register" value="{_REGISTER}">
"""


def test_a_trunks_registration_is_not_read_off_its_page() -> None:
    """The login of a chan_sip or IAX2 trunk is one text, "user:secret@host"."""
    settings = FreePBXRestClient._parse_trunk_html(_TRUNK_PAGE)
    assert settings == {"trunk_name": "carrier", "register": "***"}
    assert "register" not in FreePBXRestClient._parse_trunk_html('<input name="x" value="1">')


async def test_a_registration_synced_before_is_shown_nowhere(page) -> None:
    """The copy an earlier sync kept has it in clear: every reply, a backup, a remembered
    answer and the next sync's copy leave it out."""
    from app.modules.voip.backup import _redact
    from app.modules.voip.service import _scrub_cache_entries
    from app.services.adapter_redaction import redact_list
    from app.services.device_live_read import _for_cache

    trunk = {"trunkid": "0", "name": "t0", "tech": "iax2", "register": _REGISTER}
    await page.synced(trunks=[trunk])

    replies = [
        await page.get("list_pbx_trunks"),
        await page.get("get_pbx_trunk_detail", "0"),
        await page.get("get_pbx_full_config"),
        await page.get("get_pbx"),
        redact_list([trunk]),
        _redact({"synced_cache": {"trunks": [trunk]}}),
        _for_cache({"items": [trunk]}),
        _scrub_cache_entries([trunk]),
    ]

    for number, reply in enumerate(replies):
        assert "pr0vider-secret" not in repr(reply), number
        # A PBX reply may leave the whole cache out.
        assert number == 3 or "t0" in repr(reply), number


# ── E439: the outbound caller ID of an edited extension ────────────


async def _extension(db: Any, pbx: PBX, **fields: Any) -> Extension:
    row = Extension(pbx_id=pbx.id, extension_number="7920", display_name="Desk", **fields)
    db.add(row)
    await db.commit()
    return row


@pytest.mark.parametrize(
    ("known", "staged", "sent"),
    [
        # FreeSDN shows a caller ID and the operator removed it
        (
            '"Desk" <100>',
            {"name": "Lobby", "outboundcid": ""},
            {"name": "Lobby", "outboundcid": ""},
        ),
        ('"Desk" <100>', {"outboundCid": ""}, {"outboundcid": ""}),
        # the form was blank because FreeSDN has not read it: a rename
        (None, {"name": "Lobby", "outboundcid": ""}, {"name": "Lobby"}),
        ("", {"name": "Lobby", "outboundcid": ""}, {"name": "Lobby"}),
        # a value, or no caller ID at all
        (None, {"outboundcid": "<200>"}, {"outboundcid": "<200>"}),
        ('"Desk" <100>', {"name": "Lobby"}, {"name": "Lobby"}),
    ],
)
async def test_only_a_caller_id_the_operator_saw_is_cleared(
    db_session, page, known, staged, sent
) -> None:
    """E439: what is recorded for review, and then what is changed on the PBX."""
    settings = {} if known is None else {"outboundcid": known}
    await _extension(db_session, page.pbx, settings=settings)
    svc = FreePBXExtensionsService(db_session)
    recorded: list[dict[str, Any]] = []

    async def _stage(**change: Any) -> None:
        recorded.append(change["payload"])

    svc._stage = _stage  # type: ignore[method-assign]
    await svc.stage_change(
        feature="pbx.extension.update",
        operation="update",
        payload=staged,
        controller_id=page.pbx.id,
        organization_id=page.org.id,
        target_id="7920",
    )
    pbx = FakeFreePbx()
    pbx.add_user("7920", name="Desk", outboundcid='"Desk" <100>')
    expected = pbx.users["7920"] | sent
    await client_of(pbx).update_extension("7920", recorded[0], astdb=pbx.astdb)

    assert pbx.users["7920"] == expected


async def test_clearing_a_caller_id_nobody_knows_is_refused(db_session, page) -> None:
    """E439: it would be recorded empty and read applied, with nothing sent."""
    await _extension(db_session, page.pbx, settings={})
    with pytest.raises(HTTPException) as refused:
        await FreePBXExtensionsService(db_session).stage_change(
            feature="pbx.extension.update",
            operation="update",
            payload={"outboundcid": ""},
            controller_id=page.pbx.id,
            organization_id=page.org.id,
            target_id="7920",
        )
    assert refused.value.status_code == 400 and "sync the PBX" in refused.value.detail


@pytest.mark.parametrize(
    ("change", "sent", "shown"),
    [
        ({"caller_id_name": "", "caller_id_number": ""}, "", ""),
        ({"caller_id_name": "Lobby"}, '"Lobby" <100>', '"Lobby" <100>'),
    ],
)
async def test_a_direct_update_stores_what_the_pbx_was_told(
    db_session, page, change, sent, shown
) -> None:
    """E439: the blank was stored here and never sent. The copy the edit form starts from
    follows, or the next rename sends the old caller ID back."""
    row = await _extension(
        db_session,
        page.pbx,
        caller_id_name="Desk",
        caller_id_number="100",
        settings={"outboundcid": '"Desk" <100>'},
    )

    await page.svc.update_pbx_extension(page.pbx.id, "7920", change)

    assert [(row["name"], row["outboundcid"]) for row in page.rows] == [("Desk", sent)]
    stored = (
        await db_session.execute(select(Extension.settings).where(Extension.id == row.id))
    ).scalar_one()
    assert stored["outboundcid"] == shown


# ── E539: the controller entry made for a PBX ────────────────


async def test_a_pbx_can_be_changed_after_its_controller_entry_was_deleted(
    db_session, page
) -> None:
    """E539: the insert met the deleted row's id, and every staged change of the PBX
    answered 409 "raced; retry" for good. The same row is used again, with the PBX's
    address as it is now; a PBX that is gone does not take its entry back."""
    pbx_id, org_id = page.pbx.id, page.org.id
    svc = FreePBXExtensionsService(db_session)

    async def _stage(name: str) -> Any:
        made = await svc.stage_change(
            feature="pbx.extension.update",
            operation="update",
            payload={"name": name},
            controller_id=pbx_id,
            organization_id=org_id,
            target_id="7920",
        )
        await db_session.commit()
        return made

    await _stage("Lobby")
    entry = await db_session.get(Controller, pbx_id)
    entry.deleted_at, entry.is_active = datetime.now(UTC), False
    page.pbx.ip_address = "192.0.2.31"
    await db_session.commit()

    change = await _stage("Desk")

    assert (change.controller_id, change.status) == (pbx_id, "pending")
    await db_session.refresh(entry)
    assert (entry.deleted_at, entry.is_active, entry.host) == (None, True, "192.0.2.31")
    assert (entry.sync_enabled, entry.config) == (False, {"paired_from": "voip.pbx"})

    entry.deleted_at = page.pbx.deleted_at = datetime.now(UTC)
    await db_session.commit()
    svc = FreePBXExtensionsService(db_session)
    with pytest.raises(HTTPException) as refused:
        await _stage("Gone")
    assert refused.value.status_code == 404
    await db_session.refresh(entry)
    assert entry.deleted_at is not None
