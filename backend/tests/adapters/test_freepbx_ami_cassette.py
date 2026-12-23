# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreePBX over Asterisk's manager interface (AMI), replayed from recordings of the
REAL lab PBX (FreePBX 17, Asterisk 22; tests/fixtures_harness/ami_cassette.py).

``ami_reads``: what FreeSDN reads over AMI (and what it falls back to when FreePBX's API
is not available): the Asterisk version, the PBX and its endpoints, the extensions, one
extension's state and device info, the queues, the active calls and the voicemail boxes.
Extension 7913 (made through FreeSDN for the recording) has no phone registered: its
PJSIP endpoint reads Unavailable, its hint in FreePBX's ``ext-local`` state 4.
``ami_originate``: a call originated from 7913 as the PBX page does it: the channel taken
from the extension's own hint (``PJSIP/7913``; Asterisk 22 has no chan_sip), the async
Originate queued, then Asterisk's OriginateResponse: it tried that PJSIP endpoint and
failed, as no phone is registered (nothing rang, nothing was dialled).
``ami_queue_members``: queue members as the PBX page changes them (``VoIPService``'s
queue member calls: the adapter's write without ``force``, read-only mode off) on the
lab's test queue ``fsdn-cassette``: a member added, refused when added again, paused and
unpaused, removed, refused when removed again and when paused once gone; each step read
back with QueueStatus.
``ami_database``: an entry of its own in Asterisk's database, written, read back, emptied
and removed (how a changed extension's settings are put back, E587).
``ami_hangup_transfer``: a call hung up and transferred as the PBX page does it, without a
phone: the lab's two hold numbers (7990 and 7991 in ``from-internal-custom``, the PBX's
``extensions_custom.conf``: answered, then two minutes of Wait; nothing rings, nothing is
dialled) take a call originated on a Local channel to 7990. Its ``;2`` half, read in the
active calls, is transferred to 7991 (a premium-rate destination refused first, before
anything is sent) and read back there, then hung up: both halves gone. Hanging it up or
transferring it again: the PBX's own refusals.
``ami_phone_to_phone``: the owner's FreePBX condition [1] (hang-up and transfer on a real
phone-to-phone call) as the PBX saw it: the lab GXP2170's two lines (extensions 7920 and
7921 on one phone). A call originated from 7920 to 7921 rings line 1, which answers, then
line 2, which answers; FreeSDN reads both channels Up. Call A: line 2's channel hung up,
both legs gone. Call B: line 2's channel transferred to 7991 (an AMI Redirect: that leg
goes on there, line 1's is hung up), read Up there, then hung up. While recording, the
phone answers each ringing line through FreeSDN's Grandstream client (its call API,
``acceptcall``); a replay needs no phone: the polls of the active calls replay in order
and decide every step.

RECORD ONLY AGAINST THE DISPOSABLE LAB PBX (VM 1056; AMI on 10.250.0.16:5038 for
10.250.0.0/16 since 2026-12-08). Besides FREESDN_RECORD_FIXTURES=1 and
FREESDN_CASSETTE_DIR (off-repo) it needs FREESDN_RECORD_HOST, FREESDN_RECORD_USERNAME /
FREESDN_RECORD_PASSWORD (the AMI manager and its secret) and, for the queue members,
FREESDN_RECORD_WRITES set to the same host; the phone call also FREESDN_RECORD_PHONE
(the lab phone's address) with FREESDN_RECORD_PHONE_USERNAME / _PASSWORD. The queue ``fsdn-cassette`` is defined in
the PBX's ``queues_custom.conf``; its member is ``PJSIP/7913``. A member an interrupted
recording left is removed first.

Absent cassettes skip (public CI). The fake-PBX test at the bottom records and replays a
conversation against a loopback stand-in, so the harness itself runs in CI.
"""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from app.adapters.freepbx import FreePBXAdapter
from app.adapters.freepbx.adapter import AMI_REFUSED
from app.adapters.freepbx.ami_client import AMIClient
from app.adapters.freepbx.exceptions import AMIProtocolError
from tests.adapters._cassette_adapter import require_lab_write_target
from tests.fixtures_harness import recording_enabled
from tests.fixtures_harness.ami_cassette import parse, render, use_ami_cassette

QUEUE, MEMBER, NAME = "fsdn-cassette", "PJSIP/7913", "fsdn cassette"
EXTENSION = "7913"
UNAVAILABLE = "4"  # ExtensionState: no phone registered

Scenario = Callable[[Any], Awaitable[None]]


def _pbx(port: int = 5038, host: str = "pbx.invalid") -> FreePBXAdapter:
    user, secret = "replay", "replay"
    if recording_enabled() and os.environ.get("FREESDN_RECORD_HOST"):
        host = os.environ["FREESDN_RECORD_HOST"]
        user = os.environ.get("FREESDN_RECORD_USERNAME", "")
        secret = os.environ.get("FREESDN_RECORD_PASSWORD", "")
    return FreePBXAdapter(host=host, username=user, password=secret, ami_port=port, read_only=False)


async def _members(pbx: Any) -> dict[str, dict[str, str]]:
    rows = await pbx.ami.get_queue_status(QUEUE)
    return {
        r.headers.get("Location") or r.headers.get("Interface", ""): r.headers
        for r in rows
        if r.headers.get("Queue") == QUEUE
    }


async def ami_reads(pbx: Any) -> None:
    version = pbx._asterisk_version
    assert version and version[0].isdigit(), version
    devices = await pbx.discover_devices()
    assert devices[0].device_type == "pbx" and devices[0].firmware_version == version
    phones = {d.name: d for d in devices[1:]}
    phone = phones[MEMBER]  # a PJSIP endpoint: "PJSIP/7913", not "SIP/7913"
    assert phone.ip_address is None and phone.status == "offline", phone
    extensions = await pbx.list_extensions()
    assert extensions.success, extensions.error
    assert len(devices) == 1 + len(extensions.data)
    status = await pbx.get_device_status(EXTENSION)
    # Read in ext-local, where FreePBX keeps the hint ("default" read -1, no hint).
    assert status["state"] == UNAVAILABLE and status["online"] is False, status
    assert status["hint"].startswith(MEMBER + "&"), status
    info = await pbx.get_device_info(EXTENSION)
    assert info is not None and info.name == MEMBER and info.status == "offline", info
    queues = await pbx.list_queues()
    assert queues.success, queues.error
    assert QUEUE in {q.get("Queue") for q in queues.data}, queues.data
    calls = await pbx.get_active_calls()
    assert calls.success and calls.data == [], calls
    boxes = await pbx.list_voicemail_boxes()
    assert boxes.success and isinstance(boxes.data, list), boxes


async def ami_queue_members(pbx: Any) -> None:
    if MEMBER in await _members(pbx):  # an interrupted recording's member
        assert (await pbx.queue_remove_member(QUEUE, MEMBER)).success
    added = await pbx.queue_add_member(QUEUE, MEMBER, NAME)
    assert added.success, added.error
    member = (await _members(pbx))[MEMBER]
    assert (member.get("Name") or member.get("MemberName")) == NAME, member
    assert member["Paused"] == "0", member
    again = await pbx.queue_add_member(QUEUE, MEMBER, NAME)
    # The PBX's own refusal, marked as such: the API answers 409 with it.
    assert not again.success and again.error_code == AMI_REFUSED, again
    assert "Already there" in str(again.error), again

    paused = await pbx.queue_pause_member(QUEUE, MEMBER, True, NAME)
    assert paused.success, paused.error
    member = (await _members(pbx))[MEMBER]
    assert member["Paused"] == "1" and member.get("PausedReason") == NAME, member
    resumed = await pbx.queue_pause_member(QUEUE, MEMBER, False)
    assert resumed.success, resumed.error
    assert (await _members(pbx))[MEMBER]["Paused"] == "0"

    removed = await pbx.queue_remove_member(QUEUE, MEMBER)
    assert removed.success, removed.error
    assert MEMBER not in await _members(pbx)
    gone = await pbx.queue_remove_member(QUEUE, MEMBER)
    assert not gone.success and gone.error_code == AMI_REFUSED, gone
    stray = await pbx.queue_pause_member(QUEUE, MEMBER, True)
    assert not stray.success and stray.error, stray


async def ami_originate(pbx: Any) -> None:
    channel = await pbx.extension_channel(EXTENSION)
    assert channel == MEMBER, channel
    answered: asyncio.Future[dict[str, str]] = asyncio.get_running_loop().create_future()

    async def on_response(msg: Any) -> None:
        if not answered.done():
            answered.set_result(dict(msg.headers))

    pbx.ami.on_event("OriginateResponse", on_response)
    result = await pbx.originate_call(channel, EXTENSION, force=True)
    assert result.success, result.error
    response = await asyncio.wait_for(answered, 30)
    assert response.get("Response") == "Failure", response
    assert response.get("Channel") == MEMBER, response


HOLD, MOVED = "7990", "7991"  # the lab's hold numbers (answered, then Wait)


async def _held(pbx: Any) -> dict[str, dict[str, str]]:
    """The live channels at the hold numbers: channel name -> CoreShowChannel headers."""
    calls = await pbx.get_active_calls()
    assert calls.success, calls.error
    return {c["Channel"]: c for c in calls.data if c.get("Exten") in (HOLD, MOVED)}


async def _settled() -> None:
    if recording_enabled():  # a replay serves the recorded answers in order
        await asyncio.sleep(1)


async def ami_hangup_transfer(pbx: Any) -> None:
    for leftover in await _held(pbx):  # an interrupted recording's call
        await pbx.hangup_call(leftover, force=True)
        await _settled()
    assert await _held(pbx) == {}

    answered: asyncio.Future[dict[str, str]] = asyncio.get_running_loop().create_future()

    async def on_response(msg: Any) -> None:
        if not answered.done():
            answered.set_result(dict(msg.headers))

    pbx.ami.on_event("OriginateResponse", on_response)
    made = await pbx.originate_call(f"Local/{HOLD}@from-internal", HOLD, force=True)
    assert made.success, made.error
    response = await asyncio.wait_for(answered, 30)
    assert response.get("Response") == "Success", response
    await _settled()
    held = await _held(pbx)
    halves = sorted(held)
    assert len(halves) == 2, halves
    assert all(h.startswith(f"Local/{HOLD}@from-internal-") for h in halves), halves
    assert [h[-2:] for h in halves] == [";1", ";2"], halves
    call = halves[1]  # the half running the hold number's dialplan
    assert held[call]["Exten"] == HOLD and held[call].get("Application") == "Wait", held[call]

    premium = await pbx.transfer_call(call, "1900555", force=True)
    assert not premium.success and "premium-rate" in str(premium.error), premium
    moved = await pbx.transfer_call(call, MOVED, force=True)
    assert moved.success, moved.error
    await _settled()
    held = await _held(pbx)
    assert held[call]["Exten"] == MOVED, held.get(call)

    hung = await pbx.hangup_call(call, force=True)
    assert hung.success, hung.error
    await _settled()
    assert await _held(pbx) == {}  # a Local pair goes together
    again = await pbx.hangup_call(call, force=True)
    assert not again.success and again.error_code == AMI_REFUSED, again
    gone = await pbx.transfer_call(call, MOVED, force=True)
    assert not gone.success and gone.error_code == AMI_REFUSED, gone


LINE_1, LINE_2 = "7920", "7921"  # the lab GXP2170's two accounts (one phone)


async def _answer_on_the_phone() -> None:
    """Answer the phone's ringing line, as FreeSDN's phone client does (recording only)."""
    if not recording_enabled():
        return
    from app.adapters.grandstream.client import GrandstreamPhoneClient

    phone = GrandstreamPhoneClient(
        os.environ["FREESDN_RECORD_PHONE"],
        os.environ["FREESDN_RECORD_PHONE_PASSWORD"],
        username=os.environ["FREESDN_RECORD_PHONE_USERNAME"],
    )
    async with phone:
        await phone.phone_operation("ANSWER")


async def _lines(pbx: Any) -> dict[str, dict[str, str]]:
    """The live channels of the phone's two lines: channel name -> CoreShowChannel."""
    calls = await pbx.get_active_calls()
    assert calls.success, calls.error
    mine = (f"PJSIP/{LINE_1}-", f"PJSIP/{LINE_2}-")
    return {c["Channel"]: c for c in calls.data if c.get("Channel", "").startswith(mine)}


def _up(lines: dict[str, dict[str, str]], line: str) -> list[str]:
    return [
        ch
        for ch, c in lines.items()
        if ch.startswith(f"PJSIP/{line}-") and c.get("ChannelStateDesc") == "Up"
    ]


async def _until(pbx: Any, done: Callable[[dict[str, dict[str, str]]], bool]) -> dict:
    """Read the lines until ``done``; a line that rings is answered on the phone."""
    lines: dict[str, dict[str, str]] = {}
    for _ in range(40):
        lines = await _lines(pbx)
        if done(lines):
            return lines
        if any(c.get("ChannelStateDesc") == "Ringing" for c in lines.values()):
            await _answer_on_the_phone()
        await _settled()
    raise AssertionError(f"the phone's lines never got there: {lines}")


async def _phone_to_phone(pbx: Any) -> str:
    """Originate 7920 -> 7921; both lines answer. Returns line 2's channel."""
    made = await pbx.originate_call(await pbx.extension_channel(LINE_1), LINE_2, force=True)
    assert made.success, made.error
    lines = await _until(pbx, lambda ls: bool(_up(ls, LINE_1) and _up(ls, LINE_2)))
    return _up(lines, LINE_2)[0]


async def ami_phone_to_phone(pbx: Any) -> None:
    for leftover in await _lines(pbx):  # an interrupted recording's call
        await pbx.hangup_call(leftover, force=True)
    await _until(pbx, lambda ls: not ls)
    assert await pbx.extension_channel(LINE_1) == f"PJSIP/{LINE_1}"

    # Call A: line 2's channel hung up; both legs go.
    two = await _phone_to_phone(pbx)
    hung = await pbx.hangup_call(two, force=True)
    assert hung.success, hung.error
    await _until(pbx, lambda ls: not ls)
    if recording_enabled():  # the phone settles before the next call
        await asyncio.sleep(5)

    # Call B: line 2's channel transferred to 7991; line 1's leg is hung up.
    two = await _phone_to_phone(pbx)
    moved = await pbx.transfer_call(two, MOVED, force=True)
    assert moved.success, moved.error
    there = await _until(
        pbx,
        lambda ls: (
            ls.get(two, {}).get("Exten") == MOVED
            and ls[two].get("ChannelStateDesc") == "Up"
            and not any(ch.startswith(f"PJSIP/{LINE_1}-") for ch in ls)
        ),
    )
    assert list(there) == [two], there
    hung = await pbx.hangup_call(two, force=True)
    assert hung.success, hung.error
    await _until(pbx, lambda ls: not ls)


async def ami_database(pbx: Any) -> None:
    """E587: what an extension change reads and puts back in Asterisk's database: an entry
    written, read back, removed and read as none. 7913 is no extension on the lab PBX."""
    entry = f"{EXTENSION}/fsdn-cassette"
    assert await pbx._ami.database_get("AMPUSER", entry) is None
    await pbx._ami.database_put("AMPUSER", entry, "HhTtr")
    assert await pbx._ami.database_get("AMPUSER", entry) == "HhTtr"
    await pbx._ami.database_put("AMPUSER", entry, "")
    assert await pbx._ami.database_get("AMPUSER", entry) == ""
    await pbx._ami.database_delete("AMPUSER", entry)
    assert await pbx._ami.database_get("AMPUSER", entry) is None


SCENARIOS: list[tuple[str, Scenario, bool]] = [
    ("ami_database", ami_database, True),
    ("ami_reads", ami_reads, False),
    ("ami_queue_members", ami_queue_members, True),
    ("ami_originate", ami_originate, True),
    ("ami_hangup_transfer", ami_hangup_transfer, True),
    ("ami_phone_to_phone", ami_phone_to_phone, True),
]


@pytest.mark.parametrize(
    ("name", "scenario", "writes"), SCENARIOS, ids=[n for n, _, _ in SCENARIOS]
)
async def test_ami_replays(name: str, scenario: Scenario, writes: bool) -> None:
    if writes:
        require_lab_write_target()
    if name == "ami_phone_to_phone" and recording_enabled():
        if not os.environ.get("FREESDN_RECORD_PHONE"):
            pytest.skip("recording the phone call needs FREESDN_RECORD_PHONE (the lab phone)")
    elif recording_enabled() and not os.environ.get("FREESDN_RECORD_HOST"):
        pytest.skip("recording needs FREESDN_RECORD_HOST (the lab PBX)")
    with use_ami_cassette(f"freepbx/{name}"):
        pbx = _pbx()
        await pbx.ami.connect()
        try:
            pbx._asterisk_version = await pbx.ami.get_version()  # as connect() does
            await scenario(pbx)
        finally:
            await pbx.ami.disconnect()


# ── What the lab PBX answered, parsed (runs in public CI) ─────────────────────────


@pytest.mark.parametrize(
    ("hint", "device"),
    [
        ("PJSIP/7913&Custom:DND7913,CustomPresence:7913", "PJSIP/7913"),
        ("SIP/101&Custom:DND101", "SIP/101"),
        ("Custom:DND7913&PJSIP/7913", "PJSIP/7913"),
        ("Custom:DND7913,CustomPresence:7913", None),
        ("", None),
        ("PJSIP/79 13", None),
    ],
)
def test_the_dial_device_comes_from_the_hint(hint: str, device: str | None) -> None:
    from app.adapters.freepbx.adapter import _hint_device

    assert _hint_device(hint) == device


@pytest.mark.parametrize(
    ("status", "online"),
    [("0", True), ("1", True), ("8", True), ("4", False), ("-1", False), ("", False)],
)
def test_extension_state_online(status: str, online: bool) -> None:
    from app.adapters.freepbx.adapter import _extension_online

    assert _extension_online(status) is online


class _States:
    connected = True

    def __init__(self, *answers: dict[str, str]) -> None:
        self.answers = list(answers)
        self.contexts: list[str] = []

    async def get_extension_states(self, extensions: list[str]) -> list[Any]:
        from app.adapters.freepbx.ami_client import AMIMessage

        return [AMIMessage(headers=self.answers.pop(0)) for _ in extensions]


async def test_originate_rings_the_extensions_own_device() -> None:
    pbx = _pbx()
    pbx._ami = _States(  # type: ignore[assignment]
        {"Response": "Success", "Status": "4", "Hint": "PJSIP/7913&Custom:DND7913"},
        {"Response": "Success", "Status": "0", "Hint": "SIP/101&Custom:DND101"},
        {"Response": "Success", "Status": "-1", "Hint": ""},
    )
    assert await pbx.extension_channel("7913") == "PJSIP/7913"
    assert await pbx.extension_channel("101") == "SIP/101"  # an older chan_sip PBX
    assert await pbx.extension_channel("200") == "PJSIP/200"  # no hint: FreePBX's default


async def test_extension_state_is_read_where_freepbx_keeps_hints() -> None:
    from app.adapters.freepbx.ami_client import AMIClient

    sent: list[dict[str, str]] = []
    client = AMIClient(host="pbx.invalid", port=5038, username="u", secret="s")

    async def send_action(action: str, headers: dict[str, str] | None = None, **_: Any) -> Any:
        sent.append({"Action": action, **(headers or {})})

    client.send_action = send_action  # type: ignore[method-assign]
    await client.get_extension_states(["7913"])
    assert sent == [{"Action": "ExtensionState", "Exten": "7913", "Context": "ext-local"}]


# ── The harness against a loopback stand-in (runs in public CI) ──────────────────


class _FakeAsterisk:
    """Just enough AMI: Login, CoreSettings, QueueAdd and QueueStatus, Ping, Logoff."""

    def __init__(self) -> None:
        self.members: list[str] = []
        self.port = 0
        self._server: asyncio.AbstractServer | None = None

    async def __aenter__(self) -> _FakeAsterisk:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_exc: object) -> None:
        assert self._server is not None
        self._server.close()
        await self._server.wait_closed()

    def _answers(self, action: str, aid: str, msg: dict[str, str]) -> list[list[list[str]]]:
        ok = [["Response", "Success"], ["ActionID", aid]]
        if action == "Login":
            return [
                ok + [["Message", "Authentication accepted"]],
                [["Event", "FullyBooted"], ["Status", "Fully Booted"]],
            ]
        if action == "CoreSettings":
            return [ok + [["AsteriskVersion", "22.12.0"]]]
        if action == "QueueAdd":
            self.members.append(msg["Interface"])
            return [ok + [["Message", "Added interface to queue"]]]
        if action == "QueueStatus":
            rows = [
                [
                    ["Event", "QueueMember"],
                    ["Queue", msg["Queue"]],
                    ["Location", m],
                    ["Paused", "0"],
                    ["ActionID", aid],
                ]
                for m in self.members
            ]
            done = [
                ["Event", "QueueStatusComplete"],
                ["ActionID", aid],
                ["ListItems", str(len(rows))],
            ]
            return [ok + [["EventList", "start"]], *rows, done]
        if action == "Ping":
            return [ok + [["Ping", "Pong"]]]
        if action == "Logoff":
            return [[["Response", "Goodbye"], ["ActionID", aid]]]
        return [[["Response", "Error"], ["ActionID", aid], ["Message", "Invalid command"]]]

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"Asterisk Call Manager/11.0.0\r\n")
        buffer = ""
        try:
            while data := await reader.read(4096):
                buffer += data.decode()
                while "\r\n\r\n" in buffer:
                    block, buffer = buffer.split("\r\n\r\n", 1)
                    msg = dict(parse(block))
                    answers = self._answers(msg.get("Action", ""), msg.get("ActionID", ""), msg)
                    writer.write("".join(render(a) for a in answers).encode())
                    await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()


class _AsteriskDatabase(_FakeAsterisk):
    """Asterisk's own database, as ``manager show command DBGet`` documents its answers."""

    def __init__(self) -> None:
        super().__init__()
        self.entries = {("AMPUSER", "7920/dialopts"): "", ("AMPUSER", "7920/screen"): "memory"}
        self.asked: list[dict[str, str]] = []

    def _answers(self, action: str, aid: str, msg: dict[str, str]) -> list[list[list[str]]]:
        if not action.startswith("DB"):
            return super()._answers(action, aid, msg)
        self.asked.append(msg)
        name = (msg["Family"], msg["Key"])

        def _error(text: str) -> list[list[list[str]]]:
            return [[["Response", "Error"], ["ActionID", aid], ["Message", text]]]

        if name[1] == "7920/pinless" and action == "DBPut":
            return _error("Permission denied")
        if action != "DBPut" and name not in self.entries:
            return _error("Database entry not found")
        ok = [["Response", "Success"], ["ActionID", aid]]
        if action == "DBPut":
            self.entries[name] = msg.get("Val", "")
            return [ok + [["Message", "Updated database successfully"]]]
        if action == "DBDel":
            del self.entries[name]
            return [ok + [["Message", "Key deleted successfully"]]]
        row = [["Family", name[0]], ["Key", name[1]], ["Val", self.entries[name]]]
        return [
            ok + [["EventList", "start"], ["Message", "Result will follow"]],
            [["Event", "DBGetResponse"], *row, ["ActionID", aid]],
            [["Event", "DBGetComplete"], ["ActionID", aid], ["ListItems", "1"]],
        ]


@pytest.mark.usefixtures("loopback_devices_allowed")
async def test_asterisks_database_is_read_and_written() -> None:
    """E587: an empty entry is not a missing one, a refusal is not a success, and a value
    with a line break never becomes a second action."""
    async with _AsteriskDatabase() as asterisk:
        ami = AMIClient("127.0.0.1", "fake-user", "fake-ami-secret-1", port=asterisk.port)
        await ami.connect()
        try:
            assert await ami.database_get("AMPUSER", "7920/dialopts") == ""
            assert await ami.database_get("AMPUSER", "7920/screen") == "memory"
            assert await ami.database_get("AMPUSER", "7920/pinless") is None
            await ami.database_put("AMPUSER", "7920/rvolume", "9")
            await ami.database_delete("AMPUSER", "7920/screen")
            assert asterisk.entries == {
                ("AMPUSER", "7920/dialopts"): "",
                ("AMPUSER", "7920/rvolume"): "9",
            }
            with pytest.raises(AMIProtocolError, match="Permission denied"):
                await ami.database_put("AMPUSER", "7920/pinless", "NOPASSWD")
            with pytest.raises(AMIProtocolError, match="not found"):
                await ami.database_delete("AMPUSER", "7920/screen")
            asked = len(asterisk.asked)
            for value in ("a\r\nAction: Reload", "a\nb"):
                with pytest.raises(AMIProtocolError, match="line break"):
                    await ami.database_put("AMPUSER", "7920/rvolume", value)
            assert len(asterisk.asked) == asked
        finally:
            await ami.disconnect()


async def _conversation(port: int, queue: str = "q1") -> tuple[str, bool, list[str]]:
    pbx = FreePBXAdapter(
        host="pbx.invalid",
        username="fake-ami-user",
        password="fake-ami-secret-1",
        ami_port=port,
        read_only=False,
    )
    # The adapter refuses a loopback device host; only its AMI client goes to the
    # stand-in (connections to it are allowed by ``loopback_devices_allowed``).
    pbx.ami.host = "127.0.0.1"
    await pbx.ami.connect()
    try:
        version = await pbx.ami.get_version()
        added = await pbx.queue_add_member(queue, "PJSIP/100", "member")
        rows = await pbx.ami.get_queue_status(queue)
    finally:
        await pbx.ami.disconnect()
    return version, added.success, [r.headers["Location"] for r in rows]


@pytest.mark.usefixtures("loopback_devices_allowed")
async def test_the_ami_harness_records_and_replays(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setenv("FREESDN_RECORD_PASSWORD", "fake-ami-secret-1")
    monkeypatch.delenv("FREESDN_RECORD_HOST", raising=False)
    async with _FakeAsterisk() as fake:
        with use_ami_cassette("freepbx/harness"):
            recorded = await _conversation(fake.port)
    assert recorded == ("22.12.0", True, ["PJSIP/100"])

    text = (tmp_path / "freepbx" / "harness.json").read_text(encoding="utf-8")
    assert "fake-ami-secret-1" not in text and "freesdn-" not in text
    stored = json.loads(text)
    assert stored["greeting"] == "Asterisk Call Manager/11.0.0"
    sent = [dict(m["send"]) for m in stored["messages"] if "send" in m]
    assert [m["Action"] for m in sent] == [
        "Login",
        "CoreSettings",
        "QueueAdd",
        "QueueStatus",
        "Logoff",
    ]
    assert [m["ActionID"] for m in sent[:4]] == ["A1", "A2", "A3", "A4"]
    assert sent[0]["Secret"] == "REDACTED"

    # Replay: no server at all; the same calls get the recorded answers.
    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")
    with use_ami_cassette("freepbx/harness"):
        assert await _conversation(1) == recorded
    # An action that differs from the recording fails.
    with pytest.raises(AssertionError, match="differs from the recording"):
        with use_ami_cassette("freepbx/harness"):
            await _conversation(1, queue="q2")


@pytest.mark.usefixtures("loopback_devices_allowed")
async def test_an_ami_recording_that_reached_no_pbx_keeps_the_cassette(
    tmp_path, monkeypatch
) -> None:
    """2026-12-09: AMI recordings pointed at a router with no AMI must not replace the
    PBX's conversation."""
    from tests.fixtures_harness import CassetteNotReplaced

    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setenv("FREESDN_RECORD_PASSWORD", "fake-ami-secret-1")
    monkeypatch.delenv("FREESDN_RECORD_HOST", raising=False)
    async with _FakeAsterisk() as fake:
        with use_ami_cassette("freepbx/kept"):
            await _conversation(fake.port)
        closed = fake.port
    path = tmp_path / "freepbx" / "kept.json"
    good = path.read_text(encoding="utf-8")

    with pytest.raises(CassetteNotReplaced, match="AMI recording 'freepbx/kept'"):
        with use_ami_cassette("freepbx/kept"):
            await _conversation(closed)  # nothing listens there any more
    assert path.read_text(encoding="utf-8") == good
