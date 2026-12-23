# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An AMI list that was refused or cut short is a failed read, not an empty list (E186).

``send_action_collect`` answered ``[]`` when Asterisk refused the action (an AMI user
without the permission) and whatever had arrived when the list's end never came. The
pages then said "no calls", "no mailboxes", "no extensions", and the callers that keep a
last good list replaced it. What Asterisk itself answers with an error when there is
nothing to list still reads as an empty list.

The real client against a local AMI server that answers as scripted.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

import pytest

from app.adapters.exceptions import AdapterError
from app.adapters.freepbx.adapter import FreePBXAdapter
from app.adapters.freepbx.ami_client import AMIClient
from app.adapters.freepbx.exceptions import AMIProtocolError, AMITimeoutError

# The server listens on 127.0.0.1, which FreeSDN refuses for a real PBX.
pytestmark = pytest.mark.usefixtures("loopback_devices_allowed")

Script = dict[str, list[dict[str, str]]]

STARTED = {"Response": "Success", "EventList": "start", "Message": "will follow"}
REFUSED = {"Response": "Error", "Message": "Permission denied"}
UNKNOWN = {"Response": "Error", "Message": "Invalid/unknown command: SIPpeers."}


class _Asterisk:
    """Answers each action with its scripted messages; Login always succeeds."""

    def __init__(self, script: Script) -> None:
        self.script = script
        self.actions: list[str] = []

    async def __aenter__(self) -> _Asterisk:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *_exc: object) -> None:
        self._server.close()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(b"Asterisk Call Manager/7.0.0\r\n")
        sent: dict[str, str] = {}
        while line := await reader.readline():
            text = line.decode().strip()
            if text:
                key, _, value = text.partition(":")
                sent[key.strip().lower()] = value.strip()
                continue
            if not sent:
                continue
            action, action_id = sent.get("action", ""), sent.get("actionid", "")
            sent = {}
            self.actions.append(action)
            default = [{"Response": "Success", "Message": "Authentication accepted"}]
            for message in self.script.get(action, default):
                rows = {**message, "ActionID": action_id}
                writer.write(("".join(f"{k}: {v}\r\n" for k, v in rows.items()) + "\r\n").encode())
            await writer.drain()


@pytest.fixture
def ami(monkeypatch: pytest.MonkeyPatch) -> Callable[..., Any]:
    """Run ``work(client)`` against a scripted Asterisk, with short waits."""
    real = AMIClient.send_action_collect

    async def _short(self: AMIClient, *args: Any, **kwargs: Any) -> Any:
        return await real(self, *args, **{**kwargs, "timeout": 0.5})

    monkeypatch.setattr(AMIClient, "send_action_collect", _short)

    async def _run(script: Script, work: Callable[[AMIClient], Any]) -> Any:
        async with _Asterisk(script) as pbx:
            client = AMIClient(host="127.0.0.1", port=pbx.port, username="u", secret="s")
            await asyncio.wait_for(client.connect(), timeout=10)
            try:
                return await work(client)
            finally:
                await client.disconnect()

    return _run


def _channels(count: int, *, ended: bool) -> list[dict[str, str]]:
    rows = [{"Event": "CoreShowChannel", "Channel": f"PJSIP/{n}-1"} for n in range(count)]
    end = [{"Event": "CoreShowChannelsComplete", "EventList": "Complete"}] if ended else []
    return [STARTED, *rows, *end]


async def test_a_whole_list_is_read(ami) -> None:
    script = {"CoreShowChannels": _channels(2, ended=True)}
    assert len(await ami(script, lambda c: c.get_active_channels())) == 2


async def test_an_empty_list_is_empty(ami) -> None:
    script = {"CoreShowChannels": _channels(0, ended=True)}
    assert await ami(script, lambda c: c.get_active_channels()) == []


async def test_a_refused_list_is_not_an_empty_one(ami) -> None:
    with pytest.raises(AMIProtocolError, match="Permission denied"):
        await ami({"CoreShowChannels": [REFUSED]}, lambda c: c.get_active_channels())


async def test_a_list_without_its_end_is_not_the_whole_one(ami) -> None:
    script = {"CoreShowChannels": _channels(2, ended=False)}
    with pytest.raises(AMITimeoutError, match="after 2 entries"):
        await ami(script, lambda c: c.get_active_channels())


@pytest.mark.parametrize(
    ("action", "answer", "read"),
    [
        (
            "ExtensionStateList",
            "No dialplan hints are available",
            lambda c: c.get_extension_states(),
        ),
        (
            "VoicemailUsersList",
            "There are no voicemail users currently defined.",
            lambda c: c.send_action_collect(
                "VoicemailUsersList",
                event_name="VoicemailUserEntry",
                complete_event="VoicemailUserEntryComplete",
            ),
        ),
    ],
)
async def test_nothing_to_list_is_an_empty_list(ami, action, answer, read) -> None:
    """Asterisk answers these with ``Response: Error``, and they are no failure."""
    assert await ami({action: [{"Response": "Error", "Message": answer}]}, read) == []


# ── the PJSIP and the older SIP list ─────────────────────────────────────────

NO_ENDPOINTS = {"Response": "Error", "Message": "No endpoints found"}
SIP_PEERS = [
    STARTED,
    {"Event": "PeerEntry", "ObjectName": "201"},
    {"Event": "PeerlistComplete", "EventList": "Complete"},
]


@pytest.mark.parametrize("pjsip", [NO_ENDPOINTS, REFUSED])
async def test_the_older_sip_list_is_still_the_fallback(ami, pjsip) -> None:
    peers = await ami(
        {"PJSIPShowEndpoints": [pjsip], "SIPpeers": SIP_PEERS}, lambda c: c.get_sip_peers()
    )
    assert [p.headers["ObjectName"] for p in peers] == ["201"]


async def test_a_pbx_with_neither_kind_of_peer_has_none(ami) -> None:
    """Asterisk 21 and later has no SIPpeers command; PJSIP's "none" is the answer."""
    script = {"PJSIPShowEndpoints": [NO_ENDPOINTS], "SIPpeers": [UNKNOWN]}
    assert await ami(script, lambda c: c.get_sip_peers()) == []


async def test_peers_nobody_could_read_are_not_none(ami) -> None:
    with pytest.raises(AMIProtocolError, match="Permission denied"):
        await ami(
            {"PJSIPShowEndpoints": [REFUSED], "SIPpeers": [UNKNOWN]}, lambda c: c.get_sip_peers()
        )


async def test_a_pjsip_list_cut_short_is_not_replaced_by_an_empty_sip_list(ami) -> None:
    script = {
        "PJSIPShowEndpoints": [STARTED, {"Event": "EndpointList", "ObjectName": "201"}],
        "SIPpeers": [STARTED, {"Event": "PeerlistComplete", "EventList": "Complete"}],
    }
    with pytest.raises(AdapterError):
        await ami(script, lambda c: c.get_sip_peers())


# ── what the page gets ───────────────────────────────────────────────────────


@pytest.mark.parametrize("answer", [[REFUSED], _channels(1, ended=False)])
async def test_the_active_calls_read_fails_instead_of_showing_none(ami, answer) -> None:
    async def _read(client: AMIClient) -> Any:
        adapter = FreePBXAdapter(host="10.0.0.20", username="admin", password="x")
        adapter._ami = client
        return await adapter.get_active_calls()

    result = await ami({"CoreShowChannels": answer}, _read)

    assert result.success is False and result.error
