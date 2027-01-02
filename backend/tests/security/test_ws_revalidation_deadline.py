# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""An open WebSocket's session is checked again on time, whatever the client sends.

A reset of a user's MFA, a password change or a sign-out ends the user's sessions;
an open socket learns of it at its next check. Every frame restarted the wait for
that check, and an ``auth`` frame skipped the check made on other frames, so a
client sending ``auth`` frames kept a revoked session's socket receiving events.
"""

from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime, timedelta

from fastapi import WebSocketDisconnect

from app.api.v1.endpoints import websocket as ws

INTERVAL = 0.6
FRAME_GAP = 0.25  # under the interval, and under the 5-a-second frame limit


class _Socket:
    def __init__(self, frame: dict) -> None:
        self.headers = {"origin": "https://freesdn.test", "host": "freesdn.test"}
        self.cookies: dict[str, str] = {}
        self.client = None
        self.frame = frame
        self.first = True
        self.frames = 0
        self.sent: list[dict] = []
        self.closed: int | None = None

    async def accept(self) -> None:
        return None

    async def receive_text(self) -> str:
        if self.first:
            self.first = False
            return json.dumps({"type": "auth", "token": "signed-in"})
        await asyncio.sleep(FRAME_GAP)
        self.frames += 1
        if self.frames > 12 or self.closed is not None:
            raise WebSocketDisconnect()
        return json.dumps(self.frame)

    async def send_json(self, message: dict) -> None:
        self.sent.append(message)

    async def close(self, code: int = 1000) -> None:
        self.closed = code


async def _run(monkeypatch, frame: dict) -> tuple[_Socket, list[bool]]:
    checks: list[bool] = []

    async def revalidate(conn_info) -> bool:
        checks.append(not checks)  # valid at connect, revoked from then on
        return checks[-1]

    async def authenticate(token):
        return {"user_id": "owned-user", "organization_id": None, "token_version": 1}

    async def origin_ok(websocket) -> bool:
        return True

    async def scope(user_id, role):
        return False, []

    monkeypatch.setattr(ws, "_WS_REVALIDATION_INTERVAL_SECONDS", INTERVAL)
    monkeypatch.setattr(ws, "_validate_ws_origin", origin_ok)
    monkeypatch.setattr(ws, "register_event_bus_forwarder", lambda: None)
    monkeypatch.setattr(ws, "authenticate_websocket", authenticate)
    monkeypatch.setattr(ws, "_load_ws_site_scope", scope)
    monkeypatch.setattr(ws, "_revalidate_ws_session", revalidate)
    socket = _Socket(frame)
    await asyncio.wait_for(ws.websocket_endpoint(socket, token=None), timeout=10)
    return socket, checks


async def test_auth_frames_do_not_keep_a_revoked_session_open(monkeypatch):
    socket, checks = await _run(monkeypatch, {"type": "auth", "token": "signed-in"})
    assert checks[:2] == [True, False]
    assert socket.closed == 1008
    assert {"type": "session_revoked"}.items() <= socket.sent[-1].items()
    # closed at the first frame after the deadline, not when the frames ran out
    assert socket.frames <= 4


async def test_a_socket_is_checked_at_its_deadline(monkeypatch):
    socket, checks = await _run(monkeypatch, {"type": "ping"})
    assert checks[:2] == [True, False]
    assert socket.closed == 1008
    assert socket.frames <= 4


def test_the_wait_ends_at_the_deadline(monkeypatch):
    """On a clock the test moves: the boundary itself, not a window around it."""
    monkeypatch.setattr(ws, "_WS_REVALIDATION_INTERVAL_SECONDS", 300)
    clock = [1000.0]
    monkeypatch.setattr(ws, "_monotonic", lambda: clock[0])
    fresh = ws.ConnectionInfo(websocket=object(), user_id="u")
    assert ws._seconds_until_revalidation(fresh) == 300
    clock[0] += 250
    assert ws._seconds_until_revalidation(fresh) == 50
    clock[0] += 49.5
    assert not ws._revalidation_due(fresh)
    clock[0] += 0.5  # exactly at the deadline
    assert ws._seconds_until_revalidation(fresh) == 0 and ws._revalidation_due(fresh)
    clock[0] += 100
    assert ws._seconds_until_revalidation(fresh) == 0
    ws._mark_revalidated(fresh)
    assert ws._seconds_until_revalidation(fresh) == 300 and not ws._revalidation_due(fresh)
    assert ws._seconds_until_revalidation(None) == 300 and not ws._revalidation_due(None)


def test_a_wall_clock_set_back_does_not_put_the_check_off(monkeypatch):
    """Gate 01 follow-up: the deadline was measured on the wall clock. Set back an hour
    (an NTP step, a host resumed), the last check looked an hour in the future and the
    socket waited an hour more for its next one."""
    monkeypatch.setattr(ws, "_WS_REVALIDATION_INTERVAL_SECONDS", 300)
    info = ws.ConnectionInfo(websocket=object(), user_id="u")
    info.last_revalidated = datetime.now(UTC) + timedelta(hours=1)
    assert ws._seconds_until_revalidation(info) <= 300


def test_each_connection_has_its_own_times():
    first = ws.ConnectionInfo(websocket=object(), user_id="u")
    time.sleep(0.02)
    later = ws.ConnectionInfo(websocket=object(), user_id="u")
    assert later.connected_at > first.connected_at
    assert later.last_revalidated > first.last_revalidated
