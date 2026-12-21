# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The RADIUS profile health check asks over UDP (Status-Server, RFC 5997).

It used to TCP-connect to the auth port. RADIUS is UDP, so a standard server never
accepted, and every profile was stored as unhealthy by the two-minute health task
(found on fsdn-lab, 2026-12-11). These tests run a real UDP responder on localhost.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.core.crypto import encrypt_credential
from app.services.radius import RadiusProfileService
from app.services.radius_probe import NO_ANSWER, probe_status_server, status_server_packet

SECRET = b"lab-shared-secret"


def test_the_request_matches_the_rfc_5997_example() -> None:
    # RFC 5997 section 6: identifier 218, the request authenticator below, secret xyzzy5461.
    request = status_server_packet(
        0xDA, bytes.fromhex("8a54f4686fb394c52866e302185d0623"), b"xyzzy5461"
    )
    assert request == bytes.fromhex(
        "0cda00268a54f4686fb394c52866e302185d062350125a665e2e1e8411f3e243822097c84fa3"
    )


class _Responder(asyncio.DatagramProtocol):
    """Answers a Status-Server whose Message-Authenticator verifies, as a server does."""

    def __init__(self, secret: bytes, mode: str = "ok", code: int = 2) -> None:
        self.secret = secret
        self.mode = mode
        self.code = code
        self.seen = 0
        self.requests: list[tuple[int, bytes]] = []  # (identifier, request authenticator)

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def _reply(self, identifier: int, request_authenticator: bytes, valid: bool) -> bytes:
        head = bytes([self.code, identifier]) + (20).to_bytes(2, "big")
        authenticator = hashlib.md5(head + request_authenticator + self.secret).digest()
        return head + (authenticator if valid else bytes(16))

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.seen += 1
        self.requests.append((data[1], data[4:20]))
        unsigned = data[:22] + bytes(16) + data[38:]
        if data[0] != 12 or hmac.new(self.secret, unsigned, hashlib.md5).digest() != data[22:38]:
            return  # a server drops a request it cannot verify
        if self.mode == "drop_first" and self.seen == 1:
            return  # the first request is lost on the way
        send = self.transport.sendto  # type: ignore[attr-defined]
        if self.mode == "tamper":
            send(self._reply(data[1], data[4:20], valid=False), addr)
        elif self.mode == "tamper_then_ok":
            send(self._reply(data[1], data[4:20], valid=False), addr)
            send(self._reply(data[1], data[4:20], valid=True), addr)
        elif self.mode == "late_first":
            if self.seen == 1:  # answer the first request after the resend
                late = self._reply(data[1], data[4:20], valid=True)
                asyncio.get_running_loop().call_later(0.7, send, late, addr)
        elif self.mode == "wrong_id":
            send(self._reply((data[1] + 1) % 256, data[4:20], valid=True), addr)
        else:
            send(self._reply(data[1], data[4:20], valid=True), addr)


async def _serve(
    secret: bytes, mode: str = "ok", code: int = 2
) -> tuple[asyncio.BaseTransport, _Responder, int]:
    loop = asyncio.get_running_loop()
    transport, responder = await loop.create_datagram_endpoint(
        lambda: _Responder(secret, mode, code), local_addr=("127.0.0.1", 0)
    )
    return transport, responder, transport.get_extra_info("sockname")[1]


async def test_a_server_holding_the_secret_is_healthy() -> None:
    transport, responder, port = await _serve(SECRET)
    try:
        assert await probe_status_server("127.0.0.1", port, SECRET.decode(), timeout=2) is None
        assert responder.seen == 1
    finally:
        transport.close()


async def test_a_server_with_another_secret_does_not_answer() -> None:
    transport, responder, port = await _serve(b"another-secret")
    try:
        error = await probe_status_server(
            "127.0.0.1", port, SECRET.decode(), timeout=0.6, retries=2
        )
        assert error == NO_ANSWER.format(timeout=0.6)
        assert responder.seen == 3  # the request was sent retries + 1 times
    finally:
        transport.close()


async def test_a_reply_that_does_not_match_the_secret_is_refused() -> None:
    transport, _, port = await _serve(SECRET, mode="tamper")
    try:
        error = await probe_status_server("127.0.0.1", port, SECRET.decode(), timeout=0.6)
        assert error is not None and "does not match the shared secret" in error
    finally:
        transport.close()


async def test_an_invalid_reply_does_not_hide_a_valid_one() -> None:
    transport, _, port = await _serve(SECRET, mode="tamper_then_ok")
    try:
        assert await probe_status_server("127.0.0.1", port, SECRET.decode(), timeout=2) is None
    finally:
        transport.close()


async def test_a_lost_request_is_answered_on_a_fresh_resend() -> None:
    transport, responder, port = await _serve(SECRET, mode="drop_first")
    try:
        error = await probe_status_server(
            "127.0.0.1", port, SECRET.decode(), timeout=1.5, retries=2
        )
        assert error is None
        assert responder.seen == 2
        (first_id, first_auth), (second_id, second_auth) = responder.requests
        # RFC 5997: a new query, not a retransmission of the last one
        assert first_id != second_id and first_auth != second_auth
    finally:
        transport.close()


async def test_a_late_answer_to_an_earlier_request_still_counts() -> None:
    transport, responder, port = await _serve(SECRET, mode="late_first")
    try:
        error = await probe_status_server(
            "127.0.0.1", port, SECRET.decode(), timeout=1.0, retries=1
        )
        assert error is None
        assert responder.seen == 2  # the answer came after the second request
    finally:
        transport.close()


async def test_a_reply_to_another_identifier_is_ignored() -> None:
    transport, _, port = await _serve(SECRET, mode="wrong_id")
    try:
        error = await probe_status_server("127.0.0.1", port, SECRET.decode(), timeout=0.6)
        assert error == NO_ANSWER.format(timeout=0.6)
    finally:
        transport.close()


async def test_an_accounting_response_counts_as_healthy() -> None:
    transport, _, port = await _serve(SECRET, code=5)  # the profile names the accounting port
    try:
        assert await probe_status_server("127.0.0.1", port, SECRET.decode(), timeout=2) is None
    finally:
        transport.close()


async def test_the_whole_probe_keeps_to_its_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    transport, responder, port = await _serve(b"another-secret")  # never answers
    loop = asyncio.get_running_loop()
    open_socket = loop.create_datagram_endpoint

    async def slow_lookup(*args: object, **kwargs: object) -> object:
        await asyncio.sleep(0.4)  # a slow name server: half the budget
        return await open_socket(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(loop, "create_datagram_endpoint", slow_lookup)
    started = loop.time()
    try:
        await probe_status_server("127.0.0.1", port, SECRET.decode(), timeout=0.8, retries=3)
    finally:
        transport.close()
    assert loop.time() - started < 0.8 + 0.25  # the lookup counts against the one budget
    assert responder.seen == 4


async def test_nothing_listening_is_unhealthy() -> None:
    transport, _, port = await _serve(SECRET)
    transport.close()  # the port is free again
    await asyncio.sleep(0)
    assert await probe_status_server("127.0.0.1", port, SECRET.decode(), timeout=0.6) is not None


@pytest.mark.parametrize(("retries", "encrypted"), [(0, False), (3, True)])
async def test_the_health_check_marks_a_udp_radius_server_healthy(
    retries: int, encrypted: bool
) -> None:
    transport, _, port = await _serve(SECRET)
    stored = encrypt_credential(SECRET.decode()) if encrypted else SECRET.decode()
    profile = SimpleNamespace(
        id=uuid4(),
        name="lab RADIUS",
        host="127.0.0.1",
        port=port,
        shared_secret_encrypted=stored,  # as saved by the API; a plain value is read as is
        timeout_seconds=2,
        retry_count=retries,
        is_healthy=False,
        last_health_check=None,
    )
    try:
        outcome = await RadiusProfileService(db=None).health_check_profile(profile)  # type: ignore[arg-type]
    finally:
        transport.close()

    assert outcome["is_healthy"] is True, outcome["error"]
    assert profile.is_healthy is True and profile.last_health_check is not None
