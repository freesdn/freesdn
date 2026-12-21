# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A RADIUS server health probe: one Status-Server request over UDP (RFC 5997).

RADIUS runs over UDP. The profile check used to TCP-connect to the auth port, which a
standard RADIUS server (FreeRADIUS, Windows NPS) never accepts, so every profile was
reported and stored as unhealthy, every two minutes.

A Status-Server request carries a Message-Authenticator (HMAC-MD5 under the shared
secret); a server that knows the secret answers with an Access-Accept (auth port) or an
Accounting-Response (accounting port) whose Response Authenticator proves it holds the
same secret. A server with another secret drops the request silently, so a timeout
cannot tell "unreachable" from "wrong secret". MD5 is what the protocol mandates.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
from typing import Any

STATUS_SERVER = 12
ACCESS_ACCEPT = 2
ACCOUNTING_RESPONSE = 5
MESSAGE_AUTHENTICATOR = 80
_HEADER = 20

NO_ANSWER = (
    "No answer to a Status-Server request within {timeout}s: the server is unreachable, "
    "the shared secret is wrong, or the server does not answer Status-Server (RFC 5997; "
    "Windows NPS does not)"
)


def status_server_packet(identifier: int, authenticator: bytes, secret: bytes) -> bytes:
    """A Status-Server request whose only attribute is its Message-Authenticator."""
    length = _HEADER + 18
    head = bytes([STATUS_SERVER, identifier]) + length.to_bytes(2, "big") + authenticator
    unsigned = head + bytes([MESSAGE_AUTHENTICATOR, 18]) + bytes(16)
    signature = hmac.new(secret, unsigned, hashlib.md5).digest()
    return head + bytes([MESSAGE_AUTHENTICATOR, 18]) + signature


def reply_error(reply: bytes, request_authenticator: bytes, secret: bytes) -> str | None:
    """Why a reply does not prove a healthy server holding this secret, or None."""
    if len(reply) < _HEADER:
        return "A malformed reply (shorter than a RADIUS header)"
    length = int.from_bytes(reply[2:4], "big")
    if length < _HEADER or length > len(reply):
        return "A malformed reply (bad length)"
    reply = reply[:length]
    expected = hashlib.md5(
        reply[:4] + request_authenticator + reply[_HEADER:] + secret, usedforsecurity=False
    ).digest()
    if not hmac.compare_digest(expected, reply[4:_HEADER]):
        return "The server answered, but its reply does not match the shared secret"
    if reply[0] not in (ACCESS_ACCEPT, ACCOUNTING_RESPONSE):
        return f"The server answered Status-Server with code {reply[0]}"
    return None


MAX_TIMEOUT_SECONDS = 60.0  # the API's limit for a profile's timeout


def probe_timeout(profile: Any) -> float:
    """The whole time a probe of this profile may take, in seconds."""
    return min(max(float(profile.timeout_seconds or 5), 1.0), MAX_TIMEOUT_SECONDS)


class _ReplyCatcher(asyncio.DatagramProtocol):
    """Remembers every request sent; resolves on the first reply that proves the secret."""

    def __init__(self, secret: bytes, done: asyncio.Future[None]) -> None:
        self.secret = secret
        self.done = done
        self.sent: dict[int, bytes] = {}
        self.last_error: str | None = None

    def new_request(self) -> tuple[int, bytes]:
        """A fresh identifier and Request Authenticator: RFC 5997 wants a new query per
        attempt, never a retransmission of the last one."""
        identifier = secrets.randbelow(256)
        while identifier in self.sent and len(self.sent) < 256:
            identifier = secrets.randbelow(256)
        authenticator = secrets.token_bytes(16)
        self.sent[identifier] = authenticator
        return identifier, authenticator

    def datagram_received(self, data: bytes, addr: object) -> None:
        if self.done.done() or len(data) < 2:
            return
        authenticator = self.sent.get(data[1])
        if authenticator is None:
            return  # not an answer to anything we sent
        error = reply_error(data, authenticator, self.secret)
        if error is None:
            self.done.set_result(None)
        else:
            self.last_error = error  # a later, valid reply may still come

    def error_received(self, exc: Exception) -> None:
        if not self.done.done():
            self.done.set_exception(exc)


async def probe_status_server(
    host: str, port: int, secret: str, timeout: float, retries: int = 0
) -> str | None:
    """Ask a RADIUS server for its status; None when it answered as a healthy server.

    Up to ``retries + 1`` fresh Status-Server requests are sent, spread over one
    ``timeout`` budget that also covers resolving the host.
    """
    key = secret.encode("utf-8")
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    done: asyncio.Future[None] = loop.create_future()
    catcher = _ReplyCatcher(key, done)
    try:
        transport, _ = await asyncio.wait_for(
            loop.create_datagram_endpoint(lambda: catcher, remote_addr=(host, port)),
            timeout=timeout,
        )
    except TimeoutError:
        return f"Could not resolve or reach {host} within {timeout}s"
    except OSError as exc:
        return f"Could not reach {host}:{port} ({type(exc).__name__})"
    attempts = max(1, retries + 1)
    try:
        for attempt in range(attempts):
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            identifier, authenticator = catcher.new_request()
            transport.sendto(status_server_packet(identifier, authenticator, key))
            try:
                # what is left of the budget, shared by the attempts still to come
                await asyncio.wait_for(asyncio.shield(done), remaining / (attempts - attempt))
            except TimeoutError:
                continue
            except ConnectionRefusedError:
                return f"Nothing listens on UDP port {port} of {host}"
            except OSError as exc:
                return f"Could not reach {host}:{port} ({type(exc).__name__})"
            return None
        return catcher.last_error or NO_ANSWER.format(timeout=timeout)
    finally:
        transport.close()
        if not done.done():
            done.cancel()  # a late callback finds it finished
        elif not done.cancelled():
            done.exception()  # mark it retrieved: no "never retrieved" warning
