# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""How much somebody may send before FreeSDN knows who it is.

FastAPI reads the body of a request before any of a route's dependencies runs, its sign-in
among them, and a WebSocket takes messages as soon as it is open. So whatever may be large
has to be held back before that: until a caller has shown a credential of ours, a request
and a WebSocket have ``BEFORE_SIGN_IN`` bytes in all. That is far more than a sign-in, the
first setup or an agent's first message needs, and JSON of that size costs a megabyte or
two of memory once it is parsed (E1913, E1934, E1935).

``is_known`` decides nothing about what a caller may do. It asks whether a credential is one
of ours, and the route asks everything else as before.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from collections import Counter
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

if TYPE_CHECKING:
    from starlette.requests import HTTPConnection
    from starlette.websockets import WebSocket

logger = logging.getLogger(__name__)

BEFORE_SIGN_IN = 64 * 1024
#: How long all the waiting for the first ``BEFORE_SIGN_IN`` bytes of a body may take (E1939).
FIRST_PART_WITHIN_SECONDS = 20.0
#: How many WebSockets may wait for their first message in one server process, and how many of
#: them for one address (E1945). An agent sends it as soon as it is connected, but after a
#: restart of the server all agents connect in the same moment, and behind another web server
#: they have one address. Of 100, a limit of 50 refused every second one.
MOST_WAITING, MOST_WAITING_OF_ONE = 1000, 500
#: What a message of a signed-in browser may have: as much as the body of a request.
AFTER_SIGN_IN = 1024 * 1024

#: The key in a WebSocket scope's ``extensions`` with which its route says who it is.
SIGNED_IN = "freesdn.signed_in"


async def is_known(request: HTTPConnection) -> bool:
    """Whether a request of more than ``BEFORE_SIGN_IN`` comes with a credential of ours: a
    session, an API key, an agent's key, or the headers of a plugin's signed call."""
    from app.core.cookies import ACCESS_COOKIE
    from app.core.security import read_token

    scheme, _, bearer = request.headers.get("authorization", "").partition(" ")
    tokens = (bearer if scheme.lower() == "bearer" else None, request.cookies.get(ACCESS_COOKIE))
    for token in filter(None, tokens):
        claims = read_token(token)
        # One with a scope is for a camera's picture; no route with a body takes it.
        if claims and claims.get("type") == "access" and not claims.get("scope"):
            return True
    try:
        return await _is_stored(request)
    except Exception:  # noqa: BLE001 - as the sign-in itself: without the database, nobody
        logger.warning("The sender of a large request could not be looked up", exc_info=True)
        return False


async def _is_stored(request: HTTPConnection) -> bool:
    """The credentials that only the database knows. It is asked for a large request only."""
    from sqlalchemy import or_, select

    from app.db import async_session_factory
    from app.models.agents import RemoteAgent
    from app.models.api_keys import APIKey, extract_prefix, verify_api_key
    from app.plugins.loader import plugin_loader
    from app.plugins.public_auth import PLUGIN_PUBLIC_ORG_HEADER, get_public_webhook_secret

    headers = request.headers
    api_key, agent_key = headers.get("x-api-key", ""), headers.get("x-agent-key", "")
    if prefix := extract_prefix(api_key):
        async with async_session_factory() as session:
            stored = await session.scalars(
                select(APIKey.key_hash).where(
                    APIKey.key_prefix == prefix,
                    APIKey.is_active.is_(True),
                    or_(APIKey.expires_at.is_(None), APIKey.expires_at > datetime.now(UTC)),
                )
            )
            if any(verify_api_key(api_key, key_hash) for key_hash in stored):
                return True
    if agent_key:
        async with async_session_factory() as session:
            if await session.scalar(
                select(RemoteAgent.id).where(
                    RemoteAgent.agent_key == hashlib.sha256(agent_key.encode()).hexdigest(),
                    RemoteAgent.deleted_at.is_(None),
                    RemoteAgent.is_enabled.is_(True),
                    RemoteAgent.is_approved.is_(True),
                )
            ):
                return True
    # The body is part of what such a call signs, so it is read before the signature can be
    # compared: only on a plugin's public route, and only for an organization that has given
    # this plugin a secret for such calls.
    plugin_id = plugin_loader.plugin_with_public_route(
        request.scope["path"], request.scope.get("method", "")
    )
    if plugin_id is None:
        return False
    try:
        organization_id = UUID(headers.get(PLUGIN_PUBLIC_ORG_HEADER, ""))
    except ValueError:
        return False
    async with async_session_factory() as session:
        return await get_public_webhook_secret(session, plugin_id, organization_id) is not None


def signed_in(websocket: WebSocket) -> None:
    """For the route of a WebSocket, once it knows who is there: from here on the server
    takes more than ``BEFORE_SIGN_IN``. A route that never says so loses the connection."""
    let_in = (getattr(websocket, "scope", None) or {}).get("extensions", {}).get(SIGNED_IN)
    if let_in is not None:
        let_in()


_waiting: Counter[str] = Counter()


async def first_message(websocket: WebSocket, within: float = 10.0) -> dict[str, Any]:
    """Open a WebSocket whose caller is not known yet, and take its first message. The errors
    are those of ``read_message``, ``TimeoutError``, and ``WebSocketDisconnect`` also when too
    many wait already: this one is refused then, and its caller tries again."""
    from starlette.websockets import WebSocketDisconnect

    address = websocket.client.host if websocket.client else ""
    if _waiting.total() >= MOST_WAITING or _waiting[address] >= MOST_WAITING_OF_ONE:
        await websocket.close(code=1013)  # Try Again Later
        raise WebSocketDisconnect(1013)
    _waiting[address] += 1
    try:
        await websocket.accept()
        return await asyncio.wait_for(read_message(websocket, BEFORE_SIGN_IN), within)
    finally:
        _waiting[address] -= 1
        if not _waiting[address]:
            del _waiting[address]


async def read_message(websocket: WebSocket, most: int) -> dict[str, Any]:
    """The next message of a WebSocket: a JSON object in a text of at most ``most``
    characters. ``json.JSONDecodeError`` for anything else, before it is parsed if it is
    too long: a parsed list of lists takes 26 times its text."""
    try:
        text = await websocket.receive_text()
    except KeyError:  # a binary message has no text
        raise json.JSONDecodeError("Not a text message", "", 0) from None
    if len(text) > most:
        raise json.JSONDecodeError("The message is too long", "", 0)
    try:
        message = json.loads(text)
    except RecursionError:
        raise json.JSONDecodeError("Too many levels", "", 0) from None
    if not isinstance(message, dict):
        raise json.JSONDecodeError("Not an object", "", 0)
    return message
