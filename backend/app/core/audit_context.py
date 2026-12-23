# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a request adds to the audit records written in it (E655).

Most records are written deep in a service that is not handed the request, so they named
no address, and the ones that were not handed the user either (a call placed on a PBX)
named nobody. ``AuditService.log`` completes a record from ``request_context``: the
middleware here fills it when a request comes in, and the authentication dependency adds
the caller once that is known.

It holds only for the request itself. A websocket, a Celery task, a subscriber of an
event and a task that outlives its request have none.
"""

from __future__ import annotations

from contextvars import ContextVar
from typing import Any

from starlette.requests import HTTPConnection, Request
from starlette.types import ASGIApp, Receive, Scope, Send

request_context: ContextVar[dict[str, Any]] = ContextVar("request_context")


def client_address(connection: HTTPConnection) -> str:
    """The address a request came from, for every record that names one.

    The server's proxy-headers middleware has already applied the ``X-Forwarded-For`` of
    a trusted proxy (``FORWARDED_ALLOW_IPS``) to it. The header itself is never read: the
    caller writes it.
    """
    return connection.client.host if connection.client else "unknown"


def name_audit_caller(current_user: Any) -> None:
    """Add the authenticated caller to the records of this request. Outside one: nothing."""
    context = request_context.get({})
    if context:
        user = getattr(current_user, "user", current_user)
        context.update(
            user_id=current_user.id,
            user_name=getattr(user, "full_name", None),
            user_email=getattr(user, "email", None),
        )


def _described(request: Request) -> dict[str, Any]:
    # Cut to the columns of ``audit.audit_logs``, and without the NUL PostgreSQL refuses:
    # a value that does not fit would cost the whole record, and the client chooses these.
    # The caller's organization is not among them: a record without one is the platform's,
    # or its writer could not tell whose it is.
    request_id = getattr(request.state, "request_id", None)
    return {
        "ip_address": client_address(request)[:45],
        "user_agent": request.headers.get("user-agent"),
        "request_id": request_id[:64] if request_id else None,
        "method": request.method[:10],
        "path": request.scope["path"].replace("\x00", "")[:512],
    }


class AuditContextMiddleware:
    """Gives every HTTP request an audit context of its own, and empties it at the end.

    A plain ASGI middleware, because the end is that of the whole request: a
    ``BaseHTTPMiddleware`` is done when the answer starts, before the body and the
    background tasks.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        context = _described(Request(scope)) if scope["type"] == "http" else {}
        token = request_context.set(context)
        try:
            await self.app(scope, receive, send)
        finally:
            # Emptied as well as put back: a task the request started holds this same
            # dict, and may go on for as long as the process does.
            context.clear()
            request_context.reset(token)
