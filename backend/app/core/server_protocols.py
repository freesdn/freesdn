# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the API's server (``app.server_worker``) takes of a connection before the
application asks who it is: uvicorn has no limit for the headers of a request, and one of
16 MB for a message of a WebSocket."""

from __future__ import annotations

from typing import Any

from uvicorn.protocols.http.httptools_impl import STATUS_LINE, HttpToolsProtocol
from uvicorn.protocols.websockets.websockets_sansio_impl import WebSocketsSansIOProtocol

from app.core.known_caller import BEFORE_SIGN_IN, SIGNED_IN

#: How long a process that is replaced waits for the next request of a connection.
ASKS_WITHIN_SECONDS = 0.5
#: Requests that wait in one connection for the answer to an earlier one. No browser and no web
#: server sends the next one before that (E1941).
MOST_WAITING = 20
STRANGER_CLOSES_WITHIN_SECONDS = 1.0


class HttpProtocol(HttpToolsProtocol):
    """uvicorn's HTTP, which answers 431 when the address and the headers of a request have
    more than ``BEFORE_SIGN_IN``. Several layers take the cookies apart, each for itself, so
    long ones cost many times their size (E1936). The lines after a body in pieces count
    with them (E1941)."""

    #: The address and the headers of this request so far.
    _head = 0
    #: What came since the parser last told anything: it holds a line until that ends.
    _unread = 0
    _told = False
    _too_long = False
    #: This process is being replaced, and the connection was not in a request.
    _last_chance = False

    def on_message_begin(self) -> None:
        super().on_message_begin()
        self._head = 0
        self._told = True

    def _count(self, size: int) -> None:
        self._told = True
        self._head += size
        if self._head > BEFORE_SIGN_IN:
            self._too_long = True
            raise ValueError("The headers are too long")  # the parser stops, and says 400

    def on_url(self, url: bytes) -> None:
        self._count(len(url))
        super().on_url(url)

    def on_header(self, name: bytes, value: bytes) -> None:
        self._count(len(name) + len(value))
        super().on_header(name, value)

    def on_headers_complete(self) -> None:
        self._told = True
        super().on_headers_complete()
        if len(self.pipeline) > MOST_WAITING:
            raise ValueError("Too many requests at once")  # the parser stops, and says 400
        if self._last_chance and self.cycle is not None:
            self.cycle.keep_alive = False

    def on_body(self, body: bytes) -> None:
        self._told = True
        super().on_body(body)

    def data_received(self, data: bytes) -> None:
        self._told = False
        super().data_received(data)
        self._unread = 0 if self._told else self._unread + len(data)
        if self._unread > BEFORE_SIGN_IN and not self._too_long:
            self._too_long = True
            self.send_400_response("")

    def shutdown(self) -> None:
        """uvicorn closes a connection that is not in a request. The next one may be here
        already, only not read: the person got an error then. That goes for a new connection
        (E1938) and for one that the web server uses again (E1942)."""
        if self.cycle is not None and not self.cycle.response_complete:
            super().shutdown()
            return
        self._last_chance = True
        self.loop.call_later(ASKS_WITHIN_SECONDS, self._end_unused)

    def _end_unused(self) -> None:
        if self.cycle is None or self.cycle.response_complete:
            self.transport.close()

    def handle_websocket_upgrade(self) -> None:
        if self._last_chance:  # the next process gets it, when the page connects again
            self.transport.close()
            return
        super().handle_websocket_upgrade()

    def send_400_response(self, msg: str) -> None:
        if not self._too_long:
            super().send_400_response(msg)
            return
        text = f"The headers have more than {BEFORE_SIGN_IN // 1024} KB".encode()
        self.transport.write(
            STATUS_LINE[431]
            + b"content-type: text/plain; charset=utf-8\r\n"
            + b"content-length: %d\r\nconnection: close\r\n\r\n" % len(text)
            + text
        )
        self.transport.close()


class WebSocketProtocol(WebSocketsSansIOProtocol):
    """uvicorn's WebSocket, which ends when somebody sends more than ``BEFORE_SIGN_IN``
    before its route has said that it knows the caller (``known_caller.signed_in``)."""

    #: What came after the handshake; not counted any more once the caller is known.
    unasked: int | None = 0

    def handle_connect(self, event: Any) -> None:
        super().handle_connect(event)
        if (scope := getattr(self, "scope", None)) is not None:
            scope["extensions"][SIGNED_IN] = self.signed_in
        # After our goodbye the connection stays open for the other side's: not for long
        # when nobody knows who that is (E1945).
        self._usual, self.close_timeout = self.close_timeout, STRANGER_CLOSES_WITHIN_SECONDS

    def signed_in(self) -> None:
        self.unasked = None
        self.close_timeout = self._usual

    def data_received(self, data: bytes) -> None:
        if self.handshake_initiated and self.unasked is not None:
            self.unasked += len(data)
            if self.unasked > BEFORE_SIGN_IN:
                self.transport.abort()
                return
        super().data_received(data)
