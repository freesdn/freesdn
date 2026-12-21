# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Cross-instance WebSocket fan-out for targeted messages.

The broadcast path (``manager.broadcast_event``) is already
cross-instance correct because it's driven by the EventBus, which
publishes to Redis pub/sub and replays remote events on every pod
(``app/core/events.py``). Direct targeted sends —
``send_to_user``, ``send_personal`` — are NOT routed through the bus
and so are stuck on the pod that called them. If a user has tabs
open on pod A and pod B, a ``send_to_user`` triggered on pod B may
never reach the pod-A tabs.

This module adds a thin Redis pub/sub layer that fans those targeted
sends across all pods. Self-published messages are dropped via a
per-process ``pod_id`` so we don't double-deliver on the originating
pod.

Wire-up (lifecycle):
    bus = WSCrossInstanceBus(redis_url=...)
    await bus.connect(on_targeted=manager._deliver_remote_to_user)
    # ... app runs ...
    await bus.disconnect()

Sender:
    await bus.publish_to_user(user_id, payload)

Channel layout:
    freesdn:ws:user:{user_id}   — targeted single-user fan-out
    freesdn:ws:control          — "close these sockets" orders (a retired
                                  organization's members, a deleted agent),
                                  which every process must carry out on the
                                  sockets it holds
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

import redis.asyncio as redis

logger = logging.getLogger(__name__)

# Channel namespace. Kept distinct from the event bus' ``freesdn:events:*``
# pattern so a buggy event-bus subscriber can never receive raw WS
# targeted-message envelopes (they're not Event dataclasses).
_CHANNEL_PREFIX = "freesdn:ws:user:"
_PATTERN = "freesdn:ws:user:*"
# A plain channel, outside the user pattern, so a control order can never be
# delivered as a targeted message (or the other way round).
_CONTROL_CHANNEL = "freesdn:ws:control"

# Bounded reconnect backoff — same shape as EventBus._listen_redis.
_RECONNECT_DELAY_SEC = 5.0

# How long a process waits for the holder of an agent's socket to say it queued a
# relayed command. No answer means no process holds the socket.
AGENT_RELAY_ACK_TIMEOUT_SEC = 3.0

# Type alias for the delivery callback the ConnectionManager registers.
TargetedHandler = Callable[[str, dict[str, Any]], Awaitable[None]]
ControlHandler = Callable[[dict[str, Any]], Awaitable[None]]


class WSCrossInstanceBus:
    """Redis pub/sub fan-out for targeted WebSocket sends.

    One instance per process. Each process generates its own
    ``pod_id`` at construction time so it can dedupe its own
    publishes (Redis pub/sub echoes the message back to subscribers
    on the same client connection — without the pod-id tag we'd
    double-deliver on the originating pod).
    """

    def __init__(self, redis_url: str | None) -> None:
        self._redis_url = str(redis_url) if redis_url else None
        self.pod_id: str = uuid.uuid4().hex  # per-process; public for tests
        self._redis: redis.Redis | None = None
        self._pubsub: redis.client.PubSub | None = None
        self._listener_task: asyncio.Task[None] | None = None
        self._running: bool = False
        self._on_targeted: TargetedHandler | None = None
        self._on_control: ControlHandler | None = None
        # Relayed agent commands awaiting the holder's acknowledgement or result,
        # keyed by (command id, "ack" | "result").
        self._agent_replies: dict[tuple[str, str], asyncio.Future[Any]] = {}

    @property
    def connected(self) -> bool:
        return self._running and self._redis is not None

    async def connect(
        self, *, on_targeted: TargetedHandler, on_control: ControlHandler | None = None
    ) -> None:
        """Connect to Redis and start the listener task.

        ``on_targeted`` is invoked with ``(user_id, payload)`` for every
        remote message (i.e. messages NOT originating from this pod), and
        ``on_control`` with the payload of every remote control order.
        If ``redis_url`` was not provided at construction time, this
        is a no-op — the manager falls back to single-pod behaviour
        with a debug log.
        """
        if not self._redis_url:
            logger.info(
                "WSCrossInstanceBus: REDIS_URL not configured — running "
                "single-pod (targeted sends won't fan out)",
            )
            return

        self._on_targeted = on_targeted
        self._on_control = on_control
        # socket_connect_timeout bounds the connect so a black-holed Redis fails
        # fast at boot instead of blocking startup; no socket_timeout (would break
        # the long-lived pub/sub listen).
        # Sentinel-aware (HA): master_for re-resolves the promoted master on
        # reconnect, so cross-instance WS fan-out follows a Redis/Valkey failover.
        from app.core.redis_client import get_async_redis

        # socket_timeout=None: pub/sub listen() is a long-lived blocking read.
        self._redis = get_async_redis(socket_connect_timeout=5, socket_timeout=None)
        self._pubsub = self._redis.pubsub()
        await self._pubsub.psubscribe(_PATTERN)
        await self._pubsub.subscribe(_CONTROL_CHANNEL)
        self._running = True
        self._listener_task = asyncio.create_task(self._listen())

        # If the listener dies on a Redis hiccup, targeted cross-pod
        # sends silently break until the next connect(). Surface the
        # failure in logs so ops can spot it instead of debugging
        # "user X isn't receiving WS events on pod B".
        def _on_listener_done(t: asyncio.Task[Any]) -> None:
            if t.cancelled():
                return
            e = t.exception()
            if e is not None:
                logger.error(
                    "WSCrossInstanceBus listener task crashed (pod=%s): %s",
                    self.pod_id[:8],
                    e,
                    exc_info=e,
                )

        self._listener_task.add_done_callback(_on_listener_done)
        logger.info(
            "WSCrossInstanceBus connected (pod_id=%s, pattern=%s)",
            self.pod_id[:8],
            _PATTERN,
        )

    async def disconnect(self) -> None:
        """Stop listening and close the Redis connection."""
        self._running = False
        if self._listener_task:
            self._listener_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._listener_task
            self._listener_task = None
        if self._pubsub:
            with contextlib.suppress(Exception):
                await self._pubsub.unsubscribe()
                await self._pubsub.close()
            self._pubsub = None
        if self._redis:
            with contextlib.suppress(Exception):
                await self._redis.aclose()
            self._redis = None
        logger.info("WSCrossInstanceBus disconnected")

    async def publish_to_user(
        self,
        user_id: str,
        payload: dict[str, Any],
    ) -> None:
        """Publish a targeted user message to every pod.

        No-op if Redis isn't connected — the local send_to_user has
        already fanned out to this pod's connections, and there's no
        remote pod we could reach. This matches the single-node
        deployment story.
        """
        if not self.connected or self._redis is None:
            return

        envelope = {
            "source_pod_id": self.pod_id,
            "user_id": user_id,
            "payload": payload,
        }
        try:
            await self._redis.publish(
                f"{_CHANNEL_PREFIX}{user_id}",
                json.dumps(envelope, default=str),
            )
        except Exception:
            logger.exception(
                "WSCrossInstanceBus: publish_to_user failed for %s",
                user_id,
            )

    async def publish_control(self, payload: dict[str, Any]) -> None:
        """Send a control order to every other process.

        The caller carries the order out on its own sockets first; this
        process drops its own echo. A no-op without Redis (a single process
        has no one else to tell).
        """
        if not self.connected or self._redis is None:
            return
        envelope = {"source_pod_id": self.pod_id, "control": payload}
        try:
            await self._redis.publish(_CONTROL_CHANNEL, json.dumps(envelope, default=str))
        except Exception:
            logger.exception("WSCrossInstanceBus: publish_control failed (%s)", payload)

    async def relay_agent_command(
        self,
        *,
        agent_id: str,
        site_id: str,
        command: dict[str, Any],
        wait_result: bool,
        interactive: bool,
        result_timeout: float,
    ) -> dict[str, Any] | None:
        """Hand a command to whichever process holds the agent's socket.

        An agent's socket lives in ONE API process, and pro and max run several
        (gunicorn workers), so a command that reached a process without the
        socket used to go nowhere: on the lab 4 of 10 concurrent scans answered
        409 and 12 of 12 schedule pushes were dropped (2026-12-10). The order
        goes out on the control channel, which only FreeSDN's own processes read
        and which is never the event bus (commands can carry device credentials;
        events fan out to webhooks and automation). The holder queues it and
        answers this process directly.

        Returns None when no process acknowledged within
        AGENT_RELAY_ACK_TIMEOUT_SEC (nobody holds the socket),
        ``{"queued": True}`` when no result was wanted, else the holder's
        result. Raises TimeoutError when the result does not come in time.
        """
        if not self.connected or self._redis is None:
            return None
        command_id = str(command["id"])
        loop = asyncio.get_running_loop()
        ack: asyncio.Future[Any] = loop.create_future()
        self._agent_replies[(command_id, "ack")] = ack
        result: asyncio.Future[Any] | None = None
        if wait_result:
            result = loop.create_future()
            self._agent_replies[(command_id, "result")] = result
        order = {
            "kind": "agent_command",
            "agent_id": agent_id,
            "site_id": site_id,
            "command": command,
            "reply_to": self.pod_id,
            "wait_result": wait_result,
            "interactive": interactive,
        }
        try:
            await self._redis.publish(
                _CONTROL_CHANNEL,
                json.dumps({"source_pod_id": self.pod_id, "control": order}, default=str),
            )
            try:
                await asyncio.wait_for(ack, AGENT_RELAY_ACK_TIMEOUT_SEC)
            except TimeoutError:
                return None
            if result is None:
                return {"queued": True}
            return await asyncio.wait_for(result, result_timeout)
        finally:
            self._agent_replies.pop((command_id, "ack"), None)
            self._agent_replies.pop((command_id, "result"), None)

    async def reply_agent_command(
        self, to_pod: str, command_id: str, part: str, result: dict[str, Any] | None = None
    ) -> None:
        """Answer a relayed command: ``part`` is "ack" or "result"."""
        if not self.connected or self._redis is None:
            return
        reply = {
            "kind": "agent_command_reply",
            "to": to_pod,
            "command_id": command_id,
            "part": part,
            "result": result,
        }
        try:
            await self._redis.publish(
                _CONTROL_CHANNEL,
                json.dumps({"source_pod_id": self.pod_id, "control": reply}, default=str),
            )
        except Exception:
            logger.exception("WSCrossInstanceBus: agent command reply failed (%s)", command_id)

    def _take_agent_reply(self, control: dict[str, Any]) -> None:
        if control.get("to") != self.pod_id:
            return
        future = self._agent_replies.get((str(control.get("command_id")), str(control.get("part"))))
        if future is not None and not future.done():
            future.set_result(control.get("result"))

    async def _listen(self) -> None:
        """Listener loop with automatic reconnection.

        Reconnect cadence mirrors EventBus._listen_redis so an
        operator who sees a Redis blip in one log sees the same
        recovery story in the other.
        """
        while self._running:
            try:
                if self._pubsub is None:
                    raise RuntimeError("pubsub closed")
                message = await self._pubsub.get_message(
                    ignore_subscribe_messages=True,
                    timeout=1.0,
                )
                if message and message["type"] in ("pmessage", "message"):
                    await self._handle_message(message)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning(
                    "WSCrossInstanceBus listener error: %s — reconnecting in %ds",
                    exc,
                    int(_RECONNECT_DELAY_SEC),
                )
                await asyncio.sleep(_RECONNECT_DELAY_SEC)
                if not self._running:
                    break
                await self._reconnect()

    async def _handle_message(self, message: dict[str, Any]) -> None:
        try:
            envelope = json.loads(message["data"])
        except (json.JSONDecodeError, TypeError):
            logger.debug("WSCrossInstanceBus: dropping non-JSON message")
            return

        # Drop self-published messages — we already delivered locally.
        if not isinstance(envelope, dict) or envelope.get("source_pod_id") == self.pod_id:
            return

        if message["type"] == "message":
            # Only the control channel is a plain subscription.
            control = envelope.get("control")
            if isinstance(control, dict) and control.get("kind") == "agent_command_reply":
                self._take_agent_reply(control)
                return
            if not isinstance(control, dict) or self._on_control is None:
                return
            try:
                await self._on_control(control)
            except Exception:
                logger.exception("WSCrossInstanceBus: control handler failed (%s)", control)
            return

        user_id = envelope.get("user_id")
        payload = envelope.get("payload")
        if not user_id or not isinstance(payload, dict):
            logger.debug("WSCrossInstanceBus: malformed envelope, ignoring")
            return

        if self._on_targeted is None:
            return
        try:
            await self._on_targeted(user_id, payload)
        except Exception:
            logger.exception(
                "WSCrossInstanceBus: handler failed for user %s",
                user_id,
            )

    async def _reconnect(self) -> None:
        """Rebuild Redis + pubsub after a connection blip."""
        with contextlib.suppress(Exception):
            if self._pubsub:
                await self._pubsub.close()
        with contextlib.suppress(Exception):
            if self._redis:
                await self._redis.aclose()
        try:
            # Sentinel-aware reconnect: re-resolves the CURRENT master after a failover.
            from app.core.redis_client import get_async_redis

            # socket_timeout=None: pub/sub listen() is a long-lived blocking read.
            self._redis = get_async_redis(socket_connect_timeout=5, socket_timeout=None)
            self._pubsub = self._redis.pubsub()
            await self._pubsub.psubscribe(_PATTERN)
            await self._pubsub.subscribe(_CONTROL_CHANNEL)
            logger.info("WSCrossInstanceBus reconnected to Redis")
        except Exception as exc:
            logger.error("WSCrossInstanceBus reconnect failed: %s", exc)


# Module-global singleton — created lazily by ``get_ws_pubsub`` so that
# importing this module does not connect to Redis. Lifecycle managed by
# app.main:lifespan via ``connect_ws_pubsub`` / ``disconnect_ws_pubsub``.
_singleton: WSCrossInstanceBus | None = None


def get_ws_pubsub() -> WSCrossInstanceBus:
    """Return the process-wide cross-instance WS bus."""
    global _singleton
    if _singleton is None:
        from app.core.config import settings

        _singleton = WSCrossInstanceBus(
            redis_url=str(settings.REDIS_URL) if settings.REDIS_URL else None,
        )
    return _singleton


def reset_ws_pubsub_for_tests() -> None:
    """Drop the singleton between tests — call from fixture teardown."""
    global _singleton
    _singleton = None
