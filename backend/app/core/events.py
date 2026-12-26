# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Event Bus System
==============================

Comprehensive event system with Redis pub/sub support for distributed events.
"""

import asyncio
import contextlib
import json
import logging
import re
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable, Coroutine
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, cast

import redis.asyncio as redis

logger = logging.getLogger(__name__)

#: The events published again on purpose, with the same id: an alert's ``alert.fired``
#: and its resolution's ``alert.resolved`` are retried for a day
#: (``ANNOUNCE_GIVE_UP_SECONDS``, then claims of up to an hour). Each process remembers
#: their ids that long, apart from the other events'
#: (50,000 other events evicted one; G05-8 for the firing's). A distribution run's
#: end is published again under its own id until one publish reaches another
#: process, for up to 12 hours (SORT row 144). So is an incident the correlation engine
#: opened, for a day (E135).
REPUBLISHED_EVENT_TYPES = frozenset(
    {
        "alert.fired",
        "alert.resolved",
        "gateway.distribution.completed",
        "gateway.distribution.failed",
        "incident.created",
    }
)
REPUBLISH_HORIZON_SECONDS = 26 * 3600
#: At most this many remembered; past it the oldest go first (and it is logged).
REPUBLISHED_IDS_MAX = 1_000_000

#: Payload fields that hold an error's text, at any depth. An event reaches the browser,
#: webhooks, plugins and automations, and the text can be a device's own words.
_ERROR_FIELDS = frozenset(
    {"detail", "error", "error_message", "errors", "failure_reason", "last_error", "reason"}
)


def _error_texts_judged(value: Any, depth: int = 0) -> Any:
    """``value`` with every error text in it as a reply may show it
    (:func:`app.core.url_secrets.reply_text`). Judged here, once, for every publisher
    (SORT E88: a staged change's refusal went out as the device had worded it).
    Anything nested deeper than the bound is hidden rather than sent unread."""
    from app.core.url_secrets import REPLY_TEXT_HIDDEN, reply_text

    if depth >= 16 and isinstance(value, (dict, list)):
        return REPLY_TEXT_HIDDEN
    if isinstance(value, dict):
        return {
            key: reply_text(item) if key in _ERROR_FIELDS else _error_texts_judged(item, depth + 1)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_error_texts_judged(item, depth + 1) for item in value]
    return value


def is_personal(event_type: str) -> bool:
    """Whether an event carries one person's bell message, its text included.

    It is for the pages of that person alone. Whoever subscribed to "every event" got the
    messages of all users as well: a webhook without a list of events, a connection, a rule
    or a plugin; and a connection that answers with a bell message answered itself (E1373).
    """
    return event_type.startswith("notification.")


class EventNotDelivered(RuntimeError):
    """A publish that had to reach another process (``fanout_required``) reached none."""


class EventPriority(StrEnum):
    """Event processing priority."""

    LOW = "low"
    NORMAL = "normal"
    HIGH = "high"
    CRITICAL = "critical"


class EventCategory(StrEnum):
    """High-level event categories."""

    SYSTEM = "system"
    DEVICE = "device"
    SITE = "site"
    CONTROLLER = "controller"
    NETWORK = "network"
    SECURITY = "security"
    USER = "user"
    TASK = "task"
    # VPN alerting published Event(category="vpn") against this enum for a long
    # time. There was no such member, so the field held a raw str and every
    # ``category.value`` downstream raised.
    VPN = "vpn"


#: The Fabric connections whose steps are running here, first to last. The event of a change
#: they stage carries them (``FABRIC_CONNECTIONS`` in its metadata), and none of them starts on
#: it: one on every staged change answered its own, until no more changes could wait (E1451).
running_connections: ContextVar[tuple[str, ...]] = ContextVar("running_connections", default=())
FABRIC_CONNECTIONS = "fabric_connections"


@dataclass
class Event:
    """
    Domain event with full tracing support.

    Attributes:
        event_type: Dot-notation event type (e.g., 'device.status.changed')
        payload: Event data
        category: High-level category
        priority: Processing priority
        source: Originating service/component
        correlation_id: Links related events together
        causation_id: ID of event that caused this one
        metadata: Additional context
        organization_id: Owning tenant. Events without an org are published
            on the 'system' channel and are visible to any subscriber listening
            for system events.
        sequence: Per-process monotonic counter stamped by
            :meth:`EventBus.publish`. Subscribers can detect drops or reorder
            events delivered out of order via Redis pub/sub. Default ``0``
            means "unstamped" (e.g., constructed by ``from_dict`` for an
            event that never went through ``publish``). NOTE: this counter
            is **per-process**, not cluster-wide — two workers publishing
            concurrently may emit identical sequence numbers. For
            cluster-wide ordering use a Redis ``INCR`` or a Lamport clock.
    """

    event_type: str
    payload: dict[str, Any] = field(default_factory=dict)
    category: EventCategory = EventCategory.SYSTEM
    priority: EventPriority = EventPriority.NORMAL
    source: str = "freesdn"
    correlation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    causation_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    organization_id: str | None = None
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    sequence: int = 0

    def __post_init__(self) -> None:
        """Coerce a string ``category`` to the enum.

        ``Event`` is a plain dataclass, so ``category`` is ANNOTATED
        ``EventCategory`` and never checked. ``Event(category="vpn")`` therefore
        stored the raw string, and every ``self.category.value`` downstream --
        ``to_dict()`` and the Redis channel name in ``publish()`` -- raised
        AttributeError on it.

        The failure was shaped to hide: local in-process dispatch happens
        BEFORE the Redis branch, so the publishing worker's own subscribers saw
        the event and everything looked fine in a single-process dev run. In a
        real deployment -- several uvicorn workers plus Celery -- the publish
        raised on the channel name, VPN events never reached Redis, and no
        other process ever saw one. ``VPNAlertService._publish`` wraps the call
        in ``except Exception: logger.debug(...)``, so there was nothing to
        find in the logs either.

        An unrecognised category falls back to SYSTEM with a warning rather
        than raising: an event that arrives under the wrong category is
        recoverable, and one that is never published is not.
        """
        if isinstance(self.category, EventCategory):
            return
        raw = self.category
        try:
            self.category = EventCategory(raw)
        except ValueError:
            logger.warning(
                "Event %r built with unknown category %r; publishing as 'system'",
                self.event_type,
                raw,
            )
            self.category = EventCategory.SYSTEM

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "event_type": self.event_type,
            "payload": self.payload,
            "category": self.category.value,
            "priority": self.priority.value,
            "source": self.source,
            "correlation_id": self.correlation_id,
            "causation_id": self.causation_id,
            "metadata": self.metadata,
            "organization_id": self.organization_id,
            "timestamp": self.timestamp.isoformat(),
            "sequence": self.sequence,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Event":
        return cls(
            id=data.get("id", str(uuid.uuid4())),
            event_type=data["event_type"],
            payload=data.get("payload", {}),
            category=EventCategory(data.get("category", "system")),
            priority=EventPriority(data.get("priority", "normal")),
            source=data.get("source", "freesdn"),
            correlation_id=data.get("correlation_id", str(uuid.uuid4())),
            causation_id=data.get("causation_id"),
            metadata=data.get("metadata", {}),
            organization_id=data.get("organization_id"),
            timestamp=datetime.fromisoformat(data["timestamp"])
            if "timestamp" in data
            else datetime.now(UTC),
            sequence=int(data.get("sequence", 0)),
        )

    def caused_by(self, parent: "Event") -> "Event":
        """Create a new event with causation tracking."""
        return Event(
            event_type=self.event_type,
            payload=self.payload,
            category=self.category,
            priority=self.priority,
            source=self.source,
            correlation_id=parent.correlation_id,
            causation_id=parent.id,
            metadata=self.metadata,
            organization_id=self.organization_id,
        )


@dataclass
class EventSubscription:
    """Subscription to event patterns."""

    pattern: str
    handler: Callable[[Event], Coroutine[Any, Any, None]]
    priority: EventPriority = EventPriority.NORMAL
    id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def matches(self, event_type: str) -> bool:
        """Check if event type matches subscription pattern (supports wildcards).

        - Bare ``*`` matches EVERY event_type (full firehose). The
          WebSocket forwarder, automation engine, and audit subscribers
          all use this — without this special case the regex below
          would only match single-segment names like ``"device"`` and
          silently drop compound names like ``"pbx.sync.progress"`` or
          ``"device.status_changed"``. That dropped every event the UI
          actually cares about.
        - ``device.*`` (with a literal dot) still means "single segment
          after the prefix" — matches ``device.created`` but not
          ``device.lifecycle.created``.
        - ``device.#`` matches any number of trailing segments.
        """
        if self.pattern == "*":
            return True
        regex = self.pattern.replace(".", r"\.").replace("*", r"[^.]+").replace("#", r".*")
        return bool(re.match(f"^{regex}$", event_type))


class InMemoryEventStore:
    """In-memory event store with O(1) append/eviction via deque."""

    def __init__(self, max_events: int = 10000):
        from collections import deque

        self.events: deque[Event] = deque(maxlen=max_events)

    async def append(self, event: Event) -> None:
        self.events.append(event)

    async def has(self, event_id: str) -> bool:
        return any(e.id == event_id for e in self.events)

    async def get_by_correlation(self, correlation_id: str) -> list[Event]:
        return [e for e in self.events if e.correlation_id == correlation_id]

    async def get_by_type(self, event_type: str, limit: int = 100) -> list[Event]:
        matching = [e for e in self.events if e.event_type == event_type]
        return matching[-limit:]

    async def get_recent(self, limit: int = 100) -> list[Event]:
        return list(self.events)[-limit:]


class EventBus:
    """
    Event bus with Redis pub/sub support.

    Features:
    - Pattern-based subscriptions with wildcards (* and #)
    - Priority-based handler execution
    - Redis pub/sub for distributed events
    - In-memory store for event history
    """

    def __init__(self, redis_url: str | None = None):
        self._subscriptions: dict[str, list[EventSubscription]] = defaultdict(list)
        self._redis_url = redis_url
        self._redis: redis.Redis | None = None
        self._pubsub: redis.client.PubSub | None = None
        self._store = InMemoryEventStore()
        self._running = False
        # Set while stopping to listen: the listener dispatches what it received
        # before its unsubscription was answered, then ends.
        self._draining = False
        # Set while the listener dispatches a message: a stop's drain that ends then
        # leaves that dispatch to finish, and nothing more is read.
        self._dispatching = False
        self._listener_task: asyncio.Task[None] | None = None
        # IDs of events this process has already dispatched locally. The
        # Redis listener consults this set so that events produced *in
        # this process* (already dispatched at publish() time) are not
        # dispatched a second time when they come back over pub/sub.
        # Bounded to avoid unbounded memory growth on long-running buses.
        # Also the events another process published: one published again (a retry
        # publishes the same id) is dispatched here once.
        self._locally_dispatched_ids: deque[str] = deque(maxlen=50000)
        self._locally_dispatched_set: set[str] = set()
        # The ids of :data:`REPUBLISHED_EVENT_TYPES` dispatched here, until when they
        # are remembered (``time.monotonic()``), oldest first.
        self._republished_until: dict[str, float] = {}
        # Per-process monotonic counter stamped onto each event in
        # :meth:`publish`. Wrapped in an asyncio.Lock so concurrent
        # publishers see strictly increasing values *within this process*.
        # NOT cluster-wide — see Event.sequence docstring.
        self._seq_counter: int = 0
        self._seq_lock: asyncio.Lock = asyncio.Lock()

    async def connect(self, *, listen: bool = True) -> None:
        """Connect to Redis if URL provided, and listen to the other processes' events
        unless ``listen`` is false (:meth:`start_listening` then begins it: the API
        listens only once its subscribers run; gate 11, High 1)."""
        if self._redis_url:
            # Cast to ``str`` defensively — when ``self._redis_url`` is
            # sourced from a Pydantic settings field it may arrive as a
            # ``RedisDsn`` (URL value type) rather than a plain string.
            # ``redis.from_url`` calls ``urllib.parse.urlparse`` which
            # only accepts ``str`` / ``bytes``; passing a Pydantic Url
            # blows up with ``'RedisDsn' object has no attribute
            # 'decode'``. Exposed by the redis 6.4 + pydantic 2.13.4
            # upgrade (the older redis client coerced more eagerly).
            # socket_connect_timeout bounds the CONNECT so a black-holed/restarting
            # Redis fails fast instead of blocking on the OS TCP timeout (which can
            # stall lifespan startup). NOT socket_timeout — that would break the
            # long-lived pub/sub listen reads.
            # Sentinel-aware (HA): master_for re-resolves the promoted master on
            # reconnect, so the EventBus follows a Redis/Valkey failover.
            from app.core.redis_client import get_async_redis

            # socket_timeout=None: pub/sub listen() is a long-lived blocking read.
            self._redis = get_async_redis(socket_connect_timeout=5, socket_timeout=None)
            logger.info("EventBus connected to Redis")
            if listen:
                await self._listen_start()

    async def _listen_start(self) -> None:
        """Subscribe to every event channel and start the listener."""
        assert self._redis is not None
        pubsub = self._redis.pubsub()
        # Pattern matches both legacy 'freesdn:events:{category}' and
        # org-scoped 'freesdn:events:{category}:{org_id}' channels since
        # Redis glob '*' spans ':' separators.
        try:
            await pubsub.psubscribe("freesdn:events:*")
        except Exception:
            # Closed, not kept: the application tries again (B23), each try with a
            # pubsub of its own.
            with contextlib.suppress(Exception):
                await cast(Callable[[], Awaitable[None]], pubsub.aclose)()
            raise
        self._pubsub = pubsub
        self._running = True
        self._listener_task = asyncio.create_task(self._listen_redis())
        logger.info("EventBus listening")

    async def stop_listening(self, *, drain: float = 1.5) -> None:
        """Stop receiving the other processes' events, keeping the client to publish:
        a process stopping its subscribers no longer counts as their receiver.

        Unsubscribed first, so Valkey no longer counts it; the messages it received
        before the unsubscription was answered are then dispatched to the subscribers,
        still subscribed, and the listener ends on its own (gate 11, High 1: it
        was cancelled mid-delivery while Valkey still counted it). Cancelled only past
        ``drain`` seconds.

        A message being dispatched when ``drain`` runs out is left to finish on its own,
        and the listener reads nothing after it: cancelled there, a plugin's event this
        process had claimed was handled by no process, the others having left it to this
        one (High). The stop itself does not wait for it: automation's stop
        starts once listening ends, and is budgeted to fit the graceful timeout from
        there. :meth:`disconnect`, at the end of the teardown, cancels what is left."""
        listener, pubsub = self._listener_task, self._pubsub
        left: asyncio.Task[None] | None = None
        if pubsub is not None:
            with contextlib.suppress(Exception):
                await pubsub.punsubscribe()
        self._draining = True
        try:
            if listener:
                try:
                    await asyncio.wait_for(asyncio.shield(listener), timeout=drain)
                except Exception:
                    if self._dispatching and not listener.done():
                        # Not running any more, it ends after this dispatch.
                        left = listener
                    else:
                        listener.cancel()
                        with contextlib.suppress(asyncio.CancelledError, Exception):
                            await listener
        finally:
            self._running = False
            self._draining = False
            self._listener_task = left
            self._pubsub = None
        if pubsub:
            with contextlib.suppress(Exception):
                await cast(Callable[[], Awaitable[None]], pubsub.aclose)()

    async def disconnect(self) -> None:
        """Release loop-bound resources, including after a partial startup."""
        self._running = False
        listener, pubsub, client = self._listener_task, self._pubsub, self._redis
        # Clear references even if closing a broken connection raises. A later
        # lifespan must never reuse a client owned by the previous event loop.
        self._listener_task = None
        self._pubsub = None
        self._redis = None
        if listener:
            listener.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await listener
        try:
            if pubsub:
                # redis's PubSub.aclose is async but lacks its return annotation.
                await cast(Callable[[], Awaitable[None]], pubsub.aclose)()
        finally:
            if client:
                await client.aclose()
        logger.info("EventBus disconnected from Redis")

    async def _listen_redis(self) -> None:
        """
        Listen for Redis pub/sub messages with automatic reconnection.

        On any connection error we wait 5 s, then tear down and rebuild the
        Redis connection + pubsub subscription before resuming. This ensures
        the automation engine and other subscribers keep receiving events even
        after a Redis restart or network blip.
        """
        while self._running:
            try:
                pubsub = self._pubsub
                if pubsub is None:
                    return
                draining = self._draining
                message = await pubsub.get_message(
                    ignore_subscribe_messages=not draining, timeout=1.0
                )
                if draining and (message is None or message["type"] == "punsubscribe"):
                    # Every message sent before the unsubscription came before its
                    # answer: all of them are dispatched.
                    return
                if message and message["type"] == "pmessage":
                    data = json.loads(message["data"])
                    event = Event.from_dict(data)
                    # NOTE: avoid double-dispatch — publish() already
                    # dispatched this event locally before sending to
                    # Redis, and another process may publish one again (a
                    # retry publishes the same id): each event once here.
                    if not self._mark_local(event):
                        continue
                    self._dispatching = True
                    try:
                        await self._dispatch_local(event)
                    finally:
                        self._dispatching = False
            except asyncio.CancelledError:
                break
            except Exception as e:
                if self._draining:
                    return
                logger.warning("EventBus Redis listener error: %s. Reconnecting in 5 s…", e)
                await asyncio.sleep(5)
                if not self._running:
                    break
                # Tear down broken connection
                try:
                    if self._pubsub:
                        await self._pubsub.close()
                except Exception:
                    pass
                try:
                    if self._redis:
                        await self._redis.aclose()
                except Exception:
                    pass
                # Rebuild connection + re-subscribe
                # NOTE: redis-py 6.4 + pydantic 2.13 won't coerce a
                # ``RedisDsn`` directly — must stringify here just like
                # the initial ``connect()`` path, or the reconnect
                # loop spins forever logging
                # "'RedisDsn' object has no attribute 'decode'" and
                # the bus stays dead until a process restart.
                try:
                    # Sentinel-aware reconnect: re-resolves the CURRENT master, so
                    # after a failover the bus reconnects to the promoted node.
                    from app.core.redis_client import get_async_redis

                    # socket_timeout=None: pub/sub listen() is a long-lived blocking read.
                    self._redis = get_async_redis(socket_connect_timeout=5, socket_timeout=None)
                    self._pubsub = self._redis.pubsub()
                    await self._pubsub.psubscribe("freesdn:events:*")
                    logger.info("EventBus reconnected to Redis")
                except Exception as reconnect_err:
                    logger.error("EventBus reconnect failed: %s", reconnect_err)

    async def start_listening(self) -> None:
        """Start listening for events (connecting first when not connected)."""
        if self._running or not self._redis_url:
            return
        if self._redis is None:
            await self.connect()
        else:
            await self._listen_start()

    def subscribe(
        self,
        pattern: str,
        handler: Callable[[Event], Coroutine[Any, Any, None]] | None = None,
        priority: EventPriority = EventPriority.NORMAL,
    ) -> str | Callable[..., Any]:
        """
        Subscribe to events matching pattern.

        Can be used as a decorator or directly:

        # As decorator
        @event_bus.subscribe("device.*")
        async def handle_device(event: Event):
            ...

        # Direct call
        event_bus.subscribe("device.*", handle_device)

        Patterns support wildcards:
        - * matches single segment (device.*.created)
        - # matches any segments (device.#)
        """

        def _register(fn: Callable[[Event], Coroutine[Any, Any, None]]) -> Callable[..., Any]:
            sub = EventSubscription(pattern=pattern, handler=fn, priority=priority)
            self._subscriptions[pattern].append(sub)
            logger.debug("Subscribed to %s with priority %s", pattern, priority)
            return fn

        if handler is not None:
            # Direct call: subscribe(pattern, handler)
            sub = EventSubscription(pattern=pattern, handler=handler, priority=priority)
            self._subscriptions[pattern].append(sub)
            logger.debug("Subscribed to %s with priority %s", pattern, priority)
            return sub.id
        else:
            # Decorator usage: @subscribe(pattern)
            return _register

    def unsubscribe(self, subscription_id: str) -> bool:
        """Remove subscription by ID."""
        for _pattern, subs in self._subscriptions.items():
            for sub in subs:
                if sub.id == subscription_id:
                    subs.remove(sub)
                    return True
        return False

    async def publish(self, event: Event, *, fanout_required: bool = False) -> None:
        """Publish event to all subscribers and Redis.

        ``fanout_required``: a caller that retries until the event reached the other
        processes (an alert's resolution) is told when it did not: a failed Redis
        publish raises instead of being logged and dropped.

        The Redis channel is scoped by organization_id so that a subscriber
        interested only in a specific tenant can PSUBSCRIBE to
        ``freesdn:events:{category}:{org_id}``. Events without an
        organization_id (truly system-wide events) are published on the
        'system' scope.

        NOTE: Local in-process subscribers (e.g. the WebSocket forwarder,
        automation engine) must ALWAYS be dispatched, regardless of whether
        Redis pub/sub is configured. Previously the local dispatch was put
        in an ``else`` branch — when Redis was configured the producing
        process would only get the event back via the Redis listener task,
        which (a) adds latency and (b) breaks entirely if the listener has
        died. Redis is for *cross-process* fanout, not a substitute for
        in-process delivery.

        Sequence numbering: every event is stamped with a per-process
        monotonic ``sequence`` before dispatch. Subscribers can use this
        to detect drops (gap in sequence) or reorder events that the
        Redis pubsub layer may have delivered out of order. The counter
        is held under ``self._seq_lock`` so concurrent calls produce
        strictly increasing values **within this process** — it is not
        cluster-wide. See :attr:`Event.sequence`.
        """
        event.payload = _error_texts_judged(event.payload)

        # Stamp sequence under lock so concurrent publishers see strictly
        # increasing values. Only stamp if not already set (caller may have
        # forwarded an event with an existing sequence, e.g. replay tooling).
        if event.sequence == 0:
            async with self._seq_lock:
                self._seq_counter += 1
                event.sequence = self._seq_counter

        org_scope = event.organization_id or "system"
        channel = f"freesdn:events:{event.category.value}:{org_scope}"
        # default=str so a UUID/datetime/Enum that reaches a payload serializes
        # instead of raising. Without it, publish() raises TypeError and every
        # caller that publishes before doing its real work dies -- which is how
        # controller discovery was killed before it ever contacted a device.
        body = json.dumps(event.to_dict(), default=str)

        if fanout_required:
            # Out to the other processes first, and only once one received it: a
            # caller that retries publishes the same event (its id) again, so this
            # process's subscribers see it once, with the publish that reached the
            # others (or from the listener, when that publish came back first),
            # never once per try. Nothing is marked before: a try that failed would
            # have its next publish, made by another process, skipped here.
            receivers = await self._fan_out(channel, body)
            if not receivers:
                raise EventNotDelivered(
                    f"{event.event_type} reached no subscriber in another process"
                )
            if self._mark_local(event):
                await self._store.append(event)
                await self._dispatch_local(event)
            elif not await self._store.has(event.id):
                # This process's listener dispatched its own publish first (Valkey
                # delivers to subscribers before it answers PUBLISH), and the listener
                # keeps no history: the event is still this process's, once (gate 11
                # , Medium).
                await self._store.append(event)
            return

        await self._store.append(event)

        # Record before local dispatch so the Redis listener (which may
        # receive our own publish back) knows to skip this event.
        if len(self._locally_dispatched_ids) == self._locally_dispatched_ids.maxlen:
            # Evict the oldest tracked id from the set when the deque is full.
            old_id = self._locally_dispatched_ids[0]
            self._locally_dispatched_set.discard(old_id)
        self._locally_dispatched_ids.append(event.id)
        self._locally_dispatched_set.add(event.id)

        # Always dispatch to local subscribers in the producing process.
        await self._dispatch_local(event)

        if self._redis:
            await self._redis.publish(channel, body)
            logger.debug("Published %s to Redis channel %s", event.event_type, channel)
        else:
            # NO ASYNC CLIENT: this is a Celery worker, beat, or any process that
            # never ran the FastAPI lifespan.
            #
            # ``_redis`` is set only by ``connect()``, and ``connect()`` is called
            # from exactly one place in the tree: app/main.py's lifespan. The
            # Celery bootstrap never calls it. So in a worker this branch used to
            # be `if self._redis:` and nothing else -- local dispatch had already
            # run and returned, publish() reported success, and the event went
            # nowhere. Every subscriber lives in the API process (the WebSocket
            # forwarder, the Fabric negotiator, the automation engine), so an
            # event raised by a scheduled task reached no one: Fabric health
            # triggers never fired, and a device going offline never reached the
            # UI. Nothing logged above DEBUG.
            #
            # Connecting an async client here is the wrong fix: every task body
            # calls asyncio.run(), so a client bound to one loop breaks on the
            # next task. app/modules/voip/tasks.py already hand-rolled this exact
            # sync-publish workaround for one task and documented why; this
            # generalises it so every producer gets it.
            #
            # Best effort: the work the event describes has already succeeded by
            # the time we get here, so a publish failure must not fail the task.
            try:
                from app.core.redis_client import get_sync_redis

                await asyncio.to_thread(lambda: get_sync_redis().publish(channel, body))
                logger.debug(
                    "Published %s to Redis channel %s (sync fallback)",
                    event.event_type,
                    channel,
                )
            except Exception as exc:  # noqa: BLE001 - never fail a task over telemetry
                from app.core.task_time_limit import time_limit_in

                if time_limit_in(exc):
                    raise  # the task's time limit ends it
                logger.warning(
                    "Could not publish %s to Redis from a non-lifespan process; "
                    "subscribers in other processes will not see it",
                    event.event_type,
                    exc_info=True,
                )

    def _mark_local(self, event: Event) -> bool:
        """Note ``event`` as dispatched here, so the Redis listener (which may receive
        this process's own publish back, or another process's publish again) skips it.
        False when it already was. An event published again on purpose
        (:data:`REPUBLISHED_EVENT_TYPES`) is remembered for its whole retry horizon."""
        now = time.monotonic()
        if event.id in self._locally_dispatched_set:
            return False
        if self._republished_until.get(event.id, 0.0) > now:
            return False
        if len(self._locally_dispatched_ids) == self._locally_dispatched_ids.maxlen:
            old_id = self._locally_dispatched_ids[0]
            self._locally_dispatched_set.discard(old_id)
        self._locally_dispatched_ids.append(event.id)
        self._locally_dispatched_set.add(event.id)
        if event.event_type in REPUBLISHED_EVENT_TYPES:
            self._remember_republished(event.id, now)
        return True

    def _remember_republished(self, event_id: str, now: float) -> None:
        """Remember ``event_id`` for :data:`REPUBLISH_HORIZON_SECONDS`; the ones past
        theirs go (all have the same horizon, so the oldest are first)."""
        remembered = self._republished_until
        remembered.pop(event_id, None)
        remembered[event_id] = now + REPUBLISH_HORIZON_SECONDS
        while remembered:
            oldest = next(iter(remembered))
            if remembered[oldest] > now and len(remembered) <= REPUBLISHED_IDS_MAX:
                break
            if remembered[oldest] > now:
                logger.warning(
                    "EventBus: more than %d republished event ids within their horizon; "
                    "the oldest is forgotten early",
                    REPUBLISHED_IDS_MAX,
                )
            del remembered[oldest]

    async def _fan_out(self, channel: str, body: str) -> int:
        """Publish ``body`` on ``channel`` through Valkey: how many subscribers
        received it (``PUBLISH``'s answer; 0 when no other process listens). Raises
        when it could not be sent."""
        answer: Any
        if self._redis:
            answer = await self._redis.publish(channel, body)
        else:
            from app.core.redis_client import get_sync_redis

            def _send() -> Any:
                return get_sync_redis().publish(channel, body)

            answer = await asyncio.to_thread(_send)
        return int(answer or 0)

    async def subscribe_redis_for_org(self, organization_id: str) -> None:
        """Narrow the active Redis pattern subscription to a single org.

        This is an optional helper for worker processes that only need to
        see events for a specific tenant. Callers that need cross-tenant
        visibility (e.g. super-admin dashboards) should keep the default
        wildcard subscription created in :meth:`connect`.
        """
        if not self._pubsub:
            return
        # Add a more specific pattern alongside (or instead of) the wildcard.
        await self._pubsub.psubscribe(f"freesdn:events:*:{organization_id}")

    #: How long :meth:`claim_once` waits for Valkey's answer.
    _CLAIM_TIMEOUT_SECONDS = 2.0

    async def claim_once(self, key: str, seconds: int) -> bool | None:
        """Claim ``key`` across processes for ``seconds``. True when this process has
        it, False when another process took it first, None without an answer: no Valkey
        here (then no event crosses processes either), or neither the claim nor a read
        of it answered within :data:`_CLAIM_TIMEOUT_SECONDS` each.

        A claim whose answer was lost may still have landed, and another worker's may
        have: the claim carries a token and is read back. Taken as no answer, a worker
        handled the event beside the one that had it (High)."""
        client = self._redis
        if client is None:
            return None
        token = uuid.uuid4().hex
        try:
            answer = await asyncio.wait_for(
                client.set(key, token, nx=True, ex=seconds), self._CLAIM_TIMEOUT_SECONDS
            )
        except Exception:  # noqa: BLE001 - the timeout too: read it back
            logger.debug("Event claim got no answer from Valkey; reading it", exc_info=True)
        else:
            return answer is True
        try:
            holder = await asyncio.wait_for(client.get(key), self._CLAIM_TIMEOUT_SECONDS)
            if holder is None:
                # Neither claim landed (or it lapsed): claimed now, once more.
                taken = await asyncio.wait_for(
                    client.set(key, token, nx=True, ex=seconds), self._CLAIM_TIMEOUT_SECONDS
                )
                if taken is True:
                    return True
                holder = await asyncio.wait_for(client.get(key), self._CLAIM_TIMEOUT_SECONDS)
        except Exception:  # noqa: BLE001 - the timeout too: no answer
            logger.debug("Event claim read got no answer from Valkey", exc_info=True)
            return None
        if isinstance(holder, bytes):
            holder = holder.decode("utf-8", "replace")
        if holder is None:
            return None
        return bool(holder == token)

    #: Lets a hold go only while its own token still has it.
    _RELEASE_LUA = (
        "if redis.call('get', KEYS[1]) == ARGV[1] then "
        "return redis.call('del', KEYS[1]) end return 0"
    )

    async def hold(self, key: str, token: str, seconds: int) -> bool | None:
        """Take ``key`` across processes for ``seconds``, as ``token``. True when this
        caller has it, False while another holds it, None without an answer (as
        :meth:`claim_once`). Let go with :meth:`release`."""
        client = self._redis
        if client is None:
            return None
        try:
            answer = await asyncio.wait_for(
                client.set(key, token, nx=True, ex=seconds), self._CLAIM_TIMEOUT_SECONDS
            )
        except Exception:  # noqa: BLE001 - the timeout too: no answer
            logger.debug("Event hold got no answer from Valkey", exc_info=True)
            return None
        return answer is True

    async def release(self, key: str, token: str) -> None:
        """Let ``key`` go if ``token`` still holds it: a hold that lapsed and was taken
        by another stays that one's. Without an answer it lapses on its own."""
        client = self._redis
        if client is None:
            return
        try:
            await asyncio.wait_for(
                cast("Awaitable[Any]", client.eval(self._RELEASE_LUA, 1, key, token)),
                self._CLAIM_TIMEOUT_SECONDS,
            )
        except Exception:  # noqa: BLE001 - it lapses on its own
            logger.debug("Event hold release got no answer from Valkey", exc_info=True)

    # Per-handler budget for local dispatch. A subscriber must not be
    # allowed to wedge the publisher. Tuned generously (10s) because
    # the WS forwarder fans out to up to ``broadcast_event``'s own
    # 5s per-send timeout multiplied by O(N) clients — but each
    # handler is now invoked concurrently within its priority bucket
    # so a slow one only loses its own slot, not the bus.
    _HANDLER_TIMEOUT_SECONDS = 10.0

    async def _dispatch_local(self, event: Event) -> None:
        """Dispatch event to local subscribers.

        Concurrency model: previously this loop
        was strictly sequential — every ``await handler(event)`` blocked
        the publisher until the prior handler returned. With the WS
        forwarder as one such handler (fanning out to every connected
        client), an adapter sync that publishes 100s of
        ``device.status.changed`` events would serialize behind the
        full WS fan-out for every event. That was the single largest
        scalability ceiling in the bus.

        We now group handlers by priority bucket and run each bucket
        concurrently with ``asyncio.gather``. Buckets are awaited in
        priority order so a CRITICAL handler still completes before a
        NORMAL handler starts; within a bucket order is unspecified
        (acceptable: same-priority handlers are peers by definition).
        Each handler is wrapped in ``asyncio.wait_for`` with a 10s
        budget — a single misbehaving subscriber can no longer pin
        the publisher indefinitely.
        """
        handlers = []
        for _pattern, subs in self._subscriptions.items():
            for sub in subs:
                if sub.matches(event.event_type):
                    handlers.append((sub.priority, sub.handler))

        if not handlers:
            return

        # Group by priority preserving the documented CRITICAL→HIGH→NORMAL→LOW ordering.
        priority_order = [
            EventPriority.CRITICAL,
            EventPriority.HIGH,
            EventPriority.NORMAL,
            EventPriority.LOW,
        ]
        by_priority: dict[EventPriority, list[Callable[[Event], Coroutine[Any, Any, None]]]] = {
            p: [] for p in priority_order
        }
        for prio, handler in handlers:
            by_priority.setdefault(prio, []).append(handler)

        from app.core.audit_context import request_context

        async def _safe_invoke(handler: Callable[[Event], Coroutine[Any, Any, None]]) -> None:
            # What a rule or a connection does about an event is not an act of the user
            # whose request published it, and no record says so (E655). ``gather`` runs
            # this in a task of its own: the request keeps its context.
            request_context.set({})
            try:
                await asyncio.wait_for(handler(event), timeout=self._HANDLER_TIMEOUT_SECONDS)
            except TimeoutError:
                logger.warning(
                    "Event handler timed out after %.1fs for event_type=%s",
                    self._HANDLER_TIMEOUT_SECONDS,
                    event.event_type,
                )
            except Exception as e:
                logger.error("Error in event handler for %s: %s", event.event_type, e)

        for prio in priority_order:
            bucket = by_priority.get(prio) or []
            if not bucket:
                continue
            # ``return_exceptions=True`` is belt-and-braces: ``_safe_invoke``
            # already swallows, but if a future refactor lets an exception
            # escape, gather still completes the sibling handlers.
            await asyncio.gather(
                *(_safe_invoke(h) for h in bucket),
                return_exceptions=True,
            )

    async def get_history(self, limit: int = 100) -> list[Event]:
        return await self._store.get_recent(limit)

    async def get_by_correlation(self, correlation_id: str) -> list[Event]:
        return await self._store.get_by_correlation(correlation_id)


# Global event bus instance
_event_bus: EventBus | None = None


def get_event_bus() -> EventBus:
    """Get or create global event bus."""
    global _event_bus
    if _event_bus is None:
        from app.core.config import settings

        _event_bus = EventBus(redis_url=getattr(settings, "REDIS_URL", None))
    return _event_bus


# SECURITY: every factory and publisher in this
# module takes an explicit ``organization_id`` keyword and threads it
# into ``Event(...)``. The WS broadcast router
# (``endpoints/websocket.py::_should_receive``) fails closed when
# ``event.organization_id`` is None, so any call site that omits the
# kwarg will silently drop the event from cross-tenant routing.
#
# Most internal call sites have the producing org's id at construction
# time (controller.site.organization_id / alert.organization_id, etc.).
# For surfaces that only carry a Device, ``Device`` itself has no
# ``organization_id`` column (only ``site_id``) — use the helper below
# to resolve org id from a ``site_id`` in one query.
async def org_id_for_site(session: Any, site_id: Any) -> str | None:
    """Resolve ``Site.organization_id`` for the given ``site_id``.

    Returns the stringified org UUID or ``None`` if the site does not
    exist, ``site_id`` is None, or the lookup raises. Costs one indexed
    lookup; safe to call from event-publish call sites where
    ``device.site`` is not eagerly loaded.

    Failure is swallowed because the caller treats this as a routing
    hint, not a correctness invariant — if the resolver fails the
    Event will simply lack an ``organization_id`` and the fail-closed
    WS router will drop it (no leak, just a missed delivery). That's
    strictly better than letting a transient DB issue cascade into
    a publish-time exception that takes out the producer's flow.

    Imports ``Site`` locally to avoid a model-import cycle when this
    module is imported from ``app.core.config``.
    """
    if site_id is None:
        return None
    try:
        from sqlalchemy import select as _sa_select

        from app.models.core import Site

        result = await session.execute(_sa_select(Site.organization_id).where(Site.id == site_id))
        row = result.scalar_one_or_none()
        return str(row) if row else None
    except Exception:
        logger.debug(
            "org_id_for_site lookup failed for site_id=%s",
            site_id,
            exc_info=True,
        )
        return None


# Event factory functions.
#
# Every factory takes an explicit ``organization_id`` keyword.
# See the module-level SECURITY note above for the threat model.
def device_event(
    event_type: str,
    device_id: str,
    site_id: str | None = None,
    *,
    organization_id: str | None = None,
    **payload: Any,
) -> Event:
    """Create a device-related event. ``organization_id`` is required for
    cross-tenant WS routing; passing None makes the event invisible to all
    WS clients (fail-closed)."""
    return Event(
        event_type=f"device.{event_type}",
        category=EventCategory.DEVICE,
        organization_id=organization_id,
        payload={"device_id": device_id, "site_id": site_id, **payload},
    )


def alert_event(
    severity: str,
    message: str,
    source: str,
    *,
    organization_id: str | None = None,
    **payload: Any,
) -> Event:
    """Create an alert event. ``organization_id`` is required for
    cross-tenant WS routing (see :func:`device_event`)."""
    priority = EventPriority.CRITICAL if severity == "critical" else EventPriority.HIGH
    return Event(
        event_type=f"alert.{severity}",
        category=EventCategory.SECURITY,
        priority=priority,
        organization_id=organization_id,
        payload={"message": message, "source": source, **payload},
    )


def discovery_event(
    event_type: str,
    *,
    organization_id: str | None = None,
    **payload: Any,
) -> Event:
    """Create a discovery-related event. ``organization_id`` is required
    for cross-tenant WS routing (see :func:`device_event`)."""
    return Event(
        event_type=f"discovery.{event_type}",
        category=EventCategory.SYSTEM,
        organization_id=organization_id,
        payload=payload,
    )


def task_event(
    event_type: str,
    task_id: str,
    *,
    organization_id: str | None = None,
    **payload: Any,
) -> Event:
    """Create a background task event. ``organization_id`` is required
    for cross-tenant WS routing (see :func:`device_event`)."""
    return Event(
        event_type=f"task.{event_type}",
        category=EventCategory.TASK,
        organization_id=organization_id,
        payload={"task_id": task_id, **payload},
    )


# ===========================================
# EventType enum for backwards compatibility
# ===========================================


class EventType(StrEnum):
    """A convenience subset of event types. NOT the full catalogue.

    Roughly 57 distinct event types are published across the service layer;
    this enum names 17 of them, and it is the closest thing the codebase has to
    a published list. That makes it a trap: a plugin author reads it as the
    catalogue, subscribes to a name that appears here, and the subscription is
    accepted and never fires. The shipped notify-hub example did exactly that
    with ``alert.created``, which used to sit in this enum while the alert
    lifecycle actually publishes ``alert.fired``.

    If you are adding a subscription, grep the service layer for
    ``event_type=`` rather than trusting this list to be complete.
    """

    # Device events
    DEVICE_DISCOVERED = "device.discovered"
    DEVICE_UPDATED = "device.updated"
    # device.deleted is absent: nothing publishes it. delete_device() soft-
    # deletes and emits nothing, so a subscriber would wait forever.
    DEVICE_STATUS_CHANGED = "device.status.changed"

    # Controller events
    # controller.connected / controller.disconnected are absent: nothing has
    # ever published them, and naming them here invites a dead subscription.
    CONTROLLER_SYNC_STARTED = "controller.sync.started"
    CONTROLLER_SYNC_COMPLETED = "controller.sync.completed"
    CONTROLLER_SYNC_FAILED = "controller.sync.failed"
    # Reachability transitions from sync.check_controller_health (every 2 min).
    # Published once per transition, not on every failed probe.
    CONTROLLER_UNREACHABLE = "controller.unreachable"
    CONTROLLER_RECOVERED = "controller.recovered"

    # Gateway (firewall/router) periodic sync outcome, from the gateway module's
    # SyncService. Carries organization_id, so webhooks can receive it.
    GATEWAY_SYNC_COMPLETED = "gateway.sync.completed"
    GATEWAY_SYNC_FAILED = "gateway.sync.failed"

    # Observability events. The collector publishes these after storing a
    # syslog message or SNMP trap, gated by severity and rate -- see
    # modules/collector/services/events.py. They are named here because this
    # enum is what a plugin author reads and what the offered-vs-published
    # ratchet scans; an event published only through a dispatch table is a real
    # event that looks like a phantom.
    COLLECTOR_SYSLOG_RECEIVED = "collector.syslog.received"
    COLLECTOR_TRAP_RECEIVED = "collector.trap.received"

    # Discovery events
    DISCOVERY_STARTED = "discovery.started"
    # discovery.scan_progress, not discovery.progress. The value here was one
    # word off what discovery_event("scan_progress", ...) actually publishes,
    # and the DiscoveryPage handler for the wrong name never fired once.
    DISCOVERY_PROGRESS = "discovery.scan_progress"
    DISCOVERY_COMPLETED = "discovery.completed"
    DISCOVERY_FAILED = "discovery.failed"

    # Alert events
    # ALERT_CREATED = "alert.created" is intentionally absent: nothing has ever
    # published it. The alert lifecycle publishes alert.fired.
    ALERT_FIRED = "alert.fired"
    ALERT_RESOLVED = "alert.resolved"

    # System events
    # system.startup / system.shutdown are absent for the same reason.


# ===========================================
# Helper publish functions
# ===========================================


async def publish_device_event(
    event_type: str,
    device_id: str,
    site_id: str | None = None,
    *,
    organization_id: str | None = None,
    **payload: Any,
) -> None:
    """Publish a device event. ``organization_id`` is required for
    cross-tenant WS routing (see :func:`device_event`)."""
    bus = get_event_bus()
    event = Event(
        event_type=event_type,
        category=EventCategory.DEVICE,
        organization_id=organization_id,
        payload={"device_id": device_id, "site_id": site_id, **payload},
    )
    if event_type == EventType.DEVICE_STATUS_CHANGED:
        await _store_device_status_change(event, organization_id, site_id)
    await bus.publish(event)


async def _store_device_status_change(
    event: Event, organization_id: str | None, site_id: str | None
) -> None:
    """A device's status change is stored too, before it is published: the alert
    rules' pattern check counts stored events, and on the bus alone a device-status
    pattern never counted a transition. The camera
    alerts are stored the same way. Best effort: a store that fails still publishes.
    Every publisher sends it after the commit that made the change, so a change a
    rollback undid is never counted."""
    try:
        from app.db.session import get_logdb_celery_factory
        from app.services.event_service import EventService

        async with get_logdb_celery_factory()() as logdb:
            await EventService(logdb).persist_event(
                event,
                organization_id=uuid.UUID(str(organization_id)) if organization_id else None,
                site_id=uuid.UUID(str(site_id)) if site_id else None,
            )
            await logdb.commit()
    except Exception as exc:  # noqa: BLE001 - the live event still goes out
        logger.warning("A device status change was not stored (%s)", type(exc).__name__)


async def publish_controller_event(
    event_type: str,
    controller_id: str,
    *,
    organization_id: str | None = None,
    **payload: Any,
) -> None:
    """Publish a controller event. ``organization_id`` is required for
    cross-tenant WS routing (see :func:`device_event`)."""
    bus = get_event_bus()
    event = Event(
        event_type=event_type,
        category=EventCategory.CONTROLLER,
        organization_id=organization_id,
        payload={"controller_id": controller_id, **payload},
    )
    await bus.publish(event)


async def publish_discovery_event(
    event_type: str,
    *,
    organization_id: str | None = None,
    **payload: Any,
) -> None:
    """Publish a discovery event. ``organization_id`` is required for
    cross-tenant WS routing (see :func:`device_event`)."""
    bus = get_event_bus()
    event = Event(
        event_type=event_type,
        category=EventCategory.SYSTEM,
        organization_id=organization_id,
        payload=payload,
    )
    await bus.publish(event)


async def publish_adapter_event(
    event_type: str,
    *,
    adapter_id: str,
    organization_id: str | None = None,
    priority: EventPriority = EventPriority.NORMAL,
    category: EventCategory = EventCategory.DEVICE,
    **payload: Any,
) -> None:
    """Publish an adapter-write event (non-staging adapters).

    Twin of :func:`publish_controller_event` for adapters that don't go
    through :class:`AdapterStagingService` (cameras, voice, future
    device-direct adapters). The AdapterStagingService publishes
    ``controller.change.*`` events for every staged write; this helper
    is for adapters whose writes go straight to the device (snapshot
    capture, PTZ command, call originate, extension provision, etc.)
    where the staging table doesn't apply because the operation is
    transient.

    Several device adapters (Hikvision / ONVIF / FreePBX / Grandstream)
    historically wrote directly to devices without ever emitting events,
    making them invisible to
    the automation engine, WebSocket forwarder, plugins, and any
    notification rule that wants to react to a camera snapshot
    failure or a PTZ command. This helper closes the gap with one
    call site per write method.

    Best-effort: failures are logged but never raised. The actual
    device action already happened; losing observability is
    preferable to losing operator confidence in the write.

    Args:
        event_type: Dot-notation type like ``"camera.snapshot.captured"``
            or ``"voip.call.originated"``. Caller chooses the taxonomy.
        adapter_id: Vendor adapter id, e.g. ``"hikvision"``,
            ``"unifi_protect"``, ``"freepbx"``. Used by metric labels
            and automation rule conditions.
        organization_id: Tenant id (stringified UUID). Required for
            multi-tenant routing through the Redis pub/sub channel.
        priority: Event priority. Default NORMAL; lift to HIGH for
            device-altering operations (PTZ goto-preset, recording
            schedule change).
        category: Default DEVICE. Use NETWORK / SECURITY when
            appropriate.
        **payload: Arbitrary additional fields (camera_id, action,
            channel, etc.).
    """
    import logging

    try:
        full_payload = dict(payload)
        full_payload["adapter_id"] = adapter_id
        await get_event_bus().publish(
            Event(
                event_type=event_type,
                category=category,
                priority=priority,
                payload=full_payload,
                organization_id=organization_id,
                source=f"adapter:{adapter_id}",
            )
        )
    except Exception:
        logging.getLogger(__name__).warning(
            "publish_adapter_event failed for %s (adapter=%s)",
            event_type,
            adapter_id,
            exc_info=True,
        )


# Create a lazy-loaded global event bus instance
class _LazyEventBus:
    """Lazy-loaded event bus that initializes on first access.

    NOTE: This shim now defers to :func:`get_event_bus` so that
    ``app.core.events.event_bus`` and ``get_event_bus()`` always resolve
    to the *same* singleton. Previously they tracked separate instances,
    which meant code that called ``event_bus.subscribe(...)`` registered
    on a different bus than code that called
    ``get_event_bus().publish(...)`` — so neither saw each other's
    events. This was the root cause of the "WebSocket forwarder never
    fires" bug.
    """

    def __getattr__(self, name: str) -> Any:
        return getattr(get_event_bus(), name)


# Global event bus instance (lazy-loaded)
event_bus = _LazyEventBus()
