# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - a refused login backs off, shared by every worker process
====================================================================

A console that locks an account after failed logins (UniFi OS) stays locked while
something keeps trying the same wrong password. Every poll builds a fresh adapter,
usually in another Celery process, so nothing remembered the refusal: the poller's retry
every 5 to 6 minutes kept the lab console's lockout alive (2026-12-12).

After a refused login, logins with the same address and credentials wait: 15 minutes,
doubling on each refusal up to 6 hours. The key is a keyed hash of the adapter, address,
username and password, so new credentials or a new address try at once, and no secret
is stored. A success clears it. Once a wait ends, one caller in any process tries (a
``SET NX`` lease, as the device breaker's half-open probe) while the rest wait for its
answer. An operator's connection test tries once anyway (``force``, or any login inside
``operator_login_test()``, since an adapter logs in when its ``async with`` starts); a
refusal there counts like any other.

The first round takes the same turn: while no refusal is known, one caller tries and the
others wait for its answer (:meth:`LoginBackoff.admit_or_wait`), going ahead together once
it succeeded. Without it every worker's first poll sent wrong credentials at once, before
the first refusal was stored, which alone can lock a console's account (the security review
follow-up of the UniFi backoff, 2026-12-15).

Valkey trouble never blocks a login: every operation fails open, as the device breaker's
(``app/core/device_breaker.py``) do. The store is a blocking client, so async callers
use :meth:`LoginBackoff.admit_or_wait` and the ``a``-prefixed methods, which run its
calls on a worker thread: on the event loop a slow store held every other request of
the process for its timeout (row 126).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

logger = logging.getLogger(__name__)

_PREFIX = "freesdn:loginbackoff:"
#: A key nobody is refused on for a day starts clean.
_STATE_TTL = 24 * 3600
BASE_WAIT = 15 * 60.0
MAX_WAIT = 6 * 3600.0
#: How long the one caller trying after a wait holds its turn (a login takes seconds;
#: a crashed caller's turn frees after this).
PROBE_LEASE = 120.0
#: How long a first-round caller waits for the trying caller's answer before it goes
#: ahead anyway (a login takes seconds; a caller that crashed holds its turn longer).
FIRST_WAIT = 20.0

_operator_test: ContextVar[bool] = ContextVar("login_backoff_operator_test", default=False)


@contextmanager
def operator_login_test() -> Iterator[None]:
    """An operator's connection test: a login inside it tries even while its credentials
    back off. Wrap the whole ``async with adapter:`` block, since the adapter logs in when
    it starts, before ``test_connection`` runs."""
    token = _operator_test.set(True)
    try:
        yield
    finally:
        _operator_test.reset(token)


def in_operator_login_test() -> bool:
    """Whether the current task is inside ``operator_login_test()``."""
    return _operator_test.get()


def _default_redis() -> Any:
    from app.core.celery_app import _get_solo_redis

    return _get_solo_redis()


def login_key(adapter: str, address: str, username: str, password: str) -> str:
    """The backoff key of one set of credentials at one address (no secret in it)."""
    from app.core.config import settings

    secret = (settings.SECRET_KEY or "freesdn-login-backoff").encode()
    material = "\0".join((adapter, address.strip().lower(), username, password)).encode()
    return hmac.new(secret, material, hashlib.sha256).hexdigest()[:40]


class LoginBackoff:
    """Remembers refused logins per key across processes (see the module docstring)."""

    def __init__(
        self,
        *,
        base_wait: float = BASE_WAIT,
        max_wait: float = MAX_WAIT,
        probe_lease: float = PROBE_LEASE,
        redis_factory: Callable[[], Any] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.base_wait = max(1.0, float(base_wait))
        self.max_wait = max(self.base_wait, float(max_wait))
        self.probe_lease = max(1.0, float(probe_lease))
        self._redis_factory = redis_factory or _default_redis
        self._clock = clock

    def _load(self, key: str) -> dict[str, Any]:
        raw = self._redis_factory().get(_PREFIX + key)
        if not raw:
            return {}
        try:
            data = json.loads(raw)
        except (TypeError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _wait_for(self, refusals: int) -> float:
        """The wait ``refusals`` refusals in a row start."""
        if refusals < 1:
            return 0.0
        return min(self.base_wait * 2.0 ** (refusals - 1), self.max_wait)

    def _counted(self, key: str) -> int:
        """The refusals counted atomically (:meth:`refused`); 0 when none are."""
        raw = self._redis_factory().get(_PREFIX + key + ":n")
        try:
            return int(raw) if raw else 0
        except (TypeError, ValueError):
            return 0

    def wait_left(self, key: str) -> tuple[float, int]:
        """Seconds before a login with this key may try again (0 when it may), and how
        many refusals in a row it has had."""
        try:
            data = self._load(key)
            stored = int(data.get("refusals", 0))
            until = float(data.get("until", 0.0))
            refusals = max(stored, self._counted(key))
            if stored and refusals > stored:
                # Two refusals at once: the state each wrote may be the one with the
                # shorter wait. The longer one governs, from the stored refusal's time.
                until += self._wait_for(refusals) - self._wait_for(stored)
            left = until - self._clock()
            return (max(0.0, left), refusals)
        except Exception:
            logger.debug("login backoff unavailable; the login goes ahead", exc_info=True)
            return (0.0, 0)

    def admit(self, key: str) -> tuple[float, int]:
        """Whether a login with this key may try now: ``(0.0, refusals)`` when it may,
        else the seconds to wait and the refusals in a row. Only the caller that takes
        the probe lease tries, after a wait has ended and in the first round alike; the
        others are told to wait for its answer."""
        wait, refusals = self.wait_left(key)
        if wait > 0:
            return (wait, refusals)
        try:
            taken = self._redis_factory().set(
                _PREFIX + key + ":probe", "1", nx=True, ex=int(self.probe_lease)
            )
        except Exception:
            logger.debug("login backoff unavailable; the login goes ahead", exc_info=True)
            return (0.0, refusals)
        return (0.0, refusals) if taken else (self.probe_lease, refusals)

    def _turn_taken(self, key: str) -> bool:
        """Whether a caller holds the probe lease of this key (False when the store
        cannot answer)."""
        try:
            return self._redis_factory().get(_PREFIX + key + ":probe") is not None
        except Exception:
            logger.debug("login backoff unavailable; the login goes ahead", exc_info=True)
            return False

    async def admit_or_wait(
        self, key: str, *, first_wait: float = FIRST_WAIT, poll: float = 0.5
    ) -> tuple[float, int, bool]:
        """:meth:`admit`, with the first round waited out: ``(wait, refusals, turn)``.

        ``turn`` is True for the caller that took the probe lease (it releases it if its
        login ends without an answer, :meth:`release`). While no refusal is known and
        another caller holds the turn, this one waits for that caller's answer instead
        of sending the same credentials too: its backoff once it was refused, ``(0.0,
        0, False)`` once it succeeded or released its turn, and a wait with no refusal
        while it still has no answer after ``first_wait``: this caller sends nothing.

        Cancelled while :meth:`admit` runs in its thread, the turn it takes is released
        once it ends: the caller never reaches the code that releases it, and every
        other login with these credentials would send nothing until the lease ended."""
        admitted = asyncio.ensure_future(asyncio.to_thread(self.admit, key))
        try:
            wait, refusals = await asyncio.shield(admitted)
        except asyncio.CancelledError:
            admitted.add_done_callback(lambda done: self._release_taken(done, key))
            raise
        if wait == 0:
            return (0.0, refusals, True)
        if refusals:
            return (wait, refusals, False)
        deadline = time.monotonic() + max(0.0, first_wait)
        while time.monotonic() < deadline:
            await asyncio.sleep(poll)
            wait, refusals = await asyncio.to_thread(self.wait_left, key)
            if refusals:
                return (wait if wait > 0 else self.probe_lease, refusals, False)
            if not await asyncio.to_thread(self._turn_taken, key):
                return (0.0, 0, False)
        if await asyncio.to_thread(self._turn_taken, key):
            # The first login still has no answer (a console slower than ``first_wait``,
            # within its own request timeout): this one does not send the same
            # credentials meanwhile. The lease bounds it.
            return (self.probe_lease, 0, False)
        return (0.0, 0, False)

    def _release_taken(self, admitted: asyncio.Future[tuple[float, int]], key: str) -> None:
        """Release the turn ``admitted`` took for a caller cancelled meanwhile."""
        if admitted.cancelled() or admitted.exception() is not None:
            return
        wait, _refusals = admitted.result()
        if wait == 0:
            self.release_soon(key)

    def release(self, key: str) -> None:
        """The caller holding the turn got no answer (a network error, another login
        path): free the turn for the callers waiting on it."""
        try:
            self._redis_factory().delete(_PREFIX + key + ":probe")
        except Exception:
            logger.debug("login backoff unavailable; nothing to release", exc_info=True)

    async def arelease(self, key: str) -> None:
        """:meth:`release` off the event loop."""
        await asyncio.to_thread(self.release, key)

    def release_soon(self, key: str) -> None:
        """:meth:`release` handed to a worker thread and not waited for: for a login
        ending in a cancellation, which should not wait on the store."""
        try:
            asyncio.get_running_loop().run_in_executor(None, self.release, key)
        except RuntimeError:
            self.release(key)

    async def arefused(self, key: str) -> float:
        """:meth:`refused` off the event loop."""
        return await asyncio.to_thread(self.refused, key)

    async def asucceeded(self, key: str) -> None:
        """:meth:`succeeded` off the event loop."""
        await asyncio.to_thread(self.succeeded, key)

    def refused(self, key: str) -> float:
        """Record a refused login; returns the wait it starts."""
        try:
            data = self._load(key)
            store = self._redis_factory()
            # Counted atomically: the state below is read, then written, so of two
            # refusals at once one was lost, and the wait did not grow (gate 10 Omada
            # , the rest of High 3). A count from before the counter existed
            # carries on from the stored state: it seeds the counter where none is, so
            # two refusals at once during that change both count. Both read 3 and both
            # set 4 (12-17 evening logic review, Medium).
            stored = int(data.get("refusals", 0))
            if stored > 0:
                store.set(_PREFIX + key + ":n", str(stored), ex=_STATE_TTL, nx=True)
            counted = int(store.incr(_PREFIX + key + ":n"))
            store.expire(_PREFIX + key + ":n", _STATE_TTL)
            refusals = max(counted, int(data.get("refusals", 0)) + 1)
            if refusals > counted:
                store.set(_PREFIX + key + ":n", str(refusals), ex=_STATE_TTL)
            wait = self._wait_for(refusals)
            store.set(
                _PREFIX + key,
                json.dumps({"refusals": refusals, "until": self._clock() + wait}),
                ex=_STATE_TTL,
            )
            # The new wait now governs; the next try after it takes a fresh lease.
            store.delete(_PREFIX + key + ":probe")
            return wait
        except Exception:
            logger.debug("login backoff unavailable; refusal not recorded", exc_info=True)
            return 0.0

    def succeeded(self, key: str) -> None:
        """A login with this key worked: forget its refusals."""
        try:
            store = self._redis_factory()
            store.delete(_PREFIX + key)
            store.delete(_PREFIX + key + ":n")
            store.delete(_PREFIX + key + ":probe")
        except Exception:
            logger.debug("login backoff unavailable; nothing to clear", exc_info=True)


login_backoff = LoginBackoff()
