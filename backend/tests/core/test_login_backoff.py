# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A refused login backs off per address and credentials, across processes, and never
blocks a login when its store cannot answer (app/core/login_backoff.py)."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import Callable
from typing import Any

from app.core.login_backoff import (
    BASE_WAIT,
    MAX_WAIT,
    PROBE_LEASE,
    LoginBackoff,
    in_operator_login_test,
    login_key,
    operator_login_test,
)


class _Store:
    """Valkey's few calls, in memory; a key's ``ex`` holds as in Valkey (row 126)."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.data: dict[str, str] = {}
        self.until: dict[str, float] = {}
        self._clock = clock

    def _live(self, key: str) -> bool:
        if key in self.until and self._clock() >= self.until[key]:
            self.data.pop(key, None)
            self.until.pop(key, None)
        return key in self.data

    def get(self, key: str) -> str | None:
        return self.data.get(key) if self._live(key) else None

    def set(self, key: str, value: str, ex: int | None = None, nx: bool = False) -> bool | None:
        if nx and self._live(key):
            return None
        self.data[key] = value
        self.until.pop(key, None)
        if ex is not None:
            self.until[key] = self._clock() + ex
        return True

    def delete(self, key: str) -> None:
        self.data.pop(key, None)
        self.until.pop(key, None)

    def incr(self, key: str) -> int:
        self._live(key)
        self.data[key] = str(int(self.data.get(key) or 0) + 1)
        return int(self.data[key])

    def expire(self, key: str, seconds: int) -> bool:
        if not self._live(key):
            return False
        self.until[key] = self._clock() + seconds
        return True


def _backoff(now: list[float]) -> LoginBackoff:
    store = _Store(lambda: now[0])
    return LoginBackoff(redis_factory=lambda: store, clock=lambda: now[0])


def test_two_refusals_at_once_count_twice_whichever_state_lands_last() -> None:
    """Gate 10 Omada (the rest of High 3): each refusal read the state, then
    wrote it, so two at once counted once and the wait did not grow."""
    now = [1000.0]
    store = _Store()
    backoff = LoginBackoff(redis_factory=lambda: store, clock=lambda: now[0])
    # Both read the state before either wrote it.
    backoff._load = lambda _key: {}  # type: ignore[method-assign]
    state = "freesdn:loginbackoff:k"

    backoff.refused("k")
    first = store.data[state]
    backoff.refused("k")
    del backoff._load

    assert backoff.wait_left("k") == (2 * BASE_WAIT, 2)
    store.data[state] = first  # the first refusal's state written last
    assert backoff.wait_left("k") == (2 * BASE_WAIT, 2)


def test_a_count_stored_before_the_counter_carries_on() -> None:
    now = [1000.0]
    store = _Store()
    backoff = LoginBackoff(redis_factory=lambda: store, clock=lambda: now[0])
    store.data["freesdn:loginbackoff:k"] = json.dumps({"refusals": 3, "until": 0.0})

    assert backoff.refused("k") == 8 * BASE_WAIT
    assert backoff.wait_left("k") == (8 * BASE_WAIT, 4)
    backoff.succeeded("k")
    assert backoff.wait_left("k") == (0.0, 0)


def test_a_refusal_waits_and_each_next_one_waits_twice_as_long_up_to_the_cap() -> None:
    now = [1000.0]
    backoff = _backoff(now)
    assert backoff.wait_left("k") == (0.0, 0)
    assert backoff.refused("k") == BASE_WAIT
    assert backoff.wait_left("k") == (BASE_WAIT, 1)
    assert backoff.refused("k") == 2 * BASE_WAIT
    for _ in range(10):
        backoff.refused("k")
    assert backoff.wait_left("k") == (MAX_WAIT, 12)


def test_the_wait_ends_with_time_and_a_success_forgets_the_refusals() -> None:
    now = [1000.0]
    backoff = _backoff(now)
    backoff.refused("k")
    now[0] += BASE_WAIT + 1
    assert backoff.wait_left("k") == (0.0, 1)
    backoff.succeeded("k")
    assert backoff.wait_left("k") == (0.0, 0)
    assert backoff.refused("k") == BASE_WAIT


def test_an_unavailable_store_never_blocks_a_login() -> None:
    def broken() -> object:
        raise ConnectionError("valkey down")

    backoff = LoginBackoff(redis_factory=broken)
    assert backoff.wait_left("k") == (0.0, 0)
    assert backoff.admit("k") == (0.0, 0)
    assert backoff.refused("k") == 0.0
    backoff.succeeded("k")


def test_once_a_wait_ends_one_caller_tries_and_the_others_wait_for_its_answer() -> None:
    """Every worker's poller would otherwise send the refused credentials together when
    the wait ends. The first round takes the same turn."""
    now = [1000.0]
    backoff = _backoff(now)
    assert backoff.admit("k") == (0.0, 0)
    assert backoff.admit("k") == (PROBE_LEASE, 0)
    backoff.refused("k")
    assert backoff.admit("k") == (BASE_WAIT, 1)

    now[0] += BASE_WAIT + 1
    assert backoff.admit("k") == (0.0, 1)
    assert backoff.admit("k") == (PROBE_LEASE, 1)
    backoff.refused("k")
    assert backoff.admit("k") == (2 * BASE_WAIT, 2)

    now[0] += 2 * BASE_WAIT + 1
    assert backoff.admit("k") == (0.0, 2)
    backoff.succeeded("k")
    assert backoff.admit("k") == (0.0, 0)
    assert backoff.admit("k") == (PROBE_LEASE, 0)


def test_an_operators_test_is_marked_only_inside_its_block() -> None:
    assert in_operator_login_test() is False
    with operator_login_test():
        assert in_operator_login_test() is True
    assert in_operator_login_test() is False


def test_the_key_follows_the_address_and_credentials_and_holds_no_secret() -> None:
    key = login_key("unifi", "https://192.0.2.1:443", "admin", "s3cret-pass")
    assert key == login_key("unifi", "HTTPS://192.0.2.1:443 ", "admin", "s3cret-pass")
    assert key != login_key("unifi", "https://192.0.2.1:443", "admin", "other")
    assert key != login_key("unifi", "https://192.0.2.2:443", "admin", "s3cret-pass")
    assert key != login_key("unifi", "https://192.0.2.1:443", "root", "s3cret-pass")
    assert key != login_key("omada", "https://192.0.2.1:443", "admin", "s3cret-pass")
    assert "s3cret" not in key and "admin" not in key


async def test_the_first_round_waits_for_the_first_callers_refusal() -> None:
    """with no refusal stored yet, every worker's first poll sent the
    wrong credentials at once. One tries; the others wait for its answer."""
    now = [1000.0]
    backoff = _backoff(now)
    assert await backoff.admit_or_wait("k") == (0.0, 0, True)
    waiting = asyncio.create_task(backoff.admit_or_wait("k", poll=0.01))
    await asyncio.sleep(0.05)
    assert not waiting.done()
    backoff.refused("k")
    assert await asyncio.wait_for(waiting, 1) == (BASE_WAIT, 1, False)


async def test_the_first_round_goes_ahead_together_once_the_first_caller_succeeded() -> None:
    now = [1000.0]
    backoff = _backoff(now)
    assert await backoff.admit_or_wait("k") == (0.0, 0, True)
    waiters = [asyncio.create_task(backoff.admit_or_wait("k", poll=0.01)) for _ in range(3)]
    await asyncio.sleep(0.05)
    assert not any(w.done() for w in waiters)
    backoff.succeeded("k")
    assert await asyncio.wait_for(asyncio.gather(*waiters), 1) == [(0.0, 0, False)] * 3


async def test_a_released_or_slow_first_caller_does_not_hold_the_others_for_good() -> None:
    now = [1000.0]
    backoff = _backoff(now)
    assert await backoff.admit_or_wait("k") == (0.0, 0, True)
    waiting = asyncio.create_task(backoff.admit_or_wait("k", poll=0.01))
    await asyncio.sleep(0.05)
    backoff.release("k")
    assert await asyncio.wait_for(waiting, 1) == (0.0, 0, False)

    # A first login with no answer yet after the first wait (a slow console, within
    # its request timeout): the other caller sends nothing, and goes once the lease
    # lapses (it sent the same credentials while the first login
    # still ran).
    assert await backoff.admit_or_wait("k") == (0.0, 0, True)
    assert await backoff.admit_or_wait("k", first_wait=0.05, poll=0.01) == (
        PROBE_LEASE,
        0,
        False,
    )
    # The first caller never answered (it crashed): its turn lapses with the lease, and
    # the next caller takes it (row 126: the store kept the lease for good).
    now[0] += PROBE_LEASE + 1
    assert await backoff.admit_or_wait("k", first_wait=0.05, poll=0.01) == (0.0, 0, True)


async def test_a_slow_store_does_not_hold_the_event_loop() -> None:
    """Row 126: the store's blocking calls ran on the event loop, so a slow Valkey held
    every other request of the process for its timeout."""

    class _Slow(_Store):
        def get(self, key: str) -> str | None:
            time.sleep(0.2)
            return super().get(key)

    store = _Slow()
    backoff = LoginBackoff(redis_factory=lambda: store)
    ticks = 0

    async def ticker() -> None:
        nonlocal ticks
        while True:
            await asyncio.sleep(0.01)
            ticks += 1

    task = asyncio.create_task(ticker())
    try:
        assert await backoff.admit_or_wait("k") == (0.0, 0, True)
        assert ticks >= 5
        before = ticks
        assert await backoff.arefused("k") == BASE_WAIT
        await backoff.asucceeded("k")
        await backoff.arelease("k")
        assert ticks >= before + 5
    finally:
        task.cancel()


async def test_a_cancelled_login_hands_its_release_over() -> None:
    now = [1000.0]
    backoff = _backoff(now)
    assert await backoff.admit_or_wait("k") == (0.0, 0, True)
    backoff.release_soon("k")
    for _ in range(100):
        if await backoff.admit_or_wait("k", first_wait=0) == (0.0, 0, True):
            break
        await asyncio.sleep(0.01)
    else:
        raise AssertionError("the turn was never released")


class _TurnHeld(_Store):
    """Holds the call that takes the turn until ``go_on`` is set."""

    def __init__(self) -> None:
        super().__init__()
        self.taking = threading.Event()
        self.go_on = threading.Event()

    def set(self, key: str, value: str, ex: int | None = None, nx: bool = False) -> bool | None:
        if nx:
            self.taking.set()
            self.go_on.wait(5)
        return super().set(key, value, ex=ex, nx=nx)


async def test_a_login_cancelled_while_it_takes_the_turn_releases_it() -> None:
    """Cancelled while the store call taking the turn ran, a login never reached the
    code that releases it: every other login with these credentials sent nothing until
    the lease ended (``PROBE_LEASE``)."""
    store = _TurnHeld()
    backoff = LoginBackoff(redis_factory=lambda: store)
    login = asyncio.create_task(backoff.admit_or_wait("k"))
    assert await asyncio.to_thread(store.taking.wait, 5)
    login.cancel()
    await asyncio.gather(login, return_exceptions=True)
    assert login.cancelled()
    store.go_on.set()  # the store call ends, the turn taken

    for _ in range(100):
        if await backoff.admit_or_wait("k", first_wait=0) == (0.0, 0, True):
            break
        await asyncio.sleep(0.01)
    else:
        raise AssertionError("a cancelled login kept the turn for the whole lease")


async def test_an_unavailable_store_never_holds_a_first_login() -> None:
    def broken() -> object:
        raise ConnectionError("valkey down")

    backoff = LoginBackoff(redis_factory=broken)
    assert await backoff.admit_or_wait("k") == (0.0, 0, True)
    backoff.release("k")


class _Interleaved(_Store):
    """Runs ``second`` whole between the first caller's increment and its writes."""

    def __init__(self) -> None:
        super().__init__()
        self.second: Any = None

    def incr(self, key: str) -> int:
        counted = super().incr(key)
        if self.second is not None:
            second, self.second = self.second, None
            second()
        return counted


def test_two_refusals_at_once_on_a_count_stored_before_the_counter_both_count() -> None:
    """12-17 evening logic review (Medium): with 3 stored and no counter, both refusals
    read 3, counted 1 and 2, and both set 4."""
    now = [1000.0]
    store = _Interleaved()
    backoff = LoginBackoff(redis_factory=lambda: store, clock=lambda: now[0])
    store.data["freesdn:loginbackoff:k"] = json.dumps({"refusals": 3, "until": 0.0})
    store.second = lambda: backoff.refused("k")

    backoff.refused("k")

    assert backoff.wait_left("k")[1] == 5
