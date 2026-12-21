# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The automation engine's stop waits for what is still ending, and says what outlasts it.

A run's database step given up on (an attempt of a hedged write, ``_abandon``) is
cancelled and left to finish cancelling; the stop waited for those it had in its set,
within a sixth of the lease, before the pools close. A session close handed apart while
it waited (``_end_apart``) was not in that set and was left to outlive the stop, and an
attempt still ending at the bound outlived it in silence (gate 03, SORT row
141). The stop now reads what is still ending again as each ends, within the same
bound, and says when something is left.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import app.services.automation as automation
from app.services.automation import automation_engine


def _engine() -> Any:
    return type(automation_engine)()


async def test_a_close_handed_apart_while_the_stop_waits_ends_before_it_returns(
    monkeypatch,
) -> None:
    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 6)  # a bound of a second
    runtime = _engine()
    closed = asyncio.Event()

    async def _close() -> None:
        await asyncio.sleep(0.2)
        closed.set()

    async def _attempt() -> None:
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            # It hands its session's close on as it ends.
            await asyncio.sleep(0.05)
            automation._end_apart(_close)
            raise

    attempt = asyncio.ensure_future(_attempt())
    await asyncio.sleep(0)
    runtime._abandon(attempt)

    await runtime.stop()

    assert attempt.done()
    assert closed.is_set()


async def test_an_attempt_still_ending_at_the_bound_is_said(monkeypatch, caplog) -> None:
    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.6)  # a bound of 0.1 s
    runtime = _engine()
    release = asyncio.Event()

    async def _attempt() -> None:
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            await release.wait()  # its cancelling outlasts the stop's bound
            raise

    attempt = asyncio.ensure_future(_attempt())
    await asyncio.sleep(0)
    runtime._abandon(attempt)

    with caplog.at_level(logging.WARNING, logger=automation.logger.name):
        await runtime.stop()

    try:
        assert not attempt.done()
        said = [r.getMessage() for r in caplog.records if r.name == automation.logger.name]
        assert any("1 database step(s) or session close(s) still ending" in m for m in said)
    finally:
        release.set()
        await asyncio.gather(attempt, return_exceptions=True)


async def test_a_stop_with_nothing_ending_says_nothing(monkeypatch, caplog) -> None:
    monkeypatch.setattr(automation, "RUN_LEASE_SECONDS", 0.6)
    runtime = _engine()

    async def _attempt() -> None:
        await asyncio.sleep(10)

    attempt = asyncio.ensure_future(_attempt())
    await asyncio.sleep(0)
    runtime._abandon(attempt)

    with caplog.at_level(logging.WARNING, logger=automation.logger.name):
        await runtime.stop()

    assert attempt.done()
    assert not [r for r in caplog.records if "still ending" in r.getMessage()]
