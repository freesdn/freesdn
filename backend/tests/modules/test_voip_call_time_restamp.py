# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A call imported at the PBX's local clock is restamped when it is read again.

FreePBX's ``calldate`` is the PBX's local time with no zone, and the import stored it as
UTC until it read the Admin API's ``timestamp`` (68c376a7d): a call at 06:25:12 UTC on
the lab PBX (US/Eastern) was stored at 01:25:12. Calls imported before kept that time
(SORT row 112). Read again, the PBX says the instant; a stored time is replaced only
when it is exactly the calldate read as UTC, so nothing is guessed.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

from app.modules.voip.service import VoIPService

_INSTANT = datetime(2026, 12, 16, 6, 25, 12, tzinfo=UTC)
_CLOCK = _INSTANT - timedelta(hours=5)  # what an Eastern PBX writes as calldate


def _record(**extra: object) -> dict[str, object]:
    return {
        "uniqueid": "1797402312.12",
        "calldate": _CLOCK.strftime("%Y-%m-%d %H:%M:%S"),
        "timestamp": int(_INSTANT.timestamp()),
        "src": "101",
        "dst": "102",
        "disposition": "ANSWERED",
        "duration": "60",
        **extra,
    }


async def _read_again(stored: datetime, **record: object) -> datetime:
    call = SimpleNamespace(unique_id="1797402312.12", start_time=stored)
    db = SimpleNamespace(scalars=AsyncMock(return_value=[call]))
    service = VoIPService(db)  # type: ignore[arg-type]
    assert await service.create_call_log(pbx_id=uuid4(), **_record(**record)) is call
    return call.start_time


async def test_a_call_stored_at_the_pbx_clock_gets_the_instant_the_pbx_stamped() -> None:
    assert await _read_again(_CLOCK) == _INSTANT
    # A naive value as a driver may hand it back is the same stored time.
    assert await _read_again(_CLOCK.replace(tzinfo=None)) == _INSTANT


async def test_a_call_stored_since_or_otherwise_is_left_as_it_is() -> None:
    # Stored at its instant already (imported since the fix).
    assert await _read_again(_INSTANT) == _INSTANT
    # Neither the calldate nor the instant: another leg of the call, which has its id
    # (E1816). It is left as it is, and this one is stored beside it.
    other = SimpleNamespace(
        unique_id="1797402312.12", start_time=_INSTANT + timedelta(minutes=1)
    )
    added: list[object] = []
    db = SimpleNamespace(scalars=AsyncMock(return_value=[other]), add=added.append)
    service = VoIPService(db)  # type: ignore[arg-type]
    leg = await service.create_call_log(pbx_id=uuid4(), **_record())
    assert added == [leg] and leg.start_time == _INSTANT
    assert other.start_time == _INSTANT + timedelta(minutes=1)
    # No timestamp (an older FreePBX): nothing says the instant.
    assert await _read_again(_CLOCK, timestamp=None) == _CLOCK
    # A PBX whose clock is UTC: calldate and instant agree, nothing to change.
    utc = _INSTANT.strftime("%Y-%m-%d %H:%M:%S")
    assert await _read_again(_INSTANT, calldate=utc) == _INSTANT
