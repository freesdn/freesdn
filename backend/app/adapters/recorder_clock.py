# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""How far a recorder's clock is from FreeSDN's, and how a recorded window allows for it.

A recorder labels its footage with its own clock. The office NVR (27.01, read-only) ran
809 s slow with its time set by hand: what it recorded at 10:00 carries 09:46:31, so
asking it for 10:00 returned 10:13:29, and the last 13 minutes of real time could not
be asked for at all. Owner decision (2026-12-07): measure the error when a recorded
window is asked for, move the window by it, and never silently: the player shows it,
and an export records the requested window, the window on the recorder's clock, the
error and when it was measured. A clock that cannot be read is not allowed for, and
that is said too.
"""

from __future__ import annotations

import inspect
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

# The read has one-second resolution plus a network round trip; an error below this is
# that noise, and moving a window by it would only make the same request jump between
# two answers.
SHIFT_MIN_S = 2
# A reading older than this is taken again (an adapter lives for one request, a hold or
# a poll; this bounds the ones that live longer).
MAX_AGE_S = 300.0


def _z(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class RecorderClock:
    """The recorder's clock against FreeSDN's, as one read of it found it."""

    utc_offset: str = "+00:00"  # the recorder's UTC offset, "+HH:MM"
    error_s: float | None = None  # recorder minus FreeSDN, seconds; None: not measured
    measured_at: datetime | None = None  # FreeSDN's time of that read (UTC)

    @property
    def shift_s(self) -> int:
        """Seconds a real instant moves to reach the recorder's label for it."""
        if self.error_s is None or abs(self.error_s) < SHIFT_MIN_S:
            return 0
        return round(self.error_s)

    def to_recorder(self, real: datetime) -> datetime:
        """The recorder's clock reading for a real instant (what to ask it for)."""
        return real + timedelta(seconds=self.shift_s)

    def to_real(self, recorded: datetime) -> datetime:
        """The real instant of a time the recorder reports."""
        return recorded - timedelta(seconds=self.shift_s)

    def note(self) -> str:
        if self.error_s is None:
            return "The recorder's clock could not be read, so the window was not moved."
        if not self.shift_s:
            return (
                f"The recorder's clock agrees with FreeSDN's within {SHIFT_MIN_S} s, "
                "so the window was not moved."
            )
        side = "behind" if self.shift_s < 0 else "ahead of"
        return (
            f"The recorder's clock was {abs(self.shift_s)} s {side} FreeSDN's, so the "
            "window was moved to the recorder's clock."
        )

    def info(self) -> dict[str, Any]:
        """The measurement alone (for the player and the timeline)."""
        return {
            "offset_s": None if self.error_s is None else round(self.error_s),
            "shift_s": self.shift_s,
            "measured_at": None if self.measured_at is None else _z(self.measured_at),
            "note": self.note(),
        }

    def details(self, start: datetime, end: datetime) -> dict[str, Any]:
        """What an export records about its window (aware datetimes; UTC ISO out)."""
        return {
            "requested_window": f"{_z(start)}/{_z(end)}",
            "recorder_clock_window": f"{_z(self.to_recorder(start))}/{_z(self.to_recorder(end))}",
            "recorder_clock_offset_s": None if self.error_s is None else round(self.error_s),
            "recorder_clock_shift_s": self.shift_s,
            "recorder_clock_measured_at": (
                None if self.measured_at is None else _z(self.measured_at)
            ),
            "recorder_clock_note": self.note(),
        }


async def read_recorder_clock(adapter: Any) -> RecorderClock | None:
    """The clock reading a recorded request on ``adapter`` used (a reading is reused for
    ``MAX_AGE_S``, so this is the same one); None when the adapter reads none."""
    read = getattr(adapter, "recorder_clock", None)
    if not callable(read):
        return None
    clock = read()
    if inspect.isawaitable(clock):
        clock = await clock
    return clock if isinstance(clock, RecorderClock) else None


def clock_headers(
    prefix: str, offset_s: int | None, shift_s: int, measured_at: str | None
) -> dict[str, str]:
    """Response headers that say how a recorded window allowed for the recorder's clock."""
    unread = "not measured"
    return {
        f"{prefix}-Offset": unread if offset_s is None else str(offset_s),
        f"{prefix}-Shift": str(shift_s),
        f"{prefix}-Measured-At": measured_at or unread,
    }
