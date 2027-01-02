# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""How far a recorder's clock is from FreeSDN's, and how a recorded window allows for it.

A recorder labels its footage with its own clock. The office NVR (27.01, read-only) ran
809 s slow with its time set by hand: what it recorded at 10:00 carries 09:46:31, so
asking it for 10:00 returned 10:13:29, and the last 13 minutes of real time could not
be asked for at all. Project decision (2026-12-07): measure the error when a recorded
window is asked for, move the window by it, and never silently: the player shows it,
and an export records the requested window, the window on the recorder's clock, the
error and when it was measured. A clock that cannot be read is not allowed for, and
that is said too.

The labels also follow the daylight-saving time of the recorder. It does not look at the
UTC offset it is asked with (office NVR, 2026-12-29, read-only): only the wall clock
counts, and its labels ran to 02:00:01 in the night of 1 November and went on at 01:00:02.
With the offset of today, a window from before the last change was an hour off (E1464).
"""

from __future__ import annotations

import inspect
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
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


# Hikvision's time zone: "CST+5:00:00", and with daylight-saving time
# "CST+5:00:00DST01:00:00,M3.2.0/02:00:00,M11.1.0/02:00:00". The first number counts to the
# west, as in POSIX; the one after DST is how far the clock is put forward, unlike POSIX.
_CLOCK = r"(\d{1,2}):(\d{2})(?::(\d{2}))?"
_TURN = rf"M(\d{{1,2}})\.([1-5])\.([0-6])/{_CLOCK}"
_FIXED_ZONE = re.compile(rf"[A-Za-z]+([+-]?){_CLOCK}")
_DAYLIGHT_ZONE = re.compile(rf"{_FIXED_ZONE.pattern}DST{_CLOCK},{_TURN},{_TURN}")


def _span(hours: str, minutes: str, seconds: str | None) -> timedelta:
    return timedelta(hours=int(hours), minutes=int(minutes), seconds=int(seconds or 0))


@dataclass(frozen=True)
class DaylightRule:
    """When a recorder's clock is put forward and back, as its own time zone says it."""

    standard: timedelta  # the UTC offset outside daylight-saving time
    saving: timedelta  # how far the clock is put forward
    # month, week (5: the last one), weekday (0: Sunday), time of day on the clock then
    starts: tuple[int, int, int, timedelta]
    ends: tuple[int, int, int, timedelta]

    @classmethod
    def read(cls, zone: str) -> DaylightRule | None:
        """The rule in a device's time zone text; None when there is none in it."""
        m = _DAYLIGHT_ZONE.fullmatch(zone.strip())
        if m is None:
            return None
        west = _span(m[2], m[3], m[4])
        first, last = (
            (int(m[i]), int(m[i + 1]), int(m[i + 2]), _span(m[i + 3], m[i + 4], m[i + 5]))
            for i in (8, 14)
        )
        saving = _span(m[5], m[6], m[7])
        if not (1 <= first[0] <= 12 and 1 <= last[0] <= 12 and first[0] != last[0]):
            return None
        if west > timedelta(hours=14) or saving > timedelta(hours=3):
            return None
        return cls(west if m[1] == "-" else -west, saving, first, last)

    @staticmethod
    def _wall(year: int, turn: tuple[int, int, int, timedelta]) -> datetime:
        month, week, weekday, time_of_day = turn
        day = datetime(year, month, 1)
        day += timedelta(days=(weekday - day.isoweekday()) % 7 + 7 * (week - 1))
        if day.month != month:  # "the last one" of a month that has four
            day -= timedelta(days=7)
        return day + time_of_day

    def turns(self, year: int) -> tuple[datetime, datetime]:
        """The instants of ``year`` at which the clock is put forward and put back."""
        forward = self._wall(year, self.starts) - self.standard
        back = self._wall(year, self.ends) - self.standard - self.saving
        return forward.replace(tzinfo=UTC), back.replace(tzinfo=UTC)

    def offset_at(self, instant: datetime) -> timedelta:
        forward, back = self.turns((instant.astimezone(UTC) + self.standard).year)
        if forward < back:
            summer = forward <= instant < back
            return self.standard + self.saving if summer else self.standard
        # The southern half of the world: summer goes over the turn of the year.
        winter = back <= instant < forward
        return self.standard if winter else self.standard + self.saving

    def read_stamp(self, given: datetime, now: datetime) -> datetime | None:
        """A time the device wrote about ``now``, with the UTC offset its clock had then;
        None when the rule does not explain it.

        Some go on with the offset of winter: a camera (DS-2CD2183G0-I, firmware 5.6.821)
        put its clock an hour forward and still wrote +08:00, so its own time was an hour
        ahead of the real one (E1755). In the hour that is shown twice both may be meant;
        it is the one nearer to ``now``.
        """
        readings = [given]
        if given.utcoffset() == self.standard:
            readings.append(given.replace(tzinfo=timezone(self.standard + self.saving)))
        fit = [at for at in readings if self.offset_at(at) == at.utcoffset()]
        return min(fit, key=lambda at: abs(at - now), default=None)

    def put_back_in(self, start: datetime, end: datetime) -> datetime | None:
        """The first instant after ``start`` and before ``end`` at which the clock is put
        back; None when it is not."""
        for year in range(start.year - 1, end.year + 2):
            back = self.turns(year)[1]
            if start < back < end:
                return back
        return None


def read_device_time(
    local_time: str, zone: str, now: datetime
) -> tuple[datetime | None, DaylightRule | None]:
    """The time a device says it is, with the UTC offset its clock has, and the rule that its
    clock follows (None: there is none, or it does not explain that offset). No time: it names
    no UTC offset or cannot be read."""
    try:
        shown = datetime.fromisoformat(local_time.strip().replace("Z", "+00:00"))
    except ValueError:
        return None, None
    if shown.tzinfo is None:
        return None, None
    rule = DaylightRule.read(zone)
    read = rule.read_stamp(shown, now) if rule is not None else None
    return (shown, None) if read is None else (read, rule)


def has_fixed_zone(zone: str) -> bool:
    """Whether a device's time zone text says that its clock is never put forward."""
    return _FIXED_ZONE.fullmatch(zone.strip()) is not None


def _utc_offset(text: str) -> timedelta:
    """``+HH:MM`` as a time span; UTC for what is none."""
    m = re.fullmatch(r"([+-])([01]\d|2[0-3]):([0-5]\d)", text)
    if m is None:
        return timedelta(0)
    span = timedelta(hours=int(m[2]), minutes=int(m[3]))
    return -span if m[1] == "-" else span


def offset_text(offset: timedelta) -> str:
    minutes = round(offset.total_seconds() / 60)
    return f"{'-' if minutes < 0 else '+'}{abs(minutes) // 60:02d}:{abs(minutes) % 60:02d}"


@dataclass(frozen=True)
class RecorderClock:
    """The recorder's clock against FreeSDN's, as one read of it found it."""

    utc_offset: str = "+00:00"  # the recorder's UTC offset, "+HH:MM"
    error_s: float | None = None  # recorder minus FreeSDN, seconds; None: not measured
    measured_at: datetime | None = None  # FreeSDN's time of that read (UTC)
    daylight: DaylightRule | None = None  # when its clock is put forward and back
    # it has a time zone, and FreeSDN cannot tell from it when that is
    daylight_unread: bool = False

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

    def real_of_stamp(self, given: datetime) -> datetime:
        """The real instant of a time the device just wrote, as in an alert."""
        if self.daylight is not None:
            given = self.daylight.read_stamp(given, datetime.now(UTC)) or given
        return self.to_real(given)

    def _offset_at(self, recorded: datetime) -> timedelta:
        """The UTC offset of the recorder's clock at an instant on that clock."""
        if self.daylight is None:
            return _utc_offset(self.utc_offset)
        return self.daylight.offset_at(recorded)

    def label(self, real: datetime) -> datetime:
        """What the recorder's clock showed at a real instant: the time it labelled that
        footage with, with the UTC offset it had then."""
        recorded = self.to_recorder(real)
        return recorded.astimezone(timezone(self._offset_at(recorded)))

    def label_window(self, start: datetime, end: datetime) -> tuple[datetime, datetime]:
        """The labels to ask for so that all footage of a real window is within them.

        In the hour before the clock is put back and in the one after it the labels are
        the same. A window with that moment in it takes the whole of both: its own labels
        would leave a part out, or end before they start.
        """
        first, last = self.label(start), self._label_of_the_end(end)
        back = self._put_back_in(start, end)
        if self.daylight is None or back is None:
            return first, last
        before = back.astimezone(timezone(self.daylight.standard + self.daylight.saving))
        after = back.astimezone(timezone(self.daylight.standard))
        if after.replace(tzinfo=None) < first.replace(tzinfo=None):
            first = after.replace(tzinfo=before.tzinfo)
        if before.replace(tzinfo=None) > last.replace(tzinfo=None):
            last = before.replace(tzinfo=after.tzinfo)
        return first, last

    def _label_of_the_end(self, real: datetime) -> datetime:
        """The label at which footage up to a real instant ends. When the clock is changed at
        that very moment, it is what the clock read before that: with the one after it, a window
        of an hour ended at the label it started with (E1745)."""
        recorded = self.to_recorder(real)
        just_before = recorded - timedelta(microseconds=1)
        return recorded.astimezone(timezone(self._offset_at(just_before)))

    def longest_answer(self, start: datetime, end: datetime) -> timedelta:
        """How much footage the recorder may send for a real window: the labels it is asked
        for, and once more the time that its clock showed twice."""
        first, last = self.label_window(start, end)
        asked = last.replace(tzinfo=None) - first.replace(tzinfo=None)
        if self.daylight is not None and self._shown_twice(start, end):
            asked += self.daylight.saving
        return max(asked, timedelta(0))

    def _put_back_in(self, start: datetime, end: datetime) -> datetime | None:
        if self.daylight is None:
            return None
        return self.daylight.put_back_in(self.to_recorder(start), self.to_recorder(end))

    def real_of(self, label: datetime, *, last: bool = False) -> datetime:
        """The real instant of a label (a naive wall clock time of the recorder).

        A label that the clock showed twice may be either; the earlier one is taken, and
        with ``last`` (the end of a stretch) the later one, so that no gap shows up where
        there is footage.
        """
        wall = label.replace(tzinfo=UTC)
        if self.daylight is None:
            return self.to_real(wall - _utc_offset(self.utc_offset))
        standard = self.daylight.standard
        summer = standard + self.daylight.saving
        found = [wall - o for o in (summer, standard) if self._offset_at(wall - o) == o]
        # None: the hour that is skipped when the clock is put forward.
        return self.to_real((found or [wall - standard])[-1 if last else 0])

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

    def _unread_rule(self) -> str:
        if not self.daylight_unread:
            return ""
        return (
            " Its daylight-saving time could not be read: footage from before its "
            "clock was last changed may be an hour off."
        )

    def info(self) -> dict[str, Any]:
        """The measurement alone (for the player and the timeline)."""
        return {
            "offset_s": None if self.error_s is None else round(self.error_s),
            "shift_s": self.shift_s,
            "measured_at": None if self.measured_at is None else _z(self.measured_at),
            "note": self.note() + self._unread_rule(),
        }

    def details(self, start: datetime, end: datetime) -> dict[str, Any]:
        """What an export records about its window (aware datetimes; UTC ISO out)."""
        note = self.note()
        then = offset_text(self._offset_at(self.to_recorder(start)))
        if self.daylight is not None and then != self.utc_offset:
            note += f" It was at UTC{then} then and is at UTC{self.utc_offset} now."
        note += self._unread_rule()
        if self._shown_twice(start, end):
            note += (
                " Its clock was put back in that night, so the clip may hold footage from "
                "the same hour on the clock, before or after that."
            )
        return {
            "requested_window": f"{_z(start)}/{_z(end)}",
            "recorder_clock_window": f"{_z(self.to_recorder(start))}/{_z(self.to_recorder(end))}",
            "recorder_clock_offset_s": None if self.error_s is None else round(self.error_s),
            "recorder_clock_shift_s": self.shift_s,
            "recorder_clock_measured_at": (
                None if self.measured_at is None else _z(self.measured_at)
            ),
            "recorder_clock_note": note,
        }

    def _shown_twice(self, start: datetime, end: datetime) -> bool:
        """Whether a real window touches the time that the recorder's clock showed twice."""
        if self.daylight is None:
            return False
        saving = self.daylight.saving
        return self._put_back_in(start - saving, end + saving) is not None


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
