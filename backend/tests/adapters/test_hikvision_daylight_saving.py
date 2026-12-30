# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Recorded windows from before the last daylight-saving change (E1464).

Measured on a real recorder (2026-12-29, read-only): the recording search does not look at
the UTC offset it is asked with, only at the wall clock. Asked for 10:00 to 11:00 with
-05:00 and with -04:00 it gave the same files. Its labels ran to 02:00:01 in the night of
1 November and went on at 01:00:02. FreeSDN used the offset of today for every time, so a
window from October was an hour off: player, timeline, export and legal hold.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import parse_qs, urlsplit

import pytest

from app.adapters import recorder_clock
from app.adapters.hikvision import adapter as hik
from app.adapters.recorder_clock import (
    DaylightRule,
    RecorderClock,
    has_fixed_zone,
    read_device_time,
)

# As the recorder says it (CST is its name for every zone).
US = "CST+5:00:00DST01:00:00,M3.2.0/02:00:00,M11.1.0/02:00:00"
BERLIN = "CST-1:00:00DST01:00:00,M3.5.0/02:00:00,M10.5.0/03:00:00"
SYDNEY = "CST-10:00:00DST01:00:00,M10.1.0/02:00:00,M4.1.0/03:00:00"
LORD_HOWE = "CST-10:30:00DST00:30:00,M10.1.0/02:00:00,M4.1.0/02:00:00"
MEASURED = datetime(2026, 12, 29, 21, 2, 36, tzinfo=UTC)


def _at(text: str) -> datetime:
    return datetime.fromisoformat(text).astimezone(UTC)


def _clock(error_s: float = 0.0, zone: str = US, now: str = "-05:00") -> RecorderClock:
    return RecorderClock(
        utc_offset=now, error_s=error_s, measured_at=MEASURED, daylight=DaylightRule.read(zone)
    )


def _adapter(clock: RecorderClock, monkeypatch: pytest.MonkeyPatch) -> hik.HikvisionAdapter:
    adapter = hik.HikvisionAdapter(host="10.1.2.9", username="admin", password="nvr-pw")
    monkeypatch.setattr(adapter, "recorder_clock", AsyncMock(return_value=clock))
    adapter._connected, adapter._client = True, MagicMock()  # type: ignore[assignment]
    return adapter


# --- the rule -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("zone", "year", "forward", "back"),
    [
        (US, 2026, "2026-03-08T07:00:00+00:00", "2026-11-01T06:00:00+00:00"),
        (US, 2027, "2027-03-14T07:00:00+00:00", "2027-11-07T06:00:00+00:00"),
        (BERLIN, 2026, "2026-03-29T01:00:00+00:00", "2026-10-25T01:00:00+00:00"),
        (SYDNEY, 2026, "2026-10-03T16:00:00+00:00", "2026-04-04T16:00:00+00:00"),
        (LORD_HOWE, 2026, "2026-10-03T15:30:00+00:00", "2026-04-04T15:00:00+00:00"),
    ],
)
def test_the_rule_names_the_two_changes_of_a_year(
    zone: str, year: int, forward: str, back: str
) -> None:
    rule = DaylightRule.read(zone)
    assert rule is not None
    assert rule.turns(year) == (_at(forward), _at(back))
    second = timedelta(seconds=1)
    summer = rule.standard + rule.saving
    assert rule.offset_at(_at(forward) - second) == rule.standard
    assert rule.offset_at(_at(forward)) == summer
    assert rule.offset_at(_at(back) - second) == summer
    assert rule.offset_at(_at(back)) == rule.standard


@pytest.mark.parametrize("zone", [US, BERLIN, SYDNEY, LORD_HOWE])
def test_the_rule_agrees_with_the_time_zone_database(zone: str) -> None:
    from zoneinfo import ZoneInfo

    name = {
        US: "America/New_York",
        BERLIN: "Europe/Berlin",
        SYDNEY: "Australia/Sydney",
        LORD_HOWE: "Australia/Lord_Howe",
    }[zone]
    rule = DaylightRule.read(zone)
    assert rule is not None
    for hours in range(0, 24 * 365 * 3, 5):
        instant = datetime(2025, 1, 1, tzinfo=UTC) + timedelta(hours=hours)
        assert rule.offset_at(instant) == instant.astimezone(ZoneInfo(name)).utcoffset(), instant


@pytest.mark.parametrize(
    "zone",
    [
        "CST-8:00:00",
        "EST5EDT",
        "",
        "CST+5:00:00DST01:00:00",
        "CST+5:00:00DST01:00:00,M13.2.0/02:00:00,M11.1.0/02:00:00",
        "CST+5:00:00DST01:00:00,M3.2.0/02:00:00,M3.4.0/02:00:00",
        "CST+99:00:00DST01:00:00,M3.2.0/02:00:00,M11.1.0/02:00:00",
        "CST+5:00:00DST09:00:00,M3.2.0/02:00:00,M11.1.0/02:00:00",
    ],
)
def test_what_is_no_rule_is_not_taken_for_one(zone: str) -> None:
    assert DaylightRule.read(zone) is None
    assert has_fixed_zone(zone) is (zone == "CST-8:00:00")


# --- the clock ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("real", "label"),
    [
        ("2026-10-20T15:00:00+00:00", "2026-10-20T11:00:00-04:00"),
        ("2026-12-20T15:00:00+00:00", "2026-12-20T10:00:00-05:00"),
        ("2026-11-01T05:30:00+00:00", "2026-11-01T01:30:00-04:00"),
        ("2026-11-01T06:30:00+00:00", "2026-11-01T01:30:00-05:00"),
    ],
)
def test_a_label_has_the_offset_of_its_own_time(real: str, label: str) -> None:
    assert _clock().label(_at(real)).isoformat() == label


def test_the_clock_changes_when_it_reads_the_hour_itself() -> None:
    """860 s slow, it was put back 860 s late."""
    slow = _clock(-860.0)
    assert slow.label(_at("2026-11-01T06:14:19+00:00")).isoformat() == "2026-11-01T01:59:59-04:00"
    assert slow.label(_at("2026-11-01T06:14:20+00:00")).isoformat() == "2026-11-01T01:00:00-05:00"


@pytest.mark.parametrize("error_s", [0.0, -860.0, 95.0])
def test_a_label_leads_back_to_its_time(error_s: float) -> None:
    clock = _clock(error_s)
    for hours in range(0, 24 * 400, 7):
        real = datetime(2026, 1, 1, 0, 20, tzinfo=UTC) + timedelta(hours=hours)
        wall = clock.label(real).replace(tzinfo=None)
        assert real in (clock.real_of(wall), clock.real_of(wall, last=True)), real


def test_a_label_that_was_shown_twice_opens_no_gap() -> None:
    clock = _clock()
    twice = datetime(2026, 11, 1, 1, 30)
    assert clock.real_of(twice) == _at("2026-11-01T05:30:00+00:00")
    assert clock.real_of(twice, last=True) == _at("2026-11-01T06:30:00+00:00")
    # the hour that is skipped in spring is nobody's label; it still has an answer
    assert clock.real_of(datetime(2026, 3, 8, 2, 30)) == _at("2026-03-08T07:30:00+00:00")


def test_a_clock_without_a_rule_keeps_its_offset() -> None:
    clock = RecorderClock(utc_offset="-05:00", error_s=0.0, measured_at=MEASURED)
    start, end = _at("2026-10-20T15:00:00+00:00"), _at("2026-10-20T16:00:00+00:00")
    first, last = clock.label_window(start, end)
    assert first.isoformat() == "2026-10-20T10:00:00-05:00"
    assert last.isoformat() == "2026-10-20T11:00:00-05:00"
    assert clock.real_of(first.replace(tzinfo=None)) == start
    odd = RecorderClock(utc_offset="+99:99", error_s=0.0, measured_at=MEASURED)
    assert odd.label(start).isoformat() == "2026-10-20T15:00:00+00:00"


@pytest.mark.parametrize(
    ("start", "end", "labels"),
    [
        # all of it before, all of it after
        ("05:10", "05:50", ("01:10:00-04:00", "01:50:00-04:00")),
        ("06:10", "06:50", ("01:10:00-05:00", "01:50:00-05:00")),
        # 01:50 to 02:00 and then 01:00 to 01:10: its own labels would end before they start
        ("05:50", "06:10", ("01:00:00-04:00", "02:00:00-05:00")),
        # 00:00 to 02:00 and then 01:00 to 01:10: 50 minutes would be missing
        ("04:00", "06:10", ("00:00:00-04:00", "02:00:00-05:00")),
        ("05:50", "09:00", ("01:00:00-04:00", "04:00:00-05:00")),
        ("04:00", "09:00", ("00:00:00-04:00", "04:00:00-05:00")),
        # it ends as the clock is put back, at 02:00 (E1745: 01:00 was asked for, so an hour was
        # missing, or the window was empty, or it ended before it started)
        ("04:00", "06:00", ("00:00:00-04:00", "02:00:00-04:00")),
        ("05:00", "06:00", ("01:00:00-04:00", "02:00:00-04:00")),
        ("05:30", "06:00", ("01:30:00-04:00", "02:00:00-04:00")),
        # it starts then, at 01:00
        ("06:00", "06:30", ("01:00:00-05:00", "01:30:00-05:00")),
    ],
)
def test_a_window_over_the_night_of_the_change_has_all_of_it(
    start: str, end: str, labels: tuple[str, str]
) -> None:
    first, last = _clock().label_window(
        _at(f"2026-11-01T{start}:00+00:00"), _at(f"2026-11-01T{end}:00+00:00")
    )
    assert (first.isoformat()[11:], last.isoformat()[11:]) == labels


@pytest.mark.parametrize("zone", [US, BERLIN, SYDNEY, LORD_HOWE])
@pytest.mark.parametrize("error_s", [0.0, 809.0])
def test_no_window_of_a_year_ends_before_it_starts_or_leaves_footage_out(
    zone: str, error_s: float
) -> None:
    clock = _clock(error_s, zone)
    rule = DaylightRule.read(zone)
    assert rule is not None
    for turn in rule.turns(2026):
        turn -= timedelta(seconds=error_s)  # as FreeSDN's clock has it
        for before in range(0, 200, 10):
            for after in range(0, 200, 10):
                start, end = turn - timedelta(minutes=before), turn + timedelta(minutes=after)
                if start == end:
                    continue
                first, last = (t.replace(tzinfo=None) for t in clock.label_window(start, end))
                assert first < last
                minute = start
                while minute < end:
                    assert first <= clock.label(minute).replace(tzinfo=None) < last
                    minute += timedelta(minutes=5)
                assert clock.longest_answer(start, end) >= end - start


# --- the read -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("zone", "rule_used", "unread"),
    [(US, True, False), ("CST+5:00:00", False, False), ("EST5EDT", False, True)],
)
async def test_the_rule_is_read_with_the_clock(
    monkeypatch: pytest.MonkeyPatch, zone: str, rule_used: bool, unread: bool
) -> None:
    clock = await _read(monkeypatch, zone, "-05:00", datetime(2026, 12, 29, 21, tzinfo=UTC))
    assert (clock.daylight is not None, clock.daylight_unread) == (rule_used, unread)
    assert clock.utc_offset == "-05:00"


async def test_a_recorder_that_names_no_time_zone_is_no_clock_that_never_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1748: the offset of now was used for every day, and nothing said so."""
    clock = await _read(monkeypatch, None, "-05:00", datetime(2026, 12, 29, 21, tzinfo=UTC))
    assert (clock.daylight, clock.daylight_unread) == (None, True)
    said = "daylight-saving time could not be read"
    assert said in _note(clock, "2026-10-20T15:00:00+00:00") and said in clock.info()["note"]
    assert said not in _clock().info()["note"]


async def test_a_rule_that_does_not_explain_the_offset_of_now_is_not_used(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    december = datetime(2026, 12, 29, 21, tzinfo=UTC)
    clock = await _read(monkeypatch, US, "-04:00", december)
    assert (clock.daylight, clock.daylight_unread) == (None, True)
    summer = await _read(monkeypatch, US, "-04:00", datetime(2026, 7, 1, 12, tzinfo=UTC))
    assert summer.daylight is not None


# --- a device that writes the offset of winter all year (E1755) ----------------------------------

# What a camera sent on 2026-12-29 at 23:45:44 UTC, with a rule that is in force in December.
SOUTH = "CST-8:00:00DST01:00:00,M10.1.0/02:00:00,M4.1.0/03:00:00"
SENT = "2026-12-30T08:45:44+08:00"
THEN = datetime(2026, 12, 29, 23, 45, 44, tzinfo=UTC)


def _shown_at(text: str, zone: str, now: datetime) -> tuple[float | None, bool]:
    """How far the device is from ``now`` by what it wrote, and whether its rule is used."""
    shown, rule = read_device_time(text, zone, now)
    return (None if shown is None else (shown - now).total_seconds()), rule is not None


@pytest.mark.parametrize(
    ("text", "zone", "now", "expected"),
    [
        (SENT, SOUTH, THEN, (0, True)),
        ("2026-12-30T08:45:44+09:00", SOUTH, THEN, (0, True)),
        # A clock that is wrong as well.
        ("2026-12-30T08:32:15+08:00", SOUTH, THEN, (-809, True)),
        ("2026-07-01T08:00:00-05:00", US, datetime(2026, 7, 1, 12, tzinfo=UTC), (0, True)),
        ("2026-12-30T07:45:44+08:00", "CST-8:00:00", THEN, (0, False)),
        # The hour that is shown twice: the time nearer to now is meant.
        ("2026-11-01T01:30:00-05:00", US, datetime(2026, 11, 1, 6, 30, tzinfo=UTC), (0, True)),
        ("2026-11-01T01:30:00-05:00", US, datetime(2026, 11, 1, 5, 30, tzinfo=UTC), (0, True)),
        # Neither offset: the rule is not the one its clock follows.
        ("2026-12-30T08:45:44+07:00", SOUTH, THEN, (7200, False)),
    ],
)
def test_the_offset_of_winter_in_summer_is_no_wrong_clock(
    text: str, zone: str, now: datetime, expected: tuple[float, bool]
) -> None:
    assert _shown_at(text, zone, now) == expected


async def test_its_recorded_footage_and_its_alerts_have_the_real_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The clock was taken for an hour ahead. Footage of that moment was found all the same,
    but footage from the winter was an hour off."""
    clock = await _read(monkeypatch, US, "-05:00", SUMMER, ahead_s=3600)

    assert (clock.utc_offset, clock.shift_s, clock.daylight_unread) == ("-04:00", 0, False)
    assert clock.label(_at("2026-07-01T12:00:00Z")).isoformat() == "2026-07-01T08:00:00-04:00"
    assert clock.label(_at("2026-02-20T15:00:00Z")).isoformat() == "2026-02-20T10:00:00-05:00"
    monkeypatch.setattr(recorder_clock, "datetime", _At(SUMMER))
    for alert in ("2026-07-01T07:59:30-05:00", "2026-07-01T07:59:30-04:00"):
        given = datetime.fromisoformat(alert)
        assert clock.real_of_stamp(given) == _at("2026-07-01T11:59:30Z")


async def test_neither_page_calls_its_clock_wrong(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hik, "datetime", _At(SUMMER))
    text = (
        "<Time><timeMode>NTP</timeMode><localTime>2026-07-01T08:00:03-05:00</localTime>"
        f"<timeZone>{US}</timeZone></Time>"
    )
    adapter = hik.HikvisionAdapter(host="10.1.2.9", username="admin", password="nvr-pw")
    reply = SimpleNamespace(status_code=200, text=text)
    adapter._client = SimpleNamespace(get=AsyncMock(return_value=reply))  # type: ignore[assignment]
    adapter._connected = True

    info = await adapter.get_time_info()

    assert (info["device_time"], info["clock_offset_s"]) == ("2026-07-01T08:00:03-04:00", 3)
    assert (await adapter.get_ntp_settings())["device_time"] == "2026-07-01T08:00:03-04:00"


SUMMER = datetime(2026, 7, 1, 12, tzinfo=UTC)


class _At:
    """``datetime`` with the clock standing still."""

    def __init__(self, now: datetime) -> None:
        self._now = now

    def now(self, _tz: Any = None) -> datetime:
        return self._now

    def __call__(self, *args: Any, **kwargs: Any) -> datetime:
        return datetime(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(datetime, name)


async def _read(
    monkeypatch: pytest.MonkeyPatch,
    zone: str | None,
    offset: str,
    now: datetime,
    ahead_s: float = 0,
) -> RecorderClock:
    adapter = hik.HikvisionAdapter(host="10.1.2.9", username="admin", password="nvr-pw")
    hours = int(offset[:3])
    shown = now + timedelta(hours=hours, seconds=ahead_s)
    local = shown.strftime("%Y-%m-%dT%H:%M:%S") + offset
    monkeypatch.setattr(hik, "datetime", _At(now))
    named = "" if zone is None else f"<timeZone>{zone}</timeZone>"
    text = f"<Time><localTime>{local}</localTime>{named}</Time>"
    reply = AsyncMock(return_value=SimpleNamespace(status_code=200, text=text))
    monkeypatch.setattr(adapter, "_request", reply)
    return await adapter.recorder_clock()


# --- a recorder that behaves like the real one ------------------------------------------------


class _Recorder:
    """Files under its own wall clock; the offset of a request is not looked at."""

    # The labels that a real one had in the night of the change, and one October day.
    files = [
        ("2026-10-20T08:52:59", "2026-10-20T10:13:24"),
        ("2026-10-20T10:13:24", "2026-10-20T11:34:31"),
        ("2026-10-20T11:34:31", "2026-10-20T12:55:32"),
        ("2026-11-01T00:20:33", "2026-11-01T01:25:15"),
        ("2026-11-01T01:00:02", "2026-11-01T01:28:50"),
        ("2026-11-01T01:25:15", "2026-11-01T02:00:01"),
        ("2026-11-01T01:28:50", "2026-11-01T02:27:39"),
        ("2026-11-01T02:27:39", "2026-11-01T03:31:09"),
        ("2026-02-20T09:40:00", "2026-02-20T10:45:00"),
        ("2026-02-20T10:45:00", "2026-02-20T11:50:00"),
        ("2026-03-08T00:40:00", "2026-03-08T01:45:10"),
        ("2026-03-08T01:45:10", "2026-03-08T03:50:20"),
        ("2026-03-08T03:50:20", "2026-03-08T04:55:30"),
        ("2026-12-20T09:43:05", "2026-12-20T10:41:48"),
        ("2026-12-20T10:41:48", "2026-12-20T11:39:48"),
    ]

    async def post(self, _url: str, *, content: str, **_kw: Any) -> SimpleNamespace:
        start, end = (
            re.search(rf"<{tag}>([^<]+)<", content)[1][:19]  # type: ignore[index]
            for tag in ("startTime", "endTime")
        )
        items = "".join(
            f"<searchMatchItem><timeSpan><startTime>{a}Z</startTime><endTime>{b}Z</endTime>"
            "</timeSpan></searchMatchItem>"
            for a, b in self.files
            if a < end and b > start
        )
        text = f"<CMSearchResult><matchList>{items}</matchList></CMSearchResult>"
        return SimpleNamespace(status_code=200, text=text)


async def _search(
    monkeypatch: pytest.MonkeyPatch, start: str, end: str, now: str = "-05:00"
) -> list[tuple[str, str]]:
    adapter = _adapter(_clock(now=now), monkeypatch)
    adapter._client = _Recorder()  # type: ignore[assignment]
    found = await adapter.search_recordings(channel=1, start_time=start, end_time=end)
    return [(r["start_time"], r["end_time"]) for r in found]


async def test_a_search_in_october_finds_that_hour(monkeypatch: pytest.MonkeyPatch) -> None:
    found = await _search(monkeypatch, "2026-10-20T15:00:00Z", "2026-10-20T16:00:00Z")
    assert found == [
        ("2026-10-20T14:13:24Z", "2026-10-20T15:34:31Z"),
        ("2026-10-20T15:34:31Z", "2026-10-20T16:55:32Z"),
    ]


async def test_a_search_in_december_is_as_it_was(monkeypatch: pytest.MonkeyPatch) -> None:
    found = await _search(monkeypatch, "2026-12-20T15:00:00Z", "2026-12-20T16:00:00Z")
    assert found == [
        ("2026-12-20T14:43:05Z", "2026-12-20T15:41:48Z"),
        ("2026-12-20T15:41:48Z", "2026-12-20T16:39:48Z"),
    ]


async def test_the_night_of_the_change_has_no_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    found = sorted(await _search(monkeypatch, "2026-11-01T04:30:00Z", "2026-11-01T08:00:00Z"))
    covered = found[0][1]
    for start, end in found[1:]:
        assert start <= covered, (covered, start)
        covered = max(covered, end)
    assert found[0][0] <= "2026-11-01T04:30:00Z"
    assert covered >= "2026-11-01T08:00:00Z"


async def test_after_the_change_in_march_february_is_found(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The other way round: it is summer now, and the footage is from winter."""
    found = await _search(monkeypatch, "2026-02-20T15:00:00Z", "2026-02-20T16:00:00Z", "-04:00")
    assert found == [
        ("2026-02-20T14:40:00Z", "2026-02-20T15:45:00Z"),
        ("2026-02-20T15:45:00Z", "2026-02-20T16:50:00Z"),
    ]


async def test_the_night_of_the_change_in_march_has_each_file_at_its_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The clock goes from 02:00 to 03:00: the file over it is an hour shorter than its
    labels say."""
    found = await _search(monkeypatch, "2026-03-08T06:00:00Z", "2026-03-08T08:30:00Z", "-04:00")
    assert found == [
        ("2026-03-08T05:40:00Z", "2026-03-08T06:45:10Z"),
        ("2026-03-08T06:45:10Z", "2026-03-08T07:50:20Z"),
        ("2026-03-08T07:50:20Z", "2026-03-08T08:55:30Z"),
    ]


# --- playback, frame, export and hold ----------------------------------------------------------


@pytest.mark.parametrize("how", ["hls", "frame", "watermarked", "original"])
@pytest.mark.parametrize(
    ("now", "start", "label"),
    [
        ("-05:00", "2026-10-20T15:00:00Z", "20261020T110000Z"),
        ("-05:00", "2026-12-20T15:00:00Z", "20261220T100000Z"),
        ("-04:00", "2026-02-20T15:00:00Z", "20260220T100000Z"),
        ("-04:00", "2026-06-20T15:00:00Z", "20260620T110000Z"),
    ],
)
async def test_every_way_to_the_footage_asks_for_that_hour(
    monkeypatch: pytest.MonkeyPatch, how: str, now: str, start: str, label: str
) -> None:
    adapter = _adapter(_clock(now=now), monkeypatch)
    end = start.replace("15:00:00", "15:20:00")
    if how == "original":
        assert await _original(adapter, monkeypatch, start, end) == (label, _later(label, 1200))
        return
    built: list[str] = []
    real = adapter.get_playback_url_internal

    def capture(**kwargs: Any) -> str:
        built.append(real(**kwargs))
        raise RuntimeError("far enough")

    monkeypatch.setattr(adapter, "get_playback_url_internal", capture)
    with pytest.raises(RuntimeError, match="far enough"):
        if how == "hls":
            await adapter.get_playback_rtsp_url(channel=1, start_time=start, duration_s=1200)
        elif how == "frame":
            await adapter.get_playback_frame(channel=1, playback_time=start)
        else:
            await adapter._recorded_rtsp_for_range(1, start, end)
    asked = parse_qs(urlsplit(built[0]).query)
    assert asked["starttime"] == [label]
    assert asked["endtime"] == [_later(label, 10 if how == "frame" else 1200)]


async def test_an_export_over_the_change_in_march_asks_for_all_of_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = _adapter(_clock(now="-04:00"), monkeypatch)
    window = ("2026-03-08T06:30:00Z", "2026-03-08T07:30:00Z")
    url = await adapter._recorded_rtsp_for_range(1, *window)
    asked = parse_qs(urlsplit(url).query)
    assert (asked["starttime"], asked["endtime"]) == (["20260308T013000Z"], ["20260308T033000Z"])
    labels = ("20260308T013000Z", "20260308T033000Z")
    assert await _original(adapter, monkeypatch, *window) == labels


async def test_the_address_to_copy_has_the_times_of_the_recorder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1740: it had the UTC times, hours off on every recorder that is not on UTC."""
    adapter = _adapter(_clock(), monkeypatch)
    url = await adapter.get_recorded_address(1, "2026-10-20T15:00:00Z", "2026-12-20T15:00:00.000Z")
    asked = parse_qs(urlsplit(url).query)
    assert (asked["starttime"], asked["endtime"]) == (["20261020T110000Z"], ["20261220T100000Z"])
    assert "nvr-pw" not in url
    odd = await adapter.get_recorded_address(1, "yesterday", "2026-12-20T15:00:00Z")
    assert "endtime=20261220T150000Z" in odd


def test_no_other_camera_adapter_asks_for_recorded_footage_by_time() -> None:
    """One that starts to needs the same: its recorder's own time, on that day (E1464). An
    ONVIF search knows no window, and UniFi Protect offers no recordings here."""
    from app.adapters.onvif.adapter import ONVIFAdapter
    from app.adapters.unifi_protect.adapter import UniFiProtectAdapter

    ways = (
        "get_playback_rtsp_url",
        "get_playback_frame",
        "get_recorded_address",
        "stream_video_clip",
        "stream_clip_watermarked",
        "download_video_clip",
    )
    assert all(callable(getattr(hik.HikvisionAdapter, way, None)) for way in ways)
    for other in (ONVIFAdapter, UniFiProtectAdapter):
        assert [way for way in ways if hasattr(other, way)] == []
    assert ONVIFAdapter.searches_recordings_by_time is False
    assert not hasattr(UniFiProtectAdapter, "search_recordings")


def _later(label: str, seconds: int) -> str:
    at = datetime.strptime(label, "%Y%m%dT%H%M%SZ") + timedelta(seconds=seconds)
    return at.strftime("%Y%m%dT%H%M%SZ")


async def _original(
    adapter: hik.HikvisionAdapter, monkeypatch: pytest.MonkeyPatch, start: str, end: str
) -> tuple[str, ...]:
    """The window that an export of the original file asks for, as two labels."""
    sent: list[str] = []

    def stream(_method: str, _url: str, *, content: str, **_kw: Any) -> Any:
        sent.append(content)
        raise RuntimeError("far enough")

    client = SimpleNamespace(stream=stream, aclose=AsyncMock())
    monkeypatch.setattr(hik, "build_async_client", lambda **_kwargs: client)
    with pytest.raises(RuntimeError, match="far enough"):
        await anext(adapter.stream_video_clip("rtsp://0.0.0.0/Streaming/tracks/101", start, end))
    times = re.findall(r"<(?:start|end)Time>([^<]+)<", sent[0])
    return tuple(re.sub(r"[-+]\d\d:\d\d$", "Z", t).replace("-", "").replace(":", "") for t in times)


@pytest.mark.parametrize(
    ("start", "first", "last"),
    [
        # forward: 01:55, then 03:00 to 03:15 on the clock
        ("2026-03-08T06:55:00Z", "20260308T015500Z", "20260308T031500Z"),
        # back: 01:55 to 02:00, then the clock reads 01:00 again; the player stays behind 01:55
        ("2026-11-01T05:55:00Z", "20261101T015500Z", "20261101T021500Z"),
    ],
)
async def test_the_player_starts_where_it_is_asked_to_in_the_night_of_a_change(
    monkeypatch: pytest.MonkeyPatch, start: str, first: str, last: str
) -> None:
    adapter = _adapter(_clock(), monkeypatch)
    url = await adapter.get_playback_rtsp_url(channel=1, start_time=start, duration_s=1200)
    asked = parse_qs(urlsplit(url).query)
    assert (asked["starttime"], asked["endtime"]) == ([first], [last])


@pytest.mark.parametrize(
    ("start", "minutes", "longest"),
    [
        # the hour from 01:00 to 02:00, which may come twice
        ("2026-11-01T05:50:00+00:00", 20, 120),
        ("2026-11-01T05:30:00+00:00", 30, 90),
        ("2026-11-01T04:00:00+00:00", 30, 30),
        ("2026-10-20T15:00:00+00:00", 20, 20),
    ],
)
def test_the_time_for_an_export_follows_what_the_recorder_is_asked_for(
    start: str, minutes: int, longest: int
) -> None:
    """E1746: 20 minutes over the change ask for an hour of labels, and the export was
    stopped after 42 minutes, each time it was tried."""
    real = _at(start)
    asked = _clock().longest_answer(real, real + timedelta(minutes=minutes))
    assert asked == timedelta(minutes=longest)


# --- what an export records -------------------------------------------------------------------


def _note(clock: RecorderClock, start: str, minutes: int = 20) -> str:
    real = _at(start)
    return str(clock.details(real, real + timedelta(minutes=minutes))["recorder_clock_note"])


def test_an_export_says_that_the_clock_was_changed_since() -> None:
    agrees = "The recorder's clock agrees with FreeSDN's within 2 s, so the window was not moved."
    assert _note(_clock(), "2026-12-20T15:00:00+00:00") == agrees
    assert _note(_clock(), "2026-10-20T15:00:00+00:00") == (
        f"{agrees} It was at UTC-04:00 then and is at UTC-05:00 now."
    )


@pytest.mark.parametrize(
    ("start", "told"),
    [("04:30", False), ("04:50", True), ("05:50", True), ("06:50", True), ("07:00", False)],
)
def test_an_export_from_the_hour_that_was_shown_twice_says_so(start: str, told: bool) -> None:
    note = _note(_clock(), f"2026-11-01T{start}:00+00:00")
    assert ("Its clock was put back in that night" in note) is told


def test_an_export_says_that_the_rule_could_not_be_read() -> None:
    clock = RecorderClock("-05:00", 0.0, MEASURED, daylight_unread=True)
    assert "may be an hour off" in _note(clock, "2026-10-20T15:00:00+00:00")
    assert "hour" not in _note(RecorderClock("-05:00", 0.0, MEASURED), "2026-10-20T15:00:00+00:00")
