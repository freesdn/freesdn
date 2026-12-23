# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a PoE schedule wants at a given local time (SORT E243).

The day list was checked against today, before the window. A window that runs over
midnight ends on the next day, so Friday 22:00 to 06:00 never ended when Saturday was
not listed: the cameras and access points stayed without power until Monday. And Monday
00:00 to 06:00 was taken as a window that nothing had started.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from app.tasks.poe import scheduled_poe_action

MON, TUE, WED, THU, FRI, SAT, SUN = range(7)
WEEKDAYS = [MON, TUE, WED, THU, FRI]
BERLIN = ZoneInfo("Europe/Berlin")
#: A Monday in a week without a clock change.
MONDAY = datetime(2026, 11, 2, tzinfo=UTC)


def _schedule(off: str, on: str, days: list[int], last_action: str | None = "power_on") -> Any:
    return SimpleNamespace(
        power_off_time=off, power_on_time=on, days_of_week=days, last_action=last_action
    )


def _off_minutes(schedule: Any, start: datetime, days: int, zone: Any) -> list[tuple[str, str]]:
    """Run a schedule minute by minute from ``start`` and give its windows (first minute
    off, first minute on again) in local time."""
    windows: list[tuple[str, str]] = []
    began: str | None = None
    for minute in range(days * 24 * 60):
        local = (start + timedelta(minutes=minute)).astimezone(zone)
        stamp = local.strftime("%a %H:%M")
        action = scheduled_poe_action(schedule, local)
        if action is not None:
            schedule.last_action = action
        if schedule.last_action == "power_off" and began is None:
            began = stamp
        elif schedule.last_action != "power_off" and began is not None:
            windows.append((began, stamp))
            began = None
    if began is not None:
        windows.append((began, "never"))
    return windows


@pytest.mark.parametrize(
    ("off", "on", "days", "windows"),
    [
        pytest.param(
            "22:00",
            "06:00",
            WEEKDAYS,
            [
                ("Mon 22:00", "Tue 06:00"),
                ("Tue 22:00", "Wed 06:00"),
                ("Wed 22:00", "Thu 06:00"),
                ("Thu 22:00", "Fri 06:00"),
                ("Fri 22:00", "Sat 06:00"),
            ],
            id="overnight, weekdays",
        ),
        pytest.param("22:00", "06:00", [WED], [("Wed 22:00", "Thu 06:00")], id="overnight, one"),
        pytest.param(
            "08:00",
            "17:00",
            [SAT, SUN],
            [("Sat 08:00", "Sat 17:00"), ("Sun 08:00", "Sun 17:00")],
            id="same day, weekend",
        ),
        pytest.param(
            "12:00",
            "13:00",
            [],
            [
                (f"{day} 12:00", f"{day} 13:00")
                for day in ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
            ],
            id="same day, no days given",
        ),
        pytest.param("07:00", "07:00", [], [], id="no length"),
    ],
)
def test_a_window_belongs_to_the_day_it_starts_on(
    off: str, on: str, days: list[int], windows: list[tuple[str, str]]
) -> None:
    """E243, over a whole week, Monday 00:00 to Sunday 24:00."""
    assert _off_minutes(_schedule(off, on, days), MONDAY, 7, UTC) == windows


def test_an_overnight_window_without_days_runs_every_night() -> None:
    """E243: the week starts inside Sunday's window and ends inside the next one."""
    windows = _off_minutes(_schedule("22:00", "06:00", []), MONDAY, 7, UTC)

    assert windows[0] == ("Mon 00:00", "Mon 06:00")
    assert windows[-1] == ("Sun 22:00", "never")
    assert len(windows) == 8


@pytest.mark.parametrize("last_action", [None, "power_on"])
def test_the_morning_of_a_listed_day_is_not_its_window(last_action: str | None) -> None:
    """E243: Monday 03:00 lies in Sunday's night. With only Monday listed the ports went
    off at 00:00 on Monday, 22 hours early."""
    schedule = _schedule("22:00", "06:00", [MON], last_action)

    assert scheduled_poe_action(schedule, MONDAY + timedelta(hours=3)) == "power_on"
    assert scheduled_poe_action(schedule, MONDAY + timedelta(hours=22)) == "power_off"
    tuesday = MONDAY + timedelta(days=1, hours=3)
    assert scheduled_poe_action(schedule, tuesday) == "power_off"


@pytest.mark.parametrize("hour", range(24))
def test_a_schedule_that_never_acted_leaves_an_unlisted_day_alone(hour: int) -> None:
    """E243: being outside a window is no reason to switch ports on. A schedule that never
    acted did nothing on a day it does not list, and still does."""
    schedule = _schedule("08:00", "17:00", WEEKDAYS, None)
    sunday = MONDAY - timedelta(days=1)

    assert scheduled_poe_action(schedule, sunday + timedelta(hours=hour)) is None


def test_a_schedule_that_never_acted_still_switches_on_on_a_listed_day() -> None:
    """Kept as it was: outside its window on a listed day a new schedule switches its
    ports on."""
    schedule = _schedule("08:00", "17:00", WEEKDAYS, None)

    assert scheduled_poe_action(schedule, MONDAY + timedelta(hours=7)) == "power_on"


def test_a_schedule_that_acted_switches_on_on_an_unlisted_day() -> None:
    """E243: what an earlier version left off on Friday night is switched on by the first
    evaluation, not on Monday."""
    schedule = _schedule("22:00", "06:00", WEEKDAYS, "power_off")

    assert scheduled_poe_action(schedule, MONDAY - timedelta(hours=12)) == "power_on"


@pytest.mark.parametrize(
    ("start", "hours_off"),
    [
        pytest.param(datetime(2026, 10, 24, 12, tzinfo=UTC), 9, id="clocks go back"),
        pytest.param(datetime(2026, 3, 28, 12, tzinfo=UTC), 7, id="clocks go forward"),
    ],
)
def test_a_night_with_a_clock_change_is_one_window(start: datetime, hours_off: int) -> None:
    """E243: 22:00 to 06:00 stays 22:00 to 06:00 on the wall, an hour longer or shorter."""
    schedule = _schedule("22:00", "06:00", [SAT])
    windows = _off_minutes(schedule, start, 1, BERLIN)
    off = sum(
        scheduled_poe_action(schedule, (start + timedelta(minutes=m)).astimezone(BERLIN))
        == "power_off"
        for m in range(24 * 60)
    )

    assert windows == [("Sat 22:00", "Sun 06:00")]
    assert off == hours_off * 60


def test_the_hour_that_comes_twice_runs_a_window_once() -> None:
    """E243: 02:10 to 02:40 comes twice in the night the clocks go back; compared as clock
    texts the ports went off a second time."""
    schedule = _schedule("02:10", "02:40", [])

    windows = _off_minutes(schedule, datetime(2026, 10, 24, 22, tzinfo=UTC), 1, BERLIN)

    assert windows == [("Sun 02:10", "Sun 02:40")]
