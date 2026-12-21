# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What an edge agent accepts as a scheduled scan, checked where it is saved.

The agent (``agent/src/freesdn_agent/services/scheduler.py``) loads at most
:data:`MAX_SCHEDULE_ENTRIES` schedules and skips an expression it cannot parse or one
that fires more often than every :data:`MIN_INTERVAL_MINUTES` minutes. The API checked
only that a cron had five fields and saved it, so a one-minute schedule, or the 51st
of a site, was saved and shown and never ran (baseline review B33). These rules are the
agent's, applied before saving; a parity test holds the two together.
"""

from __future__ import annotations

from datetime import date, timedelta

#: The most schedules an agent loads (the agent's ``MAX_SCHEDULE_ENTRIES``).
MAX_SCHEDULE_ENTRIES = 50

#: The smallest gap between two firings the agent runs (``_MIN_INTERVAL_MINUTES``).
MIN_INTERVAL_MINUTES = 5

_RANGES = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 6))
_FIELDS = ("minute", "hour", "day of month", "month", "weekday")


def _parse_field(field: str, lo: int, hi: int) -> set[int]:
    """One cron field, parsed as the agent's ``CronExpression._parse_field``."""
    values: set[int] = set()
    for raw in field.split(","):
        part = raw.strip()
        step = 1
        if "/" in part:
            part, step_str = part.split("/", 1)
            try:
                step = int(step_str)
            except ValueError:
                raise ValueError(f"invalid step '{step_str}'") from None
            if step < 1:
                raise ValueError(f"step must be 1 or more, got {step}")
        if part == "*":
            values.update(range(lo, hi + 1, step))
        elif "-" in part:
            start_str, end_str = part.split("-", 1)
            try:
                start, end = int(start_str), int(end_str)
            except ValueError:
                raise ValueError(f"invalid range '{start_str}-{end_str}'") from None
            if start < lo or end > hi or start > end:
                raise ValueError(f"range {start}-{end} is outside {lo}-{hi}")
            values.update(range(start, end + 1, step))
        else:
            try:
                value = int(part)
            except ValueError:
                raise ValueError(f"invalid value '{part}'") from None
            if value < lo or value > hi:
                raise ValueError(f"value {value} is outside {lo}-{hi}")
            values.add(value)
    return values


def _min_gap_minutes(minutes: set[int]) -> int:
    """The agent's ``min_gap_minutes``: the smallest gap of the minute field, across
    the hour boundary too."""
    ordered = sorted(minutes)
    if len(ordered) < 2:
        return 60
    gaps = [b - a for a, b in zip(ordered, ordered[1:], strict=False)]
    gaps.append(60 - ordered[-1] + ordered[0])
    return min(gaps)


def _fires_on_some_day(parts: list[str], fields: list[set[int]]) -> bool:
    """Whether the day fields ever match within four years (a leap day included), with
    the agent's rule: both day fields restricted means either one matching."""
    dom_restricted = parts[2].strip() not in ("*", "?")
    dow_restricted = parts[4].strip() not in ("*", "?")
    day = date(2028, 1, 1)
    for _ in range(4 * 366):
        if day.month in fields[3]:
            dom = day.day in fields[2]
            dow = day.isoweekday() % 7 in fields[4]
            if (dom or dow) if dom_restricted and dow_restricted else (dom and dow):
                return True
        day += timedelta(days=1)
    return False


def cron_problem(expression: str) -> str | None:
    """Why the agent would never run ``expression``, or None when it would."""
    parts = expression.strip().split()
    if len(parts) != 5:
        return f"cron must have 5 fields (minute hour day month weekday), got {len(parts)}"
    fields: list[set[int]] = []
    for name, part, (lo, hi) in zip(_FIELDS, parts, _RANGES, strict=True):
        try:
            fields.append(_parse_field(part, lo, hi))
        except ValueError as exc:
            return f"cron {name} field: {exc}"
    gap = _min_gap_minutes(fields[0])
    if gap < MIN_INTERVAL_MINUTES:
        return (
            f"cron fires {gap} minute(s) apart; an agent runs a schedule at most every "
            f"{MIN_INTERVAL_MINUTES} minutes"
        )
    if not _fires_on_some_day(parts, fields):
        return "cron names no date that exists (such as 31 February)"
    return None


def worst_agent_load(site_wide: int, per_agent: dict[object, int], agent_id: object | None) -> int:
    """How many schedules the most loaded agent of a site would get with one more
    enabled schedule for ``agent_id`` (None: every agent of the site). A site-wide
    schedule goes to every agent, so it counts for each."""
    if agent_id is None:
        return site_wide + 1 + max(per_agent.values(), default=0)
    return site_wide + per_agent.get(agent_id, 0) + 1
