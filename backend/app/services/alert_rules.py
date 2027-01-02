# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Alert Rules Engine Service
==========================================

Evaluates alert rules against events/metrics and manages alert lifecycle.

Strategy:
  1. For each active rule, evaluate conditions against recent data
  2. Generate fingerprints for deduplication
  3. Fire new alerts or increment existing ones
  4. Dispatch notifications via notification service
  5. Auto-resolve alerts when conditions clear
"""

import asyncio
import contextlib
import hashlib
import json
import logging
import math
import sys
import time
import uuid
from collections.abc import Awaitable, Callable, Iterator, Sequence, Set
from datetime import UTC, datetime, timedelta
from decimal import ROUND_CEILING, ROUND_FLOOR, Decimal, InvalidOperation, localcontext
from fractions import Fraction
from typing import Any, NamedTuple
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    DateTime,
    Float,
    Integer,
    Numeric,
    Select,
    Text,
    and_,
    any_,
    case,
    cast,
    exists,
    extract,
    false,
    func,
    literal,
    literal_column,
    or_,
    select,
    text,
    true,
    update,
)
from sqlalchemy.dialects.postgresql import ARRAY, BIT, DOUBLE_PRECISION
from sqlalchemy.dialects.postgresql import JSONB as PG_JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.exc import DBAPIError, InvalidRequestError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm.attributes import flag_modified

from app.core.config import settings
from app.core.events import Event, EventCategory, EventPriority, get_event_bus
from app.core.site_access import reachable_site_ids, site_scope_filter
from app.core.task_time_limit import time_limit_in
from app.models.alert_rules import (
    BREACH_AT_KEY,
    BREACH_SERIES_KEY,
    CLEAR_BASIS_KEY,
    CLEAR_SEEN_KEY,
    FIRED_ANNOUNCE_KEY,
    FIRED_ANNOUNCED_KEY,
    FIRED_ATTEMPTS_KEY,
    FIRED_CLAIM_KEY,
    FIRED_SENT_KEY,
    JOINED_ANNOUNCE_KEY,
    JOINED_ANNOUNCED_KEY,
    JOINED_AT_KEY,
    JOINED_ATTEMPTS_KEY,
    JOINED_CLAIM_KEY,
    JOINED_DEVICES_KEY,
    JOINED_SENT_KEY,
    JOINED_TOLD_KEY,
    JUDGED_AT_KEY,
    PATTERN_RUN_ALERTS_KEY,
    RESOLUTION_ANNOUNCE_KEY,
    RESOLUTION_ANNOUNCED_KEY,
    RESOLUTION_ATTEMPTS_KEY,
    RESOLUTION_CLAIM_KEY,
    RESOLUTION_SENT_KEY,
    UNRECORDED_CHANGE_KEY,
    Alert,
    AlertRule,
    AlertRuleStatus,
    AlertRuleType,
    AlertSeverity,
    AlertStatus,
)
from app.models.events import EventRecord
from app.schemas.alert_rules import (
    METRIC_RULE_TYPES,
    PATTERN_WINDOW_MAX_SECONDS,
    browser_exact,
    named_metric,
    named_targets,
    threshold_reads,
)

logger = logging.getLogger("freesdn.enterprise.alert_rules")

# A stored pattern count is read up to this (PostgreSQL's integer): more than any window
# holds, so such a rule never fires, and the count stays one the query can compare.
_PATTERN_COUNT_MAX = 2**31 - 1


class AlertReadError(Exception):
    """A rule's data could not be read: the rule is not marked evaluated, so it runs
    again at the next pass instead of skipping an interval as if nothing breached."""


# A rule with Auto-resolve on and no timeout of its own (the editor's switch is on by
# default and sends none): its alerts resolve once the rule has not seen the condition
# for three of its checks, and never sooner than a quarter of an hour. A timeout of its
# own is never shorter than two checks: an alert still breached is seen again only at
# the next check, and resolving it before then closed a live alert (cooldown could then
# hold back the new one).
AUTO_RESOLVE_CHECKS = 3
AUTO_RESOLVE_MIN_CHECKS = 2
AUTO_RESOLVE_MIN_SECONDS = 900


# The rule types the alert engine checks: only their checks can see a condition clear.
CHECKED_RULE_TYPES = (AlertRuleType.THRESHOLD, AlertRuleType.PATTERN, AlertRuleType.ANOMALY)

# The ``source`` in the details of an alert the metric path fired.
METRIC_SOURCE = "analytics.metric_data"

# How long a delivery holds a resolution's announcement before the sweep may take it:
# this long the first time, twice as long each time after, at most ANNOUNCE_CLAIM_MAX.
ANNOUNCE_CLAIM_SECONDS = 300
ANNOUNCE_CLAIM_MAX_SECONDS = 3600
# How long after the resolution its announcement is still made (the sweep runs every
# ten minutes); then what is left of it is given up and logged.
ANNOUNCE_GIVE_UP_SECONDS = 24 * 3600
# The ``alert.resolved`` event of one resolution has one id, however often it is tried.
RESOLUTION_EVENT_NAMESPACE = uuid.UUID("6c1f4a52-6f8e-4e0b-9d55-0b1f2a7e3c11")
# What the notification of a resolution says that ended nothing (``Alert.still_to_settle``).
_NOT_SETTLED = (
    "It was resolved by an automation, or by someone who may not change the firewall, and that "
    "settles nothing: FreeSDN still counts what it is about and can refuse changes to this "
    "firewall. Once it is dealt with, someone with write access to the firewall has to resolve "
    "it on the Alerts page"
)
# The parts of an announcement, in the order they are made.
ANNOUNCE_PARTS = ("event", "notify")
# A new alert's ``alert.fired`` event has one id, however often it is tried.
FIRED_EVENT_NAMESPACE = uuid.UUID("3b9e2c74-1f0d-4a8e-b6c2-7d5e9a1f4c28")


class _Announcement(NamedTuple):
    """What an alert announces once the change that owes it is committed, and the keys
    its marks use: a resolution (``alert.resolved``, the resolve notification) or a new
    alert (``alert.fired``, its notification; G05-8), or the devices an open alert took in
    since (a notification only; E1028). All are made as :meth:`AlertRuleService._deliver`
    describes."""

    name: str
    announce: str
    announced: str
    attempts: str
    claim: str
    sent: str
    #: What it says, kept with its marks.
    about: tuple[str, ...] = ()

    @property
    def marks(self) -> tuple[str, ...]:
        """The marks it leaves on its alert; all removed once it is made or given up."""
        return (self.announce, self.announced, self.attempts, self.claim, self.sent, *self.about)


RESOLVED = _Announcement(
    "resolution",
    RESOLUTION_ANNOUNCE_KEY,
    RESOLUTION_ANNOUNCED_KEY,
    RESOLUTION_ATTEMPTS_KEY,
    RESOLUTION_CLAIM_KEY,
    RESOLUTION_SENT_KEY,
)
FIRED = _Announcement(
    "firing",
    FIRED_ANNOUNCE_KEY,
    FIRED_ANNOUNCED_KEY,
    FIRED_ATTEMPTS_KEY,
    FIRED_CLAIM_KEY,
    FIRED_SENT_KEY,
)
JOINED = _Announcement(
    "further devices",
    JOINED_ANNOUNCE_KEY,
    JOINED_ANNOUNCED_KEY,
    JOINED_ATTEMPTS_KEY,
    JOINED_CLAIM_KEY,
    JOINED_SENT_KEY,
    (JOINED_DEVICES_KEY, JOINED_AT_KEY, JOINED_TOLD_KEY),
)


def _announced_from(kind: _Announcement) -> Any:
    """SQL: when what ``kind`` announces happened."""
    if kind is JOINED:
        return func.to_timestamp(cast(Alert.extra_metadata[JOINED_AT_KEY].astext, Float))
    return Alert.resolved_at if kind is RESOLVED else Alert.fired_at


def effective_auto_resolve_seconds(rule: Any) -> int | None:
    """How long an alert of ``rule`` goes without a new occurrence before it resolves
    itself; None when the rule's Auto-resolve is off, or when it has no timeout of its
    own and the alert engine does not check it (a system rule of the automation engine
    or a plugin, a custom rule): their alerts are raised and resolved by their own code,
    no check sees the condition again, so an implicit timeout would close an alert whose
    condition is still there (they resolve as before 27.01)."""
    if not getattr(rule, "auto_resolve", False):
        return None
    interval = int(getattr(rule, "check_interval_seconds", None) or 300)
    own = getattr(rule, "auto_resolve_after_seconds", None)
    if own:
        return max(int(own), AUTO_RESOLVE_MIN_CHECKS * interval)
    if getattr(rule, "is_system", False) or getattr(rule, "rule_type", None) not in (
        CHECKED_RULE_TYPES
    ):
        return None
    return max(AUTO_RESOLVE_CHECKS * interval, AUTO_RESOLVE_MIN_SECONDS)


def suppressed_now() -> Any:
    """SQL: the alert is suppressed at this moment (E128). Judged by when the
    suppression ends, not by the flag alone: the pass that lifts an expired one
    (:meth:`AlertRuleService.unsuppress_expired`) runs only every five minutes. Never
    NULL: an alert without an end time is not suppressed."""
    return func.coalesce(and_(Alert.suppressed, Alert.suppressed_until > func.now()), false())


async def lasting_suppression(db: Any, rule_id: Any, fingerprint: str) -> dict[str, Any]:
    """What a new alert takes over from the last one of its rule and fingerprint, when
    that one is still suppressed although it was resolved without an operator: the
    suppression (its columns), else nothing. The condition cleared for a while and came
    back, and the new alert was announced inside the time an operator had silenced it
    for (E128). The operator's own resolution ends it: what comes after is news."""
    last = (
        await db.execute(
            select(
                Alert.suppressed_until,
                Alert.suppression_reason,
                and_(suppressed_now(), Alert.resolved_by.is_(None)).label("lasts"),
            )
            .where(Alert.rule_id == rule_id, Alert.fingerprint == fingerprint)
            .order_by(Alert.fired_at.desc(), Alert.id.desc())
            .limit(1)
        )
    ).first()
    if last is None or last.lasts is not True:
        return {}
    return {
        "suppressed": True,
        "suppressed_until": last.suppressed_until,
        "suppression_reason": last.suppression_reason,
    }


def _part_made(kind: _Announcement, part: str) -> Any:
    """SQL: this part of the alert's ``kind`` announcement is recorded as made."""
    return func.coalesce(
        Alert.extra_metadata[kind.announced].contains(literal([part], PG_JSONB)), false()
    )


def _part_waits(kind: _Announcement, part: str) -> Any:
    """SQL: this part, not made yet, waits for the end of the alert's suppression. A
    resolution's event never does: it notifies nobody, and an incident opened elsewhere
    by ``alert.fired`` stayed open, and automations ran late, by as long as the alert was
    suppressed, up to 30 days (E128)."""
    if kind is RESOLVED and part == "event":
        return false()
    return and_(suppressed_now(), ~_part_made(kind, part))


def _announce_day_from(at: Any) -> Any:
    """SQL: when the time to announce what happened ``at`` begins: once the alert's
    suppression ends, when that is later (GREATEST passes over a NULL). Counted from
    ``at``, an alert suppressed for longer than :data:`ANNOUNCE_GIVE_UP_SECONDS` had its
    announcement given up before it could be made (E128)."""
    return func.greatest(at, Alert.suppressed_until)


def _announce_claimable(kind: _Announcement = RESOLVED) -> Any:
    """An alert whose ``kind`` announcement may be claimed now: pending, its last claim
    lapsed, and resolved (a new alert's: fired) less than
    :data:`ANNOUNCE_GIVE_UP_SECONDS` ago. A suppressed alert's waits until the
    suppression ends, then has its day, but for its resolution's event, which is made at
    once (:func:`_part_waits`; E128). A resolution's waits until the
    alert's ``alert.fired`` event is published, so its ``alert.resolved`` never comes
    first; a firing notification still owed to a recipient holds that recipient's resolve
    notification only (:meth:`AlertRuleService._notify_announced`), never the
    resolution's event or another recipient's notification. The
    order is that of the sends and of their hand-over to the retry queue: a firing
    notification handed to a retry can still reach its recipient after the resolve
    notification (M4; tracked)."""
    if kind is not RESOLVED:
        return and_(
            Alert.extra_metadata.has_key(kind.announce),
            cast(Alert.extra_metadata[kind.announce].astext, Float)
            <= func.extract("epoch", func.now()),
            _announce_day_from(_announced_from(kind))
            > func.now() - timedelta(seconds=ANNOUNCE_GIVE_UP_SECONDS),
            ~suppressed_now(),
            # Over by now: the resolve notification says all there is to say.
            (Alert.status != AlertStatus.RESOLVED) if kind is JOINED else true(),
        )
    return and_(
        Alert.extra_metadata.has_key(RESOLUTION_ANNOUNCE_KEY),
        cast(Alert.extra_metadata[RESOLUTION_ANNOUNCE_KEY].astext, Float)
        <= func.extract("epoch", func.now()),
        _announce_day_from(Alert.resolved_at)
        > func.now() - timedelta(seconds=ANNOUNCE_GIVE_UP_SECONDS),
        or_(~suppressed_now(), ~_part_made(RESOLVED, "event")),
        or_(
            ~Alert.extra_metadata.has_key(FIRED.announce),
            Alert.extra_metadata[FIRED.announced].contains(literal(["event"], PG_JSONB)),
        ),
    )


def _announce_owed(rule: Any) -> dict[str, Any]:
    """The announcement a resolution owes, recorded with it: the event, and the resolve
    notification when ``rule`` asks for one now (one it did not ask for is recorded as
    made: a rule changed to ask afterwards does not send it)."""
    owed: dict[str, Any] = {RESOLUTION_ANNOUNCE_KEY: 0}
    if not _notifies_on_resolve(rule):
        owed[RESOLUTION_ANNOUNCED_KEY] = ["notify"]
    return owed


def _fired_owed(rule: Any) -> dict[str, Any]:
    """The announcement a new alert owes, recorded with it: the event, and its
    notification when ``rule`` has a channel turned on (one without is recorded as made)
    (G05-8)."""
    owed: dict[str, Any] = {FIRED.announce: 0}
    if not _notifies_on_fire(rule):
        owed[FIRED.announced] = ["notify"]
    return owed


def _notifies_on_fire(rule: Any) -> bool:
    """``rule`` sends a notification when it fires (a channel turned on)."""
    from app.services.notification_helpers import channel_enabled

    channels = getattr(rule, "notification_channels", None) if rule is not None else None
    return isinstance(channels, dict) and any(
        channel_enabled(config) for config in channels.values()
    )


def _notifies_on_resolve(rule: Any) -> bool:
    """``rule`` sends a resolve notification (on, with a channel turned on)."""
    from app.services.notification_helpers import channel_enabled

    channels = getattr(rule, "notification_channels", None) if rule is not None else None
    return bool(
        getattr(rule, "notify_on_resolve", False)
        and isinstance(channels, dict)
        and any(channel_enabled(config) for config in channels.values())
    )


def _announce_attempts(kind: _Announcement = RESOLVED) -> Any:
    """How many deliveries claimed an alert's ``kind`` announcement."""
    return func.coalesce(cast(Alert.extra_metadata[kind.attempts].astext, Integer), 0)


# The marks a resolution's announcement leaves on its alert; all removed once it is made
# or given up.
_ANNOUNCE_MARKS = RESOLVED.marks


def _claim_until(earlier_claims: Any) -> Any:
    """The epoch second a claim holds until: :data:`ANNOUNCE_CLAIM_SECONDS` from now,
    twice as long for each earlier claim, at most :data:`ANNOUNCE_CLAIM_MAX_SECONDS`."""
    return func.extract("epoch", func.now()) + func.least(
        literal(ANNOUNCE_CLAIM_SECONDS, Float)
        * func.power(literal(2.0, Float), func.least(earlier_claims, 10)),
        literal(ANNOUNCE_CLAIM_MAX_SECONDS, Float),
    )


def _holds_claim(claim: str, kind: _Announcement = RESOLVED) -> Any:
    """The alert's ``kind`` announcement is still claimed by the delivery that made
    ``claim``."""
    return Alert.extra_metadata[kind.claim].astext == claim


#: The events a check fires from: the first this many of its window, oldest first.
EVENT_FIRE_READ = 500
#: The event clear judgement counts a check's numbers in the database, however many
#: there are (G11-3); the distinct values spelled as text or true/false are read and
#: judged here, up to this many a check (however many events carry them): past it
#: nothing is seen clear.
EVENT_TEXT_VALUES_MAX = 1000
#: A JSON number of at least this magnitude becomes an infinite float (2**1024 - 2**970:
#: halfway past the largest float, ties to even); one of at most this one becomes zero
#: (2**-1075).
_FLOAT_INF_EDGE = Decimal(2**1024 - 2**970)
_FLOAT_ZERO_EDGE = Decimal(f"{5**1075}E-1075")
#: The path that saw an open alert clear (``_clear_seen``): each marks only the alerts
#: it judges (G11-11).
_BY_EVENTS, _BY_SERIES, _BY_WINDOW = "events", "series", "window"

#: The newest samples of the series an anomaly check judges are read this many series
#: at a time, every one of them; the samples themselves are summed in the database,
#: however many (G11-3).
ANOMALY_SERIES_PAGE = 1000

#: A series (a device's metric with its labels) is judged against its own samples of
#: the window once it has this many there; one with fewer, against the samples of
#: every series the rule reads (project decision 2026-12-19, B13).
ANOMALY_OWN_BASELINE_MIN = 30

#: Samples the default window holds beyond those: a reading missed now and then does not
#: put a device back on the baseline of all.
ANOMALY_BASELINE_SPARE = 6

#: The most readings in a row that are judged together, against the window without any of
#: them. Two have to be off; at its third and later readings a lasting change has some of
#: its own in the baseline, and past a certain threshold it could never be reported again
#: after a check that was missed or an alert that was held back. Eight are over an hour.
ANOMALY_RUN_MAX = 8

#: Two readings in a row are enough when both are this many times the rule's deviation off;
#: closer to it, a third has to be off too. Readings follow each other (correlated by 0.2 to
#: 0.6 on a real server), so where one is just past three deviations the next often is as
#: well: simulated at 0.5, a hundred healthy devices raised 11 alerts a day, and 2 like this.
#: A clear jump still is an alert at its second reading (E1039).
ANOMALY_PAIR_FACTOR = 1.25

#: The fewest other samples an anomaly is measured by. Two are close to each other by
#: chance: with two, one in ten judgements of an ordinary device was an anomaly at the
#: usual three deviations, with five one in a hundred.
ANOMALY_OTHERS_MIN = 5

#: How often the scheduler looks for a controller due for a sync (``discover-all-devices``
#: in core/celery_app.py), and how often readings are recorded.
SYNC_LOOK_SECONDS = 300

#: The widest window a rule without one of its own gets: how long readings are kept
#: unless a metric's definition says otherwise (``retention_hours``, 7 days).
ANOMALY_DEFAULT_WINDOW_MAX_SECONDS = 7 * 86_400

#: The metrics counted in whole units (percent, degrees, clients), and the spread their
#: baseline has at least. A memory reading that went from 40 to 41 % after hours at 40
#: was seven standard deviations away, and an alert.
ANOMALY_LEAST_SPREAD = 1
_WHOLE_UNIT_METRICS = frozenset(
    {"device.cpu_usage", "device.memory_usage", "device.temperature", "device.clients"}
)

#: The most devices an anomaly alert's details name.
ANOMALY_DEVICES_NAMED = 20

#: What the message of an alert calls the metrics that FreeSDN records itself, and their
#: units. Mails and chats said "device.cpu_usage is 93" (E1796). A metric of another name
#: was sent in by somebody, who knows it by that name.
_METRIC_WORDS = {
    "device.cpu_usage": ("CPU usage", "%"),
    "device.memory_usage": ("Memory usage", "%"),
    "device.temperature": ("Temperature", " °C"),
    "device.clients": ("Number of clients", ""),
    "device.uptime": ("Uptime", " seconds"),
}


def _reading_in_words(metric: str, value: float) -> str:
    """For example "CPU usage is 93%", or "The device is offline"."""
    if metric == "device.status" and value in (0, 1):
        return "The device is online" if value else "The device is offline"
    name, unit = _METRIC_WORDS.get(metric, (metric, ""))
    # A whole number in full: an uptime was "1.23457e+06".
    whole = abs(value) < 1e15 and float(value).is_integer()
    return f"{name} is {int(value) if whole else format(value, 'g')}{unit}"


def _breach_in_words(metric: str, value: float, operator: str, threshold: Any) -> str:
    """The reading, and the limit of the rule: "CPU usage is 93% (threshold: > 90%)"."""
    said = _reading_in_words(metric, value)
    if said.startswith("The device is "):
        return said
    unit = _METRIC_WORDS.get(metric, ("", ""))[1]
    return f"{said} (threshold: {operator} {threshold}{unit})"


#: How old a series' newest sample may be, past the rule's check interval, to raise an
#: anomaly alert: a reading is recorded up to 15 minutes after it was measured
#: (``_FRESH_FOR`` in tasks/analytics.py). An older one belongs to a series that stopped
#: reporting, still in the baseline window (days, for a wide one): no news.
ANOMALY_READING_MAX_AGE_SECONDS = 900

#: A reading is no anomaly when the device read as far off at this time of day (give or
#: take ``ANOMALY_SAME_TIME_SECONDS``) on so many of the last ``ANOMALY_DAYS_BACK`` days:
#: after a flat night the first clients of each morning raised an alert (E1027). Three of
#: seven, so a Monday is measured by the working days before the weekend.
ANOMALY_USUAL_DAYS = 3
ANOMALY_DAYS_BACK = 7
ANOMALY_SAME_TIME_SECONDS = 3600
#: Never usual: a device that goes offline or restarts every night still is news.
ANOMALY_NEVER_USUAL = frozenset({"device.status", "device.uptime"})

#: The most series a threshold check reads whatever their value; past it, the breaching
#: ones are read on their own.
LATEST_SERIES_READ = 1000

#: A recorded breach series the check does not read (no sample in its window) and not
#: seen breaching for this long no longer has to read clear for its alert to resolve:
#: one that stopped reporting (a device or an interface removed or renamed) held its
#: alert open for good (row 51).
BREACH_SERIES_STALE_SECONDS = 24 * 3600
#: The most breach series an alert records, the most recently breached kept: the record
#: grew with every series that ever breached (row 51).
BREACH_SERIES_KEPT = 1000


#: Earlier than any sample: a series no check that fired the alert read has every sample
#: of its own new.
_BEFORE_ANY_SAMPLE = datetime(1970, 1, 1, tzinfo=UTC)


def _series_times(recorded: Any) -> dict[str, float]:
    """The per-series breach times an alert records (``BREACH_AT_KEY``): finite epoch
    seconds by series; anything else is ignored."""
    if not isinstance(recorded, dict):
        return {}
    return {
        str(series): float(stamp)
        for series, stamp in recorded.items()
        if isinstance(stamp, int | float) and math.isfinite(stamp)
    }


def _series_list(series: Any) -> list[str]:
    """The series an alert is born with: one, or several (an anomaly's)."""
    if isinstance(series, list | tuple | set | frozenset):
        return sorted(str(s) for s in series)
    return [str(series)]


def _breached_at(
    series: str, times: dict[str, float], last_occurrence: datetime | None
) -> float | None:
    """When ``series`` was last seen breaching (epoch seconds): its recorded time, else
    (recorded before the times were, or by a check that did not record them) the
    alert's last occurrence; None when neither is known."""
    if series in times:
        return times[series]
    return last_occurrence.timestamp() if last_occurrence is not None else None


def _stale_series(
    series: set[str], times: dict[str, float], last_occurrence: datetime | None, now: datetime
) -> set[str]:
    """Of ``series``, those not seen breaching for :data:`BREACH_SERIES_STALE_SECONDS`
    (one whose time is not known is never stale)."""
    cutoff = now.timestamp() - BREACH_SERIES_STALE_SECONDS
    return {
        name
        for name in series
        if (at := _breached_at(name, times, last_occurrence)) is not None and at <= cutoff
    }


def _judge_reading(raw: Any, operator: str, threshold: Any) -> tuple[float, bool | None] | None:
    """A payload value as the event paths judge it: None when it is no reading (absent,
    or no number in any spelling), else its float and whether it breaches (None: not a
    finite number, one past the float range included: an integer too large for a float
    raised OverflowError and failed the whole check)."""
    if raw is None:
        return None
    try:
        value = float(raw)
    except OverflowError:
        return math.inf, None
    except (TypeError, ValueError):
        return None
    if not math.isfinite(value):
        # Not a reading: it neither fires nor counts as clear
        # ("NaN" compared false and marked the alert clear).
        return value, None
    if AlertRuleService._float_limit(operator, threshold) is None:
        # No comparison (a threshold that is no number, an unknown operator): no
        # evidence either way (G11-3, High 1: it read as clear).
        return value, None
    # The metric path's comparison, exact for a threshold no float holds (G11-3 round
    # 2, High 1: one of 10**30 was rounded to a float in SQL and missed a breach).
    return value, AlertRuleService._compare(value, operator, threshold)


#: The codes of a rule that is the reason itself, whoever wrote it (E1531): its conditions
#: name nothing to check, its comparison is none, everything it names is deleted, or it
#: counts an event that is never recorded.
CONDITIONS_UNREADABLE = "conditions_unreadable"
_COMPARISON_UNREADABLE_CODE = "comparison_unreadable"
_TARGETS_GONE_CODE = "targets_gone"
_NEVER_RECORDED_CODE = "event_never_recorded"
_PATTERN_UNREADABLE_CODE = "pattern_unreadable"
PATTERN_UNREADABLE = (
    "its number of events or its time window cannot be read, so it raises no alert. Enter "
    "a whole number and a window of a second or more, and save the rule"
)
TARGETS_GONE = (
    "every site, device or group it names is deleted, so it raises no alert. Choose "
    "another one and save the rule, or delete it"
)
COMPARISON_UNREADABLE = (
    "its comparison cannot be read, so it raises no alert. Choose >, >=, <, <=, == or != and "
    "a number, and save the rule"
)


def recorded_event_types() -> tuple[str, ...]:
    """The event types the event history keeps, the only ones a pattern rule can count
    (E548). Every other event goes to the bus and is gone: a device's status change is
    stored by ``core/events.publish_device_event``, a camera's alert by ``tasks/cameras``
    before it is published, and nothing else is."""
    from app.modules.cameras.event_types import PUSH_ALERT_TYPES

    return ("device.status.changed", *sorted(f"camera.alert.{k}" for k in PUSH_ALERT_TYPES))


def _names_event(event_type: Any, name: str) -> bool:
    """Whether a rule's ``event_type`` matches ``name`` as the ``LIKE`` pattern the worker
    makes of it does (:func:`_event_key` describes it). One pass over the pattern."""
    if not isinstance(event_type, str):
        return False
    at = {0}  # how much of the name the pattern read so far may have matched
    chars = iter(event_type.replace("_", r"\_").replace("*", "%"))
    for char in chars:
        if char == "%":
            at = set(range(min(at), len(name) + 1))
            continue
        any_one = char == "_"
        if char == "\\":
            char = next(chars, "")
        at = {i + 1 for i in at if i < len(name) and (any_one or name[i] == char)}
        if not at:
            return False
    return len(name) in at


def never_counted(conditions: Any) -> str | None:
    """Why a pattern rule with ``conditions`` can never fire: no event it counts is ever
    recorded (E548). None when one may be."""
    named = conditions.get("event_type") if isinstance(conditions, dict) else None
    recorded = recorded_event_types()
    if any(_names_event(named, name) for name in recorded):
        return None
    what = f'no event of the type "{named}" is recorded' if named else "it names no event type"
    return f"{what}, so it can never fire; a pattern rule can count {', '.join(recorded)}"


class PausedRule(NamedTuple):
    """Why the worker leaves a rule alone (G05-4): ``code`` for the UI to translate,
    ``site_name`` the site or sites the author can no longer change (a read grant sees
    a site and changes nothing there; ``author_lacks_site`` only), ``text`` the same
    in English: ``why``, where the reason has a text of its own."""

    code: str
    site_name: str | None
    why: str | None = None

    @property
    def text(self) -> str:
        if self.why is not None:
            return self.why
        if self.code == "author_cannot_edit":
            return "its author can no longer edit alert rules"
        if self.code == "author_lacks_all_sites":
            return "its author can no longer edit rules for every site"
        if self.code == CONDITIONS_UNREADABLE:
            return (
                "its conditions cannot be read, so it raises no alert: a threshold or "
                "anomaly rule needs a metric. Enter one and save the rule"
            )
        return f"its author can no longer edit rules for site {self.site_name}"


async def paused_reasons(db: AsyncSession, rules: Any) -> dict[Any, PausedRule]:
    """Why the worker leaves each of ``rules`` alone, by id (G05-4): see
    :meth:`AlertRuleService.paused_reasons`."""
    return await AlertRuleService(db).paused_reasons(rules)


class _SiteReach:
    """Which rules a list, the stats or a manual run reach, for a site filter and for
    the caller's grants, decided in Python on the very rows the request reads (the
    rule's scope and its sites, read by ``named_targets``, the worker's own reader), so
    no check takes an entry another does not,
    and no decision is made on rows read apart from the ones it is applied to: a
    list of rule ids read first went stale when an edit retargeted a rule meanwhile,
    and bound one parameter per rule, past the driver's limit (b5).

    With ``site_id``: organization rules and the site rules naming it, however spelled
    (an older rule kept ``"ABC..."``). For a site-limited caller: only site rules
    naming at least one site, every one of them one it may reach at the request's level
    (a list or the stats: any grant; a manual run, which fires alerts and notifies:
    write grants). A rule over sites A and B was listed, counted and run for a caller
    granted A alone, while reading or editing it needs both (S10).
    Organization and device rules have no site to check: hidden, as before.
    Nothing for an unrestricted caller without a site filter, or a background pass."""

    def __init__(self, site_id: UUID | None, current_user: Any | None) -> None:
        self.site_id = site_id
        self.granted = reachable_site_ids(current_user) if current_user is not None else None

    @property
    def filters(self) -> bool:
        """Whether any rule may be left out."""
        return self.site_id is not None or self.granted is not None

    def sql(self) -> list[Any]:
        """Conditions that only narrow the rows read (a fixed number of parameters,
        however many rules); ``keeps`` decides on each row read."""
        if self.granted is not None:
            return [AlertRule.id.is_(None)] if not self.granted else [AlertRule.scope == "site"]
        if self.site_id is not None:
            return [AlertRule.scope.in_(("organization", "site"))]
        return []

    def keeps(self, scope: Any, scope_ids: Any) -> bool:
        """Whether a rule with this scope and these ``scope_ids`` is reached."""
        sites = set(named_targets(scope_ids)) if scope == "site" else set()
        if self.site_id is not None and scope != "organization" and self.site_id not in sites:
            return False
        if self.granted is not None:
            return scope == "site" and bool(sites) and sites <= self.granted
        return True


class _Baseline:
    """An anomaly window's samples as exact sums (each sample the binary value it is
    stored as: G11-13), so one sample is judged against all the others without reading
    them (G11-3: the read stopped at 5,000 samples, and an alert past them never
    recovered).
    """

    def __init__(self, count: int, total: Any, squares: Any, least: int = 0) -> None:
        self.count = count
        self.total = Fraction(total or 0)
        self.squares = Fraction(squares or 0)
        #: The smallest standard deviation a sample is judged with.
        self.least = least

    @classmethod
    def from_parts(cls, parts: Any, least: int = 0) -> "_Baseline":
        """The window from the sums the database makes of its samples' binary parts
        (:func:`_float_parts`): per exponent field, how many samples, the sum of their
        signed significands and the sum of their squares. Each sum is an integer, and
        scaled here by its power of two it is exact."""
        count, total, squares = 0, Fraction(0), Fraction(0)
        for field, samples, significands, squared in parts:
            field = int(field)
            scale = Fraction(2) ** (_SUBNORMAL_EXPONENT if field == 0 else field - _EXPONENT_BIAS)
            count += int(samples)
            total += Fraction(significands or 0) * scale
            squares += Fraction(squared or 0) * scale * scale
        return cls(count, total, squares, least)

    def without(self, *run: Fraction) -> tuple[Fraction, Fraction]:
        """The mean and sample variance of the samples other than ``run`` (two or more)."""
        others = self.count - len(run)
        rest = self.total - sum(run)
        mean = rest / others
        squares = self.squares - sum(value * value for value in run)
        return mean, (squares - rest * mean) / (others - 1)

    def judged(self, *run: Fraction) -> tuple[Fraction, Fraction]:
        """:meth:`without`, the variance at least that of the smallest spread."""
        mean, variance = self.without(*run)
        return mean, max(variance, Fraction(self.least**2))

    def normal(self, value: Fraction, threshold: float, run: Sequence[Fraction] = ()) -> bool:
        """Whether ``value``, one of the samples, is within ``threshold`` standard
        deviations of the others, measured exactly (a zero spread needs it equal to
        their mean; fewer than two others is no baseline). ``run``: the samples judged
        together, ``value`` one of them; the others are those outside it."""
        run = run or (value,)
        if self.count - len(run) < 2:
            return False
        mean, variance = self.judged(*run)
        if variance == 0:
            return value == mean
        if math.isinf(threshold):
            return True
        deviation = value - mean
        return deviation * deviation <= Fraction(threshold) ** 2 * variance


class _Judgement(NamedTuple):
    """What a series' newest samples are (:meth:`_SeriesBaselines.judge`), and what an
    anomaly was measured by: the mean and variance of ``others`` samples."""

    #: None: neither can be said. It raises no alert and is no recovery.
    anomalous: bool | None
    mean: Fraction = Fraction(0)
    variance: Fraction = Fraction(0)
    others: int = 0


class _SeriesBaselines:
    """The baseline each series of an anomaly window is judged against: its own
    samples once it has :data:`ANOMALY_OWN_BASELINE_MIN` of them, else the samples of
    every series the rule reads (project decision 2026-12-19, B13). One baseline for
    all let a noisy device widen it and hide a quiet device's spike."""

    def __init__(self, shared: _Baseline, own: dict[str, _Baseline]) -> None:
        self.shared = shared
        self.own = own

    @classmethod
    def from_parts(cls, rows: Any, least: int = 0) -> "_SeriesBaselines":
        """From the window's sums per series and exponent field: (series, field,
        samples, sum of significands, sum of squares), as :meth:`_Baseline.from_parts`
        reads them without the series. ``least``: the smallest spread of each."""
        rows = list(rows)
        by_series: dict[str, list[Any]] = {}
        for series, *part in rows:
            by_series.setdefault(str(series), []).append(part)
        own = {s: _Baseline.from_parts(parts, least) for s, parts in by_series.items()}
        shared = _Baseline(
            sum(b.count for b in own.values()),
            sum((b.total for b in own.values()), Fraction(0)),
            sum((b.squares for b in own.values()), Fraction(0)),
            least,
        )
        return cls(shared, own)

    def of(self, series: str) -> _Baseline:
        own = self.own.get(series)
        return own if own is not None and own.count >= ANOMALY_OWN_BASELINE_MIN else self.shared

    def kind(self, series: str) -> str:
        return "device" if self.of(series) is not self.shared else "shared"

    def judge(self, series: str, recent: Sequence[Fraction], threshold: float) -> _Judgement:
        """``series`` by its newest samples (``recent``, newest first), for firing and for
        recovery alike. Two in a row have to be anomalous: of a hundred healthy devices,
        one has a single sample three deviations off in every third round. Two that are
        not far off need a third (:data:`ANOMALY_PAIR_FACTOR`). An anomaly is measured by
        :data:`ANOMALY_OTHERS_MIN` samples at least."""
        baseline = self.of(series)
        if baseline.count < 3:
            return _Judgement(None)
        if baseline is self.shared and len(self.own) > 1:
            found = self._among_others(recent, threshold)
        else:
            found = self._among_its_own(baseline, recent, threshold)
        few = found.anomalous and found.others < ANOMALY_OTHERS_MIN
        return _Judgement(None) if few else found

    def left_its_level_lately(self, series: str, recent: Sequence[Fraction]) -> bool:
        """Whether ``series`` still has a reading near the level it had, among its newest
        (``recent``): without one its change has lasted, and it has a level of its own."""
        baseline = self.of(series)
        if baseline.count < 3:
            return False
        mean, _variance = baseline.judged(recent[0])
        return self._nearer(mean, recent) > 0

    @staticmethod
    def _nearer(mean: Fraction, recent: Sequence[Fraction]) -> int:
        """How many of the samples before the newest two are less than half as far from
        ``mean`` as the newest: near the level before it."""
        return sum(2 * abs(value - mean) < abs(recent[0] - mean) for value in recent[2:])

    @staticmethod
    def _among_its_own(
        baseline: _Baseline, recent: Sequence[Fraction], threshold: float
    ) -> _Judgement:
        """Samples of one series: those off in a row are judged against the window without
        any of them. With one in the baseline of the other, the deviation cannot pass
        about the root of the number of samples however far the device jumped: a
        threshold of 6 never fired over 36 samples, nor did 3 over 8. A run is at most a
        quarter of the samples, or three: what is left of a small window is no measure of
        more. Of three samples, two taken out leave one, no baseline: each is judged against
        the two others."""
        longest = max(3, min(ANOMALY_RUN_MAX, baseline.count // 4))
        for length in range(2, min(longest, len(recent)) + 1):
            run, others = recent[:length], baseline.count - length
            apart = run if others >= 2 else ()
            past = threshold * ANOMALY_PAIR_FACTOR if length == 2 else threshold
            if any(baseline.normal(value, past, apart) for value in run):
                continue
            if others < 2:
                return _Judgement(None)
            return _Judgement(True, *baseline.judged(*run), others)
        return _Judgement(False)

    def _among_others(self, recent: Sequence[Fraction], threshold: float) -> _Judgement:
        """A series with too few samples of its own, among those of every series. Its own
        stay in the baseline, but for the one judged: at a small site they are all there
        is to say that a device's level is ordinary. So with few devices no jump reaches
        a large threshold (6, among four) before the device has a baseline of its own.

        And it has to have changed: of its samples before those two (of its newest
        :data:`ANOMALY_RUN_MAX`), half or more were less than half as far from the mean. A
        device that has read so since its first sample has a level of its own, or was
        always offline; it was an anomaly for as long as it had no baseline. A window of
        one or two samples a device shows no change, and raises nothing."""
        if any(self.shared.normal(value, threshold) for value in recent[:2]):
            return _Judgement(False)
        mean, variance = self.shared.judged(recent[0])
        earlier = len(recent[2:])
        if not earlier or 2 * self._nearer(mean, recent) < earlier:
            return _Judgement(None)
        return _Judgement(True, mean, variance, self.shared.count - 1)


#: A double as IEEE 754 binary64 stores it: a sign bit, an 11-bit exponent field
#: and 52 fraction bits. A field of 0 is a subnormal (``fraction * 2 ** -1074``);
#: any other is ``(2 ** 52 + fraction) * 2 ** (field - 1075)``.
_SUBNORMAL_EXPONENT = -1074
_EXPONENT_BIAS = 1075


def _float_parts(column: Any) -> tuple[Any, Any, Any]:
    """``column``, a double, split as it is stored: its exponent field, its integer
    significand and that significand signed, so ``signed * 2 ** exponent`` is its
    value exactly. The window was summed as numeric through each float's shortest
    text, which near 10**18 is up to 64 away from the float itself (the floats there
    are 128 apart), and a deviation of 3.18 read as 2.89 (G11-13). Summed per exponent
    field, each sum is an integer: exact in the database and in Python."""
    bits = cast(
        cast(
            literal_column("'x'", Text).concat(
                func.encode(func.float8send(column), literal_column("'hex'"))
            ),
            BIT(64),
        ),
        BigInteger,
    )
    field = bits.op(">>", return_type=BigInteger)(literal_column("52")).op(
        "&", return_type=BigInteger
    )(literal_column("2047"))
    fraction = bits.op("&", return_type=BigInteger)(literal_column("4503599627370495"))
    whole = case(
        (field == literal_column("0"), fraction),
        else_=fraction + literal_column("4503599627370496"),
    )
    signed = case((bits < literal_column("0"), -whole), else_=whole)
    return field, whole, signed


def evidence_basis(rule: Any) -> str:
    """What a check of ``rule`` judges by: its type, conditions, scope, device types,
    check interval and held duration (the windows a check reads: a pattern's window
    defaults to its interval), and when it was last turned on. A clear mark records it;
    one made under anything else (an edit saved since, a check that read the rule
    before the edit) is no evidence (an interval edit kept the
    mark)."""
    rule_type = getattr(rule, "rule_type", None)
    enabled_at = getattr(rule, "enabled_at", None)
    basis = [
        getattr(rule_type, "value", None) or str(rule_type),
        getattr(rule, "conditions", None) or {},
        str(getattr(rule, "scope", None) or ""),
        [str(i) for i in getattr(rule, "scope_ids", None) or []],
        sorted(str(t) for t in getattr(rule, "device_types", None) or []),
        enabled_at.isoformat() if enabled_at is not None else None,
        int(getattr(rule, "check_interval_seconds", None) or 300),
        int(getattr(rule, "for_duration_seconds", None) or 0),
    ]
    return hashlib.sha256(json.dumps(basis, sort_keys=True, default=str).encode()).hexdigest()[:32]


def _target_ids(rule: Any) -> list[UUID]:
    """The targets a rule's ``scope_ids`` name, as the worker reads them: each a UUID,
    however it is spelled (an older rule kept ``"ABC..."``, PATCH stores ``"abc..."``),
    read by ``named_targets``; one that is no UUID names nothing."""
    return named_targets(getattr(rule, "scope_ids", None))


#: The longest event type stored (``events.event_records.event_type``, 255 characters).
_EVENT_TYPE_MAX = 255

#: The key of a pattern no stored event type can match (one longer than any).
_MATCHES_NOTHING = ("matches nothing",)


def _event_key(event_type: Any) -> Any:
    r"""A pattern's event type as the events it counts tell it. The worker matches the
    ``LIKE`` pattern ``_pattern_events`` makes of it (``_`` escaped, ``*`` as ``%``), and
    PostgreSQL reads that pattern token by token: a backslash takes the next character
    as itself, and a run of wildcards matches what its single-character wildcards and
    any ``%`` in it say, however it is written. So ``camera.alert.*``,
    ``camera.alert.%`` and ``camera.alert.**`` name the same events; compared by their
    text, an edit from one to another restarted the count and lost a burst awaiting its
    check. Written back with ``*`` for a run's ``%``
    (a pattern written as the editor suggests is its own key), ``\_`` for a
    single-character wildcard and a backslash before a literal ``\``, ``*`` or ``%``; a
    pattern that ends with its escape (which PostgreSQL refuses) keeps that backslash
    alone at its end.

    A stored event type is at most :data:`_EVENT_TYPE_MAX` characters: a pattern whose
    literals and single-character wildcards fill that length matches with every ``%``
    empty, and is keyed so (255 literals and the same with ``*`` after them name the
    same events); one past it matches nothing
    (:data:`_MATCHES_NOTHING`)."""
    if not isinstance(event_type, str):
        return event_type
    like = event_type.replace("_", "\\_").replace("*", "%")
    # A wildcard run is (single-character wildcards, whether it holds a ``%``); a
    # literal is its text as keyed.
    tokens: list[tuple[int, bool] | str] = []
    ones, many = 0, False
    i = 0
    while i < len(like):
        char = like[i]
        i += 1
        if char == "%":
            many = True
            continue
        if char == "_":
            ones += 1
            continue
        tokens.append((ones, many))
        ones, many = 0, False
        if char == "\\":
            if i == len(like):
                tokens.append("\\")
                break
            char = like[i]
            i += 1
        tokens.append("\\" + char if char in "\\*%" else char)
    tokens.append((ones, many))
    shortest = sum(1 if isinstance(token, str) else token[0] for token in tokens)
    if shortest > _EVENT_TYPE_MAX:
        return _MATCHES_NOTHING
    full = shortest == _EVENT_TYPE_MAX
    return "".join(
        token
        if isinstance(token, str)
        else "\\_" * token[0] + ("*" if token[1] and not full else "")
        for token in tokens
    )


def _exactly(value: Any) -> Any:
    """``value`` with every value tagged with its kind, and each number written
    exactly: no two values that differ read alike (``2**100 + 1`` is not ``2**100``, a
    true is not 1, ``1`` is not ``["number", "1"]``). A number
    is its value, written the one way: ``1.0`` is ``1`` (a browser sends an untouched
    ``1.0`` back as ``1``, and the count restarted)."""
    if value is None:
        return None
    if isinstance(value, str):
        return ["str", value]
    if isinstance(value, bool):
        return ["bool", value]
    if isinstance(value, int):
        return ["number", str(value)]
    if isinstance(value, float):
        if math.isfinite(value) and value.is_integer():
            return ["number", str(int(value))]
        return ["number", repr(value)]
    if isinstance(value, dict):
        return ["dict", {str(key): _exactly(item) for key, item in value.items()}]
    if isinstance(value, (list, tuple)):
        return ["list", [_exactly(item) for item in value]]
    return ["other", str(value)]


def _qualifying(limit: tuple[str, float] | bool | None) -> Any:
    """The float readings a comparison from :meth:`AlertRuleService._float_limit` holds
    for, each such set written one way: ``> x`` as ``>=`` the float after ``x``, ``< x``
    as ``<=`` the float before it, ``-0.0`` as ``0.0``, a NaN limit as the answer every
    reading gets. ``> 9007199254740992`` and ``> 9007199254740993`` hold for the same
    readings, and an edit from one to the other restarted a sustained breach.
    Every reading lies between the largest finite float and its
    negative: a limit at either end holds for every reading, for none, or for that end
    alone, and is written so (``<= 1.7976931348623157e308`` is every reading, as
    ``< Infinity`` is)."""
    if limit is None or isinstance(limit, bool):
        return limit
    operator, value = limit
    if math.isnan(value):
        return operator == "!="
    if math.isinf(value):
        # The worker reads no infinite or NaN reading, so a comparison with an infinite
        # limit holds for every finite reading or for none: ``< Infinity`` and
        # ``<= Infinity`` are one comparison, and an edit from one to the other
        # restarted a sustained breach.
        above = value > 0
        return {
            ">": not above,
            ">=": not above,
            "<": above,
            "<=": above,
            "==": False,
            "!=": True,
        }[operator]
    if operator == ">":
        operator, value = ">=", math.nextafter(value, math.inf)
    elif operator == "<":
        operator, value = "<=", math.nextafter(value, -math.inf)
    top = sys.float_info.max
    if operator == ">=":
        if value > top:
            return False
        if value <= -top:
            return True
        if value == top:
            operator = "=="
        elif math.nextafter(value, -math.inf) == -top:
            operator, value = "!=", -top
    elif operator == "<=":
        if value < -top:
            return False
        if value >= top:
            return True
        if value == -top:
            operator = "=="
        elif math.nextafter(value, math.inf) == top:
            operator, value = "!=", top
    return [operator, value + 0.0]


def read_by_a_browser(stored: Any, opened: Any) -> bool:
    """Whether ``opened`` is how a browser read the integer ``stored``: the float
    nearest it, for an integer a browser reads exactly (:func:`browser_exact`). Two
    others can read as one float, and an edit opened before one became the other was
    taken as current."""
    if not isinstance(stored, int) or isinstance(stored, bool) or not isinstance(opened, float):
        return False
    return browser_exact(stored) and float(stored) == opened


#: The conditions each type's check reads; any other key is compared as stored.
_CONDITIONS_READ: dict[str, frozenset[str]] = {
    AlertRuleType.THRESHOLD: frozenset({"metric", "operator", "value"}),
    AlertRuleType.PATTERN: frozenset({"event_type", "min_count", "time_window_seconds"}),
    AlertRuleType.ANOMALY: frozenset({"metric", "std_dev_threshold", "baseline_window_seconds"}),
}


def _pattern_event_type(rule: Any) -> str | None:
    """A pattern rule's event type as written, or None for a rule of another type or
    one whose event type is no text."""
    if str(getattr(rule, "rule_type", "")) != AlertRuleType.PATTERN:
        return None
    conditions = getattr(rule, "conditions", None)
    typed = conditions.get("event_type", "") if isinstance(conditions, dict) else None
    return typed if isinstance(typed, str) else None


def _counted_by(rule: Any) -> str:
    """What a rule's count depends on, for :meth:`AlertRuleService.update_rule`: its
    type, scope, targets (as a set), device types (as the types they name) and the
    values its check reads, as it reads them, defaults included: a threshold's metric,
    operator and limit (``"90"``, 90 and 90.0 are one limit; 2**100 + 1 is not
    2**100); a pattern's event type, count and window (the check interval for one
    stored without a window); an anomaly's metric, deviation and baseline. A condition
    no check reads, and every condition of a type no check counts, is compared as
    stored. Counted otherwise, an edit that changed nothing the check reads (a window
    written out equal to the interval, ``min_count: 1`` added) restarted the count.
    """
    rule_type = getattr(rule, "rule_type", None)
    kind = getattr(rule_type, "value", None) or str(rule_type)
    conditions = getattr(rule, "conditions", None) or {}
    if not isinstance(conditions, dict):
        conditions = {"": conditions}
    read = _CONDITIONS_READ.get(kind, frozenset())
    counted: list[Any] = []
    if kind == AlertRuleType.THRESHOLD:
        operator = conditions.get("operator", ">")
        value = conditions.get("value", 0)
        held = int(getattr(rule, "for_duration_seconds", 0) or 0) > 0
        counted = [
            _exactly(conditions.get("metric", "")),
            # The readings the comparison holds for, not how it is written.
            (
                _qualifying(AlertRuleService._float_limit(operator, value))
                if isinstance(operator, str)
                else _exactly(operator)
            ),
            # The event fallback compares the stored value itself: text is no number
            # there. A rule that holds a duration has no fallback; its limit as text
            # or as a number is one limit.
            isinstance(value, str) and not held,
        ]
    elif kind == AlertRuleType.PATTERN:
        counted = [
            _exactly(_event_key(conditions.get("event_type", ""))),
            AlertRuleService._pattern_min_count(conditions),
            AlertRuleService._pattern_window_seconds(rule),
        ]
    elif kind == AlertRuleType.ANOMALY:
        counted = [
            _exactly(conditions.get("metric", "")),
            AlertRuleService._anomaly_deviation(conditions),
            AlertRuleService._anomaly_baseline_seconds(rule),
        ]
    types = AlertRuleService._named_device_types(rule)
    # No scope reads as organization-wide, as the worker reads it.
    scope = str(getattr(rule, "scope", None) or "organization")
    basis = [
        kind,
        counted,
        {str(k): _exactly(v) for k, v in conditions.items() if k not in read},
        scope,
        # Only a site, device or group scope reads its targets: ids an organization-wide
        # rule kept from an earlier scope, cleared, restarted it. Each as the
        # worker reads it (``_target_ids``): an older rule's ``"ABC..."`` saved again as
        # PATCH stores it, ``"abc..."``, is the same target.
        sorted({str(i) for i in _target_ids(rule)})
        if scope in ("site", "device", "device_group")
        else None,
        None if types is None else sorted(types),
    ]
    return json.dumps(basis, sort_keys=True, default=repr)


#: How long an edit or delete waits, all its locks together, for a check of the rule
#: to commit.
_RULE_EDIT_WAIT_SECONDS = 10.0

#: How long a check waits for an edit or delete that holds its rule (one holds it for a
#: moment); a rule another pass holds is passed over at once.
_TAKE_WAIT_SECONDS = 5.0


#: How soon a check looks again at a rule whose holder it could not tell.
_LOOK_AGAIN_SECONDS = 0.01

#: A rule's advisory locks: the rule's own (a check or an edit holds it), the mark an
#: edit or delete holds with it, and the mark a check holds with it.
_RULE_LOCK = b"rule"
_EDIT_MARK = b"edit"
_CHECK_MARK = b"check"


def _lock_key(kind: bytes, rule_id: UUID) -> int:
    """The key of ``rule_id``'s advisory lock of ``kind`` (the one-key form): 64 bits of
    a hash of the kind and the whole id. The first four bytes of the id were the key, and
    another rule's (any organization's) could begin with them: its check was taken for
    this rule's and the rule passed over."""
    digest = hashlib.blake2b(
        b"freesdn.alert-rule." + kind + b"." + rule_id.bytes, digest_size=8
    ).digest()
    return int.from_bytes(digest, "big", signed=True)


#: The worker's soft time limit ends the pass, never taken for a failed check or
#: notification (``app.core.task_time_limit``).
_time_limit_in = time_limit_in


def _lock_parts(key: int) -> tuple[int, int]:
    """``key`` as ``pg_locks`` shows a one-key advisory lock: its high and low 32 bits
    (``classid`` and ``objid``)."""
    unsigned = key & 0xFFFFFFFFFFFFFFFF
    return unsigned >> 32, unsigned & 0xFFFFFFFF


@contextlib.asynccontextmanager
async def _one_snapshot(logdb_factory: Any) -> Any:
    """A LogDB session factory whose sessions are one session, in one repeatable-read
    transaction: the reads made through it see the same committed metrics."""
    async with contextlib.AsyncExitStack() as stack:
        try:
            logdb = await stack.enter_async_context(logdb_factory())
            await logdb.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        except Exception as exc:
            # Not "no samples": the rule is not marked evaluated (as each read's own).
            raise AlertReadError(f"metric read failed ({type(exc).__name__})") from exc

        @contextlib.asynccontextmanager
        async def _same() -> Any:
            yield logdb

        yield _same


class RuleBeingChecked(Exception):
    """A check of the rule held it past :data:`_RULE_EDIT_WAIT_SECONDS`: nothing was
    changed."""

    def __init__(self, rule_id: UUID) -> None:
        super().__init__(f"Alert rule {rule_id} is being checked")
        self.rule_id = rule_id


class _RuleHeld(Exception):
    """Another transaction holds the rule's mark or lock (the resolver passes it over)."""


def _with_metadata(values: Any) -> Any:
    """``extra_metadata`` merged with ``values`` in the database (one statement: what
    another session committed meanwhile is kept)."""
    return Alert.extra_metadata.op("||", return_type=PG_JSONB)(values)


#: The longest anomaly baseline read: the longest metric retention any plan keeps
#: (9999 days); older samples are gone, and a longer window overflowed the dates.
_ANOMALY_BASELINE_MAX_SECONDS = 9999 * 86_400


class AlertRuleService:
    """Manages alert rules and evaluates them to fire/resolve alerts."""

    def __init__(self, db: AsyncSession):
        self.db = db
        # Alerts resolved in this session whose event and resolve notification wait
        # for the caller's commit (deliver_resolutions).
        self._resolutions: list[UUID] = []
        # Alerts fired in this session whose event and notification wait for the
        # caller's commit (deliver_fired; G05-8).
        self._fired: list[UUID] = []
        # Open alerts that took in further devices, told likewise (E1028).
        self._joined: list[UUID] = []
        # How many rules the last auto-resolve pass left alone because a check held them.
        self.passed_over = 0
        # The open alerts the running check saw clear (_mark_clear): the path that
        # judged them (_BY_EVENTS, _BY_SERIES, _BY_WINDOW) and their fingerprint.
        self._clear_seen: set[tuple[str, str]] = set()
        # The fingerprints the running check saw breach, fired or not, with the series
        # that breached (_mark_clear): their earlier clear marks say nothing any more.
        self._breach_seen: dict[str, set[str]] = {}
        # The newest breaching sample's time (epoch seconds) per fingerprint and series,
        # where the check knows it (an anomaly's series): each series recovers past its
        # own (gate 11, High 2).
        self._breach_at: dict[str, dict[str, float]] = {}
        # Per fingerprint, the recorded series the running check found to hold an alert
        # open still, read or not: those alerts keep them (_record_breaches), and are not
        # clear when another one of the fingerprint is (_mark_clear).
        self._breach_held: dict[str, set[str]] = {}
        # What the running check saw breach, kept until its savepoint commits: a check
        # (or its writes) that fails has them recorded by the pass once it is undone
        # (_take_unsaved_breaches).
        self._unsaved_breaches: tuple[dict[str, set[str]], dict[str, dict[str, float]]] = (
            {},
            {},
        )
        # The devices each rule's scope names (``_resolve_scope_site_ids``): None for a
        # rule not confined to devices.
        self._scope_devices: dict[Any, list[UUID] | None] = {}
        # The cameras a rule that names the camera or intercom type reads events of
        # (``_typed_cameras``): None for any other rule.
        self._scope_cameras: dict[Any, list[UUID] | None] = {}
        # How far apart the readings of a threshold rule's metric come, by rule
        # (``_reading_gap``); none for a metric the five-minute collector takes itself.
        self._reading_gaps: dict[Any, int] = {}

    # ------------------------------------------------------------------
    # Rule CRUD
    # ------------------------------------------------------------------

    async def list_rules(
        self,
        organization_id: UUID,
        status: str | None = None,
        rule_type: str | None = None,
        site_id: UUID | None = None,
        current_user: Any | None = None,
    ) -> tuple[list[AlertRule], int]:
        conditions: list[Any] = [
            AlertRule.organization_id == organization_id,
            AlertRule.deleted_at.is_(None),
        ]
        if status:
            conditions.append(AlertRule.status == status)
        if rule_type:
            conditions.append(AlertRule.rule_type == rule_type)
        # Rules scoped to this site (via scope_ids) or org-wide; for a site-limited
        # caller only the site rules whose every site it may reach (S10), decided on
        # the rows read here, and the total counts the rules kept.
        reach = _SiteReach(site_id or None, current_user)
        # Each rule's sites as this read finds them: a rule the session already held was
        # judged on its older targets, which the query's own check never saw.
        stmt = (
            select(AlertRule)
            .where(*conditions, *reach.sql())
            .order_by(AlertRule.created_at.desc())
            .execution_options(populate_existing=True)
        )
        result = await self.db.execute(stmt)
        rules = [rule for rule in result.scalars().all() if reach.keeps(rule.scope, rule.scope_ids)]
        return rules, len(rules)

    async def get_rule(
        self, rule_id: UUID, *, for_update: bool = False, fresh: bool = False
    ) -> AlertRule | None:
        """The rule, unless deleted. ``for_update``: read again and held until the
        request commits (an edit compared with what its editor opened is not raced by
        another). ``fresh``: read again, as it is now, not as this session first
        loaded it."""
        stmt = select(AlertRule).where(
            AlertRule.id == rule_id,
            AlertRule.deleted_at.is_(None),
        )
        if for_update:
            # The check's own lock first (and only then the row, the order a check
            # takes them in): an edit or delete committed while a check of the rule
            # ran was judged by that check under what it replaced, an alert fired on
            # the threshold just raised. A check holds the
            # lock until its pass commits; the edit waits for it a while, then answers
            # that the rule is being checked.
            # The row is taken under the same bound, and the wait in force before is
            # put back after (the row lock had none, and the
            # transaction's own wait was replaced with the default).
            # The edit's mark first (``_EDIT_MARK``): a check that finds the rule held
            # waits for an edit, and passes over another check. One deadline
            # for every lock (each had ten seconds).
            before = await self.db.scalar(select(func.current_setting("lock_timeout")))
            deadline = time.monotonic() + _RULE_EDIT_WAIT_SECONDS
            try:
                for kind in (_EDIT_MARK, _RULE_LOCK):
                    await self._before(deadline)
                    await self.db.execute(
                        select(func.pg_advisory_xact_lock(_lock_key(kind, rule_id)))
                    )
                await self._before(deadline)
                held = await self.db.execute(
                    stmt.with_for_update().execution_options(populate_existing=True)
                )
            except DBAPIError as exc:
                state = getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None)
                if state == "55P03":
                    raise RuleBeingChecked(rule_id) from None
                raise
            await self.db.execute(select(func.set_config("lock_timeout", before, True)))
            return held.scalar_one_or_none()
        if fresh:
            # This session's own changes go first: the read replaces what it loaded.
            await self.db.flush()
            stmt = stmt.execution_options(populate_existing=True)
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def _before(self, deadline: float) -> None:
        """The transaction's lock wait set to what is left until ``deadline`` (a
        millisecond at least: none is no bound)."""
        left = max(1, int((deadline - time.monotonic()) * 1000))
        await self.db.execute(select(func.set_config("lock_timeout", f"{left}ms", True)))

    async def _as_stored(self, value: Any) -> Any:
        """``value`` as the database stores a JSON value and reads it back: a float
        written with an exponent comes back a whole number (``1e+30`` is
        1000000000000000000000000000000). An edit is compared, and its count kept or
        restarted, on what it stores."""
        return await self.db.scalar(select(literal(value, type_=PG_JSONB)))

    async def create_rule(
        self,
        organization_id: UUID,
        data: dict[str, Any],
        created_by: UUID | None = None,
    ) -> AlertRule:
        rule = AlertRule(
            organization_id=organization_id,
            created_by=created_by,
            **data,
        )
        self.db.add(rule)
        await self.db.flush()
        await self.db.refresh(rule)
        logger.info("Created alert rule %s: %s", rule.id, rule.name)
        return rule

    async def update_rule(
        self,
        rule_id: UUID,
        data: dict[str, Any],
        updated_by: UUID | None = None,
    ) -> AlertRule | None:
        rule = await self.get_rule(rule_id)
        if not rule:
            return None
        # ``exclude_unset=True`` at the endpoint already removed
        # missing fields from ``data``. The previous ``is not None``
        # guard prevented operators from explicitly clearing nullable
        # columns (e.g. PATCH {"scope_ids": null}).
        turned_on = (
            "status" in data
            and str(data["status"]) == AlertRuleStatus.ACTIVE
            and str(rule.status) != AlertRuleStatus.ACTIVE
        )
        interval_before = int(rule.check_interval_seconds or 300)
        counted_before = _counted_by(rule)
        typed_before = _pattern_event_type(rule)
        for key, value in data.items():
            if hasattr(rule, key):
                if isinstance(value, (dict, list)):
                    # As the database will store it: a float a browser read
                    # for a stored integer is that integer again, wherever it is (the
                    # API stores no integer a browser cannot read exactly:).
                    value = await self._as_stored(value)
                setattr(rule, key, value)
                if isinstance(value, (dict, list)):
                    # Written as given: a JSON value is compared with ``==`` to decide
                    # whether it changed, and a count stored as ``true`` equals 1 (the
                    # correction was not written and the rule stayed skipped).
                    flag_modified(rule, key)
        if "check_interval_seconds" in data:
            # The longest interval in force since the last check is owed: one saved
            # longer and shortened again before the next check caught up only the
            # shorter and lost the burst it was owed.
            rule.owed_interval_seconds = max(
                int(rule.owed_interval_seconds or 0),
                interval_before,
                int(rule.check_interval_seconds or 300),
            )
        if turned_on or _counted_by(rule) != counted_before:
            # A pattern counts nothing from while it was off (``_active_since``), and
            # a rule whose type, conditions, scope, targets, device types or counting
            # window changed counts from the change, as one turned on does: the windows
            # a pattern reported are windows of its window and count, and a burst read
            # again under another one was a burst no check had seen (a window narrowed
            # between two late bursts read the second as reported;
            # a pattern's window taken from its interval, the interval
            # changed:). A sustained breach is timed from the change too. The
            # same targets in another order, or a number written otherwise, are no
            # change.
            rule.enabled_at = datetime.now(UTC)
        typed_after = _pattern_event_type(rule)
        if (
            typed_before is not None
            and typed_after is not None
            and typed_before != typed_after
            and _event_key(typed_before) == _event_key(typed_after)
        ):
            await self._rekey_pattern_alerts(rule, typed_before, typed_after)
        if updated_by:
            rule.updated_by = updated_by
        await self.db.flush()
        await self.db.refresh(rule)
        logger.info("Updated alert rule %s", rule.id)
        return rule

    async def _rekey_pattern_alerts(self, rule: AlertRule, before: str, after: str) -> None:
        """Move a pattern's alerts to the fingerprint of its event type as now written,
        when the edit wrote the same events another way (``_event_key``): its dedupe,
        cooldown and the runs it reported go on under the new spelling, and a burst it
        reported is not reported again. Under the edit's
        rule lock, as every check of the rule.

        Where alerts of the new spelling are already there (written so before the
        upgrade, or before an edit to other events and back), the site's two histories
        meet: the newest alert of either, which the next check reads, is given the runs
        both reported (read from the newest one, it missed a burst the other had
        counted and reported it again). The runs are kept as
        far back as the next check reads (the previous check's time less the lateness
        allowance; pruned from the edit's time, a run the next check could still
        continue was dropped and its burst reported again:). A floor is taken
        from an alert written before 27.01 (its last occurrence) only when neither
        history holds runs: those were kept by every check since 27.01, and a floor
        from before them held back a burst neither spelling reported. A
        history this merge made from two such alerts is marked as theirs
        (``pattern_legacy``) until a check keeps it: taken for one a check kept, a
        second equivalent edit dropped the third spelling's newer floor, and the burst
        it reported was reported again (G05-12).

        The alerts move in a statement per :data:`_REKEY_BATCH` sites (one per site held
        the rule's lock for as many:; one for every site passed the driver's
        32,767 parameters at 10,923 sites:)."""
        sites = (
            (
                await self.db.execute(
                    select(Alert.site_id).where(Alert.rule_id == rule.id).distinct()
                )
            )
            .scalars()
            .all()
        )
        moves: dict[str, str] = {}
        for site_id in sites:
            old = self._generate_fingerprint(rule, {"site_id": site_id, "event_type": before})
            new = self._generate_fingerprint(rule, {"site_id": site_id, "event_type": after})
            if old != new:
                moves[old] = new
        if not moves:
            return
        newest = {
            alert.fingerprint: alert
            for alert in (
                await self.db.execute(
                    select(Alert)
                    .where(
                        Alert.rule_id == rule.id,
                        self._any_of(Alert.fingerprint, [*moves, *moves.values()], Text),
                    )
                    .order_by(Alert.fingerprint, Alert.fired_at.desc(), Alert.id.desc())
                    .distinct(Alert.fingerprint)
                    .execution_options(populate_existing=True)
                )
            ).scalars()
        }
        olds = list(moves)
        for at in range(0, len(olds), self._REKEY_BATCH):
            batch = {old: moves[old] for old in olds[at : at + self._REKEY_BATCH]}
            await self.db.execute(
                update(Alert)
                .where(Alert.rule_id == rule.id, self._any_of(Alert.fingerprint, batch, Text))
                .values(fingerprint=case(batch, value=Alert.fingerprint))
                .execution_options(synchronize_session=False)
            )
        now = datetime.now(UTC)
        keep_after = min(now, rule.last_evaluated_at or now) - timedelta(
            seconds=self._PATTERN_LATE_SECONDS
        )
        window = self._pattern_window_seconds(rule) or 0.0
        with self._bounded_legacy_reads():
            for old, new in moves.items():
                moved, there = newest.get(old), newest.get(new)
                if moved is None or there is None:
                    continue
                await self._merge_histories(rule, [moved, there], keep_after, now, window)

    async def _merge_histories(
        self,
        rule: AlertRule,
        alerts: list[Alert],
        keep_after: datetime,
        now: datetime,
        window: float,
        floor_before: datetime | None = None,
    ) -> None:
        """Give the newest alerts of a site's spellings that meet (:meth:`_rekey_pattern_
        alerts`, :meth:`_gather_spellings`) the runs all of them reported, each history
        read through :meth:`_kept_history` (an alert from before 27.01 has its runs
        counted from the stored events first). An alert written before 27.01 keeps its
        floor only where its events could not be read; the floor is then taken whatever
        the other histories, and the record marked as the old alerts' (``pattern_legacy``)
        until a check counts their runs."""
        read = [
            await self._kept_history(rule, alert, now, keep_after=keep_after) for alert in alerts
        ]
        histories = [history for history, _ in read]
        # Every history's floor: one the checks kept holds a floor only past the runs it
        # keeps, and an old alert's stands only where its events were not read, as for
        # an alert alone. Taken only when no history was kept, the floor of an old alert
        # whose read failed (its budget spent, a stalled LogDB) was dropped beside one
        # whose read succeeded, and the bursts only it reported were reported again
        # (12-18 recheck).
        floors = [floor for floor, _ in histories if floor is not None]
        record = self._runs_record(
            (max(floors) if floors else None, [run for _, runs in histories for run in runs]),
            [],
            keep_after,
            now,
            window,
            legacy=not all(was_kept for _, was_kept in read),
            floor_before=floor_before,
        )
        # Every newest alert carries it: whichever the next check reads (two fired at the
        # same time read either) holds every run reported.
        await self.db.execute(
            update(Alert)
            .where(Alert.id.in_([alert.id for alert in alerts]))
            .values(extra_metadata=_with_metadata(literal(record, PG_JSONB)))
            .execution_options(synchronize_session=False)
        )

    # How many sites' alerts one statement of a re-key moves: a CASE takes two
    # parameters a site, and asyncpg at most 32,767.
    _REKEY_BATCH = 4000

    #: How long the stored events of old alerts are read, all together, while an edit or
    #: a check holds the rule's lock and the alert rows it moved. Past it, the alerts not
    #: read yet keep their floor, as where the events cannot be read: one read per old
    #: alert held the locks across a stalled LogDB, or hundreds of sites (12-18 review).
    _LEGACY_READ_SECONDS = 10.0

    #: When the current edit's or check's reads of old alerts' events end (loop time);
    #: None outside one.
    _legacy_read_deadline: float | None = None

    #: The scope of each rule those reads confine themselves to, resolved once for the
    #: edit or check (:meth:`_legacy_scope_sites`); None outside one.
    _legacy_scopes: dict[Any, list[Any] | None] | None = None

    #: The interval a pattern check leaves owed past its own (:meth:`evaluate_rule` keeps
    #: it): the longest in force, while an alert's history from before 27.01 is not
    #: counted yet; None otherwise.
    _pattern_owed_kept: int | None = None

    @contextlib.contextmanager
    def _bounded_legacy_reads(self) -> Iterator[None]:
        """Bound the reads of old alerts' events inside it to ``_LEGACY_READ_SECONDS``
        together (an outer bound stands)."""
        outer = self._legacy_read_deadline
        outer_scopes = self._legacy_scopes
        if outer is None:
            self._legacy_read_deadline = (
                asyncio.get_running_loop().time() + self._LEGACY_READ_SECONDS
            )
            self._legacy_scopes = {}
        try:
            yield
        finally:
            self._legacy_read_deadline = outer
            self._legacy_scopes = outer_scopes

    async def _legacy_scope_sites(self, rule: AlertRule) -> tuple[bool, list[Any] | None]:
        """The sites the reads of old alerts' events confine themselves to
        (:meth:`_resolve_scope_site_ids`), resolved once for the edit or check, and
        whether they are known: not once the reads' budget is spent before they were
        resolved, and the read is then not made, as one past its budget. Resolved for
        every read, a device or group rule queried its inventory once per site while it
        held the rule's lock, past the budget (F52)."""
        scopes = self._legacy_scopes
        if scopes is not None and rule.id in scopes:
            return True, scopes[rule.id]
        deadline = self._legacy_read_deadline
        if deadline is not None and asyncio.get_running_loop().time() >= deadline:
            return False, None
        sites = await self._resolve_scope_site_ids(rule)
        if scopes is not None:
            scopes[rule.id] = sites
        return True, sites

    @staticmethod
    def _kept_by_checks(alert: Alert) -> bool:
        """Whether an alert's pattern history was kept by the checks since 27.01: it has
        runs (``pattern_runs``) and was not made by a re-key from alerts written before
        (``pattern_legacy``, until their runs are counted from the events)."""
        meta = alert.extra_metadata or {}
        return "pattern_runs" in meta and not meta.get("pattern_legacy")

    async def _kept_history(
        self,
        rule: AlertRule,
        alert: Alert | None,
        now: datetime,
        *,
        keep_after: datetime | None = None,
    ) -> tuple[tuple[datetime | None, list[tuple[datetime, datetime, datetime]]], bool]:
        """What ``alert`` says was reported (:meth:`_reported_runs`), and whether it is a
        history the checks kept (:meth:`_kept_by_checks`).

        An alert raised before 27.01, or a re-key's merge of such alerts, says only how
        far it reported (a floor), not which bursts, and every reading of a floor traded
        one error for another: a burst reported again after equivalent-spelling edits,
        or a late burst held back (G05-14). Its runs are counted once from the stored
        events, with the rule's count and window, up to that floor, and kept on the
        alert as a check keeps them, each with the floor as the time of the check that
        reported it; from then on it is read as a 27.01 alert. What the events no
        longer show (past their retention) no check reads either. Where the events
        cannot be read, the floor stands as before.

        The runs counted are kept as far back as the check reads (``keep_after``, where
        it reads from further back than its previous check's time less the lateness
        allowance: a range owed)."""
        reported = self._reported_runs(alert)
        if alert is None or self._kept_by_checks(alert):
            return reported, True
        floor, runs = reported
        counted = await self._counted_runs(rule, alert.site_id, floor) if floor else []
        if counted is None:
            return reported, False
        # Only runs the alert's checks saw: one stamped within the lateness allowance
        # before its last occurrence may have been committed after that check, so it is
        # taken as reported only when it is the run the alert tells (:meth:`_told_run`).
        # Taken as reported whatever its count, a burst committed late was held back once
        # merged with another spelling's history (12-18 review, High): a second alert,
        # never a lost one.
        window = self._pattern_window_seconds(rule) or 0.0
        seen: list[tuple[datetime, datetime, datetime]] = []
        if floor is not None:
            late = floor - timedelta(seconds=self._PATTERN_LATE_SECONDS)
            # Before 27.01 a pattern counted the events of its check interval up to the
            # check, whatever its window (12-18). The longest interval in force
            # since the last check, too: shortened since, it is less than the old check
            # counted over.
            checked = float(
                max(
                    int(rule.check_interval_seconds or 300),
                    int(getattr(rule, "owed_interval_seconds", None) or 0),
                )
            )
            told, read = await self._told_run(
                rule, alert, floor, [run for run in counted if run[1] > late], checked
            )
            if not read:
                # The run told could not be judged (its read failed, or ran past the
                # budget): the floor stands, as where the runs cannot be counted, and the
                # range is read again. Taken for no run told, the burst the old alert
                # reported was reported again, and its history marked counted.
                return reported, False
            seen = [
                (first, last, floor)
                for first, last, most in counted
                if last <= late or (first, last, most) == told
            ]
        # Kept as far back as the next check reads, from the previous check's time: kept
        # only from now, a daily rule's burst of 30 hours ago was dropped, though the next
        # check catches up two days and read it again (12-18 review, High). And as far
        # back as this check reads: a daily rule's range owed for a day was read again,
        # the burst its old alert told was dropped before it was compared, and it was
        # reported a second time (High).
        keep = min(now, rule.last_evaluated_at or now) - timedelta(
            seconds=self._PATTERN_LATE_SECONDS
        )
        floor_before = keep
        if keep_after is not None:
            keep = min(keep, keep_after)
        record = self._runs_record(
            (None, runs), [], keep, now, window, seen, floor_before=floor_before
        )
        await self.db.execute(
            update(Alert)
            .where(Alert.id == alert.id)
            .values(extra_metadata=_with_metadata(literal(record, PG_JSONB)))
            .execution_options(synchronize_session=False)
        )
        logger.info("Pattern alert %s: its reported runs were counted from its events", alert.id)
        return self._history({**(alert.extra_metadata or {}), **record}, None), True

    async def _told_run(
        self,
        rule: AlertRule,
        alert: Alert,
        floor: datetime,
        allowance: list[tuple[datetime, datetime, int]],
        window: float,
    ) -> tuple[tuple[datetime, datetime, int] | None, bool]:
        """Of the runs within the lateness allowance before an old alert's floor, the one
        its check reported, where the alert tells it; None where it cannot be told, and
        each such run may be reported again, never lost. And whether the events it is
        told by were read: where they were not, nothing is judged (:meth:`_kept_history`
        keeps the floor).

        The run of the count it told (a released alert stores the count of the check that
        fired it) with events in the window that check counted, ``window`` seconds up to
        it; None where there is no such run, or more than one. Of two or more of that
        count, taken for reported alike, the burst it never counted (committed after it)
        was lost (12-18 recheck, High). A lone run of that count wholly before that
        window is never its own: taken for it, a burst committed late was lost where an
        event committed late had grown the run the check counted past the count told
        (12-18, High). The count told is :meth:`_told_of`'s.

        And only where that window holds no more stored events than the check told: more
        were committed after it, and the run of the count told may be theirs. With a
        check interval longer than the pattern's window, the events the check counted
        need not form a run at all, and a burst of that count committed after it was
        taken for the one reported and lost (High). And only a run whose
        windows the events of that interval reach the count in on their own: a run
        ending within it may need events before it, committed late, that the check never
        counted (High)."""
        told = self._told_of(alert, floor)
        if told is None:
            return None, True
        # Over the interval a carried count was told over, exactly: read over a shorter
        # one (the cadence shortened from five minutes to one since it was carried),
        # three events committed late were all that window held, taken for the three
        # told, and their burst was lost (High); read over a longer one (the
        # cadence saved as five minutes and as one again since), an event of no burst
        # before the one told was counted with it, the run told was not taken, and it
        # was reported a second time.
        carried = self._carried_told(alert, floor)
        carried_over = carried[1] if carried is not None else None
        if carried_over is not None:
            window = carried_over
        counted_from = floor - timedelta(seconds=window)
        candidates = [run for run in allowance if run[2] == told and run[1] >= counted_from]
        if len(candidates) != 1:
            return None, True
        (candidate,) = candidates
        # A window of it the events the check counted reach the count in alone: three
        # told over a minute (50, 30 and 10 s before the check) with a 20-second window,
        # two events stamped 66 and 63 s before it and committed late made a run ending
        # 50 s before it, the minute still held three, and the late burst was taken for
        # the one told (High). Counted from the run's first window instead, an
        # event before the minute in a window of the run the three told reach alone
        # rejected the burst reported, and it was reported again. Both from one
        # read, one view of the events: read apart, the minute held three when they were
        # counted, two events committed before its windows were read (58 and 55 s before
        # the check) made one of three ending 50 s before it with the event there, and the
        # late burst was taken for the one told (High).
        read = await self._told_read(rule, alert.site_id, counted_from, floor, candidate)
        if read is None:
            return None, False
        stored, alone = read
        return (candidate if stored <= told and alone else None), True

    async def _told_read(
        self,
        rule: AlertRule,
        site_id: Any,
        start: datetime,
        end: datetime,
        run: tuple[datetime, datetime, int],
    ) -> tuple[int, bool] | None:
        """How many of the rule's events at ``site_id`` are stored from ``start`` to
        ``end`` (both included), and whether those events alone reach its count in a
        window ending within ``run``: one statement, so both of one view of the events
        (:meth:`_told_run`). None when they cannot be read. Read within the budget of the
        reads of old alerts' events."""
        conditions = rule.conditions or {}
        min_count = self._pattern_min_count(conditions)
        window = self._pattern_window_seconds(rule)
        logdb_factory = self._logdb_factory()
        if min_count is None or window is None or logdb_factory is None:
            return None
        at = EventRecord.__table__.c.timestamp
        site = EventRecord.site_id.is_(None) if site_id is None else EventRecord.site_id == site_id
        known, scope_sites = await self._legacy_scope_sites(rule)
        if not known:
            logger.warning(
                "Pattern rule %s: the events an alert from before 27.01 told were not read: "
                "the reads' budget was spent",
                rule.id,
            )
            return None
        events = self._pattern_events(rule, conditions.get("event_type", ""), scope_sites)
        where = [at >= start, at <= end, site, *events]
        runs = self._runs_statement(where, window, min_count, start, inclusive=True).subquery()
        # Its windows are windows of all the events: a run of them that meets ``run`` lies
        # within it.
        first, last = runs.c[1], runs.c[2]
        stmt = select(
            select(func.count()).where(*where).scalar_subquery(),
            select(first).where(first <= run[1], last >= run[0]).exists(),
        )
        try:
            async with asyncio.timeout_at(self._legacy_read_deadline):
                async with logdb_factory() as logdb:
                    stored, alone = (await logdb.execute(stmt)).one()
        except Exception as exc:
            if time_limit_in(exc):
                raise
            logger.warning(
                "Pattern rule %s: the events an alert from before 27.01 told were not read: %s",
                rule.id,
                type(exc).__name__,
            )
            return None
        return int(stored), bool(alone)

    @staticmethod
    def _told_of(alert: Alert, floor: datetime) -> int | None:
        """The count the check that reported up to ``floor`` told, where ``alert`` tells
        it; None where it cannot be told.

        The alert's own count (a released alert stores the count of the check that
        fired it) when ``floor`` is its own last occurrence and it was reported once:
        an alert reported again tells none (its count is its first check's, its floor
        the last one's), nor does a floor not its own (a re-key's merge of several
        alerts). Or the count a record carries with that floor (``pattern_told``): a
        check that could not read an old alert's events and recorded a new burst wrote
        the old floor onto the newer alert, and without its count the old alert's own
        burst was reported again once the events could be read."""
        carried = AlertRuleService._carried_told(alert, floor)
        if carried is not None:
            return carried[0]
        told = (alert.details or {}).get("event_count")
        if (
            type(told) is not int
            or (getattr(alert, "occurrence_count", None) or 1) > 1
            or floor != (alert.last_occurrence_at or alert.fired_at)
        ):
            return None
        return int(told)

    @staticmethod
    def _carried_told(alert: Alert, floor: datetime) -> tuple[int, float | None] | None:
        """The count a record carries with ``floor`` (``pattern_told``: the count, the
        floor and the check interval it was told over, see :meth:`evaluate_pattern_rule`)
        and that interval in seconds; None where the record carries none for ``floor``.
        The interval is None where the record has none (as written before)."""
        carried = (alert.extra_metadata or {}).get("pattern_told")
        if not isinstance(carried, list) or len(carried) not in (2, 3):
            return None
        if type(carried[0]) is not int:
            return None
        try:
            at = datetime.fromisoformat(str(carried[1]))
        except ValueError:
            return None
        if (at if at.tzinfo else at.replace(tzinfo=UTC)) != floor:
            return None
        over = carried[2] if len(carried) == 3 else None
        if (
            isinstance(over, bool)
            or not isinstance(over, (int, float))
            or not math.isfinite(over)
            or over <= 0
        ):
            return int(carried[0]), None
        return int(carried[0]), float(over)

    async def _owed_marks(self, rule: AlertRule) -> dict[Any, datetime]:
        """Where the ranges a check of ``rule`` could not judge begin
        (``pattern_owed_from`` on its alerts, see :meth:`evaluate_pattern_rule`), the
        earliest of each site's alerts by site (an alert's site is its fingerprint's)."""
        stmt = select(Alert.site_id, Alert.extra_metadata["pattern_owed_from"].astext).where(
            Alert.rule_id == rule.id, Alert.extra_metadata.has_key("pattern_owed_from")
        )
        marks: dict[Any, datetime] = {}
        for site_id, raw in (await self.db.execute(stmt)).all():
            at: datetime | None
            try:
                at = datetime.fromisoformat(str(raw)) if raw else None
            except ValueError:
                at = None
            if at is not None:
                at = at if at.tzinfo else at.replace(tzinfo=UTC)
                marks[site_id] = min(marks.get(site_id, at), at)
        return marks

    async def _counted_runs(
        self, rule: AlertRule, site_id: Any, until: datetime
    ) -> list[tuple[datetime, datetime, int]] | None:
        """The rule's runs at ``site_id`` whose windows end within a day (the longest
        window a rule can have) and the lateness allowance before ``until``, counted
        from the stored events; None when they cannot be (no LogDB, a rule whose count
        or window is no number, a read that failed)."""
        conditions = rule.conditions or {}
        min_count = self._pattern_min_count(conditions)
        window = self._pattern_window_seconds(rule)
        logdb_factory = self._logdb_factory()
        if min_count is None or window is None or logdb_factory is None:
            return None
        since = until - timedelta(
            seconds=float(PATTERN_WINDOW_MAX_SECONDS) + self._PATTERN_LATE_SECONDS
        )
        at = EventRecord.__table__.c.timestamp
        site = EventRecord.site_id.is_(None) if site_id is None else EventRecord.site_id == site_id
        known, scope_sites = await self._legacy_scope_sites(rule)
        if not known:
            logger.warning(
                "Pattern rule %s: the runs of an alert from before 27.01 were not counted: "
                "the reads' budget was spent",
                rule.id,
            )
            return None
        events = self._pattern_events(rule, conditions.get("event_type", ""), scope_sites)
        stmt = self._runs_statement(
            [at >= since - timedelta(seconds=window), at <= until, site, *events],
            window,
            min_count,
            since,
            inclusive=True,
        )
        try:
            async with asyncio.timeout_at(self._legacy_read_deadline):
                async with logdb_factory() as logdb:
                    rows = (await logdb.execute(stmt)).all()
        except Exception as exc:
            # The worker's time limit ends the check, never read as events that could
            # not be read, a fallback the check would then commit (12-18 review).
            if time_limit_in(exc):
                raise
            logger.warning(
                "Pattern rule %s: the runs of an alert from before 27.01 were not counted: %s",
                rule.id,
                type(exc).__name__,
            )
            return None
        return [(first, last, int(most)) for _, first, last, most in rows]

    async def _gather_spellings(
        self,
        rule: AlertRule,
        site_id: Any,
        fingerprint: str,
        event_type: str,
        now: datetime,
        window: float,
        *,
        keep_from: datetime | None = None,
    ) -> None:
        """Move a site's alerts of another spelling of the rule's event type (one that
        names the same events, :func:`_event_key`) to the fingerprint of its spelling now,
        and give the newest of each the runs all of them reported
        (:meth:`_merge_histories`). An edit moves only the spelling it edits from
        (:meth:`_rekey_pattern_alerts`): alerts of a third spelling from before 27.01 were
        not read by a check between two edits, and the burst one of them reported was
        reported again (G05-14), as one reported just before the upgrade under the
        spelling of an edit made then. Each check gathers them at the sites where it
        reads a burst, before it reads what was reported there (alerts store the
        spelling they counted, since before 26.12)."""
        site = Alert.site_id.is_(None) if site_id is None else Alert.site_id == site_id
        spelled = Alert.details["event_type"].astext
        others = (
            await self.db.execute(
                select(Alert.fingerprint, spelled)
                .where(
                    Alert.rule_id == rule.id,
                    site,
                    Alert.fingerprint != fingerprint,
                    # Only an alert of another spelling of an event type (row 23): a
                    # rule that was a threshold rule read every device's fingerprint at
                    # the site, each check, to be dropped below for having none.
                    spelled.is_not(None),
                    spelled != event_type,
                )
                .distinct()
            )
        ).all()
        key = _event_key(event_type)
        moved = sorted(
            {
                other
                for other, spelling in others
                if spelling is not None and spelling != event_type and _event_key(spelling) == key
            }
        )
        if not moved:
            return
        newest = {
            alert.fingerprint: alert
            for alert in (
                await self.db.execute(
                    select(Alert)
                    .where(
                        Alert.rule_id == rule.id,
                        self._any_of(Alert.fingerprint, [*moved, fingerprint], Text),
                    )
                    .order_by(Alert.fingerprint, Alert.fired_at.desc(), Alert.id.desc())
                    .distinct(Alert.fingerprint)
                    .execution_options(populate_existing=True)
                )
            ).scalars()
        }
        await self.db.execute(
            update(Alert)
            .where(Alert.rule_id == rule.id, self._any_of(Alert.fingerprint, moved, Text))
            .values(fingerprint=fingerprint)
            .execution_options(synchronize_session=False)
        )
        logger.info(
            "Pattern rule %s: %d other spelling(s) of its event type moved to its own",
            rule.id,
            len(moved),
        )
        keep_after = min(now, rule.last_evaluated_at or now) - timedelta(
            seconds=self._PATTERN_LATE_SECONDS
        )
        floor_before = keep_after
        # As far back as the check reads, too (``keep_from``, :meth:`_kept_history`).
        if keep_from is not None:
            keep_after = min(keep_after, keep_from)
        with self._bounded_legacy_reads():
            await self._merge_histories(
                rule, list(newest.values()), keep_after, now, window, floor_before
            )

    async def delete_rule(self, rule_id: UUID, user_id: UUID | None = None) -> bool:
        """Delete a rule and close its open alerts: no check looks at them again, so they
        stayed "firing" until somebody resolved each by hand (E1404). Nothing is announced:
        what the alerts were about may still be so."""
        # Under the check's lock, as an edit.
        rule = await self.get_rule(rule_id, for_update=True)
        if not rule:
            return False
        rule.deleted_at = datetime.now(UTC)
        note = {"resolution_note": "The alert rule was deleted"}
        await self.db.execute(
            update(Alert)
            .where(Alert.rule_id == rule.id, Alert.status != AlertStatus.RESOLVED)
            .values(
                status=AlertStatus.RESOLVED,
                resolved_at=rule.deleted_at,
                resolved_by=user_id,
                extra_metadata=Alert.extra_metadata.op("||")(cast(note, PG_JSONB)),
            )
            .execution_options(synchronize_session=False)
        )
        await self.db.flush()
        logger.info("Soft-deleted alert rule %s", rule.id)
        return True

    # ------------------------------------------------------------------
    # Alert CRUD
    # ------------------------------------------------------------------

    async def list_alerts(
        self,
        organization_id: UUID,
        status: str | None = None,
        severity: str | None = None,
        rule_id: UUID | None = None,
        site_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
        current_user: Any | None = None,
    ) -> tuple[list[Alert], int]:
        stmt = select(Alert).where(Alert.organization_id == organization_id)
        if status:
            stmt = stmt.where(Alert.status == status)
        if severity:
            stmt = stmt.where(Alert.severity == severity)
        if rule_id:
            stmt = stmt.where(Alert.rule_id == rule_id)
        if site_id:
            stmt = stmt.where(Alert.site_id == site_id)
        # Per-user site grant: a site-limited caller only sees alerts in
        # granted sites (no-op for super_admin / org_admin / grant-less).
        if current_user is not None:
            stmt = stmt.where(site_scope_filter(current_user, Alert.site_id))
        stmt = stmt.order_by(Alert.fired_at.desc())

        count_stmt = select(func.count()).select_from(stmt.subquery())
        total = (await self.db.execute(count_stmt)).scalar_one()
        result = await self.db.execute(stmt.offset(offset).limit(limit))
        return list(result.scalars().all()), total

    async def get_alert(
        self, alert_id: UUID, *, for_update: bool = False, fresh: bool = False
    ) -> Alert | None:
        # ``Alert`` doesn't carry ``SoftDeleteMixin`` — accessing
        # ``Alert.deleted_at`` raised AttributeError at module-class
        # load and 500'd every GET /alerts/{id}, /acknowledge,
        # /resolve, /suppress request. Without the soft-delete column
        # there's nothing to filter on; the row either exists or
        # doesn't.
        stmt = select(Alert).where(Alert.id == alert_id)
        if for_update:
            # Held until the caller commits: an auto-resolve pass waits, then finds
            # the alert resolved, so one resolution is announced, not two.
            stmt = stmt.with_for_update()
        if for_update or fresh:
            stmt = stmt.execution_options(populate_existing=True)
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def acknowledge_alert(
        self,
        alert_id: UUID,
        user_id: UUID,
        note: str | None = None,
    ) -> Alert | None:
        # Locked and read afresh: a resolution committed meanwhile is seen, and not
        # overwritten with "acknowledged" (the next pass would resolve and announce the
        # alert again).
        alert = await self.get_alert(alert_id, for_update=True)
        if not alert or alert.status not in (AlertStatus.FIRING, AlertStatus.ACKNOWLEDGED):
            return None
        alert.status = AlertStatus.ACKNOWLEDGED
        alert.acknowledged_at = datetime.now(UTC)
        alert.acknowledged_by = user_id
        if note:
            alert.extra_metadata = {**(alert.extra_metadata or {}), "acknowledge_note": note}
        await self.db.flush()
        await self.db.refresh(alert)
        logger.info("Alert %s acknowledged by %s", alert_id, user_id)
        return alert

    async def resolve_alert(
        self,
        alert_id: UUID,
        user_id: UUID | None,
        note: str | None = None,
    ) -> Alert | None:
        """Resolve an alert; None attributes an internal automated resolution.

        The ``alert.resolved`` event and the rule's resolve notification wait for the
        caller's commit: call :meth:`deliver_resolutions` after it (a notification sent
        for a resolution that was then rolled back announced something that did not
        happen). The announcement is recorded as pending with the resolution, so one
        that is never made (a crash, a stopped worker) is made by the sweep.
        """
        alert = await self.get_alert(alert_id, for_update=True)
        if not alert or alert.status == AlertStatus.RESOLVED:
            return None
        alert.status = AlertStatus.RESOLVED
        alert.resolved_at = datetime.now(UTC)
        alert.resolved_by = user_id
        rule = await self.get_rule(alert.rule_id) if alert.rule_id else None
        alert.extra_metadata = {
            **(alert.extra_metadata or {}),
            **({"resolution_note": note} if note else {}),
            **_announce_owed(rule),
        }
        await self.db.flush()
        await self.db.refresh(alert)
        logger.info("Alert %s resolved by %s", alert_id, user_id)
        self._resolutions.append(alert.id)
        return alert

    async def deliver_resolutions(self) -> None:
        """Announce the resolutions this session made, once its caller has committed
        them: the ``alert.resolved`` event and, when the rule asks for it, the resolve
        notification. Manual, automation and automatic resolutions all go through here.

        Commits as it goes (each announcement is claimed, made, then marked made), and
        one that fails leaves the others and the caller's session usable: it stays
        pending for :meth:`deliver_pending_announcements`.
        """
        pending, self._resolutions = self._resolutions, []
        for alert_id in pending:
            await self._deliver(alert_id)

    async def deliver_fired(self) -> None:
        """Announce the alerts this session fired, once its caller has committed them:
        the ``alert.fired`` event and, when the rule has a channel turned on, the
        notification. Made before, they went out with a check its rollback undid, and
        the next check fired and sent them again (G05-8). As :meth:`deliver_resolutions`:
        commits as it goes, and one that fails stays pending for the sweep."""
        pending, self._fired = self._fired, []
        for alert_id in pending:
            await self._deliver(alert_id, FIRED)
        joined, self._joined = self._joined, []
        for alert_id in joined:
            await self._deliver(alert_id, JOINED)

    async def deliver_pending_announcements(self, limit: int = 200) -> int:
        """The sweep: announce every new alert and every resolution whose announcement
        was never made (a crash, a stopped worker) or whose claim lapsed, in all
        organizations (a background pass, never a user's). Returns how many it made.
        What is left of an announcement :data:`ANNOUNCE_GIVE_UP_SECONDS` after the alert
        fired (or resolved) is given up: logged, and its marks removed."""
        made = 0
        for kind in (FIRED, JOINED, RESOLVED):
            made += await self._sweep(kind, limit)
        return made

    async def _sweep(self, kind: _Announcement, limit: int) -> int:
        """One kind's part of :meth:`deliver_pending_announcements`."""
        remaining: Any = Alert.extra_metadata
        for key in kind.marks:
            remaining = remaining.op("-", return_type=PG_JSONB)(literal(key, Text))
        at = _announced_from(kind)
        held = [Alert.status == AlertStatus.RESOLVED] if kind is RESOLVED else []
        if kind is JOINED:
            # Nothing is owed about the devices of an alert that is over.
            await self.db.execute(
                update(Alert)
                .where(
                    Alert.status == AlertStatus.RESOLVED,
                    Alert.extra_metadata.has_key(kind.announce),
                )
                .values(extra_metadata=remaining)
                .execution_options(synchronize_session=False)
            )
        # At most ``limit`` a sweep: a backlog after an outage is given up over the
        # next sweeps, never in one statement and one burst of log lines.
        expired = (
            select(Alert.id)
            .where(
                *held,
                Alert.extra_metadata.has_key(kind.announce),
                _announce_day_from(at) <= func.now() - timedelta(seconds=ANNOUNCE_GIVE_UP_SECONDS),
            )
            .order_by(at)
            .limit(limit)
        )
        given_up = (
            await self.db.execute(
                update(Alert)
                .where(Alert.id.in_(expired.scalar_subquery()))
                .values(extra_metadata=remaining)
                .returning(Alert.id)
                .execution_options(synchronize_session=False)
            )
        ).scalars()
        abandoned = list(given_up)
        for alert_id in abandoned:
            logger.error(
                "Alert %s: its %s was not fully announced within %d hours; given up",
                alert_id,
                kind.name,
                ANNOUNCE_GIVE_UP_SECONDS // 3600,
            )
        if kind is FIRED and abandoned:
            # Their resolutions no longer wait for them (made below, in this sweep).
            await self.db.commit()
            await self._wake_resolutions(abandoned)
        if kind is FIRED:
            await self._drop_unheard(limit)
        ids = list(
            (
                await self.db.execute(
                    select(Alert.id)
                    .where(*held, _announce_claimable(kind))
                    .order_by(at)
                    .limit(limit)
                )
            )
            .scalars()
            .all()
        )
        await self.db.commit()
        made = 0
        for alert_id in ids:
            made += await self._deliver(alert_id, kind)
        return made

    async def _drop_unheard(self, limit: int) -> None:
        """An alert that was over before its suppression ended, and whose firing nobody
        had been told of by then, is not announced afterwards: it owes neither its firing
        nor its resolution. A condition that came and went all through a maintenance
        window sent a firing and a resolve notification for each time once the window
        was over (E128)."""
        remaining: Any = Alert.extra_metadata
        for key in (*FIRED.marks, *RESOLVED.marks):
            remaining = remaining.op("-", return_type=PG_JSONB)(literal(key, Text))
        unheard = (
            select(Alert.id)
            .where(
                Alert.status == AlertStatus.RESOLVED,
                Alert.extra_metadata.has_key(FIRED.announce),
                # Not one a delivery may be announcing at this moment.
                ~Alert.extra_metadata.has_key(FIRED.claim),
                ~_part_made(FIRED, "event"),
                Alert.resolved_at < Alert.suppressed_until,
            )
            .limit(limit)
        )
        dropped = (
            await self.db.execute(
                update(Alert)
                .where(Alert.id.in_(unheard.scalar_subquery()))
                .values(extra_metadata=remaining)
                .returning(Alert.id)
                .execution_options(synchronize_session=False)
            )
        ).scalars()
        for alert_id in dropped:
            logger.info("Alert %s: fired and resolved while suppressed; not announced", alert_id)

    async def _deliver(self, alert_id: UUID, kind: _Announcement = RESOLVED) -> bool:
        """Claim the alert's ``kind`` announcement, its resolution's unless told (one
        conditional update: a delivery elsewhere that has it, or has made it, leaves
        nothing to claim), make each part
        not made yet (the event, then the resolve notification), recording each as it
        is made, then remove the marks. Each part is tried whatever became of the
        other. A part that fails (a publish that reached no other process, a recipient
        that nothing will send to again) stays pending for the sweep once the claim
        lapses: each claim holds twice as long as the one before (at most an hour), for
        :data:`ANNOUNCE_GIVE_UP_SECONDS` after the resolution. Interrupted between a
        part and its record, that part is made again: the event with the same id, the
        notification to the recipients not yet recorded as settled.

        The claim carries its own id: the claim is renewed before each part, and parts
        are recorded and the marks removed only while it is still this delivery's. A
        delivery slower than its claim, whose claim the sweep gave another delivery,
        stops there: it no longer sent the notification again, or removed the marks of
        the delivery that holds the claim now (gate 11 follow-up)."""
        claim = str(uuid.uuid4())
        try:
            claimed = (
                await self.db.execute(
                    update(Alert)
                    .where(
                        Alert.id == alert_id,
                        # A resolution's while the alert is resolved; a new alert's
                        # whatever became of it since it fired.
                        (Alert.status == AlertStatus.RESOLVED) if kind is RESOLVED else true(),
                        _announce_claimable(kind),
                    )
                    .values(
                        extra_metadata=_with_metadata(
                            func.jsonb_build_object(
                                literal(kind.announce, Text),
                                _claim_until(_announce_attempts(kind)),
                                literal(kind.attempts, Text),
                                _announce_attempts(kind) + 1,
                                literal(kind.claim, Text),
                                literal(claim, Text),
                            )
                        )
                    )
                    .returning(Alert.id)
                    .execution_options(synchronize_session=False)
                )
            ).scalar_one_or_none()
            await self.db.commit()
        except Exception as exc:
            if _time_limit_in(exc):
                raise
            logger.exception(
                "Alert %s: its %s could not be claimed to announce", alert_id, kind.name
            )
            await self.db.rollback()
            return False
        if claimed is None:
            return False
        unmade: list[str] = []
        waited = False
        for part in ANNOUNCE_PARTS:
            try:
                # Renewed for as long as it held at first (a slow delivery keeps it);
                # a claim another delivery took meanwhile ends this one here. So does a
                # suppression, for a part that waits for its end: what is left is the
                # sweep's then (E128).
                renewed = (
                    await self.db.execute(
                        update(Alert)
                        .where(
                            Alert.id == alert_id,
                            _holds_claim(claim, kind),
                            ~_part_waits(kind, part),
                        )
                        .values(
                            extra_metadata=_with_metadata(
                                func.jsonb_build_object(
                                    literal(kind.announce, Text),
                                    _claim_until(func.greatest(_announce_attempts(kind) - 1, 0)),
                                )
                            )
                        )
                        .returning(Alert.id)
                        .execution_options(synchronize_session=False)
                    )
                ).scalar_one_or_none()
                await self.db.commit()
                if renewed is None:
                    return False
                alert = await self.get_alert(alert_id, fresh=True)
                if alert is None:
                    return False
                meta = alert.extra_metadata or {}
                made = list(meta.get(kind.announced) or [])
                if part in made:
                    continue
                record: dict[str, Any] = {}
                complete = True
                if part == "event":
                    await (
                        self._publish_resolved(alert)
                        if kind is RESOLVED
                        else self._publish_fired(alert)
                    )
                else:
                    sent = [str(k) for k in meta.get(kind.sent) or []]
                    settled, complete, held = await self._notify_announced(
                        alert, alert_id, sent, kind
                    )
                    waited = waited or held
                    if settled:
                        record[kind.sent] = [*sent, *settled]
                if complete:
                    record[kind.announced] = [*made, part]
                else:
                    unmade.append(part)
                if record:
                    kept = (
                        await self.db.execute(
                            update(Alert)
                            .where(Alert.id == alert_id, _holds_claim(claim, kind))
                            .values(extra_metadata=_with_metadata(literal(record, PG_JSONB)))
                            .returning(Alert.id)
                            .execution_options(synchronize_session=False)
                        )
                    ).scalar_one_or_none()
                    await self.db.commit()
                    if kept is None:
                        return False
                else:
                    await self.db.commit()
            except Exception as exc:
                # The worker's time limit ends the delivery, and the pass that made it
                # (G05-8 moved it there): never taken for a part that failed.
                if _time_limit_in(exc):
                    raise
                logger.exception(
                    "Alert %s: its %s's %s could not be announced; the sweep "
                    "retries once the claim lapses",
                    alert_id,
                    kind.name,
                    part,
                )
                await self.db.rollback()
                unmade.append(part)
        if unmade:
            await self._let_claim_go(alert_id, claim, kind, waited=waited)
            return False
        try:
            remaining: Any = Alert.extra_metadata
            for key in kind.marks:
                remaining = remaining.op("-", return_type=PG_JSONB)(literal(key, Text))
            removed = (
                await self.db.execute(
                    update(Alert)
                    .where(Alert.id == alert_id, _holds_claim(claim, kind))
                    .values(extra_metadata=remaining)
                    .returning(Alert.id)
                    .execution_options(synchronize_session=False)
                )
            ).scalar_one_or_none()
            await self.db.commit()
            if removed is None:
                return False
        except Exception as exc:
            if _time_limit_in(exc):
                raise
            # Every part is made and recorded: the sweep finds nothing left to make.
            logger.exception("Alert %s: its announcement's marks could not be removed", alert_id)
            await self.db.rollback()
            return False
        if kind is FIRED:
            # A resolution that waited for this announcement is made now, not at the
            # next sweep; one waiting out its retry delay (it held a recipient for this
            # firing) is woken first.
            await self._wake_resolutions([alert_id])
            await self._deliver(alert_id)
        return True

    async def _owe_joined(self, alert: Alert, devices: list[str]) -> None:
        """The open ``alert`` took in ``devices``: whoever it notified is told, once for
        all of them (E1028). Its event stays the one it fired with. Devices still to be
        told of go into the same notification: whichever delivery has those lost its
        claim with this, so it neither sends nor removes what it did not say."""
        meta = alert.extra_metadata or {}
        waiting = [str(name) for name in meta.get(JOINED_DEVICES_KEY) or []]
        names = [*waiting, *(name for name in devices if name not in waiting)]
        # Who was told of those already hears of the new ones only (E1306).
        told = {**(meta.get(JOINED_TOLD_KEY) or {})}
        told.update({str(key): len(waiting) for key in meta.get(JOINED.sent) or []})
        owed = {
            JOINED.announce: 0,
            JOINED.announced: ["event"],
            JOINED.attempts: 0,
            JOINED.claim: "",
            JOINED.sent: [],
            JOINED_DEVICES_KEY: names,
            JOINED_TOLD_KEY: told,
            JOINED_AT_KEY: datetime.now(UTC).timestamp(),
        }
        await self.db.execute(
            update(Alert)
            .where(Alert.id == alert.id, Alert.status != AlertStatus.RESOLVED)
            .values(extra_metadata=_with_metadata(literal(owed, PG_JSONB)))
            .execution_options(synchronize_session=False)
        )
        self._joined.append(alert.id)

    async def _let_claim_go(
        self, alert_id: UUID, claim: str, kind: _Announcement, *, waited: bool
    ) -> None:
        """A delivery that ends with parts unmade lets its claim go; the retry delay it
        set stays. No delivery holds the announcement until the next claims it, so the
        firing a resolution waits for can wake it (:meth:`_wake_resolutions`). A
        resolution that held a recipient for a firing made meanwhile (its marks gone)
        is claimable at once: the firing's wake found it still claimed.
        """
        released: Any = Alert.extra_metadata.op("-", return_type=PG_JSONB)(
            literal(kind.claim, Text)
        )
        if waited and kind is RESOLVED:
            released = case(
                (
                    ~Alert.extra_metadata.has_key(FIRED.announce),
                    released.op("||", return_type=PG_JSONB)(
                        func.jsonb_build_object(
                            literal(kind.announce, Text), func.extract("epoch", func.now())
                        )
                    ),
                ),
                else_=released,
            )
        try:
            await self.db.execute(
                update(Alert)
                .where(Alert.id == alert_id, _holds_claim(claim, kind))
                .values(extra_metadata=released)
                .execution_options(synchronize_session=False)
            )
            await self.db.commit()
        except Exception as exc:
            if _time_limit_in(exc):
                raise
            # The claim lapses on its own; only the early retry is lost.
            logger.exception("Alert %s: its %s's claim could not be let go", alert_id, kind.name)
            await self.db.rollback()

    async def _wake_resolutions(self, alert_ids: list[Any]) -> None:
        """The resolutions of ``alert_ids`` waiting out a retry delay, with no delivery
        holding them, are claimable now: the firing they waited for was made or given
        up. A resolution that held a recipient for it is not left to its delay, which
        can outlast its own day."""
        if not alert_ids:
            return
        try:
            await self.db.execute(
                update(Alert)
                .where(
                    Alert.id.in_(alert_ids),
                    Alert.status == AlertStatus.RESOLVED,
                    Alert.extra_metadata.has_key(RESOLVED.announce),
                    ~Alert.extra_metadata.has_key(RESOLVED.claim),
                )
                .values(
                    extra_metadata=_with_metadata(
                        func.jsonb_build_object(
                            literal(RESOLVED.announce, Text), func.extract("epoch", func.now())
                        )
                    )
                )
                .execution_options(synchronize_session=False)
            )
            await self.db.commit()
        except Exception as exc:
            if _time_limit_in(exc):
                raise
            logger.exception("Alerts %s: their resolutions could not be woken", alert_ids)
            await self.db.rollback()

    async def _publish_fired(self, alert: Alert) -> None:
        """The ``alert.fired`` event, with the one id of this alert (a retry publishes the
        same event), as it went out when the alert fired. Raises when it reached no
        other process, as a resolution's does: a worker whose publish failed marked it
        made, and automation in the API never saw the alert fire.
        Each process remembers its id for the whole retry horizon
        (``REPUBLISHED_EVENT_TYPES``)."""
        await get_event_bus().publish(
            Event(
                id=str(uuid.uuid5(FIRED_EVENT_NAMESPACE, str(alert.id))),
                event_type="alert.fired",
                category=EventCategory.SECURITY,
                priority=EventPriority.HIGH,
                organization_id=(str(alert.organization_id) if alert.organization_id else None),
                payload={
                    "alert_id": str(alert.id),
                    "rule_id": str(alert.rule_id) if alert.rule_id else None,
                    # Its title carries the rule's name as it fired ("[SEVERITY] name"),
                    # also for a rule renamed or deleted before this was published: an
                    # automation matching the name sees the alert as it fired.
                    "rule_name": alert.title.split("] ", 1)[-1],
                    "severity": alert.severity,
                    "title": alert.title,
                    "message": alert.message,
                    "device_id": str(alert.device_id) if alert.device_id else None,
                    "site_id": str(alert.site_id) if alert.site_id else None,
                },
                # A retry is published later: automation reads when the alert fired.
                metadata=({"occurred_at": alert.fired_at.isoformat()} if alert.fired_at else {}),
            ),
            fanout_required=True,
        )

    async def _publish_resolved(self, alert: Alert) -> None:
        """The ``alert.resolved`` event, with the one id of this resolution (a retry
        publishes the same event). Raises when it reached no other process."""
        user_id = alert.resolved_by
        resolved_at = alert.resolved_at.isoformat() if alert.resolved_at else ""
        await get_event_bus().publish(
            Event(
                id=str(uuid.uuid5(RESOLUTION_EVENT_NAMESPACE, f"{alert.id}:{resolved_at}")),
                event_type="alert.resolved",
                category=EventCategory.SECURITY,
                priority=EventPriority.NORMAL,
                organization_id=(str(alert.organization_id) if alert.organization_id else None),
                payload={
                    "alert_id": str(alert.id),
                    "rule_id": str(alert.rule_id) if alert.rule_id else None,
                    # As ``alert.fired`` carries them: a rule on "alert.*" that asks for the
                    # rule's name never heard that its alert was resolved (E1760).
                    "rule_name": alert.title.split("] ", 1)[-1],
                    "severity": alert.severity,
                    "title": alert.title,
                    "message": alert.message,
                    "resolved_by": str(user_id) if user_id is not None else None,
                    # As ``alert.fired`` carries them: a site-limited subscriber sees
                    # the resolution of an alert of its site.
                    "device_id": str(alert.device_id) if alert.device_id else None,
                    "site_id": str(alert.site_id) if alert.site_id else None,
                },
                # A retry is published later, after an upgrade perhaps: automation's
                # upgrade boundary reads when the alert resolved.
                metadata={"occurred_at": resolved_at} if resolved_at else {},
            ),
            fanout_required=True,
        )

    async def _notify_announced(
        self, alert: Alert, alert_id: UUID, sent: list[str], kind: _Announcement = RESOLVED
    ) -> tuple[list[str], bool, bool]:
        """The ``kind`` notification (the resolve notification, or a new alert's; G05-8),
        when the rule asks for it, to each recipient not
        settled yet (``sent``): the recipients this dispatch settled (sent, handed to the
        retry queue, refused for good), and whether none is left to send. Raises when the
        dispatch did not run. The dispatch's writes (in-app notifications and their
        events) are kept in a savepoint of their own, committed with the recipients it
        settled: a count that cannot be written afterwards loses only the count, never a
        notification made. ``alert_id``: read before any savepoint (one rolled back
        expires the alert). Also whether a recipient was held for its fire
        notification."""
        if not alert.rule_id:
            return [], True, False
        # The rule as it is now: a channel turned off after the check that fired the
        # alert committed is honoured whichever worker delivers it (the pass holds the
        # rule it checked).
        rule = await self.get_rule(alert.rule_id, fresh=True)
        what = "resolve" if kind is RESOLVED else "fire" if kind is FIRED else "further-devices"
        wants = _notifies_on_resolve if kind is RESOLVED else _notifies_on_fire
        if rule is None or not wants(rule):
            # Owed when it resolved (or fired), and its rule was deleted or set to send
            # none since: the operator's decision is carried out, and logged.
            logger.warning(
                "Alert %s: its %s notification is not sent: its rule was %s since",
                alert_id,
                what,
                "deleted" if rule is None else "set to send none",
            )
            return [], True, False
        from app.services.notification_helpers import SeveralSites, dispatch_notifications

        title = alert.title
        shown = f"[RESOLVED] {title}" if kind is RESOLVED else title
        # The title is the rule's: with the message it says which device is well again.
        body = (
            f"Alert has been resolved: {title}. The alert was: {alert.message}"
            if kind is RESOLVED
            else alert.message
        )
        if kind is RESOLVED and alert.still_to_settle:
            # In the words of the alert pages (E881).
            shown = f"[RESOLVED, NOT SETTLED] {title}"
            body = f"{body.rstrip('.')}. {_NOT_SETTLED}."
        outcomes: dict[str, str] = {}
        # While the alert's firing notification is still owed to some recipient, the
        # resolve notification goes only to those its firing reached (sent, or handed
        # to a recorded retry); the others wait for theirs. One recipient the firing
        # cannot reach no longer holds the whole resolution (G05-8). The
        # same for further devices: "Now also" says nothing to who does not know of the
        # alert yet (E1307).
        meta = alert.extra_metadata or {}
        reached: frozenset[str] | None = None
        if (
            kind is not FIRED
            and FIRED.announce in meta
            and "notify" not in (meta.get(FIRED.announced) or [])
        ):
            reached = frozenset(str(k) for k in meta.get(FIRED.sent) or [])
        # What is said, to whom only, and who is left out. One text for everybody, but for
        # further devices: who was told of the first of them hears of the rest (E1306).
        turns: list[tuple[str, frozenset[str] | None, frozenset[str]]]
        turns = [(body, reached, frozenset(sent))]
        if kind is JOINED:
            names = [str(name) for name in meta.get(JOINED_DEVICES_KEY) or []]
            told = {str(k): int(count) for k, count in (meta.get(JOINED_TOLD_KEY) or {}).items()}
            turns = [
                (
                    f"Now also: {', '.join(names[count:])}. The alert was: {alert.message}",
                    frozenset(k for k in told if told[k] == count) if count else reached,
                    frozenset(sent) if count else frozenset((*sent, *told)),
                )
                for count in sorted({0, *told.values()})
            ]
        results: list[Any] = []
        for turn, (said, only, skip) in enumerate(turns):
            now: dict[str, str] = {}
            held_back: dict[str, Any] = {} if only is None else {"only": only}
            try:
                async with self.db.begin_nested():
                    results += await dispatch_notifications(
                        db=self.db,
                        channels_config=rule.notification_channels,
                        title=shown,
                        body=said,
                        organization_id=alert.organization_id,
                        site_id=alert.site_id,
                        # An alert of no site is on the Alerts page of those who see every site.
                        several_sites=(
                            None if alert.site_id else SeveralSites(frozenset(), shown, said)
                        ),
                        skip=skip,
                        outcomes=now,
                        # A firing notification's retry is dropped once the alert resolves
                        # (G05-8 M4); a resolve notification names none.
                        alert_id=None if kind is RESOLVED else alert.id,
                        severity=alert.severity,
                        **held_back,
                    )
            except Exception as exc:
                if turn == 0 or _time_limit_in(exc):
                    raise
                # Those of the turns before were told: kept, and only the rest again.
                logger.exception("Alert %s: a %s notification was not made", alert_id, what)
                now = dict.fromkeys(only or (), "failed")
            # A later turn is for its own recipients: the others had theirs.
            outcomes.update(now if turn == 0 else {k: now[k] for k in now if k in (only or ())})
        try:
            async with self.db.begin_nested():
                await self._record_notifications(alert, results)
        except Exception as exc:
            if _time_limit_in(exc):
                raise
            logger.exception(
                "Alert %s: its %s notifications were sent, not counted", alert_id, what
            )
        # Settled only when made or handed to a recorded retry, or when nobody the bell is
        # for may see the alert's site (said by the dispatch). A channel with no
        # destination, and a recipient refused (no provider to send it, an address the
        # provider will not take), stay outstanding: sent again, and given up after a
        # day with an error, never made by reaching nobody
        # (High 6).
        settled = sorted(
            key for key, outcome in outcomes.items() if outcome in ("made", "handed", "unseen")
        )
        failed = [key for key, outcome in outcomes.items() if outcome in ("failed", "refused")]
        nowhere = sorted(
            {
                key.split(":", 1)[0]
                for key, outcome in outcomes.items()
                if outcome == "no_destination"
            }
        )
        if nowhere:
            # Not a delivery: said so.
            logger.warning(
                "Alert %s: its %s notification has no destination on %s; nothing was sent there",
                alert_id,
                what,
                ", ".join(nowhere),
            )
        if failed:
            logger.warning(
                "Alert %s: %d %s notification(s) could not be sent or queued; the sweep "
                "sends them again",
                alert_id,
                len(failed),
                what,
            )
        held = [key for key, outcome in outcomes.items() if outcome == "held"]
        return settled, not failed and not nowhere and not held, bool(held)

    async def suppress_alert(
        self,
        alert_id: UUID,
        suppress_minutes: int,
        reason: str | None = None,
    ) -> Alert | None:
        """Suppress an alert for ``suppress_minutes`` (E128).

        Meanwhile it notifies nobody: what it owes (its firing, its resolve
        notification) waits until the suppression ends (:func:`_part_waits`), a retry of
        its firing notification too, and while it stays open the condition seen again is
        counted on it, whatever the rule's dedupe window, instead of firing a new alert.
        One that fires after it resolved by itself takes the suppression over
        (:func:`lasting_suppression`). Its resolution's event goes out at once, for the
        incident opened elsewhere by its firing's. Afterwards it is an alert like any
        other.
        """
        alert = await self.get_alert(alert_id)
        if not alert:
            return None
        alert.suppressed = True
        alert.suppressed_until = datetime.now(UTC) + timedelta(minutes=suppress_minutes)
        alert.suppression_reason = reason
        await self.db.flush()
        await self.db.refresh(alert)
        logger.info("Alert %s suppressed for %d minutes", alert_id, suppress_minutes)
        return alert

    # ------------------------------------------------------------------
    # Stats
    # ------------------------------------------------------------------

    async def get_stats(
        self,
        organization_id: UUID,
        site_id: UUID | None = None,
        current_user: Any | None = None,
    ) -> dict[str, int]:
        now = datetime.now(UTC)
        day_ago = now - timedelta(hours=24)

        # Rule counts. AlertRule has no site_id column; its site targeting is
        # scope/scope_ids (app/models/alert_rules.py). Mirror list_rules so a
        # site-limited caller's rule counts are confined to site-scoped rules
        # targeting a granted site instead of leaking org-wide rule totals
        # No-op for unrestricted / org-admin / super_admin /
        # background callers (current_user is None or not site-limited).
        rule_base: list[Any] = [
            AlertRule.organization_id == organization_id,
            AlertRule.deleted_at.is_(None),
        ]
        reach = _SiteReach(site_id or None, current_user)
        rule_map: dict[str, int] = {}
        total_rules = 0
        if reach.filters:
            # Counted on the rows read here, as the list keeps them.
            rule_rows = await self.db.execute(
                select(AlertRule.status, AlertRule.scope, AlertRule.scope_ids).where(
                    *rule_base, *reach.sql()
                )
            )
            for rule_status, scope, scope_ids in rule_rows.all():
                if reach.keeps(scope, scope_ids):
                    rule_map[rule_status] = rule_map.get(rule_status, 0) + 1
                    total_rules += 1
        else:
            rule_counts = await self.db.execute(
                select(AlertRule.status, func.count(AlertRule.id))
                .where(*rule_base)
                .group_by(AlertRule.status)
            )
            for row in rule_counts.all():
                rule_map[row[0]] = row[1]
                total_rules += row[1]

        # Alert counts (alerts have site_id)
        alert_base: list[Any] = [Alert.organization_id == organization_id]
        if site_id:
            alert_base.append(Alert.site_id == site_id)
        # Per-user site grant: confine alert aggregates to granted sites for
        # a site-limited caller (no-op otherwise).
        if current_user is not None:
            alert_base.append(site_scope_filter(current_user, Alert.site_id))

        alert_counts = await self.db.execute(
            select(
                Alert.status,
                func.count(Alert.id),
            )
            .where(
                *alert_base,
            )
            .group_by(Alert.status)
        )
        alert_map: dict[str, int] = {}
        total_alerts = 0
        for row in alert_counts.all():
            alert_map[row[0]] = row[1]
            total_alerts += row[1]

        # Alerts in last 24h
        alerts_24h = (
            await self.db.execute(
                select(func.count(Alert.id)).where(
                    *alert_base,
                    Alert.fired_at >= day_ago,
                )
            )
        ).scalar_one()

        # Critical firing
        critical_firing = (
            await self.db.execute(
                select(func.count(Alert.id)).where(
                    *alert_base,
                    Alert.status == AlertStatus.FIRING,
                    Alert.severity == AlertSeverity.CRITICAL,
                )
            )
        ).scalar_one()

        return {
            "total_rules": total_rules,
            "active_rules": rule_map.get(AlertRuleStatus.ACTIVE, 0),
            "disabled_rules": rule_map.get(AlertRuleStatus.DISABLED, 0),
            "total_alerts": total_alerts,
            "firing_alerts": alert_map.get(AlertStatus.FIRING, 0),
            "acknowledged_alerts": alert_map.get(AlertStatus.ACKNOWLEDGED, 0),
            "alerts_last_24h": alerts_24h,
            "critical_firing": critical_firing,
        }

    # ------------------------------------------------------------------
    # Evaluation Engine
    # ------------------------------------------------------------------

    @staticmethod
    def _generate_fingerprint(rule: AlertRule, context: dict[str, Any]) -> str:
        """Generate a dedup fingerprint for an alert from rule + context."""
        # A pattern's event type as written, as every alert before 27.01 was keyed;
        # an edit to another spelling of the same events re-keys its alerts
        # (``_rekey_pattern_alerts``), so the burst they reported stays reported
        # (keyed by ``_event_key``, a rule stored with ``%``
        # found none of its alerts after the upgrade and reported its burst again).
        event_type = context.get("event_type", "")
        parts = [
            str(rule.id),
            rule.rule_type,
            str(context.get("site_id", "")),
            str(context.get("device_id", "")),
            str(context.get("metric", "")),
            str(event_type),
        ]
        raw = "|".join(parts)
        return hashlib.sha256(raw.encode()).hexdigest()[:32]

    async def _last_fired_at(self, rule: AlertRule, fingerprint: str) -> datetime | None:
        """When this rule last fired an alert with this fingerprint (any status)."""
        return await self.db.scalar(
            select(func.max(Alert.fired_at)).where(
                Alert.rule_id == rule.id, Alert.fingerprint == fingerprint
            )
        )

    async def _record_notifications(self, alert: Alert, results: list[Any]) -> None:
        """Count what a dispatch delivered on the alert the pages show.

        ``notifications_sent`` and ``last_notified_at`` were never written, so every
        alert said 0 notifications sent, delivered or not (lab, 2026-12-10). A send that
        user preferences or quiet hours skipped is not a notification sent. Added in the
        database: two deliveries of one alert (its firing's and its resolution's) each
        added theirs to the count they had read, and one was lost.
        """
        sent = sum(
            1
            for r in results or []
            if getattr(r, "success", False) and getattr(r, "status", None) != "skipped"
        )
        if sent:
            await self.db.flush()
            await self.db.execute(
                update(Alert)
                .where(Alert.id == alert.id)
                .values(
                    notifications_sent=func.coalesce(Alert.notifications_sent, 0) + sent,
                    last_notified_at=datetime.now(UTC),
                )
                .execution_options(synchronize_session=False)
            )
            # The flush expired ``updated_at`` (set by the database); a caller that
            # answers with the alert (the resolve endpoint) would read it outside the
            # async session and answer 500 after committing (lab, 2026-12-10).
            await self.db.refresh(alert)

    async def _fire_alert(
        self,
        rule: AlertRule,
        context: dict[str, Any],
    ) -> Alert | None:
        """Fire a new alert, increment an existing deduped one, or return None if in cooldown."""
        fingerprint = self._generate_fingerprint(rule, context)
        now = datetime.now(UTC)

        # The acknowledged alerts whose condition has not ended: seen within the dedupe
        # window, and at least within the last two checks. They take the condition for as
        # long as it goes on: past the window each hour of an outage somebody works on
        # raised, and sent, a new alert (E1433).
        still = now - timedelta(
            seconds=max(
                rule.dedupe_window_seconds, 2 * int(rule.check_interval_seconds or 300) + 60
            )
        )
        in_hand = set(
            (
                await self.db.execute(
                    select(Alert.id)
                    .where(
                        Alert.rule_id == rule.id,
                        Alert.fingerprint == fingerprint,
                        Alert.status == AlertStatus.ACKNOWLEDGED,
                        Alert.last_occurrence_at >= still,
                    )
                    .order_by(Alert.id)
                    .with_for_update()
                )
            ).scalars()
        )
        # Seen again: every open alert of this rule and fingerprint, the ones fired
        # before the dedupe window too. A breach that outlasts the window keeps its
        # first alert open (the auto-resolve pass closed it while the breach went on,
        # whether a new alert fired or cooldown held one back). One conditional update:
        # an alert a resolver closed meanwhile stays closed and is not counted on.
        seen = (
            await self.db.execute(
                update(Alert)
                .where(
                    Alert.rule_id == rule.id,
                    Alert.fingerprint == fingerprint,
                    Alert.status.in_([AlertStatus.FIRING, AlertStatus.ACKNOWLEDGED]),
                )
                .values(last_occurrence_at=now)
                .returning(Alert.id, Alert.fired_at, suppressed_now().label("suppressed"))
                .execution_options(synchronize_session=False)
            )
        ).all()
        if context.get("judged_at"):
            await self._record_judged(
                [row.id for row in seen], context["judged_at"], context["judged_from"]
            )
        cutoff = now - timedelta(seconds=rule.dedupe_window_seconds)
        # An open alert an operator suppressed takes the condition as long as it is
        # suppressed: a new one an hour later (the default window) sent the notification
        # the operator had turned off (E128).
        recent = [
            row for row in seen if row.fired_at >= cutoff or row.suppressed or row.id in in_hand
        ]
        if recent:
            # Deduplicate: counted on the newest within the window (its row is locked
            # by the update above until the caller commits); of two fired at the same
            # time, the one with the greater id, the one ``_newest_alert`` reads (the
            # update's rows come in no order: G05-13).
            newest = max(recent, key=lambda row: (row.fired_at, row.id))
            await self.db.execute(
                update(Alert)
                .where(Alert.id == newest.id)
                .values(occurrence_count=Alert.occurrence_count + 1)
                .execution_options(synchronize_session=False)
            )
            existing = await self.get_alert(newest.id, fresh=True)
            if existing is not None:
                logger.debug("Deduped alert %s (count=%d)", existing.id, existing.occurrence_count)
            return existing

        # Cooldown: the wait between re-fires of THIS alert (rule and fingerprint), as
        # the rule form says. It was measured from the rule's last fire, so a rule for
        # "any device" that fired for one device held back every other device's alert
        # until the cooldown ended and the next evaluation came (lab, 2026-12-10).
        last_fired = await self._last_fired_at(rule, fingerprint)
        if last_fired:
            cooldown_until = last_fired + timedelta(seconds=rule.cooldown_seconds)
            if now < cooldown_until:
                logger.debug("Rule %s in cooldown until %s", rule.id, cooldown_until)
                # Return a suppressed placeholder — don't actually fire
                return None
            # Resolved after this reading was taken: there is no news. A device that sends
            # no more kept its last reading for an hour or two, and each check raised the
            # alert again that somebody had just closed (E1434).
            measured_at = context.get("measured_at")
            if measured_at is not None and await self.db.scalar(
                select(
                    exists().where(
                        Alert.rule_id == rule.id,
                        Alert.fingerprint == fingerprint,
                        Alert.status == AlertStatus.RESOLVED,
                        Alert.resolved_at >= measured_at,
                    )
                )
            ):
                return None
        silenced = await lasting_suppression(self.db, rule.id, fingerprint) if last_fired else {}

        # Fire new alert
        alert = Alert(
            organization_id=rule.organization_id,
            rule_id=rule.id,
            site_id=context.get("site_id"),
            device_id=context.get("device_id"),
            severity=rule.severity,
            title=f"[{rule.severity.upper()}] {rule.name}",
            message=context.get("message", f"Alert rule '{rule.name}' triggered"),
            details=context.get("details", {}),
            fingerprint=fingerprint,
            source="alert_engine",
            tags=rule.tags,
            # Not the database's now() (the start of the evaluator's transaction, before
            # the check began): the check that fired it never counts as its recovery, and
            # dedupe and cooldown measure from when it fired (an alert fired 45 s into a
            # pass was 45 s old at once, and a second one came 45 s early).
            fired_at=now,
            last_occurrence_at=now,
            **silenced,
            # The series that fired it (a metric or anomaly alert): only an alert born
            # with them is judged by series. One without (fired before 27.01, or by
            # events) never has them added later: a breach seen since is part of its
            # history only, and its recovery would be judged on that part.
            # It resolves by hand.
            extra_metadata={
                **(
                    {
                        BREACH_SERIES_KEY: _series_list(context["breach_series"]),
                        **(
                            {JUDGED_AT_KEY: dict(context["judged_at"])}
                            if context.get("judged_at") is not None
                            else {}
                        ),
                    }
                    if context.get("breach_series") is not None
                    else {}
                ),
                # Its announcement, made once the check that fired it is committed: a
                # check undone after firing announces nothing (G05-8).
                **_fired_owed(rule),
            },
        )
        self.db.add(alert)

        # Update rule stats
        rule.last_fired_at = now
        rule.fire_count += 1

        await self.db.flush()
        await self.db.refresh(alert)
        logger.info("Fired alert %s for rule %s", alert.id, rule.name)
        # Its ``alert.fired`` event and notification wait for the caller's commit
        # (deliver_fired). Sent here, before it, a check rolled back afterwards left a
        # notification out for an alert that was never stored, and the next check fired
        # and sent it again (G05-8).
        self._fired.append(alert.id)
        return alert

    @staticmethod
    def _logdb_factory() -> async_sessionmaker[AsyncSession] | None:
        """Return the LogDB session factory or ``None`` if not configured.

        ``EventRecord`` lives in the LogDB (TimescaleDB) instance, NOT
        the primary database. Earlier the evaluator used ``self.db``
        (primary) which raised ``UndefinedTableError`` on every
        threshold/pattern rule — caught by the per-rule try/except in
        ``evaluate_all_rules`` so the endpoint still 200'd with 0
        rules evaluated, but every rule logged a SQL stack trace on
        every check interval.

        The NullPool factory, a new connection for each read: the worker runs each
        task on an event loop of its own, and a pooled connection kept from an earlier
        task's (closed) loop failed every metric read of the next one.
        An evaluation asked for through the API pays one connection a read.
        """
        try:
            from app.db.session import get_logdb_celery_factory

            return get_logdb_celery_factory()
        except RuntimeError:
            return None

    async def _resolve_scope_device_ids(
        self, rule: AlertRule, sites: list[Any] | None
    ) -> list[UUID] | None:
        """The devices a device or device-group scope names (a group's members); None
        for any other scope (no device restriction). A scope naming nothing that
        resolves is ``[]``: no rows (fail closed).

        A rule that names device types reads only devices of those types, of its own
        organization and in ``sites`` (its scope's sites): read installation-wide, the
        devices of other organizations made the list, and one rule could be made
        unreadable by another organization's inventory. A
        rule without a device scope that names the camera or intercom type also reads
        the events of its cameras of that type (``_typed_cameras``)."""
        self._scope_cameras[rule.id] = None
        devices = await self._scope_named_devices(rule)
        types = self._named_device_types(rule)
        if types is None:
            return devices
        from app.core.tenancy import tenant_filter
        from app.models.devices import Device

        stmt = select(Device.id).where(
            tenant_filter(Device, self._rule_owner(rule)),
            Device.deleted_at.is_(None),
            Device.device_type.in_(sorted(types)),
        )
        if sites is not None:
            stmt = stmt.where(Device.site_id.in_(sites))
        if devices is not None:
            stmt = stmt.where(self._any_of(Device.id, devices, PG_UUID(as_uuid=True)))
        else:
            self._scope_cameras[rule.id] = await self._typed_cameras(rule, types, sites)
        return [row[0] for row in (await self.db.execute(stmt)).all()]

    @staticmethod
    def _rule_owner(rule: AlertRule) -> Any:
        """The rule's organization as ``tenant_filter`` takes a principal: what the
        worker reads for a rule is its organization's (its own scope confines it
        further; no person's site grant applies)."""
        from types import SimpleNamespace

        return SimpleNamespace(organization_id=rule.organization_id, is_site_limited=False)

    @staticmethod
    def _any_of(column: Any, values: Any, item: Any) -> Any:
        """``column = ANY(:values)``: one array parameter, however many values. An IN
        list is a parameter a value, and asyncpg takes at most 32,767.
        An empty list matches nothing."""
        return column == any_(literal(list(values), ARRAY(item)))

    async def _typed_cameras(
        self, rule: AlertRule, types: set[str], sites: list[Any] | None
    ) -> list[UUID] | None:
        """The cameras of the rule's organization (in ``sites``) whose type the rule
        names, for the events they raise: a camera event names its camera
        (``camera_id``, a camera of the cameras module), not an inventory device, and a
        camera pattern naming the camera type never fired. An
        intercom is of the intercom type, every other camera of the camera type. None
        when the rule names neither."""
        kinds = sorted({"camera", "intercom"} & types)
        if not kinds:
            return None
        from app.core.tenancy import tenant_filter
        from app.modules.cameras.models import Camera

        kind = case((Camera.camera_type == "intercom", "intercom"), else_="camera")
        stmt = select(Camera.id).where(
            tenant_filter(Camera, self._rule_owner(rule)),
            Camera.deleted_at.is_(None),
            kind.in_(kinds),
        )
        if sites is not None:
            stmt = stmt.where(Camera.site_id.in_(sites))
        return [row[0] for row in (await self.db.execute(stmt)).all()]

    @staticmethod
    def _named_device_types(rule: AlertRule) -> set[str] | None:
        """The device types a rule names (``device_types``), as devices store them;
        None when it names none (every type). A name no type answers to matches no
        device: a rule naming only such names reads nothing."""
        names = getattr(rule, "device_types", None)
        if not names:
            return None
        from app.models.devices import known_device_type

        return {str(t) for t in map(known_device_type, names) if t is not None}

    async def _scope_named_devices(self, rule: AlertRule) -> list[UUID] | None:
        """The devices a device or device-group scope names; None for another scope."""
        scope = getattr(rule, "scope", None)
        if scope not in ("device", "device_group"):
            return None
        ids = _target_ids(rule)
        if scope == "device" or not ids:
            return ids
        from app.models.enterprise import DeviceGroupMembership

        rows = await self.db.execute(
            select(DeviceGroupMembership.device_id).where(DeviceGroupMembership.group_id.in_(ids))
        )
        return [row[0] for row in rows]

    async def paused_reasons(self, rules: Any) -> dict[Any, PausedRule]:
        """The rules the worker leaves alone, by id, and why: see :meth:`_paused_reason`.
        One lookup per author for all of ``rules``."""
        authors: dict[Any, Any] = {}
        reasons: dict[Any, PausedRule] = {}
        for rule in rules:
            reason = await self._paused_reason(rule, authors)
            if reason is not None:
                reasons[rule.id] = reason
        return reasons

    async def _paused_reason(self, rule: AlertRule, authors: dict[Any, Any]) -> PausedRule | None:
        """Why ``rule`` is paused, or None: it acts with what its author can do now.

        The author is whoever saved it last (``updated_by``, else ``created_by``): the
        worker evaluated and notified with the sites they could reach when they saved
        it, after they were deactivated, demoted or lost a site's grant.
        Such a rule is not evaluated and the Alert Rules
        page says why, until an administrator saves it again (project decision
        2026-12-16, option (a): nothing fires beyond what a current user may see, and
        nothing stops silently). A rule no one authored (sample data, an import) is not
        paused. ``authors`` caches each author's answer within one pass or reply.

        A pattern rule over events nobody records is paused whoever wrote it: it looked
        active and could never fire (E548). So is one whose count or window is no number,
        as an older version could store it: it was left out with a line in the log (E1819).
        """
        if getattr(rule, "rule_type", None) == "pattern":
            why = never_counted(rule.conditions)
            if why is not None:
                return PausedRule(_NEVER_RECORDED_CODE, None, why)
            count = self._pattern_min_count(rule.conditions)
            if count is None or self._pattern_window_seconds(rule) is None:
                return PausedRule(_PATTERN_UNREADABLE_CODE, None, PATTERN_UNREADABLE)
        if str(rule.rule_type) in METRIC_RULE_TYPES and named_metric(rule.conditions) is None:
            return PausedRule(CONDITIONS_UNREADABLE, None)
        if str(rule.rule_type) == "threshold" and not threshold_reads(rule.conditions):
            return PausedRule(_COMPARISON_UNREADABLE_CODE, None, COMPARISON_UNREADABLE)
        if not await self._has_a_target(rule):
            return PausedRule(_TARGETS_GONE_CODE, None, TARGETS_GONE)
        author = getattr(rule, "updated_by", None) or getattr(rule, "created_by", None)
        if author is None:
            return None
        if author not in authors:
            authors[author] = await self._author_reach(author, rule.organization_id)
        grants = authors[author]
        if grants is False:
            return PausedRule("author_cannot_edit", None)
        if grants is None:
            return None
        sites = await self._resolve_scope_site_ids(rule)
        if sites is None:
            return PausedRule("author_lacks_all_sites", None)
        missing = sorted({site for site in sites if site not in grants}, key=str)
        if not missing:
            return None
        from app.models.core import Site

        names = dict(
            (
                await self.db.execute(
                    select(Site.id, Site.name).where(
                        Site.id.in_(missing), Site.deleted_at.is_(None)
                    )
                )
            ).all()
        )
        return PausedRule(
            "author_lacks_site", ", ".join(str(names.get(site, site)) for site in missing)
        )

    async def _has_a_target(self, rule: AlertRule) -> bool:
        """Whether any site, device or group the rule names is still there."""
        from app.models.core import Site
        from app.models.devices import Device
        from app.models.enterprise import DeviceGroup

        found = {
            "site": select(Site.id).where(Site.deleted_at.is_(None)),
            "device": select(Device.id).where(Device.deleted_at.is_(None)),
            "device_group": select(DeviceGroup.id),
        }.get(str(getattr(rule, "scope", None)))
        ids = _target_ids(rule) if found is not None else []
        if found is None or not ids:
            return True
        named = found.where(found.selected_columns[0].in_(ids)).limit(1)
        return await self.db.scalar(named) is not None

    async def _author_reach(self, author: Any, organization_id: Any) -> Any:
        """What a rule's author may change now: False when they may not edit alert rules
        of ``organization_id`` (gone, inactive, moved, their organization closed, or
        their role without ``alert:update``); None for every site; else the sites their
        grants let them change, as the Alert Rules page holds their edit to (a read
        grant sees its site and changes nothing there).

        Read in this session, the worker's own (see :func:`author_principal`)."""
        from app.core.site_access import reachable_site_ids
        from app.services.author_access import author_principal

        principal = await author_principal(self.db, author, organization_id)
        if principal is None or not principal.has_permission("alert:update"):
            return False
        return reachable_site_ids(principal, need="write")

    async def _resolve_scope_site_ids(self, rule: AlertRule) -> list[Any] | None:
        """resolve a rule's scope to the OWNING site_ids that must
        confine its evaluator data reads.

        ``None`` = no site restriction (scope == "organization"). A site, device or
        group scope that names nothing reads nothing (``[]``): it evaluated
        organization-wide. For ``site`` scope the scope_ids ARE the sites;
        for ``device`` / ``device_group`` scope we resolve the owning sites of
        those devices/groups (via the main DB), so an evaluator never reads beyond
        the rule's anchored sites. ``_verify_scope_ids`` (endpoint) already pins a
        site-limited author's scope_ids inside their grant, so this confines every
        rule they create to their granted sites — closing the prior gap where
        device/device_group/anomaly evaluators read ORG-WIDE rows. A non-empty
        scope that resolves to zero live sites returns ``[]`` (fail closed).
        """
        scope = getattr(rule, "scope", None)
        raw = getattr(rule, "scope_ids", None) or []
        ids: list[Any] = list(_target_ids(rule))
        sites: list[Any] | None = []  # unknown scope → fail closed (no rows)
        if scope == "organization" or scope is None:
            sites = None
        elif not raw:
            sites = []
        elif scope == "site":
            sites = ids
        elif scope == "device":
            from app.models.devices import Device

            rows = (await self.db.execute(select(Device.site_id).where(Device.id.in_(ids)))).all()
            sites = [r[0] for r in rows if r[0] is not None]
        elif scope == "device_group":
            from app.models.devices import Device
            from app.models.enterprise import DeviceGroup, DeviceGroupMembership

            # The group's site, and those of its members: one of another site was in the
            # group and never read (E1436).
            members = (
                select(Device.site_id)
                .join(DeviceGroupMembership, DeviceGroupMembership.device_id == Device.id)
                .where(DeviceGroupMembership.group_id.in_(ids), Device.deleted_at.is_(None))
            )
            rows = (
                await self.db.execute(
                    select(DeviceGroup.site_id).where(DeviceGroup.id.in_(ids)).union(members)
                )
            ).all()
            sites = [r[0] for r in rows if r[0] is not None]
        # The devices it reads, within those sites (``_resolve_scope_device_ids``).
        self._scope_devices[rule.id] = await self._resolve_scope_device_ids(rule, sites)
        return sites

    @staticmethod
    def _site_in(site_ids: list[Any] | None, site_col: Any) -> list[Any]:
        """Predicate confining ``site_col`` to ``site_ids``; no-op when None
        (org-wide). An empty list yields ``IN ()`` → no rows (fail closed)."""
        return [site_col.in_(site_ids)] if site_ids is not None else []

    # The metrics collector writes every five minutes. A window shorter than two
    # collections can fall between them and see nothing.
    _METRIC_WINDOW_FLOOR_SECONDS = 600
    # The widest gap between two readings that is still taken for one watch. A controller
    # synced less often says too little about the time between them to hold a duration.
    _READING_GAP_MAX_SECONDS = 7200

    async def _reading_gap(
        self, rule: AlertRule, metric: str, scope_sites: list[Any] | None
    ) -> int | None:
        """How old the latest reading of a device may be while its readings still come, for
        what the sync of its controller measures (processor, memory, temperature); None
        for the rest.

        Such a reading carries the time it was measured: the next is a sync interval and a
        look of the scheduler later, and is stored up to one collection after that. Read
        through a window of ten minutes it was gone for half of the time, a check every ten
        minutes could miss every one, and a breach never lasted a duration (E1385)."""
        slowest = await self._slowest_sync(rule, metric, scope_sites)
        if not slowest:
            return None
        sync = max(settings.CONTROLLER_SYNC_MIN_INTERVAL_SECONDS, slowest)
        # A minute for syncs that take unequally long.
        return min(sync + 2 * SYNC_LOOK_SECONDS + 60, self._READING_GAP_MAX_SECONDS)

    @staticmethod
    def _float_limit(operator: str, threshold: Any) -> tuple[str, float] | bool | None:
        """The comparison of a float reading with ``threshold`` as one with a float
        limit that answers alike for every reading: ``(operator, limit)``; True or False
        when every reading answers alike; None when the threshold is no number or the
        operator none. A fraction written as a float writes itself (``"0.1"``, ``"99.9"``)
        is that float, as the readings are. One written with more than a float
        holds, whole or not, is compared with its own value, through the floats on
        either side of it: read through a float it was another number
        (``>= 9007199254740993`` held for a reading of 9007199254740992;
        ``"90.000000000000001"`` read as 90, and a reading of exactly 90 held
        ``>=``:). Its text is read with ``Decimal``, however it writes the number
        (``"...993.0"``, ``"...993e0"`` and 4,301 leading zeros:)."""
        if operator not in (">", ">=", "<", "<=", "==", "!="):
            return None
        try:
            limit = float(threshold)
        except OverflowError:
            # An int past the largest float: compared with its own value below.
            limit = math.inf if threshold > 0 else -math.inf
        except (TypeError, ValueError):
            return None
        exact: Decimal | None = None
        if isinstance(threshold, int) and not isinstance(threshold, bool):
            exact = Decimal(threshold)
        elif isinstance(threshold, str):
            try:
                exact = Decimal(threshold)
            except InvalidOperation:
                exact = None
        if exact is None or not exact.is_finite():
            # A float threshold is its own value; a text read as infinite or NaN, as
            # before.
            return operator, limit
        if math.isfinite(limit) and (
            exact == Decimal(limit)
            or (exact != exact.to_integral_value() and exact == Decimal(repr(limit)))
        ):
            # The float itself, or a fraction written as the float writes itself. A
            # whole number is never taken for the float its text rounds to: Python
            # writes the float 1000000000000000128 as 1.0000000000000001e+18, which is
            # 1000000000000000100.
            return operator, limit
        if not math.isfinite(limit):
            # A finite number past the largest float, as text or as an int: above every
            # reading (each is a finite float) or below every one. Taken for no number,
            # a rule ``< 1e400`` was saved and never fired.
            past_top = exact > 0
            return {
                ">": not past_top,
                ">=": not past_top,
                "<": past_top,
                "<=": past_top,
                "==": False,
                "!=": True,
            }[operator]
        if Decimal(limit) < exact:
            below, above = limit, math.nextafter(limit, math.inf)
        else:
            below, above = math.nextafter(limit, -math.inf), limit
        between: dict[str, tuple[str, float] | bool] = {
            ">": (">=", above),
            ">=": (">=", above),
            "<": ("<=", below),
            "<=": ("<=", below),
            "==": False,
            "!=": True,
        }
        return between[operator]

    @staticmethod
    def _compare(value: float, operator: str, threshold: Any) -> bool:
        limit = AlertRuleService._float_limit(operator, threshold)
        if limit is None:
            return False
        if isinstance(limit, bool):
            return limit
        op, at = limit
        return {
            ">": value > at,
            ">=": value >= at,
            "<": value < at,
            "<=": value <= at,
            "==": value == at,
            "!=": value != at,
        }[op]

    async def _latest_metric_series(
        self,
        logdb_factory: Any,
        rule: AlertRule,
        metric: str,
        scope_sites: list[Any] | None,
        *,
        only: set[str] | None = None,
        where: Any | None = None,
        breaching: tuple[str, Any] | None = None,
        now: datetime | None = None,
    ) -> list[Any]:
        """Latest value of every series of ``metric`` in the rule's org and scope (at
        most :data:`LATEST_SERIES_READ` series), or of every series in ``only`` (read in
        batches: a held breach is never cut off), or of every series matching ``where``
        (no cap), or of every series whose latest value breaches ``breaching`` (operator
        and threshold; no cap). A series is :meth:`_series_key`."""
        if not metric:
            return []
        from app.models.analytics import MetricDataPoint

        window = max(rule.check_interval_seconds or 300, self._METRIC_WINDOW_FLOOR_SECONDS)
        gap = self._reading_gaps.get(rule.id)
        if gap:
            # Stored after a check with a time before it, a reading is for the next one.
            window = max(window + SYNC_LOOK_SECONDS, gap)
        now = now or datetime.now(UTC)
        points = (
            select(
                self._series_key(MetricDataPoint).label("series"),
                MetricDataPoint.value,
                MetricDataPoint.site_id,
                MetricDataPoint.device_id,
                MetricDataPoint.time,
            )
            .where(
                *self._metric_filters(
                    rule, metric, scope_sites, now - timedelta(seconds=window), now
                ),
                *([where] if where is not None else []),
            )
            .subquery()
        )

        def latest(*extra: Any) -> Any:
            return (
                select(
                    points.c.series,
                    points.c.value,
                    points.c.site_id,
                    points.c.device_id,
                    points.c.time,
                )
                .where(*extra)
                .distinct(points.c.series)
                .order_by(points.c.series, points.c.time.desc())
            )

        if breaching is not None:
            # The comparison outside the DISTINCT ON: inside, it would pick the latest
            # breaching sample of a series that has recovered since.
            last = latest().subquery()
            breach = self._breach_sql(last.c.value, *breaching)
            batches = [select(last).where(breach)] if breach is not None else []
        elif only is None:
            batches = [latest().limit(LATEST_SERIES_READ) if where is None else latest()]
        else:
            keys = sorted(only)
            batches = [
                latest(points.c.series.in_(keys[start : start + 1000]))
                for start in range(0, len(keys), 1000)
            ]
        rows: list[Any] = []
        try:
            async with logdb_factory() as logdb:
                for stmt in batches:
                    rows.extend((await logdb.execute(stmt)).all())
            return rows
        except Exception as exc:
            # Not "no samples": the rule is not marked evaluated and runs again at
            # the next pass (it used to skip a whole interval on an empty answer).
            raise AlertReadError(f"metric read failed ({type(exc).__name__})") from exc

    @staticmethod
    def _series_key(point: Any) -> Any:
        """One series: a device's (or a site's) metric with its labels. The labels hash
        alone made two devices recorded without labels one series (a high sample of one
        and a later one of the other held a duration neither held)."""
        return func.concat_ws(
            "|",
            func.coalesce(cast(point.device_id, Text), ""),
            func.coalesce(cast(point.site_id, Text), ""),
            func.coalesce(point.labels_hash, ""),
        )

    def _metric_filters(
        self,
        rule: AlertRule,
        metric: str,
        scope_sites: list[Any] | None,
        since: datetime,
        until: datetime,
    ) -> list[Any]:
        """The rule's org, metric, scope and samples from ``since`` to ``until`` (a
        sample stamped in the future is not a reading yet)."""
        from app.models.analytics import MetricDataPoint

        return [
            MetricDataPoint.organization_id == rule.organization_id,
            MetricDataPoint.metric_name == metric,
            MetricDataPoint.time >= since,
            MetricDataPoint.time <= until,
            self._finite(MetricDataPoint.value),
            *self._site_in(scope_sites, MetricDataPoint.site_id),
            *self._device_in(rule, MetricDataPoint.device_id),
        ]

    @staticmethod
    def _finite(column: Any) -> Any:
        """A sample that is a reading: PostgreSQL orders NaN above every number, so a
        NaN between two readings held a ``>`` duration neither held; infinity is no
        reading either."""
        return column.not_in([float("nan"), float("inf"), float("-inf")])

    def _device_in(self, rule: AlertRule, device_col: Any) -> list[Any]:
        """Predicate confining ``device_col`` to the devices the rule's scope names (a
        device or device-group scope); none for any other scope. Its sites alone let
        a rule for device A fire on device B at the same site."""
        devices = self._scope_devices.get(rule.id)
        return [] if devices is None else [self._any_of(device_col, devices, PG_UUID(as_uuid=True))]

    def _pattern_events(
        self, rule: AlertRule, event_type: str, scope_sites: list[Any] | None
    ) -> list[Any]:
        """The events a pattern rule counts, in both of its reads (the runs it reports
        and the window ending now): its organization's, of its event type, in its scope."""
        return [
            EventRecord.organization_id == rule.organization_id,
            EventRecord.event_type.like(event_type.replace("_", r"\_").replace("*", "%")),
            *self._site_in(scope_sites, EventRecord.site_id),
            *self._event_device_in(rule),
        ]

    def _event_device_in(self, rule: AlertRule) -> list[Any]:
        """``_device_in`` for events, which name their device in the payload; a camera
        event names its camera instead (``_typed_cameras``)."""
        devices = self._scope_devices.get(rule.id)
        if devices is None:
            return []
        device: Any = EventRecord.payload["device_id"].astext
        match = self._any_of(device, [str(d) for d in devices], Text)
        cameras = self._scope_cameras.get(rule.id)
        if cameras:
            camera = self._any_of(
                EventRecord.payload["camera_id"].astext, [str(c) for c in cameras], Text
            )
            match = or_(match, and_(device.is_(None), camera))
        return [match]

    @staticmethod
    def _breach_sql(column: Any, operator: str, threshold: Any) -> Any | None:
        """``_compare`` in SQL (:meth:`_float_limit`); None for a threshold that is not
        a number. Through :func:`_qualifying`: PostgreSQL orders NaN above every number,
        so ``< NaN`` held there and never in Python (G11-3, Medium 2)."""
        limit = _qualifying(AlertRuleService._float_limit(operator, threshold))
        if limit is None:
            return None
        if isinstance(limit, bool):
            return true() if limit else false()
        op, at = limit
        return {
            ">": column > at,
            ">=": column >= at,
            "<": column < at,
            "<=": column <= at,
            "==": column == at,
            "!=": column != at,
        }[op]

    # A breach is held while its samples keep coming at most this far apart (two
    # collections of the five-minute collector, so one missed collection is
    # tolerated; ``_reading_gap`` for what a sync measures); a longer gap ends it, and the
    # breach has to last the whole duration again before the rule fires.
    _SUSTAINED_GAP_SECONDS = 600

    async def _sustained_series(
        self,
        logdb_factory: Any,
        rule: AlertRule,
        metric: str,
        operator: str,
        threshold: Any,
        scope_sites: list[Any] | None,
        now: datetime | None = None,
    ) -> set[str]:
        """The series (:meth:`_series_key`) whose every sample over the last
        ``for_duration_seconds`` breaches the threshold: the run of breaching samples up
        to the latest one began at least that long ago, has no gap wider than
        :data:`_SUSTAINED_GAP_SECONDS`, and its latest sample is no older than that.

        The history read is the duration and two gaps: the latest sample may be a gap
        old, and the sample that proves the run's start may be a gap before the
        duration's start. The run begins after the latest sample that did not breach
        and at the latest sample that came more than a gap after the one before it, so
        an older stretch behind a long gap is never counted into it."""
        from app.models.analytics import MetricDataPoint as Point

        hit = self._breach_sql(Point.value, operator, threshold)
        if hit is None:
            return set()
        duration = int(rule.for_duration_seconds or 0)
        gap = max(self._SUSTAINED_GAP_SECONDS, self._reading_gaps.get(rule.id) or 0)
        now = now or datetime.now(UTC)
        since = now - timedelta(seconds=duration + 2 * gap)
        # Nothing from before the rule was made or last turned on: a breach held from
        # before fired a rule as it was turned on, on no reading since.
        # The run starts at a sample since then, so it is held for the whole
        # duration after it.
        active = self._active_since(rule)
        if active is not None:
            since = max(since, active)
        until = now
        series = self._series_key(Point)
        samples = (
            select(
                series.label("series"),
                Point.time.label("at"),
                hit.label("hit"),
                func.lag(Point.time).over(partition_by=series, order_by=Point.time).label("prev"),
            )
            .where(*self._metric_filters(rule, metric, scope_sites, since, until))
            .subquery()
        )
        # Per series, the latest sample that did not breach (the run starts after it)
        # and the latest sample that came more than a gap after the one before it (the
        # run starts at it).
        long_gap = samples.c.prev.isnot(None) & (
            func.extract("epoch", samples.c.at - samples.c.prev) > gap
        )
        marked = select(
            samples.c.series,
            samples.c.at,
            func.max(case((samples.c.hit.is_(False), samples.c.at)))
            .over(partition_by=samples.c.series)
            .label("miss"),
            func.max(case((long_gap, samples.c.at)))
            .over(partition_by=samples.c.series)
            .label("restart"),
        ).subquery()
        in_run = and_(
            or_(marked.c.miss.is_(None), marked.c.at > marked.c.miss),
            or_(marked.c.restart.is_(None), marked.c.at >= marked.c.restart),
        )
        began, latest = func.min(marked.c.at), func.max(marked.c.at)
        stmt = (
            select(marked.c.series, began, latest)
            .where(in_run)
            .group_by(marked.c.series)
            # Only the held series leave the database (row 23): every series with a
            # breach under way came back, one row each, a fleet's worth a check for a
            # rule over a busy metric, to be dropped below. The same two tests as
            # below, which stay.
            .having(
                latest - began >= timedelta(seconds=duration),
                latest >= now - timedelta(seconds=gap),
            )
        )
        try:
            async with logdb_factory() as logdb:
                rows = (await logdb.execute(stmt)).all()
        except Exception as exc:
            raise AlertReadError(f"sustained read failed ({type(exc).__name__})") from exc
        held: set[str] = set()
        for series, began, latest in rows:
            # The breach was seen from ``began`` to ``latest``, with no gap wider than
            # ``gap`` (a wider one starts the run again), and that span is the whole
            # duration: one high sample (or two close together) never is.
            if (latest - began).total_seconds() >= duration and (
                now - latest
            ).total_seconds() <= gap:
                held.add(series)
        return held

    async def _fire_for_series(
        self,
        rule: AlertRule,
        metric: str,
        operator: str,
        threshold: Any,
        series: list[Any],
    ) -> list[Alert]:
        fired: list[Alert] = []
        over = [row for row in series if self._compare(float(row[1]), operator, threshold)]
        gone = await self._gone_from_their_site({(row[3], row[2]) for row in over})
        about = await self._names_of(rule, {(row[3], row[2]) for row in over})
        for labels_hash, value, site_id, device_id, at in over:
            if (device_id, site_id) in gone:
                continue
            # With the sample's time: a series that stops reporting stops holding
            # the alert open once it has not breached for a day (row 51).
            self._saw_breach(
                self._generate_fingerprint(
                    rule, {"site_id": site_id, "device_id": device_id, "metric": metric}
                ),
                labels_hash,
                at,
            )
            alert = await self._fire_alert(
                rule,
                {
                    "site_id": site_id,
                    "device_id": device_id,
                    "metric": metric,
                    "measured_at": at,
                    "breach_series": labels_hash,
                    "message": self._about(
                        about[device_id, site_id],
                        _breach_in_words(metric, value, operator, threshold),
                    ),
                    "details": {
                        **about[device_id, site_id],
                        "metric": metric,
                        "value": value,
                        "threshold": threshold,
                        "operator": operator,
                        "observed_at": at.isoformat() if at else None,
                        "source": METRIC_SOURCE,
                    },
                },
            )
            if alert:
                fired.append(alert)
        return fired

    async def _names_of(
        self, rule: AlertRule, subjects: set[tuple[Any, Any]]
    ) -> dict[tuple[Any, Any], dict[str, str]]:
        """Of (device, site) pairs, the name an alert about it shows: its device's, or its
        site's where it names no device. None for a device that is not there any more.

        The message of an alert goes out alone, by mail or chat, under the title of the
        rule: with no name in it, three devices offline were three equal messages (E1754).
        """
        from app.core.tenancy import tenant_filter
        from app.models.core import Site

        def _id(value: Any) -> UUID | None:
            # An event names its device in its payload, in whatever text it was sent.
            try:
                return value if isinstance(value, UUID) else UUID(str(value))
            except ValueError:
                return None

        devices = {found for device, _site in subjects if device and (found := _id(device))}
        sites = {found for device, site in subjects if not device and (found := _id(site))}
        device_names = await self._device_names(rule, devices)
        site_names: dict[UUID, str] = {}
        if sites:
            rows = await self.db.execute(
                select(Site.id, Site.name).where(
                    self._any_of(Site.id, sites, PG_UUID(as_uuid=True)),
                    tenant_filter(Site, self._rule_owner(rule)),
                    Site.deleted_at.is_(None),
                )
            )
            site_names = {row.id: row.name for row in rows}
        names: dict[tuple[Any, Any], dict[str, str]] = {}
        for device, site in subjects:
            kind, known = ("device", device_names) if device else ("site", site_names)
            found = _id(device or site)
            name = known.get(found) if found is not None else None
            names[device, site] = {kind: name} if name else {}
        return names

    @staticmethod
    def _about(names: dict[str, str], message: str) -> str:
        """``message`` with the name (:meth:`_names_of`) before it, when there is one."""
        return ": ".join([*names.values(), message])

    async def _gone_from_their_site(self, readings: set[tuple[Any, Any]]) -> set[tuple[Any, Any]]:
        """Of (device, site) pairs, those of a device that was deleted or is at another
        site now: what it last sent from there is no reason for an alert any more."""
        ids = {device_id for device_id, _site in readings if device_id is not None}
        if not ids:
            return set()
        from app.models.devices import Device

        at = {
            device_id: None if deleted_at is not None else site_id
            for device_id, site_id, deleted_at in await self.db.execute(
                select(Device.id, Device.site_id, Device.deleted_at).where(
                    self._any_of(Device.id, ids, PG_UUID(as_uuid=True))
                )
            )
        }
        return {
            (device_id, site_id)
            for device_id, site_id in readings
            if device_id in at and (at[device_id] is None or site_id not in (None, at[device_id]))
        }

    async def evaluate_threshold_rule(
        self,
        rule: AlertRule,
    ) -> list[Alert]:
        """Evaluate a threshold rule against recent events."""
        conditions = rule.conditions
        metric = conditions.get("metric", "")
        operator = conditions.get("operator", ">")
        threshold = conditions.get("value", 0)

        logdb_factory = self._logdb_factory()
        if logdb_factory is None:
            logger.debug("Skipping threshold rule %s: LogDB not configured", rule.id)
            return []

        scope_sites = await self._resolve_scope_site_ids(rule)
        self._reading_gaps[rule.id] = await self._reading_gap(rule, metric, scope_sites) or 0

        # Metrics first. A threshold rule names a metric ("device.cpu_usage >
        # 90"), and metrics live in analytics.metric_data. This used to look
        # ONLY at EventRecord rows whose event_type LIKE-matched the metric
        # name with its underscores stripped ("%device.cpuusage%"), which
        # nothing publishes, so a CPU/memory/uptime/clients threshold could
        # never fire. The EventRecord path below stays as the fallback for a
        # name that is not a recorded metric.
        series = await self._latest_metric_series(logdb_factory, rule, metric, scope_sites)
        duration = int(rule.for_duration_seconds or 0)
        if series:
            await self._see_clear_metrics(
                logdb_factory, rule, metric, operator, threshold, scope_sites
            )
            # An alert the events raised is judged by events here too: once another
            # device reports the metric, this branch is taken on every check, and the
            # alert's own events must still be read.
            if await self._open_subjects(rule, *self._event_born(), limit=1):
                _, evidence, complete = await self._event_evidence(
                    logdb_factory, rule, metric, operator, threshold, scope_sites, fire=False
                )
                await self._see_clear_events(rule, evidence, complete=complete)
            if duration > 0:
                # Only a breach held for the whole duration fires, never one sample. The
                # held series and their latest samples from one snapshot: a batch
                # committed between two reads cleared one series and completed another,
                # and neither fired.
                # One clock for both reads too: a sample old enough to leave the
                # second read's window while the first ran was held and never fired
                # .
                now = datetime.now(UTC)
                async with _one_snapshot(logdb_factory) as snapshot:
                    held = await self._sustained_series(
                        snapshot, rule, metric, operator, threshold, scope_sites, now=now
                    )
                    # The held series' own latest samples: the read above stops at 1000
                    # series, and a held breach past them was never fired.
                    series = (
                        await self._latest_metric_series(
                            snapshot, rule, metric, scope_sites, only=held, now=now
                        )
                        if held
                        else []
                    )
            elif len(series) >= LATEST_SERIES_READ:
                # The read above may have stopped at its cap: a device past it never
                # raised an alert (E978).
                series = await self._latest_metric_series(
                    logdb_factory, rule, metric, scope_sites, breaching=(operator, threshold)
                )
            return await self._fire_for_series(rule, metric, operator, threshold, series)
        if duration > 0:
            # The event fallback below sees single events, so it cannot hold a
            # duration: a rule that asks for one fires from recorded metrics only.
            return []

        events, evidence, complete = await self._event_evidence(
            logdb_factory, rule, metric, operator, threshold, scope_sites, fire=True
        )
        readings = self._event_readings(rule, events, metric, operator, threshold)
        about = await self._names_of(
            rule,
            {
                (str((event.payload or {}).get("device_id") or ""), event.site_id)
                for event, _value, _subject, matched in readings
                if matched
            },
        )
        fired: list[Alert] = []
        # Fires from the first EVENT_FIRE_READ events, as it always did; the clear
        # judgement below counts them all (500 or more
        # events a check were never judged;, High 4: nor 20,000 or more).
        for event, value, _subject, matched in readings:
            if matched:
                device_id = (event.payload or {}).get("device_id")
                names = about[str(device_id or ""), event.site_id]
                alert = await self._fire_alert(
                    rule,
                    {
                        "site_id": event.site_id,
                        "device_id": device_id,
                        "metric": metric,
                        "message": self._about(
                            names, _breach_in_words(metric, value, operator, threshold)
                        ),
                        "details": {
                            **names,
                            "metric": metric,
                            "value": value,
                            "threshold": threshold,
                            "operator": operator,
                            "event_id": str(event.id),
                        },
                    },
                )
                if alert:
                    fired.append(alert)
        await self._see_clear_events(rule, evidence, complete=complete)
        return fired

    async def _event_evidence(
        self,
        logdb_factory: Any,
        rule: AlertRule,
        metric: str,
        operator: str,
        threshold: Any,
        scope_sites: list[Any] | None,
        *,
        fire: bool,
    ) -> tuple[list[Any], dict[str, tuple[bool, bool]], bool]:
        """From one snapshot of the check's window: the events it fires from (the first
        :data:`EVENT_FIRE_READ`, when ``fire``), each subject's evidence (whether a
        reading breached, whether every reading was clear) and whether that judged
        every reading.

        The judgement is counted in the database, so a rule with any number of events a
        check can recover (G11-3; gate 11, High 4: past 20,000 it never did).
        A JSON number is judged there as :func:`_judge_reading` judges it once decoded:
        rounded to the nearest float, and no finite reading past the float range. Text
        and true/false are read and judged here, up to :data:`EVENT_TEXT_VALUES_MAX`
        distinct ones. One snapshot and one clock for every read (High 3)."""
        now = datetime.now(UTC)
        where = self._metric_event_filter(rule, metric, scope_sites, now=now)
        value: Any = EventRecord.payload["value"]
        device: Any = EventRecord.payload["device_id"]
        number = cast(value, Numeric)
        past_range = func.abs(number) >= _FLOAT_INF_EDGE
        as_float = case(
            (func.abs(number) <= _FLOAT_ZERO_EDGE, literal(0.0, DOUBLE_PRECISION)),
            else_=cast(number, DOUBLE_PRECISION),
        )
        # CASE keeps the float cast from a number past the range (it would raise).
        compared = self._breach_sql(as_float, operator, threshold)
        if compared is None:
            # No comparison (a threshold edited to no number, an unknown operator):
            # nothing fires and nothing is judged clear; the path's earlier clear marks
            # go, as when the comparison raised (G11-3, High 1: it read clear).
            return [], {}, False
        breach = case((past_range, false()), else_=compared)
        numbers = (
            select(
                EventRecord.site_id,
                device,
                func.count().filter(past_range),
                func.bool_or(breach),
            )
            .where(*where, func.jsonb_typeof(value) == "number")
            # By position: each JSON key is a bound parameter of its own, so the same
            # expression written twice is not the same to PostgreSQL.
            .group_by(literal_column("1"), literal_column("2"))
        )
        spelled_kinds = func.jsonb_typeof(value).in_(("string", "boolean"))
        spelled: Any = (
            select(value).where(*where, spelled_kinds).distinct().limit(EVENT_TEXT_VALUES_MAX + 1)
        )
        async with logdb_factory() as logdb:
            await logdb.connection(execution_options={"isolation_level": "REPEATABLE READ"})
            events: list[Any] = []
            if fire:
                first = self._metric_events(rule, metric, scope_sites, now=now)
                events = list((await logdb.execute(first.limit(EVENT_FIRE_READ))).scalars().all())
            counted = (await logdb.execute(numbers)).all()
            texts = [raw for (raw,) in (await logdb.execute(spelled)).all()]
            complete = len(texts) <= EVENT_TEXT_VALUES_MAX
            # Each distinct value judged once; each subject then counted against them
            # (G11-3, High 2: the cap counted subject and value pairs, so 1,001
            # devices reporting "20" cut the judgement off).
            kinds: dict[str, list[Any]] = {"breach": [], "broken": [], "reading": []}
            for raw in texts[:EVENT_TEXT_VALUES_MAX]:
                reading = _judge_reading(raw, operator, threshold)
                if reading is None:
                    continue
                kinds["reading"].append(raw)
                if reading[1] is True:
                    kinds["breach"].append(raw)
                elif reading[1] is None:
                    kinds["broken"].append(raw)
            by_subject: list[Any] = []
            if complete and kinds["reading"]:

                def among(name: str) -> Any:
                    return value == any_(literal(kinds[name], ARRAY(PG_JSONB)))

                by_subject = list(
                    (
                        await logdb.execute(
                            select(
                                EventRecord.site_id,
                                device,
                                func.bool_or(among("breach")),
                                func.bool_or(among("broken")),
                                func.bool_or(among("reading")),
                            )
                            .where(*where, spelled_kinds)
                            .group_by(literal_column("1"), literal_column("2"))
                        )
                    ).all()
                )

        evidence: dict[str, tuple[bool, bool]] = {}

        def judged(site_id: Any, device_id: Any, breached: bool, clear: bool) -> None:
            subject = self._generate_fingerprint(
                rule, {"site_id": site_id, "device_id": device_id, "metric": metric}
            )
            was_breached, was_clear = evidence.get(subject, (False, True))
            evidence[subject] = (was_breached or breached, was_clear and clear)

        for site_id, device_id, past, breached in counted:
            judged(site_id, device_id, bool(breached), not past and not breached)
        for site_id, device_id, breached, broken, read in by_subject:
            if read:
                judged(site_id, device_id, bool(breached), not breached and not broken)
        return events, evidence, complete

    def _metric_event_filter(
        self, rule: AlertRule, metric: str, scope_sites: list[Any] | None, *, now: datetime
    ) -> list[Any]:
        """The conditions of the events that carry a reading of ``metric`` in the
        check's window ending ``now`` (one stamped later is not a reading yet)."""
        cutoff = now - timedelta(seconds=rule.check_interval_seconds or 300)
        return [
            EventRecord.organization_id == rule.organization_id,
            EventRecord.__table__.c.timestamp >= cutoff,
            EventRecord.__table__.c.timestamp <= now,
            EventRecord.event_type.like(f"%{metric.replace('%', '').replace('_', '')}%"),
            *self._site_in(scope_sites, EventRecord.site_id),
            *self._event_device_in(rule),
        ]

    def _metric_events(
        self, rule: AlertRule, metric: str, scope_sites: list[Any] | None, *, now: datetime
    ) -> Any:
        """The query for those events, oldest first."""
        at = EventRecord.__table__.c.timestamp
        return (
            select(EventRecord)
            .where(*self._metric_event_filter(rule, metric, scope_sites, now=now))
            .order_by(at, EventRecord.id)
        )

    def _event_readings(
        self, rule: AlertRule, events: list[Any], metric: str, operator: str, threshold: Any
    ) -> list[tuple[Any, float, str, bool | None]]:
        """Each event with a reading: the event, its value, its subject's fingerprint,
        and whether it breaches (None: not a finite number)."""
        readings: list[tuple[Any, float, str, bool | None]] = []
        for event in events:
            payload_data: dict[str, Any] = event.payload or {}
            reading = _judge_reading(payload_data.get("value"), operator, threshold)
            if reading is None:
                continue
            subject = self._generate_fingerprint(
                rule,
                {
                    "site_id": event.site_id,
                    "device_id": payload_data.get("device_id"),
                    "metric": metric,
                },
            )
            readings.append((event, reading[0], subject, reading[1]))
        return readings

    async def _see_clear_events(
        self,
        rule: AlertRule,
        evidence: dict[str, tuple[bool, bool]],
        *,
        complete: bool,
    ) -> None:
        """The check's events are the evidence (:meth:`_event_evidence`): a subject with
        a reading that breaches was seen breach; one whose every reading in the window
        is clear was seen clear. A judgement cut off is no evidence: the event path's
        open alerts lose any earlier clear mark, as a reading past the cut may breach
        (gate 11, High 4). Clear marks go to the event path's own alerts only:
        one born with its series is judged by their samples, and one the metric path
        fired without them resolves by hand."""
        for subject, (breached, _clear) in evidence.items():
            if breached:
                self._saw_breach(subject)
        if not complete:
            # Every one of the path's open alerts, in one statement
            # (a list of them stopped at 1,000).
            await self._drop_clear_marks(rule.id, *self._event_born())
            return
        own = {
            fingerprint
            for fingerprint, _, _ in await self._open_subjects(rule, *self._event_born())
        }
        self._clear_seen.update(
            (_BY_EVENTS, subject)
            for subject, (_breached, clear) in evidence.items()
            if clear and subject in own
        )

    def _event_born(self) -> list[Any]:
        """The conditions of an alert the event path raised: no series recorded, not
        fired by the metric path."""
        return [~self._series_recorded(), ~func.coalesce(self._metric_born(), False)]

    async def evaluate_pattern_rule(
        self,
        rule: AlertRule,
        *,
        now: datetime | None = None,
    ) -> list[Alert]:
        """Evaluate a pattern rule against event counts.

        The rule counts events over its own window (``conditions.time_window_seconds``;
        the check interval for a rule without one). Every window that ends after the
        previous check is counted, so a burst between two checks is seen whatever the
        window and the cadence are.
        """
        conditions = rule.conditions
        event_type = conditions.get("event_type", "")
        min_count = self._pattern_min_count(conditions)
        if min_count is None:
            logger.warning("Skipping pattern rule %s: its min_count is not a number", rule.id)
            return []
        window = self._pattern_window_seconds(rule)
        if window is None:
            logger.warning(
                "Skipping pattern rule %s: its time_window_seconds is not a positive number",
                rule.id,
            )
            return []

        logdb_factory = self._logdb_factory()
        if logdb_factory is None:
            logger.debug("Skipping pattern rule %s: LogDB not configured", rule.id)
            return []

        # The check's own time (``evaluate_rule`` saves it as the check time): the
        # coverage kept below and the next check's range are measured from one clock.
        now = now or datetime.now(UTC)
        interval = int(rule.check_interval_seconds or 300)
        # A rule never checked counts from when it was made (taken as checked one
        # cadence ago, a rule whose first checks failed lost what came before). A long
        # pause is caught up for an hour or two cadences, whichever is longer: an hour
        # cut a two-hour rule's own interval short.
        since = (
            rule.last_evaluated_at
            or getattr(rule, "created_at", None)
            or now - timedelta(seconds=interval)
        )
        # Two cadences of the longest interval in force since the last check, too: an
        # interval shortened before a check was due (two hours to one minute, 110
        # minutes after the last check) caught up only the new hour and lost a burst of
        # the interval the rule was still owed, and so did
        # one saved longer and shortened again between two checks.
        owed = max(interval, int(getattr(rule, "owed_interval_seconds", None) or 0))
        since = max(since, now - timedelta(seconds=max(self._PATTERN_CATCH_UP_SECONDS, 2 * owed)))
        # Events are stamped before they are committed (camera alarms are committed a
        # batch at a time): windows ending up to _PATTERN_LATE_SECONDS before the last
        # check are counted again, and a run already reported is not reported again
        # (the runs on the newest alert of the site, ``_reported_runs``).
        since -= timedelta(seconds=self._PATTERN_LATE_SECONDS)
        # A range a check could not judge (an old alert's events not read, its floor
        # holding back the runs within the lateness allowance before it) is read again
        # until a check judges it. Read once, the next check began after it, and a burst
        # committed late there that the old alert never reported was lost once its
        # events could be read (High). No further back than a long pause is
        # caught up.
        owed_marks = await self._owed_marks(rule)
        # Where a range is owed, only the site whose old alert owes it reads it again:
        # read for every site, a daily rule's range owed for more than a day reached a
        # burst another site had reported, kept on its alert no longer (a day past its
        # end), and reported it a second time (F83).
        owing: dict[Any, datetime] = {}
        if owed_marks:
            # A cadence further back than this check's catch-up, and the lateness
            # allowance twice: a range is owed by a check a cadence ago, from as far
            # back as that check read and the allowance before it. Cut at this check's
            # catch-up, one failed read and one good check lost a burst there (an hourly
            # rule: owed from fifteen minutes before an old floor at T+65 minutes, read
            # at T+125 from ten minutes before it;, High). A range owed for
            # longer (its old alert's events unread check after check) is let go.
            reach = now - timedelta(
                seconds=max(self._PATTERN_CATCH_UP_SECONDS, 2 * owed)
                + owed
                + 2 * self._PATTERN_LATE_SECONDS
            )
            if min(owed_marks.values()) < reach:
                logger.info(
                    "Pattern rule %s: a range held back under an old alert's floor is past "
                    "the catch-up and is not read again",
                    rule.id,
                )
            owing = {
                site: max(mark, reach)
                for site, mark in owed_marks.items()
                if max(mark, reach) < since
            }
        # Nothing from before the rule existed or was last turned on: a new rule, or
        # one turned on again, does not report a burst from before.
        active = self._active_since(rule)

        def _from(start: datetime) -> tuple[datetime, bool]:
            # A window ending at the activation itself counts (nothing counted it
            # before); one ending at the previous check's range was counted by that check.
            if active is None:
                return start, False
            return max(start, active), start <= active

        since, from_activation = _from(since)
        owing_from = {site: _from(start) for site, start in owing.items()}
        # Each site's range: its own where it owes one.
        site_since = {site: start for site, (start, _) in owing_from.items()}
        lowest = min([since, *site_since.values()])
        # The events counted: a window ending after ``since`` reaches a window back, but
        # never to an event from before the rule (two of those and one after it fired).
        earliest = lowest - timedelta(seconds=window)
        if active is not None:
            earliest = max(earliest, active)
        scope_sites = await self._resolve_scope_site_ids(rule)
        at = EventRecord.__table__.c.timestamp
        stmt = self._runs_statement(
            [at >= earliest, at <= now, *self._pattern_events(rule, event_type, scope_sites)],
            window,
            min_count,
            since,
            inclusive=from_activation,
            sites_from=owing_from,
        )

        async with logdb_factory() as logdb:
            result = await logdb.execute(stmt)
            rows = result.all()
        fired: list[Alert] = []
        runs_by_site: dict[Any, list[tuple[datetime, datetime, int]]] = {}
        for site_id, first, last, most in rows:
            runs_by_site.setdefault(site_id, []).append((first, last, int(most)))
        await self._see_pattern_window(
            logdb_factory, rule, event_type, min_count, window, scope_sites, now
        )

        # One budget for every read of old alerts' events in this check, each site's
        # gathering and the newest alert's history after it: each site's gathering took
        # a budget of its own, and the history was read after it with none, so a
        # stalled LogDB held the rule's lock as long as it stalled (12-18 recheck).
        still_owed: list[Any] = []
        # Whether a range may be owed after this check (:meth:`_legacy_history_left`),
        # read before the check fires anything (an alert just fired has no record yet,
        # and reads as an old one) and only where a record is written; None until then.
        replay: bool | None = None
        with self._bounded_legacy_reads():
            if self._legacy_scopes is not None:
                self._legacy_scopes.setdefault(rule.id, scope_sites)
            for site_id, runs in runs_by_site.items():
                fingerprint = self._generate_fingerprint(
                    rule, {"site_id": site_id, "event_type": event_type}
                )
                site_from = site_since.get(site_id, since)
                await self._gather_spellings(
                    rule, site_id, fingerprint, event_type, now, window, keep_from=site_from
                )
                newest = await self._newest_alert(rule, fingerprint)
                reported, kept = await self._kept_history(rule, newest, now, keep_after=site_from)
                # Only windows not reported yet (or held back) count, and the count told is
                # theirs: a run reported before is not reported again, whenever its events
                # were committed, and an older run committed late is still new.
                new = [run for run in runs if not self._run_reported(run, reported, window)]
                # A run held back as the same burst, grown past what was recorded, is
                # recorded as far as it now reaches, with the time of the check that
                # reported the burst: remembered only as first reported, the burst's later
                # windows read as a new one once the windows joining them fell out of the
                # checks' reach, and it was reported again.
                extended = self._extended_runs(runs, reported, window)
                # A reported burst grown past the count its alert told, read now with
                # events committed since: the alert shows the most it reached
                # (``peak_count``); the count it told stays (row 17). The alert of each
                # reported run is the one its reporting check fired or counted it on.
                run_alerts = self._run_alerts(newest)
                told_now = set(new)
                grown = self._grown_peaks(
                    [run for run in runs if run not in told_now], reported[1], window, run_alerts
                )
                # Runs held back under an old alert's floor whose events were not read:
                # within the lateness allowance before it, a run may be one that alert
                # never reported (committed after its check). The next checks read the
                # allowance again until one can tell (``pattern_owed_from``).
                held_floor = reported[0] if not kept else None
                owed_from: datetime | None = None
                if held_floor is not None:
                    allowance = held_floor - timedelta(seconds=self._PATTERN_LATE_SECONDS)
                    if any(allowance < last <= held_floor for _, last, _ in runs):
                        owed_from = allowance
                # The count the old floor's check told, read before this check fires: a
                # burst counted on that alert while open raised its occurrences, the
                # count read after it was no longer told and none was kept, and its own
                # burst was reported again once its events could be read. With
                # the longest interval in force: read later over a shorter one, the burst
                # of events committed late was taken for the one told and lost (
                # High). One it carries already keeps its own interval: no later edit of
                # the cadence changes what that count was told over.
                told_here: list[Any] | None = None
                if held_floor is not None and newest is not None:
                    told = self._told_of(newest, held_floor)
                    if told is not None:
                        carried = self._carried_told(newest, held_floor)
                        carried_over = carried[1] if carried is not None else None
                        over = carried_over if carried_over is not None else float(owed)
                        told_here = [told, held_floor.isoformat(), over]
                if replay is None and (new or extended or owed_from is not None):
                    replay = bool(owed_marks) or await self._legacy_history_left(rule, lowest)
                if new:
                    count = max(most for _, _, most in new)
                    about = (await self._names_of(rule, {(None, site_id)}))[None, site_id]
                    alert = await self._fire_alert(
                        rule,
                        {
                            "site_id": site_id,
                            "event_type": event_type,
                            "message": self._about(
                                about,
                                f"{count} events matching '{event_type}' (threshold: {min_count})",
                            ),
                            "details": {
                                **about,
                                "event_type": event_type,
                                "event_count": count,
                                "min_count": min_count,
                            },
                        },
                    )
                else:
                    alert = None
                if alert is not None and new:
                    # Counted on an open alert that told fewer (a burst bigger than the
                    # one it fired on): its peak too.
                    shown = (alert.details or {}).get("event_count")
                    if isinstance(shown, int) and not isinstance(shown, bool) and count > shown:
                        grown[str(alert.id)] = max(grown.get(str(alert.id), 0), count)
                for alert_id, peak in sorted(grown.items()):
                    await self._raise_peak(alert_id, peak, now)
                if new or extended or owed_from is not None:
                    # Remembered where the next check reads it, the site's newest alert
                    # (the one just fired, or the newest before), whichever alert the
                    # occurrence was counted on: written to an older open alert, a newer
                    # resolved one went on being read and the burst was reported again.
                    # Merged in the database: what another session wrote meanwhile (a
                    # resolution's pending announcement) is kept.
                    marked = await self._newest_alert(rule, fingerprint)
                    if marked is not None:
                        # Kept as far back as a range still owed is read again: a range
                        # owed after this check begins no earlier than the lateness
                        # allowance before where it read from. Kept only from this check's
                        # time, a daily rule's burst five minutes after an old floor, a
                        # day old when reported, was dropped as it was recorded, and the
                        # next check, reading the range owed again, reported it a second
                        # time (High).
                        keep_after = now - timedelta(seconds=self._PATTERN_LATE_SECONDS)
                        if replay:
                            keep_after = min(
                                keep_after, lowest - timedelta(seconds=self._PATTERN_LATE_SECONDS)
                            )
                        record = self._runs_record(
                            reported,
                            new,
                            keep_after,
                            now,
                            window,
                            extended,
                            # Still the old alerts' where their events were not read:
                            # their floor stands, and is not taken for one a check kept.
                            # Cleared, it was trusted from then on, and a burst committed
                            # late before it that they never reported was lost (12-18
                            # , High).
                            legacy=not kept,
                            floor_before=now - timedelta(seconds=self._PATTERN_LATE_SECONDS),
                        )
                        if told_here is not None:
                            # The count the old floor's check told goes with the floor
                            # onto a newer alert (:meth:`_told_of`), read above.
                            record["pattern_told"] = told_here
                        # The alert of each run kept, by its reporting check's time; the
                        # runs this check reported are this alert's.
                        if alert is not None:
                            run_alerts[now.isoformat()] = (str(alert.id), count)
                        kept_at = {item[2] for item in record["pattern_runs"]}
                        record[PATTERN_RUN_ALERTS_KEY] = {
                            at: [alert_id, told]
                            for at, (alert_id, told) in sorted(run_alerts.items())
                            if at in kept_at
                        }
                        if owed_from is not None:
                            record["pattern_owed_from"] = owed_from.isoformat()
                            still_owed.append(marked.id)
                        await self.db.execute(
                            update(Alert)
                            .where(Alert.id == marked.id)
                            .values(extra_metadata=_with_metadata(literal(record, PG_JSONB)))
                            .execution_options(synchronize_session=False)
                        )
                    if alert:
                        fired.append(alert)

        if owed_marks:
            # A range owed was read again above: judged now, or owed again (marked above).
            # The other marks go, those of sites with no run in it too.
            owed_where = [
                Alert.rule_id == rule.id,
                Alert.extra_metadata.has_key("pattern_owed_from"),
            ]
            if still_owed:
                owed_where.append(Alert.id.not_in(still_owed))
            await self.db.execute(
                update(Alert)
                .where(*owed_where)
                .values(
                    extra_metadata=Alert.extra_metadata.op("-", return_type=PG_JSONB)(
                        literal("pattern_owed_from", type_=Text)
                    )
                )
                .execution_options(synchronize_session=False)
            )
        # The longest interval in force stays owed while an old alert's history is not
        # counted: what its count was told over is judged by it (:meth:`_kept_history`,
        # the interval carried with the count), and so is how far back a range owed is
        # read. Lowered by a check that read nothing at the old alert's site (an empty
        # check after the cadence was shortened from five minutes to one), the count was
        # carried over one minute, three events committed late were taken for the three
        # told, and their burst was lost; lowered after the check that marked a range
        # owed, the next check began past it (High). Only while the next check
        # can still read such a history.
        if owed > interval and await self._legacy_history_left(
            rule, now - timedelta(seconds=self._PATTERN_LATE_SECONDS)
        ):
            self._pattern_owed_kept = owed
        return fired

    async def _legacy_history_left(self, rule: AlertRule, after: datetime) -> bool:
        """Whether the newest pattern alert of a subject of ``rule`` (as
        :meth:`_newest_alert` takes it, the greater id of two fired at once) still holds
        a history from before 27.01 that no check has counted (:meth:`_kept_by_checks`)
        and that a check reading from ``after`` may read: a range owed on it, or a last
        occurrence after ``after`` (its floor is no later). Only pattern alerts (the
        count they told, ``event_count``): an event-born alert of the rule as a threshold
        rule, never counted by a pattern check, kept its daily cadence owed for good once
        the rule was made a one-minute pattern, and so did an old alert no check reads
        any more."""
        from sqlalchemy.orm import aliased

        newer = aliased(Alert)
        stmt = (
            select(Alert.id)
            .where(
                Alert.rule_id == rule.id,
                Alert.details.has_key("event_count"),
                *self._event_born(),
                or_(
                    ~Alert.extra_metadata.has_key("pattern_runs"),
                    Alert.extra_metadata.contains({"pattern_legacy": True}),
                ),
                or_(
                    Alert.extra_metadata.has_key("pattern_owed_from"),
                    func.coalesce(Alert.last_occurrence_at, Alert.fired_at) > after,
                ),
                ~select(newer.id)
                .where(
                    newer.rule_id == rule.id,
                    newer.fingerprint == Alert.fingerprint,
                    or_(
                        newer.fired_at > Alert.fired_at,
                        and_(newer.fired_at == Alert.fired_at, newer.id > Alert.id),
                    ),
                )
                .exists(),
            )
            .limit(1)
        )
        return (await self.db.execute(stmt)).first() is not None

    @staticmethod
    def _runs_statement(
        where: list[Any],
        window: float,
        min_count: int,
        since: datetime,
        *,
        inclusive: bool,
        sites_from: dict[Any, tuple[datetime, bool]] | None = None,
    ) -> Select[*tuple[Any, ...]]:
        """The runs of a pattern's windows that reach ``min_count``, per site (its first
        and last window end, its largest count), over the events ``where`` selects: the
        windows ending after ``since`` (at it too when ``inclusive``), or after the start
        ``sites_from`` gives a site (with whether at it too)."""
        at = EventRecord.__table__.c.timestamp
        # Events in the window that ends at each event (``window`` is a validated int).
        counted = (
            select(
                EventRecord.site_id.label("site_id"),
                at.label("at"),
                literal_column(
                    'count(*) OVER (PARTITION BY site_id ORDER BY "timestamp" '
                    f"RANGE BETWEEN INTERVAL '{window:.6f} seconds' PRECEDING AND CURRENT ROW)"
                ).label("cnt"),
            )
            .where(*where)
            .subquery()
        )
        # The windows that reach the count, per site, as runs: window ends no more
        # than one window apart are one run (its first and last end, its largest count).
        qualifying = (
            select(
                counted.c.site_id,
                counted.c.at,
                counted.c.cnt,
                func.lag(counted.c.at)
                .over(partition_by=counted.c.site_id, order_by=counted.c.at)
                .label("prev"),
            )
            .where(
                AlertRuleService._windows_from(counted, since, inclusive, sites_from or {}),
                counted.c.cnt >= min_count,
            )
            .subquery()
        )
        apart = or_(
            qualifying.c.prev.is_(None),
            qualifying.c.at - qualifying.c.prev > timedelta(seconds=window),
        )
        numbered = select(
            qualifying.c.site_id,
            qualifying.c.at,
            qualifying.c.cnt,
            func.sum(case((apart, 1), else_=0))
            .over(partition_by=qualifying.c.site_id, order_by=qualifying.c.at)
            .label("run"),
        ).subquery()
        return (
            select(
                numbered.c.site_id,
                func.min(numbered.c.at),
                func.max(numbered.c.at),
                func.max(numbered.c.cnt),
            )
            .group_by(numbered.c.site_id, numbered.c.run)
            .order_by(numbered.c.site_id, func.min(numbered.c.at))
        )

    @staticmethod
    def _windows_from(
        counted: Any,
        since: datetime,
        inclusive: bool,
        sites_from: dict[Any, tuple[datetime, bool]],
    ) -> Any:
        """The windows of ``counted`` a check counts: ending after ``since`` (at it too
        when ``inclusive``), or after the start ``sites_from`` gives their site."""

        def _after(start: datetime, at_too: bool) -> Any:
            return counted.c.at >= start if at_too else counted.c.at > start

        if not sites_from:
            return _after(since, inclusive)
        site = counted.c.site_id
        return or_(
            and_(*(site.is_distinct_from(s) for s in sites_from), _after(since, inclusive)),
            *(
                and_(site.is_not_distinct_from(s), _after(start, at_too))
                for s, (start, at_too) in sites_from.items()
            ),
        )

    async def _newest_alert(self, rule: AlertRule, fingerprint: str) -> Alert | None:
        """The rule's newest alert with this fingerprint, whatever its status, as
        committed (not as this session loaded it before the rule's lock was taken). Of
        two fired at the same time, the one with the greater id, every time: either
        one, a run recorded on one was read from the other by a later check and
        reported again."""
        return (
            await self.db.execute(
                select(Alert)
                .where(Alert.rule_id == rule.id, Alert.fingerprint == fingerprint)
                .order_by(Alert.fired_at.desc(), Alert.id.desc())
                .limit(1)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()

    @staticmethod
    def _reported_runs(
        alert: Alert | None,
    ) -> tuple[datetime | None, list[tuple[datetime, datetime, datetime]]]:
        """What the newest alert of a site says was reported: runs of windows (first
        and last end, and the time of the check that reported them; a run kept before
        that time was kept takes its last end), and a floor at or before which every
        window counts as reported (for an alert raised before runs were kept, its last
        occurrence: what it reported reached that far; a record of such alerts keeps it
        until their runs are counted, :meth:`_runs_record`)."""
        if alert is None:
            return None, []
        return AlertRuleService._history(
            alert.extra_metadata or {}, alert.last_occurrence_at or alert.fired_at
        )

    @staticmethod
    def _history(
        meta: dict[str, Any], old_floor: datetime | None
    ) -> tuple[datetime | None, list[tuple[datetime, datetime, datetime]]]:
        """:meth:`_reported_runs` of an alert's metadata; ``old_floor`` is the floor of an
        alert raised before runs were kept (its last occurrence)."""

        def _at(raw: Any) -> datetime | None:
            try:
                parsed = datetime.fromisoformat(str(raw))
            except (TypeError, ValueError):
                return None
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)

        runs: list[tuple[datetime, datetime, datetime]] = []
        for item in meta.get("pattern_runs") or []:
            if isinstance(item, list) and len(item) in (2, 3):
                first, last = _at(item[0]), _at(item[1])
                seen = _at(item[2]) if len(item) == 3 else last
                if first is not None and last is not None:
                    runs.append((first, last, max(seen or last, last)))
        floor = _at(meta["pattern_floor"]) if meta.get("pattern_floor") else None
        if "pattern_runs" not in meta:
            floor = old_floor
        return floor, runs

    @staticmethod
    def _pattern_min_count(conditions: dict[str, Any]) -> int | None:
        """The count a pattern fires at: 1 when the rule names none (no ``min_count``).
        A stored count that is not a whole number (the API takes whole numbers from 1
        now) is rounded up, never down (3.5 fired on three); one that is no number at
        all, null included, is None, and the rule is not counted (it fired on one)."""
        if "min_count" not in conditions:
            return 1
        value = AlertRuleService._stored_number(conditions["min_count"])
        if value is None:
            return None
        # Past any count a window can hold: the rule never fires, and the number stays
        # one PostgreSQL can compare.
        value = min(value, Decimal(_PATTERN_COUNT_MAX))
        return max(int(value.to_integral_value(rounding=ROUND_CEILING)), 1)

    @staticmethod
    def _stored_number(raw: Any) -> Decimal | None:
        """A number stored in a rule's conditions, read exactly: a numeric string as
        written, never through a float first (``"59.999999999999999"`` read as 60.0 was
        widened before it was rounded down, and ``"3.0000000000000001"`` read as three
        fired on three). None for anything that is no finite
        number, null and booleans included."""
        if raw is None or isinstance(raw, bool):
            return None
        try:
            if isinstance(raw, int):
                value = Decimal(raw)
            elif isinstance(raw, float):
                value = Decimal(repr(raw))
            elif isinstance(raw, str):
                text = raw.strip()
                # Only a number's text: Decimal drops every underscore, and "1_" read as
                # 1 fired a rule skipped before. Python's own
                # reader refuses it; the value is still read exactly.
                float(text)
                value = Decimal(text)
            else:
                return None
        except (InvalidOperation, ValueError):
            return None
        return value if value.is_finite() else None

    @staticmethod
    def _run_reported(
        run: tuple[datetime, datetime, int],
        reported: tuple[datetime | None, list[tuple[datetime, datetime, datetime]]],
        window: float,
    ) -> bool:
        """True when ``run`` holds nothing new: it ends at or before the floor, or of
        the reported runs it reaches, the one it continues (:meth:`_run_continues`)
        either ends no earlier than ``run`` (the run grown backwards: an event committed
        late made earlier windows of the same burst reach the count) or was reported by
        a check no earlier than ``run``'s end: an event committed late made later
        windows of the same burst reach the count, all of them before that check (the
        burst was reported twice)."""
        last = run[1]
        floor, runs = reported
        if floor is not None and last <= floor:
            return True
        continued = AlertRuleService._run_continues(run, runs, window)
        return continued is not None and last <= max(continued[1], continued[2])

    @staticmethod
    def _run_continues(
        run: tuple[datetime, datetime, int],
        runs: list[tuple[datetime, datetime, datetime]],
        window: float,
    ) -> tuple[datetime, datetime, datetime] | None:
        """Of the reported runs ``run`` reaches (its windows end at most a ``window``
        before that run's first, and its first window ends at most a ``window`` after
        that run's last), the one reaching furthest, and of several ending there the one
        reported earliest; None when it reaches none. The windows of ``run`` past it
        continue that run, whatever other reported run an earlier part of ``run``
        reaches: a run joining a burst reported at one check to a run reported at a
        later one (an event committed late filled the gap between them) was held back up
        to the later check, and a window continuing the burst past the earlier check
        never fired; which of the two the run reached depended on where the check began
        reading."""
        first, last, _ = run
        reach = timedelta(seconds=window)
        reached = [
            (start, end, seen)
            for start, end, seen in runs
            if start - reach <= last and first <= end + reach
        ]
        if not reached:
            return None
        furthest = max(end for _, end, _ in reached)
        return min((r for r in reached if r[1] == furthest), key=lambda r: r[2])

    @staticmethod
    def _run_alerts(alert: Alert | None) -> dict[str, tuple[str, int]]:
        """The alert each reported run of ``alert``'s record was told on and the count
        told, by the reporting check's time (``PATTERN_RUN_ALERTS_KEY``); anything else
        stored there is ignored. Empty for a record written before it was kept."""
        raw = (alert.extra_metadata or {}).get(PATTERN_RUN_ALERTS_KEY) if alert else None
        if not isinstance(raw, dict):
            return {}
        found: dict[str, tuple[str, int]] = {}
        for at, item in raw.items():
            if not (isinstance(item, list) and len(item) == 2):
                continue
            alert_id, told = item
            if not isinstance(told, int) or isinstance(told, bool):
                continue
            try:
                found[str(at)] = (str(UUID(str(alert_id))), told)
            except ValueError:
                continue
        return found

    @staticmethod
    def _grown_peaks(
        held: list[tuple[datetime, datetime, int]],
        reported: list[tuple[datetime, datetime, datetime]],
        window: float,
        run_alerts: dict[str, tuple[str, int]],
    ) -> dict[str, int]:
        """Per alert, the most events in a window of a run held back as one it reported
        (:meth:`_run_continues`) where that is more than the alert told for it: the
        burst grew after it was reported (row 17). A run whose reporting check left no
        alert (a cooldown, a record written before the alerts were kept) has none."""
        peaks: dict[str, int] = {}
        for run in held:
            continued = AlertRuleService._run_continues(run, reported, window)
            if continued is None:
                continue
            told = run_alerts.get(continued[2].isoformat())
            if told is None or run[2] <= told[1]:
                continue
            peaks[told[0]] = max(peaks.get(told[0], 0), run[2])
        return peaks

    async def _raise_peak(self, alert_id: str, peak: int, at: datetime) -> None:
        """An open alert's burst reached ``peak`` events in a window: its details gain
        ``peak_count`` and ``peak_at`` (the check that read it) where that is more than
        it shows (its peak, else the count it told). ``event_count`` stays the count
        told: the reads of old alerts take it for what their check counted
        (:meth:`_told_of`). One conditional update: a resolved alert is left as it was
        resolved, and a higher peak another check wrote stands."""

        def shown(key: str) -> Any:
            value = Alert.details[key]
            return case((func.jsonb_typeof(value) == "number", value.as_float()), else_=None)

        await self.db.execute(
            update(Alert)
            .where(
                Alert.id == UUID(alert_id),
                Alert.status.in_([AlertStatus.FIRING, AlertStatus.ACKNOWLEDGED]),
                func.coalesce(shown("peak_count"), shown("event_count"), 0) < peak,
            )
            .values(
                details=Alert.details.op("||", return_type=PG_JSONB)(
                    literal({"peak_count": peak, "peak_at": at.isoformat()}, PG_JSONB)
                )
            )
            .execution_options(synchronize_session=False)
        )

    @staticmethod
    def _extended_runs(
        runs: list[tuple[datetime, datetime, int]],
        reported: tuple[datetime | None, list[tuple[datetime, datetime, datetime]]],
        window: float,
    ) -> list[tuple[datetime, datetime, datetime]]:
        """The runs held back as continuing a reported run (see :meth:`_run_reported`
        and :meth:`_run_continues`) that reach past it at either end, each as that
        reported run grown to where it now reaches: the earlier first window end, the
        later last, and the time of the check that reported it (a later event extends
        the burst only up to that check, as before). Grown at its end only, a burst
        whose earlier events were committed late was remembered from where it was first
        reported, and a narrower window read its earlier windows as a new burst.
        """
        extended: list[tuple[datetime, datetime, datetime]] = []
        for run in runs:
            continued = AlertRuleService._run_continues(run, reported[1], window)
            if continued is None:
                continue
            start, end, at = continued
            first, last, _ = run
            if last <= at and (first < start or end < last):
                extended.append((min(start, first), max(end, last), at))
        return extended

    @classmethod
    def _runs_record(
        cls,
        reported: tuple[datetime | None, list[tuple[datetime, datetime, datetime]]],
        new: list[tuple[datetime, datetime, int]],
        keep_after: datetime,
        seen_at: datetime,
        window: float,
        extended: list[tuple[datetime, datetime, datetime]] | None = None,
        *,
        legacy: bool = False,
        floor_before: datetime | None = None,
    ) -> dict[str, Any]:
        """The reported runs with ``new`` (reported by the check at ``seen_at``) and
        ``extended`` (runs held back that continue a reported one, with its reporting
        check's time) added, for the alert's metadata.

        A run is kept while a window the next check reads can continue it: one that
        ends a ``window`` or more before ``keep_after`` (the earliest the next check
        reads from: this check's time less the lateness allowance) is dropped. Dropped
        as soon as it ended before ``keep_after``, an event committed late that
        extended it past ``keep_after`` was reported as a new burst.
        A run is kept for the longest window a rule can have (a day),
        whatever the window now: kept for the window in force, a run reported under a
        narrower window, or dropped while the window was narrowed for a while, was gone
        when a wider window read its burst again, and the burst was reported a second
        time.

        Overlapping runs are merged into one, whichever checks reported them, with the
        time of the check that reported the one ending last (the earliest of those
        ending there): a later run reaching any of them reaches the one ending last
        whenever it reaches past the merged run, and one ending within it is held back
        either way, so :meth:`_run_reported` answers alike. (Merged with the later
        check's time whatever run ended last, a window continuing the run reported
        earlier was taken for one already reported.) Kept
        apart, a burst growing past each of many manual checks left a run per check, a
        thousand of them put the burst's start into the floor, and a separate burst
        committed late before it was held back.

        Past :data:`_PATTERN_RUNS_KEPT`, the oldest are dropped. Those ending by the
        next check's range (``floor_before``, this check's time less the lateness
        allowance; ``keep_after`` where it is later or none is given) become one run in
        the place of one kept, from the first's start to the last's end, with the time
        of the check that reported the last; the others are let go, and a late event
        continuing one of those can report it again (a second alert, never a lost one).
        Let go where a range owed is read again, a run dropped there was reported a
        second time (High). The floor stays: raised to the end of the runs
        dropped, it held back every window before them. An old alert's floor rose at its
        own site while its events were unread, the lateness allowance was measured from
        it once they were read, and a burst committed late before the old floor was
        taken for reported; so was a separate burst committed later before it, read
        again for a range owed (High). The one run holds back only windows of
        the runs it joins and windows that events committed after this check made
        between them, stamped before this check's time less the lateness allowance:
        later than the allowance, which no check counts. Runs beginning at or before the
        floor are let go, never joined: the floor holds them, and the runs of an old
        alert's floor are counted from its events (:meth:`_kept_history`).

        ``legacy`` marks a record that holds the floor of alerts written before 27.01
        whose runs were not counted from their events (:meth:`_kept_by_checks`): a
        re-key's merge, or a check that could not read them. It is cleared once a check
        counts their runs (:meth:`_kept_history`)."""
        floor, runs = reported
        reach = timedelta(seconds=float(PATTERN_WINDOW_MAX_SECONDS))
        merged: list[tuple[datetime, datetime, datetime]] = []
        for first, last, seen in sorted(
            {
                run
                for run in runs + [(f, la, seen_at) for f, la, _ in new] + (extended or [])
                if run[1] + reach > keep_after
            },
            key=lambda run: (run[0], run[1], run[2]),
        ):
            if merged and first <= merged[-1][1]:
                start, end, at = merged[-1]
                if last > end:
                    at = seen
                elif last == end:
                    at = min(at, seen)
                merged[-1] = (start, max(end, last), at)
            else:
                merged.append((first, last, seen))
        kept = merged
        if len(kept) > cls._PATTERN_RUNS_KEPT:
            bound = keep_after if floor_before is None else max(keep_after, floor_before)
            # The oldest past the bound and one more: the run they make takes a place. Runs
            # kept do not overlap, so they are in order of both ends, and those joined are
            # next to each other.
            oldest = kept[: len(kept) - cls._PATTERN_RUNS_KEPT + 1]
            joined = [
                run for run in oldest if run[1] <= bound and (floor is None or run[0] > floor)
            ]
            if joined:
                kept = [(joined[0][0], joined[-1][1], joined[-1][2]), *kept[len(oldest) :]]
            else:
                kept = kept[-cls._PATTERN_RUNS_KEPT :]
        return {
            "pattern_runs": [
                [first.isoformat(), last.isoformat(), seen.isoformat()]
                for first, last, seen in kept
            ],
            "pattern_floor": floor.isoformat() if floor else None,
            "pattern_legacy": legacy,
        }

    # How many reported runs an alert keeps: a bound on the metadata. Runs kept do not
    # overlap (:meth:`_runs_record` merges them), so a burst checked often is one run;
    # past the bound the oldest become one run, but those ending within the next check's
    # range, which are let go (a late event continuing one of them can report it again:
    # a second alert, never a lost one). No floor rises with them.
    _PATTERN_RUNS_KEPT = 1000

    # How far back a pattern rule that was not checked for a while is caught up: this
    # long, or two of its intervals.
    _PATTERN_CATCH_UP_SECONDS = 3600
    # How late an event may be committed after its timestamp and still be counted.
    _PATTERN_LATE_SECONDS = 900

    @staticmethod
    def _active_since(rule: AlertRule) -> datetime | None:
        """When the rule began counting: its creation or, later, when it was last
        turned on or what it judges by last changed (``enabled_at``, set by
        :meth:`update_rule`). A pattern counts nothing from before."""
        marks = [
            mark
            for mark in (getattr(rule, "created_at", None), getattr(rule, "enabled_at", None))
            if isinstance(mark, datetime)
        ]
        return max(marks) if marks else None

    @staticmethod
    def _anomaly_deviation(conditions: dict[str, Any]) -> float:
        """The deviations from the baseline an anomaly fires past: its
        ``std_dev_threshold``, 3 when it names none or no positive number."""
        raw = conditions.get("std_dev_threshold", 3.0)
        try:
            deviation = float(raw)
        except OverflowError:
            # An integer past the largest float: no deviation reaches it. It read as
            # the default 3, and an ordinary deviation of four fired.
            return math.inf if raw > 0 else 3.0
        except (TypeError, ValueError):
            return 3.0
        return deviation if deviation > 0 else 3.0

    async def _slowest_sync(
        self, rule: AlertRule, metric: str, scope_sites: list[Any] | None
    ) -> int:
        """The longest sync interval among the controllers of the rule's devices that
        report ``metric``, in seconds; 0 without one. A controller synced by hand only
        has no pace, nor has a metric a sync does not measure (a device's status and
        clients are recorded every five minutes). A phone system synced once a day has no
        processor reading: counted, it gave the switches' rule a window of a week."""
        from app.core.tenancy import tenant_filter
        from app.models.core import Controller
        from app.models.devices import RESOURCE_MEASURED_AT, Device
        from app.tasks.analytics import _RESOURCE_COLUMNS

        column = dict(_RESOURCE_COLUMNS).get(metric)
        if column is None:
            return 0
        measured_at = getattr(Device, RESOURCE_MEASURED_AT[column])
        kept = timedelta(seconds=ANOMALY_DEFAULT_WINDOW_MAX_SECONDS)
        slowest = await self.db.scalar(
            select(func.max(Controller.sync_interval_seconds))
            .join(Device, Device.controller_id == Controller.id)
            .where(
                tenant_filter(Device, self._rule_owner(rule)),
                Device.alive(),
                measured_at >= datetime.now(UTC) - kept,
                Controller.alive(),
                Controller.is_active.is_(True),
                Controller.sync_enabled.is_(True),
                *self._site_in(scope_sites, Device.site_id),
                *self._device_in(rule, Device.id),
            )
        )
        return int(slowest or 0)

    @staticmethod
    def _anomaly_baseline_seconds(rule: AlertRule, sync_seconds: int = 0) -> int:
        """An anomaly's baseline window: an explicit window, else a wide one derived
        from the check interval so there are enough samples for a meaningful mean and
        deviation (one check interval is usually too short), and wide enough for a device
        to have a baseline of its own (B13); five minutes at least, and
        at most the longest metric retention a plan keeps. A longer stored window (10**15
        seconds, 1e300) overflowed the date arithmetic, so the rule failed and was tried
        again every minute."""
        conditions = rule.conditions or {}
        # A device's processor and memory are read by the sync of its controller: once per
        # interval (``sync_seconds``, the slowest of the rule's; the floor at least), and a
        # look later when the sync before took over half a minute.
        # Twenty check intervals held about ten readings, so every device was judged
        # against all of them, and a healthy one at a level of its own alerted (E963).
        # Past the widest window a device has too few readings for a baseline of its own,
        # and is judged against all of them.
        a_reading_every = SYNC_LOOK_SECONDS + max(
            settings.CONTROLLER_SYNC_MIN_INTERVAL_SECONDS, sync_seconds
        )
        derived = max(
            (rule.check_interval_seconds or 300) * 20,
            min(
                (ANOMALY_OWN_BASELINE_MIN + ANOMALY_BASELINE_SPARE) * a_reading_every,
                ANOMALY_DEFAULT_WINDOW_MAX_SECONDS,
            ),
        )
        try:
            seconds = int(conditions.get("baseline_window_seconds") or derived)
        except (TypeError, ValueError, OverflowError):
            seconds = derived
        return min(max(seconds, 300), _ANOMALY_BASELINE_MAX_SECONDS)

    @staticmethod
    def _pattern_window_seconds(rule: AlertRule) -> float | None:
        """The pattern's counting window: ``conditions.time_window_seconds`` as stored
        (the API takes whole seconds from 1 to a day; a rule stored before keeps its
        fraction: 60.5 s read as 60 missed a burst over 60.25 s), the check interval for
        a rule without one. A stored window that is no positive number, null included,
        is None and the rule is not counted (0.5 s read as the whole interval fired on a
        slow burst). So is one under a second: the reported runs of a window are kept
        within their bound (:data:`_PATTERN_RUNS_KEPT`) only for windows of a second or
        more, and counted over a second it fired on events farther apart than the rule
        asks."""
        conditions = rule.conditions or {}
        if "time_window_seconds" not in conditions:
            return float(rule.check_interval_seconds or 300)
        stored = AlertRuleService._stored_number(conditions["time_window_seconds"])
        if stored is None or stored <= 0:
            return None
        # A window over a day is counted over a day, and capped before it is rounded: a
        # stored 1e22 rounded to six places raised, and the rule was never checked again.
        capped = min(stored, Decimal(PATTERN_WINDOW_MAX_SECONDS))
        # Counted in whole microseconds, rounded down: the SQL interval is written to six
        # places, and 59.9999999 s written as 60.000000 counted over more than the rule
        # asks. The runs are compared over the same window.
        window = float(capped.quantize(Decimal("0.000001"), rounding=ROUND_FLOOR))
        if window < 1:
            # Refused on save since 27.01; a rule stored before is not counted until its
            # window is changed.
            logger.warning(
                "Pattern rule %s: window %g s is under the supported 1 s; not counted",
                rule.id,
                window,
            )
            return None
        if stored > PATTERN_WINDOW_MAX_SECONDS:
            # Refused on save since 27.01; a rule stored before is counted over a day.
            logger.warning(
                "Pattern rule %s: window %s s is over the supported %d s; counted over %d s",
                rule.id,
                stored,
                PATTERN_WINDOW_MAX_SECONDS,
                PATTERN_WINDOW_MAX_SECONDS,
            )
        return window

    async def evaluate_anomaly_rule(
        self,
        rule: AlertRule,
    ) -> list[Alert]:
        """Evaluate an anomaly rule via z-score against a metric baseline.

        Reads ``conditions.metric`` (the metric_name in
        ``analytics.metric_data``) and an optional
        ``conditions.std_dev_threshold`` (default 3.0). Pulls recent
        samples of that metric from the LogDB over a baseline window and
        judges each series (a device's metric) on its own newest samples: flagged
        when three or more in a row, or two that are far off, deviate by more than
        ``std_dev_threshold * stddev`` from the mean of its baseline
        (:meth:`_SeriesBaselines.judge`). One alert
        per site, about its most deviating series. Judged on the newest sample
        of all, only the device that happened to be written last in a batch
        ever raised one (E963).

        Defensive on purpose: missing metric, no samples, fewer than 2
        baseline samples, or a zero-variance baseline all return ``[]``
        without firing or crashing — anomaly detection should never be
        a source of false positives or stack traces.
        """
        conditions = rule.conditions or {}
        metric = conditions.get("metric", "")
        if not metric:
            logger.debug("Skipping anomaly rule %s: no metric configured", rule.id)
            return []

        std_dev_threshold = self._anomaly_deviation(conditions)
        logdb_factory = self._logdb_factory()
        if logdb_factory is None:
            logger.debug("Skipping anomaly rule %s: LogDB not configured", rule.id)
            return []

        # ``MetricDataPoint`` lives in the LogDB alongside ``EventRecord``.
        from app.models.analytics import MetricDataPoint

        now = datetime.now(UTC)
        scope_sites = await self._resolve_scope_site_ids(rule)
        slowest = await self._slowest_sync(rule, metric, scope_sites)
        baseline_seconds = self._anomaly_baseline_seconds(rule, slowest)
        cutoff = now - timedelta(seconds=baseline_seconds)
        field, whole, signed = _float_parts(MetricDataPoint.value)
        points = (
            select(
                self._series_key(MetricDataPoint).label("series"),
                # Each sample the float it is (read as a float, exact as a Fraction), and
                # its binary parts for the sums: the sums and each sample judged against
                # them agree, and no two floats merge (a numeric cast keeps 15 digits:
                # 10**15 and 10**15 + 4 were one value, G11-3; the shortest text
                # is up to 64 off near 10**18, G11-13).
                MetricDataPoint.value.label("value"),
                field.label("exponent_field"),
                whole.label("whole"),
                signed.label("significand"),
                MetricDataPoint.site_id,
                MetricDataPoint.time,
            )
            .where(
                MetricDataPoint.organization_id == rule.organization_id,
                MetricDataPoint.metric_name == metric,
                MetricDataPoint.time >= cutoff,
                MetricDataPoint.time <= now,
                # confine the anomaly metric query to the rule's resolved
                # scope sites (previously read org-wide with no scope predicate).
                *self._site_in(scope_sites, MetricDataPoint.site_id),
                *self._device_in(rule, MetricDataPoint.device_id),
                self._finite(MetricDataPoint.value),
            )
            .subquery()
        )
        # Only the alerts this rule fires as it now stands: one fired before an edit of
        # its type or metric (a threshold alert, another metric's) is not judged by this
        # baseline (G11-3 a flat window of 99s cleared a CPU > 90
        # alert); it resolves by hand.
        alerts = [
            row
            for row in await self._anomaly_alerts(rule)
            if row[0] == self._generate_fingerprint(rule, {"site_id": row[3], "metric": metric})
        ]
        # The window as sums and the newest sample of each series, from one snapshot.
        async with _one_snapshot(logdb_factory) as snapshot, snapshot() as logdb:
            # Per series and exponent field (at most 2,046 rows a series), the samples
            # and the integer sums of their significands and squares (G11-13): each
            # series has a baseline of its own, and all of them the shared one (B13).
            parts = (
                await logdb.execute(
                    select(
                        points.c.series,
                        points.c.exponent_field,
                        func.count(),
                        func.sum(points.c.significand),
                        func.sum(cast(points.c.whole, Numeric) * cast(points.c.whole, Numeric)),
                    ).group_by(points.c.series, points.c.exponent_field)
                )
            ).all()
            if not parts:
                logger.debug("Anomaly rule %s: no samples for metric %s", rule.id, metric)
                return []
            newest_of, recent = await self._newest_of_series(logdb, points)
        baselines = _SeriesBaselines.from_parts(
            parts, ANOMALY_LEAST_SPREAD if metric in _WHOLE_UNIT_METRICS else 0
        )
        # The oldest reading that is news (:data:`ANOMALY_READING_MAX_AGE_SECONDS`); the
        # newest of all always is.
        oldest = min(
            max(at for _value, _site, at in newest_of.values()),
            now
            - timedelta(
                seconds=(rule.check_interval_seconds or 300) + ANOMALY_READING_MAX_AGE_SECONDS
            ),
        )

        known: dict[str, bool] = {}

        async def usual_of(series: set[str]) -> set[str]:
            """Of ``series``, those that read so far off at this time every day."""
            ask = series - known.keys() if metric not in ANOMALY_NEVER_USUAL else set()
            found = await self._usual_at_this_time(
                logdb_factory,
                self._metric_filters(
                    rule, metric, scope_sites, now - timedelta(days=ANOMALY_DAYS_BACK + 1), now
                ),
                now,
                {
                    name: (
                        newest_of[name][0],
                        newest_of[name][0]
                        > baselines.judge(name, recent[name], std_dev_threshold).mean,
                    )
                    for name in ask
                },
            )
            known.update((name, name in found) for name in ask)
            return {name for name in series if known.get(name)}

        # Every series' newest sample was read (no cap: G11-3, High 3, a series
        # past one left a firing with part of its breaches). Judged before the returns
        # below: an anomaly back at a constant value has a flat baseline once its
        # anomalous reading leaves the window, and is judged clear then;
        # firing stays as it was.
        off_at = await self._see_clear_anomalies(
            rule,
            alerts,
            newest_of,
            baselines,
            std_dev_threshold,
            recent=recent,
            oldest=oldest,
            pace=timedelta(seconds=slowest),
            usual_of=usual_of,
        )

        if baselines.shared.count < 3:
            # Need at least 2 baseline points + 1 candidate for a
            # meaningful stddev.
            logger.debug(
                "Anomaly rule %s: insufficient samples (%d)", rule.id, baselines.shared.count
            )
            return []

        fresh = await self._new_anomalies(rule, metric, off_at, newest_of, oldest)
        if not fresh:
            return []
        usual = await usual_of({series for site in fresh for series in off_at[site]})
        fresh = {
            site_id: left
            for site_id, series in fresh.items()
            if (left := [name for name in series if name not in usual])
        }
        if not fresh:
            return []
        # Nor does the alert of another device name them, or wait for them to end.
        off_at = {
            site_id: [name for name in off_at[site_id] if name not in usual] for site_id in fresh
        }
        names = await self._series_devices(rule, [s for site in fresh for s in off_at[site]])
        # For the alert about a reading of the site itself (its series names no device).
        sites = await self._names_of(rule, {(None, site_id) for site_id in fresh})
        # The newest sample of each series of a site this check read: what firing judged
        # (G11-7).
        judged: dict[Any, dict[str, float]] = {site_id: {} for site_id in fresh}
        for series, (_value, site_id, at) in newest_of.items():
            if site_id in judged:
                judged[site_id][series] = at.timestamp()

        fired: list[Alert] = []
        for site_id in sorted(fresh, key=str):
            subject = self._generate_fingerprint(rule, {"site_id": site_id, "metric": metric})
            # The site's most deviating series is the one its alert is about (a constant
            # metric that changed is the furthest there is); the name breaks a tie, so a
            # plan cannot pick another.
            most = (False, Fraction(-1), "")
            for series in fresh[site_id]:
                value, _site, at = newest_of[series]
                self._saw_breach(subject, series, at)
                found = baselines.judge(series, recent[series], std_dev_threshold)
                off_by = (value - found.mean) ** 2 / (found.variance or 1)
                most = max(most, (found.variance == 0, off_by, series))
            worst = most[2]
            latest = newest_of[worst][0]
            _anomalous, exact_mean, variance, others = baselines.judge(
                worst, recent[worst], std_dev_threshold
            )
            mean = float(exact_mean)
            stddev = 0.0
            scored: dict[str, float] = {}
            against = f"constant at {mean:.4g} before, {baselines.kind(worst)} baseline"
            if variance:
                # In decimal: a variance of 1e-400 is no float, and its root divided by zero.
                with localcontext() as exact:
                    exact.prec = 40
                    spread = (Decimal(variance.numerator) / Decimal(variance.denominator)).sqrt()
                    off = abs(latest - exact_mean)
                    z = Decimal(off.numerator) / Decimal(off.denominator) / spread
                    # Each a finite float: infinity cannot be stored (G11-3, Medium 3).
                    stddev = float(min(spread, Decimal(sys.float_info.max)))
                    z_score = float(min(z, Decimal(sys.float_info.max)))
                scored = {"z_score": z_score}
                against = (
                    f"z={z_score:.2f} > {std_dev_threshold}, "
                    f"{baselines.kind(worst)} baseline mean={mean:.4g}, stddev={stddev:.4g}"
                )
            off_names = sorted({names[s] for s in off_at[site_id] if s in names})
            about = {"device": names[worst]} if worst in names else {}
            if worst.startswith("|"):
                about = sites[None, site_id]
            alert = await self._fire_alert(
                rule,
                {
                    "site_id": site_id,
                    "metric": metric,
                    # Every series of the site whose newest sample is anomalous, not only
                    # the one the alert is about.
                    "breach_series": sorted(off_at[site_id]),
                    "judged_at": judged[site_id],
                    "judged_from": cutoff.timestamp(),
                    "message": self._about(
                        about,
                        f"{_reading_in_words(metric, float(latest))}, which is unusual ({against})",
                    ),
                    "details": {
                        **about,
                        "devices": off_names[:ANOMALY_DEVICES_NAMED],
                        "metric": metric,
                        "value": float(latest),
                        **scored,
                        "std_dev_threshold": std_dev_threshold,
                        "baseline_mean": mean,
                        "baseline_stddev": stddev,
                        "baseline_samples": others,
                        "baseline_window_seconds": baseline_seconds,
                    },
                },
            )
            if alert:
                # Counted on the site's open alert, a second device's anomaly named
                # nothing: only the count went up.
                told = [str(name) for name in (alert.details or {}).get("devices") or []]
                more = [name for name in off_names if name not in told]
                if more and len(told) < ANOMALY_DEVICES_NAMED:
                    listed = [*told, *more][:ANOMALY_DEVICES_NAMED]
                    alert.details = {**(alert.details or {}), "devices": listed}
                    if _notifies_on_fire(rule):
                        await self._owe_joined(alert, listed[len(told) :])
                fired.append(alert)

        return fired

    async def _usual_at_this_time(
        self,
        logdb_factory: Any,
        of_the_metric: list[Any],
        now: datetime,
        off: dict[str, tuple[Fraction, bool]],
    ) -> set[str]:
        """Of the series in ``off`` (the newest reading, and whether it is above the
        baseline's mean), those that read as far off at this time of day on
        :data:`ANOMALY_USUAL_DAYS` of the last days."""
        from app.models.analytics import MetricDataPoint

        if not off:
            return set()
        day, near = timedelta(days=1), timedelta(seconds=ANOMALY_SAME_TIME_SECONDS)
        ago = extract("epoch", literal(now, DateTime(timezone=True)) - MetricDataPoint.time)
        points = (
            select(
                self._series_key(MetricDataPoint).label("series"),
                func.round(ago / 86_400).label("days"),
                MetricDataPoint.value.label("value"),
            )
            .where(
                *of_the_metric,
                or_(
                    *(
                        MetricDataPoint.time.between(then - near, then + near)
                        for then in (now - back * day for back in range(1, ANOMALY_DAYS_BACK + 1))
                    )
                ),
                self._any_of(self._series_key(MetricDataPoint), off, Text),
            )
            .subquery()
        )
        async with logdb_factory() as logdb:
            rows = await logdb.execute(
                select(
                    points.c.series, func.min(points.c.value), func.max(points.c.value)
                ).group_by(points.c.series, points.c.days)
            )
            as_far: dict[str, int] = {}
            for series, lowest, highest in rows:
                value, above = off[series]
                if (highest >= value) if above else (lowest <= value):
                    as_far[series] = as_far.get(series, 0) + 1
        return {series for series, days in as_far.items() if days >= ANOMALY_USUAL_DAYS}

    async def _series_devices(self, rule: AlertRule, series: list[str]) -> dict[str, str]:
        """The names of the devices of ``series`` (:meth:`_series_key`), by series; none
        for one that is a site's or whose device is deleted."""
        device_of = {name: name.split("|", 1)[0] for name in series}
        name_of = await self._device_names(
            rule, {UUID(device) for device in device_of.values() if device}
        )
        return {
            s: name_of[UUID(device)]
            for s, device in device_of.items()
            if device and UUID(device) in name_of
        }

    async def _device_names(self, rule: AlertRule, ids: set[UUID]) -> dict[UUID, str]:
        """The names of the devices ``ids`` of the rule's organization, but deleted ones."""
        from app.core.tenancy import tenant_filter
        from app.models.devices import Device

        if not ids:
            return {}
        rows = await self.db.execute(
            select(Device.id, Device.name).where(
                self._any_of(Device.id, ids, PG_UUID(as_uuid=True)),
                tenant_filter(Device, self._rule_owner(rule)),
                Device.alive(),
            )
        )
        return {row.id: row.name for row in rows}

    async def _new_anomalies(
        self,
        rule: AlertRule,
        metric: str,
        off_at: dict[Any, list[str]],
        newest_of: dict[str, tuple[Fraction, Any, datetime]],
        oldest: datetime,
    ) -> dict[Any, list[str]]:
        """Of each site's anomalous series (``off_at``, none read before ``oldest``),
        those with a reading newer than what the site's earlier
        alerts of this rule judged of that series, whatever their status. One reading is
        one occurrence: checked again while the device sends no other, it raised a new
        alert after the first was resolved by hand or the dedupe window had passed."""
        sites = {
            self._generate_fingerprint(rule, {"site_id": site_id, "metric": metric}): site_id
            for site_id in off_at
        }
        if not sites:
            return {}
        # An alert last seen before the oldest of these readings judged none of them. One
        # that does not say what it judged was fired before that was recorded: it judged
        # what there was when it was last seen.
        earlier = await self.db.execute(
            select(
                Alert.fingerprint, Alert.last_occurrence_at, Alert.extra_metadata[JUDGED_AT_KEY]
            ).where(
                Alert.rule_id == rule.id,
                self._any_of(Alert.fingerprint, sites, Text),
                Alert.last_occurrence_at >= oldest,
            )
        )
        judged: dict[Any, dict[str, float]] = {}
        seen: dict[Any, float] = {}
        for fingerprint, last_seen, recorded in earlier:
            site_id = sites[fingerprint]
            if not isinstance(recorded, dict):
                seen[site_id] = max(seen.get(site_id, 0.0), last_seen.timestamp())
                continue
            times = judged.setdefault(site_id, {})
            for series, stamp in _series_times(recorded).items():
                times[series] = max(times.get(series, stamp), stamp)
        fresh = {
            site_id: [
                series
                for series in off_at[site_id]
                if newest_of[series][2].timestamp()
                > max(seen.get(site_id, -math.inf), judged.get(site_id, {}).get(series, -math.inf))
            ]
            for site_id in sites.values()
        }
        return {site_id: anomalous for site_id, anomalous in fresh.items() if anomalous}

    async def _newest_of_series(
        self, logdb: Any, points: Any
    ) -> tuple[dict[str, tuple[Fraction, Any, datetime]], dict[str, list[Fraction]]]:
        """The newest sample (exact value, site, time) of every series in the window
        ``points`` reads, :data:`ANOMALY_SERIES_PAGE` series at a time, and the values of
        its newest :data:`ANOMALY_RUN_MAX`, newest first."""
        newest_of: dict[str, tuple[Fraction, Any, datetime]] = {}
        recent: dict[str, list[Fraction]] = {}
        after: Any = None
        earlier = [
            func.lag(points.c.value, back).over(
                partition_by=points.c.series, order_by=points.c.time
            )
            for back in range(1, ANOMALY_RUN_MAX)
        ]
        while True:
            page = (
                await logdb.execute(
                    select(
                        points.c.series,
                        points.c.value,
                        points.c.site_id,
                        points.c.time,
                        *earlier,
                    )
                    .where(*([points.c.series > after] if after is not None else []))
                    .distinct(points.c.series)
                    .order_by(points.c.series, points.c.time.desc())
                    .limit(ANOMALY_SERIES_PAGE)
                )
            ).all()
            for series, value, site_id, at, *others in page:
                newest_of[str(series)] = (Fraction(value), site_id, at)
                recent[str(series)] = [Fraction(v) for v in (value, *others) if v is not None]
            if len(page) < ANOMALY_SERIES_PAGE:
                return newest_of, recent
            after = page[-1][0]

    async def _anomaly_alerts(self, rule: AlertRule) -> list[Any]:
        """The rule's open alerts an anomaly check judges: those with their series
        recorded (one fired before they were resolves by hand), every one of them (a
        read of 1,000 left the rest unjudged)."""
        return list(
            (
                await self.db.execute(
                    select(
                        Alert.fingerprint,
                        Alert.extra_metadata[BREACH_SERIES_KEY],
                        Alert.last_occurrence_at,
                        Alert.site_id,
                        Alert.extra_metadata[BREACH_AT_KEY],
                        Alert.extra_metadata[JUDGED_AT_KEY],
                    ).where(
                        Alert.rule_id == rule.id,
                        Alert.status.in_([AlertStatus.FIRING, AlertStatus.ACKNOWLEDGED]),
                        self._series_recorded(),
                    )
                )
            ).all()
        )

    async def evaluate_rule(self, rule: AlertRule) -> list[Alert]:
        """Evaluate a single alert rule and return any fired alerts.

        A check that fails part way judged nothing: what it saw clear is dropped here,
        and the pass drops the rule's earlier clear marks once the check is undone (a
        breach it read before failing must not leave a mark of an earlier check to
        resolve its alert)."""
        now = datetime.now(UTC)
        rule_id = rule.id
        self._unsaved_breaches, self._breach_held = ({}, {}), {}
        self._pattern_owed_kept = None

        try:
            if rule.rule_type == AlertRuleType.THRESHOLD:
                alerts = await self.evaluate_threshold_rule(rule)
            elif rule.rule_type == AlertRuleType.PATTERN:
                alerts = await self.evaluate_pattern_rule(rule, now=now)
            elif rule.rule_type == AlertRuleType.ANOMALY:
                alerts = await self.evaluate_anomaly_rule(rule)
            else:
                # Custom rules are extensible — skip for now
                logger.debug(
                    "Skipping rule %s (type=%s not yet implemented)", rule_id, rule.rule_type
                )
                alerts = []
        except Exception:
            # Nothing it saw clear counts; what it saw breach is recorded by the pass
            # once the check is undone (``_take_unsaved_breaches``).
            self._unsaved_breaches = (self._breach_seen, self._breach_at)
            self._clear_seen, self._breach_seen, self._breach_at = set(), {}, {}
            raise

        # Update last evaluated timestamp; owed from now is this check's interval (an
        # edit raises it to any longer one saved before the next check, and a pattern
        # catches up two of it), or the longer one a pattern check still owes (while an
        # alert's history from before 27.01 is not counted, :meth:`evaluate_pattern_rule`).
        rule.last_evaluated_at = now
        rule.owed_interval_seconds = max(
            int(rule.check_interval_seconds or 300), self._pattern_owed_kept or 0
        )
        await self._mark_clear(rule, now)
        await self.db.flush()

        return alerts

    async def _open_subjects(
        self, rule: AlertRule, *where: Any, limit: int | None = None
    ) -> list[Any]:
        """The rule's open alerts (those matching ``where``): fingerprint, site and
        device; every one of them unless ``limit`` (a read of 1,000 left the rest
        unjudged)."""
        query = select(Alert.fingerprint, Alert.site_id, Alert.device_id).where(
            Alert.rule_id == rule.id,
            Alert.status.in_([AlertStatus.FIRING, AlertStatus.ACKNOWLEDGED]),
            *where,
        )
        if limit is not None:
            query = query.limit(limit)
        return list((await self.db.execute(query)).all())

    async def _drop_clear_marks(self, rule_id: Any, *where: Any) -> None:
        """Remove the clear marks of ``rule_id``'s open alerts (those matching
        ``where``), all of them in one statement."""
        await self.db.execute(
            update(Alert)
            .where(
                Alert.rule_id == rule_id,
                Alert.status.in_([AlertStatus.FIRING, AlertStatus.ACKNOWLEDGED]),
                Alert.extra_metadata.has_key(CLEAR_SEEN_KEY),
                *where,
            )
            .values(
                extra_metadata=Alert.extra_metadata.op("-", return_type=PG_JSONB)(
                    literal(CLEAR_SEEN_KEY, Text)
                )
            )
            .execution_options(synchronize_session=False)
        )

    @staticmethod
    def _metric_born() -> Any:
        """An alert the metric path fired (its first occurrence's details say so)."""
        return Alert.details["source"].astext == METRIC_SOURCE

    @staticmethod
    def _series_recorded() -> Any:
        """An alert with the series that breached recorded (a non-empty list)."""
        series = Alert.extra_metadata[BREACH_SERIES_KEY]
        return (
            case(
                (func.jsonb_typeof(series) == "array", func.jsonb_array_length(series)),
                else_=0,
            )
            > 0
        )

    def _saw_breach(
        self, fingerprint: str, series: str | None = None, at: datetime | None = None
    ) -> None:
        """This check saw ``fingerprint``'s subject breach (in ``series``, in a sample
        taken ``at``), whether or not it fired (a duration not yet held, a cooldown)."""
        seen = self._breach_seen.setdefault(fingerprint, set())
        if series is not None:
            seen.add(str(series))
        if at is not None and series is not None:
            stamp = at.timestamp()
            times = self._breach_at.setdefault(fingerprint, {})
            times[str(series)] = max(times.get(str(series), stamp), stamp)

    async def _breach_records(
        self, rule: AlertRule | Any
    ) -> dict[str, tuple[set[str], dict[str, float], datetime | None]]:
        """Per fingerprint of the open alerts of ``rule`` (or a rule id) with series
        recorded: the series seen breaching (``BREACH_SERIES_KEY``), the newest
        breaching sample time of each (``BREACH_AT_KEY``) and the last occurrence, of
        every such alert of the fingerprint together."""
        rule_id = getattr(rule, "id", rule)
        rows = await self.db.execute(
            select(
                Alert.fingerprint,
                Alert.extra_metadata[BREACH_SERIES_KEY],
                Alert.extra_metadata[BREACH_AT_KEY],
                Alert.last_occurrence_at,
            ).where(
                Alert.rule_id == rule_id,
                Alert.status.in_([AlertStatus.FIRING, AlertStatus.ACKNOWLEDGED]),
                Alert.extra_metadata.has_key(BREACH_SERIES_KEY),
            )
        )
        found: dict[str, tuple[set[str], dict[str, float], datetime | None]] = {}
        for fingerprint, series, at, last in rows.all():
            if not isinstance(series, list):
                continue
            names, times, newest = found.get(fingerprint, (set(), {}, None))
            names.update(str(s) for s in series)
            for name, stamp in _series_times(at).items():
                times[name] = max(times.get(name, stamp), stamp)
            if last is not None and (newest is None or last > newest):
                newest = last
            found[fingerprint] = (names, times, newest)
        return found

    async def _mark_clear(self, rule: AlertRule, checked_at: datetime) -> None:
        """Record on the open alerts this check saw clear (``_clear_seen``) that it did:
        the evidence an auto-resolution needs. Only an alert last seen before the check
        began: a check that began earlier says nothing about a later occurrence.

        A breach this check saw (``_breach_seen``) comes first: it removes the alert's
        earlier clear mark (an old mark must not resolve an alert whose subject breaches
        again without firing yet) and records the series that breached."""
        seen, self._clear_seen = self._clear_seen, set()
        breached, self._breach_seen = self._breach_seen, {}
        breach_at, self._breach_at = self._breach_at, {}
        # Kept until the check's savepoint commits: a write that fails from here on
        # leaves them to the pass's failure handling.
        self._unsaved_breaches = (breached, breach_at)
        await self._record_breaches(rule.id, breached, breach_at)
        by_path: dict[str, list[str]] = {}
        for path, fingerprint in sorted(seen):
            if fingerprint not in breached:
                by_path.setdefault(path, []).append(fingerprint)
        # Two open alerts of one site and metric can record different series: the one whose
        # device recovered is clear, and the other goes on (a series is of one site).
        recovered = [self._series_recorded()]
        held: set[str] = set()
        for fingerprint in by_path.get(_BY_SERIES, []):
            held |= self._breach_held.get(fingerprint, set())
        if held:
            series = Alert.extra_metadata[BREACH_SERIES_KEY]
            recovered.append(~series.has_any(literal(sorted(held), ARRAY(Text))))
        # Each path marks only the alerts it judges: an event-born and a metric-born
        # alert can share a fingerprint, and one path's evidence marked both
        # (G11-11).
        born = {
            _BY_EVENTS: self._event_born(),
            _BY_SERIES: recovered,
            _BY_WINDOW: [],
        }
        for path, fingerprints in by_path.items():
            await self.db.execute(
                update(Alert)
                .where(
                    Alert.rule_id == rule.id,
                    # One array parameter, however many (G11-12).
                    self._any_of(Alert.fingerprint, fingerprints, Text),
                    Alert.status.in_([AlertStatus.FIRING, AlertStatus.ACKNOWLEDGED]),
                    Alert.last_occurrence_at < checked_at,
                    *born[path],
                )
                .values(
                    extra_metadata=_with_metadata(
                        literal(
                            {
                                CLEAR_SEEN_KEY: checked_at.timestamp(),
                                CLEAR_BASIS_KEY: evidence_basis(rule),
                            },
                            PG_JSONB,
                        )
                    )
                )
                .execution_options(synchronize_session=False)
            )

    async def _record_breaches(
        self,
        rule_id: Any,
        breached: dict[str, set[str]],
        breach_at: dict[str, dict[str, float]] | None = None,
    ) -> None:
        """What a check saw breach (``breached``: fingerprint to series): each alert's
        earlier clear mark goes (an old mark must not resolve an alert whose subject
        breaches again without firing yet), and the series are added to the ones the
        alert records, on an alert born with them only (one fired without them has an
        unknown history). Also after a check that
        failed part way: the series it saw breach before failing must still recover
        (High 5). A series that did not breach now and holds an alert open stays with the
        alerts that record it: written to another device's, it kept that one open after
        its own device had recovered."""
        if not breached:
            return
        known = await self._breach_records(rule_id)
        now = datetime.now(UTC)
        for fingerprint in sorted(breached):
            names, known_times, last = known.get(fingerprint, (set(), {}, None))
            times = dict(known_times)
            for name, stamp in ((breach_at or {}).get(fingerprint) or {}).items():
                times[name] = max(times.get(name, stamp), stamp)
            where = [
                Alert.rule_id == rule_id,
                Alert.fingerprint == fingerprint,
                Alert.status.in_([AlertStatus.FIRING, AlertStatus.ACKNOWLEDGED]),
            ]
            unmark = Alert.extra_metadata.op("-", return_type=PG_JSONB)(
                literal(CLEAR_SEEN_KEY, Text)
            )
            await self.db.execute(
                update(Alert)
                .where(*where, ~self._series_recorded())
                .values(extra_metadata=unmark)
                .execution_options(synchronize_session=False)
            )
            where.append(self._series_recorded())
            held = self._breach_held.get(fingerprint, set()) - breached[fingerprint]
            for own, alerts in (await self._alerts_by_held(where, held)).items():
                series = self._kept_series(
                    rule_id,
                    (names - held) | own | breached[fingerprint],
                    breached[fingerprint],
                    times,
                    last,
                    now,
                    held=own,
                )
                recorded: dict[str, Any] = {BREACH_SERIES_KEY: series}
                if times:
                    # Only the kept series' times: the times grew with the series.
                    kept = set(series)
                    recorded[BREACH_AT_KEY] = {
                        name: stamp for name, stamp in times.items() if name in kept
                    }
                await self.db.execute(
                    update(Alert)
                    .where(*where, *alerts)
                    .values(
                        extra_metadata=_with_metadata(literal(recorded, PG_JSONB)).op(
                            "-", return_type=PG_JSONB
                        )(literal(CLEAR_SEEN_KEY, Text))
                    )
                    .execution_options(synchronize_session=False)
                )

    async def _alerts_by_held(
        self, where: list[Any], held: set[str]
    ) -> dict[frozenset[str], list[Any]]:
        """The open alerts matching ``where``, by which of the ``held`` series each
        records: the condition that finds them."""
        if not held:
            return {frozenset(): []}
        rows = await self.db.execute(
            select(Alert.id, Alert.extra_metadata[BREACH_SERIES_KEY]).where(*where)
        )
        found: dict[frozenset[str], list[UUID]] = {}
        for alert_id, series in rows.all():
            found.setdefault(frozenset(held.intersection(map(str, series))), []).append(alert_id)
        by_id = PG_UUID(as_uuid=True)
        return {own: [self._any_of(Alert.id, ids, by_id)] for own, ids in found.items()}

    @staticmethod
    def _kept_series(
        rule_id: Any,
        series: set[str],
        breached_now: set[str],
        times: dict[str, float],
        last_occurrence: datetime | None,
        now: datetime,
        *,
        held: Set[str],
    ) -> list[str]:
        """The series an alert goes on recording: those seen breaching within
        :data:`BREACH_SERIES_STALE_SECONDS`, the ones this check saw breach and those it
        found to hold the alert open (``held``: a device synced once a day was dropped
        just before its next reading when another one breached, E1076), at most
        :data:`BREACH_SERIES_KEPT` of them, the most recently breached first (the
        record grew with every series that ever breached: row 51). None is dropped as
        stale where none would be left: the subject is then still breaching or gone,
        and its alert keeps what it recorded. What is dropped is logged, as counts."""
        stale = _stale_series(series - breached_now - held, times, last_occurrence, now)
        if stale == series:
            stale = set()
        live = series - stale

        def recency(name: str) -> tuple[bool, float, str]:
            at = _breached_at(name, times, last_occurrence)
            return (name in breached_now, at if at is not None else math.inf, name)

        kept = sorted(live, key=recency, reverse=True)[:BREACH_SERIES_KEPT]
        if stale or len(kept) < len(live):
            logger.info(
                "Alert rule %s: an alert stops recording %d breach series not seen "
                "breaching for %d h and %d past the %d it keeps",
                rule_id,
                len(stale),
                BREACH_SERIES_STALE_SECONDS // 3600,
                len(live) - len(kept),
                BREACH_SERIES_KEPT,
            )
        return sorted(kept)

    async def _record_judged(
        self, alert_ids: list[Any], judged: dict[str, float], read_from: float
    ) -> None:
        """The newest sample of each series a check that found the alerts again read
        (``JUDGED_AT_KEY``), the newer of it and what each records, per series; on the
        alerts judged by series only (born with them). The rows are locked by the
        update that found them again. A time before ``read_from``, the start of what this
        check read, says nothing any more (every sample a check reads is newer) and is
        dropped: each series that ever reported stayed in the alert (E1414)."""
        if not alert_ids:
            return
        rows = await self.db.execute(
            select(Alert.id, Alert.extra_metadata[JUDGED_AT_KEY]).where(
                self._any_of(Alert.id, alert_ids, PG_UUID(as_uuid=True)), self._series_recorded()
            )
        )
        for alert_id, recorded in rows.all():
            times = _series_times(recorded)
            for series, stamp in judged.items():
                times[series] = max(times.get(series, stamp), stamp)
            times = {series: stamp for series, stamp in times.items() if stamp >= read_from}
            await self.db.execute(
                update(Alert)
                .where(Alert.id == alert_id)
                .values(extra_metadata=_with_metadata(literal({JUDGED_AT_KEY: times}, PG_JSONB)))
                .execution_options(synchronize_session=False)
            )

    def _take_unsaved_breaches(
        self,
    ) -> tuple[dict[str, set[str]], dict[str, dict[str, float]]]:
        """The breaches a check that failed saw before it failed (and forget them)."""
        breached, self._unsaved_breaches = self._unsaved_breaches, ({}, {})
        return breached

    async def _see_clear_metrics(
        self,
        logdb_factory: Any,
        rule: AlertRule,
        metric: str,
        operator: str,
        threshold: Any,
        scope_sites: list[Any] | None,
    ) -> None:
        """The open alerts whose subject (a device, or a site's own samples) this check
        read and found clear: every series of it that breached has a latest sample in the
        window and none breaches. A subject with no sample read is not seen clear: no
        evidence. Judged here: the alerts with the series that breached recorded, and
        the ones the metric path fired without them (fired before they were recorded),
        whose series are first found in the samples since they fired; an alert of the
        event path is judged by events."""
        if self._breach_sql(literal_column("0"), operator, threshold) is None:
            return
        # Only the alerts born with the series that fired them: one fired without them
        # (before 27.01) has an unknown history, never promoted by a part of it found
        # or seen later; it resolves by hand.
        subjects = await self._open_subjects(rule, self._series_recorded())
        if not subjects:
            return
        from app.models.analytics import MetricDataPoint as Point

        devices = sorted({device for _, _, device in subjects if device is not None}, key=str)
        sites = sorted(
            {site for _, site, device in subjects if device is None and site is not None},
            key=str,
        )
        which: list[Any] = []
        if devices:
            which.append(self._any_of(Point.device_id, devices, PG_UUID(as_uuid=True)))
        if sites:
            which.append(
                and_(
                    Point.device_id.is_(None),
                    self._any_of(Point.site_id, sites, PG_UUID(as_uuid=True)),
                )
            )
        if any(site is None and device is None for _, site, device in subjects):
            # A reading of the organization itself, with neither site nor device: its
            # alert recovers on its own series too.
            which.append(and_(Point.device_id.is_(None), Point.site_id.is_(None)))
        if not which:
            return
        rows = await self._latest_metric_series(
            logdb_factory, rule, metric, scope_sites, where=or_(*which)
        )
        clear: dict[str, bool] = {}
        read: dict[str, set[str]] = {}
        for series, value, site_id, device_id, at in rows:
            fingerprint = self._generate_fingerprint(
                rule, {"site_id": site_id, "device_id": device_id, "metric": metric}
            )
            read.setdefault(fingerprint, set()).add(str(series))
            breached = self._compare(float(value), operator, threshold)
            if breached:
                self._saw_breach(fingerprint, series, at)
            clear[fingerprint] = clear.get(fingerprint, True) and not breached
        open_ones = {fingerprint for fingerprint, _, _ in subjects}
        # A series that breached and is no longer read (it stopped reporting) is not
        # seen clear: the others reading clear say nothing about it. Until it has not
        # breached for a day: then it no longer holds the alert open, and the series
        # the subject still reports decide (a removed or renamed one held it open for
        # good: row 51).
        now = datetime.now(UTC)
        recorded = await self._breach_records(rule)
        for fingerprint, ok in clear.items():
            if not ok or fingerprint not in open_ones or fingerprint not in recorded:
                continue
            names, times, last = recorded[fingerprint]
            seen_here = read.get(fingerprint, set())
            if not names:
                continue
            if names - _stale_series(names - seen_here, times, last, now) <= seen_here:
                self._clear_seen.add((_BY_SERIES, fingerprint))

    async def _see_clear_anomalies(
        self,
        rule: AlertRule,
        alerts: list[Any],
        newest_of: dict[str, tuple[Fraction, Any, datetime]],
        baselines: _SeriesBaselines,
        threshold: float,
        *,
        recent: dict[str, list[Fraction]] | None = None,
        oldest: datetime | None = None,
        pace: timedelta = timedelta(0),
        usual_of: Callable[[set[str]], Awaitable[set[str]]] | None = None,
    ) -> dict[Any, list[str]]:
        """Per series, each open alert of its site: a series whose newest sample, newer
        than the alert's last occurrence, is anomalous against the other samples of the
        window is a breach of the alert (its earlier clear mark goes, and the series
        must recover too), whichever device supplied the newest sample of all.
        An alert is seen clear when no series of its site
        breaches so and each series that breached for it has such a newer sample that
        is not anomalous. Another device of its site reading normal, or the sample that
        breached judged again as the baseline moves, is no evidence; an alert without
        its series recorded (fired before they were) is not judged: it resolves by
        hand.

        Anomalous is one judgement, for firing and for recovery:
        :meth:`_SeriesBaselines.judge` of the series' newest samples (``recent``).

        A series that stopped reporting (newest sample before ``oldest``) and was not
        normal is one no longer read: it holds its own alert for a day
        (:data:`BREACH_SERIES_STALE_SECONDS`), not until its samples leave the window, a
        week for a slow controller's. The day counts from that sample, when it is newer
        than the last one judged a breach: one off for most of the window is neither
        anomalous nor normal, and its alert was gone while it still read off (E1076).
        That holds while a reading near its old level is among its newest
        (:meth:`_SeriesBaselines.left_its_level_lately`). Without one the change is a
        lasting one, and the day counts from the last breach: from each new reading, the
        alert of a device with a new level never closed. Once its day is over, a newer
        reading of its own is the evidence: alone at its site, no other device can give
        it. ``pace``: the slowest sync
        interval, on top of the day: the next sample of a device synced once a day comes
        just after it.

        ``usual_of``: of a set of series, those that read so far off at this time every day.
        Such a one raises no alert, and the alert of another device does not wait for it: a
        backup each night kept it open until the backup had ended (E1435).

        Returns the anomalous series of each site, so firing judges none again; without
        those that stopped: one such held the alert of another device of its site open."""

        # Each series judged once, and an alert looks only at its own site's anomalous
        # ones (G11-3, Medium 2: every series for every alert, a million
        # comparisons for a thousand of each).
        verdicts: dict[str, bool | None] = {}

        def newest(series: str) -> list[Fraction]:
            return (recent or {}).get(series) or [newest_of[series][0]]

        def anomalous_now(series: str) -> bool | None:
            if series not in verdicts:
                verdicts[series] = baselines.judge(series, newest(series), threshold).anomalous
            return verdicts[series]

        def normal(series: str) -> bool:
            return anomalous_now(series) is False

        def stopped(series: str) -> bool:
            return oldest is not None and newest_of[series][2] < oldest and not normal(series)

        def has_a_new_level(series: str) -> bool:
            return anomalous_now(series) is None and not baselines.left_its_level_lately(
                series, newest(series)
            )

        off_at: dict[Any, list[str]] = {}
        # Per site, the newest sample of a series judged normal: the evidence of an
        # alert whose recorded series all stopped reporting (row 51).
        normal_at: dict[Any, datetime] = {}
        for series, (_value, at_site, sampled) in newest_of.items():
            if not normal(series):
                if anomalous_now(series) and not stopped(series):
                    off_at.setdefault(at_site, []).append(series)
            elif at_site not in normal_at or sampled > normal_at[at_site]:
                normal_at[at_site] = sampled
        now = datetime.now(UTC)
        others = {
            series
            for _fingerprint, recorded, _last, site_id, *_times in alerts
            for series in set(off_at.get(site_id, [])) - {str(name) for name in recorded or []}
        }
        usual = await usual_of(others) if usual_of is not None and others else set()

        for fingerprint, recorded, last_seen, site_id, breach_at, judged_at in alerts:
            wanted = {str(series) for series in recorded or []}
            # Each series newer than the newest sample of its own the checks that fired
            # the alert judged and than its own seen breach: an anomalous sample judged
            # again as the baseline moves is no recovery,
            # one series' later breach does not hide another's (High 2), nor
            # does its firing again hide another's sample that came in late (
            # High 2). An alert fired before the judged times were recorded is measured
            # from its last occurrence.
            times = _series_times(breach_at)
            judged = _series_times(judged_at) if isinstance(judged_at, dict) else None

            def since(
                series: str,
                last_seen: datetime = last_seen,
                times: dict[str, float] = times,
                judged: dict[str, float] | None = judged,
            ) -> datetime:
                bounds = [datetime.fromtimestamp(times[series], UTC)] if series in times else []
                if judged is None:
                    bounds.append(last_seen)
                elif series in judged:
                    bounds.append(datetime.fromtimestamp(judged[series], UTC))
                # A series the checks that fired it did not read: every sample is new.
                return max(bounds, default=_BEFORE_ANY_SAMPLE)

            anomalous = [
                series
                for series in off_at.get(site_id, [])
                if newest_of[series][2] > since(series)
                and (series in wanted or series not in usual)
            ]
            for series in anomalous:
                self._saw_breach(fingerprint, series, newest_of[series][2])
            # A recorded series with no sample in the window, or stopped and not normal, or
            # at a new level, that has not breached for a day no longer holds the alert open
            # (row 51); where none is left, a newer normal sample of another series of its
            # site is the evidence, or one of a recorded series at its new level. Two samples
            # show no level yet.
            settled = {s for s in wanted if s in newest_of and has_a_new_level(s)}
            off = {s for s in wanted if s in newest_of and stopped(s)} - settled
            off_until = dict(times)
            for series in off:
                breached_at = _breached_at(series, times, last_seen)
                read_at = newest_of[series][2].timestamp()
                off_until[series] = max(breached_at or read_at, read_at)
            unread = (wanted - newest_of.keys()) | settled | off
            live = wanted - _stale_series(unread, off_until, last_seen, now - pace)
            holding = {
                series
                for series in live
                if series not in newest_of
                or newest_of[series][2] <= since(series)
                or not normal(series)
            }
            self._breach_held.setdefault(fingerprint, set()).update(holding)
            evidence = [newest_of[s][2] for s in settled if len(newest(s)) > 2]
            if site_id in normal_at:
                evidence.append(normal_at[site_id])
            if (
                wanted
                and not anomalous
                and not holding
                and (live or any(sampled > last_seen for sampled in evidence))
            ):
                self._clear_seen.add((_BY_SERIES, fingerprint))
        return off_at

    async def _see_pattern_window(
        self,
        logdb_factory: Any,
        rule: AlertRule,
        event_type: str,
        min_count: float,
        window: float,
        scope_sites: list[Any] | None,
        now: datetime,
    ) -> None:
        """Each open alert's site as its counting window ending now stands: still
        reaching ``min_count`` is a breach (the burst still qualifies, however long ago
        its windows were found), short of it is clear. Counted as the evaluator counts:
        the rule's event type, scope and devices, nothing from before the rule."""
        # Only the alerts this pattern fires at their site: one fired before an edit of
        # the rule's type (a threshold alert) is no burst an empty window clears (G11-3
        # ); it resolves by hand.
        # Where the scope is known, only the fingerprints this pattern fires at its sites
        # are read (row 23): every open alert of the rule was, those of an earlier type
        # (a device's each) and of sites out of scope too, to be dropped below.
        mine: list[Any] = []
        if scope_sites is not None:
            fired_here = {
                self._generate_fingerprint(rule, {"site_id": s, "event_type": event_type})
                for s in scope_sites
            }
            mine = [self._any_of(Alert.fingerprint, sorted(fired_here), Text)]
        subjects = [
            (fingerprint, site_id)
            for fingerprint, site_id, _device in await self._open_subjects(rule, *mine)
            if (scope_sites is None or site_id in scope_sites)
            and fingerprint
            == self._generate_fingerprint(rule, {"site_id": site_id, "event_type": event_type})
        ]
        if not subjects:
            return
        at = EventRecord.__table__.c.timestamp
        start = now - timedelta(seconds=window)
        active = self._active_since(rule)
        if active is not None:
            start = max(start, active)
        sites = sorted({site_id for _, site_id in subjects if site_id is not None}, key=str)
        site_match = (
            [self._any_of(EventRecord.site_id, sites, PG_UUID(as_uuid=True))] if sites else []
        )
        if any(site_id is None for _, site_id in subjects):
            site_match.append(EventRecord.site_id.is_(None))
        stmt: Select[*tuple[Any, ...]] = (
            select(EventRecord.site_id, func.count())
            .where(
                at >= start,
                at <= now,
                or_(*site_match),
                *self._pattern_events(rule, event_type, scope_sites),
            )
            .group_by(EventRecord.site_id)
        )
        async with logdb_factory() as logdb:
            counts = {site_id: int(n) for site_id, n in (await logdb.execute(stmt)).all()}
        for fingerprint, site_id in subjects:
            if counts.get(site_id, 0) >= min_count:
                self._saw_breach(fingerprint)
            else:
                self._clear_seen.add((_BY_WINDOW, fingerprint))

    # The scheduled pass runs every minute: a rule is due once its check interval
    # has passed, give or take this much (the schedule's own jitter).
    _DUE_SLACK_SECONDS = 20

    @classmethod
    def _due(cls, rule: AlertRule, now: datetime) -> bool:
        """Due once its interval, in whole minutes (the pass runs every minute), has
        passed. An interval stored before whole minutes were required (90 s) is
        rounded up (2 minutes): it ran every minute or every two at random."""
        last = rule.last_evaluated_at
        if last is None:
            return True
        interval = -(-int(rule.check_interval_seconds or 300) // 60) * 60
        return (now - last).total_seconds() >= interval - cls._DUE_SLACK_SECONDS

    async def _holder(self, rule_id: UUID) -> str | None:
        """Who holds the rule's lock in this database: ``"edit"`` (an edit or delete,
        which holds the edit mark with it), ``"check"`` (another pass, which holds the
        check mark with it), or None: no one, or a holder with neither mark (one letting
        its locks go, or taking them). One look at the locks: two, and an edit that
        committed between them was taken for a check."""
        parts: dict[str, int] = {}
        for name, kind in (("rule", _RULE_LOCK), ("edit", _EDIT_MARK), ("check", _CHECK_MARK)):
            parts[f"{name}_hi"], parts[f"{name}_lo"] = _lock_parts(_lock_key(kind, rule_id))
        row = (
            await self.db.execute(
                text(
                    "WITH held AS MATERIALIZED ("
                    " SELECT pid, classid, objid FROM pg_locks"
                    " WHERE locktype = 'advisory' AND granted AND objsubid = 1"
                    " AND database = (SELECT oid FROM pg_database"
                    " WHERE datname = current_database()))"
                    " SELECT"
                    " EXISTS (SELECT 1 FROM held AS m WHERE m.pid = r.pid"
                    " AND m.classid = CAST(CAST(:edit_hi AS bigint) AS oid)"
                    " AND m.objid = CAST(CAST(:edit_lo AS bigint) AS oid)),"
                    " EXISTS (SELECT 1 FROM held AS m WHERE m.pid = r.pid"
                    " AND m.classid = CAST(CAST(:check_hi AS bigint) AS oid)"
                    " AND m.objid = CAST(CAST(:check_lo AS bigint) AS oid))"
                    " FROM held AS r"
                    " WHERE r.classid = CAST(CAST(:rule_hi AS bigint) AS oid)"
                    " AND r.objid = CAST(CAST(:rule_lo AS bigint) AS oid)"
                    " LIMIT 1"
                ),
                parts,
            )
        ).first()
        if row is None:
            return None
        if row[0]:
            return "edit"
        return "check" if row[1] else None

    async def _after_the_edit(self, rule_id: UUID, deadline: float) -> bool:
        """The check's turn after an edit or delete holding the rule: it waits on the
        rule's lock, and PostgreSQL grants it in turn, so an edit that comes later waits
        behind the check (polled, a check had no place in the queue, and edits one after
        the other kept it from the rule). Until
        ``deadline``, in a savepoint: a wait that runs out, or a deadlock PostgreSQL
        breaks, leaves the pass's transaction as it was, and the rule is passed over."""
        before = await self.db.scalar(select(func.current_setting("lock_timeout")))
        left = max(1, int((deadline - time.monotonic()) * 1000))
        try:
            async with self.db.begin_nested():
                await self.db.execute(select(func.set_config("lock_timeout", f"{left}ms", True)))
                await self.db.execute(
                    select(func.pg_advisory_xact_lock(_lock_key(_RULE_LOCK, rule_id)))
                )
                await self.db.execute(select(func.set_config("lock_timeout", before, True)))
        except DBAPIError as exc:
            state = getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None)
            if state in ("55P03", "40P01"):
                return False
            raise
        return True

    async def _take_rule(
        self,
        rule: AlertRule,
        *,
        due_only: bool,
        filters: list[Any],
        reach: _SiteReach | None = None,
    ) -> bool:
        """This pass's turn at ``rule``. Two passes over one rule at once (the minute
        schedule while a slow pass still runs, a user's evaluation) read the same check
        time and reported runs and both reported a burst: a rule is evaluated under a
        lock held until this pass commits. False when another pass holds it, or when,
        read again under the lock, the rule no longer matches the pass's ``filters``
        (disabled or deleted meanwhile), is no longer one the caller reaches (``reach``:
        retargeted meanwhile, b5) or is no longer due. The whole rule is read
        again: a pass that waited behind slow rules evaluated the conditions it loaded,
        not the ones an operator saved since."""
        take = select(func.pg_try_advisory_xact_lock(_lock_key(_RULE_LOCK, rule.id)))
        deadline = time.monotonic() + _TAKE_WAIT_SECONDS
        locked = await self.db.scalar(take)
        while not locked:
            holder = await self._holder(rule.id)
            if holder == "edit":
                # An edit or delete holds the rule until it commits, a moment: the check
                # comes after it. Passed over, a sustained breach the check would have
                # seen was gone by the next pass.
                locked = await self._after_the_edit(rule.id, deadline)
                break
            if holder == "check" or time.monotonic() >= deadline:
                # Another pass is checking the rule now: passed over.
                break
            # No one holds it (whoever did committed between the try and the look), or
            # its holder shows neither mark (letting its locks go, or taking them):
            # looked at again until the check knows who holds it (rounds 19 and 20).
            await asyncio.sleep(_LOOK_AGAIN_SECONDS)
            locked = await self.db.scalar(take)
        if not locked:
            logger.debug("Rule %s: another evaluation has it", rule.id)
            return False
        # The rule as committed now: its check time (another pass's), its status and
        # its conditions.
        current = await self.db.scalar(
            select(AlertRule)
            .where(AlertRule.id == rule.id, AlertRule.deleted_at.is_(None), *filters)
            .execution_options(populate_existing=True)
        )
        if current is None or (
            reach is not None and not reach.keeps(current.scope, current.scope_ids)
        ):
            logger.debug("Rule %s: no longer evaluated by this pass", rule.id)
            return False
        return not due_only or self._due(current, datetime.now(UTC))

    async def _mark_checking(self, rule_id: UUID) -> None:
        """The check's mark (shared, so it never waits): another pass that finds the
        rule held passes it over. Taken once the pass will check the rule (taken before
        the locked read, a pass the rule no longer matched passed it over unchecked, and
        so did the pass that found its mark), and in the
        check's savepoint: a check that fails lets it go with what it did, and another
        pass looks again while the failed one cleans up (it passed the rule
        over, and neither checked it)."""
        await self.db.execute(
            select(func.pg_advisory_xact_lock_shared(_lock_key(_CHECK_MARK, rule_id)))
        )

    async def evaluate_all_rules(
        self,
        organization_id: UUID,
        current_user: Any | None = None,
        *,
        due_only: bool = False,
    ) -> dict[str, Any]:
        """Evaluate all active rules for an organization.

        ``due_only`` (the scheduled pass, every minute): only the rules whose check
        interval has passed since they were last evaluated. An evaluation asked for
        by a user takes every rule.

        Per-user site grant: a site-limited caller may only
        trigger evaluation of site-scoped rules targeting a site they can
        access — mirroring ``list_rules`` / ``get_stats``.
        Otherwise a ``site_admin`` (who holds default ``alert:update``)
        could fire alerts + burn notification quota for sibling-site /
        org-wide rules and read org-wide evaluated/fired counts. Org-wide
        and device-scoped rules are not site-resolvable here, so they are
        hidden (fail-closed). No-op for unrestricted / org-admin /
        super_admin / background callers (current_user is None or not
        site-limited) — they keep full org-wide evaluation.
        """
        rule_filters: list[Any] = [
            AlertRule.organization_id == organization_id,
            AlertRule.status == AlertRuleStatus.ACTIVE,
            AlertRule.deleted_at.is_(None),
        ]
        # A site-limited caller's rules, decided on the rows read here and again on
        # each rule as read under its lock (b5).
        reach = _SiteReach(None, current_user)
        rule_filters.extend(reach.sql())
        # A rule's alerts are read by their own queries: its history is not loaded.
        stmt = (
            select(AlertRule)
            .where(*rule_filters)
            .order_by(AlertRule.created_at.desc())
            .execution_options(populate_existing=True)
        )
        result = await self.db.execute(stmt)
        rules = [rule for rule in result.scalars().all() if reach.keeps(rule.scope, rule.scope_ids)]

        total_fired = 0
        rules_evaluated = 0
        rules_failed = 0
        authors: dict[Any, Any] = {}

        for rule in rules:
            # The clock when this rule's turn comes, which is what its last check
            # recorded: the pass's start made a one-minute rule that waited behind
            # slow rules run every two minutes. Its interval and last check are read
            # again then: one shortened while earlier rules were checked waited out the
            # interval the pass had listed.
            if due_only:
                try:
                    await self.db.refresh(
                        rule, attribute_names=["check_interval_seconds", "last_evaluated_at"]
                    )
                except InvalidRequestError:  # deleted meanwhile
                    continue
                if not self._due(rule, datetime.now(UTC)):
                    continue
            rule_id = rule.id
            # Each rule's check is its own transaction: its lock is let go, and what it
            # found committed, as soon as it is done. Held to the pass's end, a rule
            # checked at its start was still held when its next check came, which
            # passed it over; and a pass stopped at its time
            # limit lost every check it had made.
            # A check that fails is undone with its savepoint, and the rule's clear
            # marks are dropped after it (a breach it read before failing must not leave
            # an earlier check's mark to resolve its alert). A check that does not end
            # (cancelled, the task's time limit) is not committed: the caller's rollback
            # undoes it (an alert committed without the runs it
            # reported). A rule is counted once its check is committed; a commit that
            # fails ends the pass with its error.
            # Taken and judged in a savepoint: a rule whose turn fails (its read under
            # the lock, its author's reach) is passed over and counted as failed, and
            # the pass goes on. Outside one, its error ended the pass, every minute,
            # before the rules after it (baseline review B32).
            try:
                async with self.db.begin_nested():
                    taken = await self._take_rule(
                        rule, due_only=due_only, filters=rule_filters, reach=reach
                    )
                    # Judged on the rule as read under its lock: one its author can no
                    # longer act on is paused (G05-4), in every pass.
                    paused = await self._paused_reason(rule, authors) if taken else None
            except Exception as exc:
                if _time_limit_in(exc):
                    raise
                logger.exception("Rule %s: its turn could not be taken", rule_id)
                rules_failed += 1
                await self._commit_turn(rule_id)
                continue
            if not taken:
                await self._commit_turn(rule_id)
                continue
            if paused is not None:
                logger.info("Alert rule %s is paused: %s", rule_id, paused.code)
                await self._commit_turn(rule_id)
                continue
            fired: list[Alert] | None = None
            try:
                async with self.db.begin_nested():
                    await self._mark_checking(rule_id)
                    fired = await self.evaluate_rule(rule)
            except Exception as exc:
                # Undone with its savepoint, leaving it too: not counted.
                fired = None
                if _time_limit_in(exc):
                    raise
                logger.exception("Error evaluating rule %s", rule_id)
                rules_failed += 1
                try:
                    async with self.db.begin_nested():
                        await self._drop_clear_marks(rule_id)
                        # The series it saw breach before failing still must recover.
                        await self._record_breaches(rule_id, *self._take_unsaved_breaches())
                except Exception as dropping:
                    if _time_limit_in(dropping):
                        raise
                    logger.warning("Rule %s: clear marks not dropped after a failed check", rule_id)
            await self._commit_turn(rule_id)
            if fired is not None:
                total_fired += len(fired)
                rules_evaluated += 1

        # The alerts the pass fired, each committed with its check, announced now: at
        # the pass's end, as a failed announcement is rolled back, and a rule still to
        # be checked would read its rows again after that (G05-8).
        await self.deliver_fired()

        # A failed rule is counted in the log, not in the reply (its readers take the
        # two counts it has).
        logger.info(
            "Evaluation for org %s: %d rules evaluated, %d failed, %d alerts fired",
            organization_id,
            rules_evaluated,
            rules_failed,
            total_fired,
        )
        return {
            "rules_evaluated": rules_evaluated,
            "alerts_fired": total_fired,
        }

    async def _commit_turn(self, rule_id: Any) -> None:
        """Commit one rule's turn in a pass; one that cannot be committed is rolled back
        and its error ends the pass."""
        try:
            await self.db.commit()
        except Exception:
            logger.exception("Rule %s: its check could not be committed", rule_id)
            await self.db.rollback()
            raise

    # ------------------------------------------------------------------
    # Auto-Resolution
    # ------------------------------------------------------------------

    async def auto_resolve_alerts(self, organization_id: UUID) -> int:
        """Resolve firing alerts whose auto-resolve window has elapsed.

        Every rule with Auto-resolve on takes part; one without a timeout of its own
        uses :func:`effective_auto_resolve_seconds` (the worker used to pass over it,
        so the editor's default left every alert firing). Each alert is resolved by one
        conditional update (a pass, a second pass or a manual resolve that got there
        first leaves nothing to resolve) and queued, like a manual resolution, for
        :meth:`deliver_resolutions` after the caller's commit: the bulk update used to
        skip the event and the resolve notification.
        """
        now = datetime.now(UTC)

        rule_result = await self.db.execute(
            select(AlertRule).where(
                AlertRule.organization_id == organization_id,
                AlertRule.auto_resolve.is_(True),
                # A disabled rule is not checked: nothing says its conditions cleared.
                AlertRule.status == AlertRuleStatus.ACTIVE,
                AlertRule.deleted_at.is_(None),
            )
        )
        listed = [rule.id for rule in rule_result.scalars().all()]

        self.passed_over = 0
        resolved_count = 0
        authors: dict[Any, Any] = {}
        for rule_id in listed:
            # The rule's check lock, taken as an edit takes it (its mark, then the
            # rule's lock) but without waiting: a check under way holds it until its
            # pass commits, and the breach it saw is not committed yet, so the rule is
            # left to the next pass; a check that comes later finds the rule held as by
            # an edit and waits for this pass (G11-2:
            # the resolver's row lock and the check's advisory lock did not exclude
            # each other). Never waiting, the resolver adds no deadlock.
            if not await self._try_rule_locks(rule_id):
                self.passed_over += 1
                continue
            # One rule's resolutions in a savepoint: a rule whose read or update fails is
            # logged and left to the next pass, and the other rules' resolutions are
            # kept. In the one transaction they shared, its error undid every rule's, in
            # every pass (baseline review B32).
            try:
                async with self.db.begin_nested():
                    ids = await self._auto_resolve_rule(rule_id, now, authors)
            except Exception as exc:
                if _time_limit_in(exc):
                    raise
                logger.exception("Rule %s: its alerts could not be auto-resolved", rule_id)
                continue
            if not ids:
                continue
            self._resolutions.extend(ids)
            resolved_count += len(ids)

        if resolved_count:
            logger.info("Auto-resolved %d alerts for org %s", resolved_count, organization_id)
        return resolved_count

    async def close_alerts_of_what_is_gone(self, organization_id: UUID) -> int:
        """Resolve the open alerts of devices and sites that are deleted, and those a
        reading raised of a device that is at another site now. Only a newer reading ends
        such an alert, and none ever comes from there: it stayed open for good (E1432). What
        an event told of a device that moved is still for somebody to look at. Nothing is
        announced, as when a rule is deleted. One a check holds is left to the next pass."""
        from types import SimpleNamespace

        from app.core.tenancy import tenant_filter
        from app.models.core import Site
        from app.models.devices import Device

        own = SimpleNamespace(organization_id=organization_id, is_site_limited=False)
        device = select(Device.id).where(Device.id == Alert.device_id)
        site = select(Site.id).where(Site.id == Alert.site_id)
        closed = 0
        for gone, why in (
            (device.where(Device.deleted_at.is_not(None)), "The device was deleted"),
            (site.where(Site.deleted_at.is_not(None)), "The site was deleted"),
            (
                device.where(Device.site_id != Alert.site_id, self._metric_born()),
                "The device was moved to another site",
            ),
        ):
            open_alerts = (
                select(Alert.id)
                .where(
                    tenant_filter(Alert, own),
                    Alert.rule_id.is_not(None),
                    Alert.status.in_([AlertStatus.FIRING, AlertStatus.ACKNOWLEDGED]),
                    # What only a person can say is dealt with stays (E1012).
                    ~Alert.extra_metadata.has_key(UNRECORDED_CHANGE_KEY),
                    gone.exists(),
                )
                .with_for_update(of=Alert, skip_locked=True)
            )
            ids = list((await self.db.execute(open_alerts)).scalars())
            if ids:
                await self.db.execute(
                    update(Alert)
                    .where(self._any_of(Alert.id, ids, PG_UUID(as_uuid=True)))
                    .values(
                        status=AlertStatus.RESOLVED,
                        resolved_at=datetime.now(UTC),
                        resolved_by=None,
                        extra_metadata=_with_metadata(cast({"resolution_note": why}, PG_JSONB)),
                    )
                    .execution_options(synchronize_session=False)
                )
                closed += len(ids)
        if closed:
            logger.info("Closed %d alerts of deleted or moved devices and sites", closed)
        return closed

    async def _auto_resolve_rule(
        self, rule_id: UUID, now: datetime, authors: dict[Any, Any]
    ) -> list[Any]:
        """One rule's part of :meth:`auto_resolve_alerts`, its locks taken: the ids of
        the alerts it resolved (none when the rule is left to the next pass)."""
        # Read again under a share lock held to this pass's commit, and judged as it
        # stands then: an edit committed since the list was read (a threshold
        # lowered, Auto-resolve or the rule turned off) is seen, and one not yet
        # committed holds the row, so the rule is left to the next pass; an edit
        # that comes later waits for this pass.
        rule = (
            await self.db.execute(
                select(AlertRule)
                .where(
                    AlertRule.id == rule_id,
                    AlertRule.auto_resolve.is_(True),
                    AlertRule.status == AlertRuleStatus.ACTIVE,
                    AlertRule.deleted_at.is_(None),
                )
                .with_for_update(read=True, skip_locked=True)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if rule is None:
            return []
        # A paused rule is not checked, and its alerts are not resolved either: a
        # resolution sends its rule's notification. They
        # stay as they are until an administrator saves the rule again.
        if await self._paused_reason(rule, authors) is not None:
            return []
        after = effective_auto_resolve_seconds(rule)
        if not after:
            return []
        cutoff = now - timedelta(seconds=after)
        conditions: list[Any] = [
            Alert.rule_id == rule.id,
            Alert.status.in_([AlertStatus.FIRING, AlertStatus.ACKNOWLEDGED]),
            Alert.last_occurrence_at < cutoff,
            # Time does not settle what only a person can say is dealt with: the next change
            # that is refused for it opened the alert again, and each pass announced its end
            # again (E1012).
            ~Alert.extra_metadata.has_key(UNRECORDED_CHANGE_KEY),
        ]
        if rule.rule_type in CHECKED_RULE_TYPES:
            # A checked rule's alert resolves on evidence about it: a check saw its
            # subject clear (its device's samples, its site's events), began after
            # the alert was last seen, and is recent. A check that was skipped,
            # failed, or did not read the subject left no evidence.
            interval = int(rule.check_interval_seconds or 300)
            seen = cast(Alert.extra_metadata[CLEAR_SEEN_KEY].astext, Float)
            conditions += [
                Alert.extra_metadata.has_key(CLEAR_SEEN_KEY),
                # Made under the rule as it stands (not before an edit since).
                Alert.extra_metadata[CLEAR_BASIS_KEY].astext == evidence_basis(rule),
                seen > func.extract("epoch", Alert.last_occurrence_at),
                seen >= (now - timedelta(seconds=2 * interval + 60)).timestamp(),
            ]
        ended = list(
            (
                await self.db.execute(
                    update(Alert)
                    .where(*conditions)
                    .values(
                        status=AlertStatus.RESOLVED,
                        resolved_at=now,
                        resolved_by=None,
                        # Recorded with the resolution: made by the sweep if this
                        # pass stops before it announces.
                        extra_metadata=_with_metadata(literal(_announce_owed(rule), PG_JSONB)),
                    )
                    .returning(
                        Alert.id,
                        Alert.fingerprint,
                        Alert.fired_at,
                        suppressed_now().label("suppressed"),
                    )
                    .execution_options(synchronize_session=False)
                )
            ).all()
        )
        # A long outage has an alert for each dedupe window: one message says that it is
        # over, about the newest of them that is not suppressed. It was one each (E1433).
        # The event goes out for every one: whoever opened a ticket for each closes each.
        told: dict[str, Any] = {}
        for row in sorted(ended, key=lambda r: (not r.suppressed, r.fired_at, r.id)):
            told[row.fingerprint] = row.id
        quiet = [row.id for row in ended if told[row.fingerprint] != row.id]
        if quiet and _notifies_on_resolve(rule):
            await self.db.execute(
                update(Alert)
                .where(self._any_of(Alert.id, quiet, PG_UUID(as_uuid=True)))
                .values(
                    extra_metadata=_with_metadata(
                        literal({RESOLUTION_ANNOUNCED_KEY: ["notify"]}, PG_JSONB)
                    )
                )
                .execution_options(synchronize_session=False)
            )
        return [row.id for row in ended]

    async def _try_rule_locks(self, rule_id: UUID) -> bool:
        """The rule's edit mark and lock if no one holds either, held to this
        transaction's end. In a savepoint: a mark taken without the lock is let go."""
        try:
            async with self.db.begin_nested():
                for kind in (_EDIT_MARK, _RULE_LOCK):
                    taken = await self.db.scalar(
                        select(func.pg_try_advisory_xact_lock(_lock_key(kind, rule_id)))
                    )
                    if not taken:
                        raise _RuleHeld
        except _RuleHeld:
            logger.debug("Rule %s: held by a check or an edit; left to the next pass", rule_id)
            return False
        return True

    async def unsuppress_expired(self) -> int:
        """Remove suppression from alerts whose suppression window expired.

        One that still owes an announcement keeps the time its suppression ended: its
        day to be announced is counted from there (:func:`_announce_day_from`)."""
        now = datetime.now(UTC)
        owes = or_(
            *(Alert.extra_metadata.has_key(kind.announce) for kind in (FIRED, JOINED, RESOLVED)),
        )
        result = await self.db.execute(
            update(Alert)
            .where(
                Alert.suppressed.is_(True),
                Alert.suppressed_until <= now,
            )
            .values(suppressed=False, suppressed_until=case((owes, Alert.suppressed_until)))
            .execution_options(synchronize_session=False)
        )
        count: int = result.rowcount  # type: ignore[attr-defined]
        if count:
            logger.info("Unsuppressed %d alerts", count)
        return count
