# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Alert Rules Engine Schemas
==========================================

Pydantic request/response models for:
  - Alert Rules (CRUD)
  - Alerts (list, acknowledge, resolve, suppress)
  - Evaluation trigger
"""

from __future__ import annotations

import math
from datetime import datetime
from decimal import Decimal
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field, ValidationInfo, field_validator, model_validator

# ==========================================================================
# Alert Rules
# ==========================================================================

# Sized to leave headroom for non-trivial rules but reject 1 MB JSONB-
# stuffing on every write.
_JSONB_MAX_BYTES = 64 * 1024


#: Every whole number up to this a browser reads exactly.
_BROWSER_EXACT_UP_TO = 2**53


def named_target(entry: Any) -> UUID | None:
    """The target one ``scope_ids`` entry names: ``UUID(str(entry))``, exactly as the
    worker has always read it, so an older rule keeps every target it watched,
    however spelled. It is the one reader:
    the worker, the read check, the edit's ownership check and the list, stats and
    manual-run filters (which read the entries in Python, not in SQL) all use it, so
    none can take an entry another does not. None for an entry that
    is no UUID: it names nothing."""
    try:
        return UUID(str(entry))
    except (TypeError, ValueError):
        return None


def named_targets(scope_ids: Any) -> list[UUID]:
    """Every target a rule's ``scope_ids`` name, read by ``named_target``: a list's
    entries (a dict's keys), as the worker has always walked them. Anything else (JSON
    null, text, a number, which the worker's walk failed on) names nothing, so one such
    rule cannot fail a list read over every rule."""
    if isinstance(scope_ids, dict):
        entries: list[Any] = list(scope_ids)
    elif isinstance(scope_ids, list):
        entries = scope_ids
    else:
        return []
    named = (named_target(entry) for entry in entries)
    return [target for target in named if target is not None]


def shown_scope_ids(value: Any) -> list[str] | None:
    """A rule's ``scope_ids`` as a reply shows them: its text entries, and every other
    entry ``named_targets`` reads as a target, as text. An older rule's JSON null names
    nothing, and the reply's ``list[str]`` refused the whole list over it;
    a dict's keys and a number that reads as a UUID name targets
    the worker checks, and the reply showed none of them."""
    if isinstance(value, dict):
        value = list(value)
    if not isinstance(value, list):
        return None
    return [
        entry if isinstance(entry, str) else str(entry)
        for entry in value
        if isinstance(entry, str) or named_target(entry) is not None
    ]


def browser_exact(number: int) -> bool:
    """Whether a browser reads the whole ``number`` exactly. Past 2**53 it reads the
    float nearest it and writes that back as the shortest decimal that reads as it (as
    Python's ``repr`` does), which is ``number`` again for some (10**30) and not for
    others (2**100 comes back as 1267650600228229400000000000000, and 2**53 + 1 as
    2**53): an editor could neither show it nor say whether it changed."""
    if -_BROWSER_EXACT_UP_TO <= number <= _BROWSER_EXACT_UP_TO:
        return True
    try:
        return int(Decimal(repr(float(number)))) == number
    except OverflowError:
        return False


def unreadable_number(value: Any, path: str = "") -> str | None:
    """Where in ``value`` (a path) a whole number is that a browser does not read
    exactly (:func:`browser_exact`), or None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return None if browser_exact(value) else (path or "value")
    if isinstance(value, dict):
        for key, item in value.items():
            found = unreadable_number(item, f"{path}.{key}" if path else str(key))
            if found:
                return found
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found = unreadable_number(item, f"{path}[{index}]")
            if found:
                return found
    return None


def _validate_browser_numbers(name: str, v: dict[str, Any] | None) -> dict[str, Any] | None:
    """A rule stores only numbers its editor reads exactly
    (two stored numbers a browser reads as one let a stale edit write over a change, and
    an untouched one in a list was rewritten)."""
    where = None if v is None else unreadable_number(v)
    if where:
        raise ValueError(
            f"{name}.{where} is a whole number past 2^53 that a browser cannot show "
            "exactly: use one it can (a round number such as 10^30 is one)"
        )
    return v


def _validate_jsonb_size(name: str, v: dict[str, Any] | None) -> dict[str, Any] | None:
    if v is None:
        return v
    import json as _json

    size = len(_json.dumps(v, default=str).encode("utf-8"))
    if size > _JSONB_MAX_BYTES:
        raise ValueError(f"{name} exceeds {_JSONB_MAX_BYTES} bytes (got {size})")
    return v


# The most events a pattern can be asked to count.
PATTERN_COUNT_LIMIT = 1_000_000


class AlertCondition(BaseModel):
    """Flexible condition definition for alert rules."""

    metric: str | None = Field(None, max_length=128, description="Metric name for threshold rules")
    event_type: str | None = Field(
        None, max_length=128, description="Event type glob for pattern rules"
    )
    operator: str | None = Field(
        None, max_length=4, description="Comparison operator: >, <, >=, <=, ==, !="
    )
    value: float | None = Field(None, description="Threshold value")
    min_count: int | None = Field(
        None, ge=1, le=PATTERN_COUNT_LIMIT, description="Minimum event count for pattern rules"
    )
    std_dev_threshold: float | None = Field(
        None, description="Std deviation threshold for anomaly rules"
    )
    # RESERVED: never evaluated by the service. If someone wires up
    # custom-rule evaluation later this MUST be parsed via a safe AST
    # visitor, never ``eval``/``exec`` — keep that contract.
    custom_expression: str | None = Field(
        None, max_length=2048, description="Reserved — must not be eval()'d"
    )


#: The longest pattern window the worker counts over (``conditions.time_window_seconds``).
PATTERN_WINDOW_MAX_SECONDS = 86400


PATTERN_WINDOW_INVALID = (
    "conditions.time_window_seconds must be a whole number of seconds from 1 to "
    f"{PATTERN_WINDOW_MAX_SECONDS} (a day)"
)
PATTERN_COUNT_INVALID = "conditions.min_count must be a whole number from 1 to 1000000"
#: The pattern fields a rule stored before the API checked them may hold as null: an edit
#: that keeps such a null is checked against the stored rule (``keep_null``).
PATTERN_NULLABLE_KEPT = {
    "time_window_seconds": PATTERN_WINDOW_INVALID,
    "min_count": PATTERN_COUNT_INVALID,
}


def _validate_pattern_window(conditions: dict[str, Any] | None, *, keep_null: bool = False) -> None:
    """A pattern window must be a whole number of seconds the worker counts over: it
    accepted any number and the worker counted a longer window over a day. With
    ``keep_null`` (an edit) a null passes here: the route refuses it unless the stored
    rule holds that null already (gate 05 an event type change of a rule
    stored with a null window answered 422)."""
    if not conditions or "time_window_seconds" not in conditions:
        return
    window = conditions["time_window_seconds"]
    if keep_null and window is None:
        return
    if (
        isinstance(window, bool)
        or not isinstance(window, int)
        or not 1 <= window <= PATTERN_WINDOW_MAX_SECONDS
    ):
        raise ValueError(PATTERN_WINDOW_INVALID)


def _validate_pattern_count(conditions: dict[str, Any] | None, *, keep_null: bool = False) -> None:
    """A pattern's count must be a whole number from 1 to a million: the worker took
    3.5 as 3 (one event fewer than asked) and anything unreadable as 1, and the
    ceiling the conditions model states was never applied to what is saved.
    """
    if not conditions or "min_count" not in conditions:
        return
    # Given, it is a count: null is not one (the worker counted it as 1). An edit
    # may keep a stored null (``keep_null``, checked by the route).
    count = conditions["min_count"]
    if keep_null and count is None:
        return
    if (
        isinstance(count, bool)
        or not isinstance(count, int)
        or not 1 <= count <= PATTERN_COUNT_LIMIT
    ):
        raise ValueError(PATTERN_COUNT_INVALID)


DURATION_THRESHOLD_ONLY = (
    "A held duration (for_duration_seconds) applies to threshold rules only; a pattern "
    "or anomaly rule fires when it is checked"
)

#: The rule types that watch a metric. A threshold rule without one raised alerts on any
#: event, an anomaly rule without one was skipped at every check and never said so.
METRIC_RULE_TYPES = ("threshold", "anomaly")
METRIC_REQUIRED = (
    "A threshold or anomaly rule needs the metric it watches (conditions.metric), "
    "for example device.cpu_usage"
)


def named_metric(conditions: Any) -> str | None:
    """The metric a threshold or anomaly rule names, or None when it names none. For a
    threshold rule the events are searched for the name without ``%`` and ``_``: with
    nothing left, every event of the organization matched, and any with a value past the
    limit raised an alert. No metric has such a name for an anomaly rule to read either."""
    metric = conditions.get("metric") if isinstance(conditions, dict) else None
    if not isinstance(metric, str) or not metric.replace("%", "").replace("_", "").strip():
        return None
    return metric


THRESHOLD_UNREADABLE = (
    "A threshold rule compares the reading with a number (conditions.value) by >, >=, <, "
    "<=, == or != (conditions.operator); written otherwise it would never fire"
)


def threshold_reads(conditions: Any) -> bool:
    """Whether the worker can compare a reading as ``conditions`` say. A rule with ``=``
    looked active and never fired."""
    from app.services.alert_rules import AlertRuleService

    if not isinstance(conditions, dict):
        return False
    limit = AlertRuleService._float_limit(
        conditions.get("operator", ">"), conditions.get("value", 0)
    )
    return limit is not None and not (isinstance(limit, tuple) and math.isnan(limit[1]))


# A site, device or device-group rule names what it watches: one naming nothing was
# saved and then never fired (a device rule) or fired organization-wide (a site rule).
TARGETED_SCOPES = ("site", "device", "device_group")
TARGETS_REQUIRED = (
    "A site, device or device-group rule needs the sites, devices or groups it watches (scope_ids)"
)

RULE_BEING_CHECKED = "This rule is being checked right now: save your change again in a moment"

RULE_CHANGED = (
    "This rule was changed since you opened it: open it again to see the change, then save yours"
)

HIDDEN_SETTING_UNKNOWN = (
    "A hidden setting was sent back for a channel setting this rule does not have: type its value"
)


class AlertRuleCreate(BaseModel):
    name: str = Field(..., max_length=255)
    description: str | None = Field(None, max_length=2000)
    rule_type: str = Field("threshold", pattern=r"^(threshold|pattern|anomaly|custom)$")
    severity: str = Field("warning", pattern=r"^(info|warning|critical)$")
    conditions: dict[str, Any] = Field(..., description="Rule conditions as JSONB")
    scope: str = Field("organization", pattern=r"^(organization|site|device_group|device)$")
    # ``scope_ids`` were ``list[str]`` — accepted ``["not-a-uuid"]`` and
    # foreign-org UUIDs alike. Typed strictly + capped; the endpoint
    # additionally verifies every UUID belongs to the caller's org.
    scope_ids: list[UUID] | None = Field(None, max_length=200)
    device_types: list[str] | None = Field(None, max_length=20)
    # The evaluator runs every minute: an interval is whole minutes (a shorter or a
    # broken one could not be honoured; 90 s ran every one or two minutes at random).
    check_interval_seconds: int = Field(300, ge=60, le=86400, multiple_of=60)
    # Held breaches are a threshold rule's: pattern and anomaly rules never used it.
    for_duration_seconds: int = Field(0, ge=0, le=86400)
    cooldown_seconds: int = Field(300, ge=0, le=86400)
    auto_resolve: bool = True
    auto_resolve_after_seconds: int | None = Field(None, ge=60)
    notification_channels: dict[str, Any] = Field(default_factory=dict)
    notify_on_resolve: bool = True
    dedupe_window_seconds: int = Field(3600, ge=60, le=604800)
    tags: list[str] = Field(default_factory=list, max_length=50)
    extra_metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("device_types")
    @classmethod
    def _device_types_items_capped(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        for item in v:
            if len(item) > 64:
                raise ValueError("device_types item exceeds 64 chars")
        return v

    @field_validator("tags")
    @classmethod
    def _tags_items_capped(cls, v: list[str]) -> list[str]:
        for item in v:
            if len(item) > 64:
                raise ValueError("tag item exceeds 64 chars")
        return v

    @field_validator("conditions")
    @classmethod
    def _conditions_size(cls, v: dict[str, Any]) -> dict[str, Any]:
        _validate_pattern_window(v)
        _validate_pattern_count(v)
        _validate_browser_numbers("conditions", v)
        return _validate_jsonb_size("conditions", v) or v

    @model_validator(mode="after")
    def _duration_is_a_thresholds(self) -> AlertRuleCreate:
        if self.for_duration_seconds and self.rule_type != "threshold":
            raise ValueError(DURATION_THRESHOLD_ONLY)
        return self

    @model_validator(mode="after")
    def _metric_named(self) -> AlertRuleCreate:
        if self.rule_type in METRIC_RULE_TYPES and named_metric(self.conditions) is None:
            raise ValueError(METRIC_REQUIRED)
        if self.rule_type == "threshold" and not threshold_reads(self.conditions):
            raise ValueError(THRESHOLD_UNREADABLE)
        return self

    @model_validator(mode="after")
    def _targets_named(self) -> AlertRuleCreate:
        if self.scope in TARGETED_SCOPES and not self.scope_ids:
            raise ValueError(TARGETS_REQUIRED)
        return self

    @model_validator(mode="after")
    def _pattern_counts_recorded_events(self) -> AlertRuleCreate:
        from app.services.alert_rules import never_counted

        if self.rule_type == "pattern" and (why := never_counted(self.conditions)):
            raise ValueError(f"This rule would do nothing: {why}")
        return self

    @field_validator("notification_channels")
    @classmethod
    def _channels_size(cls, v: dict[str, Any]) -> dict[str, Any]:
        _validate_browser_numbers("notification_channels", v)
        from app.services.notification_helpers import editor_recipient_keys

        shown: dict[str, Any] = editor_recipient_keys(
            _validate_jsonb_size("notification_channels", v) or v
        )
        return shown

    @field_validator("extra_metadata")
    @classmethod
    def _meta_size(cls, v: dict[str, Any]) -> dict[str, Any]:
        _validate_browser_numbers("extra_metadata", v)
        return _validate_jsonb_size("extra_metadata", v) or v


class AlertRuleUpdate(BaseModel):
    name: str | None = Field(None, max_length=255)
    description: str | None = Field(None, max_length=2000)
    status: str | None = Field(None, pattern=r"^(active|disabled|draft)$")
    rule_type: str | None = Field(None, pattern=r"^(threshold|pattern|anomaly|custom)$")
    severity: str | None = Field(None, pattern=r"^(info|warning|critical)$")
    conditions: dict[str, Any] | None = None
    scope: str | None = Field(None, pattern=r"^(organization|site|device_group|device)$")
    scope_ids: list[UUID] | None = Field(None, max_length=200)
    device_types: list[str] | None = Field(None, max_length=20)
    check_interval_seconds: int | None = Field(None, ge=60, le=86400, multiple_of=60)
    for_duration_seconds: int | None = Field(None, ge=0, le=86400)
    cooldown_seconds: int | None = Field(None, ge=0, le=86400)
    auto_resolve: bool | None = None
    auto_resolve_after_seconds: int | None = None
    notification_channels: dict[str, Any] | None = None
    notify_on_resolve: bool | None = None
    dedupe_window_seconds: int | None = Field(None, ge=60, le=604800)
    tags: list[str] | None = Field(None, max_length=50)
    extra_metadata: dict[str, Any] | None = None
    # What the editor opened with, for each field it changes: the edit is applied only
    # while each still holds that value (409 otherwise), so a change saved meanwhile by
    # someone else is never written over.
    expected: dict[str, Any] | None = Field(
        None,
        description="The stored value of each changed field as the editor opened it; "
        "a field changed since answers 409",
    )

    # Each tag and device type as on create:
    # an edit stored what a new rule could not hold.
    @field_validator("device_types")
    @classmethod
    def _device_types_items_capped(cls, v: list[str] | None) -> list[str] | None:
        return AlertRuleCreate._device_types_items_capped(v)

    @field_validator("tags")
    @classmethod
    def _tags_items_capped(cls, v: list[str] | None) -> list[str] | None:
        return v if v is None else AlertRuleCreate._tags_items_capped(v)

    @field_validator("conditions")
    @classmethod
    def _conditions_size(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        _validate_pattern_window(v, keep_null=True)
        _validate_pattern_count(v, keep_null=True)
        _validate_browser_numbers("conditions", v)
        return _validate_jsonb_size("conditions", v)

    @field_validator("expected")
    @classmethod
    def _expected_fields(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        if v is None:
            return v
        unknown = sorted(set(v) - (set(cls.model_fields) - {"expected"}) - _EXPECTED_ONLY)
        if unknown:
            raise ValueError(f"expected names fields an edit cannot change: {unknown}")
        # Each opened value against the cap of the field it mirrors, not all of them
        # together: a conditions object near its cap plus the rule type answered 422
        # (gate 04). The names are the edit's own fields, so the whole stays
        # bounded.
        import json as _json

        for name, value in v.items():
            size = len(_json.dumps(value, default=str).encode("utf-8"))
            if size > _JSONB_MAX_BYTES:
                raise ValueError(f"expected.{name} exceeds {_JSONB_MAX_BYTES} bytes (got {size})")
        if "notification_channels" in v:
            # Compared as the reply shows the stored channels (the editor's keys).
            from app.services.notification_helpers import editor_recipient_keys

            v = {**v, "notification_channels": editor_recipient_keys(v["notification_channels"])}
        return v

    @field_validator("notification_channels")
    @classmethod
    def _channels_size(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        _validate_browser_numbers("notification_channels", v)
        from app.services.notification_helpers import editor_recipient_keys

        shown: dict[str, Any] | None = editor_recipient_keys(
            _validate_jsonb_size("notification_channels", v)
        )
        return shown

    @field_validator("extra_metadata")
    @classmethod
    def _meta_size(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        _validate_browser_numbers("extra_metadata", v)
        return _validate_jsonb_size("extra_metadata", v)

    @model_validator(mode="after")
    def _no_null_for_a_value_a_rule_holds(self) -> AlertRuleUpdate:
        # An explicit null clears a field; only these may be empty. ``conditions: null``
        # was stored as JSON null and every later check of the rule failed;
        # a null for any other field the rule holds was stored the
        # same way or failed its save. Leaving a field out keeps it.
        cleared = sorted(
            name for name in self.model_fields_set - _CLEARABLE if getattr(self, name) is None
        )
        if cleared:
            raise ValueError(
                f"{', '.join(cleared)} cannot be null; leave a field out to keep its value"
            )
        return self


#: What an edit's ``expected`` may name besides the fields it changes: the rule's own
#: auto-resolve timeout (null: the default), which the timeout in effect does not tell
#: apart from the default of the same length (12-18 review).
_EXPECTED_ONLY = frozenset({"auto_resolve_after_seconds_own"})

#: The fields an alert rule edit may clear with an explicit null (G05-9).
_CLEARABLE = frozenset(
    {"description", "scope_ids", "device_types", "auto_resolve_after_seconds", "expected"}
)


class AlertRuleResponse(BaseModel):
    id: UUID
    organization_id: UUID
    name: str
    description: str | None
    rule_type: str
    status: str
    severity: str
    conditions: dict[str, Any]
    scope: str
    scope_ids: list[str] | None
    device_types: list[str] | None
    check_interval_seconds: int
    for_duration_seconds: int
    cooldown_seconds: int
    auto_resolve: bool
    auto_resolve_after_seconds: int | None
    #: The rule's own auto-resolve timeout as stored, null when it takes the default:
    #: ``auto_resolve_after_seconds`` is the one in effect, which does not tell an own
    #: timeout from the default of the same length. An edit sends it back in
    #: ``expected`` to have a change of either answered 409.
    auto_resolve_after_seconds_own: int | None = None
    notification_channels: dict[str, Any]
    notify_on_resolve: bool
    dedupe_window_seconds: int
    tags: list[str]
    extra_metadata: dict[str, Any]
    last_evaluated_at: datetime | None
    last_fired_at: datetime | None
    fire_count: int
    is_system: bool
    created_at: datetime
    updated_at: datetime | None
    #: Why the worker leaves this rule alone; null when it runs. The ``author_`` codes:
    #: its author can no longer act on it (G05-4), and an administrator's save runs it
    #: again. The others: the rule itself is the reason, and the text says what to change
    #: before a save runs it (E1531). The code is for the UI to translate, the text its
    #: English fallback; the site name is set for ``author_lacks_site`` only.
    paused_reason: str | None = None
    paused_reason_code: (
        Literal[
            "author_cannot_edit",
            "author_lacks_all_sites",
            "author_lacks_site",
            "conditions_unreadable",
            "comparison_unreadable",
            "targets_gone",
            "event_never_recorded",
            "pattern_unreadable",
        ]
        | None
    ) = None
    paused_site_name: str | None = None

    model_config = {"from_attributes": True}

    @field_validator("scope_ids", mode="before")
    @classmethod
    def _text_entries_only(cls, v: Any) -> list[str] | None:
        return shown_scope_ids(v)

    @field_validator("notification_channels", mode="after")
    @classmethod
    def _channel_secrets_hidden(cls, v: dict[str, Any], info: ValidationInfo) -> dict[str, Any]:
        # Read with ``alert:read`` (a viewer): webhook and Teams URLs, signing secrets
        # and headers are shown as a mask an edit sends back to keep them (S9).
        # Stored sealed (R20): masked as written, so a mask keeps meaning the same value.
        from app.core.channel_secrets import mask_channels, open_channels
        from app.services.notification_helpers import editor_recipient_keys

        masked: dict[str, Any] = mask_channels(
            editor_recipient_keys(open_channels(v)), context=str(info.data.get("id", ""))
        )
        return masked

    @model_validator(mode="after")
    def _auto_resolve_in_effect(self) -> AlertRuleResponse:
        # A rule with Auto-resolve on and no timeout of its own resolves after the
        # default (three checks, at least 15 minutes): the reply says so, instead of
        # an empty timeout that read as "never".
        # A timeout of its own shorter than two checks is shown as the two checks
        # it takes in effect. Auto-resolve off (or a system rule without a timeout of
        # its own): none, whatever is stored.
        from app.services.alert_rules import effective_auto_resolve_seconds

        if "auto_resolve_after_seconds_own" not in self.model_fields_set:
            # Read from the rule (not from a reply validated again): the stored one.
            self.auto_resolve_after_seconds_own = self.auto_resolve_after_seconds
        self.auto_resolve_after_seconds = effective_auto_resolve_seconds(self)
        return self


class AlertRuleListResponse(BaseModel):
    rules: list[AlertRuleResponse]
    total: int


# ==========================================================================
# Alerts
# ==========================================================================


class AlertResponse(BaseModel):
    id: UUID
    organization_id: UUID
    rule_id: UUID
    site_id: UUID | None
    device_id: UUID | None
    severity: str
    title: str
    message: str
    details: dict[str, Any]
    status: str
    fired_at: datetime
    acknowledged_at: datetime | None
    acknowledged_by: UUID | None
    resolved_at: datetime | None
    resolved_by: UUID | None
    fingerprint: str
    occurrence_count: int
    last_occurrence_at: datetime
    suppressed: bool
    suppressed_until: datetime | None
    suppression_reason: str | None
    notifications_sent: int
    last_notified_at: datetime | None
    tags: list[str]
    extra_metadata: dict[str, Any]
    source: str | None
    created_at: datetime
    updated_at: datetime | None
    # ``Alert.still_to_settle``.
    still_to_settle: bool = Field(
        default=False,
        description="The alert is resolved, but not by a person who may settle it: what it is "
        "about still counts, and POST /alerts/{id}/resolve by a person who may change the "
        "firewall (firewall:write at its site) ends that. False while the alert is open.",
    )

    model_config = {"from_attributes": True}

    @field_validator("extra_metadata")
    @classmethod
    def _without_internal_state(cls, value: dict[str, Any]) -> dict[str, Any]:
        # A pending announcement and the clear checks are the server's bookkeeping.
        from app.models.alert_rules import INTERNAL_ALERT_KEYS

        return {k: v for k, v in (value or {}).items() if k not in INTERNAL_ALERT_KEYS}


class AlertListResponse(BaseModel):
    alerts: list[AlertResponse]
    total: int


class AlertAcknowledge(BaseModel):
    """Acknowledge an alert."""

    note: str | None = Field(None, max_length=1000)


class AlertResolve(BaseModel):
    """Manually resolve an alert."""

    resolution_note: str | None = Field(None, max_length=1000)


class AlertSuppress(BaseModel):
    """Suppress an alert for a duration."""

    suppress_minutes: int = Field(..., ge=5, le=43200, description="Duration to suppress (minutes)")
    reason: str | None = Field(None, max_length=1000)


# ==========================================================================
# Evaluation & Stats
# ==========================================================================


class AlertRuleEvaluateRequest(BaseModel):
    """Trigger alert rule evaluation.

    ``organization_id`` used to be accepted on this request and was
    trusted verbatim — a P0 cross-tenant evaluation/notification
    injection vector. The endpoint now always derives the org from the
    authenticated user; the body is retained for forward compatibility
    but accepts no fields.
    """

    model_config = {"extra": "ignore"}


class AlertRuleStatsResponse(BaseModel):
    total_rules: int
    active_rules: int
    disabled_rules: int
    total_alerts: int
    firing_alerts: int
    acknowledged_alerts: int
    alerts_last_24h: int
    critical_firing: int
