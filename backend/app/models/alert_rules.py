# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Alert Rules Engine Models
=========================================

User-configurable alerting rules that evaluate against events and metrics
to generate alerts with multi-channel notifications.

"CPU utilization > 90% for 5 minutes → critical alert → Slack + email + in-app."
"""

from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import AuditMixin, Base, SoftDeleteMixin, UUIDMixin

if TYPE_CHECKING:
    pass


# ==========================================================================
# Enumerations
# ==========================================================================


class AlertRuleType(StrEnum):
    """Type of alert rule evaluation."""

    THRESHOLD = "threshold"
    PATTERN = "pattern"
    ANOMALY = "anomaly"
    CUSTOM = "custom"


class AlertRuleStatus(StrEnum):
    """Whether an alert rule is active."""

    ACTIVE = "active"
    DISABLED = "disabled"
    DRAFT = "draft"


class AlertSeverity(StrEnum):
    """Alert severity levels."""

    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class AlertStatus(StrEnum):
    """Lifecycle status of a fired alert."""

    FIRING = "firing"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    SUPPRESSED = "suppressed"


# ==========================================================================
# AlertRule - User-configurable rule definitions
# ==========================================================================


class AlertRule(Base, UUIDMixin, AuditMixin, SoftDeleteMixin):
    """A configurable alert rule that evaluates conditions to fire alerts."""

    __tablename__ = "alert_rules"
    __table_args__ = (
        Index("ix_alert_rules_org", "organization_id"),
        Index("ix_alert_rules_status", "status"),
        Index("ix_alert_rules_type", "rule_type"),
        Index("ix_alert_rules_scope_ids", "scope_ids", postgresql_using="gin"),
        {"schema": "events"},
    )

    # ── Identity ──
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # ── Rule definition ──
    rule_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default=AlertRuleType.THRESHOLD,
    )
    status: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default=AlertRuleStatus.ACTIVE,
    )
    # When the rule was last turned on (``status`` set to active from another): a
    # pattern counts nothing from before it, nor from before ``created_at``.
    enabled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    severity: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default=AlertSeverity.WARNING,
    )

    # Conditions — flexible JSONB structure:
    #   threshold: {"metric": "cpu_utilization", "operator": ">", "value": 90}
    #   pattern:   {"event_type": "device.offline", "min_count": 3}
    #   anomaly:   {"metric": "traffic_in", "std_dev_threshold": 3.0}
    conditions: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    # ── Scope ──
    scope: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="organization",
    )  # "organization", "site", "device_group", "device"
    scope_ids: Mapped[list[Any] | None] = mapped_column(
        JSONB,
        nullable=True,
    )  # list of UUIDs for targeted scope
    device_types: Mapped[list[Any] | None] = mapped_column(
        JSONB,
        nullable=True,
    )  # optional device type filter

    # ── Timing ──
    check_interval_seconds: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=300,
    )
    for_duration_seconds: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
    )  # condition must persist for N seconds before firing
    cooldown_seconds: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=300,
    )  # min time between re-firing

    # ── Resolution ──
    auto_resolve: Mapped[bool] = mapped_column(Boolean, default=True)
    auto_resolve_after_seconds: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )

    # ── Notifications ──
    notification_channels: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
        default=dict,
    )  # {"email": {"to": [...]}, "slack": {"channel": "..."}, "webhook": {...}}
    notify_on_resolve: Mapped[bool] = mapped_column(Boolean, default=True)

    # ── Deduplication ──
    dedupe_window_seconds: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=3600,
    )

    # ── Tags & extra metadata ──
    tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    extra_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    # ── Stats (denormalized, updated on evaluation) ──
    last_evaluated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    # The longest check interval in force since the last check: the one it was made
    # under, raised by an edit to any longer one saved since. A pattern rule whose
    # interval was shortened before its next check catches up two of these (it was
    # still owed them).
    owed_interval_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_fired_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    fire_count: Mapped[int] = mapped_column(Integer, default=0)
    is_system: Mapped[bool] = mapped_column(Boolean, default=False)

    # ── Relationships ──
    alerts: Mapped[list["Alert"]] = relationship(
        "Alert",
        back_populates="rule",
        cascade="all, delete-orphan",
    )


# ==========================================================================
# Alert - Fired alert instances
# ==========================================================================


# A resolution's announcement (the ``alert.resolved`` event and the resolve
# notification) waits on the alert itself until it is made, in ``extra_metadata``: the
# epoch second from which a delivery may claim it (0: at once). A delivery claims it for
# a while, announces, then removes it; what a crash or a stopped worker left behind is
# delivered by the sweep. Internal: the API reply does not show it.
RESOLUTION_ANNOUNCE_KEY = "_resolution_announce_after"
# The parts of that announcement already made ("event", "notify"): a delivery that
# failed part way makes only the rest again.
RESOLUTION_ANNOUNCED_KEY = "_resolution_announced"
# How many deliveries claimed it (each claim holds twice as long as the one before).
RESOLUTION_ATTEMPTS_KEY = "_resolution_attempts"
# The claim of the delivery that holds it (a random id): only that delivery records the
# parts it made or removes the marks. A delivery slower than its claim whose claim
# another took meanwhile stops instead of finishing on that one's marks.
RESOLUTION_CLAIM_KEY = "_resolution_claim"
# When a check last saw the alert's subject clear (the epoch second the check began):
# a checked rule's alert resolves itself only on such a check, later than its last
# occurrence and recent.
CLEAR_SEEN_KEY = "_clear_seen_at"
# The series (a metric's labels) a check saw breach for the alert: it resolves itself only
# once a check reads each of them clear (another series of the device reading clear while
# the one that breached stopped reporting is no evidence).
BREACH_SERIES_KEY = "_breach_series"
# The time (epoch seconds) of the newest sample a check saw breach for the alert, fired
# or not, per series: each series recovers only on samples newer than its own (an
# anomalous sample judged again as the baseline moves is no recovery).
BREACH_AT_KEY = "_breach_at"
# The time (epoch seconds) of each series' newest sample of the alert's site read by the
# checks that fired it or found it again, per series: a later sample of a series, or any
# sample of one they did not read, is new evidence. Measured from the alert's last
# occurrence instead, a series firing again hid another's sample that came in late,
# stamped before it.
JUDGED_AT_KEY = "_judged_at"
# Per pattern check that reported a run (its time, as the runs record it): the alert it
# fired or counted the run on and the count it told. A run that grows at later checks
# raises that alert's ``peak_count``; its told ``event_count`` stays (row 17).
PATTERN_RUN_ALERTS_KEY = "_pattern_run_alerts"
# What the check that made the clear mark judged by (:func:`evidence_basis` of its rule):
# a mark made under other conditions, another scope or before the rule was last turned
# on is no evidence.
CLEAR_BASIS_KEY = "_clear_basis"
# The resolve notification's recipients already settled (sent, handed to the retry queue,
# or refused for good), as hashed keys: a delivery that failed part way sends only the rest.
RESOLUTION_SENT_KEY = "_resolution_sent"
# A new alert's announcement (the ``alert.fired`` event and its notification) is kept
# the same way under keys of its own, written with the check that fired it: a check
# undone after firing announces nothing, and one committed is announced once (G05-8).
FIRED_ANNOUNCE_KEY = "_fired_announce_after"
FIRED_ANNOUNCED_KEY = "_fired_announced"
FIRED_ATTEMPTS_KEY = "_fired_attempts"
FIRED_CLAIM_KEY = "_fired_claim"
FIRED_SENT_KEY = "_fired_sent"
#: The same marks of the notification about devices an open anomaly alert took in after it
#: fired (E1028), with their names and when the last of them came.
JOINED_ANNOUNCE_KEY = "_joined_announce_after"
JOINED_ANNOUNCED_KEY = "_joined_announced"
JOINED_ATTEMPTS_KEY = "_joined_attempts"
JOINED_CLAIM_KEY = "_joined_claim"
JOINED_SENT_KEY = "_joined_sent"
JOINED_DEVICES_KEY = "_joined_devices"
JOINED_AT_KEY = "_joined_at"
#: Per recipient told of the first of those names when more devices came: how many of them.
JOINED_TOLD_KEY = "_joined_told"
# An OPNsense load cut FreeSDN off, and what did it was, or can have been, a saved change
# that is not FreeSDN's own: this on its alert is all that says so, also once a plugin or an
# automation resolved that (``opnsense_waiting_loads.what_is_held``). Its value: the
# configuration history entry FreeSDN got in with after that load, or true.
UNRECORDED_CHANGE_KEY = "_unrecorded_change"
# The server's bookkeeping in ``extra_metadata``: the API reply does not show it.
INTERNAL_ALERT_KEYS = frozenset(
    {
        RESOLUTION_ANNOUNCE_KEY,
        RESOLUTION_ANNOUNCED_KEY,
        RESOLUTION_ATTEMPTS_KEY,
        RESOLUTION_CLAIM_KEY,
        RESOLUTION_SENT_KEY,
        FIRED_ANNOUNCE_KEY,
        FIRED_ANNOUNCED_KEY,
        FIRED_ATTEMPTS_KEY,
        FIRED_CLAIM_KEY,
        FIRED_SENT_KEY,
        JOINED_ANNOUNCE_KEY,
        JOINED_ANNOUNCED_KEY,
        JOINED_ATTEMPTS_KEY,
        JOINED_TOLD_KEY,
        JOINED_CLAIM_KEY,
        JOINED_SENT_KEY,
        JOINED_DEVICES_KEY,
        JOINED_AT_KEY,
        UNRECORDED_CHANGE_KEY,
        CLEAR_SEEN_KEY,
        CLEAR_BASIS_KEY,
        BREACH_SERIES_KEY,
        BREACH_AT_KEY,
        JUDGED_AT_KEY,
        PATTERN_RUN_ALERTS_KEY,
    }
)


class Alert(Base, UUIDMixin, AuditMixin):
    """An alert instance fired by an AlertRule evaluation."""

    __tablename__ = "alerts"
    __table_args__ = (
        Index("ix_alerts_org", "organization_id"),
        Index("ix_alerts_rule", "rule_id"),
        Index("ix_alerts_status", "status"),
        Index("ix_alerts_severity", "severity"),
        Index("ix_alerts_fired_at", "fired_at"),
        # Every check's newest-alert read and an edit's re-key (055, G05-11).
        Index("ix_alerts_rule_fingerprint_fired", "rule_id", "fingerprint", "fired_at"),
        {"schema": "events"},
    )

    # ── Identity ──
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    rule_id: Mapped[UUID] = mapped_column(
        ForeignKey("events.alert_rules.id", ondelete="CASCADE"),
        nullable=False,
    )
    site_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.sites.id", ondelete="SET NULL"),
        nullable=True,
    )
    device_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("devices.devices.id", ondelete="SET NULL"),
        nullable=True,
    )

    # ── Alert content ──
    severity: Mapped[str] = mapped_column(String(50), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    # ── Status ──
    status: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default=AlertStatus.FIRING,
    )
    fired_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    acknowledged_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    acknowledged_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.users.id", ondelete="SET NULL"),
        nullable=True,
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    resolved_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.users.id", ondelete="SET NULL"),
        nullable=True,
    )

    # ── Deduplication ──
    fingerprint: Mapped[str] = mapped_column(String(255), nullable=False)
    occurrence_count: Mapped[int] = mapped_column(Integer, default=1)
    last_occurrence_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # ── Suppression ──
    suppressed: Mapped[bool] = mapped_column(Boolean, default=False)
    suppressed_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    suppression_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)

    # ── Notification tracking ──
    notifications_sent: Mapped[int] = mapped_column(Integer, default=0)
    last_notified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # ── Tags & extra metadata ──
    tags: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    extra_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    source: Mapped[str | None] = mapped_column(String(100), nullable=True)

    # ── Relationships ──
    rule: Mapped["AlertRule"] = relationship(
        "AlertRule",
        back_populates="alerts",
    )

    @property
    def still_to_settle(self) -> bool:
        """Whether resolving this resolved alert still ends something: a rule, a plugin or
        somebody who may not settle it resolved it, and it is the record of what a person has
        to say is dealt with (``UNRECORDED_CHANGE_KEY``). What the resolve route goes by, and
        in the reply, for the page's button (E889)."""
        recorded = UNRECORDED_CHANGE_KEY in (self.extra_metadata or {})
        return recorded and self.status == AlertStatus.RESOLVED
