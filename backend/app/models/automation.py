# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Automation Models
=================================

Database models for the automation engine:
  - AutomationRuleRecord: Persisted automation rules
  - AutomationExecutionRecord: Rule execution history
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    true,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDMixin


class AutomationRuleRecord(Base, UUIDMixin):
    """Persisted automation rule."""

    __tablename__ = "automation_rules"
    __table_args__ = (
        Index("ix_auto_rules_org_status", "organization_id", "status"),
        Index("ix_auto_rules_trigger", "trigger_type"),
        {"schema": "core"},
    )

    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    trigger_type: Mapped[str] = mapped_column(String(30), nullable=False)
    trigger_config: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    conditions: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    actions: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="active")
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cooldown_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    max_triggers_per_hour: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    trigger_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_triggered: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.users.id", ondelete="SET NULL"),
    )
    # Who created or last saved the rule: its author (null: its creator, for a rule
    # made before this column). A rule whose author may no longer edit automation
    # rules is paused (SORT row 92). No foreign key: set null when a user row went
    # away, a rule saved by them acted as its creator again; the id now stays and
    # the rule stays paused.
    updated_by: Mapped[UUID | None] = mapped_column(nullable=True)


class AutomationExecutionRecord(Base, UUIDMixin):
    """Record of a single rule execution."""

    __tablename__ = "automation_executions"
    __table_args__ = (
        Index("ix_auto_exec_rule", "rule_id"),
        Index("ix_auto_exec_triggered", "triggered_at"),
        Index("ix_auto_exec_org_triggered", "organization_id", "triggered_at"),
        {"schema": "core"},
    )

    # Null once the rule is deleted: its history is kept (G03-2, migration 059), with
    # the name the rule had when it ran.
    rule_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.automation_rules.id", ondelete="SET NULL"),
    )
    rule_name: Mapped[str | None] = mapped_column(String(255))
    # organization_id is denormalized here so we can query by org without joining rules
    # (rules may be deleted but we want to keep execution history)
    organization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="SET NULL"),
    )
    triggered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    trigger_data: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    actions_executed: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    error: Mapped[str | None] = mapped_column(Text)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)


class AutomationRunRecord(Base, UUIDMixin, TimestampMixin):
    """An event-triggered rule's run while it is under way, and the event it ran for.

    One per rule and event (``event_id``), inserted by the event-bus subscriber, which
    returns at once; the run's actions are then driven outside the bus's handler time
    limit, each recorded as it starts and ends (``action_started_at``, ``results``,
    ``next_action``). A delay before an action is a recorded ``resume_at`` (status
    ``waiting``), so a restart resumes it. The driver holds a lease (``lease_token``,
    ``lease_until``); a run whose lease lapsed during an action is interrupted (that
    action's outcome is unknown, so it is never repeated), and one between actions
    resumes. A run that ends closes in three steps, each recovery completes: its row
    alone (``recording``, with what its history says: ``stopped``, ``counted``), then
    its :class:`AutomationExecutionRecord` (the history the Automation page reads,
    under the run's id; ``counting``), then the rule's trigger count (``finished``). It
    stays for a while, so the same event cannot start the rule twice. Migration 051.
    """

    __tablename__ = "automation_runs"
    __table_args__ = (
        UniqueConstraint("rule_id", "event_id", name="uq_automation_runs_rule_id"),
        Index("ix_automation_runs_status", "status", "lease_until"),
        {"schema": "core"},
    )

    #: The rule's id, with no foreign key: a finished run outlives its rule, for
    #: :data:`~app.services.automation.RUN_KEEP_FINISHED`, as the record that the event
    #: started it (a rule deleted and restored from a backup keeps its id, and a
    #: redelivery of the event must find the run). A run is admitted under a key-share
    #: lock on the rule's row, and a rule with an unfinished run is not deleted.
    rule_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"),
        nullable=False,
    )
    event_id: Mapped[str] = mapped_column(String(128), nullable=False)
    #: queued, admitting (its throttle check under way: a run that stops there is
    #: closed unrun), running, waiting; closed: recording (its history still to write),
    #: counting (its history written, the rule's trigger count still to take), finished
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    #: The rule's definition when the event selected it; a run whose rule changed stops.
    definition_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    triggered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    trigger_data: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    #: The trigger as the bus published it (JSON text, lossless: a NUL, NaN or an
    #: unpaired surrogate escaped), which the actions receive; ``trigger_data`` is what
    #: JSONB can hold, for the history.
    trigger_wire: Mapped[str | None] = mapped_column(Text)
    next_action: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # How many actions its rule had when the run was admitted (065): recovery tells
    # a stopped run's last action by it, as the rule may have changed since (SORT
    # row 5). None for a run admitted before.
    action_count: Mapped[int | None] = mapped_column(Integer)
    results: Mapped[list[Any]] = mapped_column(JSONB, nullable=False, default=list)
    action_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resume_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lease_token: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: Why the run stopped short (its history's error), decided as it closed.
    stopped: Mapped[str | None] = mapped_column(Text)
    #: Whether the rule's trigger count takes the run (False: it never got past its
    #: admission).
    counted: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true()
    )


class AutomationRunResultRecord(Base):
    """A finished action's result, kept apart from its run's row (G03-6).

    The driver records an action's result with the run's next step in one update of
    the run's row, and that update can wait on the row's lock: a stalled earlier write
    holding the row, during a stop, with no new connection to be had, lost the result
    (the run then closed as unknown). Before that update the driver inserts the result
    here, through a connection of its own (``app/db/session.py``
    ``result_session_factory``): an insert into this table waits on no run's row (no
    foreign key, so not even a key-share lock), and one per run and action
    (``ON CONFLICT DO NOTHING``). Recovery folds a kept result into a run that stopped
    with that action's start recorded and resumes it, as the driver would have gone
    on. Rows of runs no longer kept are removed with them. Migration 064.
    """

    __tablename__ = "automation_run_results"
    __table_args__ = ({"schema": "core"},)

    #: The run (``automation_runs.id``), with no foreign key: see above.
    run_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    #: The action's place in the run's rule (``automation_runs.next_action`` while it ran).
    action_index: Mapped[int] = mapped_column(Integer, primary_key=True)
    #: The result as the run's ``results`` and its history keep it.
    entry: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    #: The run's next step the driver decided with it (the next action, or the rule's
    #: length when the chain ends there).
    next_action: Mapped[int] = mapped_column(Integer, nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
