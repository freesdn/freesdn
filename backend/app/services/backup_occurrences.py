# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Backup schedule occurrences: one due time, carried across retries and worker restarts.

The scheduler holds the schedule row's lock while it works on an occurrence, so whoever
finds an occurrence still RUNNING under that lock knows its worker stopped mid-attempt,
or lost its database connection (and with it the lock) while it carries on. The second
case is why the occurrence row is locked too, and why every write to it names the attempt
it is about (``attempt_backup_id``, a fencing token):

* ``mark_transfer`` runs just before an attempt's archive leaves this process (a remote
  upload, or publishing the file on local or NFS storage). Under the row lock it checks
  the attempt is still the occurrence's running one, then records that its transfer
  started. A worker that took the occurrence over reads it
  under the same lock, so either it sees the mark (and holds the occurrence for an
  operator), or the stale worker sees the change (and sends nothing).
* ``settle_attempt`` records an attempt's outcome only while it is still the
  occurrence's attempt; a stale worker's late outcome is dropped.
* ``start_attempt`` creates an occurrence only while the schedule is still due at that
  time, and never replaces an attempt that left an archive behind.

What an attempt left decides what happens next:

* its archive is stored: the occurrence is finished without making another;
* its transfer started (or the write journal says it was dispatched): an archive may
  exist at the destination, so the occurrence waits for an operator and nothing is sent
  again; the schedule moves on to its next due time. A journal reservation closed
  before dispatch proves nothing was sent, whatever the mark says;
* nothing was sent: it is tried again after a pause that doubles each time, and after
  ``MAX_ATTEMPTS``, or when the pause would reach the next due time, the occurrence is
  given up and the schedule moves on.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.remote_write_operations import operations
from app.modules.backup.models import (
    Backup,
    BackupSchedule,
    BackupScheduleOccurrence,
    BackupStatus,
    OccurrenceState,
)

MAX_ATTEMPTS = 6
_LONGEST_PAUSE = timedelta(hours=1)
# Finished occurrences are kept this long after they finished, then removed.
KEEP_FINISHED = timedelta(days=30)
# Journal phases after which an upload may exist at the destination.
_SENT_PHASES = ("dispatched", "acknowledged")


class AttemptSuperseded(RuntimeError):
    """This attempt is no longer its occurrence's running one: another worker took over."""


def pause_after(attempts: int) -> timedelta:
    """1, 2, 4, 8, 16, 32 minutes after the 1st to 6th failed attempt; at most an hour."""
    return min(timedelta(minutes=2 ** max(attempts - 1, 0)), _LONGEST_PAUSE)


def next_state(
    outcome: OccurrenceState, attempts: int, *, now: datetime, next_due: datetime
) -> tuple[OccurrenceState, datetime | None]:
    """The occurrence's state after an attempt's outcome, and when to try again.

    A RETRY whose attempts ran out, or whose pause would reach ``next_due``, is FAILED.
    """
    if outcome != OccurrenceState.RETRY:
        return outcome, None
    resume_at = now + pause_after(attempts)
    if attempts >= MAX_ATTEMPTS or resume_at >= next_due:
        return OccurrenceState.FAILED, None
    return OccurrenceState.RETRY, resume_at


async def occurrence_for(
    session: AsyncSession, schedule: Any, due_at: datetime
) -> BackupScheduleOccurrence | None:
    """The occurrence of ``schedule`` due at ``due_at``, if one was started."""
    return (
        await session.execute(
            select(BackupScheduleOccurrence)
            .where(
                BackupScheduleOccurrence.schedule_id == schedule.id,
                BackupScheduleOccurrence.scheduled_for == due_at,
            )
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


async def _locked(session: AsyncSession, occurrence_id: UUID) -> BackupScheduleOccurrence | None:
    return (
        await session.execute(
            select(BackupScheduleOccurrence)
            .where(BackupScheduleOccurrence.id == occurrence_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


async def start_attempt(
    session: AsyncSession,
    schedule: Any,
    due_at: datetime,
    occurrence: BackupScheduleOccurrence | None,
    backup_id: UUID,
) -> BackupScheduleOccurrence:
    """Record an attempt and the archive id it will use, and commit, before it starts.

    Raises ``AttemptSuperseded`` when it must not start: the schedule is no longer due at
    ``due_at`` (a worker that lost its claim and stalled, while another ran this time; or
    the schedule was deleted),
    the occurrence exists already (inserted meanwhile), or the previous attempt turns out
    to have left something (that state is recorded; the next tick acts on it).
    """
    if occurrence is None:
        current = (
            await session.execute(
                select(BackupSchedule.next_run_at)
                .where(BackupSchedule.id == schedule.id, BackupSchedule.deleted_at.is_(None))
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if current != due_at:
            await session.rollback()
            raise AttemptSuperseded("the schedule moved on before the attempt")
        occurrence = BackupScheduleOccurrence(
            schedule_id=schedule.id,
            organization_id=schedule.organization_id,
            scheduled_for=due_at,
            attempts=0,
        )
        session.add(occurrence)
    else:
        # What this worker read before the lock: one that stalled after reading an
        # eligible retry must not start it once another attempt ran meanwhile and set a
        # newer pause (gate 06 follow-up; the lock re-reads the row into this object).
        expected_attempts = occurrence.attempts
        locked = await _locked(session, occurrence.id)
        if (
            locked is None
            or locked.state not in (OccurrenceState.RETRY,)
            or locked.attempts != expected_attempts
            or (locked.next_attempt_at is not None and locked.next_attempt_at > datetime.now(UTC))
        ):
            await session.rollback()
            raise AttemptSuperseded("the occurrence changed before the attempt")
        left = await _what_the_attempt_left(session, locked)
        if left != OccurrenceState.RETRY:
            locked.state = left
            locked.next_attempt_at = None
            await session.commit()
            raise AttemptSuperseded("the previous attempt left an archive")
        occurrence = locked
    occurrence.state = OccurrenceState.RUNNING
    occurrence.attempts += 1
    occurrence.attempt_backup_id = backup_id
    occurrence.transfer_started_at = None
    occurrence.next_attempt_at = None
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise AttemptSuperseded("another worker started this occurrence") from None
    return occurrence


async def mark_transfer(
    session: AsyncSession, occurrence_id: UUID, backup_id: UUID, now: datetime
) -> None:
    """The fence before a remote transfer: record that it starts, or raise if superseded."""
    row = await _locked(session, occurrence_id)
    if row is None or row.state != OccurrenceState.RUNNING or row.attempt_backup_id != backup_id:
        await session.rollback()
        raise AttemptSuperseded("another worker took this occurrence over")
    row.transfer_started_at = now
    await session.commit()


async def _what_the_attempt_left(
    session: AsyncSession, row: BackupScheduleOccurrence
) -> OccurrenceState:
    backup_id = row.attempt_backup_id
    if backup_id is None:
        return OccurrenceState.RETRY
    backup = await session.get(Backup, backup_id, populate_existing=True)
    if backup is not None and backup.status == BackupStatus.COMPLETED:
        return OccurrenceState.COMPLETED
    phase = (
        await session.execute(select(operations.c.phase).where(operations.c.backup_id == backup_id))
    ).scalar_one_or_none()
    if phase in _SENT_PHASES:
        return OccurrenceState.NEEDS_INSPECTION
    if phase == "cancelled":
        # Closed from "reserved" (a compare-and-set): never dispatched, nothing sent.
        return OccurrenceState.RETRY
    if row.transfer_started_at is not None:
        return OccurrenceState.NEEDS_INSPECTION
    return OccurrenceState.RETRY


async def settle_attempt(
    session: AsyncSession,
    occurrence_id: UUID,
    backup_id: UUID | None,
    *,
    now: datetime,
    next_due: datetime,
    reason: str | None = None,
    stored: bool = False,
) -> OccurrenceState | None:
    """Record what attempt ``backup_id`` left, under the row lock, and commit.

    ``stored`` says the caller saw the attempt's archive stored. Returns the occurrence's
    new state, or None when the attempt is no longer the occurrence's running one: a newer
    attempt replaced it, or a worker that took the occurrence over already settled it
    (nothing is written).
    """
    row = await _locked(session, occurrence_id)
    if row is None or row.attempt_backup_id != backup_id:
        await session.rollback()
        return None
    outcome = OccurrenceState.COMPLETED if stored else await _what_the_attempt_left(session, row)
    if row.state != OccurrenceState.RUNNING and outcome != OccurrenceState.COMPLETED:
        # Settled already (held for an operator, or given up) by a worker that took the
        # occurrence over and moved the schedule on. A late outcome of the same attempt
        # does not reopen it: a journal reservation cancelled after the hold made it a
        # retry at a due time the schedule had left, which nobody runs (gate 06
        # follow-up). Only a stored archive is news: it finishes the occurrence.
        await session.rollback()
        return None
    state, resume_at = next_state(outcome, row.attempts, now=now, next_due=next_due)
    row.state = state
    row.next_attempt_at = resume_at
    if reason is not None and state != OccurrenceState.COMPLETED:
        row.last_error = reason[:255]
    await session.commit()
    return state


async def forget_finished(
    session: AsyncSession, schedule_id: UUID, now: datetime, *, keep: UUID
) -> None:
    """Remove this schedule's occurrences that finished more than ``KEEP_FINISHED`` ago.

    Counted from when they finished, not from their due time: a worker that stalled on an
    old due time must still find it taken. ``keep`` (the occurrence just handled) is
    never removed. Held (needs_inspection) occurrences stay until an operator resolves
    them.
    """
    await session.execute(
        delete(BackupScheduleOccurrence).where(
            BackupScheduleOccurrence.schedule_id == schedule_id,
            BackupScheduleOccurrence.id != keep,
            BackupScheduleOccurrence.state.in_([OccurrenceState.COMPLETED, OccurrenceState.FAILED]),
            BackupScheduleOccurrence.updated_at < now - KEEP_FINISHED,
        )
    )
    await session.commit()
