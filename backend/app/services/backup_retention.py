# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Which archives retention may delete: never a schedule's last good copy.

An archive whose module failed to collect, or whose module never loaded, is stored as
COMPLETED with the missing contributors in ``Backup.omitted_contributors``. Retention
used to count it like any other, so with ``max_backups=1`` tonight's partial archive
deleted yesterday's complete one, and an expiry sweep could delete the last complete
archive while the newer runs kept failing.

``omitted_contributors`` has three states: ``[]`` complete (every expected contributor
collected), a list of ids partial, and NULL for an archive recorded before 27.01. Those
older archives cannot be judged: a Celery worker child used to store core-only archives
as complete without a word. So a schedule's newest complete archive is always kept, and
until a schedule has one, none of its older archives is deleted by count or expiry.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from uuid import UUID

from sqlalchemy import ColumnElement, Select, exists, func, select
from sqlalchemy.orm import aliased

from app.modules.backup.models import Backup, BackupSchedule, BackupStatus


def _is_complete(model: Any = Backup) -> ColumnElement[bool]:
    # NULL (older archive) is not complete; the column only ever holds an array.
    return func.jsonb_array_length(model.omitted_contributors) == 0


def newest_complete_per_schedule() -> Select[UUID]:
    """Each existing schedule's newest COMPLETED archive with nothing omitted.

    A deleted schedule's archives expire as usual: the operator removed it.
    """
    return (
        select(Backup.id)
        .join(BackupSchedule, BackupSchedule.id == Backup.schedule_id)
        .where(
            BackupSchedule.deleted_at.is_(None),
            Backup.schedule_id.isnot(None),
            Backup.status == BackupStatus.COMPLETED,
            _is_complete(),
        )
        .distinct(Backup.schedule_id)
        .order_by(Backup.schedule_id, Backup.created_at.desc(), Backup.id.desc())
    )


def older_archives_of_schedules_without_a_complete_one() -> Select[UUID]:
    """An existing schedule's archives from before 27.01, while it has no complete one."""
    complete = aliased(Backup)
    return (
        select(Backup.id)
        .join(BackupSchedule, BackupSchedule.id == Backup.schedule_id)
        .where(
            BackupSchedule.deleted_at.is_(None),
            Backup.status == BackupStatus.COMPLETED,
            Backup.omitted_contributors.is_(None),
            ~exists().where(
                complete.schedule_id == Backup.schedule_id,
                complete.status == BackupStatus.COMPLETED,
                _is_complete(complete),
            ),
        )
    )


def backups_to_prune(newest_first: Sequence[Any], max_backups: int) -> list[UUID]:
    """The archives a schedule's count limit removes, oldest first.

    ``newest_first`` holds the schedule's COMPLETED archives, newest first, each with
    ``id`` and ``omitted_contributors``. The newest ``max_backups`` stay, and so does the
    newest complete archive when it is older than all of them; while there is none,
    every archive from before 27.01 stays too.
    """
    if max_backups <= 0:
        return []
    keep = {row.id for row in newest_first[:max_backups]}
    complete = next((row.id for row in newest_first if row.omitted_contributors == []), None)
    if complete is not None:
        keep.add(complete)
    else:
        keep.update(row.id for row in newest_first if row.omitted_contributors is None)
    return [row.id for row in reversed(newest_first) if row.id not in keep]
