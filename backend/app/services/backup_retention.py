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

A full backup (``.fsdnvault``) can lack a secret this instance could not open (E614):
``metadata_json["secrets_left_out"]`` on its row counts them by kind, and is ``{}`` for one
that has them all. A row without that key is from before 27.01, when a full backup was
refused for such a secret, so it has them all too. No schedule makes full backups, so only
the expiry date can remove one: the last whole one outlives it until there is a newer one
that can be restored. One from before 27.01 may lack a module that had not loaded, which
nothing recorded: it outlives its date too, and stands in for no other (E1559).

A delete that a dead network mount never answered may still remove the file once the server
is back, or never happen (``DELETE_UNANSWERED``). Nor is an archive to rely on that its remote
storage did not have when it was to be deleted; it gets the same mark. Such an archive takes no
place of the count limit, and counts as a schedule's complete copy only while there is no other
one.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    ColumnElement,
    Select,
    Text,
    and_,
    cast,
    exists,
    func,
    or_,
    select,
    tuple_,
)
from sqlalchemy.orm import aliased

from app.core.security_utils import MAX_BACKUP_IMPORT_BYTES
from app.modules.backup.models import Backup, BackupSchedule, BackupStatus, StorageLocation

#: A key of ``Backup.metadata_json``: a delete of the file was begun and got no answer, or the
#: answer that the storage does not have it.
DELETE_UNANSWERED = "delete_unanswered"


def _is_complete(model: Any = Backup) -> ColumnElement[bool]:
    # NULL (older archive) is not complete; the column only ever holds an array.
    return func.jsonb_array_length(model.omitted_contributors) == 0


def _may_be_gone(model: Any = Backup) -> ColumnElement[bool]:
    marked: ColumnElement[bool] = model.metadata_json.has_key(DELETE_UNANSWERED)
    return marked


def newest_complete_per_schedule() -> Select[UUID]:
    """Each existing schedule's newest COMPLETED archive with nothing omitted; one whose file
    may be gone only when there is no other.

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
        .order_by(Backup.schedule_id, _may_be_gone(), Backup.created_at.desc(), Backup.id.desc())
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
                ~_may_be_gone(complete),
            ),
        )
    )


def _is_whole_vault(model: Any = Backup) -> ColumnElement[bool]:
    """A full backup that lacks no secret and that nothing was left out of: neither the
    accounts, nor devices or automation rules."""
    left_out = model.metadata_json["secrets_left_out"]
    return and_(
        model.status == BackupStatus.COMPLETED,
        model.include_secrets.is_(True),
        or_(left_out.is_(None), left_out == {}),
        model.include_users.is_(True),
        model.include_devices.is_(True),
        model.include_automation.is_(True),
        func.coalesce(cast(model.device_ids, Text), "[]").in_(("[]", "null")),
    )


def _can_be_restored(model: Any) -> ColumnElement[bool]:
    """What the database knows of whether a restore can read the file: the storage location
    is there and switched on, and the recorded identity of the file is one it accepts. An
    archive from before 27.01 may have none (``recorded_identity``)."""
    identity = model.metadata_json["artifact_identity"]
    size = cast(identity["bytes"], Text)
    here = and_(model.storage_location_id.is_(None), model.storage_type == "local")
    elsewhere = exists().where(
        StorageLocation.id == model.storage_location_id,
        StorageLocation.organization_id.is_not_distinct_from(model.organization_id),
        StorageLocation.is_active.is_not(False),
    )
    sound = and_(
        cast(identity["version"], Text) == "1",
        identity["sha256"].astext.regexp_match("^[0-9a-f]{64}$"),
        size.regexp_match("^[1-9][0-9]{0,8}$"),
        cast(func.substring(size, "^[0-9]{1,9}$"), BigInteger) <= MAX_BACKUP_IMPORT_BYTES,
    )
    return and_(
        model.storage_path.is_not(None),
        or_(here, elsewhere),
        or_(~model.metadata_json.has_key("artifact_identity"), sound),
    )


def whole_vaults() -> Select[UUID]:
    """The full backups that expire only when a newer one stands in (``newer_whole_vaults``)."""
    return select(Backup.id).where(_is_whole_vault())


def newer_whole_vaults(backup: Backup) -> Select[Backup]:
    """The newer whole full backups that may stand in for ``backup``, newest first: of the
    organization or, for the backup of one site, of that site. A backup of one site does not
    stand in for the rest.

    Whether the file can be read, only its storage knows: a deleted storage location leaves
    no trace on the row.
    """
    return (
        select(Backup)
        .where(
            Backup.organization_id.is_not_distinct_from(backup.organization_id),
            or_(Backup.site_id.is_(None), Backup.site_id == backup.site_id),
            tuple_(Backup.created_at, Backup.id) > (backup.created_at, backup.id),
            _is_whole_vault(),
            _is_complete(),
            _can_be_restored(Backup),
        )
        .order_by(Backup.created_at.desc(), Backup.id.desc())
    )


def backups_to_prune(newest_first: Sequence[Any], max_backups: int) -> list[UUID]:
    """The archives a schedule's count limit removes, oldest first.

    ``newest_first`` holds the schedule's COMPLETED archives, newest first, each with
    ``id``, ``omitted_contributors`` and ``metadata_json``. The newest ``max_backups`` stay,
    and so does the newest complete archive when it is older than all of them; while there
    is none, every archive from before 27.01 stays too.

    One whose file may be gone (``DELETE_UNANSWERED``) is not counted: it goes once
    ``max_backups`` others are newer. The newest complete one of them stays while there is no
    other complete archive.
    """
    if max_backups <= 0:
        return []
    keep: set[UUID] = set()
    sure: list[Any] = []  # those that count
    for row in newest_first:
        if len(sure) < max_backups:
            keep.add(row.id)
        if DELETE_UNANSWERED not in row.metadata_json:
            sure.append(row)
    complete = [row.id for row in sure if row.omitted_contributors == []]
    if not complete:
        complete = [row.id for row in newest_first if row.omitted_contributors == []]
        keep.update(row.id for row in newest_first if row.omitted_contributors is None)
    keep.update(complete[:1])
    return [row.id for row in reversed(newest_first) if row.id not in keep]
