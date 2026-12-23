# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Pre-restore snapshot ("rollback slot") — one-click undo for restores.

The Cisco DNA Center backup/restore feature lets operators "undo" the
most recent restore by automatically capturing a snapshot of the
current state BEFORE applying the restore. If the restore goes
sideways (data the operator didn't expect to lose, a misclicked
selective-restore, etc.), the rollback slot is restorable via the
same UI as any other backup.

We adopt the same pattern:

1. **Before** the central restore loop runs, ``capture_rollback_slot``
   creates a fresh ``Backup`` row in COMPLETED state holding the
   CURRENT instance's state, tagged ``backup_type="rollback_slot"``
   and linked to the ``RestoreJob`` it preceded via the
   ``rollback_for_restore_job_id`` field.
2. The restore proceeds. Per-module results are recorded on the
   ``RestoreJob``.
3. If the operator clicks "Undo last restore," the UI passes the
   rollback slot's backup_id to ``restore_from_backup`` like any
   other restore. The result is the pre-restore state.

Trade-offs (documented for ops + the audit trail):

- **Storage cost**: rollback slots count against the same retention
  policy as user-created backups. Default retention 7 days, so a
  rollback slot from a botched restore is recoverable for a week.
- **Encryption**: the slot is a CONFIG snapshot (``.fsdn``) sealed
  with the instance ``SECRET_KEY``, because there is no operator
  passphrase to collect on a restore that has already been
  authorised. It is therefore bound to this instance and is NOT the
  ``.fsdnvault`` posture a user can choose for their own backups.
- **What it does NOT contain**: no credential secrets (API keys,
  tokens, SSH private keys, certificates, SNMP communities), no user
  password hashes, no roles/is_superuser, no MFA secrets —
  ``include_secrets=False`` says so on the row, and the user rows it
  does carry are identity only (see the ``include_secrets`` branch in
  ``BackupService._collect_data``). Undoing a restore therefore
  returns the CONFIG to its pre-restore shape and leaves the live
  credential vault, password hashes and roles exactly as the botched
  restore left them. That is safe
  rather than destructive only because ``_BLOCKED_FIELDS`` in
  ``app/services/backup.py`` derives the credential secret columns
  from ``CREDENTIAL_SECRET_FIELDS``, so a config-only restore cannot
  write the ``None`` placeholders over live ciphertext; without that
  guard, clicking "undo" would itself have wiped the vault.
- **Addresses**: a login stays with the address it is for, so a
  snapshot restored over a record that has a login leaves both. The
  slot carries a keyed hash of each login (``for_undo``), and the undo
  puts the address of one that is still the same back. Where the
  restore brought another password, the record keeps the address the
  restore gave it, and the report names it.
- **What it cannot undo**: ``_restore_data`` only INSERTs and
  UPDATEs — it never deletes. Restoring the slot cannot remove rows
  the botched restore created; it can only put the rows that existed
  before back the way they were.
- **No DB-level snapshot**: an earlier version of this docstring
  claimed the capture ran in a REPEATABLE READ transaction. It never
  did — nothing on the backup path sets an isolation level. The capture
  reads through the caller's own session immediately before the
  restore loop runs on that same session, so it is ordered ahead of
  every restore write, but it is not isolated from unrelated
  concurrent writers.

Industry comparison:
  - **Cisco DNA**: "pre-restore backup" auto-captured + retained
    independently of normal backup rotation. Closest to what we do.
  - **pfSense**: relies on the operator's prior manual config-history
    backup (no auto-snapshot). Lower bar.
  - **UniFi**: no pre-restore snapshot; restore is destructive.
  - **TrueNAS**: ZFS snapshot on the boot env before any config
    restore. Belt-and-braces.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING
from uuid import UUID

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.modules.backup.models import Backup, RestoreJob


logger = logging.getLogger(__name__)


# Marker stored on ``Backup.backup_type`` so the catalog UI can group
# / filter rollback slots separately from user-created backups.
# Operators see them in a "Pre-restore snapshots" tab, NOT mixed in
# with their named backups.
ROLLBACK_BACKUP_TYPE = "rollback_slot"


#: Part of the description of a snapshot taken before a restore.
ADDRESS_NOT_UNDONE = (
    "Where that restore brought another password, the device or service also keeps the address "
    "the restore gave it, and the report of the undo names it."
)


class IncompleteRollbackSlot(RuntimeError):
    """The pre-restore snapshot lacks a contributor, so it cannot undo the restore."""


async def capture_rollback_slot(
    session: AsyncSession,
    *,
    organization_id: UUID,
    restore_job: RestoreJob,
    created_by_id: UUID | None,
    retention_days: int = 7,
) -> Backup:
    """Capture the current state as an auto-named rollback slot.

    Called by ``BackupService.restore_from_backup`` right before the
    contributor restore loop opens its transaction. The slot is a
    real ``Backup`` row + a real ``.fsdn`` archive on disk; nothing
    about it is special except the ``backup_type`` marker and the
    link back to the RestoreJob it precedes.

    It is a CONFIG snapshot (``include_secrets=False``), so "undo"
    means "put the configuration back", not "put everything back" —
    read the module docstring's trade-offs before assuming otherwise.

    Args:
      session: Async DB session — used for both the snapshot itself
        and the new Backup row's metadata.
      organization_id: Tenant scope (matches restore_job.organization_id).
      restore_job: The RestoreJob this snapshot is preceding. Used
        to set ``Backup.rollback_for_restore_job_id`` so the catalog
        UI can show "this snapshot was taken before restore #42."
      created_by_id: The operator who triggered the restore (will
        also be credited as the rollback slot's creator for audit).
      retention_days: How long the slot is kept before normal pruning.
        Matches the platform's default backup retention.

    Returns:
      The new Backup row in COMPLETED state, with its archive
      already written to storage.

    Notes for callers:
      - If snapshot creation FAILS, ``restore_from_backup`` should
        bubble the failure to the operator and REFUSE to proceed
        with the restore. A restore without a rollback slot is
        a destructive operation that violates our v1 commitment to
        the operator. A later release may add an opt-out flag for power
        users; v1 is strict.
      - We use the existing ``BackupService.create_backup`` machinery
        so the rollback slot benefits from the same encryption,
        storage, and validate_restore monthly checks as a user-created
        CONFIG backup. No bespoke storage path. It is not equivalent
        to a user's Full/secure (``.fsdnvault``) backup, which carries
        secrets under an operator passphrase.
    """
    # Lazy import to avoid a circular dep with BackupService.
    from app.modules.backup.models import Backup
    from app.services.backup import BackupService

    svc = BackupService(session)

    # Human-friendly name: reference the SOURCE backup being restored,
    # not the raw RestoreJob/backup UUIDs (which previously leaked into
    # the operator-visible name — "Pre-restore snapshot — RestoreJob
    # <uuid> (<uuid>)"). The row already shows the capture timestamp, so
    # the name just needs to say what restore it guards. Source name is
    # capped so the combined string stays within Backup.name's 128 chars.
    source = await session.get(Backup, restore_job.backup_id)
    source_name = (source.name if source and source.name else "a backup")[:60]
    name = f'Pre-restore snapshot — before restoring "{source_name}"'
    # The limitation belongs in the description, not just in this module's
    # docstring: ``description`` is on BackupResponse and is what the catalog UI
    # shows next to the slot. An operator reaching for "undo" after a bad
    # restore has to know, at that moment, that the undo covers configuration
    # and not the credential vault or logins.
    description = (
        f"Automatic snapshot of the current configuration, captured just "
        f'before restoring "{source_name}". Restore this snapshot to undo '
        f"that restore. Configuration only: credential secrets, user password "
        f"hashes and roles are NOT in this snapshot and are left exactly as "
        f"the restore left them, and rows the restore CREATED are not "
        f"removed. {ADDRESS_NOT_UNDONE} Retention: {retention_days} days."
    )

    slot = await svc.create_backup(
        name=name,
        description=description,
        backup_type=ROLLBACK_BACKUP_TYPE,
        # Every category the config snapshot can carry — the operator's
        # restore-time include/exclude flags do NOT narrow the rollback slot.
        include_devices=True,
        include_vlans=True,
        include_ssids=True,
        include_users=True,
        include_automation=True,
        # Explicit, not defaulted: a secure (.fsdnvault) backup would carry the
        # secrets this slot lacks, but create_backup rejects one without an
        # operator passphrase of 12+ characters and there is nobody to prompt on
        # an already-authorised restore. So the slot is a config snapshot, and
        # the docstring + description above say so rather than implying
        # otherwise. See the module docstring for what that costs an operator.
        include_secrets=False,
        for_undo=True,
        # Encrypted under the instance SECRET_KEY (config snapshots always are).
        is_encrypted=True,
        retention_days=retention_days,
        organization_id=organization_id,
        created_by_id=created_by_id,
    )
    # Link the slot back to the RestoreJob so the UI can find it
    # without an extra query.
    slot.rollback_for_restore_job_id = restore_job.id
    await session.flush()
    if slot.omitted_contributors != []:
        # A snapshot that lacks a module's (or the core's) configuration cannot undo
        # the restore's overwrite of it. The caller refuses the restore, as for a
        # failed capture; the slot stays in the catalog, marked incomplete, and its
        # description says so: it read "Restore this snapshot to undo that restore"
        # for a restore that never ran (gate 01 follow-up). Committed here because
        # the caller rolls back once the restore is refused; create_backup already
        # committed this session.
        lacking = (
            ", ".join(slot.omitted_contributors)
            if slot.omitted_contributors
            else "its completeness could not be confirmed"
        )
        slot.description = (
            f'Incomplete snapshot, captured before a restore of "{source_name}" that '
            f"was refused because this snapshot lacks: {lacking}. The restore did not "
            f"run, so there is nothing to undo; this is not an undo point. Retention: "
            f"{retention_days} days."
        )
        await session.commit()
        raise IncompleteRollbackSlot(
            f"the pre-restore snapshot is incomplete: {slot.omitted_contributors}"
        )

    logger.info(
        "rollback slot captured: backup_id=%s for restore_job=%s (retention %dd)",
        slot.id,
        restore_job.id,
        retention_days,
    )
    return slot


__all__ = [
    "ROLLBACK_BACKUP_TYPE",
    "IncompleteRollbackSlot",
    "capture_rollback_slot",
]
