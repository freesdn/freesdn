# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Backup Module Models
====================================

Unified data models for backup management.

All tables live in the ``backup`` PostgreSQL schema.
This is the single source of truth — used by the backup service,
the v1 API endpoints, and the module tasks.
"""

from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.backup_artifacts import ArtifactState, artifact_state
from app.db.base import AuditMixin, Base, SoftDeleteMixin, TimestampMixin, UUIDMixin

if TYPE_CHECKING:
    from app.models.core import Organization, Site, User


# =============================================================================
# Enums
# =============================================================================


class BackupType(StrEnum):
    """Types of backup."""

    FULL = "full"
    DEVICE_CONFIG = "device_config"
    SITE_CONFIG = "site_config"
    DATABASE = "database"
    MANUAL = "manual"
    SCHEDULED = "scheduled"


class BackupStatus(StrEnum):
    """Backup job status."""

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class BackupStorageType(StrEnum):
    """Where backups are stored."""

    LOCAL = "local"
    S3 = "s3"
    SFTP = "sftp"
    FTP = "ftp"
    NFS = "nfs"
    GOOGLE_DRIVE = "google_drive"
    DROPBOX = "dropbox"
    WEBDAV = "webdav"


# =============================================================================
# Storage Location
# =============================================================================


class StorageLocation(Base, UUIDMixin, TimestampMixin):
    """Configured storage locations for backups (S3, SFTP, Google Drive, etc.)."""

    __tablename__ = "storage_locations"
    __table_args__ = (
        Index("ix_bak_storage_org_id", "organization_id"),
        {"schema": "backup"},
    )

    # Basic info
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    storage_type: Mapped[str] = mapped_column(String(20), nullable=False)

    # Status
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    is_default: Mapped[bool] = mapped_column(Boolean, default=False)

    # Connection test
    last_test_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    last_test_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    last_test_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Storage configuration (JSON)
    config: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)

    # Encrypted credentials (stored separately for security)
    encrypted_credentials: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Organization association
    organization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"),
        nullable=True,
    )

    organization: Mapped["Organization"] = relationship(lazy="selectin")

    def __repr__(self) -> str:
        return f"<StorageLocation {self.name} ({self.storage_type})>"

    @property
    def transport_security_review_required(self) -> bool:
        """Expose upgrade status without returning destination config or secrets."""
        from app.services.backup_transport import StorageConfigurationError, validate_policy

        try:
            validate_policy(self.storage_type, dict(self.config or {}))
        except StorageConfigurationError:
            return True
        return False

    @property
    def local_path_review_required(self) -> bool:
        """A local/NFS path outside the allowed backup roots ("needs attention").

        Kept rather than deleted, so nothing is lost on upgrade; every backup,
        test or restore through it is refused with the reason until its path is
        moved under /data/backups or the server allows its root
        (BACKUP_LOCAL_EXTRA_ROOTS).
        """
        from app.services.backup_transport import (
            LOCAL_PATH_STORAGE_TYPES,
            LocalBackupPathError,
            confine_local_backup_path,
        )

        if (self.storage_type or "").lower() not in LOCAL_PATH_STORAGE_TYPES:
            return False
        try:
            confine_local_backup_path((self.config or {}).get("path"))
        except LocalBackupPathError:
            return True
        return False


# =============================================================================
# Backup Schedule
# =============================================================================


class BackupSchedule(Base, UUIDMixin, AuditMixin, SoftDeleteMixin):
    """Scheduled backup configuration."""

    __tablename__ = "backup_schedules"
    __table_args__ = (
        Index("ix_bak_sched_enabled", "is_enabled"),
        Index("ix_bak_sched_next_run", "next_run_at"),
        {"schema": "backup"},
    )

    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Schedule configuration (cron-like)
    schedule_type: Mapped[str] = mapped_column(String(20), default="daily")
    cron_expression: Mapped[str | None] = mapped_column(String(64), nullable=True)
    timezone: Mapped[str] = mapped_column(String(64), default="UTC")

    # When to run (for simple schedules)
    run_time: Mapped[str] = mapped_column(String(5), default="02:00")
    run_days: Mapped[list[str] | None] = mapped_column(JSONB, default=list)
    run_day_of_month: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Backup settings
    backup_type: Mapped[str] = mapped_column(String(50), default="full")
    retention_days: Mapped[int] = mapped_column(Integer, default=30)
    max_backups: Mapped[int] = mapped_column(Integer, default=10)
    device_ids: Mapped[list[str] | None] = mapped_column(JSONB, default=list)
    is_encrypted: Mapped[bool] = mapped_column(Boolean, default=True)

    # Storage
    storage_type: Mapped[str] = mapped_column(String(20), default="local")
    storage_config: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    storage_location_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("backup.storage_locations.id", ondelete="SET NULL"),
        nullable=True,
    )

    # Scope
    include_devices: Mapped[bool] = mapped_column(Boolean, default=True)
    include_vlans: Mapped[bool] = mapped_column(Boolean, default=True)
    include_ssids: Mapped[bool] = mapped_column(Boolean, default=True)
    include_users: Mapped[bool] = mapped_column(Boolean, default=True)
    include_automation: Mapped[bool] = mapped_column(Boolean, default=True)

    # Status
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    next_run_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Associations
    organization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    site_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.sites.id", ondelete="CASCADE"),
        nullable=True,
    )

    # Relationships
    organization: Mapped["Organization"] = relationship(lazy="selectin")
    site: Mapped["Site"] = relationship(lazy="selectin")
    storage_location: Mapped["StorageLocation"] = relationship(lazy="selectin")
    backups: Mapped[list["Backup"]] = relationship(
        back_populates="schedule",
        lazy="selectin",
    )

    def __repr__(self) -> str:
        return f"<BackupSchedule {self.name}>"


class OccurrenceState(StrEnum):
    """Where one due time of a schedule stands."""

    RUNNING = "running"  # an attempt is under way, or its worker stopped mid-way
    RETRY = "retry"  # the last attempt failed; the next one waits until next_attempt_at
    COMPLETED = "completed"  # its archive is stored
    NEEDS_INSPECTION = "needs_inspection"  # a remote upload may exist: never sent again
    FAILED = "failed"  # attempts ran out; the schedule moved on


class BackupScheduleOccurrence(Base, UUIDMixin, TimestampMixin):
    """One due time of a backup schedule, carried across retries and worker restarts.

    The scheduler locks the schedule row, then finds this row by (schedule, due time).
    A retry, or a worker that resumes after another stopped, continues the same
    occurrence: it records the archive id of each attempt before it starts, so an archive
    already stored is finished instead of made again, and an upload whose outcome is
    unknown is never sent a second time.
    """

    __tablename__ = "backup_schedule_occurrences"
    __table_args__ = (
        UniqueConstraint("schedule_id", "scheduled_for"),
        {"schema": "backup"},
    )

    schedule_id: Mapped[UUID] = mapped_column(
        ForeignKey("backup.backup_schedules.id", ondelete="CASCADE"),
        nullable=False,
    )
    organization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    scheduled_for: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    state: Mapped[str] = mapped_column(String(24), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # The archive id of the latest attempt, recorded before it starts. No foreign key:
    # an attempt whose worker stopped leaves no catalogue row, only this id (and, for a
    # remote upload, the write journal's entry for it).
    attempt_backup_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)
    # Set, under this row's lock, just before the attempt sends anything to a remote
    # destination, and only while the attempt is still this occurrence's running one. A
    # worker that resumes the occurrence takes the same lock: it sees the mark and holds
    # the occurrence for inspection, or the stale worker sees the change and sends nothing.
    transfer_started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # A fixed reason, never an exception's text.
    last_error: Mapped[str | None] = mapped_column(String(255), nullable=True)

    def __repr__(self) -> str:
        return f"<BackupScheduleOccurrence {self.schedule_id} {self.scheduled_for} {self.state}>"


# =============================================================================
# Backup
# =============================================================================


class Backup(Base, UUIDMixin, AuditMixin):
    """Backup record model - tracks all backup operations."""

    __tablename__ = "backups"
    __table_args__ = (
        Index("ix_bak_backups_status", "status"),
        Index("ix_bak_backups_created_at", "created_at"),
        Index("ix_bak_backups_site_id", "site_id"),
        Index("ix_bak_backups_schedule_id", "schedule_id"),
        Index("ix_bak_backups_expires_at", "expires_at"),
        # NOTE C4: Backups MUST be filterable by org for tenant isolation.
        Index("ix_bak_backups_organization_id", "organization_id"),
        {"schema": "backup"},
    )

    # Identification
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    backup_type: Mapped[str] = mapped_column(String(50), default="full")

    # Status tracking
    status: Mapped[str] = mapped_column(String(20), default="pending")
    progress: Mapped[int] = mapped_column(Integer, default=0)

    # Timing
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Storage info
    storage_type: Mapped[str] = mapped_column(String(20), default="local")
    storage_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    file_size: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    # Integrity
    checksum: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Encryption
    # NOTE H1: Default is now True. Backups contain sensitive config data
    # (creds excluded, but device/user/automation rules can still be
    # competitively sensitive). Operators can opt out per-backup.
    is_encrypted: Mapped[bool] = mapped_column(Boolean, default=True)
    encryption_key_id: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Scope (what's included)
    include_devices: Mapped[bool] = mapped_column(Boolean, default=True)
    include_vlans: Mapped[bool] = mapped_column(Boolean, default=True)
    include_ssids: Mapped[bool] = mapped_column(Boolean, default=True)
    include_users: Mapped[bool] = mapped_column(Boolean, default=True)
    include_automation: Mapped[bool] = mapped_column(Boolean, default=True)
    # Full ("vault") backup: carries decrypted secrets + user logins, sealed under
    # an operator passphrase (NOT the instance SECRET_KEY) so it is portable and
    # re-keys onto the target instance at restore. False = the secret-free config
    # snapshot (.fsdn). True = the secure .fsdnvault. Drives the UI Config/Full badge.
    include_secrets: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")

    # Device list (if device-specific backup)
    device_ids: Mapped[list[str] | None] = mapped_column(JSONB, default=list)

    # Stats
    device_count: Mapped[int] = mapped_column(Integer, default=0)

    # Error tracking
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    # The contributors whose data the archive lacks (also in its manifest): [] for a
    # complete archive, NULL for one recorded before 27.01 (completeness unknown).
    # Retention keeps a schedule's newest complete archive whatever the newer partial
    # ones, and its older archives until it has one (services/backup_retention.py).
    omitted_contributors: Mapped[list[str] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )

    # Retention
    retention_days: Mapped[int] = mapped_column(Integer, default=30)
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Extra metadata
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    @property
    def remote_write_operation_id(self) -> UUID | None:
        metadata = self.metadata_json
        if not isinstance(metadata, dict) or "remote_write" not in metadata:
            return None
        value = metadata["remote_write"]
        try:
            if type(value) is not dict or set(value) != {"operation_id", "recovery_required"}:
                return None
            operation = UUID(value["operation_id"])
            if (
                str(operation) != value["operation_id"]
                or type(value["recovery_required"]) is not bool
            ):
                return None
            return operation
        except (ValueError, TypeError, AttributeError):
            return None

    @property
    def remote_write_recovery_required(self) -> bool:
        metadata = self.metadata_json
        if not isinstance(metadata, dict) or "remote_write" not in metadata:
            return False
        if self.remote_write_operation_id is None:
            return True
        return metadata["remote_write"]["recovery_required"] is not False

    @property
    def artifact_integrity(self) -> ArtifactState:
        """Catalog state only; reading this property does not inspect storage."""
        return artifact_state(self.metadata_json)

    @property
    def secrets_left_out(self) -> dict[str, int] | None:
        """How many records of each kind a full backup holds without a secret, because that
        could not be opened (E614): ``{}`` when it has every one. None for a configuration
        backup, which has no secrets, and for a backup from before 27.01, which did not say."""
        metadata = self.metadata_json
        found = metadata.get("secrets_left_out") if isinstance(metadata, dict) else None
        return found if isinstance(found, dict) else None

    # Associations
    # NOTE C4: Direct org column eliminates the fragile inferred-from-joins
    # logic. Set at backup creation and enforced on every read query.
    organization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"),
        nullable=True,
    )
    site_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.sites.id", ondelete="CASCADE"),
        nullable=True,
    )
    created_by_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.users.id", ondelete="SET NULL"),
        nullable=True,
    )
    schedule_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("backup.backup_schedules.id", ondelete="SET NULL"),
        nullable=True,
    )
    storage_location_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("backup.storage_locations.id", ondelete="SET NULL"),
        nullable=True,
    )
    # Rollback-slot linkage (enterprise backup v2 — Cisco DNA-style undo).
    # When operators run a restore, the BackupService auto-captures the
    # pre-restore state as a Backup with ``backup_type='rollback_slot'``
    # and sets this column to the RestoreJob it precedes. The catalog UI
    # uses it to render an "Undo last restore" button next to each
    # restore job's row. NULL on user-created backups + on rollback
    # slots whose linked job has since been deleted (SET NULL cascade).
    rollback_for_restore_job_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("backup.restore_jobs.id", ondelete="SET NULL"),
        nullable=True,
    )

    # Relationships
    organization: Mapped["Organization"] = relationship(lazy="selectin")
    site: Mapped["Site"] = relationship(lazy="selectin")
    created_by: Mapped["User"] = relationship(lazy="selectin")  # type: ignore[assignment]
    schedule: Mapped["BackupSchedule"] = relationship(
        back_populates="backups",
        lazy="selectin",
    )
    storage_location: Mapped["StorageLocation"] = relationship(lazy="selectin")

    def __repr__(self) -> str:
        return f"<Backup {self.name} - {self.status}>"


# =============================================================================
# Restore Job
# =============================================================================


class RestoreJob(Base, UUIDMixin, TimestampMixin):
    """Restore operation tracking."""

    __tablename__ = "restore_jobs"
    __table_args__ = (
        Index("ix_bak_restore_status", "status"),
        Index("ix_bak_restore_backup_id", "backup_id"),
        {"schema": "backup"},
    )

    # Source backup
    backup_id: Mapped[UUID] = mapped_column(
        ForeignKey("backup.backups.id", ondelete="CASCADE"),
        nullable=False,
    )

    # Status
    status: Mapped[str] = mapped_column(String(20), default="pending")
    progress: Mapped[int] = mapped_column(Integer, default=0)

    # Timing
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # Restore options
    restore_devices: Mapped[bool] = mapped_column(Boolean, default=True)
    restore_vlans: Mapped[bool] = mapped_column(Boolean, default=True)
    restore_ssids: Mapped[bool] = mapped_column(Boolean, default=True)
    restore_users: Mapped[bool] = mapped_column(Boolean, default=False)
    restore_automation: Mapped[bool] = mapped_column(Boolean, default=True)
    overwrite_existing: Mapped[bool] = mapped_column(Boolean, default=False)
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False)

    # Target
    target_site_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.sites.id", ondelete="SET NULL"),
        nullable=True,
    )

    # Results
    items_restored: Mapped[int] = mapped_column(Integer, default=0)
    items_failed: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    restore_log: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    dry_run_report: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    # Who initiated
    initiated_by_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.users.id", ondelete="SET NULL"),
        nullable=True,
    )

    # Relationships
    # Disambiguate the FK SQLAlchemy uses for the ``backup`` association:
    # there are now TWO FKs linking RestoreJob and Backup —
    # ``RestoreJob.backup_id → backups.id`` (this relationship, the source
    # backup being restored) and ``Backup.rollback_for_restore_job_id →
    # restore_jobs.id`` (the rollback-slot linkage, added by migration
    # 031). Without the explicit ``foreign_keys`` SQLAlchemy raises
    # AmbiguousForeignKeysError during mapper configuration.
    backup: Mapped["Backup"] = relationship(
        lazy="selectin",
        foreign_keys="RestoreJob.backup_id",
    )
    target_site: Mapped["Site"] = relationship(lazy="selectin")
    initiated_by: Mapped["User"] = relationship(lazy="selectin")

    def __repr__(self) -> str:
        return f"<RestoreJob {self.id} - {self.status}>"


# =============================================================================
# Network device configuration backup (Oxidized-style, read-only)
# =============================================================================


class DeviceConfigBackupTarget(Base, UUIDMixin, TimestampMixin):
    """One device whose running configuration FreeSDN exports on a schedule.

    ``source_kind`` + ``source_id`` name the managed object (today a
    ``firewall.gateway_connections`` row); the row carries the schedule, the
    single-flight lease and the last outcome. Exports are READ-ONLY, at most one
    at a time per target, daily by default, and never part of a sync.
    """

    __tablename__ = "device_config_targets"
    __table_args__ = (
        UniqueConstraint("source_kind", "source_id", name="uq_bak_cfg_target_source"),
        Index("ix_bak_cfg_target_org", "organization_id"),
        Index("ix_bak_cfg_target_due", "enabled", "next_due_at"),
        {"schema": "backup"},
    )

    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"), nullable=False
    )
    site_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.sites.id", ondelete="SET NULL"), nullable=True
    )
    source_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    source_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    vendor: Mapped[str] = mapped_column(String(32), nullable=False)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)

    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    interval_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=24)
    retention_versions: Mapped[int] = mapped_column(Integer, nullable=False, default=30)

    next_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_token: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True), nullable=True)

    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # never | changed | unchanged | failed | paused | unsupported | source_removed
    last_status: Mapped[str] = mapped_column(String(32), nullable=False, default="never")
    # A fixed code, never device-supplied text (device errors can echo secrets).
    last_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class DeviceConfigSnapshot(Base, UUIDMixin):
    """One distinct configuration of a target, encrypted at rest.

    A new version is stored only when the content changed. ``ciphertext`` is
    Fernet (instance SECRET_KEY) over zlib(raw export) and holds every secret
    the device exports, so it is never logged, never listed, and only shown
    after redaction; ``content_digest`` is a keyed HMAC, not a plain hash.
    """

    __tablename__ = "device_config_snapshots"
    __table_args__ = (
        UniqueConstraint("target_id", "version", name="uq_bak_cfg_snapshot_version"),
        Index("ix_bak_cfg_snapshot_org_target", "organization_id", "target_id"),
        {"schema": "backup"},
    )

    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("core.organizations.id", ondelete="CASCADE"), nullable=False
    )
    site_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.sites.id", ondelete="SET NULL"), nullable=True
    )
    target_id: Mapped[UUID] = mapped_column(
        ForeignKey("backup.device_config_targets.id", ondelete="CASCADE"), nullable=False
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    captured_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    format: Mapped[str] = mapped_column(String(32), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    content_digest: Mapped[str] = mapped_column(String(64), nullable=False)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    trigger: Mapped[str] = mapped_column(String(16), nullable=False, default="scheduled")
    created_by_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("core.users.id", ondelete="SET NULL"), nullable=True
    )
    # Line counts vs the previous version, computed on REDACTED renderings.
    summary: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
