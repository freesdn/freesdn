# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Audit Service
============================

Comprehensive audit logging for compliance and security.

Features:
- API operation logging
- Security event tracking
- Change tracking (before/after states)
- Query and reporting capabilities
- Data retention policies
"""

import contextlib
import hashlib
import hmac
import json
import logging
import math
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from enum import Enum, StrEnum
from typing import Any
from uuid import UUID, uuid4

from fastapi import HTTPException, Request
from sqlalchemy import and_, desc, func, or_, select, text
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import true as sa_true
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit_context import request_context
from app.core.config import settings
from app.core.redaction import mask_config
from app.core.security_utils import escape_like
from app.core.url_secrets import reply_text
from app.models.security_audit import AuditLogRecord, SecurityEventRecord

logger = logging.getLogger(__name__)

#: What a hidden value in an audit row reads as.
_AUDIT_MASK = "[REDACTED]"


# =============================================================================
# Tamper-evidence chain helpers
# =============================================================================
#
# Each AuditLogRecord stores a SHA-256 HMAC over the prev row's HMAC plus
# this row's canonical JSON. Validation walks the chain forward from any
# start id and confirms each link. See ``AuditLogRecord.prev_hash`` and
# ``AuditLogRecord.row_hmac`` in ``models/security_audit.py`` for column
# definitions.
#
# Threat model: this catches surgical UPDATEs to a single row (the most
# common audit-tampering vector — "edit my login row to look like someone
# else's"). It does NOT prevent a DB admin from deleting the entire table
# or re-keying the chain end-to-end if they hold AUDIT_HMAC_KEY. For full
# tamper-prevention, ship rows to an append-only external store (WORM
# bucket, immudb, etc).
#
# Postgres transaction-level advisory lock serialising all writers of the
# single global audit tamper-evidence chain. ``with_for_update()`` alone
# does NOT guard the genesis / empty-window case — a LIMIT 1 select over
# an empty (or empty-after-filter) tail locks no row, so two concurrent
# writers both read prev_hash=NULL and branch the chain. Taking this
# advisory lock first serialises the read-tail/insert critical section
# regardless of whether a prior row exists. It auto-releases at
# transaction end. (Arbitrary constant within signed bigint.)
_AUDIT_CHAIN_LOCK_KEY = 779_001_439


def _resolve_hmac_key() -> bytes:
    """Return the HMAC key bytes used to chain audit rows.

    Falls back to a SECRET_KEY-derived key if AUDIT_HMAC_KEY is unset so
    the chain still works on a fresh deployment without operator setup.
    """
    raw = settings.AUDIT_HMAC_KEY or settings.SECRET_KEY or ""
    if not raw:
        # No secret at all — chain is purely informational. Use a
        # well-known constant so the chain at least links to itself; we
        # log loudly because this should never happen in prod (config
        # validation would have refused to start with an empty key).
        logger.error(
            "AUDIT_HMAC_KEY and SECRET_KEY are both empty; audit chain "
            "HMAC is effectively public. This is a misconfiguration."
        )
        raw = "freesdn-audit-fallback-key"
    return _derived_hmac_key(raw)


def _derived_hmac_key(raw: str) -> bytes:
    # Domain-separate from any other HMAC use of SECRET_KEY.
    return hashlib.sha256(f"freesdn.audit.v1::{raw}".encode()).digest()


def _earlier_hmac_keys() -> list[bytes]:
    """The keys an earlier part of this installation's chain may be signed with, as far as
    they are still known: the one derived from SECRET_KEY, once AUDIT_HMAC_KEY is set. Who
    can only write to the database holds neither (E545)."""
    if settings.AUDIT_HMAC_KEY and settings.SECRET_KEY:
        return [_derived_hmac_key(settings.SECRET_KEY)]
    return []


def _canonical_row_json(record: "AuditLogRecord") -> bytes:
    """Serialize an AuditLogRecord to canonical JSON for HMAC input.

    Sorted keys + compact separators so the encoding is deterministic
    across Python runs / DB drivers. Excludes the chain columns
    themselves (``prev_hash``, ``row_hmac``) — otherwise computing the
    HMAC would be a chicken-and-egg problem.
    """
    payload = {
        "id": str(record.id),
        "timestamp": record.timestamp.isoformat() if record.timestamp else None,
        "action": record.action,
        "resource_type": record.resource_type,
        "resource_id": record.resource_id,
        "resource_name": record.resource_name,
        "actor_id": record.actor_id,
        "actor_type": record.actor_type,
        "actor_name": record.actor_name,
        "actor_email": record.actor_email,
        "organization_id": str(record.organization_id) if record.organization_id else None,
        "site_id": str(record.site_id) if record.site_id else None,
        "ip_address": record.ip_address,
        "user_agent": record.user_agent,
        "session_id": record.session_id,
        "request_id": record.request_id,
        "request_method": record.request_method,
        "request_path": record.request_path,
        "status": record.status,
        "response_code": record.response_code,
        "response_time_ms": record.response_time_ms,
        "error_message": record.error_message,
        "changes": record.changes,
        "previous_state": record.previous_state,
        "new_state": record.new_state,
        "tags": record.tags,
        "extra_metadata": record.extra_metadata,
    }
    # Preserve the exact format-1 signed body for historical NULL-position rows.
    # Format 2 binds append order without rewriting the occurrence timestamp.
    if record.append_sequence is not None:
        payload["chain_format"] = 2
        payload["append_sequence"] = record.append_sequence
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _as_stored(value: Any) -> Any:
    """``value`` with its numbers as a JSONB column gives them back.

    It keeps a number as a decimal: ``-0.0`` comes back as ``0.0``, and one that Python
    writes with an exponent (``1e+16``) as a whole number. Signed as they were passed, such
    a row did not verify any more, and every audit write after it was refused (E1215)."""
    if isinstance(value, float) and math.isfinite(value):
        # The digits Python writes are what is stored; int(value) can have others.
        return int(Decimal(repr(value))) if abs(value) >= 1e16 else value + 0.0
    if isinstance(value, dict):
        return {key: _as_stored(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_as_stored(item) for item in value]
    return value


def _compute_row_hmac(
    prev_hash: str | None, record: "AuditLogRecord", key: bytes | None = None
) -> str:
    """Compute the HMAC for a single audit row.

    Input is ``prev_hash || canonical_json(record)`` so any change to a
    row body OR any reordering / insertion in the chain breaks the link.
    Signed with the current key unless an earlier one is given to check against.
    """
    key = key or _resolve_hmac_key()
    msg = (prev_hash or "").encode("utf-8") + _canonical_row_json(record)
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


# =============================================================================
# Enums
# =============================================================================


class AuditAction(StrEnum):
    """Standard audit actions."""

    # CRUD
    CREATE = "create"
    READ = "read"
    UPDATE = "update"
    DELETE = "delete"

    # Authentication
    LOGIN = "login"
    LOGOUT = "logout"
    LOGIN_FAILED = "login_failed"
    PASSWORD_CHANGE = "password_change"
    PASSWORD_RESET = "password_reset"

    # MFA
    MFA_ENABLE = "mfa_enable"
    MFA_DISABLE = "mfa_disable"
    MFA_VERIFY = "mfa_verify"
    MFA_FAILED = "mfa_failed"

    # Administrative
    ENABLE = "enable"
    DISABLE = "disable"
    APPROVE = "approve"
    REJECT = "reject"
    ASSIGN = "assign"
    UNASSIGN = "unassign"
    INVITE = "invite"

    # Device Operations
    ADOPT = "adopt"
    PROVISION = "provision"
    REBOOT = "reboot"
    UPGRADE = "upgrade"
    LOCATE = "locate"

    # Backup/Restore
    BACKUP = "backup"
    RESTORE = "restore"

    # Data
    EXPORT = "export"
    IMPORT = "import"
    SYNC = "sync"

    # Plugins
    INSTALL = "install"
    UNINSTALL = "uninstall"


class ResourceType(StrEnum):
    """Resource types for audit logging."""

    USER = "user"
    ROLE = "role"
    PERMISSION = "permission"
    ORGANIZATION = "organization"
    SITE = "site"
    DEVICE = "device"
    CONTROLLER = "controller"
    NETWORK = "network"
    CLIENT = "client"
    ALERT = "alert"
    ALERT_RULE = "alert_rule"
    AUTOMATION = "automation"
    INTEGRATION = "integration"
    WEBHOOK = "webhook"
    API_KEY = "api_key"
    SESSION = "session"
    CONFIG = "config"
    FIRMWARE = "firmware"
    BACKUP = "backup"
    SETTINGS = "settings"
    # Camera & NVR resources
    CAMERA = "camera"
    NVR = "nvr"
    RECORDING = "recording"
    CAMERA_EVENT = "camera_event"
    CAMERA_VIEW = "camera_view"
    CAMERA_GROUP = "camera_group"
    # Plugin resources
    PLUGIN = "plugin"


#: Their records take the site of the camera or recorder they name.
_CAMERA_RECORDS = frozenset(
    {
        ResourceType.CAMERA,
        ResourceType.NVR,
        ResourceType.CAMERA_EVENT,
        ResourceType.RECORDING,
    }
)


class SecurityEventType(StrEnum):
    """Security-specific event types."""

    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILED = "login_failed"
    LOGOUT = "logout"
    PASSWORD_CHANGE = "password_change"
    PASSWORD_RESET = "password_reset"
    PASSWORD_RESET_REQUEST = "password_reset_request"
    MFA_ENABLED = "mfa_enabled"
    MFA_DISABLED = "mfa_disabled"
    MFA_FAILED = "mfa_failed"
    API_KEY_CREATED = "api_key_created"
    API_KEY_REVOKED = "api_key_revoked"
    API_KEY_USED = "api_key_used"
    ACCOUNT_LOCKED = "account_locked"
    ACCOUNT_UNLOCKED = "account_unlocked"
    SUSPICIOUS_ACTIVITY = "suspicious_activity"
    PERMISSION_ESCALATION = "permission_escalation"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    SESSION_CREATED = "session_created"
    SESSION_REVOKED = "session_revoked"
    BRUTE_FORCE_ATTEMPT = "brute_force_attempt"


def _safe_event_type(raw: str) -> SecurityEventType:
    """Convert a raw event_type string to the enum, falling back gracefully."""
    try:
        return SecurityEventType(raw)
    except ValueError:
        return SecurityEventType.SUSPICIOUS_ACTIVITY


def _read_audit_identifier(value: str | None) -> UUID | str | None:
    """Keep UUID reader compatibility without rejecting external identifiers.

    The stored columns and legacy writer permit arbitrary strings. Reading
    them must not rewrite their persisted values, including an empty string.
    """
    if value is None:
        return None
    try:
        return UUID(value)
    except ValueError:
        return value


# =============================================================================
# Data Classes
# =============================================================================


@dataclass
class AuditEntry:
    """Audit log entry."""

    id: UUID
    timestamp: datetime
    action: str
    resource_type: str
    resource_id: UUID | str | None
    resource_name: str | None
    actor_id: UUID | str | None
    actor_type: str
    actor_name: str | None
    actor_email: str | None
    session_id: str | None
    organization_id: UUID | None
    site_id: UUID | None
    ip_address: str | None
    user_agent: str | None
    status: str
    changes: dict[str, Any] | None = None
    previous_state: dict[str, Any] | None = None
    new_state: dict[str, Any] | None = None
    error_message: str | None = None
    request_id: str | None = None
    request_method: str | None = None
    request_path: str | None = None
    response_code: int | None = None
    response_time_ms: int | None = None
    tags: list[str] = field(default_factory=list)
    extra_metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class SecurityEvent:
    """Security event record."""

    id: UUID
    timestamp: datetime
    event_type: SecurityEventType
    user_id: UUID | None
    user_email: str | None
    ip_address: str | None
    user_agent: str | None
    success: bool
    details: dict[str, Any] = field(default_factory=dict)
    risk_score: int = 0


@dataclass
class AuditQuery:
    """Query parameters for audit logs."""

    start_date: datetime | None = None
    end_date: datetime | None = None
    actions: list[str] | None = None
    resource_types: list[str] | None = None
    resource_id: UUID | None = None
    actor_id: UUID | None = None
    organization_id: UUID | None = None
    site_id: UUID | None = None
    status: str | None = None
    search: str | None = None
    limit: int = 100
    offset: int = 0


# =============================================================================
# Audit Service
# =============================================================================


class AuditService:
    """
    Comprehensive audit logging service.

    Usage:
        audit = AuditService(db)
        await audit.log(
            action=AuditAction.CREATE,
            resource_type=ResourceType.USER,
            resource_id=user.id,
            changes={"email": {"old": None, "new": "user@example.com"}},
        )
    """

    def __init__(self, db: AsyncSession):
        self.db = db
        # SECURITY: no buffering. Previously audit entries were
        # accumulated in ``self._buffer`` and only flushed once 100 entries
        # had been collected — in practice this meant a single request's
        # audit entries were never persisted, and a flush failure silently
        # dropped the buffer. Each ``log()`` call now writes directly to
        # the database within the current transaction. The attribute is
        # kept as an always-empty list for compatibility with any caller
        # that still inspects it.
        self._buffer: list[AuditEntry] = []
        self._buffer_size = 0

    # =========================================================================
    # Main Logging
    # =========================================================================

    async def log(
        self,
        action: str | AuditAction,
        resource_type: str | ResourceType,
        resource_id: UUID | str | None = None,
        resource_name: str | None = None,
        organization_id: UUID | None = None,
        site_id: UUID | None = None,
        actor_id: UUID | None = None,
        actor_type: str = "user",
        actor_name: str | None = None,
        actor_email: str | None = None,
        session_id: UUID | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        changes: dict[str, Any] | None = None,
        previous_state: dict[str, Any] | None = None,
        new_state: dict[str, Any] | None = None,
        request_id: str | None = None,
        request_method: str | None = None,
        request_path: str | None = None,
        response_code: int | None = None,
        response_time_ms: int | None = None,
        status: str = "success",
        error_message: str | None = None,
        tags: list[str] | None = None,
        extra_metadata: dict[str, Any] | None = None,
        strict: bool = False,
    ) -> AuditEntry:
        """
        Create an audit log entry.

        ``strict=True`` raises when the row cannot be written, for a caller
        that must not proceed without its record (handing out a credential).

        Args:
            action: The action performed
            resource_type: Type of resource affected
            resource_id: ID of the affected resource
            resource_name: Human-readable name
            organization_id: Organization context
            site_id: Site context
            actor_id: User/system that performed the action
            actor_type: Type of actor (user, system, api_key)
            actor_name: Display name of actor
            actor_email: Email of actor
            session_id: Session ID if applicable
            ip_address: Client IP address
            user_agent: Client user agent
            changes: Dictionary of changed fields {field: {old, new}}
            previous_state: Full state before change
            new_state: Full state after change
            request_id: Correlation ID
            request_method: HTTP method
            request_path: Request path
            response_code: HTTP response code
            response_time_ms: Request duration
            status: success, failure, error
            error_message: Error details
            tags: Tags for categorization
            extra_metadata: Additional metadata

        Returns:
            Created AuditEntry
        """
        kind = resource_type.value if isinstance(resource_type, Enum) else resource_type
        if site_id is None and resource_id and kind in _CAMERA_RECORDS:
            site_id = await self._site_of_camera_record(kind, resource_id)

        # What the caller of ``log`` leaves out is taken from the request, if there is one
        # (app/core/audit_context.py).
        ctx = request_context.get({})
        # Its user and address only for a record of that user. One that names another
        # actor (the user whose task an agent's request fetches, a rule's author, a
        # plugin) would say that this actor was at this address.
        is_the_callers = actor_type == "user" and (
            actor_id is None or str(actor_id) == str(ctx.get("user_id"))
        )
        caller = ctx if is_the_callers else {}

        # Create entry
        entry = AuditEntry(
            id=uuid4(),
            timestamp=datetime.now(UTC),
            action=action.value if isinstance(action, Enum) else action,
            resource_type=kind,
            resource_id=resource_id,
            resource_name=resource_name,
            actor_id=actor_id or caller.get("user_id"),
            actor_type=actor_type,
            actor_name=actor_name or caller.get("user_name"),
            actor_email=actor_email or caller.get("user_email"),
            session_id=str(session_id) if session_id else None,
            organization_id=organization_id,
            site_id=site_id,
            ip_address=ip_address or caller.get("ip_address"),
            user_agent=user_agent or caller.get("user_agent"),
            status=status,
            changes=changes,
            previous_state=previous_state,
            new_state=new_state,
            error_message=error_message,
            request_id=request_id or ctx.get("request_id"),
            request_method=request_method or ctx.get("method"),
            request_path=request_path or ctx.get("path"),
            response_code=response_code,
            response_time_ms=response_time_ms,
            tags=tags or [],
            extra_metadata=extra_metadata or {},
        )

        # Sanitize sensitive data
        self._sanitize_entry(entry)

        # Store
        await self._store_entry(entry, strict=strict)

        logger.debug(
            f"Audit: {entry.action} {entry.resource_type} "
            f"by {entry.actor_type}:{entry.actor_id} - {entry.status}"
        )

        return entry

    async def _site_of_camera_record(self, kind: str, resource_id: UUID | str) -> UUID | None:
        """The site of the camera, recorder, camera grant, event or recording a record names.

        No call named it, so the Logs page left these records out once a site was chosen
        (E1210). None for what belongs to no site (a view, a group), and when it cannot be
        read: the record is written all the same.
        """
        from app.modules.cameras.models import (
            NVR,
            Camera,
            CameraAccessGrant,
            CameraEvent,
            Recording,
        )

        try:
            named = UUID(str(resource_id))
            if kind == ResourceType.NVR:
                query = select(NVR.site_id).where(NVR.id == named)
            else:
                through: Any = {
                    ResourceType.CAMERA: CameraAccessGrant,
                    ResourceType.CAMERA_EVENT: CameraEvent,
                    ResourceType.RECORDING: Recording,
                }[ResourceType(kind)]
                camera = select(through.camera_id).where(through.id == named).scalar_subquery()
                query = select(Camera.site_id).where(or_(Camera.id == named, Camera.id == camera))
            # The record of a deletion comes after it.
            query = query.execution_options(include_deleted=True)
            site_id = (await self.db.execute(query)).scalar_one_or_none()
        except Exception as exc:
            logger.warning("No site for the audit record of a %s: %s", kind, type(exc).__name__)
            return None
        return site_id if isinstance(site_id, UUID) else None

    def _sanitize_entry(self, entry: AuditEntry | AuditLogRecord) -> None:
        """Remove sensitive data from audit entry.

        NOTE: the previous implementation only recursed into nested
        dicts and treated lists as opaque values — so payloads like
        ``{"keys": ["sk-...", "..."]}`` or ``{"users": [{"password": "..."}]}``
        leaked secrets into the audit trail verbatim. We now:

          * redact a list when its parent key matches a sensitive field
            (e.g. ``keys`` / ``tokens`` / ``secrets`` plural forms),
          * otherwise recurse element-wise so nested dicts inside the list
            still get scrubbed.
        """
        sensitive_fields = {
            "password",
            "secret",
            "token",
            "api_key",
            "apikey",
            "credential",
            "private_key",
            "access_key",
            "secret_key",
            # NOTE: plural forms commonly keyed to lists of
            # secrets in agent/automation payloads. These must redact the
            # entire value (incl. list-of-strings) not just nested dicts.
            "keys",
            "tokens",
            "secrets",
            "passwords",
        }

        def _is_sensitive_key(key: str) -> bool:
            kl = key.lower()
            return any(s in kl for s in sensitive_fields)

        def sanitize_value(value: Any) -> Any:
            if isinstance(value, dict):
                return sanitize_dict(value)
            if isinstance(value, list):
                # NOTE: preserve list structure but scrub nested
                # dicts / lists; leaf scalars (strings of arbitrary
                # provenance) are passed through unchanged unless the
                # parent key flagged the entire list as sensitive (handled
                # at the dict level below).
                return [sanitize_value(item) for item in value]
            return value

        def sanitize_dict(d: dict[str, Any] | None) -> dict[str, Any] | None:
            if not d:
                return d
            sanitized: dict[str, Any] = {}
            for key, value in d.items():
                if _is_sensitive_key(key):
                    # Redact entire value regardless of type (string, list
                    # of strings, nested dict). This catches the common
                    # pluralised cases like ``"keys": [...]`` or
                    # ``"tokens": [...]``.
                    sanitized[key] = _AUDIT_MASK
                else:
                    sanitized[key] = sanitize_value(value)
            return sanitized

        # Free text is also hidden whole where it may hold a credential, whatever its
        # key (N7): the value of any key the central matcher calls a secret's (a PSK,
        # an SNMP community, a passphrase), any text with a URL login or a
        # credential-named parameter (app/core/url_secrets.py), including a JSON head
        # a caller truncated to a string, and the error message, which is often an
        # exception's text. Every row passes here (``log`` and ``persist_record``),
        # and audit rows are shown to every reader and exported.
        def hide(value: Any) -> Any:
            return mask_config(sanitize_dict(value), _AUDIT_MASK) if value else value

        entry.changes = hide(entry.changes)
        entry.previous_state = hide(entry.previous_state)
        entry.new_state = hide(entry.new_state)
        entry.extra_metadata = hide(entry.extra_metadata) or {}
        if entry.error_message:
            entry.error_message = mask_config(entry.error_message, _AUDIT_MASK)

    async def _store_entry(self, entry: AuditEntry, *, strict: bool = False) -> None:
        """Persist a single audit entry to the database immediately.

        SECURITY: entries are written directly (not buffered) so
        that an audit record lives inside the same transaction as the action
        that produced it — they commit together or roll back together.

        Audit-write failures are *loud* (ERROR log + metric) but never bubble
        up to the caller. If we re-raised here, a transient DB hiccup or a
        schema drift could crash a user-facing action that has already been
        executed (the side effect has happened, the audit row hasn't). The
        correct trade-off is: record the action, make the failure visible to
        operators, but don't crash the request.
        """
        record = AuditLogRecord(
            id=entry.id,
            timestamp=entry.timestamp,
            action=entry.action,
            resource_type=entry.resource_type,
            resource_id=str(entry.resource_id) if entry.resource_id else None,
            resource_name=entry.resource_name,
            actor_id=str(entry.actor_id) if entry.actor_id else None,
            actor_type=entry.actor_type,
            actor_name=entry.actor_name,
            actor_email=entry.actor_email,
            session_id=entry.session_id,
            organization_id=entry.organization_id,
            site_id=entry.site_id,
            ip_address=entry.ip_address,
            user_agent=entry.user_agent,
            request_id=entry.request_id,
            request_method=entry.request_method,
            request_path=entry.request_path,
            response_code=entry.response_code,
            response_time_ms=entry.response_time_ms,
            status=entry.status,
            error_message=entry.error_message,
            changes=entry.changes,
            previous_state=entry.previous_state,
            new_state=entry.new_state,
            tags=entry.tags,
            extra_metadata=entry.extra_metadata,
        )

        try:
            await self.persist_record(record)
        except Exception:
            # The shared path already reports the loss. This API remains best
            # effort because the caller may already have applied a device action.
            # Other writers use the strict API and retain their original errors.
            if strict:
                raise
            return

    async def persist_record(self, record: AuditLogRecord) -> AuditLogRecord:
        """Sanitize and sign a new row without committing the caller transaction.

        This strict persistence API raises on failure. The main log API keeps
        its historical best-effort contract by catching that exception; setup
        does the same explicitly. It must never re-sign existing history.

        PostgreSQL-normalized defaults, timestamps, numbers and floating-point duration
        are applied before signing so the durable row has the same canonical
        body. An occurrence time is normalized to UTC, never moved forward.
        """
        try:
            if not sa_inspect(record).transient:
                raise ValueError("Audit persistence accepts only new transient rows")
            if record.row_hmac is not None or record.prev_hash is not None:
                raise ValueError("Audit persistence does not import existing signatures")
            if record.append_sequence is not None:
                raise ValueError("Audit persistence assigns its own append sequence")
            if record.id is None:
                record.id = uuid4()
            if record.timestamp is None:
                record.timestamp = datetime.now(UTC)
            if record.timestamp.tzinfo is None or record.timestamp.utcoffset() is None:
                raise ValueError("Audit occurrence timestamp must include a timezone")
            record.timestamp = record.timestamp.astimezone(UTC)
            if record.response_time_ms is not None:
                record.response_time_ms = float(record.response_time_ms)
            if record.actor_type is None:
                record.actor_type = "user"
            if record.status is None:
                record.status = "success"
            if record.tags is None:
                record.tags = []
            self._sanitize_entry(record)
            for column in ("changes", "previous_state", "new_state", "tags", "extra_metadata"):
                setattr(record, column, _as_stored(getattr(record, column)))

            # begin_nested first flushes the caller's pending ORM state. The
            # shared chain lock and INSERT remain inside the actual savepoint;
            # its failure must not poison an otherwise usable outer transaction.
            async with self.db.begin_nested():
                await self.db.execute(
                    text("SELECT pg_advisory_xact_lock(:k)"),
                    {"k": _AUDIT_CHAIN_LOCK_KEY},
                )
                from app.services import audit_chain

                revision, state = await audit_chain.load_locked_state(self.db)
                await audit_chain.check_locked_tail(self.db, state)
                await audit_chain.append_locked(self.db, state, record)
                await audit_chain.store_locked_state(self.db, revision, state)
            return record
        except Exception:
            logger.exception(
                "CRITICAL: audit log write failed — audit trail incomplete "
                "(action=%s resource_type=%s actor_id=%s)",
                record.action,
                record.resource_type,
                record.actor_id,
            )
            try:
                from app.core.metrics import audit_write_failures_total

                audit_write_failures_total.labels(
                    resource_type=str(record.resource_type),
                ).inc()
            except Exception:  # pragma: no cover - metrics optional
                pass
            raise

    async def _flush_buffer(self) -> None:
        """No-op: audit entries are persisted immediately in ``_store_entry``.

        Kept for backward compatibility with callers that still invoke
        ``_flush_buffer()`` (e.g. the :func:`audit_action` decorator and the
        ``query()`` / ``get_activity_summary()`` helpers that used to need
        a pre-query flush).
        """
        return

    # =========================================================================
    # Querying
    # =========================================================================

    async def query(
        self,
        query: AuditQuery,
    ) -> tuple[list[AuditEntry], int]:
        """
        Query audit logs.

        Args:
            query: Query parameters

        Returns:
            Tuple of (entries, total_count)
        """
        # Ensure buffer is flushed before querying
        await self._flush_buffer()

        conditions = []
        if query.start_date:
            conditions.append(AuditLogRecord.timestamp >= query.start_date)
        if query.end_date:
            conditions.append(AuditLogRecord.timestamp <= query.end_date)
        if query.actions:
            conditions.append(AuditLogRecord.action.in_(query.actions))
        if query.resource_types:
            conditions.append(AuditLogRecord.resource_type.in_(query.resource_types))
        if query.resource_id:
            conditions.append(AuditLogRecord.resource_id == str(query.resource_id))
        if query.actor_id:
            conditions.append(AuditLogRecord.actor_id == str(query.actor_id))
        if query.organization_id:
            conditions.append(AuditLogRecord.organization_id == query.organization_id)
        if query.site_id:
            conditions.append(AuditLogRecord.site_id == query.site_id)
        if query.status:
            conditions.append(AuditLogRecord.status == query.status)
        if query.search:
            escaped = escape_like(query.search)
            like = f"%{escaped}%"
            conditions.append(
                or_(
                    AuditLogRecord.action.ilike(like, escape="\\"),
                    AuditLogRecord.resource_type.ilike(like, escape="\\"),
                    AuditLogRecord.resource_name.ilike(like, escape="\\"),
                    AuditLogRecord.actor_name.ilike(like, escape="\\"),
                    AuditLogRecord.actor_email.ilike(like, escape="\\"),
                    AuditLogRecord.ip_address.ilike(like, escape="\\"),
                )
            )

        where_clause = and_(*conditions) if conditions else sa_true()

        # Count total
        count_result = await self.db.execute(
            select(func.count(AuditLogRecord.id)).where(where_clause)
        )
        total = count_result.scalar() or 0

        # Fetch entries
        result = await self.db.execute(
            select(AuditLogRecord)
            .where(where_clause)
            .order_by(desc(AuditLogRecord.timestamp))
            .offset(query.offset)
            .limit(query.limit)
        )
        rows = result.scalars().all()

        entries = [
            AuditEntry(
                id=r.id,
                timestamp=r.timestamp,
                action=r.action,
                resource_type=r.resource_type,
                resource_id=_read_audit_identifier(r.resource_id),
                resource_name=r.resource_name,
                actor_id=_read_audit_identifier(r.actor_id),
                actor_type=r.actor_type,
                actor_name=r.actor_name,
                actor_email=r.actor_email,
                session_id=r.session_id,
                organization_id=r.organization_id,
                site_id=r.site_id,
                ip_address=r.ip_address,
                user_agent=r.user_agent,
                status=r.status,
                changes=r.changes,
                previous_state=r.previous_state,
                new_state=r.new_state,
                error_message=r.error_message,
                request_id=r.request_id,
                request_method=r.request_method,
                request_path=r.request_path,
                response_code=r.response_code,
                response_time_ms=int(r.response_time_ms) if r.response_time_ms else None,
                tags=r.tags or [],
                extra_metadata=r.extra_metadata or {},
            )
            for r in rows
        ]

        return entries, total

    async def get_by_resource(
        self,
        resource_type: str | ResourceType,
        resource_id: UUID,
        organization_id: UUID,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AuditEntry], int]:
        """Get audit logs for a specific resource, scoped to an organization.

                CRITICAL: ``organization_id`` is required to prevent IDOR attacks
        . Callers MUST pass the authenticated user's
                ``organization_id``, never a user-supplied value. A SUPER_ADMIN
                caller still must pass *some* org; if truly unscoped access is
                needed, use :meth:`query` directly.

                NOTE: now returns ``(entries, total)`` so the
                endpoint layer can build a ``PaginatedResponse`` without issuing
                a second count query. Previously this returned a bare list and
                the frontend could not display "page N of M".
        """
        query = AuditQuery(
            resource_types=[
                resource_type.value if isinstance(resource_type, Enum) else resource_type
            ],
            resource_id=resource_id,
            organization_id=organization_id,
            limit=max(1, min(limit, 500)),
            offset=max(0, offset),
        )
        return await self.query(query)

    async def get_by_actor(
        self,
        actor_id: UUID,
        organization_id: UUID,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AuditEntry], int]:
        """Get audit logs for a specific actor, scoped to an organization.

                CRITICAL: ``organization_id`` is required to prevent IDOR attacks
        . Callers MUST pass the authenticated user's
                ``organization_id``, never a user-supplied value.

                NOTE: now returns ``(entries, total)`` — see
                :meth:`get_by_resource` for the same rationale.
        """
        query = AuditQuery(
            actor_id=actor_id,
            organization_id=organization_id,
            start_date=start_date,
            end_date=end_date,
            limit=max(1, min(limit, 500)),
            offset=max(0, offset),
        )
        return await self.query(query)

    async def get_security_events(
        self,
        user_id: UUID | None = None,
        event_types: list[SecurityEventType] | None = None,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        organization_id: UUID | None = None,
        risk_min: int | None = None,
        risk_max: int | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[SecurityEvent], int]:
        """Get security events with optional filters.

        NOTE: now returns ``(events, total)`` so callers
        can build a ``PaginatedResponse``. ``offset`` was added at the
        same time for proper pagination beyond the first page.

        NOTE: ``risk_min`` / ``risk_max`` apply an inclusive
        ``risk_score`` range filter. ``SecurityEventRecord`` has no
        ``severity`` column — the endpoint maps a severity label
        (critical|high|medium|low) to a risk_score band and passes the
        bounds here.

        ``search`` applies a case-insensitive LIKE across the sensible
        free-text columns (``event_type``, ``user_email``, ``ip_address``).
        The pattern is LIKE-escaped via :func:`escape_like` so user input
        cannot inject ``%``/``_`` wildcards, matching how every other
        search in the codebase is escaped.

        SECURITY: ``organization_id`` MUST be passed by non-super_admin
        callers. Without it, an org_admin sees security events from
        every other org on the platform (failed logins, MFA failures,
        suspicious activity). Pass ``None`` only for super_admin
        platform-wide views.
        """
        conditions = []
        if organization_id:
            conditions.append(SecurityEventRecord.organization_id == organization_id)
        if user_id:
            conditions.append(SecurityEventRecord.user_id == user_id)
        if event_types:
            conditions.append(SecurityEventRecord.event_type.in_([e.value for e in event_types]))
        if start_date:
            conditions.append(SecurityEventRecord.timestamp >= start_date)
        if end_date:
            conditions.append(SecurityEventRecord.timestamp <= end_date)
        if risk_min is not None:
            conditions.append(SecurityEventRecord.risk_score >= risk_min)
        if risk_max is not None:
            conditions.append(SecurityEventRecord.risk_score <= risk_max)
        if search:
            escaped = escape_like(search)
            like = f"%{escaped}%"
            conditions.append(
                or_(
                    SecurityEventRecord.event_type.ilike(like, escape="\\"),
                    SecurityEventRecord.user_email.ilike(like, escape="\\"),
                    SecurityEventRecord.ip_address.ilike(like, escape="\\"),
                )
            )

        where_clause = and_(*conditions) if conditions else sa_true()

        # Count total matching rows before paginating.
        count_result = await self.db.execute(
            select(func.count(SecurityEventRecord.id)).where(where_clause)
        )
        total = count_result.scalar() or 0

        result = await self.db.execute(
            select(SecurityEventRecord)
            .where(where_clause)
            .order_by(desc(SecurityEventRecord.timestamp))
            .offset(max(0, offset))
            .limit(max(1, min(limit, 500)))
        )
        rows = result.scalars().all()

        events = [
            SecurityEvent(
                id=r.id,
                timestamp=r.timestamp,
                event_type=_safe_event_type(r.event_type),
                user_id=r.user_id,
                user_email=r.user_email,
                ip_address=r.ip_address,
                user_agent=r.user_agent,
                success=r.success,
                details=r.details or {},
                risk_score=r.risk_score,
            )
            for r in rows
        ]
        return events, total

    # =========================================================================
    # Analytics
    # =========================================================================

    async def get_activity_summary(
        self,
        organization_id: UUID,
        start_date: datetime,
        end_date: datetime,
        site_id: UUID | None = None,
    ) -> dict[str, Any]:
        """
        Get activity summary for an organization.

        Returns counts of actions by type, resource, and actor.
        """
        await self._flush_buffer()

        base_conditions = [
            AuditLogRecord.organization_id == organization_id,
            AuditLogRecord.timestamp >= start_date,
            AuditLogRecord.timestamp <= end_date,
        ]
        if site_id:
            base_conditions.append(AuditLogRecord.site_id == site_id)
        base_where = and_(*base_conditions)

        # Total count
        total_result = await self.db.execute(
            select(func.count(AuditLogRecord.id)).where(base_where)
        )
        total = total_result.scalar() or 0

        # By action
        action_result = await self.db.execute(
            select(AuditLogRecord.action, func.count(AuditLogRecord.id))
            .where(base_where)
            .group_by(AuditLogRecord.action)
        )
        by_action = {row[0]: row[1] for row in action_result.all()}

        # By resource type
        resource_result = await self.db.execute(
            select(AuditLogRecord.resource_type, func.count(AuditLogRecord.id))
            .where(base_where)
            .group_by(AuditLogRecord.resource_type)
        )
        by_resource = {row[0]: row[1] for row in resource_result.all()}

        # By actor: a user by email, a job or an agent by its name or kind. It was always
        # empty (E962).
        actor = func.coalesce(
            AuditLogRecord.actor_email, AuditLogRecord.actor_name, AuditLogRecord.actor_type
        )
        actor_result = await self.db.execute(
            select(actor, func.count(AuditLogRecord.id)).where(base_where).group_by(actor)
        )
        by_actor = {row[0]: row[1] for row in actor_result.all()}

        # By status
        status_result = await self.db.execute(
            select(AuditLogRecord.status, func.count(AuditLogRecord.id))
            .where(base_where)
            .group_by(AuditLogRecord.status)
        )
        by_status = {row[0]: row[1] for row in status_result.all()}

        return {
            "total_events": total,
            "by_action": by_action,
            "by_resource_type": by_resource,
            "by_actor": by_actor,
            "by_status": by_status,
            "period": {
                "start": start_date.isoformat(),
                "end": end_date.isoformat(),
            },
        }

    async def get_security_summary(
        self,
        organization_id: UUID | None = None,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
    ) -> dict[str, Any]:
        """Get security event summary."""
        conditions = []
        if organization_id:
            conditions.append(SecurityEventRecord.organization_id == organization_id)
        if start_date:
            conditions.append(SecurityEventRecord.timestamp >= start_date)
        if end_date:
            conditions.append(SecurityEventRecord.timestamp <= end_date)

        where_clause = and_(*conditions) if conditions else sa_true()

        total_result = await self.db.execute(
            select(func.count(SecurityEventRecord.id)).where(where_clause)
        )
        total = total_result.scalar() or 0

        failed_logins_result = await self.db.execute(
            select(func.count(SecurityEventRecord.id)).where(
                where_clause,
                SecurityEventRecord.event_type.in_(
                    [
                        SecurityEventType.LOGIN_FAILED.value,
                        SecurityEventType.BRUTE_FORCE_ATTEMPT.value,
                    ]
                ),
            )
        )
        failed_logins = failed_logins_result.scalar() or 0

        successful_logins_result = await self.db.execute(
            select(func.count(SecurityEventRecord.id)).where(
                where_clause,
                SecurityEventRecord.event_type == SecurityEventType.LOGIN_SUCCESS.value,
            )
        )
        successful_logins = successful_logins_result.scalar() or 0

        lockouts_result = await self.db.execute(
            select(func.count(SecurityEventRecord.id)).where(
                where_clause,
                SecurityEventRecord.event_type == SecurityEventType.ACCOUNT_LOCKED.value,
            )
        )
        lockouts = lockouts_result.scalar() or 0

        suspicious_result = await self.db.execute(
            select(func.count(SecurityEventRecord.id)).where(
                where_clause,
                SecurityEventRecord.event_type == SecurityEventType.SUSPICIOUS_ACTIVITY.value,
            )
        )
        suspicious = suspicious_result.scalar() or 0

        high_risk_result = await self.db.execute(
            select(func.count(SecurityEventRecord.id)).where(
                where_clause,
                SecurityEventRecord.risk_score >= 70,
            )
        )
        high_risk = high_risk_result.scalar() or 0

        return {
            "total_events": total,
            "failed_logins": failed_logins,
            "successful_logins": successful_logins,
            "account_lockouts": lockouts,
            "suspicious_activities": suspicious,
            "high_risk_events": high_risk,
        }

    # =========================================================================
    # Tamper-Evidence Chain Validation
    # =========================================================================

    async def validate_audit_chain(
        self,
        start_id: UUID | None = None,
        end_id: UUID | None = None,
        limit: int = 10000,
    ) -> dict[str, Any]:
        """Verify a bounded retained window and local state in one DB snapshot.

        The local seal authenticates the tail, counts and intentional retention
        boundary. It cannot establish whole-database rollback resistance or an
        external immutable destination. Old unsigned history remains disclosed.
        Explicit bounds or truncation never qualify the complete retained chain.
        """
        from app.services import audit_chain

        await self._flush_buffer()
        await self.db.flush()
        size = max(1, min(limit, 100000))
        checked = unchained = legacy = 0
        boundary_verified = False
        more = False
        next_id = None
        state = None

        def report(
            valid: bool,
            row: AuditLogRecord | None = None,
            reason: str | None = None,
        ) -> dict[str, Any]:
            complete = valid and not more and start_id is None and end_id is None
            return {
                "valid": valid,
                "checked": checked,
                "unchained": unchained,
                "broken_at": str(row.id) if row is not None else None,
                "broken_reason": reason,
                "legacy_rows": legacy,
                "boundary_verified": valid and boundary_verified,
                "complete": complete,
                # Kept as an explicit false compatibility field. Authentication
                # of all historical events is broader than a local retained seal.
                "history_authenticated": False,
                "retained_history_authenticated": bool(
                    complete
                    and boundary_verified
                    and state is not None
                    and unchained == 0
                    and state["unsigned_history_rows"] == 0
                ),
                "state_authenticated": state is not None,
                "unsigned_history_rows": state["unsigned_history_rows"] if state else None,
                "retention_applied": state is not None and state["boundary"] is not None,
                "external_immutability_proven": False,
                "next_start_id": str(next_id) if valid and next_id is not None else None,
            }

        try:
            meta, rows = await audit_chain.snapshot(self.db, start_id, end_id, size)
            state, key_changed = audit_chain.verified_snapshot_state(meta)
        except audit_chain.AuditSnapshotRowError as exc:
            return report(False, exc.row, reply_text(exc))
        except ValueError as exc:
            return report(False, reason=reply_text(exc))
        if not meta["start_exists"]:
            return report(False, reason="start_id does not exist")
        if not meta["end_exists"]:
            return report(False, reason="end_id does not exist")
        if not meta["bounds_ordered"]:
            return report(False, reason="start_id follows end_id")
        more = len(rows) > size
        if more:
            next_id = rows[size].id
            rows = rows[:size]
        predecessor = audit_chain.from_json(meta["previous"])
        # Rows signed with an earlier key are checked with it where it is still known. Where
        # it is not, they cannot be told from altered ones and are never called valid.
        segment = state.get("segment") if state is not None else None
        unproven = audit_chain.earlier_key_gone(state)

        def earlier(row: AuditLogRecord) -> bool:
            return key_changed or audit_chain.before_segment(row, state)

        # A whole check with no earlier row left and no retention that removed them: they
        # are missing, not absent.
        from_before_change = unproven and (
            (bool(rows) and earlier(rows[0]))
            or (start_id is None and state is not None and state["boundary"] is None)
        )
        last_seen_hmac = None
        seen_chained = False
        boundary_verified = state is not None
        if predecessor is not None:
            known = True
            try:
                audit_chain.verify_body(predecessor, earlier=earlier(predecessor))
            except audit_chain.AuditOtherKeyError:
                # The rows since a change can be checked, also when the key of the rows
                # before it is gone.
                if not unproven:
                    return report(False, predecessor, "Predecessor row body modified")
                known = False
            except ValueError:
                return report(False, predecessor, "Predecessor row body modified")
            last_seen_hmac = predecessor.row_hmac
            seen_chained = last_seen_hmac is not None
            boundary_verified = boundary_verified and seen_chained and known
        elif state is not None and state["boundary"] is not None:
            last_seen_hmac = state["boundary"]["hash"]
            seen_chained = last_seen_hmac is not None
            boundary_verified = seen_chained
        elif unproven and rows and rows[0].row_hmac is not None:
            # The retention boundary was in the state that could not be verified.
            last_seen_hmac = rows[0].prev_hash
            boundary_verified = False
        # With no predecessor/boundary, the first signed record must link to
        # genesis. A migrated unknown prefix may still be read, but not certified.
        for row in rows:
            checked += 1
            legacy += int(row.append_sequence is None)
            if row.row_hmac is None:
                if seen_chained or row.append_sequence is not None:
                    return report(False, row, "row_hmac is NULL on a signed-chain row")
                unchained += 1
                boundary_verified = False
                continue
            if row.prev_hash != last_seen_hmac:
                return report(False, row, "prev_hash mismatch in append order")
            try:
                audit_chain.verify_body(row, earlier=earlier(row))
            except audit_chain.AuditOtherKeyError as exc:
                return report(False, row, str(exc))
            except ValueError:
                return report(
                    False, row, "row_hmac mismatch (row body or append position modified)"
                )
            seen_chained = True
            last_seen_hmac = row.row_hmac
        if from_before_change and segment is not None:
            return report(
                False,
                reason="The audit key was changed, and the state before that could not be "
                "verified: rows before the change may be missing. The rows since then can be "
                f"checked from {segment['start']['id']}",
            )
        return report(True)

    # =========================================================================
    # Data Retention
    # =========================================================================

    async def cleanup_old_entries(
        self,
        retention_days: int = 90,
    ) -> int:
        """
        Delete audit entries older than retention period.

        Args:
            retention_days: Number of days to retain

        Returns:
            Number of entries deleted
        """
        from datetime import timedelta

        cutoff = datetime.now(UTC) - timedelta(days=retention_days)

        # Bounded append-prefix retention preserves a verifiable boundary.
        # Backdated interior rows wait until all earlier appends are eligible.
        from app.services.audit_chain import prune_prefix
        from app.services.audit_retention import delete_security_batch

        # Ordinary rows are bounded too; caller still owns the transaction.
        sec_deleted = await delete_security_batch(self.db, "security_events", cutoff)

        # Match domain writers: finish ordinary security-row mutations before
        # acquiring the shared audit-chain lock. Caller still owns the transaction.
        audit_deleted = await prune_prefix(self.db, cutoff)

        total_deleted = audit_deleted + sec_deleted
        logger.info(
            f"Audit cleanup: removed {audit_deleted} audit logs and "
            f"{sec_deleted} security events older than {retention_days} days"
        )
        return total_deleted

    async def export(
        self,
        query: AuditQuery,
        format: str = "json",
    ) -> bytes:
        """
        Export audit logs.

        Args:
            query: Query parameters
            format: Export format (json, csv)

        Returns:
            Exported data as bytes
        """
        entries, _ = await self.query(query)

        if format == "csv":
            import csv
            import io

            output = io.StringIO()
            writer = csv.DictWriter(
                output,
                fieldnames=[
                    "timestamp",
                    "action",
                    "resource_type",
                    "resource_id",
                    "resource_name",
                    "actor_id",
                    "actor_name",
                    "status",
                    "ip_address",
                ],
            )
            writer.writeheader()
            # INJ-04: neutralize CSV/spreadsheet formula injection — actor_name/id,
            # action, resource_type/id, ip_address can carry attacker-influenced
            # text that Excel/Sheets would execute (=cmd|/=HYPERLINK DDE/exfil).
            from app.core.security_utils import csv_safe

            for entry in entries:
                writer.writerow(
                    {
                        "timestamp": entry.timestamp.isoformat(),
                        "action": csv_safe(entry.action),
                        "resource_type": csv_safe(entry.resource_type),
                        "resource_id": csv_safe(
                            str(entry.resource_id) if entry.resource_id is not None else ""
                        ),
                        "resource_name": csv_safe(entry.resource_name or ""),
                        "actor_id": csv_safe(
                            str(entry.actor_id) if entry.actor_id is not None else ""
                        ),
                        "actor_name": csv_safe(entry.actor_name or ""),
                        "status": csv_safe(entry.status),
                        "ip_address": csv_safe(entry.ip_address or ""),
                    }
                )
            return output.getvalue().encode()
        else:
            import json

            data = [
                {
                    "id": str(entry.id),
                    "timestamp": entry.timestamp.isoformat(),
                    "action": entry.action,
                    "resource_type": entry.resource_type,
                    "resource_id": str(entry.resource_id)
                    if entry.resource_id is not None
                    else None,
                    "resource_name": entry.resource_name,
                    "actor_id": str(entry.actor_id) if entry.actor_id is not None else None,
                    "actor_name": entry.actor_name,
                    "status": entry.status,
                    "changes": entry.changes,
                    "extra_metadata": entry.extra_metadata,
                }
                for entry in entries
            ]
            return json.dumps(data, indent=2).encode()


# =============================================================================
# Decorators
# =============================================================================


def audit_action(
    action: str | AuditAction,
    resource_type: str | ResourceType,
    resource_id_param: str | None = None,
    include_request_body: bool = False,
) -> Any:
    """
    Decorator for automatic audit logging of endpoint functions.

    Usage:
        @audit_action(AuditAction.CREATE, ResourceType.USER)
        async def create_user(user_data: UserCreate, db: Session):
            ...
    """

    def decorator(func: Any) -> Any:
        import functools
        import inspect

        # NOTE: the previous implementation looked up the session
        # only as ``kwargs.get("session") or kwargs.get("db")`` — so an
        # endpoint that named its session parameter anything else (e.g.
        # ``logdb``, ``primary_session``, ``async_session``) would silently
        # skip its audit row entirely. We resolve the session at decoration
        # time by walking the wrapped function's signature and remembering
        # which parameter name is annotated as ``AsyncSession`` (or a
        # subclass thereof). At call time we read that parameter from
        # ``kwargs`` first, then from positional ``args``.
        sig = inspect.signature(func)
        session_param_name: str | None = None
        session_param_index: int | None = None
        try:
            for idx, (pname, param) in enumerate(sig.parameters.items()):
                annotation = param.annotation
                # Unwrap Annotated[AsyncSession, Depends(...)] form used
                # widely by FastAPI endpoints.
                try:
                    from typing import get_args, get_origin

                    if get_origin(annotation) is not None:
                        annotated_args = get_args(annotation)
                        if annotated_args:
                            annotation = annotated_args[0]
                except Exception:
                    pass
                try:
                    if isinstance(annotation, type) and issubclass(annotation, AsyncSession):
                        session_param_name = pname
                        session_param_index = idx
                        break
                except TypeError:
                    continue
        except Exception:
            session_param_name = None

        @functools.wraps(func)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            import time

            start_time = time.time()

            try:
                result = await func(*args, **kwargs)

                db: AsyncSession | None = None
                if session_param_name is not None:
                    db = kwargs.get(session_param_name)
                    if (
                        db is None
                        and session_param_index is not None
                        and session_param_index < len(args)
                    ):
                        candidate = args[session_param_index]
                        if isinstance(candidate, AsyncSession):
                            db = candidate
                # Fallback to legacy names for back-compat.
                if db is None:
                    db = kwargs.get("session") or kwargs.get("db")

                if db is None:
                    logger.warning(
                        "audit_action(%s, %s): no AsyncSession parameter found "
                        "in %s%s — audit row skipped. Add an AsyncSession-typed "
                        "parameter to enable audit logging.",
                        action,
                        resource_type,
                        getattr(func, "__qualname__", func.__name__),
                        tuple(sig.parameters.keys()),
                    )
                    return result

                audit_svc = AuditService(db)
                elapsed_ms = int((time.time() - start_time) * 1000)

                # Resolve resource_id from kwargs if configured
                rid = None
                if resource_id_param and resource_id_param in kwargs:
                    rid = kwargs[resource_id_param]

                ctx = request_context.get({})
                await audit_svc.log(
                    action=action,
                    resource_type=resource_type,
                    resource_id=rid,
                    actor_id=ctx.get("user_id"),
                    request_method=ctx.get("method"),
                    request_path=ctx.get("path"),
                    ip_address=ctx.get("ip_address"),
                    user_agent=ctx.get("user_agent"),
                    response_time_ms=elapsed_ms,
                    status="success",
                )
                await audit_svc._flush_buffer()

                return result
            except Exception:
                raise

        return wrapper

    return decorator


# =============================================================================
# Rows of a request
# =============================================================================


async def log_request_change(
    session: AsyncSession,
    request: Request | None,
    *,
    actor: Any,
    action: str,
    resource_type: str | ResourceType,
    resource: Any,
    organization_id: UUID | None = None,
    site_id: UUID | None = None,
    changes: dict[str, Any] | None = None,
) -> None:
    """Record who changed ``resource`` (a stored row) in this request, in the transaction
    of the change.

    Names and ids only. ``changes`` never holds the value of a secret: a caller names a
    changed secret as a list item, because the writer hides the value of a key called
    after one. As with every audit row, one that cannot be written stops nothing.
    """
    # Before the row, not with it: the writer keeps an error to itself, so a change the
    # database refuses would look like a lost row. A new row also has its id only now.
    await session.flush()
    await AuditService(session).log(
        action=action,
        resource_type=resource_type,
        resource_id=resource.id,
        resource_name=getattr(resource, "name", None) or getattr(resource, "email", None),
        organization_id=organization_id,
        site_id=site_id,
        actor_id=actor.id,
        actor_email=getattr(getattr(actor, "user", actor), "email", None),
        changes=changes,
        ip_address=request.client.host if request is not None and request.client else None,
        user_agent=request.headers.get("user-agent") if request is not None else None,
        request_method=request.method if request is not None else None,
        request_path=request.url.path if request is not None else None,
    )


async def record_before_handing_out(session: AsyncSession, *, refusal: str, **entry: Any) -> None:
    """Record that a device's secrets are about to be handed out, or answer 503 ``refusal``.

    ``log`` keeps a failed write to itself unless told otherwise, and a row that is only
    flushed goes with a request that fails later. Both let a device's whole configuration
    leave, or be asked for, without a record (E506). So the row is strict and committed
    before the device is contacted.
    """
    try:
        await AuditService(session).log(**entry, strict=True)
        await session.commit()
    except Exception as exc:
        logger.error("Refused: %s", refusal)
        with contextlib.suppress(Exception):
            await session.rollback()
        raise HTTPException(503, detail=refusal) from exc
