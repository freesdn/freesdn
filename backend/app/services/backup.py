# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Backup Service
==============================

Enterprise-grade backup system with 7 storage backends, encryption,
scheduled backups, export/import, and restore functionality.

File format (.fsdn):
    [4 bytes: header length, big-endian]
    [N bytes: JSON header with backup_id, checksum, encrypted, compressed, created_at]
    [remaining: gzip-compressed, optionally Fernet-encrypted JSON payload]
"""

from __future__ import annotations

import asyncio
import base64
import codecs
import contextlib
import ftplib
import gzip
import hashlib
import io
import json
import logging
import os
import posixpath
import threading
import time
import zlib
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Awaitable, Callable, Coroutine, Iterator
from datetime import UTC, datetime, timedelta
from enum import Enum
from functools import partial
from pathlib import Path
from typing import Any, NamedTuple, cast
from uuid import UUID, uuid4

import anyio.from_thread
import anyio.to_thread
from fastapi import HTTPException, status
from pydantic_core import to_json
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.backup_artifacts import (
    BackupArtifactError,
    make_identity,
    recorded_identity,
    verify_identity,
)
from app.core.backup_download_response import LocalDownloadSource
from app.core.backup_downloads import DownloadSnapshot
from app.core.backup_files import BackupFiles, BackupPublicationError
from app.core.controller_reach import ControllerSaveBusyError
from app.core.file_names import utc_stamp
from app.core.http_client import build_async_client
from app.core.memory_room import give_back, memory_room
from app.core.owned_async import answer_within, complete_before_cancellation
from app.core.remote_write_plan import RemotePublicationError, RemoteSavePlan
from app.core.security_utils import MAX_BACKUP_IMPORT_BYTES, escape_like, resolve_and_pin_host
from app.core.site_access import site_ids_for_request
from app.core.task_time_limit import in_a_workers_task
from app.core.url_secrets import exception_text, reply_text
from app.models.core import CONTROLLER_SECRET_CONFIG_KEYS
from app.modules.backup.models import (
    Backup,
    BackupSchedule,
    BackupStatus,
    RestoreJob,
    StorageLocation,
)
from app.services.backup_contributors.restore_helpers import (
    CONTROLLER_LOGIN,
    LOGIN_FINGERPRINTS,
    StoredLogin,
    add_login_fingerprints,
    dropping,
)
from app.services.backup_retention import (
    DELETE_UNANSWERED,
    newer_whole_vaults,
    newest_complete_per_schedule,
    older_archives_of_schedules_without_a_complete_one,
    whole_vaults,
)
from app.services.backup_transport import (
    LOCAL_PATH_STORAGE_TYPES,
    LocalBackupPathError,
    StorageConfigurationError,
    StorageConfigurationView,
    confine_local_backup_path,
    ftps_connection,
    may_be_an_earlier_host,
    remote_path,
    sftp_connection,
    validate_policy,
)

logger = logging.getLogger(__name__)


class BackupInputError(ValueError):
    """An explicitly authored input diagnostic that is safe for the operator."""


class StorageLocationInUse(BackupInputError):
    """A backup schedule still names the location to be deleted, or stored backups need it."""


class StorageLoginWouldMove(BackupInputError):
    """A location's address changed without its login: the stored one is not sent there."""


class BackupRecoveryError(RuntimeError):
    """An explicitly authored recovery refusal, without provider details.

    ``reply`` is for the administrator who asked for the backup: it may name an account,
    which the backup's row, open to every active user, must not.
    """

    def __init__(self, message: str, *, reply: str | None = None) -> None:
        super().__init__(message)
        self.reply = reply


class FreshVault(NamedTuple):
    """A first-install ``.fsdnvault``, decrypted: its archive and the organization its
    records belong to."""

    archive: Any
    organization_id: UUID


# How much of what the operator must know about an archive its row holds.
_MAX_NOTES = 20_000

# An omission that names no module: an older archive's message without one.
_UNNAMED_OMISSIONS = frozenset({"unknown"})


def _omitted_module_error(contributor_id: str) -> str:
    """The restore report's error for a module that is not in a partial archive."""
    if contributor_id == "unknown":
        return "A module failed to collect when the backup was taken; the archive is incomplete."
    return (
        "This module failed to collect when the backup was taken; the archive has none of its data."
    )


# The layout number ``export_config`` writes, and the only one Import reads (E508).
_EXPORT_SCHEMA_VERSION = 2


def require_storage_location(storage_type: str | None, storage_location_id: Any) -> None:
    """Refuse a remote storage type that names no storage location (E339).

    Host, bucket and login are kept in a storage location. Without one, every run
    failed, or an NFS schedule wrote to this server's own disk. Only ``local`` has a
    default of its own.
    """
    if storage_location_id is None and (storage_type or "local") != "local":
        raise BackupInputError(
            f"Storage type {storage_type} needs a storage location. Add one under storage "
            "locations and choose it, or choose local storage."
        )


def backup_failure_detail(error: Exception, fallback: str) -> str:
    """Never publish arbitrary provider, parser, database or plugin exceptions.

    A general ValueError is not proof that its text is safe: SDKs and parsers
    can include connection strings or decrypted input. Only our explicit
    diagnostic types carry reviewed operator messages.
    """
    from app.adapters.exceptions import (
        AdapterConnectionError,
        AdapterOutcomeUnknownError,
        AdapterTimeoutError,
    )
    from app.adapters.truenas.adapter import BackupBaseUnreadableError
    from app.adapters.truenas.client import TrueNASLoginLimitError
    from app.core.tls_errors import tls_verify_failure

    if isinstance(
        error,
        (BackupInputError, BackupRecoveryError, LocalBackupPathError, TrueNASLoginLimitError),
    ):
        return str(error)
    if isinstance(error, StoredFileMissingError):
        return "The storage does not have the file of this backup."
    if isinstance(error, BackupBaseUnreadableError):
        return "The dataset of this backup is locked or not mounted on TrueNAS. Unlock it there."
    if certificate := tls_verify_failure(error):
        return f"FreeSDN did not connect to the storage of this backup. {certificate}"
    if isinstance(error, (AdapterConnectionError, AdapterTimeoutError)) and not isinstance(
        error, AdapterOutcomeUnknownError
    ):
        # "Backup creation failed" alone sent people to look in the wrong place (E1887).
        return (
            "The storage of this backup gave no usable answer, or the connection broke off. "
            "Check its address, that it is running, and that it has finished starting."
        )
    return fallback


async def _publish_local_path_refused(backup: Any, error: LocalBackupPathError) -> None:
    """Raise the alarm when a backup is refused for its storage path.

    The backup row already carries the reason (``error_message``); this makes
    sure a scheduled run that nobody is watching reaches alert rules and the
    event stream too, rather than failing quietly every night. Best effort: a
    bus failure must not mask the backup failure itself.
    """
    try:
        from app.core.events import Event, EventCategory, EventPriority, get_event_bus

        org = str(backup.organization_id) if backup.organization_id else None
        await get_event_bus().publish(
            Event(
                event_type="backup.storage.path_refused",
                category=EventCategory.SYSTEM,
                priority=EventPriority.HIGH,
                payload={
                    "organization_id": org,
                    "backup_id": str(backup.id),
                    "storage_location_id": (
                        str(backup.storage_location_id) if backup.storage_location_id else None
                    ),
                    "schedule_id": str(backup.schedule_id) if backup.schedule_id else None,
                    "reason": reply_text(error),
                },
                organization_id=org,
            )
        )
    except Exception as exc:  # noqa: BLE001 - must not mask the backup failure
        logger.warning("Could not publish backup.storage.path_refused (%s)", type(exc).__name__)


def _must_force_encryption(is_encrypted: bool, environment: str, allow_plaintext: bool) -> bool:
    """Fail-closed gate: True iff a plaintext backup request must be upgraded to
    encrypted. A backup carries decrypted secrets, so plaintext-at-rest is a leak;
    in production/staging we never honor a plaintext request unless the operator
    explicitly opted into the risk via BACKUP_ALLOW_PLAINTEXT."""
    return (not is_encrypted) and environment in ("production", "staging") and not allow_plaintext


def _bounded_gunzip(payload: bytes, limit: int = MAX_BACKUP_IMPORT_BYTES) -> bytes:
    """Decompress a gzip stream with a hard output-size ceiling.

    Plain gzip.decompress() inflates fully into RAM, so a high-ratio
    decompression bomb (a ~50 MB compressed stream can inflate to tens of GB)
    OOM-kills the worker. Decompress in chunks and abort once the output
    exceeds ``limit`` (backup import/restore). Mirrors the
    bounded pattern already used by the plugin loader.
    """
    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)  # 16 → gzip header
    out = bytearray()
    chunk = 1 << 20
    for i in range(0, len(payload), chunk):
        out += dec.decompress(payload[i : i + chunk], limit - len(out) + 1)
        if len(out) > limit:
            raise BackupInputError(
                f"Decompressed backup exceeds {limit // (1024 * 1024)} MB limit "
                "— refusing to inflate (possible decompression bomb)"
            )
    out += dec.flush()
    if len(out) > limit:
        raise BackupInputError("Decompressed backup exceeds size limit")
    data = bytes(out)
    del out
    # What its records take beside it when they are read (measured, E1914): the text once
    # more, and a little for each of the strings in it.
    _refuse_without_room(
        len(data) * 11 // 5 + 8 * data.count(b'"'),
        "it was not opened. Raise API_MEM_LIMIT (for the monthly check WORKER_MEM_LIMIT)",
    )
    return data


#: Every table with records of its own in an archive (``test_backup_that_needs_too_much_memory``
#: compares them with what the contributors read).
ARCHIVED_TABLES = (
    "cameras.camera_group_members",
    "cameras.camera_groups",
    "cameras.camera_views",
    "cameras.cameras",
    "cameras.nvrs",
    "cameras.recording_schedule_templates",
    "core.automation_rules",
    "core.controllers",
    "core.credentials",
    "core.sites",
    "core.sso_providers",
    "core.user_site_access",
    "core.users",
    "devices.devices",
    "firewall.devices",
    "firewall.gateway_connections",
    "firewall.nat_rules",
    "firewall.rules",
    "firewall.vpn_tunnels",
    "voip.config_templates",
    "voip.extensions",
    "voip.pbx",
    "voip.phones",
    "voip.ring_groups",
    "vpn.vpn_connections",
)
_MB = 1024 * 1024
#: Memory that writing an archive takes at most (measured, E1914): for each byte of its
#: records, with some bytes more for every row, and for each byte of them packed.
_FOR_A_RECORDS_BYTE = 4
_MORE_FOR_A_ROW = 1500
_FOR_A_PACKED_BYTE = 6
#: Stays free for the other requests.
_KEPT_FREE = 64 * _MB
_NOT_WRITTEN = (
    "nothing was stored. Back up one site at a time, or raise API_MEM_LIMIT (for a scheduled "
    "backup WORKER_MEM_LIMIT)"
)
_NOT_WRITTEN_FOR_UNDO = "it was not stored. Raise API_MEM_LIMIT"


def _no_undo_point(why: BackupInputError) -> BackupRecoveryError:
    """The snapshot before a restore was refused for a reason that says itself what to do
    (E1943). The person has just chosen another backup: it is not that one."""
    return BackupRecoveryError(
        f"Nothing was restored: the snapshot that would undo the restore could not be stored. {why}"
    )


#: How a JSON object begins: as it is, or after the mark that some editors write.
_JSON_STARTS = (b"{", codecs.BOM_UTF8, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)


def _refuse_without_room(need: int, outcome: str) -> None:
    """An archive this container has no memory for: the kernel would end the API or the
    worker in the middle of it, with whatever else it does (E1914)."""
    if need < _KEPT_FREE:
        return
    give_back()
    room = memory_room()
    if room is not None and room < need + _KEPT_FREE:
        raise BackupInputError(
            f"This backup needs about {(need + _KEPT_FREE) // _MB} MB of free memory, and there "
            f"are {room // _MB} MB, so {outcome} in the env file, then run install.sh again or "
            "docker compose up -d. A restart does not read the file."
        )


def _json_pieces(archive: Any) -> Iterator[bytes]:
    """``archive`` as JSON, a record at a time. As one text, and once more as its bytes, a
    large one took twice its size again (E1914)."""

    def piece(value: Any) -> bytes:
        return to_json(value, inf_nan_mode="null")

    yield b'{"manifest":' + archive.manifest.model_dump_json().encode() + b',"contributors":{'
    for number, (contributor, sections) in enumerate(archive.contributors.items()):
        yield (b"," if number else b"") + piece(contributor) + b":{"
        for count, (section, records) in enumerate(sections.items()):
            yield (b"," if count else b"") + piece(section) + b":"
            if not isinstance(records, list):
                yield piece(records)
                continue
            yield b"["
            for index, record in enumerate(records):
                yield (b"," if index else b"") + piece(record)
            yield b"]"
        yield b"}"
    yield b"}}"


def _packed(archive: Any) -> bytes:
    """``archive`` as gzip-compressed JSON."""
    size, packer, packed = 0, zlib.compressobj(wbits=16 + zlib.MAX_WBITS), io.BytesIO()
    for piece in _json_pieces(archive):
        size += len(piece)
        if size <= MAX_BACKUP_IMPORT_BYTES:
            packed.write(packer.compress(piece))
    if size > MAX_BACKUP_IMPORT_BYTES:
        # A restore inflates an archive up to this size and refuses a larger
        # one, so this one could never be restored: stored, it was a completed
        # backup (and a pre-restore snapshot an undo point) that nothing could
        # read back (gate 01 follow-up).
        raise BackupInputError(
            f"The backup's data is {size // _MB} MB, over the "
            f"{MAX_BACKUP_IMPORT_BYTES // _MB} MB a restore reads, so it "
            "could never be restored and was not stored. Back up fewer devices or "
            "one site at a time."
        )
    packed.write(packer.flush())
    return packed.getvalue()


# =============================================================================
# Encryption
# =============================================================================


# Secret-bearing COLUMNS on core.credentials. Stored encrypted under the instance
# SECRET_KEY; decrypted into a `.fsdnvault` (which is sealed by the operator
# passphrase) and re-encrypted under the destination instance's key on restore.
CREDENTIAL_SECRET_FIELDS = (
    "encrypted_password",
    "api_key",
    "token",
    "ssh_private_key",
    "certificate",
    "snmp_community",
)


# The core tables are exported from their mapped columns, minus the ones named here with
# the reason. Hand-written key lists had drifted: a site came back without its subnets, a
# device without its notes, place or lifecycle, and keys no column has were stored as None
# (E332). A new column now travels unless somebody decides here that it must not.
#
# No date may be exported under its column's name: an archive holds it as text, and an
# older FreeSDN writes the text as it is, which the database refuses for the whole section.
_BOOKKEEPING = ("created_at", "updated_at", "created_by", "updated_by", "deleted_at")
_NOT_EXPORTED: dict[str, tuple[str, ...]] = {
    "Site": (
        *_BOOKKEEPING,
        # Site groups are in no archive, and a restore refuses a site whose group is missing.
        "site_group_id",
        # Lets a phone fetch its config, SIP password included, without a signed address.
        # Only the audited VoIP endpoint turns it on; a restore leaves it off.
        "voip_zero_touch_provisioning",
    ),
    "Controller": (
        *_BOOKKEEPING,
        # Holds the login: exported for a vault only, opened, by the caller.
        "config",
        # What this instance last saw, and its own count of saves.
        "last_sync",
        "last_error",
        "reach_revision",
    ),
    "Credential": (*_BOOKKEEPING, "last_used", "last_test_result"),
    "Device": (
        *_BOOKKEEPING,
        # Readings: the next poll takes them again.
        "last_seen",
        "uptime_seconds",
        "cpu_usage_percent",
        "memory_usage_percent",
        "temperature_celsius",
        "cpu_measured_at",
        "memory_measured_at",
        "temperature_measured_at",
        "uptime_measured_at",
        "lifecycle_changed_at",
        "lifecycle_error",
        # Who adopted it and when: a date, and a user who may be in no archive.
        "adopted_at",
        "adopted_by",
    ),
    "AutomationRuleRecord": (
        # Every one but ``deleted_at``: a rule is deleted for good.
        *_BOOKKEEPING[:-1],
        "trigger_count",
        "last_triggered",
    ),
}

#: JSON columns that may hold a secret somebody typed or a controller reported. A config
#: snapshot leaves such an entry out, and a config restore keeps the one that is there.
_FILTERED_JSON = frozenset(
    {"settings", "options", "capabilities", "device_metadata", "discovery_data", "preferences"}
)


def _without_secrets(blob: Any) -> Any:
    """The entries of a JSON object that hold no secret, at any depth."""
    from app.core.redaction import REDACTED_MARK, mask_config

    if not isinstance(blob, dict):
        return blob
    return {k: v for k, v in blob.items() if mask_config({k: v}, REDACTED_MARK) == {k: v}}


def _export_columns(row: Any, *, include_secrets: bool) -> dict[str, Any]:
    """One core row as an archive record: every mapped column :data:`_NOT_EXPORTED` allows."""
    left_out = _NOT_EXPORTED[type(row).__name__]
    record: dict[str, Any] = {}
    for prop in type(row).__mapper__.column_attrs:
        if prop.key in left_out:
            continue
        value = getattr(row, prop.key)
        if isinstance(value, UUID):
            value = str(value)
        elif isinstance(value, Enum):
            value = value.value
        elif prop.key in _FILTERED_JSON and not include_secrets:
            value = _without_secrets(value)
        record[prop.key] = value
    return record


_CREDENTIAL_LOGIN = StoredLogin(
    ("credential_type", "username", "options"), CREDENTIAL_SECRET_FIELDS
)
#: What a config snapshot leaves out of a JSON column with a login.
_CORE_REDACTED: dict[str, Callable[[Any], Any]] = {
    "config": dropping(CONTROLLER_SECRET_CONFIG_KEYS),
    "options": _without_secrets,
}


class BackupEncryption:
    """Fernet encryption with PBKDF2-derived keys and random per-backup salt.

    KEY DERIVATION (readiness): historical backups used
    PBKDF2-SHA256 at 100,000 iterations. OWASP 2025 raised the
    recommended minimum for PBKDF2-SHA256 to 600,000 — the prior
    iteration count made offline brute-force of stolen ``.fsdn``
    archives 6× easier than current guidance permits.

    Backwards-compatible upgrade via a versioned ``key_id`` string:

      - **v1 (legacy)**: ``key_id`` is the raw base64-encoded salt. The
        iteration count is implicit (100k) — what the historical code
        wrote. Decrypt-only.
      - **v2 (current)**: ``key_id`` is ``"v2:<iterations>:<base64-salt>"``.
        Iteration count is explicit so a future bump (e.g. 800k) can
        ship without breaking already-written archives. New encrypts
        always use v2 at the current default.

    Old backups in DB still decrypt because ``decrypt()`` parses the
    key_id format and picks the right iteration count. New backups
    use v2 at 600k and are not decryptable by callers stuck on the
    pre-bump implementation (one-way upgrade — acceptable: a backup
    is read forward in time, not backward).
    """

    # OWASP Cheat Sheet 2025: PBKDF2-SHA256 ≥ 600,000 iterations.
    PBKDF2_ITERATIONS = 600_000
    # Historical value used by archives written before the v2 format.
    _PBKDF2_ITERATIONS_LEGACY_V1 = 100_000
    # Ceiling on the iteration count a v2 key_id is allowed to DECLARE.
    #
    # The count is read out of the archive's own header, and on
    # ``POST /setup/restore`` that header is an UNAUTHENTICATED upload (the
    # endpoint is gated only by "no super_admin exists yet", is CSRF-exempt,
    # and the passphrase is a form field the uploader also supplies). Without
    # a ceiling, a ~100-byte file declaring ``v2:999999999:AAAA`` made PBKDF2
    # grind for minutes of straight CPU inside the async handler — past
    # GUNICORN_TIMEOUT, so the arbiter SIGKILLed the worker and took every
    # other in-flight request with it. int() has no upper bound, so the cost
    # was whatever integer the uploader typed.
    #
    # 2,000,000 keeps headroom for a future bump past 600k (and keeps the
    # already-written 1.2M archives in tests/services/test_backup_encryption.py
    # readable) while capping one derive at a fraction of a second.
    _PBKDF2_ITERATIONS_MAX = 2_000_000

    def __init__(self, master_key: str | None = None):
        from app.core.config import settings

        self.master_key = master_key or settings.SECRET_KEY

    def _derive_key(self, salt: bytes, iterations: int) -> bytes:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=iterations,
        )
        return base64.urlsafe_b64encode(kdf.derive(self.master_key.encode()))

    @staticmethod
    def _parse_key_id(key_id: str) -> tuple[int, str]:
        """Return ``(iterations, base64_salt)`` for a v1 or v2 ``key_id``.

        v2 format:  ``v2:<iterations>:<base64-urlsafe-salt>``
        v1 (legacy): the raw base64-urlsafe salt (no prefix). The historical
        iteration count was a hard-coded 100,000.
        """
        if key_id.startswith("v2:"):
            parts = key_id.split(":", 2)
            if len(parts) != 3:
                raise BackupInputError("malformed v2 key_id (expected 'v2:<iter>:<salt>')")
            try:
                iterations = int(parts[1])
            except ValueError:
                raise BackupInputError("v2 key_id has non-numeric iteration count") from None
            # Reject before the KDF runs — see _PBKDF2_ITERATIONS_MAX. The
            # declared count is attacker-controlled on the unauthenticated
            # first-install restore, and every check that runs before this one
            # (checksum, "secrets", "encrypted", the passphrase) is supplied by
            # the same uploader, so this parser is the only chokepoint.
            lo = BackupEncryption._PBKDF2_ITERATIONS_LEGACY_V1
            hi = BackupEncryption._PBKDF2_ITERATIONS_MAX
            if not lo <= iterations <= hi:
                raise BackupInputError(
                    f"v2 key_id declares an unsupported iteration count "
                    f"({iterations}); accepted range is {lo:,}-{hi:,}"
                )
            return iterations, parts[2]
        # Legacy: bare base64-salt.
        return BackupEncryption._PBKDF2_ITERATIONS_LEGACY_V1, key_id

    def encrypt(self, data: bytes) -> tuple[bytes, str]:
        """Encrypt data → ``(ciphertext, key_id)`` in v2 format.

        ``key_id`` is ``"v2:<iterations>:<base64-salt>"`` so future
        iteration bumps don't break already-written archives.
        """
        from cryptography.fernet import Fernet

        salt = os.urandom(16)
        key = self._derive_key(salt, self.PBKDF2_ITERATIONS)
        fernet = Fernet(key)
        encrypted = fernet.encrypt(data)
        salt_b64 = base64.urlsafe_b64encode(salt).decode()
        key_id = f"v2:{self.PBKDF2_ITERATIONS}:{salt_b64}"
        return encrypted, key_id

    def decrypt(self, encrypted_data: bytes, key_id: str) -> bytes:
        """Decrypt data using ``key_id``. Supports v1 (legacy bare salt
        at 100k iterations) and v2 (explicit iteration count)."""
        from cryptography.fernet import Fernet

        iterations, salt_b64 = self._parse_key_id(key_id)
        salt = base64.urlsafe_b64decode(salt_b64.encode())
        key = self._derive_key(salt, iterations)
        fernet = Fernet(key)
        return bytes(fernet.decrypt(encrypted_data))


# =============================================================================
# Sandboxed key directory (NOTE H6)
# =============================================================================
# SFTP private-key paths supplied through StorageLocation config are
# attacker-controlled (operator-supplied JSON) and Paramiko will happily
# read /etc/shadow if we let it. We constrain reads to a single sandboxed
# directory. If FREESDN_BACKUP_KEYS_DIR is not set we default to a path
# that won't exist by default (so the feature is opt-in by the deployer).
_BACKUP_KEYS_DIR = os.environ.get("FREESDN_BACKUP_KEYS_DIR", "/etc/freesdn/backup-keys")


def _validate_private_key_path(path: str) -> str:
    """NOTE H6: reject any path that escapes the sandboxed keys dir."""
    if not path:
        return path
    real = os.path.realpath(path)
    base = os.path.realpath(_BACKUP_KEYS_DIR)
    try:
        common = os.path.commonpath([real, base])
    except ValueError:
        # Different drives on Windows
        raise ValueError(f"private_key_path must reside under {_BACKUP_KEYS_DIR}")
    if common != base:
        raise ValueError(f"private_key_path must reside under {_BACKUP_KEYS_DIR}")
    return real


def _validate_endpoint_url(url: str | None) -> str | None:
    """NOTE H6 / block SSRF via endpoint_url pointing at internal hosts.

    Delegates to ``resolve_and_pin_host`` (DNS-resolving, rebinding-safe) so
    that a hostname that currently resolves to a public IP but can be rebinded
    to 127.0.0.1 / 169.254.169.254 is rejected consistently at every call site.
    Returns the ORIGINAL url (the resolved IP is only used for validation here;
    callers that need an IP-pinned URL rebuild it themselves — see
    S3StorageBackend and WebDAVStorageBackend).
    """
    if not url:
        return url
    from urllib.parse import urlparse

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"endpoint_url scheme must be http(s): {url}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"endpoint_url missing host: {url}")
    # resolve_and_pin_host blocks loopback / link-local / metadata / private
    # (allow_private=False) via DNS resolution — no TOCTOU.
    resolve_and_pin_host(host, allow_private=False)
    return url


GOOGLE_TOKEN_ADDRESS = "https://oauth2.googleapis.com/token"


def _google_service_account(value: Any) -> dict[str, Any]:
    """The service account file of a Google Drive destination, or why it is refused.

    Google's library signs in at the ``token_uri`` the file names: another address there
    made this server post to it. A vault's own upload has always held it to Google's.
    """
    try:
        info = json.loads(value) if isinstance(value, str) else value
    except ValueError:
        info = None
    if not isinstance(info, dict):
        raise StorageConfigurationError("The Google service account file is not valid JSON.")
    if info.get("token_uri") != GOOGLE_TOKEN_ADDRESS:
        raise StorageConfigurationError(
            f"The Google service account file must have {GOOGLE_TOKEN_ADDRESS} as its token_uri."
        )
    return info


def _ssrf_validate_storage_cfg(storage_type: str, cfg: dict[str, Any]) -> None:
    """validate the destination field(s) used by each
    storage backend type at create/update time (DNS-resolving, rebinding-safe).

    - webdav  → ``url``
    - s3      → ``endpoint_url`` (optional; only validated when present)
    - ftp / sftp → ``host``
    """
    st = (storage_type or "").lower()
    if st == "webdav":
        url_field = cfg.get("url")
        if url_field:
            _validate_endpoint_url(url_field)
    elif st == "s3":
        ep = cfg.get("endpoint_url")
        if ep:
            _validate_endpoint_url(ep)
    elif st in ("ftp", "sftp"):
        host = cfg.get("host")
        if host:
            resolve_and_pin_host(host, allow_private=False)
    elif st == "truenas":
        # Nothing to validate, and that is the point: this type accepts no
        # address at all. It names a controller that was vetted when it was
        # registered, so there is no operator-supplied hostname for an SSRF
        # check to bite on. Spelled out because an empty branch here would
        # otherwise read as an oversight -- and because the ftp/sftp rule above
        # (allow_private=False) would refuse every real NAS, which live on
        # private LANs.
        return


# =============================================================================
# Storage Backends
# =============================================================================


class StorageDeleteUnsupported(Exception):
    """A destination that cannot remove a stored file.

    Not every backend can. TrueNAS via its middleware writes, reads, sizes and
    stats a file but has no delete method on any version (verified live on
    26.0.0-BETA.3) -- so a backup written there stays until it is pruned on the
    appliance. A DISTINCT type lets the retention path tell "this destination
    never prunes" apart from "this delete failed", and refuse to orphan.
    """


class StoredFileMissingError(FileNotFoundError):
    """The storage answered that it does not have the file of a backup.

    No proof that the file is gone: a server that was replaced, under the same name or
    behind a new address, has none of the older backups either, and their files may still be
    on the old one. The record stays; the operator can forget it (``forget_backup``).
    """


class StoredFileUnseenError(PermissionError):
    """S3 refused the look-up of an object (403). Either the key may not read, or it may not
    list the bucket and the object is missing: S3 says "not found" only to a key that may
    list. Which one it is, only another look-up tells (``BackupService._key_reads``)."""


class BackupStorageBackend(ABC):
    """Abstract base for all backup storage backends."""

    #: Whether this backend can acknowledge removal of a stored backup.
    #: Retention preserves the catalog when a provider cannot prune it.
    SUPPORTS_DELETE: bool = True

    @abstractmethod
    async def save(self, backup_id: str, data: bytes, filename: str) -> str:
        """Save data. Returns the storage path/URI."""

    @abstractmethod
    async def load(self, path: str) -> bytes:
        """Load data from path."""

    @abstractmethod
    async def delete(self, path: str) -> bool:
        """Acknowledge deletion; false is an unconfirmed failure.

        A folder of this server also acknowledges a file that is not there. A remote storage
        raises then: ``StoredFileMissingError``, or its own error where that does not say
        for certain that the file is missing."""

    @abstractmethod
    async def exists(self, path: str) -> bool:
        """Check if path exists."""

    @abstractmethod
    async def get_size(self, path: str) -> int:
        """Get file size in bytes."""

    def _date_prefix(self) -> str:
        now = datetime.now(UTC)
        return f"{now.year}/{now.month:02d}/{now.day:02d}"


class LocalStorageBackend(BackupStorageBackend):
    """Store backups on local filesystem."""

    def __init__(self, config: dict[str, Any]):
        # Refused here, not only at save time, so every use of a location whose
        # path is outside the allowed roots (scheduled job, manual run, test,
        # download, restore) fails with the reason instead of writing there.
        self.base_path = Path(confine_local_backup_path(config.get("path", "/data/backups")))

    def _files(self) -> BackupFiles:
        return BackupFiles(self.base_path, MAX_BACKUP_IMPORT_BYTES)

    @complete_before_cancellation
    async def save(
        self,
        backup_id: str,
        data: bytes,
        filename: str,
        *,
        before_publish: Callable[[], Awaitable[None]] | None = None,
    ) -> str:
        """``before_publish`` runs right before the archive becomes visible (see
        ``BackupFiles.save``); a failure before it leaves nothing at the destination."""
        rel = f"{self._date_prefix()}/{backup_id}_{filename}"
        hook = None if before_publish is None else partial(anyio.from_thread.run, before_publish)
        # Keep the owning coroutine alive through worker completion, including
        # direct task cancellation as well as framework cancellation scopes.
        return await anyio.to_thread.run_sync(self._files().save, rel, data, hook)

    @complete_before_cancellation
    async def load(self, path: str) -> bytes:
        return await anyio.to_thread.run_sync(self._files().load, path)

    @complete_before_cancellation
    async def delete(self, path: str) -> bool:
        return await anyio.to_thread.run_sync(self._files().delete, path)

    @complete_before_cancellation
    async def exists(self, path: str) -> bool:
        return await anyio.to_thread.run_sync(self._files().exists, path)

    @complete_before_cancellation
    async def get_size(self, path: str) -> int:
        return await anyio.to_thread.run_sync(self._files().get_size, path)


#: Cloud SDK calls out at once in this process (S3, Google Drive, Dropbox): each
#: holds a worker thread while it waits on the provider, and the default pool serves the
#: rest of the API's thread work.
_CLOUD_SDK_THREADS = anyio.CapacityLimiter(4)


class _BlockingSdk:
    """Runs a cloud SDK's blocking calls off the event loop.

    The S3, Google Drive and Dropbox SDKs do their HTTP (and a download's chunk reads)
    synchronously; called from the backends' async methods they held the event loop,
    and every request of the API worker waited on the storage provider (baseline review
    B39; S3: E922). Each step runs in a worker thread, one at a time per backend: the SDK clients
    are not thread-safe."""

    _sdk_lock: Any = None

    async def _blocking[T](self, work: Callable[[], T]) -> T:
        import asyncio

        if self._sdk_lock is None:
            self._sdk_lock = asyncio.Lock()
        async with self._sdk_lock:
            return await anyio.to_thread.run_sync(work, limiter=_CLOUD_SDK_THREADS)


def _s3_key(bucket: str, path: str) -> str:
    """The key of a stored ``s3://bucket/key``, or ``path`` itself when it is just a key.

    A file of another bucket is refused. S3 acknowledges the deletion of an object it does
    not have, so after the bucket of a location was changed the record of a backup went
    while its file stayed in the old bucket (E925).
    """
    if not path.startswith("s3://"):
        return path
    stored_in, _, key = path.removeprefix("s3://").partition("/")
    if stored_in != bucket or not key:
        raise StorageConfigurationError("Backup URL does not match this storage destination.")
    return key


class S3StorageBackend(_BlockingSdk, BackupStorageBackend):
    """Store backups in S3 / S3-compatible storage.

    The client resolves names and reads files when it is made: async code makes it with
    ``open_storage_backend``, not on the event loop (E922).
    """

    def __init__(self, config: dict[str, Any]):
        from urllib.parse import urlparse, urlunparse

        import boto3
        from botocore.config import Config

        self.bucket = config["bucket"]
        prefix = config.get("path_prefix", "backups")
        self.prefix = "" if prefix == "/" else prefix  # "/" is the top folder
        kwargs: dict[str, Any] = {
            "region_name": config.get("region", "us-east-1"),
            # force path-style so boto3 does not rewrite netloc back
            # to a hostname-based form (virtual-hosted style would re-introduce
            # a second DNS lookup that bypasses our pin).
            # A server that does not answer holds a worker thread no longer than this,
            # twice at most (E922).
            "config": Config(
                s3={"addressing_style": "path"},
                connect_timeout=10,
                read_timeout=60,
                retries={"total_max_attempts": 2, "mode": "standard"},
            ),
        }
        # resolve_and_pin_host once at __init__ time and rebuild
        # endpoint_url from the returned IP literal so boto3 never performs
        # its own DNS lookup against the original hostname.
        # store the original hostname so botocore's
        # urllib3 HTTP session verifies TLS against the HOSTNAME cert (SNI),
        # not against the pinned IP literal in endpoint_url.
        raw_endpoint = config.get("endpoint_url")
        self._sni_hostname: str | None = None
        hostname: str | None = None
        if raw_endpoint:
            _validate_endpoint_url(raw_endpoint)  # scheme + reachability check
            parsed_ep = urlparse(raw_endpoint)
            ep_host = parsed_ep.hostname or ""
            pinned_ip = resolve_and_pin_host(ep_host, allow_private=False)
            # Rebuild netloc with the IP literal (preserving port if present).
            port = parsed_ep.port
            if ":" in pinned_ip:
                # IPv6 literal must be bracketed in URLs.
                netloc_ip = f"[{pinned_ip}]:{port}" if port else f"[{pinned_ip}]"
            else:
                netloc_ip = f"{pinned_ip}:{port}" if port else pinned_ip
            pinned_endpoint = urlunparse(
                (
                    parsed_ep.scheme,
                    netloc_ip,
                    parsed_ep.path,
                    parsed_ep.params,
                    parsed_ep.query,
                    parsed_ep.fragment,
                )
            )
            kwargs["endpoint_url"] = pinned_endpoint
            # record the original hostname for the Host header and SNI correction.
            # SNI only applies to HTTPS (HTTP needs no TLS SNI), and both only when
            # the hostname was not already an IP literal (ep_host == pinned_ip means
            # the operator passed a raw IP → no mismatch to fix).
            if ep_host and ep_host != pinned_ip:
                hostname = ep_host
                if parsed_ep.scheme == "https":
                    self._sni_hostname = ep_host
        # Populate credentials before any client construction path.
        if config.get("access_key"):
            kwargs["aws_access_key_id"] = config["access_key"]
            kwargs["aws_secret_access_key"] = config.get("secret_key", "")
        # A session of its own: boto3's shared one is not made for several threads, and the
        # clients are made in threads (E922).
        self.client = boto3.session.Session().client("s3", **kwargs)
        if self._sni_hostname:
            self._verify_hostname(self._sni_hostname)
        if hostname:
            default = 443 if parsed_ep.scheme == "https" else 80
            header = f"[{hostname}]" if ":" in hostname else hostname
            if port not in (None, default):
                header += f":{port}"

            def name_the_host(request: Any, **_kwargs: Any) -> None:
                # Before signing: the signature covers it. A server that picks the site
                # by name refused the address, over plain HTTP too (E575).
                request.headers["Host"] = header

            self.client.meta.events.register("before-sign.s3", name_the_host)

    def _verify_hostname(self, hostname: str) -> None:
        """Keep the pinned address, and check the certificate for the operator's hostname.

        The endpoint is an IP literal, so botocore checked the certificate against the
        address and every HTTPS upload to a named server failed; the session that was to
        correct it was registered where botocore never looks (E343). The vault download
        does the same (``vault_s3_stream_child``): TLS and the Host header carry the name.
        """
        from botocore.httpsession import URLLib3Session

        class _HostnameSession(URLLib3Session):
            def _get_pool_manager_kwargs(self, **extra: Any) -> dict[str, Any]:
                extra.update(assert_hostname=hostname, server_hostname=hostname)
                return super()._get_pool_manager_kwargs(**extra)

        endpoint, options = self.client._endpoint, self.client.meta.config
        original = endpoint.http_session
        endpoint.http_session = _HostnameSession(
            verify=original._verify,
            proxies=original._proxy_config._proxies,
            proxies_config=options.proxies_config,
            timeout=(options.connect_timeout, options.read_timeout),
            max_pool_connections=options.max_pool_connections,
            client_cert=options.client_cert,
        )
        original.close()

    def _key(self, backup_id: str, filename: str) -> str:
        return f"{self.prefix}/{self._date_prefix()}/{backup_id}_{filename}"

    async def save(self, backup_id: str, data: bytes, filename: str) -> str:
        key = self._key(backup_id, filename)
        await self._blocking(lambda: self.client.put_object(Bucket=self.bucket, Key=key, Body=data))
        return f"s3://{self.bucket}/{key}"

    async def load(self, path: str) -> bytes:
        key = _s3_key(self.bucket, path)

        def _download() -> bytes:
            resp = self.client.get_object(Bucket=self.bucket, Key=key)
            return bytes(resp["Body"].read())

        return await self._blocking(_download)

    def _look_up(self, key: str) -> None:
        """Raise unless S3 says that it has this object: ``StoredFileMissingError`` when it
        says that it does not, ``StoredFileUnseenError`` when it refuses to say."""
        from botocore.exceptions import ClientError

        try:
            self.client.head_object(Bucket=self.bucket, Key=key)
        except ClientError as error:
            code = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            if code == 404:
                raise StoredFileMissingError("S3 does not have this object") from None
            if code == 403:
                raise StoredFileUnseenError("S3 refused to look this object up") from None
            raise

    async def delete(self, path: str, *, unseen: bool = False) -> bool:
        """``unseen`` deletes without a look-up, for a key that may delete but not read. S3
        acknowledges that also for an object it does not have."""
        key = _s3_key(self.bucket, path)

        def _delete() -> None:
            if not unseen:
                self._look_up(key)
            self.client.delete_object(Bucket=self.bucket, Key=key)

        await self._blocking(_delete)
        return True

    async def may_look_up(self) -> bool | None:
        """Whether this key can look up an object that is there: a small one is written, looked
        up and deleted. None when the key may not write or delete either. Its name is a new one
        each time: with a fixed name two of these questions would delete each other's object."""
        from botocore.exceptions import ClientError

        name = ("test_" + uuid4().hex, "look_up_test.txt")
        try:
            # First, while nothing has that name: a key that may write but not delete would
            # leave an object behind at every question.
            await self.delete(f"s3://{self.bucket}/{self._key(*name)}", unseen=True)
            path = await self.save(name[0], b"freesdn", name[1])
        except ClientError as error:
            if error.response.get("ResponseMetadata", {}).get("HTTPStatusCode") == 403:
                return None
            raise
        try:
            if not await self.exists(path):
                raise RuntimeError("S3 does not have an object that it has just taken")
            return True
        except StoredFileUnseenError:
            return False
        finally:
            try:
                await self.delete(path, unseen=True)
            except Exception as exc:
                logger.warning("Test object %s was not removed (%s)", path, type(exc).__name__)

    async def exists(self, path: str) -> bool:
        key = _s3_key(self.bucket, path)

        def _exists() -> bool:
            # A refused look-up, or a server that does not answer, is no "not there" (E1041).
            try:
                self._look_up(key)
            except StoredFileMissingError:
                return False
            return True

        return await self._blocking(_exists)

    async def get_size(self, path: str) -> int:
        key = _s3_key(self.bucket, path)
        resp = await self._blocking(lambda: self.client.head_object(Bucket=self.bucket, Key=key))
        return int(resp["ContentLength"])


class _RemoteFileStorageBackend(BackupStorageBackend):
    """One isolated connection per operation; blocking protocol I/O runs off-loop."""

    scheme: str
    default_port: int

    # A filesystem configuration worker remains owned through cancellation.
    _PREPARATION_ADMISSION = anyio.CapacityLimiter(2)
    _CONFIG_THREADS = anyio.CapacityLimiter(2)
    # Shared by direct SSH/FTPS operations across all backend instances in this
    # process. Callers retain ownership until protocol cleanup has finished.
    _OPERATION_ADMISSION = anyio.CapacityLimiter(2)
    _OPERATION_THREADS = anyio.CapacityLimiter(2)

    def __init__(self, config: dict[str, Any]):
        self.hostname = config["host"]
        pinned_ip = resolve_and_pin_host(self.hostname, allow_private=False)
        self._configure_endpoint(config, pinned_ip)

    @classmethod
    async def create_bounded(cls, config: dict[str, Any]):
        from copy import deepcopy
        from time import monotonic

        from app.services.vault_native_resolution import resolve_storage_host

        await anyio.lowlevel.checkpoint()
        try:
            cls._PREPARATION_ADMISSION.acquire_nowait()
        except anyio.WouldBlock:
            raise StorageConfigurationError(
                "Remote storage preparation is busy; retry later"
            ) from None
        started = monotonic()
        try:
            prepared = deepcopy(config)
            pinned_ip = await resolve_storage_host(prepared["host"], allow_private=False)
            await anyio.lowlevel.checkpoint()
            result = cls.__new__(cls)
            result.hostname = prepared["host"]
            await result._configure_owned(prepared, pinned_ip)
            await anyio.lowlevel.checkpoint()
            if monotonic() - started > 5.0:
                raise StorageConfigurationError(
                    "Remote storage preparation exceeded its acceptance deadline"
                )
            return result
        finally:
            cls._PREPARATION_ADMISSION.release()

    @complete_before_cancellation
    async def _configure_owned(self, config, pinned_ip):
        # SFTP path canonicalization can touch the filesystem. Drain this
        # worker before releasing admission, even when the caller is cancelled.
        # The acceptance deadline does not promise to kill blocked kernel I/O.
        await anyio.to_thread.run_sync(
            self._configure_endpoint, config, pinned_ip, limiter=self._CONFIG_THREADS
        )

    def _configure_endpoint(self, config: dict[str, Any], pinned_ip: str):
        self.host = pinned_ip
        self.port = int(config.get("port", self.default_port))
        if not 1 <= self.port <= 65535:
            raise StorageConfigurationError("Storage port must be between 1 and 65535.")
        self.username = config.get("username", "anonymous")
        self.password = config.get("password")
        self.remote_path = config.get("remote_path", "/backups").rstrip("/") or "/"
        # Validate the root using a synthetic child, without making a connection.
        self._path(self.remote_path.rstrip("/") + "/.validation")
        self.config = config

    def _path(self, path: str, *, this_host_only: bool = False) -> str:
        scheme = None if this_host_only else self.scheme
        return remote_path(
            path, self.remote_path, self.hostname, self.host, self.port, scheme=scheme
        )

    def _new_path(self, backup_id: str, filename: str) -> str:
        for component in (backup_id, filename):
            if not component or "/" in component or "\\" in component or component in {".", ".."}:
                raise StorageConfigurationError(
                    "Backup ID and filename must be single path segments."
                )
        return self._path(
            f"{self.remote_path.rstrip('/')}/{self._date_prefix()}/{backup_id}_{filename}"
        )

    def _url(self, path: str) -> str:
        authority = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{authority}:{self.port}{path}"

    def _stored_url(self, path: str) -> str:
        """What the backup keeps: the host as configured, not the address it has today.

        The address was kept, and with a new one behind the name every older backup was
        refused (E919). The write journal still records the address that was written to.
        """
        authority = f"[{self.hostname}]" if ":" in self.hostname else self.hostname
        url = f"{self.scheme}://{authority}:{self.port}{path}"
        with contextlib.suppress(ValueError):
            if self._path(url, this_host_only=True) == path:
                return url
        return self._url(path)  # a host that was not entered as a plain name

    async def _run_bounded(
        self, operation: str, path: str, data: bytes | None, *, temporary: str | None = None
    ) -> Any:
        # Each public caller is complete_before_cancellation-owned. Admission
        # must remain charged while its thread drains, including late failures.
        try:
            self._OPERATION_ADMISSION.acquire_nowait()
        except anyio.WouldBlock:
            raise StorageConfigurationError(
                "Remote backup operation capacity is busy; retry later"
            ) from None
        try:
            target = self._run if temporary is None else partial(self._run, temporary=temporary)
            authorize = getattr(self, "_probe_authorize", None)
            native_check = getattr(self, "_probe_native_check", None)

            def checked_target(operation, path, data):
                # The worker has acquired its real thread limiter before this
                # check. Never trust an earlier check across that handoff.
                if authorize is not None:
                    anyio.from_thread.run(authorize)
                if native_check is not None:
                    native_check()
                return target(operation, path, data)

            return await anyio.to_thread.run_sync(
                checked_target, operation, path, data, limiter=self._OPERATION_THREADS
            )
        finally:
            self._OPERATION_ADMISSION.release()

    def prepare_save(self, backup_id: str, data: bytes, filename: str) -> RemoteSavePlan:
        path = self._new_path(backup_id, filename)
        if type(data) is not bytes or not 0 < len(data) <= MAX_BACKUP_IMPORT_BYTES:
            raise StorageConfigurationError("Backup exceeds the remote transfer size limit.")
        operation = uuid4()
        temporary = path + ".partial-" + operation.hex
        return RemoteSavePlan(
            operation,
            path,
            temporary,
            self._url(path),
            self._url(temporary),
            hashlib.sha256(data).hexdigest(),
            len(data),
        )

    @complete_before_cancellation
    async def save_prepared(self, plan: RemoteSavePlan, data: bytes) -> str:
        if (
            type(plan) is not RemoteSavePlan
            or type(data) is not bytes
            or not 0 < len(data) <= MAX_BACKUP_IMPORT_BYTES
            or self._path(plan.path) != plan.path
            or plan.location != self._url(plan.path)
            or plan.temporary != plan.path + ".partial-" + plan.operation_id.hex
            or plan.temporary_location != self._url(plan.temporary)
            or plan.payload_size != len(data)
            or plan.payload_sha256 != hashlib.sha256(data).hexdigest()
        ):
            raise StorageConfigurationError("Remote write no longer matches its retained plan")
        await self._run_bounded("save", plan.path, data, temporary=plan.temporary)
        return self._stored_url(plan.path)

    @complete_before_cancellation
    async def save(self, backup_id: str, data: bytes, filename: str) -> str:
        # Standalone storage probes have no catalogue transaction. Application
        # backup creation reserves this exact plan before calling save_prepared.
        return await self.save_prepared(self.prepare_save(backup_id, data, filename), data)

    @complete_before_cancellation
    async def load(self, path: str) -> bytes:
        return await self._run_bounded("load", self._path(path), None)

    @complete_before_cancellation
    async def delete(self, path: str) -> bool:
        return await self._run_bounded("delete", self._path(path), None)

    @complete_before_cancellation
    async def exists(self, path: str) -> bool:
        return await self._run_bounded("exists", self._path(path), None)

    @complete_before_cancellation
    async def get_size(self, path: str) -> int:
        return await self._run_bounded("size", self._path(path), None)

    async def copy_download_into(
        self, path: str, expected: dict | None, snapshot: DownloadSnapshot
    ) -> None:
        from app.services.vault_remote_stream import copy_remote_into

        await copy_remote_into(self, path, expected, snapshot)

    @abstractmethod
    def _run(self, operation: str, path: str, data: bytes | None) -> Any:
        raise NotImplementedError


class SFTPStorageBackend(_RemoteFileStorageBackend):
    """SFTP with an operator-enrolled server fingerprint, checked before authentication."""

    scheme = "sftp"
    default_port = 22

    def _configure_endpoint(self, config: dict[str, Any], pinned_ip: str):
        super()._configure_endpoint(config, pinned_ip)
        raw_key = config.get("private_key_path")
        self.private_key_path = _validate_private_key_path(raw_key) if raw_key else None

    def _run(
        self, operation: str, path: str, data: bytes | None, *, temporary: str | None = None
    ) -> Any:
        mutation_attempted = False
        try:
            with sftp_connection(
                self.host,
                self.port,
                self.username,
                self.password,
                self.private_key_path,
                self.config.get("host_key_sha256"),
            ) as client:
                if operation == "save":
                    current = ""
                    for part in posixpath.dirname(path).strip("/").split("/"):
                        if not part:
                            continue
                        current += "/" + part
                        try:
                            client.stat(current)
                        except FileNotFoundError:
                            client.mkdir(current)
                    temporary = temporary or path + ".partial-" + uuid4().hex
                    mutation_attempted = True
                    try:
                        with client.open(temporary, "wb") as output:
                            output.write(data)
                        client.rename(temporary, path)
                    except BaseException:
                        # The complete or partial object may remain. Preserve
                        # recovery names; never reconnect or replay cleanup here.
                        raise
                    return None
                if operation == "load":
                    with client.open(path, "rb") as source:
                        payload = source.read(MAX_BACKUP_IMPORT_BYTES + 1)
                        if len(payload) > MAX_BACKUP_IMPORT_BYTES:
                            raise StorageConfigurationError("Remote backup exceeds the size limit.")
                        return payload
                try:
                    if operation == "delete":
                        client.remove(path)
                        return True
                    size = client.stat(path).st_size
                    return True if operation == "exists" else size
                except FileNotFoundError:
                    if operation == "delete":
                        raise StoredFileMissingError("The server does not have it") from None
                    if operation == "exists":
                        return False
                    raise
        except Exception as error:
            if operation == "save" and mutation_attempted:
                raise RemotePublicationError(self._url(path), self._url(temporary)) from error
            raise


class FTPStorageBackend(_RemoteFileStorageBackend):
    """Explicit FTPS only, with system CA trust and protected data connections."""

    scheme = "ftps"
    default_port = 21

    def _run(
        self, operation: str, path: str, data: bytes | None, *, temporary: str | None = None
    ) -> Any:
        mutation_attempted = False
        try:
            with ftps_connection(
                self.hostname,
                self.host,
                self.port,
                self.username,
                self.password or "",
                self.config.get("use_tls"),
            ) as client:
                if operation == "save":
                    current = ""
                    for part in posixpath.dirname(path).strip("/").split("/"):
                        if not part:
                            continue
                        current += "/" + part
                        try:
                            client.cwd(current)
                        except ftplib.error_perm:
                            client.mkd(current)
                    temporary = temporary or path + ".partial-" + uuid4().hex
                    mutation_attempted = True
                    try:
                        client.storbinary(f"STOR {temporary}", io.BytesIO(data))
                        client.rename(temporary, path)
                    except BaseException:
                        # The complete or partial object may remain. Preserve
                        # recovery names; never reconnect or replay cleanup here.
                        raise
                    return None
                if operation == "load":
                    buf = io.BytesIO()

                    def receive(chunk: bytes) -> None:
                        if buf.tell() + len(chunk) > MAX_BACKUP_IMPORT_BYTES:
                            raise StorageConfigurationError("Remote backup exceeds the size limit.")
                        buf.write(chunk)

                    client.retrbinary(f"RETR {path}", receive)
                    return buf.getvalue()
                if operation == "delete":
                    try:
                        client.delete(path)
                    except ftplib.error_perm as error:
                        # A 550 is a refused access as well. Many servers add the reason.
                        if "no such file" not in str(error).replace(path, "").lower():
                            raise
                        raise StoredFileMissingError("The server does not have it") from None
                    return True
                client.voidcmd("TYPE I")
                # FTP 550 conflates missing files with permission errors. Never turn
                # it into a false 'missing' or a successful connectivity result.
                size = client.size(path)
                if size is None:
                    raise StorageConfigurationError("FTPS server did not return a file size.")
                return True if operation == "exists" else size
        except Exception as error:
            if operation == "save" and mutation_attempted:
                raise RemotePublicationError(self._url(path), self._url(temporary)) from error
            raise


class GoogleDriveStorageBackend(_BlockingSdk, BackupStorageBackend):
    """Store backups in Google Drive."""

    def __init__(self, config: dict[str, Any]):
        self.folder_id = config.get("folder_id")
        self.credentials_json = config.get("credentials_json")
        self.client_id = config.get("client_id")
        self.client_secret = config.get("client_secret")
        self.access_token = config.get("access_token")
        self.refresh_token = config.get("refresh_token")
        self._service = None

    def _get_service(self) -> Any:
        if self._service:
            return self._service
        from google.oauth2 import service_account
        from googleapiclient.discovery import build

        if self.credentials_json:
            creds = service_account.Credentials.from_service_account_info(
                _google_service_account(self.credentials_json),
                scopes=["https://www.googleapis.com/auth/drive.file"],
            )
        else:
            from google.oauth2.credentials import Credentials

            creds = Credentials(
                token=self.access_token,
                refresh_token=self.refresh_token,
                client_id=self.client_id,
                client_secret=self.client_secret,
                token_uri=GOOGLE_TOKEN_ADDRESS,
            )
        self._service = build("drive", "v3", credentials=creds)
        return self._service

    async def save(self, backup_id: str, data: bytes, filename: str) -> str:
        from googleapiclient.http import MediaInMemoryUpload

        fname = f"{backup_id}_{filename}"
        metadata: dict[str, Any] = {"name": fname, "mimeType": "application/octet-stream"}
        if self.folder_id:
            metadata["parents"] = [self.folder_id]

        def _upload() -> str:
            service = self._get_service()
            media = MediaInMemoryUpload(data, mimetype="application/octet-stream")
            f = service.files().create(body=metadata, media_body=media, fields="id").execute()
            return str(f["id"])

        return f"gdrive://{await self._blocking(_upload)}"

    async def load(self, path: str) -> bytes:
        from googleapiclient.http import MediaIoBaseDownload

        file_id = path.replace("gdrive://", "")

        def _download() -> bytes:
            service = self._get_service()
            request = service.files().get_media(fileId=file_id)
            buf = io.BytesIO()
            downloader = MediaIoBaseDownload(buf, request)
            done = False
            while not done:
                _, done = downloader.next_chunk()
            return buf.getvalue()

        return await self._blocking(_download)

    async def delete(self, path: str) -> bool:
        file_id = path.replace("gdrive://", "")

        def _delete() -> None:
            from googleapiclient.errors import HttpError

            try:
                self._get_service().files().delete(fileId=file_id).execute()
            except HttpError as error:
                if error.status_code != 404:
                    raise
                raise StoredFileMissingError("Google Drive does not have this file") from None

        await self._blocking(_delete)
        return True

    async def exists(self, path: str) -> bool:
        file_id = path.replace("gdrive://", "")

        def _exists() -> bool:
            try:
                self._get_service().files().get(fileId=file_id, fields="id").execute()
                return True
            except Exception:
                return False

        return await self._blocking(_exists)

    async def get_size(self, path: str) -> int:
        file_id = path.replace("gdrive://", "")

        def _size() -> int:
            f = self._get_service().files().get(fileId=file_id, fields="size").execute()
            return int(f.get("size", 0))

        return await self._blocking(_size)


class DropboxStorageBackend(_BlockingSdk, BackupStorageBackend):
    """Store backups in Dropbox."""

    def __init__(self, config: dict[str, Any]):
        import dropbox as dbx

        folder = config.get("folder_path", "/freesdn-backups")
        self.folder_path = "" if folder == "/" else folder  # "/" is the top folder
        access_token = config.get("access_token")
        refresh_token = config.get("refresh_token")
        app_key = config.get("app_key")
        app_secret = config.get("app_secret")

        if refresh_token and app_key:
            self.dbx = dbx.Dropbox(
                oauth2_refresh_token=refresh_token,
                app_key=app_key,
                app_secret=app_secret or "",
            )
        else:
            self.dbx = dbx.Dropbox(access_token)

    async def save(self, backup_id: str, data: bytes, filename: str) -> str:
        import dropbox as dbx

        path = f"{self.folder_path}/{self._date_prefix()}/{backup_id}_{filename}"
        await self._blocking(
            lambda: self.dbx.files_upload(data, path, mode=dbx.files.WriteMode.overwrite)
        )
        return f"dropbox://{path}"

    async def load(self, path: str) -> bytes:
        remote = path.replace("dropbox://", "")

        def _download() -> bytes:
            _, resp = self.dbx.files_download(remote)
            return bytes(resp.content)

        return await self._blocking(_download)

    async def delete(self, path: str) -> bool:
        remote = path.replace("dropbox://", "")

        def _delete() -> None:
            from dropbox.exceptions import ApiError

            try:
                self.dbx.files_delete_v2(remote)
            except ApiError as error:
                why = error.error
                if not (why.is_path_lookup() and why.get_path_lookup().is_not_found()):
                    raise
                raise StoredFileMissingError("Dropbox does not have this file") from None

        await self._blocking(_delete)
        return True

    async def exists(self, path: str) -> bool:
        remote = path.replace("dropbox://", "")

        def _exists() -> bool:
            try:
                self.dbx.files_get_metadata(remote)
                return True
            except Exception:
                return False

        return await self._blocking(_exists)

    async def get_size(self, path: str) -> int:
        remote = path.replace("dropbox://", "")
        meta = await self._blocking(lambda: self.dbx.files_get_metadata(remote))
        return int(getattr(meta, "size", 0))


class WebDAVStorageBackend(BackupStorageBackend):
    """Store backups via WebDAV with an independently owned client per operation."""

    _METADATA_LIMIT = 256 * 1024
    _CHUNK_BYTES = 64 * 1024
    _OPERATION_SECONDS = 60.0

    def __init__(self, config: dict[str, Any]):
        # Preserve the existing synchronous factory while callers migrate to
        # create_bounded(). Its two historical resolution calls remain explicit.
        raw_url, parsed_raw = self._parse_endpoint(config)
        _validate_endpoint_url(raw_url)
        pinned_ip = resolve_and_pin_host(parsed_raw.hostname or "", allow_private=False)
        self._configure_endpoint(config, parsed_raw, pinned_ip)

    @classmethod
    def _parse_endpoint(cls, config: dict[str, Any]):
        from urllib.parse import urlsplit

        raw_url = (config["url"] or "").rstrip("/")
        cls._check_url_text(raw_url)
        parsed_raw = urlsplit(raw_url)
        if parsed_raw.username is not None or parsed_raw.password is not None:
            raise ValueError("WebDAV endpoint credentials must use the credential fields")
        return raw_url, parsed_raw

    @classmethod
    async def create_bounded(cls, config: dict[str, Any]):
        from copy import deepcopy

        from app.services.vault_native_resolution import resolve_storage_host

        # Pin the exact copied configuration; a wait cannot adopt caller changes.
        prepared = deepcopy(config)
        _, parsed_raw = cls._parse_endpoint(prepared)
        if parsed_raw.scheme not in ("http", "https") or not parsed_raw.hostname:
            raise ValueError("WebDAV endpoint must have an http(s) scheme and hostname")
        pinned_ip = await resolve_storage_host(parsed_raw.hostname or "", allow_private=False)
        await anyio.lowlevel.checkpoint()
        result = cls.__new__(cls)
        result._configure_endpoint(prepared, parsed_raw, pinned_ip)
        return result

    def _configure_endpoint(self, config, parsed_raw, pinned_ip):
        from urllib.parse import quote, urlunsplit

        import httpx

        raw_host = parsed_raw.hostname or ""
        # Store original hostname for Host header injection.
        self._orig_hostname = raw_host
        port = parsed_raw.port
        if port == 0:
            raise ValueError("Invalid WebDAV endpoint port")
        self._port = port or (443 if parsed_raw.scheme == "https" else 80)
        self._pinned_ip = pinned_ip
        self._base_path = self._checked_path(parsed_raw.path)
        self.path_prefix = self._checked_path(config.get("path", "/backups"))
        self._storage_root = self._base_path + self.path_prefix
        if ":" in pinned_ip:
            netloc_ip = f"[{pinned_ip}]:{port}" if port else f"[{pinned_ip}]"
        else:
            netloc_ip = f"{pinned_ip}:{port}" if port else pinned_ip
        self._origin = urlunsplit((parsed_raw.scheme, netloc_ip, "", "", ""))
        self.base_url = urlunsplit(
            (
                parsed_raw.scheme,
                netloc_ip,
                quote(self._base_path, safe="/"),
                "",
                "",
            )
        ).rstrip("/")
        self.username = config.get("username", "")
        self.password = config.get("password", "")
        auth = httpx.BasicAuth(self.username, self.password) if self.username else None
        # Inject Host header so HTTP vhost routing works against the original
        # hostname while the TCP connection goes to the pinned IP.
        default_port = 443 if parsed_raw.scheme == "https" else 80
        routing_host = f"[{raw_host}]" if ":" in raw_host else raw_host
        host_header = routing_host if port in (None, default_port) else f"{routing_host}:{port}"
        self._configured_authority = host_header
        # Constructing a backend must not allocate an unowned network client.
        # Operations reuse their own client for related requests and close it
        # before returning; independent concurrent operations share no pool.
        self._client_options = {
            "auth": auth,
            "timeout": 60.0,
            "headers": {"Host": host_header, "Accept-Encoding": "identity"},
            "follow_redirects": False,
        }
        self._closed = False
        # preserve the original hostname for TLS SNI so
        # httpcore verifies the certificate against the hostname (not the
        # pinned IP).  ``sni_hostname`` is passed per-request via extensions
        # (httpx/httpcore API) only when the scheme is HTTPS.
        self._sni_extensions: dict[str, Any] = (
            {"sni_hostname": raw_host} if parsed_raw.scheme == "https" and raw_host else {}
        )

    @staticmethod
    def _check_url_text(value: str) -> None:
        # urllib strips some controls before parsing; refuse them first.
        if not isinstance(value, str) or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("Invalid WebDAV locator")
        if any(c in value for c in ("\\", "?", "#")) or value != value.strip():
            raise ValueError("Ambiguous WebDAV locator")

    @classmethod
    def _checked_path(cls, value: str) -> str:
        """Decode once, reject ambiguous segments, then encode for transport."""
        import re
        from urllib.parse import unquote

        cls._check_url_text(value)
        if value and not value.startswith("/"):
            raise ValueError("WebDAV paths must begin with a slash")
        if re.search(r"%(?![0-9a-fA-F]{2})|%2[fF]|%5[cC]", value):
            raise ValueError("Ambiguous WebDAV path encoding")
        try:
            decoded = unquote(value, errors="strict")
        except UnicodeDecodeError as error:
            raise ValueError("Invalid WebDAV path encoding") from error
        cls._check_url_text(decoded)
        if "//" in decoded or ";" in decoded or re.search(r"%[0-9a-fA-F]{2}", decoded):
            raise ValueError("Ambiguous WebDAV path")
        if any(part in (".", "..") for part in decoded.split("/")):
            raise ValueError("WebDAV path traversal is not allowed")
        return decoded.rstrip("/")

    def _url(self, path: str) -> str:
        from urllib.parse import quote

        return self._origin + quote(self._base_path + self._checked_path(path), safe="/")

    def _object_url(self, locator: str, *, this_host_only: bool = False) -> str:
        """A stored locator identifies an object, never a new destination.

        It may name another host, one the location had before: only its path is used (E919).
        """
        from ipaddress import ip_address
        from urllib.parse import quote, urlsplit

        self._check_url_text(locator)
        parsed = urlsplit(locator)
        if parsed.path.endswith("/"):
            raise ValueError("WebDAV backup locators must identify a file")
        if parsed.scheme:
            if parsed.scheme != "webdav" or not parsed.netloc:
                raise ValueError("Unsupported WebDAV locator")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("WebDAV locators cannot contain credentials")

            def normalized_host(host: str) -> str:
                try:
                    return str(ip_address(host))
                except ValueError:
                    return host.encode("idna").decode("ascii").lower()

            allowed = {normalized_host(self._orig_hostname), normalized_host(self._pinned_ip)}
            if normalized_host(parsed.hostname or "") not in allowed and (
                this_host_only or not may_be_an_earlier_host(parsed.hostname)
            ):
                raise ValueError("WebDAV locator does not match the configured destination")
            default_port = 443 if self._origin.startswith("https:") else 80
            locator_port = parsed.port if parsed.port is not None else default_port
            if locator_port != self._port:
                raise ValueError("WebDAV locator does not match the configured port")
            path = self._checked_path(parsed.path)
        else:
            if parsed.netloc:
                raise ValueError("WebDAV locators cannot replace the configured authority")
            path = self._base_path + self._checked_path(parsed.path)
        if not path.startswith(self._storage_root + "/"):
            raise ValueError("WebDAV locator is outside the configured backup root")
        # Legacy webdav:// records contain no scheme. Preserve the configured
        # scheme and current pin, with the configured Host header and TLS SNI.
        return self._origin + quote(path, safe="/")

    @staticmethod
    async def _close_client(client: Any) -> None:
        import asyncio

        # Cleanup admission cannot have a cancellable checkpoint: the client
        # already exists. Keep the close task owned under repeated cancellation.
        cancelled = None
        with anyio.CancelScope(shield=True):

            async def capture() -> Exception | None:
                try:
                    await client.aclose()
                except Exception as error:
                    return error
                return None

            cleanup = asyncio.create_task(capture())
            while not cleanup.done():
                try:
                    await asyncio.shield(cleanup)
                except asyncio.CancelledError as error:
                    if cleanup.cancelled():
                        raise
                    cancelled = error
            error = cleanup.result()
            if error is not None:
                logger.error("WebDAV client cleanup ended with %s", type(error).__name__)
        if cancelled is not None:
            raise cancelled from None
        # An outer AnyIO cancellation was shielded during close. Recheck only
        # after the physical resources are closed, before delivering any result.
        await anyio.lowlevel.checkpoint_if_cancelled()
        if error is not None:
            raise BackupRecoveryError("WebDAV client cleanup failed") from None

    @contextlib.asynccontextmanager
    async def _session(self):

        if self._closed:
            raise ValueError("WebDAV backend is closed")
        deadline = time.monotonic() + self._OPERATION_SECONDS
        client = build_async_client(**self._client_options)
        try:
            # A slow peer must not extend the operation indefinitely by sending
            # a byte before each per-read timeout. Mandatory close is outside
            # this scope and remains owned when that deadline cancels I/O.
            with anyio.fail_after(max(0.0, deadline - time.monotonic())):
                yield client
        finally:
            await self._close_client(client)
        if time.monotonic() >= deadline:
            raise TimeoutError("WebDAV operation deadline exceeded")

    @classmethod
    async def _iter_bounded(cls, response: Any, limit: int) -> AsyncIterator[bytes]:
        """Bound transport and decoded output before each bounded handoff."""
        import zlib

        encoding = response.headers.get("content-encoding", "identity").strip().lower()
        if encoding not in {"", "identity", "gzip"}:
            raise ValueError("Unsupported WebDAV content encoding")
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS) if encoding == "gzip" else None
        encoded_limit = limit + max(cls._CHUNK_BYTES, limit // 100 + 64)
        encoded_bytes = 0
        decoded_bytes = 0

        def account(data: bytes) -> bytes:
            nonlocal decoded_bytes
            if len(data) > limit - decoded_bytes:
                raise ValueError("WebDAV response exceeds the size limit")
            decoded_bytes += len(data)
            return data

        try:
            async for chunk in response.aiter_raw(chunk_size=cls._CHUNK_BYTES):
                encoded_bytes += len(chunk)
                if encoded_bytes > encoded_limit:
                    raise ValueError("WebDAV encoded response exceeds the size limit")
                if decoder is None:
                    yield account(chunk)
                    continue
                pending = chunk
                while pending:
                    decoded = account(
                        decoder.decompress(
                            pending, min(cls._CHUNK_BYTES, limit - decoded_bytes + 1)
                        )
                    )
                    pending = decoder.unconsumed_tail
                    if decoder.unused_data:
                        raise ValueError("WebDAV gzip response has trailing data")
                    if decoded:
                        yield decoded
            if decoder is not None and not decoder.eof:
                raise ValueError("WebDAV gzip response is incomplete")
        except zlib.error as error:
            raise ValueError("Invalid WebDAV gzip response") from error

    @classmethod
    async def _read_bounded(cls, response: Any, limit: int) -> bytes:
        """Materialize only callers that still explicitly require bounded bytes."""
        result = bytearray()
        async for chunk in cls._iter_bounded(response, limit):
            result.extend(chunk)
        return bytes(result)

    @staticmethod
    @complete_before_cancellation
    async def _append_download_owned(snapshot: DownloadSnapshot, chunk: bytes) -> None:
        await anyio.to_thread.run_sync(snapshot.append, chunk)

    @staticmethod
    @complete_before_cancellation
    async def _seal_download_owned(
        snapshot: DownloadSnapshot, expected: dict[str, Any] | None
    ) -> None:
        await anyio.to_thread.run_sync(snapshot.seal, expected)

    async def copy_download_into(
        self, path: str, expected: dict[str, Any] | None, snapshot: DownloadSnapshot
    ) -> None:
        """Fill an already-owned disk snapshot without materializing the archive."""
        url = self._object_url(path)
        async with self._session() as client:
            async with client.stream("GET", url, extensions=self._sni_extensions) as response:
                self._require_status(response, {200})
                async for chunk in self._iter_bounded(
                    response, min(MAX_BACKUP_IMPORT_BYTES, snapshot.limit)
                ):
                    await self._append_download_owned(snapshot, chunk)
        # The real network client is closed before disk readback verification.
        # The response owner retains the snapshot through every failure path.
        await self._seal_download_owned(snapshot, expected)

    @staticmethod
    def _require_status(response: Any, accepted: set[int]) -> None:
        response.raise_for_status()
        if response.status_code not in accepted:
            raise ValueError("Unexpected WebDAV response status")

    async def _ensure_dirs(self, client: Any, path: str) -> None:
        parts = path.strip("/").split("/")
        current = ""
        for part in parts:
            current += f"/{part}"
            async with client.stream(
                "MKCOL", self._url(current), extensions=self._sni_extensions
            ) as response:
                # WebDAV uses 405 for a collection which already exists. The
                # following PUT still has to independently acknowledge success.
                if response.status_code != 405:
                    self._require_status(response, {201})

    async def save(self, backup_id: str, data: bytes, filename: str) -> str:
        from urllib.parse import quote

        for component in (backup_id, filename):
            if not component or "/" in component or "/" in self._checked_path("/" + component)[1:]:
                raise ValueError("WebDAV backup names must be single path components")
        if len(data) > MAX_BACKUP_IMPORT_BYTES:
            raise ValueError("WebDAV backup exceeds the size limit")
        rel = f"{quote(self.path_prefix, safe='/')}/{self._date_prefix()}/{backup_id}_{filename}"
        url = self._object_url(rel)  # Validate before MKCOL or PUT can occur.
        async with self._session() as client:
            await self._ensure_dirs(client, str(Path(rel).parent))
            async with client.stream(
                "PUT", url, content=data, extensions=self._sni_extensions
            ) as response:
                self._require_status(response, {200, 201, 204})
        # The host as configured, not the address it has today (E919).
        return f"webdav://{self._configured_authority}{url.removeprefix(self._origin)}"

    async def load(self, path: str) -> bytes:
        url = self._object_url(path)
        async with self._session() as client:
            async with client.stream("GET", url, extensions=self._sni_extensions) as response:
                self._require_status(response, {200})
                return await self._read_bounded(response, MAX_BACKUP_IMPORT_BYTES)

    async def delete(self, path: str) -> bool:
        url = self._object_url(path)
        async with self._session() as client:
            async with client.stream("DELETE", url, extensions=self._sni_extensions) as response:
                if response.status_code == 404:
                    raise StoredFileMissingError("The server does not have it")
                self._require_status(response, {200, 204})
                return True

    @staticmethod
    def _metadata_status(element: Any) -> int:
        import re

        if element is None or len(element):
            raise ValueError("WebDAV metadata status must be a scalar value")
        text = element.text if element is not None else None
        match = re.fullmatch(r"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?", (text or "").strip())
        if match is None:
            raise ValueError("Invalid WebDAV metadata status")
        return int(match.group(1))

    def _metadata_href(self, href: str, expected_url: str) -> None:
        from urllib.parse import quote, urlsplit

        self._check_url_text(href)
        parsed = urlsplit(href)
        if parsed.path.endswith("/"):
            raise ValueError("WebDAV metadata must describe the requested file")
        if parsed.scheme:
            if parsed.scheme != urlsplit(self._origin).scheme:
                raise ValueError("WebDAV metadata has a different origin")
            resolved = self._object_url("webdav" + href[len(parsed.scheme) :], this_host_only=True)
        else:
            if parsed.netloc or not parsed.path.startswith("/"):
                raise ValueError("Invalid WebDAV metadata reference")
            resolved = self._origin + quote(self._checked_path(parsed.path), safe="/")
        if resolved != expected_url:
            raise ValueError("WebDAV metadata does not match the requested file")

    async def _file_size(self, path: str) -> int | None:
        from app.core.xml_utils import parse_untrusted_xml

        url = self._object_url(path)
        body = (
            b'<d:propfind xmlns:d="DAV:"><d:prop><d:getcontentlength/>'
            b"<d:resourcetype/></d:prop></d:propfind>"
        )
        async with self._session() as client:
            async with client.stream(
                "PROPFIND",
                url,
                content=body,
                headers={"Depth": "0", "Content-Type": "application/xml; charset=utf-8"},
                extensions=self._sni_extensions,
            ) as response:
                if response.status_code == 404:
                    return None
                self._require_status(response, {207})
                payload = await self._read_bounded(response, self._METADATA_LIMIT)
        root = parse_untrusted_xml(payload, max_bytes=self._METADATA_LIMIT)
        namespace = "{DAV:}"
        entries = root.findall(namespace + "response")
        if root.tag != namespace + "multistatus" or len(entries) != 1:
            raise ValueError("Ambiguous WebDAV metadata response")
        entry = entries[0]
        hrefs = entry.findall(namespace + "href")
        if len(hrefs) != 1 or len(hrefs[0]) or not hrefs[0].text:
            raise ValueError("Invalid WebDAV metadata reference")
        self._metadata_href(hrefs[0].text, url)
        statuses = entry.findall(namespace + "status")
        propstats = entry.findall(namespace + "propstat")
        if statuses:
            if len(statuses) != 1 or propstats or self._metadata_status(statuses[0]) != 404:
                raise ValueError("WebDAV metadata did not confirm the file")
            return None
        sizes = []
        for propstat in propstats:
            statuses = propstat.findall(namespace + "status")
            properties = propstat.findall(namespace + "prop")
            if len(statuses) != 1 or len(properties) != 1:
                raise ValueError("Malformed WebDAV file properties")
            code = self._metadata_status(statuses[0])
            prop = properties[0]
            lengths = prop.findall(namespace + "getcontentlength")
            if prop.find(namespace + "resourcetype/" + namespace + "collection") is not None:
                raise ValueError("WebDAV metadata describes a collection")
            if lengths:
                if code != 200 or len(lengths) != 1 or len(lengths[0]):
                    raise ValueError("WebDAV file size is unavailable or ambiguous")
                text = lengths[0].text or ""
                if not text.isascii() or not text.isdecimal() or len(text) > 19:
                    raise ValueError("Invalid WebDAV file size")
                size = int(text)
                if size > 2**63 - 1:
                    raise ValueError("WebDAV file size exceeds the supported range")
                sizes.append(size)
        if len(sizes) != 1:
            raise ValueError("WebDAV metadata lacks an unambiguous file size")
        return sizes[0]

    async def exists(self, path: str) -> bool:
        return await self._file_size(path) is not None

    async def get_size(self, path: str) -> int:
        size = await self._file_size(path)
        if size is None:
            raise FileNotFoundError("WebDAV backup does not exist")
        return size

    async def close(self) -> None:
        """Disallow new work; in-flight operations retain their own cleanup."""
        self._closed = True

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        await self.close()


# =============================================================================
# Storage Factory
# =============================================================================


class TrueNASStorageBackend(BackupStorageBackend):
    """Store backups on a TrueNAS appliance FreeSDN already manages.

    The gap this closes: FreeSDN could show an operator their NAS in detail --
    pool health, disk SMART, scrub state, snapshot coverage -- and then offer
    them Dropbox and Google Drive as backup destinations. Not the appliance in
    the same rack that it already holds working credentials for.

    **Configured by controller, not by host.** Every other remote backend takes
    a hostname and its own credentials. This one takes a ``controller_id``: the
    appliance is already registered, already authenticated, and already
    org-scoped, so asking the operator to retype its address and API key would
    duplicate a secret for no benefit and create a second thing to rotate.

    It also sidesteps a real conflict. ``_ssrf_validate_storage_cfg`` pins
    ftp/sftp hosts with ``allow_private=False``, because an operator-supplied
    hostname is an SSRF vector. A NAS lives on a private LAN, so that rule
    would refuse every legitimate TrueNAS. Referencing a controller means the
    destination was vetted when it was added, and no new address is accepted
    here at all.

    WS-only, by refusal rather than by silence: a legacy appliance answering on
    REST can still be monitored, but cannot be a backup destination, and the
    operator learns that when they configure it instead of when they restore.
    """

    def __init__(self, config: dict[str, Any]):
        raw_id = config.get("controller_id")
        if not raw_id:
            raise ValueError("TrueNAS backup storage requires a controller_id")
        try:
            self.controller_id = UUID(str(raw_id))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"controller_id is not a UUID: {raw_id!r}") from exc

        self.dataset_path = str(config.get("dataset_path") or "").strip()
        if not self.dataset_path:
            raise ValueError("TrueNAS backup storage requires a dataset_path")

        # Threaded through by _resolve_storage, which has already checked that
        # the StorageLocation belongs to the caller's org. Without it the
        # controller lookup below would accept ANY controller id an operator
        # could put in a config blob -- org A backing up into org B's
        # appliance, using org B's stored credentials. That is the same defect
        # V3 found on storage_location_id itself.
        self._organization_id = config.get("_organization_id")

    async def _adapter(self) -> Any:
        from sqlalchemy import select

        from app.adapters.truenas.constants import LOGIN_WINDOW_WAIT_SEC

        # Not the pool of the web process: each Celery task has an event loop of its own.
        from app.db.session import CelerySessionLocal
        from app.models.core import Controller, Site
        from app.services.adapter_truenas_storage import build_truenas_adapter

        # Controller ownership is on Site, never Controller.organization_id.
        # Require the caller's org before a database lookup or network access.
        try:
            organization_id = UUID(str(self._organization_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError(f"TrueNAS controller {self.controller_id} not found") from None

        async with CelerySessionLocal() as db:
            row = (
                await db.execute(
                    select(Controller, Site.organization_id)
                    .join(Site, Site.id == Controller.site_id)
                    .where(
                        Controller.id == self.controller_id,
                        Controller.deleted_at.is_(None),
                        Controller.is_active.is_(True),
                        Controller.controller_type == "truenas",
                        Site.deleted_at.is_(None),
                        Site.organization_id == organization_id,
                    )
                )
            ).one_or_none()
            if row is None:
                raise ValueError(f"TrueNAS controller {self.controller_id} not found")
            ctrl, site_organization_id = row
            if site_organization_id != organization_id:
                # Keep every refusal indistinguishable from an absent target.
                raise ValueError(f"TrueNAS controller {self.controller_id} not found")
        # The controller's connection fields are loaded by the scoped query.
        # Do not keep a database session open across appliance network I/O.
        # A backup in a worker's task waits for the next minute when TrueNAS takes no more
        # logins in this one; a page is told at once (E1877).
        patience = LOGIN_WINDOW_WAIT_SEC if in_a_workers_task() else 0.0
        return await build_truenas_adapter(ctrl, login_patience=patience)

    #: Delete works again -- via ``pool.dataset.delete``, not a file unlink.
    #: The middleware has no file-delete on any version (verified live on
    #: 26.0.0-BETA.3), so each backup is its own child dataset and pruning a
    #: backup destroys its dataset. Validated end-to-end against a real box.
    SUPPORTS_DELETE = True

    def _child_mount(self, backup_id: str) -> str:
        """``/mnt/<base>/<safe-id>`` -- the auto-mount of this backup's dataset."""
        base = self.dataset_path
        if not base.startswith("/mnt/"):
            base = "/mnt/" + base.strip("/")
        token = "".join(c for c in str(backup_id) if c.isalnum() or c in "-_")
        if not token:
            raise ValueError(f"backup id yields no safe dataset segment: {backup_id!r}")
        return f"{base.rstrip('/')}/{token}"

    def _split_key(self, key: str) -> tuple[str, str]:
        """A storage key is ``<safe-id>/<filename>``. Returns (id, filename)."""
        segment, _, filename = key.partition("/")
        if not segment or not filename:
            raise ValueError(f"malformed TrueNAS storage key: {key!r}")
        return segment, filename

    async def save(
        self,
        backup_id: str,
        data: bytes,
        filename: str,
        *,
        on_dataset: Callable[[str], None] | None = None,
    ) -> str:
        """``on_dataset`` gets the storage key before the upload, once the backup's dataset
        is on the appliance or may be: the dataset of an upload that then failed stayed
        there with nothing that named it (E905)."""
        from app.adapters.exceptions import AdapterConnectionError, AdapterTimeoutError

        # One dataset per backup, so it can be pruned by destroying the dataset.
        token = "".join(c for c in str(backup_id) if c.isalnum() or c in "-_")
        key = f"{token}/{filename}"
        adapter = await self._adapter()
        try:
            try:
                await adapter.ensure_backup_dataset(
                    base_dataset_path=self.dataset_path, backup_id=backup_id
                )
            except (AdapterConnectionError, AdapterTimeoutError):
                # Asked and not answered: the appliance may have made it.
                if on_dataset is not None:
                    on_dataset(key)
                raise
            if on_dataset is not None:
                on_dataset(key)
            await adapter.put_data_file(
                dataset_path=self._child_mount(backup_id), filename=filename, blob=data
            )
        finally:
            with contextlib.suppress(Exception):
                await adapter.disconnect()
        return key

    async def load(self, path: str) -> bytes:
        from app.adapters.truenas.adapter import BackupBaseUnreadableError

        backup_id, filename = self._split_key(path)
        adapter = await self._adapter()
        mount = self._child_mount(backup_id)
        try:
            data: bytes = await adapter.get_data_file(dataset_path=mount, filename=filename)
            # A file that is not there is sent as an empty one, and so is one in a dataset that
            # is locked (25.10.8, E1878).
            if not data and not await adapter.stat_data_file(dataset_path=mount, filename=filename):
                datasets = await adapter.backup_datasets(base_dataset_path=self.dataset_path)
                if datasets.get(backup_id) is False:
                    raise BackupBaseUnreadableError("The dataset of this backup is locked")
                raise StoredFileMissingError("The appliance does not have it")
            return data
        finally:
            with contextlib.suppress(Exception):
                await adapter.disconnect()

    async def delete(self, path: str) -> bool:
        from app.adapters.truenas.client import TrueNASAPIError

        # Destroys the backup's dataset -- the only recursive delete in the
        # storage code. The adapter rebuilds the target name from the validated
        # base plus a single sanitised id token, so it can never escape the
        # operator-nominated backup dataset.
        backup_id, filename = self._split_key(path)
        adapter = await self._adapter()
        try:
            return await adapter.remove_backup_dataset(
                base_dataset_path=self.dataset_path, backup_id=backup_id
            )
        except TrueNASAPIError:
            # Refused. The words or the error name that it has for a missing dataset are in no
            # recording, so a look says whether it is missing. A copy in a plain folder has no
            # dataset that could be deleted, but it can be restored.
            gone = False
            with contextlib.suppress(Exception):
                datasets = await adapter.backup_datasets(base_dataset_path=self.dataset_path)
                gone = backup_id not in datasets and not await adapter.stat_data_file(
                    dataset_path=self._child_mount(backup_id), filename=filename
                )
            if not gone:
                raise
            raise StoredFileMissingError("The appliance does not have it") from None
        finally:
            with contextlib.suppress(Exception):
                await adapter.disconnect()

    async def exists(self, path: str) -> bool:
        backup_id, filename = self._split_key(path)
        adapter = await self._adapter()
        try:
            return (
                await adapter.stat_data_file(
                    dataset_path=self._child_mount(backup_id), filename=filename
                )
            ) is not None
        finally:
            with contextlib.suppress(Exception):
                await adapter.disconnect()

    async def holds(self, paths: list[str]) -> dict[str, bool | None]:
        """Whether this appliance has these files: True for one that it can read now, False
        where it has neither the file nor its dataset, None where it does not say.

        A dataset is not the file: it can be empty, or not mounted. And a file that was copied
        here by hand can be in a plain folder, from which it is read all the same. So the files
        are looked up, those without a dataset first, in ``_STORAGE_ANSWER_SECONDS`` for all.
        When that is too short, a dataset stands for its file if the file of another one was
        found. Raises when the appliance cannot say (``TrueNASAdapter.backup_datasets``).
        """
        adapter: Any = None
        datasets: dict[str, bool] = {}
        seen: dict[str, bool] = {}
        ids = {path: self._split_key(path)[0] for path in paths}
        try:
            async with asyncio.timeout(_STORAGE_ANSWER_SECONDS):
                adapter = await self._adapter()
                datasets = await adapter.backup_datasets(base_dataset_path=self.dataset_path)
                readable = [path for path in paths if datasets.get(ids[path])]
                others = [path for path in paths if ids[path] not in datasets]
                for path in dict.fromkeys([*readable[:1], *others, *readable]):
                    backup_id, filename = self._split_key(path)
                    row = await adapter.stat_data_file(
                        dataset_path=self._child_mount(backup_id), filename=filename
                    )
                    seen[path] = row is not None
        except TimeoutError:
            if not datasets:
                raise
        finally:
            # A dead connection takes long to close, and the location is locked meanwhile.
            if adapter is not None:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(adapter.disconnect(), 1)
        found = any(there and ids[path] in datasets for path, there in seen.items())
        said: dict[str, bool | None] = {}
        for path in paths:
            if path in seen:
                said[path] = seen[path] or (None if ids[path] in datasets else False)
            else:
                said[path] = (found and datasets.get(ids[path])) or None
        return said

    async def get_size(self, path: str) -> int:
        backup_id, filename = self._split_key(path)
        adapter = await self._adapter()
        try:
            row = await adapter.stat_data_file(
                dataset_path=self._child_mount(backup_id), filename=filename
            )
        finally:
            with contextlib.suppress(Exception):
                await adapter.disconnect()
        if not row:
            return 0
        return int(row.get("size") or 0)


def get_storage_backend(storage_type: str, config: dict[str, Any]) -> BackupStorageBackend:
    """Factory to create a storage backend instance."""
    backends = {
        "local": LocalStorageBackend,
        "nfs": LocalStorageBackend,  # NFS mounts appear as local paths
        "s3": S3StorageBackend,
        "sftp": SFTPStorageBackend,
        "ftp": FTPStorageBackend,
        "google_drive": GoogleDriveStorageBackend,
        "dropbox": DropboxStorageBackend,
        "webdav": WebDAVStorageBackend,
        "truenas": TrueNASStorageBackend,
    }
    cls = backends.get(storage_type)
    if not cls:
        raise ValueError(f"Unsupported storage type: {storage_type}")
    return cls(config)  # type: ignore[abstract]


async def open_storage_backend(storage_type: str, config: dict[str, Any]) -> BackupStorageBackend:
    """``get_storage_backend`` for async code: the S3 client is made in a thread (E922)."""
    if storage_type != "s3":
        return get_storage_backend(storage_type, config)
    return await anyio.to_thread.run_sync(
        get_storage_backend, storage_type, config, limiter=_CLOUD_SDK_THREADS
    )


def _stored_object(kind: str, config: dict[str, Any], path: str) -> tuple[str, ...] | None:
    """Which file a location with this configuration opens for a stored path (E925).

    None when it refuses the path. The address of the server is left out: the same server at
    a new address still has the files (E919). Nothing is contacted.
    """
    from urllib.parse import urlsplit

    try:
        if kind == "s3":
            bucket = str(config.get("bucket"))
            return kind, bucket, _s3_key(bucket, path)
        if kind in ("sftp", "ftp"):
            backend = SFTPStorageBackend if kind == "sftp" else FTPStorageBackend
            host = urlsplit(path).hostname or str(config.get("host"))
            root = config.get("remote_path", "/backups").rstrip("/") or "/"
            port = int(config.get("port", backend.default_port))
            return kind, remote_path(path, root, host, host, port, scheme=backend.scheme)
        if kind == "webdav":
            webdav = WebDAVStorageBackend.__new__(WebDAVStorageBackend)
            _, endpoint = webdav._parse_endpoint(config)
            webdav._configure_endpoint(config, endpoint, endpoint.hostname or "")
            return kind, urlsplit(webdav._object_url(path)).path
        if kind == "truenas":
            dataset = str(config.get("dataset_path") or "").strip().removeprefix("/mnt/")
            return kind, str(config.get("controller_id")).lower(), dataset.strip("/"), path
    except (AttributeError, KeyError, TypeError, ValueError):
        return None
    return kind, path


def _login_address(kind: str, config: dict[str, Any]) -> tuple[Any, ...]:
    """The scheme, host and port to which a location sends its stored login (E924)."""
    from urllib.parse import urlsplit

    from app.core.device_slot import normalize_host

    try:
        if kind in ("sftp", "ftp"):
            backend = SFTPStorageBackend if kind == "sftp" else FTPStorageBackend
            port = int(config.get("port") or backend.default_port)
            return kind, normalize_host(config.get("host")), port
        if kind in ("webdav", "s3"):
            url = urlsplit(str(config.get("url" if kind == "webdav" else "endpoint_url") or ""))
            port = url.port or (80 if url.scheme == "http" else 443)
            return kind, url.scheme, normalize_host(url.hostname), port
    except ValueError:
        return kind, None
    return (kind,)


# =============================================================================
# Supported Storage Types Definition
# =============================================================================

SUPPORTED_STORAGE_TYPES = [
    {
        "id": "local",
        "name": "Local Storage",
        "description": "Store backups on the server's local filesystem",
        "icon": "HardDrive",
        "fields": [
            {
                "name": "path",
                "type": "text",
                "label": "Storage Path",
                "required": False,
                "default": "/data/backups",
                "placeholder": "/data/backups",
            },
        ],
    },
    {
        "id": "s3",
        "name": "Amazon S3 / S3-Compatible",
        "description": "Store backups in S3 or S3-compatible storage (MinIO, etc.)",
        "icon": "Cloud",
        "fields": [
            {
                "name": "bucket",
                "type": "text",
                "label": "Bucket Name",
                "required": True,
                "placeholder": "my-backups",
            },
            {
                "name": "region",
                "type": "text",
                "label": "Region",
                "required": False,
                "default": "us-east-1",
                "placeholder": "us-east-1",
            },
            {
                "name": "endpoint_url",
                "type": "text",
                "label": "Endpoint URL (for S3-compatible)",
                "required": False,
                "placeholder": "https://s3.example.com",
            },
            {
                "name": "access_key",
                "type": "text",
                "label": "Access Key",
                "required": True,
                "placeholder": "AKIA...",
            },
            {
                "name": "secret_key",
                "type": "password",
                "label": "Secret Key",
                "required": True,
                "placeholder": "",
            },
            {
                "name": "path_prefix",
                "type": "text",
                "label": "Path Prefix",
                "required": False,
                "default": "backups",
                "placeholder": "backups",
            },
        ],
    },
    {
        "id": "sftp",
        "name": "SFTP",
        "description": "Store backups on a remote server via SFTP",
        "icon": "Server",
        "fields": [
            {
                "name": "host_key_sha256",
                "type": "text",
                "label": "Trusted server fingerprint (obtain from server administrator)",
                "required": True,
                "placeholder": "SHA256:...",
            },
            {
                "name": "host",
                "type": "text",
                "label": "Host",
                "required": True,
                "placeholder": "sftp.example.com",
            },
            {
                "name": "port",
                "type": "number",
                "label": "Port",
                "required": False,
                "default": "22",
                "placeholder": "22",
            },
            {
                "name": "username",
                "type": "text",
                "label": "Username",
                "required": True,
                "placeholder": "backup-user",
            },
            {
                "name": "password",
                "type": "password",
                "label": "Password",
                "required": False,
                "placeholder": "",
            },
            {
                "name": "private_key_path",
                "type": "text",
                "label": "Private Key Path",
                "required": False,
                "placeholder": "/path/to/key",
            },
            {
                "name": "remote_path",
                "type": "text",
                "label": "Remote Path",
                "required": False,
                "default": "/backups",
                "placeholder": "/backups",
            },
        ],
    },
    {
        "id": "ftp",
        "name": "FTPS (TLS required)",
        "description": "Authenticated TLS for control and data; plaintext FTP is disabled",
        "icon": "FolderSync",
        "fields": [
            {
                "name": "host",
                "type": "text",
                "label": "Host",
                "required": True,
                "placeholder": "ftp.example.com",
            },
            {
                "name": "port",
                "type": "number",
                "label": "Port",
                "required": False,
                "default": "21",
                "placeholder": "21",
            },
            {
                "name": "username",
                "type": "text",
                "label": "Username",
                "required": True,
                "placeholder": "backup-user",
            },
            {
                "name": "password",
                "type": "password",
                "label": "Password",
                "required": True,
                "placeholder": "",
            },
            {
                "name": "remote_path",
                "type": "text",
                "label": "Remote Path",
                "required": False,
                "default": "/backups",
                "placeholder": "/backups",
            },
            {
                "name": "use_tls",
                "type": "boolean",
                "label": "TLS required (trusted server certificate)",
                "required": True,
                "default": "true",
            },
        ],
    },
    {
        "id": "google_drive",
        "name": "Google Drive",
        "description": "Store backups in Google Drive",
        "icon": "CloudCog",
        "fields": [
            {
                "name": "credentials_json",
                "type": "textarea",
                "label": "Service Account JSON",
                "required": False,
                "placeholder": "Paste the downloaded service account key JSON here",
            },
            {
                "name": "folder_id",
                "type": "text",
                "label": "Folder ID",
                "required": False,
                "placeholder": "1abc...xyz",
            },
            {
                "name": "client_id",
                "type": "text",
                "label": "OAuth Client ID",
                "required": False,
                "placeholder": "",
            },
            {
                "name": "client_secret",
                "type": "password",
                "label": "OAuth Client Secret",
                "required": False,
                "placeholder": "",
            },
            {
                "name": "refresh_token",
                "type": "password",
                "label": "OAuth Refresh Token",
                "required": False,
                "placeholder": "",
            },
        ],
    },
    {
        "id": "dropbox",
        "name": "Dropbox",
        "description": "Store backups in Dropbox",
        "icon": "Box",
        "fields": [
            {
                "name": "access_token",
                "type": "password",
                "label": "Access Token",
                "required": False,
                "placeholder": "",
            },
            {
                "name": "refresh_token",
                "type": "password",
                "label": "Refresh Token",
                "required": False,
                "placeholder": "",
            },
            {
                "name": "app_key",
                "type": "text",
                "label": "App Key",
                "required": False,
                "placeholder": "",
            },
            {
                "name": "app_secret",
                "type": "password",
                "label": "App Secret",
                "required": False,
                "placeholder": "",
            },
            {
                "name": "folder_path",
                "type": "text",
                "label": "Folder Path",
                "required": False,
                "default": "/freesdn-backups",
                "placeholder": "/freesdn-backups",
            },
        ],
    },
    {
        "id": "truenas",
        "name": "TrueNAS (managed appliance)",
        "description": (
            "Store backups on a TrueNAS appliance FreeSDN already manages. Uses the "
            "controller's existing credentials -- nothing to retype, nothing extra to "
            "rotate. Requires SCALE 25.04+ (the WS JSON-RPC API). Each backup is "
            "stored as its own child dataset under the path you choose, so "
            "retention prunes it by destroying that dataset -- clean, and you get "
            "per-backup ZFS visibility as a side effect."
        ),
        "icon": "Server",
        "fields": [
            {
                "name": "controller_id",
                "type": "controller",
                "controller_type": "truenas",
                "label": "TrueNAS Appliance",
                "required": True,
                "placeholder": "Select a managed TrueNAS",
            },
            {
                "name": "dataset_path",
                "type": "text",
                "label": "Dataset Path",
                "required": True,
                "default": "/mnt/tank/freesdn-backups",
                "placeholder": "/mnt/tank/freesdn-backups",
            },
        ],
    },
    {
        "id": "webdav",
        "name": "WebDAV",
        "description": "Store backups via WebDAV (Nextcloud, ownCloud, etc.)",
        "icon": "Globe",
        "fields": [
            {
                "name": "url",
                "type": "text",
                "label": "WebDAV URL",
                "required": True,
                "placeholder": "https://nextcloud.example.com/remote.php/dav/files/user/",
            },
            {
                "name": "username",
                "type": "text",
                "label": "Username",
                "required": True,
                "placeholder": "admin",
            },
            {
                "name": "password",
                "type": "password",
                "label": "Password",
                "required": True,
                "placeholder": "",
            },
            {
                "name": "path",
                "type": "text",
                "label": "Path",
                "required": False,
                "default": "/backups",
                "placeholder": "/backups",
            },
        ],
    },
]


# =============================================================================
# Backup Service
# =============================================================================


class BackupService:
    """Main backup service — data collection, backup/restore, storage, stats."""

    # Enterprise chapter (Phase 2b): once the first BackupService is
    # instantiated, ensure the global contributor registry knows about
    # the CoreBackupContributor + has walked the module registry for
    # any module-provided contributors. ``_contributors_initialized`` is
    # a class-level guard so the initialization is idempotent (every
    # subsequent BackupService instance reuses the populated registry).
    _contributors_initialized: bool = False

    def __init__(self, db: AsyncSession):
        self.db = db
        self.encryption = BackupEncryption()
        # NOTE H2/H3/H4: org_id is set by callers that need to scope data
        # collection / restoration. Without it, collect_backup_data refuses
        # to run (fail-closed) because it would otherwise leak every org.
        self.org_id: UUID | None = None
        # Contributors dropped by the last _assemble_backup_archive because
        # their collect() raised — surfaced on Backup.error_message so an
        # incomplete archive is not presented to the operator as a clean one.
        self._collect_omissions: list[str] = []
        # What the operator must know about an archive that is complete (a login it could
        # not open, E614); shown at the same place.
        self.collect_warnings: list[str] = []
        # How many records of each kind lack a secret in the last archive, because it is
        # stored under a key this instance does not have (E614).
        self.secrets_left_out: dict[str, int] = {}
        # What the row of the last full backup says, with the names of those records, for
        # the super administrator who made it; None when it lacks nothing.
        self.notes_by_name: str | None = None
        # The expired backups that the running cleanup may delete, and what it found out
        # about the S3 keys, by storage location (``_key_reads``).
        self._expired: set[UUID] = set()
        self._read_until = 0.0
        self._reading_keys: dict[UUID | None, bool | None] = {}
        from app.services.backup_contributors.vault_settings import VaultSecrets

        # What the last ``collect_backup_data`` opened, and what it could not.
        self.vault_secrets = VaultSecrets()
        # Ensure the contributor registry is populated. Idempotent —
        # subsequent instances re-enter ``_ensure_contributors_registered``
        # but it short-circuits on the class-level guard. This pattern
        # avoids forcing every test fixture + lifespan hook to remember
        # to bootstrap the registry separately.
        type(self)._ensure_contributors_registered()

    @classmethod
    def _ensure_contributors_registered(cls) -> None:
        """Register the CoreBackupContributor + run module-driven
        discovery if not already done. Idempotent.

        The CORE contributor is registered explicitly (not via the
        module discovery hook) because the "core" data set crosses
        module boundaries — sites + users + organizations are owned
        by ``core``, controllers + devices are owned by ``network``,
        automation rules are owned by the automation module. No
        single module owns it, so it cannot be exposed via
        ``BaseModule.get_backup_contributor()``.
        """
        if cls._contributors_initialized:
            return
        from app.services.backup_contributors import (
            CoreBackupContributor,
            get_registry,
        )

        registry = get_registry()
        if "core" not in registry:
            registry.register(CoreBackupContributor())
        # Module-provided contributors (VoIP, Cameras, Firewall — landing
        # in Phases 3-5) get picked up automatically once their modules
        # are loaded. discover_from_modules is idempotent so calling it
        # here every first-instance is safe.
        registry.discover_from_modules()
        cls._contributors_initialized = True

    async def _secrets_of_the_organization(
        self, organization_id: UUID
    ) -> tuple[set[str], dict[str, list[str]]]:
        """The kinds of record of which a secret opens, and the records whose secret does
        not, in the whole organization.

        A backup of one site can hold too little to tell a wrong key from one lost login.
        """
        from app.services.backup_contributors import get_registry

        opened: set[str] = set()
        left_out: dict[str, list[str]] = {}
        for contrib in get_registry().topological_order():
            # An account the backup refuses must not hide the logins of the devices.
            for users in (True, False):
                try:
                    async with self.db.begin_nested():
                        payload = await contrib.collect(
                            self.db,
                            organization_id,
                            {
                                "include_secrets": True,
                                "include_users": users,
                                "include_devices": False,
                                "include_automation": False,
                            },
                        )
                except Exception as exc:
                    logger.warning(
                        "Contributor %s could not be asked for its secrets (%s)",
                        contrib.contributor_id,
                        type(exc).__name__,
                    )
                    continue
                opened.update(payload.metadata.get("secrets_opened") or ())
                left_out.update(payload.metadata.get("secrets_left_out") or {})
                break
        return opened, left_out

    async def _size_of_the_records(self, organization_id: UUID, options: dict[str, Any]) -> int:
        """Bytes of the records that a backup reads, as the database writes them. Asked
        before they are read: by then they would be in memory. A table that names neither
        the organization nor the site counts as a whole; one of the organization alone does
        not count for the backup of a site, which holds little of it."""
        # From the database: a module imports its models only when it needs them.
        columns: dict[str, set[str]] = {name: set() for name in ARCHIVED_TABLES}
        for schema, name, column in await self.db.execute(
            text("SELECT table_schema, table_name, column_name FROM information_schema.columns")
        ):
            if f"{schema}.{name}" in columns:
                columns[f"{schema}.{name}"].add(column)
        site_id, chosen = options.get("site_id"), options.get("device_ids")
        if not options.get("include_devices", True):
            del columns["devices.devices"]
        total = 0
        for name, has in columns.items():
            if not has or (site_id and "organization_id" in has and "site_id" not in has):
                continue
            of_this = {"organization_id": organization_id, "site_id": site_id}
            only = {key: value for key, value in of_this.items() if value and key in has}
            where = [f"{key} = :{key}" for key in only]
            if "deleted_at" in has:
                where.append("deleted_at IS NULL")
            if chosen and name == "devices.devices":
                only["chosen"] = [str(device) for device in chosen]
                where.append("id::text = ANY(:chosen)")
            size = f"sum(octet_length(r::text) + {_MORE_FOR_A_ROW})"
            rows = f"{name} r WHERE {' AND '.join(where) or 'true'}"  # names of ours, no input
            query = text(f"SELECT {size} FROM {rows}").bindparams(**only)  # noqa: S608
            total += await self.db.scalar(query) or 0
        return total

    async def _assemble_backup_archive(
        self,
        *,
        backup_id: UUID,
        organization_id: UUID,
        options: dict[str, Any],
    ) -> Any:
        """Run every registered contributor's ``collect()`` in dependency
        order and assemble the result into a v2.0 ``BackupArchive``.

        Per-contributor independence: if any contributor's ``collect()``
        raises, the contributor is omitted from the manifest with a
        warning logged, and the rest continue. The alternative —
        aborting the entire backup on one module's failure — would
        force operators to disable broken modules just to take a
        backup of the others, which we deliberately avoid.

        Args:
          backup_id: The new Backup.id (already assigned via flush).
          organization_id: Tenant scope.
          options: Operator-supplied flags from the new-backup dialog
            (site_id, device_ids, include_* booleans). Passed through
            to each contributor's ``collect()`` — contributors that
            don't understand a key ignore it.
        """
        from app.core.config import settings
        from app.modules.loader import ensure_worker_modules_loaded
        from app.services.backup_contributors import (
            BackupArchive,
            BackupManifest,
            ContributorEntry,
            get_registry,
        )
        from app.services.backup_contributors.completeness import absent_contributors
        from app.services.backup_contributors.vault_settings import (
            key_is_shown_right,
            left_out_of_backup,
            nothing_opened,
            under_another_key,
        )

        # A Celery worker child starts without the modules; load them, and find
        # their contributors even if this class looked before they were there.
        registry = get_registry()
        if await ensure_worker_modules_loaded():
            registry.discover_from_modules()
        manifest_entries: list[ContributorEntry] = []
        contributor_data: dict[str, dict[str, Any]] = {}
        # Contributors whose collect() blew up. Read by create_backup, which
        # stamps them onto Backup.error_message: omitting a module from the
        # archive while marking the row COMPLETED and logging the reason to a
        # file nobody reads is how a broken module produces a backup that
        # reports success and quietly has no VoIP/camera/firewall data in it.
        self._collect_omissions = []
        self.collect_warnings = []
        self.secrets_left_out = {}
        self.notes_by_name = None
        secrets_opened: set[str] = set()
        secrets_left_out: dict[str, list[str]] = {}

        for contrib in registry.topological_order():
            try:
                # Its own savepoint: one statement error aborted the shared transaction,
                # and every contributor after it failed too ("current transaction is
                # aborted"), so their data was lost with it (gate 01 follow-up).
                async with self.db.begin_nested():
                    payload = await contrib.collect(
                        self.db,
                        organization_id,
                        options,
                    )
            except Exception as exc:
                logger.warning(
                    "Contributor %s collection failed (%s)",
                    contrib.contributor_id,
                    type(exc).__name__,
                )
                self._collect_omissions.append(f"{contrib.contributor_id} ({type(exc).__name__})")
                if options.get("include_secrets"):
                    from app.services.backup_contributors.account_security_codec import (
                        ActiveAccountWithoutPassword,
                    )

                    if isinstance(exc, ActiveAccountWithoutPassword):
                        raise BackupRecoveryError(
                            "Full vault collection failed; no archive was stored. An active "
                            "account has no password, so nobody can sign in to it. A "
                            "configuration restore or an import created it, and it was "
                            "activated since. On the Users page it is an active account that "
                            "never signed in. Deactivate or delete it, then retry the backup.",
                            reply=f"Full vault collection failed; no archive was stored. {exc}",
                        ) from None
                    # A disaster-recovery vault must not seal a silently partial
                    # account/module set. Refuse before writing any archive, with
                    # a fixed diagnostic rather than a contributor exception.
                    raise BackupRecoveryError(
                        "Full vault collection failed; no archive was stored. "
                        "Repair the failing collector and retry the backup."
                    ) from None
                continue

            contributor_data[contrib.contributor_id] = payload.data
            secrets_opened.update(payload.metadata.pop("secrets_opened", ()))
            secrets_left_out.update(payload.metadata.get("secrets_left_out") or {})
            self.collect_warnings.extend(payload.metadata.get("warnings") or [])
            manifest_entries.append(
                ContributorEntry(
                    id=contrib.contributor_id,
                    schema_version=payload.schema_version,
                    counts=payload.counts,
                    metadata=payload.metadata,
                ),
            )

        if options.get("include_secrets") and "core" not in contributor_data:
            raise BackupRecoveryError(
                "Full vault collection requires the core collector; no archive was stored. "
                "Restore the core collector and retry the backup."
            )
        if secrets_left_out and not key_is_shown_right(secrets_opened):
            # Not one lost login but the wrong key, as the start-up check decides too. An
            # archive of blanks would pass for a full backup, and is worse than none.
            found = secrets_opened, secrets_left_out
            if options.get("site_id") or not options.get("include_users", True):
                found = await self._secrets_of_the_organization(organization_id)
            if unopened := under_another_key(*found):
                refusal = nothing_opened(unopened, only_the_salt=bool(found[0]))
                raise BackupRecoveryError(refusal, reply=refusal)
        self.secrets_left_out = {kind: len(names) for kind, names in secrets_left_out.items()}
        if secrets_left_out:
            by_name = left_out_of_backup(secrets_left_out, by_name=True)
            self.notes_by_name = "\n".join([*self.collect_warnings, *by_name])
        self.collect_warnings.extend(left_out_of_backup(secrets_left_out))
        # An expected contributor that never ran (its module did not import or load,
        # or its hook raised) leaves the archive just as partial as one that failed.
        tried = {entry.split(" (", 1)[0] for entry in self._collect_omissions}
        for contributor_id in absent_contributors(tried | set(contributor_data)):
            logger.warning(
                "Contributor %s is not registered; the archive is partial", contributor_id
            )
            self._collect_omissions.append(f"{contributor_id} (NotLoaded)")
            if options.get("include_secrets"):
                raise BackupRecoveryError(
                    "Full vault collection failed; no archive was stored. "
                    "A module did not load; retry the backup."
                )

        manifest = BackupManifest(
            backup_id=str(backup_id),
            created_at=datetime.now(UTC),
            organization_id=str(organization_id),
            source_version=getattr(settings, "APP_VERSION", None),
            # ``source_instance_id`` is forensic provenance — useful
            # for distinguishing "did this backup come from prod or
            # staging?" Not enforced here; emitted as None until a
            # future commit wires a stable instance id (uuid stored
            # in the platform's settings table on first boot).
            source_instance_id=None,
            contributors=manifest_entries,
            omitted_contributors=[entry.split(" (", 1)[0] for entry in self._collect_omissions],
        )

        return BackupArchive(
            manifest=manifest,
            contributors=contributor_data,
        )

    async def _dispatch_restore_via_contributors(
        self,
        archive: Any,
        *,
        organization_id: UUID,
        dry_run: bool,
        restore_options: dict[str, Any],
        selected_contributors: list[str] | None = None,
        omitted_contributors: list[str] | None = None,
    ) -> dict[str, Any]:
        """Walk the registry in topological order and dispatch each
        contributor's payload to its ``restore()``.

        Per-module independence: each contributor's restore runs in its
        OWN SAVEPOINT (``begin_nested``). If one contributor fails, its
        savepoint rolls back, the failure is recorded in the per-module
        report, and the next contributor proceeds — the operator's
        choice during scope review (matches UniFi / Cisco DNA's
        behavior).

        Schema compatibility: each manifest entry's schema_version is
        checked against the live contributor's via ``is_compatible``.
        Cross-major mismatches skip that contributor with
        ``status="schema_mismatch"`` unless the contributor implements
        ``MigratingContributor.migrate_from`` (which can convert the
        old payload to the current schema).

        Returns:
          ``{"contributors": [<per-contributor RestoreResult-as-dict>, ...],
             "summary": {"total_created": N, "total_updated": N,
                         "total_skipped": N, "total_errors": N}}``

          Designed to populate RestoreJob.dry_run_report (dry runs) or
          RestoreJob.restore_log (real runs) — the existing operator-
          visible report shape is preserved.
        """
        from app.modules.loader import ensure_worker_modules_loaded
        from app.services.backup_contributors import (
            ContributorPayload,
            MigratingContributor,
            RestoreResult,
            describe_mismatch,
            get_registry,
            is_compatible,
        )

        # In a Celery worker child, load the modules so their data is restored,
        # not reported as "not installed".
        registry = get_registry()
        if await ensure_worker_modules_loaded():
            registry.discover_from_modules()
        results: list[RestoreResult] = []

        # Selective restore (enterprise backup v2): None = restore every
        # contributor in the archive; a list = restore only those ids.
        # Normalized to a set for O(1) membership; None short-circuits.
        selected = set(selected_contributors) if selected_contributors else None

        # Build a quick lookup of manifest entries by contributor id.
        manifest_by_id = {entry.id: entry for entry in archive.manifest.contributors}
        # Contributors whose collection failed when the backup ran: the manifest
        # names them, and so does the catalogue row of an archive written before
        # the manifest did.
        omitted = set(getattr(archive.manifest, "omitted_contributors", None) or [])
        omitted.update(omitted_contributors or [])

        for contrib in registry.topological_order():
            cid = contrib.contributor_id

            # Operator deselected this contributor — record + skip. Still
            # appears in the report so the UI shows it was intentionally
            # left out (distinct from "missing" = not in the archive).
            if selected is not None and cid not in selected:
                results.append(RestoreResult(contributor_id=cid, status="skipped"))
                continue

            entry = manifest_by_id.get(cid)

            if entry is None and cid in omitted:
                # Absent because its collection FAILED: the archive cannot restore
                # this module, and a preview that passed would say it could.
                results.append(
                    RestoreResult(
                        contributor_id=cid,
                        status="missing",
                        errors=[_omitted_module_error(cid)],
                    )
                )
                continue

            if entry is None:
                # The backup does NOT include data for this contributor.
                # That's expected for backups taken before a module was
                # installed, or for backups where the operator
                # explicitly excluded the contributor at collect time.
                # Not an error — just a per-contributor "missing".
                results.append(RestoreResult(contributor_id=cid, status="missing"))
                continue

            # Schema compatibility check. If incompatible major and the
            # contributor supports migration, try it; otherwise refuse.
            payload_data = archive.contributors.get(cid, {})
            payload = ContributorPayload(
                schema_version=entry.schema_version,
                counts=entry.counts,
                data=payload_data,
                metadata=entry.metadata,
            )
            if not is_compatible(entry.schema_version, contrib.schema_version):
                migrated: ContributorPayload | None = None
                if isinstance(contrib, MigratingContributor):
                    try:
                        migrated = contrib.migrate_from(
                            entry.schema_version,
                            payload,
                        )
                    except Exception as exc:
                        logger.warning(
                            "Contributor %s migration failed (%s)",
                            cid,
                            type(exc).__name__,
                        )
                if migrated is None:
                    results.append(
                        RestoreResult(
                            contributor_id=cid,
                            status="schema_mismatch",
                            errors=[
                                describe_mismatch(
                                    entry.schema_version,
                                    contrib.schema_version,
                                )
                            ],
                        )
                    )
                    continue
                payload = migrated

            # Per-module savepoint. If the contributor raises mid-restore
            # or returns status=error, its writes roll back independently
            # of the others. The caller's outer transaction continues to
            # hold the RestoreJob row updates.
            try:
                if dry_run:
                    result = await contrib.restore(
                        self.db,
                        organization_id,
                        payload,
                        dry_run=True,
                        options=restore_options,
                    )
                else:
                    async with self.db.begin_nested() as transaction:
                        result = await contrib.restore(
                            self.db,
                            organization_id,
                            payload,
                            dry_run=False,
                            options=restore_options,
                        )
                        if result.status == "error":
                            # Contributors may report a caught Python failure
                            # without raising through this context manager.
                            # Explicitly undo their pending/flushed writes.
                            await transaction.rollback()
                            skipped = dict(result.skipped)
                            for counts in (result.created, result.updated):
                                for resource, count in counts.items():
                                    skipped[resource] = skipped.get(resource, 0) + count
                            result.created = {}
                            result.updated = {}
                            result.skipped = skipped
            except Exception as exc:
                logger.warning(
                    "Contributor %s restore failed (%s); rolling back savepoint",
                    cid,
                    type(exc).__name__,
                )
                result = RestoreResult(
                    contributor_id=cid,
                    status="error",
                    errors=["Contributor restore failed; review module availability and retry."],
                )

            results.append(result)

        # Archive sections this instance has NO contributor for.
        #
        # The loop above walks the LIVE registry and looks each id up in the
        # manifest, so it can only ever see the "registry has it, archive
        # doesn't" direction (status="missing"). The reverse was invisible: an
        # archive section whose module isn't loaded here was never visited,
        # never counted and never named. That is reachable in normal
        # operation — ModuleLoader.load_all_modules deliberately logs-and-
        # continues on a module load failure, so a module that fails on_load()
        # leaves the app "degraded but running" and its contributor silently
        # gone. The operator rebuilt from a .fsdnvault, lost their VoIP
        # extensions / cameras / firewall rules, and got total_errors: 0,
        # contributors_failed: 0 and a green "completed" job.
        #
        # preview_backup_manifest already computes exactly this check
        # (restorable=False, "is the module installed?"); the restore path
        # never got it, and restore_fresh_instance_from_vault — the documented
        # bare-metal recovery — runs no preview at all.
        #
        # Reported as status="error" rather than a new status string so the
        # counts below, the RestoreJob's items_failed, and the UI's existing
        # per-contributor renderer all treat it as the failure it is. The
        # per-resource counts ride in ``skipped`` so ``total_skipped`` (→
        # RestoreJob.items_failed) reflects the records left on the floor.
        live_ids = {c.contributor_id for c in registry.topological_order()}
        for entry in archive.manifest.contributors:
            if entry.id in live_ids:
                continue
            if selected is not None and entry.id not in selected:
                results.append(RestoreResult(contributor_id=entry.id, status="skipped"))
                continue
            results.append(
                RestoreResult(
                    contributor_id=entry.id,
                    status="error",
                    skipped=dict(entry.counts),
                    errors=[
                        f"no '{entry.id}' contributor registered in this instance "
                        f"(is the module installed?) — its "
                        f"{sum(entry.counts.values())} record(s) were NOT restored"
                    ],
                )
            )

        # A module that failed to collect and has no contributor here, or an
        # omission without a module name ("unknown" from an older archive),
        # matched nothing above.
        # Report it, so a partial archive never previews or restores green. A named
        # module the operator left out of a selective restore is only skipped.
        for cid in sorted(omitted - live_ids):
            if selected is not None and cid not in selected and cid not in _UNNAMED_OMISSIONS:
                results.append(RestoreResult(contributor_id=cid, status="skipped"))
                continue
            results.append(
                RestoreResult(
                    contributor_id=cid,
                    status="missing",
                    errors=[_omitted_module_error(cid)],
                )
            )

        # Aggregate the per-module results into the existing operator-
        # visible report shape so callers (validate_restore, the UI's
        # restore-job detail page) don't need to change their consumers.
        per_contributor_dicts = [
            {
                "contributor_id": r.contributor_id,
                "status": r.status,
                "created": r.created,
                "updated": r.updated,
                "skipped": r.skipped,
                "errors": r.errors,
                "warnings": r.warnings,
                "duration_sec": r.duration_sec,
            }
            for r in results
        ]
        summary = {
            "total_created": sum(sum(r.created.values()) for r in results),
            "total_updated": sum(sum(r.updated.values()) for r in results),
            "total_skipped": sum(sum(r.skipped.values()) for r in results),
            "total_errors": sum(len(r.errors) for r in results),
            "contributors_ok": sum(1 for r in results if r.status in ("ok", "dry_run_ok")),
            "contributors_failed": sum(
                1
                for r in results
                if r.status in ("error", "schema_mismatch") or (r.status == "missing" and r.errors)
            ),
        }
        return {"contributors": per_contributor_dicts, "summary": summary}

    def _scoped_backup_select(self, organization_id: UUID) -> Any:
        # NOTE C4: backups now carry a direct organization_id. The previous
        # implementation tried to infer org membership from joins on
        # site → user → schedule, which was both fragile and bypass-prone
        # (e.g. a backup with no site/schedule/created_by leaked everywhere).
        return select(Backup).where(Backup.organization_id == organization_id)

    async def get_backup_for_organization(
        self,
        backup_id: UUID,
        organization_id: UUID,
    ) -> Backup | None:
        result = await self.db.execute(
            select(Backup).where(
                Backup.id == backup_id,
                Backup.organization_id == organization_id,
            )
        )
        return result.scalar_one_or_none()

    async def get_restore_job_for_organization(
        self,
        job_id: UUID,
        organization_id: UUID,
    ) -> RestoreJob | None:
        # NOTE C4: restore jobs inherit their org-scope from the parent
        # Backup row.
        result = await self.db.execute(
            select(RestoreJob)
            .join(Backup, RestoreJob.backup_id == Backup.id)
            .where(
                RestoreJob.id == job_id,
                Backup.organization_id == organization_id,
            )
        )
        return result.scalar_one_or_none()

    def _scoped_schedule_select(self, organization_id: UUID) -> Any:
        # NOTE C4: schedules already carry organization_id directly.
        # The legacy site-join lookup is redundant.
        return select(BackupSchedule).where(BackupSchedule.organization_id == organization_id)

    async def get_schedule_for_organization(
        self,
        schedule_id: UUID,
        organization_id: UUID,
    ) -> BackupSchedule | None:
        result = await self.db.execute(
            self._scoped_schedule_select(organization_id).where(BackupSchedule.id == schedule_id)
        )
        return result.scalar_one_or_none()

    # -------------------------------------------------------------------------
    # Storage resolution
    # -------------------------------------------------------------------------

    async def _resolve_storage(
        self,
        storage_type: str = "local",
        storage_location_id: UUID | None = None,
    ) -> tuple[BackupStorageBackend, UUID | None]:
        """Resolve a storage backend from a location ID or type + defaults.

        NOTE C1: encrypted_credentials is a Fernet token produced by
        app.core.crypto.encrypt_credential — NOT the per-backup PBKDF2/Fernet
        scheme used for backup payloads. The previous implementation tried to
        decrypt with a hardcoded null salt and always silently failed.
        """
        kind, config, location_id = await self._storage_settings(storage_type, storage_location_id)
        return await open_storage_backend(kind, config), location_id

    async def _storage_settings(
        self, storage_type: str, storage_location_id: UUID | None
    ) -> tuple[str, dict[str, Any], UUID | None]:
        """What the backend of this storage is made from."""
        if storage_location_id:
            loc = await self.db.get(StorageLocation, storage_location_id)
            # SECURITY: the StorageLocation FK is caller-supplied
            # (BackupCreate/BackupScheduleCreate) and the create/schedule paths
            # only validate site_id, not storage_location_id. Without this org
            # check, org A could write its backup into org B's storage backend
            # and exercise org B's decrypted storage credentials — re-fired by
            # the Celery scheduler on every run. Scope the lookup to the
            # caller's org. (self.org_id is set on create_backup/create_schedule
            # and forwarded by the scheduled-backup Celery task.)
            if not loc or (self.org_id is not None and loc.organization_id != self.org_id):
                raise ValueError(f"Storage location {storage_location_id} not found")
            if loc.is_active is False:
                raise BackupInputError(
                    f"The storage location {loc.name} is switched off. Switch it on, or choose "
                    "another one."
                )
            return loc.storage_type, self._storage_config(loc), loc.id

        # Default local
        return storage_type, {"path": "/data/backups"}, None

    @staticmethod
    def _storage_config(loc: StorageConfigurationView) -> dict[str, Any]:
        config = dict(loc.config or {})
        if loc.encrypted_credentials:
            from app.core.crypto import decrypt_credential

            try:
                credentials = json.loads(decrypt_credential(loc.encrypted_credentials))
                if not isinstance(credentials, dict) or any(
                    key not in BackupService._SENSITIVE_STORAGE_FIELDS for key in credentials
                ):
                    raise ValueError("Invalid credential fields")
            except Exception:
                raise StorageConfigurationError(
                    "Stored credentials could not be decrypted or validated; restore the encryption key or recreate this destination with valid credentials."
                ) from None
            config.update(credentials)
        if loc.storage_type == "truenas":
            config["_organization_id"] = str(loc.organization_id)
        return config

    # Sensitive fields that must live in encrypted_credentials, never in
    # the plaintext JSONB ``config`` column. (NOTE C1)
    _SENSITIVE_STORAGE_FIELDS = frozenset(
        {
            "access_key",
            "secret_key",
            "password",
            "private_key",
            "token",
            "client_secret",
            "refresh_token",
            "api_key",
            "access_token",
            "app_secret",
            "credentials_json",
        }
    )

    def _extract_sensitive(self, config: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        """Split a storage config into (public_config, sensitive_creds).

        NOTE C1: sensitive_creds is encrypted via app.core.crypto and stored
        in StorageLocation.encrypted_credentials; public_config goes to
        StorageLocation.config.
        """
        public: dict[str, Any] = {}
        sensitive: dict[str, Any] = {}
        for k, v in (config or {}).items():
            if k in self._SENSITIVE_STORAGE_FIELDS and v not in (None, ""):
                sensitive[k] = v
            else:
                public[k] = v
        return public, sensitive

    # -------------------------------------------------------------------------
    # Data collection (like pfSense/FreePBX config export)
    # -------------------------------------------------------------------------

    async def collect_backup_data(
        self,
        *,
        site_id: UUID | None = None,
        device_ids: list[UUID] | None = None,
        include_devices: bool = True,
        include_vlans: bool = True,
        include_ssids: bool = True,
        include_users: bool = True,
        include_automation: bool = True,
        include_settings: bool = True,
        include_secrets: bool = False,
        for_undo: bool = False,
        organization_id: UUID | None = None,
    ) -> dict[str, Any]:
        """
        Collect all configuration data into a JSON-serializable dict.
        Follows pfSense/FreePBX pattern: export everything as structured JSON.

        ``include_secrets`` (vault/.fsdnvault only): emit DECRYPTED controller
        credentials (the ``config`` blob) + user ``hashed_password`` so a full
        restore reconnects controllers and old logins keep working. NEVER set for
        a config snapshot — these are sealed under the operator passphrase upstream.

        NOTE H2/H3: every collection query is filtered to the supplied
        organization_id. Previously these queries had no WHERE clause and
        therefore dumped every org's data into a single backup blob.
        We dropped the Organization dump entirely — a backup only needs the
        creator's own org, never the global org table.
        """
        from app.models import (
            Controller,
            Credential,
            Device,
            Site,
            User,
            UserSiteAccess,
        )

        org_id = organization_id or self.org_id
        if org_id is None:
            raise ValueError(
                "organization_id is required to collect backup data — refusing "
                "to dump cross-tenant data."
            )

        data: dict[str, Any] = {}

        # --- Sites ---
        # Live rows only, here and below: the archive carries no deleted_at, so a
        # deleted site, controller or device came back live on restore (two deleted
        # sites and a deleted controller on the lab's .fsdnvault copy, 2026-12-10).
        query = select(Site).where(Site.organization_id == org_id, Site.deleted_at.is_(None))
        if site_id:
            query = query.where(Site.id == site_id)
        result = await self.db.execute(query)
        sites = result.scalars().all()
        data["sites"] = [_export_columns(s, include_secrets=include_secrets) for s in sites]

        # --- Controllers ---  (org-scoped via Site join)
        query = (
            select(Controller)
            .join(Site, Controller.site_id == Site.id)
            .where(
                Site.organization_id == org_id,
                Site.deleted_at.is_(None),
                Controller.deleted_at.is_(None),
            )
        )
        if site_id:
            query = query.where(Controller.site_id == site_id)
        result = await self.db.execute(query)
        controllers = result.scalars().all()
        # Controllers encrypt secret config fields INDIVIDUALLY
        # (CONTROLLER_SECRET_CONFIG_KEYS, via encrypt_credential). For a vault we
        # decrypt those specific fields so they travel as plaintext INSIDE the
        # passphrase-sealed payload; restore re-encrypts them under the target
        # instance's key. Non-secret keys pass through unchanged.
        from app.services.backup_contributors.vault_settings import VaultSecrets

        # One login that is lost already must not stop every backup: a restore before
        # 27.01 left a Proxmox token under the key of the old system (E331).
        secrets = self.vault_secrets = VaultSecrets()

        data["controllers"] = []
        for c in controllers:
            row = {
                **_export_columns(c, include_secrets=include_secrets),
                # Which site each upstream site's devices are in; no secret. It is part of
                # ``config``, which a config snapshot does not carry (E330).
                "site_mappings": dict(c.site_mappings or {}),
            }
            if include_secrets:
                # Config snapshot: credentials excluded. Vault: decrypted config so a
                # full restore reconnects (sealed under the passphrase upstream).
                config = dict(c.config or {})
                for k in CONTROLLER_SECRET_CONFIG_KEYS:
                    if k in config:
                        opened, value = secrets.open(
                            row, ["config", k], config.pop(k), "controllers"
                        )
                        if opened:
                            config[k] = value
                row["config"] = config
            data["controllers"].append(row)
        if for_undo:
            add_login_fingerprints(
                data["controllers"], controllers, [CONTROLLER_LOGIN], _CORE_REDACTED
            )

        # --- Credentials (the credential vault) ---
        #
        # These were missing entirely. A `.fsdnvault` is documented as carrying
        # "every credential in the deployment" and the restore dialog says the
        # operator will not need to re-enter anything -- but core.credentials was
        # never collected, so after a bare-metal recovery Settings -> Credentials
        # was empty and every Device.credential_id pointed at a row that no
        # longer existed. The restore still reported success.
        #
        # Controller secrets and user logins WERE included, which is why the gap
        # went unnoticed: the vault was partly true.
        #
        # Secret columns are stored encrypted under the instance SECRET_KEY. In
        # vault mode they are decrypted here, inside the passphrase-sealed
        # payload, and re-encrypted under the TARGET instance's key on restore --
        # exactly the treatment controller config secrets already get above. In
        # NON-vault (.fsdn) mode they are omitted entirely rather than carried as
        # ciphertext, because a config snapshot must not contain secrets at all
        # and ciphertext from a different SECRET_KEY would be undecryptable
        # anyway.
        cred_query = select(Credential).where(
            Credential.organization_id == org_id,
            Credential.deleted_at.is_(None),
        )
        cred_result = await self.db.execute(cred_query)
        credentials = list(cred_result.scalars().all())

        data["credentials"] = []
        for c in credentials:
            row = _export_columns(c, include_secrets=include_secrets)
            sealed = {name: row.pop(name) for name in CREDENTIAL_SECRET_FIELDS}
            if include_secrets:
                secrets.columns(row, sealed, "credentials")
            else:
                row.update(dict.fromkeys(CREDENTIAL_SECRET_FIELDS))
            data["credentials"].append(row)
        if for_undo:
            add_login_fingerprints(
                data["credentials"], credentials, [_CREDENTIAL_LOGIN], _CORE_REDACTED
            )

        # --- Devices ---
        if include_devices:
            # Device has NO direct organization_id column — it's tenant-
            # scoped through ``site_id → Site.organization_id`` (the same
            # join _devices_for_org and every other Device query uses).
            # The previous ``Device.organization_id == org_id`` raised
            # AttributeError, which (post per-contributor try/except)
            # silently dropped ALL core data from every backup. Surfaced
            # by the live A-to-Z verification.
            query = (
                select(Device)
                .join(Site, Device.site_id == Site.id)
                .where(
                    Site.organization_id == org_id,
                    Site.deleted_at.is_(None),
                    Device.deleted_at.is_(None),
                )
            )
            if device_ids:
                query = query.where(Device.id.in_(device_ids))
            # Explicit device IDs narrow the selected site, never override it.
            if site_id:
                query = query.where(Device.site_id == site_id)
            result = await self.db.execute(query)
            devices = result.scalars().all()
            data["devices"] = [_export_columns(d, include_secrets=include_secrets) for d in devices]
            chosen = len({str(v) for v in device_ids or []})
            if len(devices) < chosen:
                # A device of a schedule can be deleted later: the backup says it is not in it.
                self.collect_warnings.append(
                    f"{chosen - len(devices)} of the {chosen} chosen devices were not found and "
                    "are not in this backup."
                )

        # --- Configuration-only user profiles ---
        if include_users and not include_secrets:
            user_q = select(User).where(User.organization_id == org_id, User.deleted_at.is_(None))
            if site_id:
                # Only users with an explicit grant to this active site can
                # travel with its partial grant set. Otherwise an unrelated
                # restricted account restores with zero grants and becomes
                # unrestricted. Organization-wide accounts belong in an
                # organization-wide backup.
                user_q = user_q.where(
                    User.id.in_(
                        select(UserSiteAccess.user_id)
                        .join(Site, UserSiteAccess.site_id == Site.id)
                        .where(
                            Site.id == site_id,
                            Site.organization_id == org_id,
                            Site.deleted_at.is_(None),
                        )
                    )
                )
            result = await self.db.execute(user_q)
            users = result.scalars().all()
            data["users"] = [
                {
                    "id": str(u.id),
                    "username": getattr(u, "username", None),
                    "email": u.email,
                    "full_name": getattr(u, "full_name", None),
                    "first_name": getattr(u, "first_name", None),
                    "last_name": getattr(u, "last_name", None),
                    "display_name": getattr(u, "display_name", None),
                    # A config restore writes these three (user_profile_fields).
                    "language": getattr(u, "language", None),
                    "preferences": _without_secrets(getattr(u, "preferences", None)),
                    "role": str(getattr(u, "role", "")),
                    "is_active": getattr(u, "is_active", True),
                    "organization_id": str(u.organization_id)
                    if getattr(u, "organization_id", None)
                    else None,
                    # Config snapshot: password hashes excluded. Vault backup: include
                    # the hash (one-way, instance-independent) + role/is_superuser so old
                    # logins survive a full restore. Sealed under the passphrase upstream.
                    **(
                        {
                            "hashed_password": getattr(u, "hashed_password", None),
                            "role": str(getattr(u, "role", "")),
                            "is_superuser": bool(getattr(u, "is_superuser", False)),
                        }
                        if include_secrets
                        else {}
                    ),
                }
                for u in users
            ]

            # --- Per-user site grants ---
            #
            # These were never collected, and the fail-open in
            # CurrentUser.is_site_limited turned that omission into a privilege
            # ESCALATION on restore: the property is `bool(self._accessible_site_ids)`,
            # so a user restored with ZERO grants is not "site-limited" at all,
            # can_access_site() returns True for every site in the org, and the
            # per-grant access_level cap ('read') is gone with it. A technician
            # who was a site_admin with read-only access to one site came back
            # from the documented bare-metal recovery as an unrestricted
            # site_admin over every site — with the job reporting "completed".
            # (Fail-open is correct for an UPGRADE, where nobody has grants yet;
            # it is wrong for a restore, which is supposed to reproduce state.)
            #
            # Scoped through site_id -> Site.organization_id (the row has no
            # organization_id of its own), and joined to User as well so a grant
            # can only ride along when BOTH ends live in this org.
            grant_q = (
                select(UserSiteAccess)
                .join(Site, UserSiteAccess.site_id == Site.id)
                .join(User, UserSiteAccess.user_id == User.id)
                .where(
                    Site.organization_id == org_id,
                    Site.deleted_at.is_(None),
                    User.organization_id == org_id,
                    User.deleted_at.is_(None),
                )
            )
            if site_id:
                grant_q = grant_q.where(UserSiteAccess.site_id == site_id)
            grant_result = await self.db.execute(grant_q)
            data["user_site_access"] = [
                {
                    "id": str(g.id),
                    "user_id": str(g.user_id),
                    "site_id": str(g.site_id),
                    "access_level": g.access_level,
                }
                for g in grant_result.scalars().all()
            ]
            if site_id:
                # The two queries can observe a grant/lifecycle change between
                # reads. Export only matching pairs; never emit a selected user
                # without a grant or a new grant without its selected user.
                selected_user_ids = {row["id"] for row in data["users"]}
                data["user_site_access"] = [
                    row for row in data["user_site_access"] if row["user_id"] in selected_user_ids
                ]
                granted_user_ids = {row["user_id"] for row in data["user_site_access"]}
                data["users"] = [row for row in data["users"] if row["id"] in granted_user_ids]

        if include_secrets:
            from app.services.backup_contributors.account_security import FORMAT, collect_snapshot

            if include_users:
                data.update(
                    await collect_snapshot(self.db, org_id, site_id=site_id, secrets=secrets)
                )
                # A site deleted since it was read above. The archive has it, with its
                # controllers, as it was then.
                live = {site["id"] for site in data["sites"]}
                data["deleted_sites"] = [
                    site for site in data["deleted_sites"] if site["id"] not in live
                ]
            else:
                data.update(
                    account_security_format=FORMAT, users=[], sso_providers=[], user_site_access=[]
                )

        # --- Automation rules ---
        if include_automation:
            try:
                # The model is AutomationRuleRecord. This imported
                # ``AutomationRule``, which does not exist and never has, so the
                # ImportError was raised on EVERY call and swallowed by the
                # bare except below -- every backup ever taken recorded
                # `automation_rules: []` while the create dialog's Automation
                # toggle, the detail view's Automation badge and the pre-restore
                # manifest all reported on data that was not in the file.
                from app.models.automation import AutomationRuleRecord

                ar_q = select(AutomationRuleRecord).where(
                    AutomationRuleRecord.organization_id == org_id
                )
                result = await self.db.execute(ar_q)
                rules = result.scalars().all()
                data["automation_rules"] = [
                    _export_columns(r, include_secrets=include_secrets) for r in rules
                ]
                if include_secrets:
                    # A webhook's address and an operation's parameters are sealed with
                    # this system's key, which another one does not have: opened into the
                    # sealed vault, and sealed again by the restore (E1327).
                    from app.core.channel_secrets import open_channels

                    for rule in data["automation_rules"]:
                        rule["actions"] = open_channels(rule["actions"])
            except Exception:
                # Raise, never store []: an archive that says "no automation rules"
                # while the read failed would count as complete and could take the
                # place of the last archive that has them. Raising fails the core
                # contributor, so the archive is recorded as partial (and a vault
                # backup is refused).
                logger.warning("Automation rules could not be read for the backup")
                raise

        # NOTE H3: the previous implementation dumped the full Organization
        # table here. That leaked tenant names + settings into every backup.
        # A backup does NOT need the global org list — drop it entirely.

        from app.core.config import settings as _settings

        return {
            "version": "2.0",
            "schema_version": _EXPORT_SCHEMA_VERSION,
            "created_at": datetime.now(UTC).isoformat(),
            "freesdn_version": _settings.APP_VERSION,
            "organization_id": str(org_id),
            "data": data,
        }

    # -------------------------------------------------------------------------
    # Backup creation
    # -------------------------------------------------------------------------

    @complete_before_cancellation
    async def create_backup(
        self,
        *,
        name: str,
        description: str | None = None,
        backup_type: str = "full",
        site_id: UUID | None = None,
        device_ids: list[UUID] | None = None,
        include_devices: bool = True,
        include_vlans: bool = True,
        include_ssids: bool = True,
        include_users: bool = True,
        include_automation: bool = True,
        storage_type: str = "local",
        storage_location_id: UUID | None = None,
        is_encrypted: bool = True,
        include_secrets: bool = False,
        passphrase: str | None = None,
        retention_days: int = 30,
        created_by_id: UUID | None = None,
        schedule_id: UUID | None = None,
        organization_id: UUID | None = None,
        creation_guard: Any | None = None,
        backup_id: UUID | None = None,
        before_transfer: Callable[[], Awaitable[None]] | None = None,
        for_undo: bool = False,
    ) -> Backup:
        """Create a backup: collect → compress → encrypt → store → record.

        ``for_undo`` is the snapshot taken before a restore, and only that: it carries a
        keyed hash of each login, so that the undo knows which are still the same.
        ``backup_id`` names the archive in advance: a scheduled occurrence records it
        before the attempt, so a worker that resumes can find what the attempt left.
        ``before_transfer`` runs just before the archive leaves this process: before a
        journaled upload is dispatched, before any other remote upload, and for local or
        NFS storage right before the written file is published under its name. When it
        raises, nothing reaches the destination.

        Two flavours, selected by ``include_secrets``:
          * ``False`` (default) — a CONFIG snapshot (``.fsdn``): no secrets, encrypted
            under the instance ``SECRET_KEY``. Safe to share as a config template.
          * ``True`` — a FULL/secure backup (``.fsdnvault``): carries decrypted
            credentials + user logins, sealed under the operator ``passphrase`` (NOT
            the instance key) so it is portable and re-keys onto the target instance
            at restore. Requires a passphrase; always encrypted.

        NOTE C4: organization_id is now required for tenant isolation. The
        endpoint always supplies the caller's org. Tasks pass it explicitly.
        """
        if organization_id is None:
            raise ValueError("organization_id is required — backups must be tenant-scoped")
        self.org_id = organization_id

        async def checkpoint() -> None:
            # This capability comes only from a server-side fresh-export
            # consumer. Existing internal snapshots keep their separate policy.
            if creation_guard is not None:
                await creation_guard.check()

        if creation_guard is not None and not include_secrets:
            raise BackupInputError("Vault authorization cannot create a configuration snapshot")
        await checkpoint()

        # A secure (vault) backup carries decrypted secrets, so it MUST be encrypted
        # under a strong operator passphrase — reject rather than silently write a
        # leaky/instance-bound file. The passphrase (not SECRET_KEY) is what makes the
        # archive portable across instances (proven by the re-key drill).
        if include_secrets:
            if not passphrase or len(passphrase) < 12:
                raise BackupInputError(
                    "a secure (full) backup requires a passphrase of at least 12 characters"
                )
            is_encrypted = True  # never write a plaintext secrets archive

        # Fail-closed to encrypted: a backup carries decrypted secrets, so a
        # plaintext archive at rest is a leak. In production/staging, a caller or
        # policy that asks for plaintext is UPGRADED to encrypted (never silently
        # written plaintext) unless an operator has explicitly opted into the risk
        # via BACKUP_ALLOW_PLAINTEXT (e.g. for restore on a host without this
        # SECRET_KEY). Dev keeps plaintext available for testing.
        if not is_encrypted:
            from app.core.config import settings as _settings

            if _must_force_encryption(
                is_encrypted, _settings.ENVIRONMENT, _settings.BACKUP_ALLOW_PLAINTEXT
            ):
                logger.warning(
                    "Plaintext backup requested in %s but coerced to encrypted "
                    "(backups contain secrets); set BACKUP_ALLOW_PLAINTEXT=true to override.",
                    _settings.ENVIRONMENT,
                )
                is_encrypted = True

        if storage_location_id is not None:
            # Where the archive goes, also for a schedule that was saved with another type.
            location = await self.db.get(StorageLocation, storage_location_id)
            storage_type = storage_type if location is None else location.storage_type

        backup = Backup(
            **({"id": backup_id} if backup_id is not None else {}),
            name=name,
            description=description,
            backup_type=backup_type,
            status=BackupStatus.PENDING,
            progress=0,
            organization_id=organization_id,
            site_id=site_id,
            device_ids=[str(d) for d in device_ids] if device_ids else [],
            include_devices=include_devices,
            include_vlans=include_vlans,
            include_ssids=include_ssids,
            include_users=include_users,
            include_automation=include_automation,
            include_secrets=include_secrets,
            storage_type=storage_type,
            storage_location_id=storage_location_id,
            is_encrypted=is_encrypted,
            retention_days=retention_days,
            created_by_id=created_by_id,
            schedule_id=schedule_id,
            expires_at=datetime.now(UTC) + timedelta(days=retention_days),
        )
        self.db.add(backup)
        # From here to the commit this row holds the key of its location: nobody deletes that,
        # or changes where it points (``_lock_storage_location``).
        await self.db.flush()

        remote_write = None
        remote_cancelled = False  # a reservation closed before anything was sent
        try:
            backup.status = BackupStatus.IN_PROGRESS
            backup.started_at = datetime.now(UTC)
            backup.progress = 5
            await self.db.flush()

            # 1. Collect data via the contributor registry (enterprise
            # chapter Phase 2b). Walks contributors in topological order
            # and assembles a v2.0 BackupArchive with per-contributor
            # sections + a manifest header. CoreBackupContributor is
            # always present (the platform's foundational contributor);
            # module-provided contributors (VoIP / Cameras / Firewall —
            # Phases 3-5) join automatically via module discovery.
            #
            # The OUTER file header below stays at version "2.0" — the
            # change here is purely the SHAPE of the encrypted payload.
            # Old monolithic v1 payloads stay readable on restore via
            # ``wrap_legacy_v1_as_archive`` so existing .fsdn files on
            # disk continue to restore without any operator action.
            collect_options = {
                "site_id": site_id,
                "device_ids": device_ids,
                "include_devices": include_devices,
                # include_vlans / include_ssids are NOT recorded here.
                #
                # A backup contains sites, controllers, credentials, automation
                # rules, devices and users -- the whole of ``restore_map``. It
                # has never contained VLANs or SSIDs, and nothing in this file
                # reads either flag: there is no ``if include_vlans:`` anywhere.
                #
                # Writing them into the archive's own metadata made the file
                # describe contents it does not have, using an answer the
                # operator was asked for and which changed nothing. On a
                # disaster restore that is the worst possible place to be
                # reassured. The UI toggles are gone; these parameters remain
                # only so existing API callers and stored schedule rows do not
                # 422, and they are deliberately inert.
                "include_users": include_users,
                "include_automation": include_automation,
                # When True, contributors emit DECRYPTED secret material (creds, VPN
                # keys, password hashes) into the payload — which is then sealed under
                # the passphrase below. Contributors ignore this key for a config snapshot.
                "include_secrets": include_secrets,
                "for_undo": for_undo,
            }
            await checkpoint()
            size = await self._size_of_the_records(organization_id, collect_options)
            no_room = _NOT_WRITTEN_FOR_UNDO if for_undo else _NOT_WRITTEN
            _refuse_without_room(size * _FOR_A_RECORDS_BYTE, no_room)
            archive = await self._assemble_backup_archive(
                backup_id=backup.id,
                organization_id=organization_id,
                options=collect_options,
            )
            await checkpoint()
            backup.progress = 30

            # 2. Serialize + compress, in a thread: a large archive takes seconds, in which
            # this process answered nobody. Its records are not needed after that.
            compressed = await asyncio.to_thread(_packed, archive)
            omitted_contributors = list(archive.manifest.omitted_contributors)
            del archive
            _refuse_without_room(len(compressed) * _FOR_A_PACKED_BYTE, no_room)
            backup.progress = 50

            # 3. Encrypt. A vault backup is sealed under the operator PASSPHRASE (so the
            # archive is portable + re-keys onto the target at restore); a config
            # snapshot uses the instance SECRET_KEY (self.encryption).
            key_id = None
            if is_encrypted:
                encryptor = (
                    BackupEncryption(master_key=passphrase) if include_secrets else self.encryption
                )
                compressed, key_id = await asyncio.to_thread(encryptor.encrypt, compressed)
                backup.encryption_key_id = key_id
            backup.progress = 60

            # 4. Checksum + file header
            checksum = hashlib.sha256(compressed).hexdigest()
            header = {
                "backup_id": str(backup.id),
                "checksum": checksum,
                "encrypted": is_encrypted,
                "compressed": True,
                # secrets=True marks a .fsdnvault: payload carries decrypted secrets and
                # is passphrase-sealed, so restore must prompt for the passphrase and
                # re-key. Read back in _parse_fsdn_file / restore.
                "secrets": include_secrets,
                # key_id = the PBKDF2 "v2:<iter>:<salt>" descriptor. The salt is NOT
                # secret (standard PBKDF2), and embedding it makes the FILE self-
                # decryptable on ANOTHER instance (with the passphrase) — without it a
                # transferred .fsdnvault could only be decrypted via its origin DB row,
                # defeating portability. Restore prefers this, falling back to the DB row
                # for legacy files written before this field existed.
                "key_id": key_id,
                "created_at": datetime.now(UTC).isoformat(),
                "version": "2.0",
            }
            header_bytes = json.dumps(header).encode("utf-8")
            header_len = len(header_bytes)
            final_data = header_len.to_bytes(4, "big") + header_bytes + compressed
            del compressed
            identity = make_identity(final_data)
            backup.progress = 70

            # 5. Store
            await checkpoint()
            if creation_guard is None:
                if storage_type not in LOCAL_PATH_STORAGE_TYPES:
                    require_storage_location(storage_type, storage_location_id)
                backend, loc_id = await self._resolve_storage(storage_type, storage_location_id)
            else:
                backend, loc_id = await creation_guard.backend()
            await checkpoint()
            ext = "fsdnvault" if include_secrets else "fsdn"
            filename = f"backup_{utc_stamp()}.{ext}"
            try:
                if isinstance(backend, _RemoteFileStorageBackend):
                    from app.services.remote_write_coordination import RemoteBackupWrite

                    plan = backend.prepare_save(str(backup.id), final_data, filename)
                    remote_write = await RemoteBackupWrite.reserve(
                        self.db,
                        backend,
                        plan,
                        backup_id=backup.id,
                        organization_id=organization_id,
                        storage_location_id=loc_id,
                        created_by_id=created_by_id,
                        schedule_id=schedule_id,
                        include_secrets=include_secrets,
                    )
                    backup.storage_path = plan.location  # possible, not verified
                    backup.file_size = plan.payload_size
                    backup.storage_location_id = loc_id
                    backup.metadata_json = {
                        **(backup.metadata_json or {}),
                        "remote_write": {
                            "operation_id": str(plan.operation_id),
                            "recovery_required": True,
                        },
                    }
                    await checkpoint()
                    try:
                        # Nothing is sent until dispatch returns: a refused destination,
                        # a refused fence or a dispatch that did not move the journal
                        # closes the reservation. That close is a compare-and-set from
                        # "reserved", so a dispatch that did move it keeps its history.
                        await remote_write.check_destination()
                        if before_transfer is not None:
                            await before_transfer()
                        await remote_write.dispatch()
                    except BaseException:
                        with contextlib.suppress(Exception):
                            await remote_write.cancel_before_dispatch()
                            backup.storage_path = None
                            backup.file_size = None
                            backup.metadata_json = {
                                **(backup.metadata_json or {}),
                                "remote_write": {
                                    "operation_id": str(plan.operation_id),
                                    "recovery_required": False,
                                },
                            }
                            remote_cancelled = True
                        raise
                    await checkpoint()
                    storage_path = await backend.save_prepared(plan, final_data)
                    await remote_write.acknowledge()
                elif before_transfer is not None and isinstance(backend, LocalStorageBackend):
                    # Local and NFS: fenced right before the archive is published.
                    storage_path = await backend.save(
                        str(backup.id), final_data, filename, before_publish=before_transfer
                    )
                else:
                    if before_transfer is not None:
                        await before_transfer()
                    if isinstance(backend, TrueNASStorageBackend):
                        # Kept on the row of a backup that fails from here on, so that
                        # deleting it removes the dataset made for it (E905).
                        def possible_location(key: str) -> None:
                            backup.storage_path = key  # possible, not verified
                            if loc_id:
                                backup.storage_location_id = loc_id

                        storage_path = await backend.save(
                            str(backup.id), final_data, filename, on_dataset=possible_location
                        )
                    else:
                        storage_path = await backend.save(str(backup.id), final_data, filename)
            except BackupPublicationError as error:
                # The final file exists, but fsync/close acknowledgement failed.
                # Retain its locator in the FAILED catalog row for inspection;
                # never promote an unverified identity or imply rollback.
                backup.storage_path = error.storage_path
                backup.file_size = len(final_data)
                if loc_id:
                    backup.storage_location_id = loc_id
                raise BackupRecoveryError(
                    "Backup publication could not be confirmed; its file locator "
                    "is retained for inspection. The backup is not verified."
                ) from error
            # Keep the acknowledged locator even if verification fails, so the
            # failed catalog entry can still identify its stored file for cleanup.
            backup.storage_path = storage_path
            backup.file_size = len(final_data)
            if loc_id:
                backup.storage_location_id = loc_id
            # Keep the acknowledged locator before a late permission refusal.
            # A failed response must not imply that an acknowledged write vanished.
            await checkpoint()
            if remote_write is not None:
                await remote_write.check_destination()
            verify_identity(await backend.load(storage_path), identity)
            await checkpoint()
            if remote_write is not None:
                await remote_write.check_destination()
            backup.metadata_json = {**(backup.metadata_json or {}), "artifact_identity": identity}
            if remote_write is not None:
                backup.metadata_json = {
                    **backup.metadata_json,
                    "remote_write": {
                        "operation_id": str(remote_write.intent.operation_id),
                        "recovery_required": False,
                    },
                }
            backup.progress = 90

            await checkpoint()
            # 6. Update record only after the stored complete file matches.
            backup.status = BackupStatus.COMPLETED
            backup.completed_at = datetime.now(UTC)
            backup.progress = 100
            if loc_id:
                backup.storage_location_id = loc_id
            # A contributor whose collect() raised is omitted from the archive
            # (deliberately — one broken module must not block a backup of the
            # others), but the row was still marked COMPLETED with the reason
            # only in the log. Put it where the operator looks: the catalog and
            # the detail drawer both render Backup.error_message in destructive
            # styling regardless of status, so an incomplete archive now says so.
            # Retention reads this: a partial archive never takes the place of the
            # schedule's newest complete one (tasks/backup.py). [] says complete; NULL
            # is left for archives recorded before 27.01, whose completeness is unknown.
            backup.omitted_contributors = omitted_contributors
            notes = list(self.collect_warnings)
            if self._collect_omissions:
                notes.insert(
                    0,
                    "Incomplete backup — these modules failed to collect and are "
                    "NOT in this archive: " + "; ".join(self._collect_omissions),
                )
            if notes:
                backup.error_message = "\n".join(notes)[:_MAX_NOTES]
            if include_secrets:
                # An archive that lacks some restores, but it is no substitute for one that
                # has every secret: ``cleanup_expired_backups`` reads this.
                backup.metadata_json = {
                    **(backup.metadata_json or {}),
                    "secrets_left_out": self.secrets_left_out,
                }

            await self.db.commit()
            await self.db.refresh(backup)
            await checkpoint()
            logger.info(
                "Backup %s completed: %s (%d bytes)", backup.id, storage_path, len(final_data)
            )
            return backup

        except Exception as e:
            backup.status = BackupStatus.FAILED
            if remote_write is not None and not remote_cancelled:
                backup.metadata_json = {
                    **(backup.metadata_json or {}),
                    "remote_write": {
                        "operation_id": str(remote_write.intent.operation_id),
                        "recovery_required": True,
                    },
                }
                # Late authority/commit/readback failure does not undo remote
                # publication. Do not advertise retry as rollback or cleanup.
                backup.error_message = (
                    "Remote backup publication needs inspection. Recovery history "
                    "and possible file locations are retained; do not retry automatically."
                )
            else:
                backup.error_message = reply_text(
                    backup_failure_detail(
                        BackupInputError(exception_text(e))
                        if isinstance(e, BackupArtifactError)
                        else e,
                        "Backup creation failed; review storage access and retry.",
                    )
                )
            backup.completed_at = datetime.now(UTC)
            await self.db.commit()
            logger.error("Backup %s failed (%s)", backup.id, type(e).__name__)
            if isinstance(e, LocalBackupPathError):
                await _publish_local_path_refused(backup, e)
            if isinstance(e, BackupArtifactError):
                raise BackupInputError(str(e)) from None
            raise

    # -------------------------------------------------------------------------
    # Export (instant JSON download, no DB record)
    # -------------------------------------------------------------------------

    async def export_config(
        self,
        *,
        include_devices: bool = True,
        include_vlans: bool = True,
        include_ssids: bool = True,
        include_users: bool = True,
        include_automation: bool = True,
        include_settings: bool = True,
        compress: bool = False,
        organization_id: UUID | None = None,
    ) -> bytes:
        """
        Export configuration as JSON (like pfSense config.xml export).
        Returns raw JSON bytes or gzip-compressed JSON.

        NOTE H2: organization_id is required — export honours tenant scope.
        """
        data = await self.collect_backup_data(
            include_devices=include_devices,
            include_vlans=include_vlans,
            include_ssids=include_ssids,
            include_users=include_users,
            include_automation=include_automation,
            include_settings=include_settings,
            organization_id=organization_id,
        )
        raw = json.dumps(data, indent=2, default=str).encode("utf-8")
        if compress:
            return gzip.compress(raw)
        return raw

    # -------------------------------------------------------------------------
    # Import (config file → DB)
    # -------------------------------------------------------------------------

    async def import_config(
        self,
        file_data: bytes,
        *,
        dry_run: bool = True,
        overwrite_existing: bool = False,
        organization_id: UUID | None = None,
    ) -> dict[str, Any]:
        """
        Import a configuration file. Returns summary of imported items.

        Two kinds of file are read: a ``.fsdn`` of this installation, encrypted or
        not, and the JSON of :meth:`export_config` (E508). Neither proves who wrote
        it: the checksum of a ``.fsdn`` finds damage, and anyone can compute it. What
        keeps a crafted file out is ``plan_config_import``, which checks every record
        of either kind, and the endpoint, which only a super administrator reaches.

        NOTE H4: organization_id is required and forced onto every inserted
        record. Any record with a foreign organization_id is rejected.
        """
        if organization_id is None:
            raise ValueError(
                "organization_id is required for import — refusing to ingest unscoped tenant data."
            )
        self.org_id = organization_id

        if not file_data or len(file_data) < 8:
            return {
                "success": False,
                "dry_run": dry_run,
                "message": (
                    "Import file is too small to be a configuration. Import takes a "
                    ".fsdn file of this installation or the JSON file of Export."
                ),
            }
        try:
            # On a thread, as for a vault: opening an encrypted file derives its key.
            config = await anyio.to_thread.run_sync(self._parse_import_file, file_data)
        except Exception as e:
            logger.warning("Config import archive rejected (%s)", type(e).__name__)
            return {
                "success": False,
                "dry_run": dry_run,
                "message": backup_failure_detail(
                    e,
                    "Invalid .fsdn file. Import takes a .fsdn file of this installation "
                    "or the JSON file of Export.",
                ),
            }

        # v2 archives ({manifest, contributors:{core:{sites,...}}}) are what
        # create_backup has written since the contributor chapter landed, but
        # this reader was still coded against the pre-v2 {data:{sites,...}}
        # envelope. On a v2 archive ``config.get("data", config)`` returns the
        # ENVELOPE, every ``data.get(<resource>)`` is [], and the endpoint
        # answered `success: true` with an empty summary and all-null metadata
        # — the UI never checks `success`, so the operator got a preview reading
        # "Sites 0 / Devices 0" and then a green "Import complete" toast having
        # imported nothing at all.
        from app.services.backup_contributors import BackupArchive, is_legacy_v1_payload

        meta: dict[str, Any]
        if is_legacy_v1_payload(config):
            data = config.get("data", config)
            meta = {
                "version": config.get("version"),
                "schema_version": config.get("schema_version"),
                "created_at": config.get("created_at"),
                # ``freesdn_version`` is the key written by collect_backup_data()
                # at export time (see _settings.APP_VERSION). Surface it as
                # ``product_version`` so the import-preview UI can show which
                # FreeSDN build produced the archive.
                "product_version": config.get("freesdn_version"),
            }
        else:
            try:
                archive = BackupArchive.model_validate(config)
            except Exception as e:
                logger.warning("Config import layout rejected (%s)", type(e).__name__)
                return {
                    "success": False,
                    "dry_run": dry_run,
                    "message": "Unrecognized .fsdn archive layout; check the archive format.",
                }
            # Each contributor section IS its flat resource dict; only ``core``
            # holds the sites/controllers/devices/users this importer handles.
            # Module sections (voip, cameras, firewall, vpn) are NOT imported
            # here — import is a config-merge tool, not a restore.
            core = archive.contributors.get("core") or {}
            data = core.get("data", core) if isinstance(core, dict) else {}
            created_at = archive.manifest.created_at
            meta = {
                "version": archive.manifest.format_version,
                "schema_version": archive.manifest.manifest_version,
                "created_at": created_at.isoformat() if created_at else None,
                "product_version": archive.manifest.source_version,
            }
        from app.services.backup_contributors.account_security_codec import ACCOUNT_SETUP_STEPS
        from app.services.backup_import import ConfigImportError, plan_config_import

        try:
            # Planning must not flush any pending resource before all ownership
            # and reference checks have accepted the complete configuration.
            with self.db.no_autoflush:
                plan = await plan_config_import(
                    self.db,
                    data,
                    organization_id,
                    overwrite_existing=overwrite_existing,
                    dry_run=dry_run,
                    controller_secret_fields=CONTROLLER_SECRET_CONFIG_KEYS,
                    filtered_json_fields=_FILTERED_JSON,
                )
        except ConfigImportError as exc:
            await self.db.rollback()
            return {"success": False, "dry_run": dry_run, "message": reply_text(exc)}

        if not dry_run:
            try:
                plan.apply(self.db)
                await self.db.commit()
            except ControllerSaveBusyError:
                # A controller being written to refused its new settings: 503, retry;
                # nothing was applied.
                await self.db.rollback()
                raise
            except Exception as exc:
                await self.db.rollback()
                logger.error(
                    "Config import transaction failed for organization %s (%s)",
                    organization_id,
                    type(exc).__name__,
                )
                return {
                    "success": False,
                    "dry_run": False,
                    "message": "Import failed; no changes were applied. Check the configuration and retry.",
                }

        message = (
            "Dry run complete — no changes applied" if dry_run else "Import completed successfully"
        )
        notes = [f"{note}." for note in plan.notes()]
        if plan.new_disabled_users:
            notes.append(
                f"New user profiles are disabled and have no password. {ACCOUNT_SETUP_STEPS}"
            )
        if notes:
            message = f"{message}. {' '.join(notes)}"
        return {
            "success": True,
            "dry_run": dry_run,
            "would_import" if dry_run else "imported": plan.summary,
            "message": message,
            "metadata": meta,
        }

    def _parse_import_file(self, raw: bytes) -> dict[str, Any]:
        """The content of a ``.fsdn`` file or of the JSON that Export writes (E508).

        A ``.fsdn`` starts with its header's length in four bytes, so its first byte is 0:
        neither ``{`` nor the first byte of gzip. An editor may have saved the JSON in UTF-16,
        or with a mark in front, and it was refused as a damaged ``.fsdn`` (E1932).
        """
        if raw[:2] == b"\x1f\x8b":
            raw = _bounded_gunzip(raw)
        elif not raw[:64].lstrip().startswith(_JSON_STARTS):
            return self._parse_fsdn_file(raw)
        try:
            export = json.loads(raw.decode(json.detect_encoding(raw)))
        except (ValueError, RecursionError):
            raise BackupInputError(
                "This JSON file is damaged or incomplete. Export the configuration again."
            ) from None
        if not isinstance(export, dict) or not isinstance(export.get("data"), dict):
            raise BackupInputError("This JSON file is not a FreeSDN configuration export.")
        if export.get("schema_version") != _EXPORT_SCHEMA_VERSION:
            raise BackupInputError(
                "This export was made by a FreeSDN version with another file layout. "
                "Export the configuration again with this version."
            )
        return export

    def _parse_fsdn_file(self, raw: bytes) -> dict[str, Any]:
        """Parse our binary .fsdn backup format."""
        header_len = int.from_bytes(raw[:4], "big")
        header = json.loads(raw[4 : 4 + header_len].decode("utf-8"))
        payload = raw[4 + header_len :]

        # Verify checksum
        if hashlib.sha256(payload).hexdigest() != header.get("checksum"):
            raise BackupInputError("Checksum verification failed — file may be corrupted")

        if header.get("secrets"):
            raise BackupInputError(
                "This is a Full backup (.fsdnvault). Import takes a configuration snapshot "
                "(.fsdn). Restore a Full backup from its row in the list, or in the setup "
                "of a new installation."
            )
        # Decrypt if needed, with this installation's key as in a restore (E508).
        if header.get("encrypted"):
            key_id = header.get("key_id")
            if not key_id:
                # Written before the header named its key: only the backup's row has it.
                raise BackupInputError(
                    "This encrypted backup does not name its key. Restore it from its row in "
                    "the list (the restore endpoint with the backup ID) instead of importing it."
                )
            try:
                payload = self.encryption.decrypt(payload, str(key_id))
            except ValueError:
                raise  # a damaged key descriptor, not a wrong key
            except Exception:
                raise BackupInputError(
                    "This file cannot be opened with this installation's key. It was made by "
                    "another installation, or before the SECRET_KEY of this one was changed."
                ) from None

        # Decompress
        if header.get("compressed"):
            payload = _bounded_gunzip(payload)

        result: dict[str, Any] = json.loads(payload.decode("utf-8"))
        return result

    # -------------------------------------------------------------------------
    # Restore
    # -------------------------------------------------------------------------

    async def _load_catalogue_artifact(
        self, backup: Backup, *, backend: BackupStorageBackend | None = None
    ) -> tuple[bytes, str]:
        """Validate metadata before storage, then verify the exact returned bytes."""
        try:
            expected = recorded_identity(backup.metadata_json)
            if backend is None:
                backend, _ = await self._resolve_storage(
                    backup.storage_type, backup.storage_location_id
                )
            raw = await backend.load(backup.storage_path)
            integrity = verify_identity(raw, expected)
        except BackupArtifactError as exc:
            raise BackupInputError(str(exc)) from None
        return raw, integrity

    async def preview_backup_manifest(
        self,
        backup_id: UUID,
        organization_id: UUID,
    ) -> dict[str, Any]:
        """Decode a backup just far enough to read its manifest, WITHOUT
        running a restore. Powers the operator's pre-restore preview +
        per-contributor selection UI.

        Returns a dict shaped for ``BackupManifestPreview``:
          {backup_id, format_version, created_at, source_version,
           organization_id, contributors: [{id, schema_version, counts,
           restorable, incompatibility_reason}]}

        ``restorable`` per contributor reflects the strict-semver check
        against the live code, so the UI can grey-out incompatible
        sections before the operator commits to a restore.

        Cost: the same decrypt + decompress as a restore (the manifest
        lives inside the encrypted payload), but NO DB writes and no
        contributor dispatch.
        """
        from app.services.backup_contributors import (
            BackupArchive,
            describe_mismatch,
            get_registry,
            is_compatible,
            is_legacy_v1_payload,
            wrap_legacy_v1_as_archive,
        )

        backup = await self.get_backup_for_organization(backup_id, organization_id)
        if not backup:
            raise ValueError(f"Backup {backup_id} not found")
        if backup.status != BackupStatus.COMPLETED:
            raise ValueError(f"Backup {backup_id} is not completed (status: {backup.status})")

        # A Full (.fsdnvault) backup is sealed with the OPERATOR PASSPHRASE, not
        # the instance key, so the decrypt further down cannot open it. This
        # method has no passphrase parameter, and the Restore dialog fires the
        # preview unconditionally the moment it opens -- so every vault produced
        # a decrypt failure, a 500, a stack trace in the logs, and the "Modules
        # to restore" panel replaced by "Could not read the backup manifest".
        # On the artifact documented for bare-metal recovery.
        #
        # Answer clearly instead of attempting a decrypt that cannot succeed:
        # the caller gets a well-formed response it can render as "passphrase
        # required" rather than an error it cannot explain.
        if getattr(backup, "include_secrets", False):
            try:
                recorded_identity(backup.metadata_json)
            except BackupArtifactError as exc:
                raise BackupInputError(str(exc)) from None
            return {
                "backup_id": str(backup.id),
                "artifact_integrity": backup.artifact_integrity,
                "format_version": None,
                "created_at": backup.created_at.isoformat() if backup.created_at else None,
                "source_version": None,
                "organization_id": str(organization_id),
                "contributors": [],
                "requires_passphrase": True,
                "reason": (
                    "This is a Full (.fsdnvault) backup, sealed with your "
                    "passphrase. Its contents cannot be previewed without it."
                ),
            }

        raw, integrity = await self._load_catalogue_artifact(backup)

        header_len = int.from_bytes(raw[:4], "big")
        header = json.loads(raw[4 : 4 + header_len].decode("utf-8"))
        payload = raw[4 + header_len :]

        if hashlib.sha256(payload).hexdigest() != header.get("checksum"):
            raise BackupInputError("Checksum verification failed")
        if header.get("encrypted") and backup.encryption_key_id:
            payload = self.encryption.decrypt(payload, backup.encryption_key_id)
        if header.get("compressed"):
            payload = _bounded_gunzip(payload)

        config = json.loads(payload.decode("utf-8"))
        if is_legacy_v1_payload(config):
            archive = wrap_legacy_v1_as_archive(
                config,
                backup_id=str(backup.id),
                created_at=backup.created_at or datetime.now(UTC),
                organization_id=str(organization_id),
            )
        else:
            archive = BackupArchive.model_validate(config)

        # Annotate each contributor with restorability against live code.
        registry = get_registry()
        contributors_out: list[dict[str, Any]] = []
        for entry in archive.manifest.contributors:
            live = registry.get(entry.id)
            restorable = True
            reason: str | None = None
            if live is None:
                # The module that owns this contributor isn't loaded in
                # this deployment — can't restore it here.
                restorable = False
                reason = (
                    f"no '{entry.id}' contributor registered in this "
                    f"instance (is the module installed?)"
                )
            elif not is_compatible(entry.schema_version, live.schema_version):
                restorable = False
                reason = describe_mismatch(
                    entry.schema_version,
                    live.schema_version,
                )
            contributors_out.append(
                {
                    "id": entry.id,
                    "schema_version": entry.schema_version,
                    "counts": entry.counts,
                    "restorable": restorable,
                    "incompatibility_reason": reason,
                }
            )

        return {
            "backup_id": backup.id,
            "format_version": archive.manifest.format_version,
            "artifact_integrity": integrity,
            "created_at": archive.manifest.created_at,
            "source_version": archive.manifest.source_version,
            "organization_id": archive.manifest.organization_id,
            "contributors": contributors_out,
        }

    async def restore_from_backup(
        self,
        backup_id: UUID,
        *,
        restore_devices: bool = True,
        restore_vlans: bool = True,
        restore_ssids: bool = True,
        restore_users: bool = False,
        restore_automation: bool = True,
        overwrite_existing: bool = False,
        dry_run: bool = True,
        organization_id: UUID | None = None,
        initiated_by_id: UUID | None = None,
        contributors: list[str] | None = None,
        passphrase: str | None = None,
    ) -> RestoreJob:
        """Restore from a recorded backup → creates a RestoreJob.

        ``contributors`` (enterprise backup v2): the subset of manifest
        contributor ids to restore. None restores every contributor in
        the archive; a list restores only those (the rest report
        ``status="skipped"`` in the job report).

        NOTE C4: organization_id is required — restore is always tenant-scoped.
        NOTE H8: the inner restore loop runs atomically. If anything throws
        mid-restore, the partially-applied changes roll back cleanly.
        """
        if organization_id is None:
            raise ValueError("organization_id is required for restore")
        self.org_id = organization_id

        backup = await self.get_backup_for_organization(backup_id, organization_id)
        if not backup:
            raise ValueError(f"Backup {backup_id} not found")
        if backup.status != BackupStatus.COMPLETED:
            raise ValueError(f"Backup {backup_id} is not completed (status: {backup.status})")

        # A vault (full) backup is a complete-instance recovery — always restore users
        # so the operator's logins come back; otherwise the restore is half-useless.
        if backup.include_secrets:
            restore_users = True

        # Create RestoreJob
        job = RestoreJob(
            backup_id=backup.id,
            status="pending",
            restore_devices=restore_devices,
            restore_vlans=restore_vlans,
            restore_ssids=restore_ssids,
            restore_users=restore_users,
            restore_automation=restore_automation,
            overwrite_existing=overwrite_existing,
            dry_run=dry_run,
            initiated_by_id=initiated_by_id,
        )
        self.db.add(job)
        await self.db.commit()
        await self.db.refresh(job)
        job_id = job.id

        import asyncio

        try:
            job.status = "in_progress"
            job.started_at = datetime.now(UTC)
            job.progress = 5
            await self.db.commit()

            # Load backup data (outside the atomic restore txn — read-only).
            raw, _ = await self._load_catalogue_artifact(backup)

            # Parse .fsdn
            header_len = int.from_bytes(raw[:4], "big")
            header = json.loads(raw[4 : 4 + header_len].decode("utf-8"))
            payload = raw[4 + header_len :]

            # Verify checksum
            if hashlib.sha256(payload).hexdigest() != header.get("checksum"):
                raise BackupInputError("Checksum verification failed")

            # Decrypt. A vault (.fsdnvault) is sealed under the operator PASSPHRASE
            # (portable across instances); a config snapshot uses the instance
            # SECRET_KEY. The passphrase is required for a vault restore. Prefer the
            # key_id embedded in the file header (self-describing / portable), falling
            # back to the DB row for legacy archives written before key_id was embedded.
            key_id = header.get("key_id") or backup.encryption_key_id
            if header.get("encrypted") and key_id:
                if backup.include_secrets:
                    if not passphrase:
                        raise BackupInputError(
                            "this is a secure (full) backup — a passphrase is required to restore it"
                        )
                    # A wrong passphrase surfaces as ``cryptography.fernet
                    # .InvalidToken``, whose ``str()`` is the EMPTY STRING. Left
                    # unwrapped it escaped the endpoint's ``except ValueError``
                    # as an unhandled 500 and wrote a blank RestoreJob
                    # .error_message, so a one-character typo during a recovery
                    # read as "the file is corrupt / the server is broken".
                    # restore_fresh_instance_from_vault already wraps the
                    # identical call; the live-instance path never got it.
                    try:
                        payload = BackupEncryption(master_key=passphrase).decrypt(payload, key_id)
                    except ValueError:
                        # _parse_key_id's own diagnostics (malformed key_id,
                        # out-of-range iteration count) name a real defect in the
                        # FILE — do not mask them as a passphrase mistake.
                        raise
                    except Exception as exc:
                        raise BackupInputError(
                            "could not decrypt this backup — wrong passphrase?"
                        ) from exc
                else:
                    payload = self.encryption.decrypt(payload, key_id)

            # Decompress
            if header.get("compressed"):
                payload = _bounded_gunzip(payload)

            config = json.loads(payload.decode("utf-8"))
            job.progress = 30

            # Enterprise chapter Phase 2b: detect v1 vs v2 payload and
            # dispatch through the registered contributors.
            #
            # v1 (legacy monolithic dict, top-level sites/controllers/etc.,
            # no manifest) → wrap as a synthetic v2 archive with a single
            # ``core`` contributor section, preserving backwards
            # compatibility for every .fsdn file on disk taken before
            # this commit landed.
            #
            # v2 (BackupArchive with ``manifest`` key) → parse via
            # Pydantic, which fails fast on shape drift.
            from app.services.backup_contributors import (
                BackupArchive,
                is_legacy_v1_payload,
                wrap_legacy_v1_as_archive,
            )

            if is_legacy_v1_payload(config):
                archive = wrap_legacy_v1_as_archive(
                    config,
                    backup_id=str(backup.id),
                    created_at=backup.created_at or datetime.now(UTC),
                    organization_id=str(organization_id),
                )
            else:
                archive = BackupArchive.model_validate(config)

            held = [entry.id for entry in archive.manifest.contributors]
            left_out = {
                *(archive.manifest.omitted_contributors or []),
                *(backup.omitted_contributors or []),
            }
            unknown = [cid for cid in contributors or [] if cid not in {*held, *left_out}]
            if unknown:
                # Nothing was restored for it, and the job ended as completed (E1678).
                raise BackupInputError(
                    f"This backup has no part named {', '.join(cid[:40] for cid in unknown[:5])}. "
                    f"It has: {', '.join(held) or 'none'}."
                )

            # Capture the pre-restore rollback slot (Cisco-DNA-style undo)
            # BEFORE applying any writes. Operators can later restore the
            # slot via the catalog UI to undo a botched restore. Dry runs
            # don't write, so they skip the slot.
            #
            # SECURITY/SAFETY (backup restore): a real
            # restore mutates live config across every contributor. If the
            # rollback slot can't be captured, there is NO undo for a
            # botched restore. Per ``capture_rollback_slot``'s documented
            # contract (v1 is strict), we REFUSE to proceed rather than
            # silently performing a destructive, irreversible restore.
            # This raises BEFORE any contributor savepoint commits (the
            # dispatch loop below has not run yet), so the outer handler
            # rolls back cleanly and marks the job failed with a clear
            # no-undo reason — leaving live state untouched.
            if not dry_run:
                try:
                    from app.services.backup_contributors import (
                        capture_rollback_slot,
                    )

                    await capture_rollback_slot(
                        self.db,
                        organization_id=organization_id,
                        restore_job=job,
                        created_by_id=initiated_by_id,
                    )
                except BackupInputError as exc:
                    raise _no_undo_point(exc) from None
                except Exception as exc:
                    logger.error(
                        "Pre-restore rollback capture failed for RestoreJob %s (%s); "
                        "refusing to proceed without undo support",
                        job.id,
                        type(exc).__name__,
                    )
                    raise BackupRecoveryError(
                        "Pre-restore rollback snapshot could not be captured; "
                        "refusing to perform a destructive restore without an "
                        "undo point. Resolve the snapshot failure and retry."
                    ) from None
            job.progress = 40

            restore_options = {
                "overwrite_existing": overwrite_existing,
                "restore_devices": restore_devices,
                "restore_users": restore_users,
                "restore_automation": restore_automation,
                # Vault restore: contributors restore secret fields (logins, creds) and
                # RE-ENCRYPT them under THIS instance's SECRET_KEY (the payload arrived
                # decrypted-then-passphrase-sealed). Ignored by config-snapshot restores.
                "include_secrets": backup.include_secrets,
            }

            # NOTE H8 (per-module independence per audit-locked scope):
            # the contributor dispatch creates per-contributor savepoints
            # internally (begin_nested per contributor). A single
            # contributor's failure rolls back ONLY its own writes; the
            # next contributor proceeds. The outer session-level
            # transaction (containing the RestoreJob row updates) still
            # survives any contributor-level failure.
            result = await self._dispatch_restore_via_contributors(
                archive,
                organization_id=organization_id,
                dry_run=dry_run,
                restore_options=restore_options,
                selected_contributors=contributors,
                omitted_contributors=backup.omitted_contributors,
            )
            job.progress = 90

            # Finalize. The result shape is now {contributors:[...], summary:{...}}
            # rather than the old per-model dict, but the UI's restore-
            # detail page already renders structured JSON so the change
            # is forward-compatible.
            if dry_run:
                job.dry_run_report = result
            else:
                job.restore_log = result
            summary = result.get("summary", {})
            job.items_restored = summary.get("total_created", 0) + summary.get("total_updated", 0)
            # Deliberately preserved records are skips, not failed writes.
            # Some module failures have no reliable record count; their status
            # and errors still fail the job even when items_failed is zero.
            job.items_failed = sum(
                sum(section.get("skipped", {}).values())
                for section in result.get("contributors", [])
                if section.get("status") in {"error", "schema_mismatch"}
            )
            failed = bool(summary.get("contributors_failed", 0) or summary.get("total_errors", 0))
            job.status = "failed" if failed else "completed"
            job.error_message = (
                (
                    "Restore preview found errors; no configuration was applied. Review the contributor report."
                    if dry_run
                    else "Restore finished with errors. Other sections may have been applied; "
                    "review the contributor report before retrying."
                )
                if failed
                else None
            )
            job.completed_at = datetime.now(UTC)
            job.progress = 100
            await self.db.commit()
            await self.db.refresh(job)
            return job

        except Exception as e:
            # NOTE H8: rollback any pending writes (including the failed
            # SAVEPOINT) before we update the job to "failed".
            await self.db.rollback()
            job.status = "failed"
            job.error_message = reply_text(
                backup_failure_detail(
                    e,
                    "Backup restore failed; review archive and destination access before retrying.",
                )
            )
            job.completed_at = datetime.now(UTC)
            self.db.add(job)
            await self.db.commit()
            raise
        except asyncio.CancelledError:
            # A cancellation is no Exception: the job stayed in_progress for good while
            # the monthly validation reported a timeout (baseline B21).
            await self._close_cancelled_restore_job(job_id, dry_run=dry_run)
            raise

    def _fresh_session(self) -> AsyncSession:
        """A session of its own on this one's engine."""
        return AsyncSession(self.db.bind, expire_on_commit=False)

    async def _close_cancelled_restore_job(self, job_id: UUID, *, dry_run: bool) -> None:
        """Mark a restore job that was cancelled before it finished as failed, in a fresh
        short transaction: this session's connection can be mid-statement. Bounded, and
        never raises: the cancellation is what the caller propagates."""
        import asyncio

        from sqlalchemy import update

        message = (
            "The restore preview was stopped before it finished (timed out or cancelled). "
            "No configuration was applied."
            if dry_run
            else "The restore was stopped before it finished (timed out or cancelled). "
            "Review the configuration before retrying."
        )
        try:
            async with asyncio.timeout(10):
                async with self._fresh_session() as fresh:
                    await fresh.execute(
                        update(RestoreJob)
                        .where(
                            RestoreJob.id == job_id,
                            RestoreJob.status.in_(("pending", "in_progress")),
                        )
                        .values(
                            status="failed",
                            error_message=message,
                            completed_at=datetime.now(UTC),
                        )
                    )
                    await fresh.commit()
        except Exception as exc:
            logger.warning(
                "Restore job %s was cancelled and could not be marked failed (%s)",
                job_id,
                type(exc).__name__,
            )

    async def restore_fresh_instance_from_vault(
        self,
        file_bytes: bytes,
        *,
        passphrase: str,
        org_name: str | None = None,
        vault: FreshVault | None = None,
        undo_point: UUID | None = None,
    ) -> dict[str, Any]:
        """First-install restore: rebuild a fresh instance from an uploaded ``.fsdnvault``.

        Drives the setup wizard's "Restore from Backup" branch (no org / no admin exists
        yet). Decrypts the file with the operator passphrase — the salt rides in the
        header, so NO origin DB row is needed — recreates the Organization with its
        ORIGINAL id (orgs are never inside a backup; matching the id means the archive's
        org-scoped records are accepted instead of rejected as cross-tenant), then
        restores every contributor INCLUDING secrets, re-keyed onto THIS instance. The
        restored super_admin makes setup complete and the operator's old login works.

        ``vault`` is the file as :meth:`parse_fresh_vault` already read it. An
        organization this instance already holds is overwritten only with
        ``undo_point``, the snapshot :func:`capture_first_install_undo_point` took of
        it first (row 55).
        """
        from app.models.core import Organization, User, UserRole

        if vault is None:
            vault = await self.parse_fresh_vault(file_bytes, passphrase=passphrase)
        archive, org_id = vault.archive, vault.organization_id

        # A partial first-install restore can create an administrator and
        # close the setup gate before the remaining modules are recovered.
        # Keep every database change, including the organization, in one
        # savepoint so a failed contributor leaves this setup retryable.
        async with self.db.begin_nested():
            # 3. Recreate the Organization with its ORIGINAL id (so records match). The org
            # row itself is never inside a backup, so name/slug are synthesized — a unique
            # slug is derived from the preserved id (the operator can rename it later).
            existing_org = (
                await self.db.execute(
                    select(Organization).where(
                        Organization.id == org_id, Organization.deleted_at.is_(None)
                    )
                )
            ).scalar_one_or_none()
            if existing_org is not None and undo_point is None:
                # This instance already holds the organization: the restore below
                # overwrites its records, and with no snapshot taken first nothing
                # could put them back (row 55).
                raise BackupRecoveryError(
                    "This instance already holds the backup's organization and no undo "
                    "snapshot of it was taken; no setup changes were committed. Retry "
                    "the restore."
                )
            if existing_org is None:
                self.db.add(
                    Organization(
                        id=org_id,
                        name=(org_name or "Restored Organization"),
                        slug=f"restored-{str(org_id).replace('-', '')[:16]}",
                    )
                )
                await self.db.flush()
            self.org_id = org_id

            # 4. Restore everything, re-keyed onto this instance.
            result = await self._dispatch_restore_via_contributors(
                archive,
                organization_id=org_id,
                dry_run=False,
                restore_options={
                    "include_secrets": True,
                    "restore_users": True,
                    "restore_devices": True,
                    "overwrite_existing": True,
                },
                selected_contributors=None,
            )
            summary = result.get("summary", {})
            if summary.get("contributors_failed", 0) or summary.get("total_errors", 0):
                raise BackupRecoveryError(
                    "Vault restore did not complete; no setup changes were committed. "
                    "Check required modules and archive compatibility before retrying."
                )
            await self.db.flush()
            administrator = await self.db.scalar(
                select(User.id)
                .where(
                    User.organization_id == org_id,
                    User.role == UserRole.SUPER_ADMIN,
                    User.is_active.is_(True),
                    User.deleted_at.is_(None),
                )
                .limit(1)
            )
            if administrator is None:
                raise BackupRecoveryError(
                    "Vault restore did not include an active administrator; no setup "
                    "changes were committed. Choose a full backup containing an active "
                    "super administrator before retrying."
                )
        return {"organization_id": str(org_id), "result": result}

    async def parse_fresh_vault(self, file_bytes: bytes, *, passphrase: str) -> FreshVault:
        """Read a first-install ``.fsdnvault``: decrypt it and find the organization its
        records belong to. Writes nothing, so the setup route can snapshot an
        organization this instance already holds before it takes the bootstrap lock
        (row 55)."""
        from app.services.backup_contributors import (
            BackupArchive,
            is_legacy_v1_payload,
            wrap_legacy_v1_as_archive,
        )

        # 1. Parse + decrypt (key_id from the self-describing header — portable).
        if len(file_bytes) < 4:
            raise BackupInputError("not a FreeSDN backup file")
        header_len = int.from_bytes(file_bytes[:4], "big")
        try:
            header = json.loads(file_bytes[4 : 4 + header_len].decode("utf-8"))
        except Exception as exc:
            raise BackupInputError("unrecognized backup file") from exc
        payload = file_bytes[4 + header_len :]
        if hashlib.sha256(payload).hexdigest() != header.get("checksum"):
            raise BackupInputError("checksum verification failed — the file is corrupt")
        if not header.get("secrets"):
            raise BackupInputError(
                "this is a config snapshot (.fsdn), not a full backup — first-install "
                "restore needs a secure .fsdnvault that carries your accounts + credentials"
            )
        if header.get("encrypted"):
            key_id = header.get("key_id")
            if not key_id:
                raise BackupInputError(
                    "encrypted file is missing its key descriptor — cannot restore"
                )
            if not passphrase:
                raise BackupInputError("a passphrase is required to restore a secure backup")
            # PBKDF2 is a synchronous CPU burn and this handler is
            # unauthenticated (only "no super_admin exists yet" gates it), so a
            # derive run inline stalls the whole event loop — /health, the setup
            # wizard and the frontend all stop being served for its duration.
            # _PBKDF2_ITERATIONS_MAX caps how long that can be; running it on a
            # worker thread keeps even a legitimate 600k derive off the loop.
            try:
                payload = await anyio.to_thread.run_sync(
                    BackupEncryption(master_key=passphrase).decrypt, payload, key_id
                )
            except ValueError:
                # Malformed / out-of-range key_id: _parse_key_id's message names
                # the actual problem with the file. Reporting it as a passphrase
                # mistake would send the operator chasing the wrong thing.
                raise
            except Exception as exc:
                raise BackupInputError("could not decrypt — wrong passphrase?") from exc
        if header.get("compressed"):
            payload = _bounded_gunzip(payload)
        config = json.loads(payload.decode("utf-8"))

        archive = (
            wrap_legacy_v1_as_archive(
                config,
                backup_id=str(header.get("backup_id") or ""),
                created_at=datetime.now(UTC),
                organization_id="",
            )
            if is_legacy_v1_payload(config)
            else BackupArchive.model_validate(config)
        )

        # 2. Find the original org id (every org-scoped record carries it). In the
        # assembled archive each contributor section IS its flat data dict
        # ({users, sites, controllers, ...}); tolerate a ContributorPayload too.
        core = archive.contributors.get("core")
        if hasattr(core, "data"):
            core_data = core.data or {}
        elif isinstance(core, dict):
            core_data = core
        else:
            core_data = {}
        org_id: UUID | None = None
        for key in ("users", "sites", "controllers"):
            for rec in core_data.get(key, []):
                oid = rec.get("organization_id")
                if oid:
                    try:
                        org_id = UUID(str(oid))
                    except (ValueError, TypeError):
                        continue
                    break
            if org_id is not None:
                break
        if org_id is None:
            raise BackupInputError("backup contains no organization-scoped data to restore")
        return FreshVault(archive=archive, organization_id=org_id)

    async def _restore_data(
        self,
        data: dict[str, Any],
        *,
        dry_run: bool,
        overwrite_existing: bool,
        restore_devices: bool,
        restore_users: bool,
        restore_automation: bool = True,
        include_secrets: bool = False,
    ) -> dict[str, Any]:
        """Restore sites, credentials and their consumers in dependency order.

        NOTE H4: organization_id is forced to ``self.org_id`` on every insert.
        Records whose stored organization_id doesn't match are REJECTED
        (not silently rewritten — the rewriter policy is risky because it
        masks restore-into-wrong-tenant mistakes).
        NOTE H8: caller wraps this in ``self.db.begin()`` so a half-applied
        restore rolls back cleanly.
        """
        # NOTE C4/H3: Organization is intentionally excluded from the restore
        # map. A restore must NEVER create or modify Organization rows.
        from app.models import Controller, Credential, Device, Site, User, UserRole, UserSiteAccess
        from app.models.automation import AutomationRuleRecord
        from app.models.sso import SSOProvider
        from app.services.backup_contributors.account_security import (
            UNLIMITED_ROLES,
            administrator_bits,
            destination_fields,
            left_out_fields,
            merge_existing_user,
            require_administrator_survivors,
            require_same_provider_security,
            validate_snapshot,
            without_left_out,
        )
        from app.services.backup_contributors.account_security_codec import (
            AccountSecurityFormatError,
        )
        from app.services.backup_contributors.restore_helpers import (
            controller_serves_site,
            kept_login_note,
            with_kept_logins,
        )
        from app.services.backup_contributors.row_order import REFERRED_TO, lock_in_order
        from app.services.backup_contributors.vault_settings import VAULT_LEFT_OUT, record_name

        if self.org_id is None:
            raise ValueError("BackupService.org_id must be set before _restore_data")

        security_restore = include_secrets and restore_users
        if security_restore:
            data = {**data, **validate_snapshot(data, self.org_id)}
        if restore_users and not dry_run:
            # Configuration profile restore also locks User rows after Sites;
            # join lifecycle coordination before either class of resource lock.
            from app.core.user_lifecycle import try_lock_user_lifecycle

            if not await try_lock_user_lifecycle(self.db):
                raise AccountSecurityFormatError(
                    "Account lifecycle changes are in progress. No core restore changes were applied; retry the vault restore."
                )
        preserved_destination_users: set[UUID] = set()
        administrator_transitions: list[tuple[bool, bool, bool, bool]] = []
        administrators_deleted_here: list[tuple[bool, bool]] = []

        # NOTE H4/H5: identical blocked-field set on BOTH update and insert.
        # A config-snapshot restore blocks identity/secret fields (they're never in the
        # payload anyway). A VAULT restore (include_secrets) intentionally restores them
        # so old logins survive — controller ``config`` secrets are RE-ENCRYPTED under
        # THIS instance's key in the loop below before they touch the DB.
        #: Columns a NON-SECRET (.fsdn config-only) restore must never write.
        #:
        #: A config-only export deliberately emits credential rows with every
        #: secret column set to literal None, so device foreign keys still
        #: resolve -- see _cred_secret() and the test at
        #: tests/services/test_backup_credential_vault.py:174-182, which states
        #: the intent as "only the secrets are withheld".
        #:
        #: The overwrite branch below does setattr(existing, k, v) for every key
        #: not blocked here. So restoring yesterday's config snapshot with
        #: "Overwrite existing" wrote those Nones straight over the live
        #: ciphertext: SSH private keys, API keys, tokens, certificates and SNMP
        #: communities for every credential in the org, with the job reporting
        #: credentials: {updated: N} and completing green. The operator's next
        #: device poll fails everywhere and the secrets are unrecoverable.
        #:
        #: Every MODULE contributor already guards exactly this -- firewall
        #: passes {"credentials"}, voip {"voicemail_pin"}, cameras and network
        #: their own sets -- but the core restore, which owns the credentials
        #: table itself, did not. Blocking by column NAME across every table is
        #: the correct conservative rule here: in a no-secrets restore, a secret
        #: column carries None by construction, so it must never be written.
        #: Reuses the module-level CREDENTIAL_SECRET_FIELDS rather than a second
        #: copy, so a secret column added to the model is blocked here the moment
        #: it is added there. test_every_secret_column_is_covered already pins
        #: that list against the model.
        _BLOCKED_FIELDS = (
            {"id", "organization_id"}
            if include_secrets
            else {
                "id",
                "hashed_password",
                "password_hash",
                "role",
                "is_superuser",
                "mfa_secret",
                "organization_id",
                *CREDENTIAL_SECRET_FIELDS,
            }
        )

        _BLOCKED_FIELDS |= {"created_at", "updated_at", "created_by", "updated_by", "deleted_at"}
        # No export of ours has it (``_NOT_EXPORTED``); a file made by hand could.
        _BLOCKED_FIELDS |= {"voip_zero_touch_provisioning"}

        user_profile_fields = {"full_name", "language", "preferences"}
        user_create_fields = user_profile_fields | {"email", "username"}

        # A login the archive lacks stays with the address it was entered for, as in every
        # module (``StoredLogin``): the address in the file never gets the password of today.
        logins = {Controller: [CONTROLLER_LOGIN], Credential: [_CREDENTIAL_LOGIN]}
        redacted = {} if include_secrets else _CORE_REDACTED

        result: dict[str, Any] = {}
        restore_map = [
            ("sites", Site),
            # Restore dependencies before consumers in both preview and apply.
            ("credentials", Credential),
            ("controllers", Controller),
        ]
        if restore_automation:
            # They reference only the organization, so ordering against the rest does
            # not matter. Switched off, the current rules stay as they are (E458).
            restore_map.append(("automation_rules", AutomationRuleRecord))
        if restore_devices:
            restore_map.append(("devices", Device))
        if restore_users:
            if security_restore:
                restore_map.append(("sso_providers", SSOProvider))
            restore_map.append(("users", User))
            # AFTER users: a grant's user_id references the row restored above.
            # Gated on restore_users for the same reason — restoring grants for
            # users that were not restored would either dangle or, worse, apply
            # one org's access model to another instance's accounts.
            restore_map.append(("user_site_access", UserSiteAccess))

        from types import SimpleNamespace

        from sqlalchemy import Uuid

        from app.models.enterprise import SiteGroup

        if not dry_run:
            named = {key: data.get(key) for key, _ in restore_map}
            if security_restore:
                named["deleted_sites"] = data["deleted_sites"]
            await lock_in_order(self.db, named, self.org_id)

        # Loaded rows are refreshed, and application holds both resource and
        # parent rows through the surrounding contributor transaction. Preview
        # is advisory and revalidates without locks when actually applied.
        loaded: dict[tuple[Any, UUID], Any] = {}
        accepted: dict[tuple[Any, UUID], Any] = {}
        moved_controllers: set[UUID] = set()

        async def load(model: Any, identifier: Any) -> Any:
            if identifier is None:
                return None
            identity = identifier if isinstance(identifier, UUID) else UUID(str(identifier))
            key = (model, identity)
            if key not in loaded:
                query = (
                    select(model)
                    .where(model.id == identity)
                    .execution_options(populate_existing=True)
                )
                if not dry_run:
                    query = query.with_for_update(key_share=model in REFERRED_TO)
                loaded[key] = (await self.db.execute(query)).scalars().first()
            return loaded[key]

        # Sites the archive has as deleted, for a grant still names them. The grant opens
        # nothing and keeps its user limited: without it the account would come back with
        # every site. Only grants may refer to a deleted site.
        deleted_sites: set[UUID] = set()

        async def owned(model: Any, row: Any) -> bool:
            if row is None or getattr(row, "deleted_at", None) is not None:
                return False
            if model in (Controller, Device):
                return await owned(Site, await load(Site, row.site_id))
            if model is UserSiteAccess:
                return (
                    await site_is_deleted(row.site_id)
                    or await owned(Site, await load(Site, row.site_id))
                ) and await owned(User, await load(User, row.user_id))
            return getattr(row, "organization_id", None) == self.org_id

        async def reference(model: Any, identifier: Any) -> Any:
            if identifier is None:
                return None
            identity = identifier if isinstance(identifier, UUID) else UUID(str(identifier))
            key = (model, identity)
            if key in accepted:
                return accepted[key]
            row = await load(model, identity)
            return row if await owned(model, row) else None

        live = {site.get("id") for site in data.get("sites", [])}
        for record in data["deleted_sites"] if security_restore else ():
            identity = UUID(record["id"])
            stored = await load(Site, identity)
            if stored is None and record["id"] in live:
                # Deleted while the vault was made, which then named it twice. Its live
                # entry is restored below, and the grant refers to that.
                continue
            if stored is not None and stored.organization_id != self.org_id:
                raise AccountSecurityFormatError(
                    "Account-security destination ownership conflicts with the archive."
                )
            if stored is None and not dry_run:
                self.db.add(
                    Site(
                        id=identity,
                        organization_id=self.org_id,
                        name=record["name"],
                        slug=record["slug"],
                        deleted_at=datetime.fromisoformat(record["deleted_at"]),
                    )
                )
                await self.db.flush()
            deleted_sites.add(identity)

        async def foreign(model: Any, identifier: Any) -> bool:
            """A stored row of another organization, unlike one deleted or absent here."""
            row = await load(model, identifier)
            if row is not None and model in (Controller, Device):
                row = await load(Site, row.site_id)
            return row is not None and getattr(row, "organization_id", None) != self.org_id

        async def deleted_here(model: Any, identifier: Any) -> bool:
            """A record of this organization that was deleted on this system."""
            row = await load(model, identifier)
            return (
                row is not None
                and row.deleted_at is not None
                and not await foreign(model, identifier)
            )

        async def site_is_deleted(site_id: Any) -> bool:
            """A site deleted on this system, or one this archive brings as deleted."""
            identity = UUID(str(site_id))
            if await load(Site, identity) is None:
                return identity in deleted_sites
            return await deleted_here(Site, identity)

        async def grant_has_nothing_to_restore(site_id: Any, user_id: Any) -> bool:
            """A grant of an account deleted here, or of one that was here before, on a
            deleted site.

            It opens nothing. The account keeps its own if it has one, and does not become
            limited to nothing by the archive's if it was given every site since. An account
            this restore creates gets it: without a grant it would reach every site.
            """
            return await deleted_here(User, user_id) or (
                await site_is_deleted(site_id) and await owned(User, await load(User, user_id))
            )

        def opens_here(secret: Any) -> bool:
            """False only for a ciphertext this instance's key does not open."""
            from app.core.crypto import decrypt_credential, is_encrypted

            if isinstance(secret, str) and is_encrypted(secret):
                try:
                    decrypt_credential(secret)
                except ValueError:
                    return False
            return True

        async def grants_here(user_id: UUID) -> list[Any]:
            """Site, level and the deletion of the site, for every grant the account has."""
            query = (
                select(UserSiteAccess.site_id, UserSiteAccess.access_level, Site.deleted_at)
                .join(Site, Site.id == UserSiteAccess.site_id)
                .where(UserSiteAccess.user_id == user_id)
            )
            return list((await self.db.execute(query)).all())

        def serves(controller: Any, site_id: Any) -> bool:
            config = getattr(controller, "config", None)
            return controller_serves_site(controller.site_id, config, site_id)

        async def known_site_mappings(mappings: Any) -> dict[str, Any]:
            """The mappings to a site of this organization. A deleted site is in no
            archive, and discovery cannot put a device in a site that does not exist."""
            kept = {}
            for upstream, target in (mappings if isinstance(mappings, dict) else {}).items():
                try:
                    site = accepted.get((Site, UUID(str(target)))) or await load(Site, target)
                except ValueError:
                    continue
                if site is not None and not await foreign(Site, target):
                    kept[upstream] = target
            return kept

        for key, model_cls in restore_map:
            columns = {prop.key: prop.columns[0] for prop in model_cls.__mapper__.column_attrs}
            uuid_columns = {
                field
                for field, column in columns.items()
                if isinstance(column.type, Uuid) and column.type.as_uuid
            }
            records = data.get(key, [])
            seen: set[UUID] = set()
            created = 0
            updated = 0
            skipped = 0
            rejected_org = 0
            # Reported apart from another organization's records: E330, E340.
            rejected_deleted = 0
            rejected_parent = 0
            credentials_missing = 0
            controllers_missing = 0
            # Names for the report (E614, E617): what the backup could not open, kept as it
            # is here or missing now; what was deleted here; who lost the last site limit.
            login_kept: list[str] = []
            login_missing: list[str] = []
            deleted_names: list[str] = []
            unlimited_here: list[str] = []
            # One sentence per record that kept its login and has another address in the file.
            address_kept: list[str] = []

            for record in records:
                # Only explicit vault recovery can reinstate account access.
                # Config snapshots may carry old grants, but must not undo
                # current permission decisions or activate imported profiles.
                if model_cls is UserSiteAccess and not include_secrets:
                    skipped += 1
                    continue
                # JSON carries UUIDs as strings, whereas mapped UUID columns
                # expect UUID objects. Bulk INSERT RETURNING correlates these
                # identities in Python; implicit driver coercion is insufficient.
                # Convert only mapped columns, leaving JSON payloads untouched.
                portable_security_record = dict(record)
                record = dict(record)
                try:
                    for field in uuid_columns:
                        value = record.get(field)
                        if value is None or isinstance(value, UUID):
                            continue
                        if not isinstance(value, str):
                            raise ValueError("Invalid archived UUID")
                        record[field] = UUID(value)
                except ValueError:
                    skipped += 1
                    continue

                # Vault restore: the controller ``config`` arrived with its secret fields
                # DECRYPTED inside the passphrase-sealed payload. Re-encrypt those fields
                # INDIVIDUALLY under THIS instance's SECRET_KEY (matching how the live app
                # stores them) so plaintext creds never land in the DB and the controller
                # decrypts on this instance.
                if (
                    include_secrets
                    and model_cls is Controller
                    and isinstance(record.get("config"), dict)
                ):
                    from app.core.crypto import encrypt_credential, is_encrypted

                    cfg = dict(record["config"])
                    for k in CONTROLLER_SECRET_CONFIG_KEYS:
                        v = cfg.get(k)
                        if isinstance(v, str) and v and not is_encrypted(v):
                            cfg[k] = encrypt_credential(v)
                    record = {**record, "config": cfg}

                # Same treatment for the credential vault, whose secrets are
                # top-level COLUMNS rather than a config dict. They arrived
                # decrypted inside the passphrase-sealed payload; re-encrypt each
                # under THIS instance's SECRET_KEY so plaintext never reaches the
                # database.
                if include_secrets and model_cls is Credential:
                    from app.core.crypto import encrypt_credential, is_encrypted

                    fixed = dict(record)
                    for field in CREDENTIAL_SECRET_FIELDS:
                        v = fixed.get(field)
                        if isinstance(v, str) and v and not is_encrypted(v):
                            fixed[field] = encrypt_credential(v)
                    record = fixed
                elif include_secrets and key == "automation_rules" and record.get("actions"):
                    from app.api.v1.endpoints.automation import _sealed_actions

                    record = {**record, "actions": _sealed_actions(record["actions"])}

                # NOTE H4: reject any record claiming a foreign org.
                rec_org = record.get("organization_id")
                if rec_org and str(rec_org) != str(self.org_id):
                    rejected_org += 1
                    skipped += 1
                    continue

                pk = record.get("id")
                if not pk:
                    skipped += 1
                    continue

                if pk in seen:
                    raise ValueError("Core restore contains duplicate resource identifiers.")
                seen.add(pk)
                existing = await load(model_cls, pk)
                if model_cls is UserSiteAccess and await grant_has_nothing_to_restore(
                    getattr(existing, "site_id", record.get("site_id")),
                    getattr(existing, "user_id", record.get("user_id")),
                ):
                    # One site deleted since the backup refused every account.
                    if record.get("site_id") not in deleted_sites:
                        rejected_deleted += 1
                    skipped += 1
                    continue
                if existing is not None and not await owned(model_cls, existing):
                    from_elsewhere = await foreign(model_cls, pk)
                    if (
                        security_restore
                        and model_cls in (User, UserSiteAccess, SSOProvider)
                        and (from_elsewhere or model_cls is not User)
                    ):
                        raise AccountSecurityFormatError(
                            "Account-security destination ownership conflicts with the archive."
                        )
                    if from_elsewhere:
                        rejected_org += 1
                    else:
                        # One account deleted since the backup refused every account (E617).
                        rejected_deleted += 1
                        deleted_names.append(record_name(record))
                        if security_restore and model_cls is User:
                            administrators_deleted_here.append(
                                administrator_bits(record["is_active"], record["role"])
                            )
                    skipped += 1
                    continue
                # A value the source could not open. An account can also lack a second
                # factor it never finished setting up, which nobody misses.
                lost_secret = bool(
                    "mfa_secret" in left_out_fields(record)
                    if model_cls is User
                    else include_secrets and record.get(VAULT_LEFT_OUT)
                )
                marks = list(record.get(VAULT_LEFT_OUT) or ()) if model_cls in logins else []
                if model_cls is Controller:
                    if isinstance(record.get("config"), dict):
                        if not include_secrets:
                            # A config snapshot has no ``config``. One that somebody wrote
                            # into the file brings no login.
                            record["config"] = _CORE_REDACTED["config"](record["config"])
                        for k in CONTROLLER_SECRET_CONFIG_KEYS:
                            # A vault made before 27.01 carries a Proxmox token secret
                            # under the key of the system that made it (E331). One that
                            # cannot be opened here is no secret, and the start-up key
                            # check would refuse a system that has only such ones.
                            if not opens_here(record["config"].get(k)):
                                del record["config"][k]
                                marks.append(["config", k])
                                lost_secret = True
                        if "site_mappings" in record["config"]:
                            record["config"]["site_mappings"] = await known_site_mappings(
                                record["config"]["site_mappings"]
                            )
                    elif existing is None and record.get("site_mappings"):
                        # A config snapshot has no ``config`` (it holds the login), only
                        # the mappings: without them the devices of a mapped site have
                        # no controller to belong to.
                        record["config"] = {
                            "site_mappings": await known_site_mappings(record["site_mappings"])
                        }
                another: dict[str, Any] = {}
                has_a_login = model_cls not in logins
                if existing is not None and overwrite_existing and model_cls in logins:
                    written = {
                        k: v for k, v in record.items() if k in columns and k not in _BLOCKED_FIELDS
                    }
                    values, another, marked_stays = with_kept_logins(
                        existing,
                        written,
                        logins[model_cls],
                        redacted,
                        marks,
                        None if include_secrets else record.get(LOGIN_FINGERPRINTS),
                    )
                    has_a_login = marked_stays
                    record = {k: v for k, v in record.items() if k not in written} | values

                # Validate effective references, including values retained when
                # overwrite is disabled. A payload claim alone never authorizes
                # a rejected parent or another tenant's existing resource.
                def value(
                    field: str, row: Any = existing, archived: dict[str, Any] = record
                ) -> Any:
                    if (row is None or overwrite_existing) and field in archived:
                        return archived[field]
                    return getattr(row, field, None) if row is not None else None

                async def gone(credential_id: Any) -> bool:
                    """A credential deleted, or in no archive and not here."""
                    return await reference(Credential, credential_id) is None and not (
                        await foreign(Credential, credential_id)
                    )

                refs_valid = True
                foreign_parent = False
                if model_cls in (Controller, Device, Credential):
                    site_id = value("site_id")
                    site = await reference(Site, site_id)
                    refs_valid = site is not None or (model_cls is Credential and site_id is None)
                    foreign_parent = site is None and await foreign(Site, site_id)
                    if model_cls in (Controller, Device) and refs_valid:
                        # A credential may be deleted while a device still names it, and
                        # it may be one of another site: the app allows both, so neither
                        # may cost the operator the device (E330).
                        if (
                            (existing is None or overwrite_existing)
                            and record.get("credential_id") is not None
                            and await gone(record["credential_id"])
                        ):
                            credentials_missing += 1
                            if existing is None:
                                record["credential_id"] = None
                            else:
                                del record["credential_id"]  # keeps the one it has now
                        credential_id = value("credential_id")
                        if credential_id is not None and await foreign(Credential, credential_id):
                            refs_valid, foreign_parent = False, True
                        if model_cls is Device and value("controller_id") is not None:
                            controller = await reference(Controller, value("controller_id"))
                            if controller is None:
                                refs_valid = False
                                if await foreign(Controller, value("controller_id")):
                                    foreign_parent = True
                            elif (existing is None or overwrite_existing) and not serves(
                                controller, site_id
                            ):
                                # Its site is no longer mapped to the controller. The device
                                # is there all the same, so it comes back without it.
                                controllers_missing += 1
                                current = await reference(
                                    Controller, getattr(existing, "controller_id", None)
                                )
                                if current is not None and serves(current, site_id):
                                    del record["controller_id"]  # keeps the one it has now
                                else:
                                    record["controller_id"] = None
                elif model_cls is UserSiteAccess:
                    refs_valid = (
                        await site_is_deleted(value("site_id"))
                        or await reference(Site, value("site_id")) is not None
                    ) and await reference(User, value("user_id")) is not None
                elif model_cls is Site and value("site_group_id") is not None:
                    refs_valid = await reference(SiteGroup, value("site_group_id")) is not None
                elif model_cls is User and include_secrets and value("sso_provider_id") is not None:
                    refs_valid = await reference(SSOProvider, value("sso_provider_id")) is not None
                if not refs_valid:
                    if security_restore and model_cls in (User, UserSiteAccess, SSOProvider):
                        raise AccountSecurityFormatError(
                            "Account-security restore requires every referenced parent."
                        )
                    if foreign_parent:
                        rejected_org += 1
                    else:
                        rejected_parent += 1
                    skipped += 1
                    continue
                if (
                    security_restore
                    and model_cls is UserSiteAccess
                    and record.get("user_id") in preserved_destination_users
                ):
                    skipped += 1
                    continue
                if existing is None and model_cls is UserSiteAccess:
                    # ix_user_site_access_user_site is UNIQUE on (user_id,
                    # site_id). A grant re-created by hand after the backup has
                    # the same pair under a DIFFERENT id, so inserting the
                    # archived row raises at flush — and that takes the whole
                    # core section down with it, not just this record. Match on
                    # the unique key as well as the pk.
                    query = (
                        select(UserSiteAccess)
                        .where(
                            UserSiteAccess.user_id == record.get("user_id"),
                            UserSiteAccess.site_id == record.get("site_id"),
                        )
                        .execution_options(populate_existing=True)
                    )
                    if not dry_run:
                        query = query.with_for_update()
                    existing = (await self.db.execute(query)).scalars().first()
                    if existing is not None and not await owned(model_cls, existing):
                        rejected_org += 1
                        skipped += 1
                        continue
                if security_restore and model_cls in (User, SSOProvider):
                    portable = portable_security_record
                    if model_cls is SSOProvider and existing is not None:
                        require_same_provider_security(portable, existing)
                        portable = without_left_out(portable)
                    elif model_cls is User:
                        if (existing is None or overwrite_existing) and portable[
                            "sso_provider_id"
                        ] is not None:
                            # The incoming archive can be internally unique yet
                            # collide with a different destination account. Check
                            # preview and apply without transferring that identity.
                            # Apply already owns lifecycle coordination; the DB
                            # unique index also covers independent legacy writers.
                            collision = await self.db.scalar(
                                select(User.id)
                                .where(
                                    User.sso_provider_id == UUID(portable["sso_provider_id"]),
                                    User.external_id == portable["external_id"],
                                    User.deleted_at.is_(None),
                                    User.id != pk,
                                )
                                .limit(1)
                            )
                            if collision is not None:
                                raise AccountSecurityFormatError(
                                    "External identity already belongs to another destination account; "
                                    "an explicit authenticated account migration is required."
                                )
                        if existing is None:
                            portable = {**portable, "token_version": portable["token_version"] + 1}
                        elif overwrite_existing:
                            # A grant on a site deleted here reaches nothing: neither one
                            # the archive still has nor one that is only here (E329) is a
                            # conflict.
                            archived_grants = {
                                (row["site_id"], row["access_level"])
                                for row in data["user_site_access"]
                                if row["user_id"] == str(existing.id)
                                and not await grant_has_nothing_to_restore(
                                    row["site_id"], existing.id
                                )
                            }
                            current_grants = {
                                (str(site), level)
                                for site, level, deleted_at in await grants_here(existing.id)
                                if deleted_at is None
                            }
                            portable = merge_existing_user(
                                portable, existing, current_grants, archived_grants
                            )
                        else:
                            preserved_destination_users.add(existing.id)
                        if (
                            existing is not None
                            and existing.role not in UNLIMITED_ROLES
                            and any(
                                row["user_id"] == str(existing.id)
                                for row in data["user_site_access"]
                            )
                            and not await grants_here(existing.id)
                        ):
                            # The backup limits it to a site that is deleted here, and here
                            # nothing limits it any more. The restore changes neither.
                            unlimited_here.append(record_name(portable))
                    record = destination_fields(portable, provider=model_cls is SSOProvider)
                    if model_cls is User and (existing is None or overwrite_existing):
                        before_bits = (
                            administrator_bits(existing.is_active, existing.role)
                            if existing
                            else (False, False)
                        )
                        after_bits = administrator_bits(record["is_active"], record["role"])
                        administrator_transitions.append((*before_bits, *after_bits))
                    for field in uuid_columns:
                        if record.get(field) is not None:
                            record[field] = UUID(str(record[field]))
                if existing:
                    if (
                        model_cls is Controller
                        and overwrite_existing
                        and value("site_id") != existing.site_id
                    ):
                        moved_controllers.add(pk)
                    # H4: never touch a row owned by a different org.
                    existing_org = getattr(existing, "organization_id", None)
                    if existing_org and existing_org != self.org_id:
                        rejected_org += 1
                        skipped += 1
                        continue
                    if model_cls is User and include_secrets and overwrite_existing:
                        # Restoring login or authority is a security change. Never
                        # reuse an archived counter or leave destination sessions
                        # valid after replacing the account. The row was refreshed
                        # and locked above; validate during preview as well.
                        current_version = existing.token_version
                        archived_version = record.get("token_version", current_version)
                        versions = (current_version, archived_version)
                        if any(
                            type(version) is not int or not 0 <= version < 2**31 - 1
                            for version in versions
                        ):
                            raise ValueError(
                                "Account restore requires valid non-exhausted token versions."
                            )
                        record = {**record, "token_version": max(versions) + 1}
                        # A snapshot predates later security decisions. Keep a
                        # destination account disabled; reactivation belongs to
                        # the explicit administrator account-management path.
                        if existing.is_active is False and record.get("is_active") is True:
                            record = {**record, "is_active": False}
                    if overwrite_existing and not dry_run:
                        for k, v in record.items():
                            if (
                                model_cls is User
                                and not include_secrets
                                and k not in user_profile_fields
                            ):
                                continue
                            if k != "id" and k in columns and k not in _BLOCKED_FIELDS:
                                if (
                                    not include_secrets
                                    and k in _FILTERED_JSON
                                    and isinstance(v, dict)
                                ):
                                    v = {**(getattr(existing, k) or {}), **v}
                                setattr(existing, k, v)
                        if model_cls is User and include_secrets:
                            from sqlalchemy import update

                            from app.models import UserSession
                            from app.models.api_keys import revoke_user_api_keys

                            await revoke_user_api_keys(self.db, existing.id)
                            await self.db.execute(
                                update(UserSession)
                                .where(UserSession.user_id == existing.id)
                                .values(
                                    is_revoked=True,
                                    revoked_at=func.coalesce(
                                        UserSession.revoked_at, datetime.now(UTC)
                                    ),
                                )
                            )
                        updated += 1
                    else:
                        skipped += 1
                else:
                    if not dry_run:
                        # NOTE H5: apply _BLOCKED_FIELDS on insert too.
                        clean = {
                            k: v
                            for k, v in record.items()
                            if k in columns and k not in _BLOCKED_FIELDS
                        }
                        if model_cls is User and not include_secrets:
                            clean = {k: v for k, v in clean.items() if k in user_create_fields}
                            # This is a profile, not a recovered login. Require
                            # normal account setup and separately assigned access.
                            clean.update(
                                hashed_password="!",
                                role=UserRole.VIEWER,
                                is_active=False,
                                is_verified=False,
                            )
                        # PRESERVE the original primary key on insert so intra-core FKs
                        # resolve (e.g. a restored Controller's site_id points at the
                        # restored Site) and the restore is faithful — matching the
                        # contributor restore_records helper. ``id`` stays in
                        # _BLOCKED_FIELDS so an UPDATE never rewrites it; only the
                        # not-yet-existing INSERT path sets it here.
                        clean["id"] = pk
                        # NOTE H4: force the caller's org on every insert.
                        if hasattr(model_cls, "organization_id"):
                            clean["organization_id"] = self.org_id
                        self.db.add(model_cls(**clean))
                    created += 1

                if not dry_run:
                    # A database rejection fails the complete contributor. Do
                    # not retain success counts or accept its parent identity.
                    await self.db.flush()
                if another:
                    address_kept.append(kept_login_note(key, record, another))
                elif lost_secret and (existing is None or overwrite_existing):
                    here = existing is not None and has_a_login
                    (login_kept if here else login_missing).append(record_name(record))
                if existing is not None:
                    if dry_run and overwrite_existing:
                        fields = {field: getattr(existing, field) for field in columns}
                        fields.update(
                            {
                                k: v
                                for k, v in record.items()
                                if k in columns and k not in _BLOCKED_FIELDS
                            }
                        )
                        accepted[(model_cls, pk)] = SimpleNamespace(**fields)
                    else:
                        accepted[(model_cls, pk)] = existing
                else:
                    fields = {
                        k: v for k, v in record.items() if k in columns and k not in _BLOCKED_FIELDS
                    }
                    if "organization_id" in columns:
                        fields["organization_id"] = self.org_id
                    accepted[(model_cls, pk)] = SimpleNamespace(id=pk, **fields)

            result[key] = {
                "created": created,
                "updated": updated,
                "skipped": skipped,
                "rejected_cross_org": rejected_org,
                **{
                    name: count
                    for name, count in (
                        ("rejected_deleted", rejected_deleted),
                        ("rejected_parent", rejected_parent),
                        ("credentials_missing", credentials_missing),
                        ("controllers_missing", controllers_missing),
                    )
                    if count
                },
                **{
                    name: names
                    for name, names in (
                        ("deleted_names", deleted_names),
                        ("login_kept", login_kept),
                        ("login_missing", login_missing),
                        ("address_kept", address_kept),
                        ("unlimited_here", unlimited_here),
                    )
                    if names
                },
            }

        # A controller may move only if every retained dependent remains coherent.
        # Check the final accepted graph, including rows omitted from the archive
        # and rows whose incoming edits were rejected. Preview uses virtual rows;
        # application uses flushed rows and locks every retained dependent. A
        # failure is a contributor error: its dispatcher savepoint rolls back ALL
        # core writes, including earlier accepted records.
        # A credential is not such a parent: a device may use one of another site.
        for identity in moved_controllers:
            parent = accepted[(Controller, identity)]
            query = (
                select(Device)
                .where(Device.controller_id == identity)
                .order_by(Device.id)
                .execution_options(populate_existing=True)
            )
            if not dry_run:
                query = query.with_for_update(key_share=True)
            for stored in (await self.db.execute(query)).scalars().all():
                child = accepted.get((Device, stored.id), stored)
                still_its_own = getattr(child, "controller_id", None) == identity
                if still_its_own and not controller_serves_site(
                    parent.site_id, getattr(parent, "config", None), child.site_id
                ):
                    raise ValueError(
                        "Core restore would leave dependent resources in another site."
                    )

        if not dry_run:
            await self.db.flush()
        if security_restore:
            await require_administrator_survivors(
                self.db,
                self.org_id,
                administrator_transitions,
                dry_run=dry_run,
                deleted_here=administrators_deleted_here,
            )
        return result

    # -------------------------------------------------------------------------
    # List / Get / Delete
    # -------------------------------------------------------------------------

    async def list_backups(
        self,
        *,
        site_id: UUID | None = None,
        backup_type: str | None = None,
        status: str | None = None,
        storage_type: str | None = None,
        search: str | None = None,
        page: int = 1,
        per_page: int = 20,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | list[UUID] | None = None,
    ) -> dict[str, Any]:
        """Paginated backup listing with filters.

        ``accessible_site_ids`` restricts the result to a site-limited caller's
        grants IN SQL. The endpoint used to filter the returned PAGE in Python
        instead, which meant the database happily returned 20 rows the caller
        could not see, the filter removed all of them, and the operator was told
        "No backups (0)" while their granted site had plenty on page 2. An empty
        collection is fail-closed: no grants means no rows, not all rows.
        """
        if organization_id:
            base_query = self._scoped_backup_select(organization_id)
            query = base_query.order_by(Backup.created_at.desc())
            count_source = base_query.subquery()
            count_query = select(func.count()).select_from(count_source)
        else:
            query = select(Backup).order_by(Backup.created_at.desc())
            count_query = select(func.count(Backup.id))

        # Filters
        if site_id:
            query = query.where(Backup.site_id == site_id)
            if organization_id:
                count_query = count_query.where(count_source.c.site_id == site_id)
            else:
                count_query = count_query.where(Backup.site_id == site_id)
        if accessible_site_ids is not None:
            allowed = list(accessible_site_ids)
            query = query.where(Backup.site_id.in_(allowed))
            if organization_id:
                count_query = count_query.where(count_source.c.site_id.in_(allowed))
            else:
                count_query = count_query.where(Backup.site_id.in_(allowed))
        if backup_type:
            query = query.where(Backup.backup_type == backup_type)
            if organization_id:
                count_query = count_query.where(count_source.c.backup_type == backup_type)
            else:
                count_query = count_query.where(Backup.backup_type == backup_type)
        if status:
            query = query.where(Backup.status == status)
            if organization_id:
                count_query = count_query.where(count_source.c.status == status)
            else:
                count_query = count_query.where(Backup.status == status)
        if storage_type:
            query = query.where(Backup.storage_type == storage_type)
            if organization_id:
                count_query = count_query.where(count_source.c.storage_type == storage_type)
            else:
                count_query = count_query.where(Backup.storage_type == storage_type)
        if search:
            escaped_search = escape_like(search)
            query = query.where(Backup.name.ilike(f"%{escaped_search}%", escape="\\"))
            if organization_id:
                count_query = count_query.where(
                    count_source.c.name.ilike(f"%{escaped_search}%", escape="\\")
                )
            else:
                count_query = count_query.where(
                    Backup.name.ilike(f"%{escaped_search}%", escape="\\")
                )

        # Pagination
        total = (await self.db.execute(count_query)).scalar() or 0
        offset = (page - 1) * per_page
        query = query.offset(offset).limit(per_page)
        result = await self.db.execute(query)
        items = result.scalars().all()

        pages = (total + per_page - 1) // per_page if per_page > 0 else 0

        return {
            "items": items,
            "total": total,
            "page": page,
            "per_page": per_page,
            "pages": pages,
        }

    async def get_backup(self, backup_id: UUID) -> Backup | None:
        return await self.db.get(Backup, backup_id)

    @complete_before_cancellation
    async def delete_backup(self, backup_id: UUID) -> bool:
        """Delete backup record and storage file."""
        from app.adapters.truenas.client import TrueNASLoginLimitError

        backup = await self.db.get(Backup, backup_id)
        if not backup:
            return False

        if backup.remote_write_recovery_required:
            raise HTTPException(
                409, "Remote write outcome requires explicit recovery; the record is retained"
            )
        await self._refuse_while_restoring(backup_id, "delete")

        # Delete from storage
        if backup.storage_path:
            try:
                where = backup.storage_type, backup.storage_location_id
                location = where[1] and await self.db.get(StorageLocation, where[1])
                in_a_folder = (location or backup).storage_type in LOCAL_PATH_STORAGE_TYPES
                backend = None if in_a_folder else (await self._resolve_storage(*where))[0]
                if not getattr(backend, "SUPPORTS_DELETE", True):
                    # A destination that cannot prune. Removing the record while the file
                    # stays on the appliance is an orphan, and doing it in a
                    # debug log is how a NAS silently fills. Surface it loudly
                    # and keep the record so the file is still accounted for.
                    logger.warning(
                        "Backup %s is on a %s destination that cannot auto-delete; "
                        "the file at %s remains on the appliance. Prune it there, "
                        "or set a ZFS retention policy on the dataset.",
                        backup_id,
                        backup.storage_type,
                        backup.storage_path,
                    )
                    raise StorageDeleteUnsupported(backup.storage_type)
                if backend is None:
                    kind, config, _ = await self._storage_settings(*where)
                    deleted = await _delete_in_folder(kind, config, backup.storage_path)
                else:
                    try:
                        deleted = await backend.delete(backup.storage_path)
                        if isinstance(backend, S3StorageBackend):
                            # It looked the file up first, so the key may read.
                            self._reading_keys[backup.storage_location_id] = True
                    except StoredFileUnseenError:
                        if await self._key_reads(backup):
                            raise StoredFileMissingError("S3 does not have this object") from None
                        # The key only writes, so nothing can be told about the file. One that
                        # may delete still can.
                        backend = cast(S3StorageBackend, backend)
                        deleted = await backend.delete(backup.storage_path, unseen=True)
                if deleted is not True:
                    raise RuntimeError("Storage did not acknowledge deletion")
            except StorageDeleteUnsupported:
                # Deliberately NOT deleting the record: the file is still there,
                # and a record pointing at it is better than a silent orphan.
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    detail=(
                        f"This backup is stored on a {backup.storage_type} appliance, "
                        "which FreeSDN cannot prune through its API. Remove the file "
                        "on the appliance (or set a ZFS retention policy), then forget "
                        "the backup record; it is kept until then so the file is not "
                        "orphaned."
                    ),
                )
            except TrueNASLoginLimitError as exc:
                # Not asked for either (E1877), so the page may not offer to forget it.
                raise HTTPException(status.HTTP_423_LOCKED, detail=reply_text(exc)) from None
            except _FolderBusyError:
                # The page offers to forget the record after a 409 or a 503. This file was not
                # even asked for, so its record is needed.
                raise HTTPException(
                    status.HTTP_423_LOCKED,
                    detail=(
                        "Other backups in this folder are still being deleted, and it was not "
                        "the turn of this one yet. Its file and its record are as before; "
                        "try again in a moment."
                    ),
                ) from None
            except Exception as exc:
                # Keep the catalog row so an unconfirmed file is still visible
                # and retryable. Provider exceptions may contain credentials or
                # signed URLs, so neither logs nor the API echo their text.
                logger.warning(
                    "Backup storage deletion was not confirmed for %s (%s)",
                    backup_id,
                    type(exc).__name__,
                )
                if isinstance(exc, StoredFileMissingError) or (
                    isinstance(exc, _FolderSilentError) and exc.begun
                ):
                    # Retention may not rely on this file any more.
                    await self.db.execute(
                        update(Backup)
                        .where(Backup.id == backup_id)
                        .values(
                            metadata_json=Backup.metadata_json.concat({DELETE_UNANSWERED: True})
                        )
                        .execution_options(synchronize_session=False)
                    )
                    await self.db.commit()
                if isinstance(exc, _FolderSilentError):
                    raise HTTPException(
                        status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail=(
                            "The folder of this backup does not answer, as when the server of "
                            "a network mount is down. The backup record is retained. Try "
                            "again once the folder can be read: if the file is gone by then, "
                            "that removes the record."
                        ),
                    ) from None
                raise HTTPException(
                    status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=(
                        "Backup storage deletion could not be confirmed. "
                        "The backup record is retained; check the destination and retry. "
                        "If the file is already gone there, forget the record instead."
                    ),
                ) from None

        await self.db.delete(backup)
        await self.db.commit()
        return True

    async def forget_backup(self, backup_id: UUID) -> bool:
        """Remove a backup's record and leave its storage file alone; the caller commits.

        For a record the delete cannot remove: one on a destination that cannot prune,
        or one whose file a remote storage does not have, as after a delete whose commit
        failed. Its "not found" also covers a refused read (Google Drive, Dropbox, FTPS)
        and a server that was replaced (``StoredFileMissingError``), so the delete
        never takes it as done and answers 503 on every retry. The operator
        decides the file is gone, or removes it by hand; nothing here reaches the
        destination.

        The record is read again under a lock held until the caller commits: a second
        forget waits, then finds it gone (one audit row, not two), and a restore being
        started waits on the record's key and then fails rather than reading a record
        forgotten meanwhile. A restore from it that is running refuses it: the delete
        cascades to the restore's own row, which it is still writing (12-18 review).
        """
        found = await self.db.execute(
            select(Backup)
            .where(Backup.id == backup_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        backup = found.scalar_one_or_none()
        if not backup:
            return False
        if backup.remote_write_recovery_required:
            raise HTTPException(
                409, "Remote write outcome requires explicit recovery; the record is retained"
            )
        if str(backup.status) in (BackupStatus.PENDING, BackupStatus.IN_PROGRESS):
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                detail="This backup is still being written; forget it once it has finished.",
            )
        await self._refuse_while_restoring(backup_id, "forget")
        await self.db.delete(backup)
        return True

    async def _refuse_while_restoring(self, backup_id: UUID, what: str) -> None:
        """Deleting the record takes the restore's own row with it, which it still writes,
        and deleting the file takes what it still reads."""
        restoring = await self.db.scalar(
            select(RestoreJob.id)
            .where(
                RestoreJob.backup_id == backup_id,
                RestoreJob.status.in_(("pending", "in_progress")),
            )
            .limit(1)
        )
        if restoring is not None:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                detail=f"A restore from this backup is running; {what} it once it has finished.",
            )

    async def local_download_source(
        self, backup: Backup, *, backend: BackupStorageBackend | None = None
    ) -> LocalDownloadSource | None:
        """Copy a local download plan without opening a file or retaining ORM state.

        The route has already applied its organization/site/secret-vault gates.
        Remote transports retain their existing behavior pending bounded SDK work.
        """
        if not backup.storage_path:
            return None
        if backup.status != BackupStatus.COMPLETED:
            raise BackupInputError("Backup is not completed.")
        try:
            recorded_identity(backup.metadata_json)
            if backend is None:
                backend, _ = await self._resolve_storage(
                    backup.storage_type, backup.storage_location_id
                )
            if not isinstance(backend, LocalStorageBackend):
                return None
            return LocalDownloadSource(
                backend.base_path,
                backup.storage_path,
                backup.metadata_json,
                MAX_BACKUP_IMPORT_BYTES,
            )
        except BackupArtifactError as error:
            raise BackupInputError(str(error)) from None

    def webdav_download_source(
        self, backup: Backup, *, backend: BackupStorageBackend
    ) -> Callable[[DownloadSnapshot], Awaitable[None]] | None:
        """Copy remote intent without retaining a session or mutable ORM row."""
        if not isinstance(backend, WebDAVStorageBackend) or not backup.storage_path:
            return None
        if backup.status != BackupStatus.COMPLETED:
            raise BackupInputError("Backup is not completed.")
        try:
            expected = recorded_identity(backup.metadata_json)
        except BackupArtifactError as error:
            raise BackupInputError(str(error)) from None
        return partial(backend.copy_download_into, backup.storage_path, expected)

    async def download_backup(
        self, backup_id: UUID, *, backend: BackupStorageBackend | None = None
    ) -> tuple[bytes, str] | None:
        """Download a backup file. Returns (data, filename) or None."""
        backup = await self.db.get(Backup, backup_id)
        if not backup or not backup.storage_path:
            return None

        if backup.status != BackupStatus.COMPLETED:
            raise BackupInputError("Backup is not completed.")
        data, _ = await self._load_catalogue_artifact(backup, backend=backend)
        filename = (
            backup.storage_path.rsplit("/", 1)[-1]
            if "/" in backup.storage_path
            else backup.storage_path
        )
        return data, filename

    # -------------------------------------------------------------------------
    # Stats
    # -------------------------------------------------------------------------

    async def get_stats(
        self, site_id: UUID | None = None, organization_id: UUID | None = None
    ) -> dict[str, Any]:
        """Get backup statistics."""
        # when the request caller is site-limited, constrain every
        # aggregate (status / size / recent / schedule counts) to their granted
        # sites. A backup or a schedule of the whole organization is not among them, as in
        # the lists. None = unrestricted / admin / background context (no-op).
        _granted = site_ids_for_request()
        if organization_id:
            base_source = self._scoped_backup_select(organization_id).subquery()
            base = self._scoped_backup_select(organization_id)
            if site_id:
                base = base.where(Backup.site_id == site_id)
            if _granted is not None:
                base = base.where(Backup.site_id.in_(_granted))

            _src_grant = base_source.c.site_id.in_(_granted) if _granted is not None else None
            status_query = select(
                base_source.c.status,
                func.count(base_source.c.id),
            ).group_by(base_source.c.status)
            if site_id:
                status_query = status_query.where(base_source.c.site_id == site_id)
            if _granted is not None:
                status_query = status_query.where(_src_grant)

            size_query = select(func.coalesce(func.sum(base_source.c.file_size), 0))
            if site_id:
                size_query = size_query.where(base_source.c.site_id == site_id)
            if _granted is not None:
                size_query = size_query.where(_src_grant)

            # NOTE C3: ``BackupSchedule.is_enabled`` (NOT ``BackupSchedule.organization_id``)
            # join through Site was needed before BackupSchedule had a direct
            # organization_id. We now scope schedules directly by org and
            # use ``.is_(False)`` because Python's unary ``not`` operates at
            # evaluation time (returning a plain bool) instead of producing
            # a SQL expression.
            enabled_q = select(func.count(BackupSchedule.id)).where(
                BackupSchedule.is_enabled.is_(True),
                BackupSchedule.organization_id == organization_id,
            )
            disabled_q = select(func.count(BackupSchedule.id)).where(
                BackupSchedule.is_enabled.is_(False),
                BackupSchedule.organization_id == organization_id,
            )
            if _granted is not None:
                _sched_grant = BackupSchedule.site_id.in_(_granted)
                enabled_q = enabled_q.where(_sched_grant)
                disabled_q = disabled_q.where(_sched_grant)
        else:
            base = select(Backup)
            if site_id:
                base = base.where(Backup.site_id == site_id)
            _bk_grant = Backup.site_id.in_(_granted) if _granted is not None else None
            if _granted is not None:
                base = base.where(_bk_grant)

            status_query = select(
                Backup.status,
                func.count(Backup.id),
            ).group_by(Backup.status)
            if site_id:
                status_query = status_query.where(Backup.site_id == site_id)
            if _granted is not None:
                status_query = status_query.where(_bk_grant)

            size_query = select(func.coalesce(func.sum(Backup.file_size), 0))
            if site_id:
                size_query = size_query.where(Backup.site_id == site_id)
            if _granted is not None:
                size_query = size_query.where(_bk_grant)

            # NOTE C3: ``.is_(False)`` is the SQL-expression form; the
            # previous ``not BackupSchedule.is_enabled`` was evaluated by
            # Python at query-build time and produced a constant False
            # WHERE clause that always counted zero rows.
            enabled_q = select(func.count(BackupSchedule.id)).where(
                BackupSchedule.is_enabled.is_(True)
            )
            disabled_q = select(func.count(BackupSchedule.id)).where(
                BackupSchedule.is_enabled.is_(False)
            )
            if _granted is not None:
                _sched_grant = BackupSchedule.site_id.in_(_granted)
                enabled_q = enabled_q.where(_sched_grant)
                disabled_q = disabled_q.where(_sched_grant)

        result = await self.db.execute(status_query)
        status_counts = {row[0]: row[1] for row in result.all()}

        total_size = (await self.db.execute(size_query)).scalar() or 0

        enabled = (await self.db.execute(enabled_q)).scalar() or 0
        disabled = (await self.db.execute(disabled_q)).scalar() or 0

        # Recent backups
        recent_q = base.order_by(Backup.created_at.desc()).limit(5)
        recent = (await self.db.execute(recent_q)).scalars().all()

        total = sum(status_counts.values())

        return {
            "total_backups": total,
            "completed_backups": status_counts.get("completed", 0),
            "failed_backups": status_counts.get("failed", 0),
            "in_progress": status_counts.get("in_progress", 0) + status_counts.get("pending", 0),
            "total_size_bytes": total_size,
            "total_size_gb": round(total_size / (1024**3), 2) if total_size else 0.0,
            "recent_backups": recent,
            "schedules_enabled": enabled,
            "schedules_disabled": disabled,
        }

    # -------------------------------------------------------------------------
    # Schedules CRUD
    # -------------------------------------------------------------------------

    async def list_schedules(
        self,
        *,
        site_id: UUID | None = None,
        is_enabled: bool | None = None,
        organization_id: UUID | None = None,
    ) -> list[BackupSchedule]:
        if organization_id:
            query = self._scoped_schedule_select(organization_id).order_by(
                BackupSchedule.created_at.desc()
            )
        else:
            query = select(BackupSchedule).order_by(BackupSchedule.created_at.desc())
        if site_id:
            query = query.where(BackupSchedule.site_id == site_id)
        if is_enabled is not None:
            query = query.where(BackupSchedule.is_enabled == is_enabled)
        result = await self.db.execute(query)
        return list(result.scalars().all())

    async def get_schedule(self, schedule_id: UUID) -> BackupSchedule | None:
        return await self.db.get(BackupSchedule, schedule_id)

    async def create_schedule(self, **kwargs: Any) -> BackupSchedule:
        require_storage_location(kwargs.get("storage_type"), kwargs.get("storage_location_id"))
        if kwargs.get("device_ids") is not None:
            # A JSON column, which takes no UUID (E1675).
            kwargs["device_ids"] = [str(v) for v in kwargs["device_ids"]]
        # Calculate next_run_at from cron expression
        next_run = self._calculate_next_run(
            kwargs.get("cron_expression", "0 2 * * *"),
            kwargs.get("timezone", "UTC"),
        )
        schedule = BackupSchedule(next_run_at=next_run, **kwargs)
        self.db.add(schedule)
        await self.db.commit()
        await self.db.refresh(schedule)
        return schedule

    async def update_schedule(self, schedule_id: UUID, **kwargs: Any) -> BackupSchedule | None:
        schedule = await self.db.get(BackupSchedule, schedule_id)
        if not schedule:
            return None
        _ALLOWED = {
            "name",
            "description",
            "cron_expression",
            "timezone",
            "backup_type",
            "site_id",
            "device_ids",
            "is_enabled",
            "organization_id",
            "include_devices",
            "include_vlans",
            "include_ssids",
            "include_users",
            "include_automation",
            "storage_type",
            "storage_location_id",
            "is_encrypted",
            "retention_days",
            "max_backups",
        }
        # An explicit null empties these: "every site", "back to local storage". It was
        # dropped, and the old value stayed while the page said "updated" (E333). The
        # other columns cannot hold a null, so for them it still means "not sent".
        _NULLABLE = {"description", "site_id", "device_ids", "storage_location_id"}
        if kwargs.get("is_enabled") or {"storage_type", "storage_location_id"} & kwargs.keys():
            require_storage_location(
                kwargs.get("storage_type") or schedule.storage_type,
                kwargs.get("storage_location_id", schedule.storage_location_id),
            )
        # Validate before mutating the ORM row. Enabling through PUT follows
        # the same missed-run policy as the dedicated toggle endpoint.
        next_run = None
        if (
            kwargs.get("cron_expression") is not None
            or kwargs.get("timezone") is not None
            or kwargs.get("is_enabled") is True
        ):
            cron = kwargs.get("cron_expression")
            tz = kwargs.get("timezone")
            cron = schedule.cron_expression if cron is None else cron
            tz = schedule.timezone if tz is None else tz
            next_run = self._calculate_next_run(
                "0 2 * * *" if cron is None else cron,
                "UTC" if tz is None else tz,
            )
        if kwargs.get("device_ids") is not None:
            kwargs["device_ids"] = [str(v) for v in kwargs["device_ids"]]
        for k, v in kwargs.items():
            if (v is not None or k in _NULLABLE) and k in _ALLOWED and hasattr(schedule, k):
                setattr(schedule, k, v)
        if next_run is not None:
            schedule.next_run_at = next_run
        await self.db.commit()
        await self.db.refresh(schedule)
        return schedule

    async def delete_schedule(self, schedule_id: UUID) -> bool:
        schedule = await self.db.get(BackupSchedule, schedule_id)
        if not schedule:
            return False
        await self.db.delete(schedule)
        await self.db.commit()
        return True

    async def toggle_schedule(self, schedule_id: UUID, is_enabled: bool) -> BackupSchedule | None:
        schedule = await self.db.get(BackupSchedule, schedule_id)
        if not schedule:
            return None
        if is_enabled:
            require_storage_location(schedule.storage_type, schedule.storage_location_id)
            schedule.next_run_at = self._calculate_next_run(
                "0 2 * * *" if schedule.cron_expression is None else schedule.cron_expression,
                "UTC" if schedule.timezone is None else schedule.timezone,
            )
        schedule.is_enabled = is_enabled
        await self.db.commit()
        await self.db.refresh(schedule)
        return schedule

    def _calculate_next_run(self, cron_expr: str, tz: str = "UTC") -> datetime:
        """Honor the local calendar and persist its next occurrence in UTC."""
        from app.core.backup_schedule import next_backup_run

        return next_backup_run(cron_expr, tz, after=datetime.now(UTC))

    # -------------------------------------------------------------------------
    # Storage Locations CRUD
    # -------------------------------------------------------------------------

    async def list_storage_locations(
        self,
        *,
        storage_type: str | None = None,
        is_active: bool | None = None,
        organization_id: UUID | None = None,
    ) -> list[StorageLocation]:
        query = select(StorageLocation).order_by(StorageLocation.created_at.desc())
        if organization_id:
            query = query.where(StorageLocation.organization_id == organization_id)
        if storage_type:
            query = query.where(StorageLocation.storage_type == storage_type)
        if is_active is not None:
            query = query.where(StorageLocation.is_active == is_active)
        result = await self.db.execute(query)
        return list(result.scalars().all())

    async def get_storage_location(self, loc_id: UUID) -> StorageLocation | None:
        return await self.db.get(StorageLocation, loc_id)

    async def create_storage_location(self, **kwargs: Any) -> StorageLocation:
        # NOTE C1+C2: extract sensitive fields from config and encrypt them
        # via app.core.crypto. Public config keeps only non-secret connection
        # data (host, region, bucket, etc.).
        # also handle the explicit ``credentials`` kwarg
        # (from StorageLocationCreate.credentials) so the operator can pass
        # credential-class keys through a dedicated field that bypasses the
        # credential-key validator on ``config``.
        from app.core.crypto import encrypt_credential

        storage_type = (kwargs.get("storage_type") or "").lower()
        cfg = self._without_blanks(storage_type, kwargs.get("config") or {})
        # SSRF guard at create time: backends re-check at client-construction
        # but rejecting at create-time gives the operator immediate feedback
        # and prevents persisting a stash of internal-IP locations that fail
        # mysteriously later.  Validate the ACTUAL field each backend uses:
        # - webdav uses ``url``
        # - s3 uses ``endpoint_url`` (optional S3-compatible override)
        # - ftp / sftp use ``host``
        _ssrf_validate_storage_cfg(storage_type, cfg)
        validate_policy(storage_type, cfg, creating=True)
        if storage_type in LOCAL_PATH_STORAGE_TYPES:
            confine_local_backup_path(cfg.get("path"))
        if storage_type == "truenas":
            await self._require_truenas_key(cfg, kwargs.get("organization_id"))

        public, sensitive = self._extract_sensitive(cfg)
        kwargs["config"] = public

        # Merge the explicit credentials dict on top of
        # anything split from config.  Explicit credentials win on key conflicts.
        explicit_creds: dict[str, Any] = kwargs.pop("credentials", None) or {}
        if any(key not in self._SENSITIVE_STORAGE_FIELDS for key in explicit_creds):
            raise StorageConfigurationError("Credentials contain unsupported fields.")
        sensitive.update(self._without_blanks(None, explicit_creds))
        if sensitive.get("credentials_json"):
            _google_service_account(sensitive["credentials_json"])

        if sensitive:
            kwargs["encrypted_credentials"] = encrypt_credential(
                json.dumps(sensitive, separators=(",", ":"))
            )
        loc = StorageLocation(**kwargs)
        if loc.is_default:
            await self._clear_default_location(loc.organization_id)
        self.db.add(loc)
        await self.db.commit()
        await self.db.refresh(loc)
        return loc

    @staticmethod
    def _without_blanks(storage_type: str | None, values: dict[str, Any]) -> dict[str, Any]:
        """``values`` without the optional fields that were sent blank.

        A form sends a field nobody filled in as "". That was stored, and it hid the
        default: port "" failed every connection (E928). A blank required field stays, for
        the checks that refuse it; without a type (credentials) no field is required.
        """
        required = {
            field["name"]
            for kind in SUPPORTED_STORAGE_TYPES
            if kind["id"] == storage_type
            for field in kind["fields"]
            if field["required"]
        }
        return {
            key: value
            for key, value in values.items()
            if key in required or not (isinstance(value, str) and not value.strip())
        }

    async def _require_truenas_key(
        self, config: dict[str, Any], organization_id: UUID | None
    ) -> None:
        """Refuse an appliance that FreeSDN signs in to with a login password (E926).

        TrueNAS takes files on an HTTPS channel that accepts only an API key: every backup
        failed there with 401, after the location had been saved without a word.
        """
        from app.adapters.truenas.client import _may_be_an_api_key
        from app.models.core import Controller, Site

        try:
            controller_id = UUID(str(config.get("controller_id")))
        except ValueError:
            return  # refused where the destination is opened, as before
        found = (
            await self.db.execute(
                select(Controller, Site.organization_id)
                .join(Site, Site.id == Controller.site_id)
                .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
            )
        ).first()
        # Another organization's is refused where the destination is opened, as before.
        secret = found[0].password if found is not None and found[1] == organization_id else None
        if secret and not _may_be_an_api_key(secret):
            raise StorageConfigurationError(
                "FreeSDN signs in to this TrueNAS with a password, and TrueNAS accepts backup "
                "files only with an API key. Create an API key in TrueNAS and enter it as the "
                "password of the controller, then choose it here."
            )

    @staticmethod
    async def _held_on_truenas(
        loc: StorageLocation, config: dict[str, Any], paths: list[str]
    ) -> dict[str, bool | None] | None:
        """What this appliance says about these files (``TrueNASStorageBackend.holds``).

        Empty when it says nothing: it does not answer in time, or was deleted in FreeSDN.
        None when it cannot read the dataset of the location now.
        """
        from app.adapters.truenas.adapter import BackupBaseUnreadableError

        try:
            backend = TrueNASStorageBackend(
                {**config, "_organization_id": str(loc.organization_id)}
            )
            return await backend.holds(paths)
        except Exception as exc:
            logger.info("TrueNAS did not say which backups it has (%s)", type(exc).__name__)
            return None if isinstance(exc, BackupBaseUnreadableError) else {}

    async def _backups_left_behind(
        self, loc: StorageLocation, kind: str, config: dict[str, Any]
    ) -> tuple[int, str]:
        """How many stored backups could not be reached with this new configuration (E925), and
        what the operator has to know about the TrueNAS appliances that were asked.

        Not counted: a backup that the location does not reach now either, and one held for
        the recovery of a remote write, which can be neither deleted nor forgotten.
        """
        rows = await self.db.scalars(
            select(Backup).where(
                Backup.storage_location_id == loc.id, Backup.storage_path.is_not(None)
            )
        )
        paths = [row.storage_path for row in rows if not row.remote_write_recovery_required]
        old_kind, old = (loc.storage_type or "").lower(), loc.config or {}
        if {old_kind, kind} <= LOCAL_PATH_STORAGE_TYPES:
            if not paths or os.path.normpath(old.get("path") or "/data/backups") == (
                os.path.normpath(config.get("path") or "/data/backups")
            ):
                return 0, ""

            async def missing() -> int:
                folder = LocalStorageBackend(config)
                return sum([not await folder.exists(path) for path in paths])

            # The files may have been moved there first. A folder that does not answer, as on
            # a dead mount, has none of them.
            with contextlib.suppress(Exception):
                return await answer_within(_STORAGE_ANSWER_SECONDS, missing), ""
            return len(paths), ""
        before = [_stored_object(old_kind, old, path) for path in paths]
        moved = [
            path
            for was, path in zip(before, paths, strict=True)
            if was is not None and _stored_object(kind, config, path) != was
        ]
        if not moved or not old_kind == kind == "truenas":
            return len(moved), ""
        # Its paths do not say on which appliance a file is, so both are asked: the chosen
        # one may be the same appliance, added again, and the present one may never have
        # had the file. No answer counts as a backup left behind.
        there = await self._held_on_truenas(loc, config, moved)
        moved = [path for path in moved if not (there or {}).get(path)]
        here = await self._held_on_truenas(loc, old, moved) if moved else {}
        moved = [path for path in moved if (here or {}).get(path) is not False]
        said = "The chosen TrueNAS did not say that it has them. "
        if locked := [name for name, on in (("chosen", there), ("current", here)) if on is None]:
            said += (
                f"The {' and the '.join(locked)} TrueNAS cannot read the dataset of the "
                "backups now. If the dataset is locked or its pool is not imported, unlock or "
                "import it and try again. "
            )
        return len(moved), said

    async def _lock_storage_location(self, loc_id: UUID) -> StorageLocation | None:
        """The location as it is now, locked until the commit; no backup to it can begin.

        A backup being written cannot be counted: its row is not committed yet. That row holds
        the key of the location, so this lock is refused meanwhile. It does not wait: an
        upload may take many minutes.
        """
        try:
            async with self.db.begin_nested():
                found = await self.db.execute(
                    select(StorageLocation)
                    .where(StorageLocation.id == loc_id)
                    .with_for_update(nowait=True)
                    .execution_options(populate_existing=True)
                )
                return found.scalar_one_or_none()
        except DBAPIError as exc:
            if getattr(exc.orig, "sqlstate", None) != "55P03":  # lock not available
                raise
        raise StorageLocationInUse(
            "A backup is being written to this location, or another change to it is being "
            "saved. Try again when that has finished."
        )

    async def _lock_default_choice(self, organization_id: UUID) -> None:
        """One request at a time decides which location of the organization is the default."""
        from app.models.core import Organization

        await self.db.execute(
            select(Organization.id)
            .where(Organization.id == organization_id, Organization.deleted_at.is_(None))
            .with_for_update(key_share=True)
        )

    async def _clear_default_location(self, organization_id: UUID | None) -> None:
        """Take "default" from the location that has it; the caller gives it to another.

        Both were the default before (E515). The organization's row is locked until the
        commit: two requests at once would each miss the other's uncommitted choice, and
        a new location has no row of its own to lock yet.
        """
        if organization_id is None:
            return  # the list below would be that of every organization
        await self._lock_default_choice(organization_id)
        for loc in await self.list_storage_locations(organization_id=organization_id):
            # Read again: this session may have loaded it before it had the lock.
            await self.db.refresh(loc, ["is_default"])
            loc.is_default = False

    async def update_storage_location(self, loc_id: UUID, **kwargs: Any) -> StorageLocation | None:
        loc = await self.db.get(StorageLocation, loc_id)
        # The login as well: it is merged with the stored one, which a change of the address
        # at the same time replaces.
        if loc is not None and any(kwargs.get(k) is not None for k in ("config", "credentials")):
            if kwargs.get("is_default") and loc.organization_id is not None:
                # Before the location, as a request that only chooses the default does:
                # in the other order two of them could wait for each other.
                await self._lock_default_choice(loc.organization_id)
            loc = await self._lock_storage_location(loc_id)
        if not loc:
            return None
        # NOTE C2: encrypted_credentials added to _ALLOWED. The 'config'
        # field is split into public + sensitive halves before save.
        _ALLOWED = {
            "name",
            "description",
            "storage_type",
            "config",
            "is_active",
            "is_default",
            "encrypted_credentials",
        }

        storage_type = (kwargs.get("storage_type") or loc.storage_type or "").lower()
        address_changed = False
        if "config" in kwargs and kwargs["config"] is not None:
            given = self._without_blanks(storage_type, kwargs["config"])
            before = dict(loc.config or {})
            folder = _FOLDER_FIELDS.get(storage_type, "")
            if before.get(folder) == "":
                before[folder] = "/"  # what a blank folder meant until now
            # Without the blanks that were stored before E928, too.
            config = self._without_blanks(storage_type, {**before, **given})
            _ssrf_validate_storage_cfg(storage_type, config)
            validate_policy(storage_type, config)
            if storage_type in LOCAL_PATH_STORAGE_TYPES:
                confine_local_backup_path(config.get("path"))
            if storage_type == "truenas":
                await self._require_truenas_key(config, loc.organization_id)
            kwargs["config"] = config
            old_type = (loc.storage_type or "").lower()
            address_changed = _login_address(storage_type, config) != _login_address(
                old_type, loc.config or {}
            )
            left_behind, said = await self._backups_left_behind(loc, storage_type, config)
            if left_behind:
                raise StorageLocationInUse(
                    f"This change would put {left_behind} stored "
                    f"{'backup' if left_behind == 1 else 'backups'} of this location out of "
                    f"reach. {said}"
                    "Add a new storage location for the new destination instead, move "
                    "the files of a local or NFS folder to the new folder first, or delete "
                    f"these backups first. {_FORGET_HINT}"
                )

        # If config is being updated, split out sensitive keys and
        # rotate the encrypted_credentials blob.
        if "config" in kwargs and kwargs["config"] is not None:
            public, sensitive = self._extract_sensitive(kwargs["config"])
            kwargs["config"] = public
        else:
            sensitive: dict[str, Any] = {}

        # handle the explicit ``credentials`` kwarg from
        # StorageLocationUpdate.credentials.  Merge on top of anything split
        # from ``config`` (explicit creds win on key conflicts) so the caller
        # can update just the credential portion without touching ``config``.
        # ``{}`` clears them, as the schema says; a blank value was not given (E928, E929).
        explicit_creds: dict[str, Any] | None = kwargs.pop("credentials", None)
        clear = explicit_creds == {}
        if any(key not in self._SENSITIVE_STORAGE_FIELDS for key in explicit_creds or {}):
            raise StorageConfigurationError("Credentials contain unsupported fields.")
        sensitive.update(self._without_blanks(None, explicit_creds or {}))
        if sensitive.get("credentials_json"):
            _google_service_account(sensitive["credentials_json"])

        credentials: dict[str, Any] = {}
        if (sensitive or address_changed) and loc.encrypted_credentials and not clear:
            previous = self._storage_config(loc)
            credentials = {k: v for k, v in previous.items() if k in self._SENSITIVE_STORAGE_FIELDS}
        if address_changed and any(credentials[k] and k not in sensitive for k in credentials):
            # As for a recorder (E168): whoever may edit a location could otherwise point it
            # at a server of their own and read its login there (E924).
            raise StorageLoginWouldMove(
                "Changing this storage location's address or port needs its password or access "
                "keys again in the same request; a stored password is never sent to a new address."
            )
        if clear:
            loc.encrypted_credentials = None
        if sensitive:
            from app.core.crypto import encrypt_credential

            credentials.update(sensitive)
            kwargs["encrypted_credentials"] = encrypt_credential(
                json.dumps(credentials, separators=(",", ":"))
            )

        if kwargs.get("is_default"):
            await self._clear_default_location(loc.organization_id)
        for k, v in kwargs.items():
            # An explicit null empties the description, the one nullable field (E333).
            if (v is not None or k == "description") and k in _ALLOWED and hasattr(loc, k):
                setattr(loc, k, v)
        await self.db.commit()
        await self.db.refresh(loc)
        return loc

    async def delete_storage_location(self, loc_id: UUID) -> bool:
        loc = await self._lock_storage_location(loc_id)
        if not loc:
            return False
        # The database would only empty the schedule's location: a local or NFS schedule
        # went on into this server's default folder and a remote one failed on every run,
        # both without a word (E334). One that is off counts too: nothing would show that
        # it had a location once it is turned on again.
        names = (
            await self.db.scalars(
                select(BackupSchedule.name)
                .where(
                    BackupSchedule.storage_location_id == loc_id,
                    BackupSchedule.deleted_at.is_(None),
                )
                .order_by(BackupSchedule.name)
            )
        ).all()
        if names:
            more = f" and {len(names) - 5} more" if len(names) > 5 else ""
            raise StorageLocationInUse(
                f"Backup schedules still use this storage location: {', '.join(names[:5])}{more}. "
                "Choose another location for them first, or delete them. This includes "
                "schedules that are turned off."
            )
        # Without the location nothing says where the files are, or how to sign in there:
        # the backups stayed in the list, and none could be restored or deleted (E920). One
        # held for the recovery of a remote write can be neither deleted nor forgotten, so it
        # does not keep the location; its record names the file.
        rows = await self.db.scalars(
            select(Backup).where(
                Backup.storage_location_id == loc_id, Backup.storage_path.is_not(None)
            )
        )
        stored = sum(not row.remote_write_recovery_required for row in rows)
        if stored:
            raise StorageLocationInUse(
                f"{stored} {'backup is' if stored == 1 else 'backups are'} still stored at this "
                f"location. Delete them on the Backups page first. {_FORGET_HINT}"
            )
        await self.db.delete(loc)
        await self.db.commit()
        return True

    @complete_before_cancellation
    async def test_storage_location(
        self,
        loc_id: UUID,
        *,
        created_by_id: UUID | None = None,
        authorize: Callable[[], Awaitable[None]] | None = None,
        authorize_native: Callable[[], None] | None = None,
    ) -> dict[str, Any]:
        """Require a byte-for-byte round trip and truthful cleanup acknowledgement."""
        loc = await self.db.get(StorageLocation, loc_id)
        if not loc or (self.org_id is not None and loc.organization_id != self.org_id):
            return {"success": False, "message": "Storage location not found"}
        started = time.monotonic()
        path = None
        backend = None
        remote_write = None
        remote_recovery = None
        authorization_ended = False
        test_datasets: list[str] = []
        cleanup = "not_created"
        success = False
        message = "Storage verification failed; check destination permissions and connectivity."

        async def checkpoint():
            if authorize is not None:
                await authorize()

        try:
            await checkpoint()
            if loc.is_active is False:
                raise StorageConfigurationError("Storage location is disabled.")
            backend = await open_storage_backend(loc.storage_type, self._storage_config(loc))
            await checkpoint()
            if isinstance(backend, (SFTPStorageBackend, FTPStorageBackend)):
                if authorize is None or authorize_native is None:
                    raise HTTPException(403, "Current probe authority is required")
                backend._probe_authorize = authorize
                backend._probe_native_check = authorize_native
            # Avoid leaving undeletable probe objects on append-only destinations.
            if not backend.SUPPORTS_DELETE:
                raise StorageConfigurationError(
                    "This destination cannot delete probe files. Use a managed backup and "
                    "restore validation; a non-destructive connection test is unavailable."
                )
            payload = b"freesdn-connectivity-test-" + uuid4().hex.encode("ascii")
            if isinstance(backend, (SFTPStorageBackend, FTPStorageBackend)):
                from app.services.remote_write_coordination import RemoteBackupWrite

                probe_id = uuid4()
                plan = backend.prepare_save(str(probe_id), payload, "connectivity_test.txt")
                # Retain candidates before the independent reserve/dispatch
                # commits. An ambiguous receipt may leave history even when
                # the owner was never returned to this request.
                remote_recovery = {
                    "purpose": "connectivity_probe",
                    "operation_id": str(plan.operation_id),
                    "possible_storage_paths": [plan.location, plan.temporary_location],
                    "payload_sha256": plan.payload_sha256,
                    "payload_size": plan.payload_size,
                    "recovery_required": True,
                    "automatic_retry_allowed": False,
                }
                remote_write = await RemoteBackupWrite.reserve(
                    self.db,
                    backend,
                    plan,
                    backup_id=probe_id,
                    organization_id=loc.organization_id,
                    storage_location_id=loc.id,
                    created_by_id=created_by_id,
                    schedule_id=None,
                    include_secrets=False,
                    purpose="connectivity_probe",
                )
                await checkpoint()
                await remote_write.dispatch()
                await checkpoint()
                cleanup = "unknown"
                path = await backend.save_prepared(plan, payload)
                await remote_write.acknowledge()
            elif isinstance(backend, TrueNASStorageBackend):
                path = await backend.save(
                    "test_" + uuid4().hex,
                    payload,
                    "connectivity_test.txt",
                    on_dataset=test_datasets.append,
                )
            else:
                path = await backend.save("test_" + uuid4().hex, payload, "connectivity_test.txt")
            await checkpoint()
            if not await backend.exists(path):
                raise StorageConfigurationError("Uploaded probe could not be found.")
            await checkpoint()
            if await backend.load(path) != payload:
                raise StorageConfigurationError(
                    "Downloaded probe content does not match the upload."
                )
            hint = ""
            if isinstance(backend, S3StorageBackend):
                # Backups work without this right, so no answer here makes the test fail.
                try:
                    await backend.exists(f"{path}-{uuid4().hex}")
                except StoredFileUnseenError:
                    hint = _KEY_MAY_NOT_LIST
                except Exception as exc:
                    logger.info(
                        "S3 did not say whether the key of location %s may list the bucket (%s)",
                        loc.id,
                        type(exc).__name__,
                    )
            await checkpoint()
            if remote_write is not None:
                await remote_write.check_destination()
            success = True
            message = "Upload and byte-for-byte download verified." + hint
        except HTTPException:
            authorization_ended = True
            success = False
            raise
        except RemotePublicationError:
            # Either name may exist. Neither is safe to erase or retry merely
            # because this request lost the server's acknowledgment.
            cleanup = "unknown"
            message = (
                "Probe publication could not be confirmed; inspect retained recovery information."
            )
        except BackupPublicationError as exc:
            # Even a failed acknowledgement may have left the owned probe.
            # Preserve its locator for the same finally-cleanup path.
            path = exc.storage_path
            message = "Probe publication could not be confirmed; storage is not verified."
        except StorageConfigurationError as exc:
            message = str(exc)
        except StoredFileUnseenError:
            message = f"This access key may not read objects (GetObject). {_KEY_CANNOT_CONFIRM}"
        except Exception as exc:
            # Provider exceptions may echo a URL, credential or SMTP/HTTP response.
            logger.warning("Storage probe %s failed (%s)", loc.id, type(exc).__name__)
            message = backup_failure_detail(exc, message)
        finally:
            if (
                not authorization_ended
                and path is not None
                and backend is not None
                and (remote_recovery is None or success)
            ):
                try:
                    await checkpoint()
                    if remote_write is not None:
                        await remote_write.check_destination()
                    if isinstance(backend, S3StorageBackend):
                        # Written a moment ago, maybe with a key that may not look it up.
                        deleted = await backend.delete(path, unseen=True)
                    else:
                        deleted = await backend.delete(path)
                    cleanup = "acknowledged" if deleted else "failed"
                    await checkpoint()
                except HTTPException:
                    success = False
                    raise
                except Exception:
                    cleanup = "failed"
                if cleanup != "acknowledged":
                    success = False
                    message += " Probe cleanup failed; remove the test object on the destination."
        if test_datasets and path is None:
            # Not removed here: whether the upload went through is not known (E905).
            cleanup = "unknown"
            message += (
                " The test dataset "
                + test_datasets[0].partition("/")[0]
                + " may remain in the backup dataset; remove it on the appliance."
            )
        if remote_recovery is not None:
            # A cleanup response is only a statement about this completed
            # request. The durable acknowledged phase remains conservatively
            # inspectable; it does not prove deletion or grant replay authority.
            remote_recovery["recovery_required"] = not (success and cleanup == "acknowledged")
            if remote_recovery["recovery_required"]:
                message += " Recovery reference: " + remote_recovery["operation_id"] + "."
        await checkpoint()
        latency = round((time.monotonic() - started) * 1000, 1)
        loc.last_test_at = datetime.now(UTC)
        loc.last_test_status = "success" if success else "failed"
        loc.last_test_message = message
        await self.db.commit()
        await checkpoint()
        return {
            "success": success,
            "message": message,
            "latency_ms": latency,
            "details": {
                "round_trip_verified": success,
                "cleanup": cleanup,
                **({"remote_write": remote_recovery} if remote_recovery is not None else {}),
            },
        }

    # -------------------------------------------------------------------------
    # Cleanup
    # -------------------------------------------------------------------------

    async def cleanup_expired_backups(self) -> int:
        """Delete expired backups. Returns count of deleted.

        A schedule's newest complete archive is kept even when it has expired:
        while the newer runs fail or come out partial, it is the only copy that
        can restore everything. Until a schedule has one, its archives from before
        27.01 (completeness unknown) are kept too (``backup_retention``). So is the last
        whole full backup, until there is a newer one that can be read.
        """
        now = datetime.now(UTC)
        query = select(Backup.id).where(
            Backup.expires_at.isnot(None),
            Backup.expires_at < now,
            Backup.status == BackupStatus.COMPLETED,
            Backup.id.not_in(newest_complete_per_schedule()),
            Backup.id.not_in(older_archives_of_schedules_without_a_complete_one()),
        )
        # Last those that an earlier run did not find on their storage: they are asked for on
        # every run, and may not take its time from the others.
        unanswered = Backup.metadata_json.has_key(DELETE_UNANSWERED)
        rows = (await self.db.execute(query.add_columns(func.coalesce(unanswered, False)))).all()
        vaults = set((await self.db.scalars(whole_vaults())).all())
        # Nor may the full backups, whose newer ones have to be read first.
        expired = [i for i, _late in sorted(rows, key=lambda row: (row[1], row[0] in vaults))]
        self._read_until = time.monotonic() + _FILES_READ_SECONDS
        silent: set[UUID | None] = set()
        stored: dict[UUID, bool | None] = {}
        self._expired = set(expired)
        self._reading_keys.clear()

        deleted = 0
        for backup_id in expired:
            try:
                if backup_id in vaults and not await self._has_a_newer_vault(
                    backup_id, stored, silent
                ):
                    continue
                if await self.delete_backup(backup_id):
                    deleted += 1
            except Exception as exc:
                # A failed database delete must not poison the remaining batch.
                # Iterate UUIDs, not ORM instances expired by this rollback.
                await self.db.rollback()
                logger.warning(
                    "Failed to delete expired backup %s (%s)",
                    backup_id,
                    type(exc).__name__,
                )

        return deleted

    async def _has_a_newer_vault(
        self, backup_id: UUID, stored: dict[UUID, bool | None], silent: set[UUID | None]
    ) -> bool:
        """Whether a newer whole full backup is there to restore, so that this one can go.

        Its storage has to open the way a restore opens it, and has to say that the file is
        there, whole. What cannot be told counts as no, also of files that have the right size
        and could not be read in time: each of them may be damaged, and this one the last that
        is good (E1581, review of 2026-12-29). A cleanup asks once: ``stored`` has
        the answers, ``silent`` the storage locations that gave none. A backup that is kept
        because the file of a newer one was not found, or not read, says so in its
        ``error_message``.
        """
        backup = await self.db.get(Backup, backup_id)
        if backup is None:
            return False
        lost: Backup | None = None
        unread: Backup | None = None
        newer_ones = (await self.db.scalars(newer_whole_vaults(backup))).all()
        for newer in newer_ones:
            if newer.storage_location_id in silent:
                continue
            try:
                if newer.id not in stored:
                    stored[newer.id] = await self._is_stored(newer)
                if stored[newer.id]:
                    return True
                if stored[newer.id] is False:
                    lost = lost or newer
                else:
                    unread = unread or newer
            except Exception as exc:
                silent.add(newer.storage_location_id)
                logger.warning(
                    "Full backup %s cannot be read (%s); an older one is kept",
                    newer.id,
                    type(exc).__name__,
                )
        # Its other notes stay. The one of an earlier cleanup goes, unless none of the newer ones
        # gave an answer this time and the one that it names is still among them.
        because = _kept_because_of(lost or unread, found=lost is None) if lost or unread else None
        known = [
            _kept_because_of(newer, found=found)
            for newer in ([] if because else newer_ones)
            for found in (False, True)
        ]
        notes = (backup.error_message or "").split("\n")
        notes = [n for n in notes if n and (n in known or not n.startswith(_KEPT))]
        if because is not None:
            notes.append(because)
        backup.error_message = "\n".join(notes)[:_MAX_NOTES] or None
        await self.db.commit()
        return False

    async def _key_reads(self, backup: Backup) -> bool:
        """Whether a refused look-up (403) of this backup's file on S3 means that it is missing.

        It does when the key can look up another file there: then it may read, and only may
        not list the bucket (E1041, E1047). The newest other backup of the location that is
        not being deleted is asked for, once in a cleanup. When that one is refused too, or
        there is none, a test object tells (``S3StorageBackend.may_look_up``). A key that may
        not read is said in the status of the location. Raises when the key may not write
        or delete either: nothing can be told then.
        """
        place = backup.storage_location_id
        if place not in self._reading_keys:
            await self._ask_the_key(backup)
        reads = self._reading_keys[place]
        if reads is None:
            raise StoredFileUnseenError("This key may neither read nor write and delete")
        return reads

    async def _ask_the_key(self, backup: Backup) -> None:
        """Find out for ``_key_reads`` what the key of this backup's location may do."""
        place = backup.storage_location_id
        other = await self.db.scalar(
            select(Backup.storage_path)
            .where(
                Backup.storage_location_id == place,
                Backup.id.not_in({backup.id, *self._expired}),
                Backup.status == BackupStatus.COMPLETED,
                Backup.storage_path.is_not(None),
                ~Backup.metadata_json.has_key(DELETE_UNANSWERED),
            )
            .order_by(Backup.created_at.desc(), Backup.id.desc())
            .limit(1)
        )
        kind, config, _ = await self._storage_settings(str(backup.storage_type), place)

        async def ask() -> tuple[bool | None, bool]:
            backend = cast(S3StorageBackend, get_storage_backend(kind, config))
            if other is not None:
                # Refused as well, or in a bucket that the location had before: no answer.
                with contextlib.suppress(StoredFileUnseenError, StorageConfigurationError):
                    # "Not there" (404) is told only to a key that may list. It would have been
                    # told so of this backup too: that file is there, and the key is in order.
                    return await backend.exists(other), True
            reads = await backend.may_look_up()
            return reads, bool(reads)

        reads, in_order = await answer_within(_STORAGE_ANSWER_SECONDS, ask)
        self._reading_keys[place] = reads
        location = None if in_order else await self.db.get(StorageLocation, place)
        if location is not None:
            location.last_test_at = datetime.now(UTC)
            location.last_test_status = "failed"
            location.last_test_message = _KEY_CANNOT_CONFIRM + (
                "" if reads is None else _KEY_ONLY_WRITES
            )
            await self.db.commit()

    async def _is_stored(self, backup: Backup) -> bool | None:
        """Whether the storage of this backup has its file, as it was recorded: of that size
        and, where a sum was recorded, with it. A damaged file of the right size stood in for
        the last good one (E1560). None: its size is right, and it was not read in time."""
        kind, config, _ = await self._storage_settings(
            str(backup.storage_type), backup.storage_location_id
        )
        path = str(backup.storage_path)
        identity = recorded_identity(backup.metadata_json)
        size = (identity or {}).get("bytes") or backup.file_size

        async def ask() -> bool:
            backend = get_storage_backend(kind, config)
            return await backend.exists(path) and size in (None, await backend.get_size(path))

        async def read() -> bool:
            data = await get_storage_backend(kind, config).load(path)
            try:
                verify_identity(data, identity)
            except BackupArtifactError:
                return False
            return True

        await self.db.commit()  # no transaction stays open while the file is read

        # TrueNAS reads its controller with a database session of this event loop.
        async def answer(seconds: float, question: Callable[[], Coroutine[Any, Any, bool]]) -> bool:
            if kind == "truenas":
                return await asyncio.wait_for(question(), seconds)
            return await answer_within(seconds, question)

        try:
            there = await answer(_STORAGE_ANSWER_SECONDS, ask)
        except StoredFileUnseenError:
            if await self._key_reads(backup):
                return False
            raise
        if not there or identity is None:
            return there
        left = min(_FILE_ANSWER_SECONDS, self._read_until - time.monotonic())
        try:
            if left <= 0:  # started all the same, it would load the file with nobody waiting
                raise TimeoutError
            return await answer(left, read)
        except TimeoutError:
            logger.info("Full backup %s was not read in time; its size is right", backup.id)
            return None


#: The field with the folder of a remote storage, where "/" is its top one.
_FOLDER_FIELDS = {
    "sftp": "remote_path",
    "ftp": "remote_path",
    "webdav": "path",
    "s3": "path_prefix",
    "dropbox": "folder_path",
}
#: The way out for the backups of a storage that is gone: ``forget_backup``.
_FORGET_HINT = (
    "If the old storage is gone for good, deleting a backup fails, and the Backups page then "
    "offers to forget its record."
)
#: In a connection test that passed: what else the key of an S3 location should be allowed.
_KEY_MAY_NOT_LIST = (
    " This access key may not list the bucket (ListBucket), though. Backups work without "
    "that, but S3 then does not say when a stored file is missing, and FreeSDN has to find "
    "it out with a small test object. Allow it if you can."
)
#: The status of an S3 location whose key was refused every look-up.
_KEY_CANNOT_CONFIRM = (
    "S3 does not tell this access key whether a stored file is there, so FreeSDN cannot "
    "confirm what is stored here. Allow the key to read objects (GetObject) and to list the "
    "bucket (ListBucket), then test the connection again."
)
#: What follows from it where the key may write but not read.
_KEY_ONLY_WRITES = (
    " Until then the record of a deleted backup goes even if its file was not there, and a "
    "full backup here does not replace an older one."
)
#: How the note begins that tells why an expired full backup is still there.
_KEPT = "Kept although it has expired"
#: How long the cleanup waits for a storage to say that a backup is there.
_STORAGE_ANSWER_SECONDS = 10.0
#: How long it reads the file of a newer full backup before the older one goes. It was written
#: and read back in the 600 seconds that a backup may take (tasks/backup.py).
_FILE_ANSWER_SECONDS = 600.0
#: How long it reads such files in all. Its task has 1800 seconds.
_FILES_READ_SECONDS = 1200.0
#: How long a delete waits for its folder.
_FOLDER_ANSWER_SECONDS = 20.0
#: How long it waits before that for its turn. Longer than one delete can take, so that all of
#: them hear from the first that the folder is dead, and both together stay below what a
#: request may take.
_FOLDER_TURN_SECONDS = 30.0
#: By folder: one delete at a time. The page sends those of a selection all at once.
_folder_turns: dict[str, asyncio.Lock] = {}
#: By folder, what says that the delete which got no answer there has ended after all.
_folders_silent: dict[str, threading.Event] = {}


def _kept_because_of(newer: Backup, *, found: bool) -> str:
    """The note of an expired full backup that stays because this newer one is missing, or,
    with ``found``, because it was not read in time."""
    made = newer.created_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    if found:
        return (
            f"{_KEPT}: the newer full backup from {made} could not be read from its storage in "
            "time, so it is not known whether it is whole. This one goes once it was read."
        )
    return (
        f"{_KEPT}: the file of the newer full backup from {made} was not found whole "
        "on its storage. Make a new full backup; this one goes once that can be read."
    )


class _FolderSilentError(TimeoutError):
    """A backup folder did not answer in time."""

    def __init__(self, *, begun: bool) -> None:
        super().__init__()
        #: This delete was left alone there, so the file may still go; else it never began.
        self.begun = begun


class _FolderBusyError(Exception):
    """A delete did not get its turn in a folder in time; it never began."""


async def _delete_in_folder(kind: str, config: dict[str, Any], path: str) -> bool:
    """Delete a file in a folder that may be on a server that is gone: the kernel then waits
    for it without an end. After ``_FOLDER_ANSWER_SECONDS`` the delete is left alone: the file
    goes when the server is back, or not at all.

    Until it has ended no other one begins in that folder, or each new try would leave one
    more thread behind.
    """
    folder = str(config.get("path"))
    turn = _folder_turns.setdefault(folder, asyncio.Lock())
    try:
        await asyncio.wait_for(turn.acquire(), _FOLDER_TURN_SECONDS)
    except TimeoutError:
        raise _FolderBusyError from None
    try:
        if (left := _folders_silent.get(folder)) and not left.is_set():
            raise _FolderSilentError(begun=False)
        ended = threading.Event()

        async def delete() -> bool:
            try:
                return await get_storage_backend(kind, config).delete(path)
            finally:
                ended.set()

        try:
            return await answer_within(_FOLDER_ANSWER_SECONDS, delete)
        except TimeoutError:
            if ended.is_set():  # an answer of the folder itself
                raise
            _folders_silent[folder] = ended
            raise _FolderSilentError(begun=True) from None
    finally:
        turn.release()


_FIRST_INSTALL_UNDO_RETENTION_DAYS = 7


async def capture_first_install_undo_point(db: AsyncSession, organization_id: UUID) -> UUID | None:
    """Snapshot an organization this instance already holds before a first-install
    vault restore overwrites it; None when it holds none (a fresh install).

    The restore runs under the bootstrap lock, which ends with its transaction, and
    a backup commits: the snapshot is taken in a session of its own, before that
    lock (row 55). Like a normal restore's rollback slot it is a configuration
    snapshot: credential secrets, password hashes and roles are not in it. A
    snapshot that failed or lacks a module refuses the restore, as a normal restore
    refuses then too."""
    from app.models.core import Organization
    from app.services.backup_contributors.rollback import (
        ADDRESS_NOT_UNDONE,
        ROLLBACK_BACKUP_TYPE,
    )

    held = await db.scalar(
        select(Organization.id).where(
            Organization.id == organization_id, Organization.deleted_at.is_(None)
        )
    )
    if held is None:
        return None
    days = _FIRST_INSTALL_UNDO_RETENTION_DAYS
    refusal = BackupRecoveryError(
        "This instance already holds the backup's organization, and a snapshot of it "
        "could not be taken before the restore; no setup changes were committed. "
        "Resolve the snapshot failure and retry."
    )
    async with AsyncSession(bind=db.bind, expire_on_commit=False, autoflush=False) as own:
        try:
            slot = await BackupService(own).create_backup(
                name="Pre-restore snapshot: before a first-install vault restore",
                description=(
                    "Automatic snapshot of this organization's configuration, captured "
                    "just before a first-install vault restore overwrote it. Restore "
                    "this snapshot to undo that restore. Configuration only: credential "
                    "secrets, user password hashes and roles are NOT in this snapshot "
                    "and are left exactly as the restore left them, and rows the "
                    f"restore CREATED are not removed. {ADDRESS_NOT_UNDONE} "
                    f"Retention: {days} days."
                ),
                backup_type=ROLLBACK_BACKUP_TYPE,
                include_devices=True,
                include_vlans=True,
                include_ssids=True,
                include_users=True,
                include_automation=True,
                include_secrets=False,
                for_undo=True,
                is_encrypted=True,
                retention_days=days,
                organization_id=organization_id,
                created_by_id=None,
            )
        except BackupInputError as exc:
            raise _no_undo_point(exc) from None
        except Exception as exc:
            logger.error(
                "First-install undo snapshot failed for organization %s (%s)",
                organization_id,
                type(exc).__name__,
            )
            raise refusal from None
        if slot.omitted_contributors != []:
            lacking = (
                ", ".join(slot.omitted_contributors)
                if slot.omitted_contributors
                else "its completeness could not be confirmed"
            )
            slot.description = (
                "Incomplete snapshot, captured before a first-install vault restore that "
                f"was refused because this snapshot lacks: {lacking}. The restore did not "
                "run, so there is nothing to undo; this is not an undo point. "
                f"Retention: {days} days."
            )
            await own.commit()
            raise refusal
        await own.commit()
    logger.info(
        "First-install undo snapshot taken: backup_id=%s organization=%s",
        slot.id,
        organization_id,
    )
    return slot.id
