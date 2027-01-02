# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Backup Endpoints
===============================

Complete backup and restore API:
- Backup CRUD (list, create, get, delete, download)
- Stats
- Export / Import (instant config JSON, pfSense-style)
- Schedules CRUD + toggle
- Storage locations CRUD + test + supported-types
- Restore + restore-job status
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Annotated, Any
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    UploadFile,
    status,
)
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import get_current_active_user
from app.api.v1.endpoints.vault_export import _browser_context
from app.core.backup_artifacts import BackupArtifactError
from app.core.backup_download_response import LocalDownloadResponse, RemoteDownloadResponse
from app.core.backup_downloads import DownloadPool
from app.core.config import get_settings
from app.core.dependencies import (
    CurrentUser,
    is_unscoped_org_admin,
    is_unscoped_superuser,
    require_permissions,
)
from app.core.file_names import utc_stamp
from app.core.security_utils import MAX_BACKUP_IMPORT_BYTES, MAX_CONFIG_IMPORT_BYTES
from app.core.site_access import assert_can_access_site, reachable_site_ids
from app.core.upload_form import NoFields, form_schema, uploaded
from app.core.url_secrets import reply_text
from app.db import get_session
from app.models import User
from app.models.core import Site
from app.models.devices import Device
from app.modules.backup.models import Backup, StorageLocation
from app.schemas.backup import (
    BACKUP_TYPES,
    BackupCreate,
    BackupListResponse,
    BackupManifestPreview,
    BackupResponse,
    BackupScheduleCreate,
    BackupScheduleResponse,
    BackupScheduleUpdate,
    BackupStats,
    DatabaseBackupStatusResponse,
    ImportResult,
    RestoreJobResponse,
    RestoreRequest,
    StorageLocationCreate,
    StorageLocationResponse,
    StorageLocationTestResult,
    StorageLocationUpdate,
    SupportedStorageTypes,
)
from app.schemas.vault_export_openapi import vault_consumption_openapi
from app.services.audit import (
    AuditAction,
    AuditService,
    ResourceType,
    record_before_handing_out,
)
from app.services.backup import (
    SUPPORTED_STORAGE_TYPES,
    BackupInputError,
    BackupRecoveryError,
    BackupService,
    StorageLocationInUse,
    StorageLoginWouldMove,
    backup_failure_detail,
    require_storage_location,
)
from app.services.backup_download_authority import BackupDownloadAuthority
from app.services.database_backup_status import read_database_backup_status
from app.services.storage_probe_authority import StorageProbeAuthority
from app.services.vault_export_creation import create_confirmed_vault
from app.services.vault_export_public_download import confirmed_vault_download

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Org-isolation helpers
# ---------------------------------------------------------------------------


def _org_id(user: Any) -> Any:
    """Extract organization_id, raising 400 if missing."""
    oid = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(400, detail="Organization context required")
    return oid


async def _record(
    session: AsyncSession,
    user: Any,
    action: AuditAction,
    what: str,
    *,
    name: str | None = None,
    resource_id: UUID | None = None,
    site_id: UUID | None = None,
    **about: Any,
) -> None:
    """Write down who does this with the backups, before it is done; without the row it is
    refused (503). A full backup holds every stored login, a restore replaces the accounts
    and a storage location says where the archives go: only forgetting one left a row (E1325).

    ``about`` holds names and choices, never the value of a setting.
    """
    await record_before_handing_out(
        session,
        refusal="The audit log cannot be written; nothing was done. Try again in a moment.",
        action=action,
        resource_type=ResourceType.BACKUP,
        resource_id=resource_id,
        resource_name=name,
        organization_id=_org_id(user),
        site_id=site_id,
        actor_id=user.id,
        actor_email=getattr(user, "email", None),
        extra_metadata={"what": what, **about},
        tags=["backup", what],
    )


def _org_site_filter(organization_id: UUID) -> Any:
    """Subquery of site IDs for the given organization."""
    return (
        select(Site.id)
        .where(Site.organization_id == organization_id, Site.deleted_at.is_(None))
        .scalar_subquery()
    )


def _scope_rows_to_grants(user: Any, rows: Any) -> list[Any]:
    """Drop the schedules the caller's per-user grant excludes.

    A site-limited operator who omits the ``site_id`` filter would otherwise see those of
    sibling sites. One of the whole organization (no site) is not shown to such a user
    either, as its backups are not. A NO-OP for super_admin / org_admin / grant-less
    users, whose ``is_site_limited`` is False.
    """
    granted = reachable_site_ids(user)
    return [r for r in rows if granted is None or r.site_id in granted]


async def _assert_storage_in_org(
    session: AsyncSession, storage_location_id: Any, org_id: UUID
) -> StorageLocation | None:
    """Reject a caller-supplied storage_location_id outside the caller's org.

    the backup create/schedule paths previously validated only
    site_id, letting an org bind a backup to another org's StorageLocation
    (cross-tenant write + use of the other org's decrypted storage creds), with
    the Celery scheduler re-firing it. The service-layer _resolve_storage is now
    org-scoped too; this gives the caller an immediate 404 instead of a silent
    run-time failure (and mirrors the storage GET/PATCH/DELETE guards).
    """
    if storage_location_id is None:
        return None
    loc = await BackupService(session).get_storage_location(storage_location_id)
    if not loc or loc.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Storage location not found")
    return loc


async def _type_of_storage(
    session: AsyncSession, sent: str | None, storage_location_id: Any, org_id: UUID
) -> str | None:
    """The storage type a backup is kept under: that of its location (E1678).

    "s3" with a location on this server's own disk was saved, and shown as a copy off-site.
    ``sent`` is None when the caller named no type.
    """
    location = await _assert_storage_in_org(session, storage_location_id, org_id)
    if location is None:
        return sent
    if sent not in (None, location.storage_type):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"The storage location {location.name} has the type {location.storage_type}, "
            f"not {sent}. Choose a location of that type, or leave the type out.",
        )
    return location.storage_type


async def _assert_devices_at_site(
    session: AsyncSession,
    device_ids: list[UUID] | None,
    site_id: UUID | None,
    org_id: UUID,
    *,
    one_is_enough: bool = False,
) -> None:
    """Refuse devices that the backup would not find: it ended as completed without them
    (E1678). ``one_is_enough``: for a backup that is made now, which says itself how many
    were not found."""
    if not device_ids:
        return
    found = select(func.count(Device.id)).where(
        Device.id.in_(device_ids),
        Device.deleted_at.is_(None),
        Device.site_id.in_(_org_site_filter(org_id)),
    )
    if site_id:
        found = found.where(Device.site_id == site_id)
    needed = 1 if one_is_enough else len(set(device_ids))
    if (await session.scalar(found) or 0) < needed:
        where = " at this site" if site_id else ""
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, f"One or more of the chosen devices were not found{where}"
        )


def _safe_download_filename(name: str | None, fallback: str) -> str:
    """NOTE H7: sanitize filenames before embedding in Content-Disposition.

    Attackers could otherwise inject newlines / quotes to forge headers
    (e.g. CRLF → ``\\r\\nSet-Cookie``) since storage_path is operator-
    controlled JSON. Strip directory parts and restrict to a safe charset.
    """
    base = os.path.basename(name or "") or fallback
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    # Belt-and-suspenders: cap length & enforce non-empty
    safe = safe[:255] or fallback
    return safe


# ---------------------------------------------------------------------------
# Storage locations sub-router (must be before main router to avoid
# /{backup_id} catch-all swallowing /storage-locations)
# ---------------------------------------------------------------------------

storage_router = APIRouter()


@storage_router.get("/types/supported", response_model=SupportedStorageTypes)
async def get_supported_storage_types(
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Return all supported storage backend types with their config fields."""
    return {"types": SUPPORTED_STORAGE_TYPES}


@storage_router.get("", response_model=list[StorageLocationResponse])
async def list_storage_locations(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("backup.view"))],
    storage_type: str | None = None,
    is_active: bool | None = None,
) -> Any:
    """List all configured storage locations."""
    svc = BackupService(session)
    return await svc.list_storage_locations(
        storage_type=storage_type,
        is_active=is_active,
        organization_id=_org_id(current_user),
    )


@storage_router.get("/{location_id}", response_model=StorageLocationResponse)
async def get_storage_location(
    location_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("backup.view"))],
) -> Any:
    loc = await BackupService(session).get_storage_location(location_id)
    if not loc or loc.organization_id != _org_id(current_user):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Storage location not found")
    return loc


@storage_router.post(
    "", response_model=StorageLocationResponse, status_code=status.HTTP_201_CREATED
)
async def create_storage_location(
    data: StorageLocationCreate,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin required")
    await _record(
        session,
        current_user,
        AuditAction.CREATE,
        "storage_location",
        name=data.name,
        storage_type=data.storage_type,
    )
    try:
        return await BackupService(session).create_storage_location(
            **data.model_dump(exclude_unset=True),
            organization_id=_org_id(current_user),
        )
    except ValueError as exc:
        # _validate_endpoint_url SSRF rejection bubbles as ValueError.
        # Translate to 400 so the FE can show a clear error.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail=reply_text(exc))


@storage_router.patch("/{location_id}", response_model=StorageLocationResponse)
async def update_storage_location(
    location_id: UUID,
    data: StorageLocationUpdate,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin required")
    org_id = _org_id(current_user)
    existing = await BackupService(session).get_storage_location(location_id)
    if not existing or existing.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Storage location not found")
    await _record(
        session,
        current_user,
        AuditAction.UPDATE,
        "storage_location",
        name=existing.name,
        resource_id=location_id,
        storage_type=existing.storage_type,
        fields=sorted(data.model_fields_set),
    )
    try:
        loc = await BackupService(session).update_storage_location(
            location_id, **data.model_dump(exclude_unset=True)
        )
    except (StorageLocationInUse, StorageLoginWouldMove) as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=reply_text(exc)) from None
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, detail=reply_text(exc)) from None
    if not loc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Storage location not found")
    return loc


@storage_router.delete("/{location_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_storage_location(
    location_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> None:
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin required")
    org_id = _org_id(current_user)
    existing = await BackupService(session).get_storage_location(location_id)
    if not existing or existing.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Storage location not found")
    await _record(
        session,
        current_user,
        AuditAction.DELETE,
        "storage_location",
        name=existing.name,
        resource_id=location_id,
        storage_type=existing.storage_type,
    )
    try:
        ok = await BackupService(session).delete_storage_location(location_id)
    except StorageLocationInUse as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, reply_text(exc)) from None
    if not ok:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Storage location not found")


@storage_router.post(
    "/{location_id}/test",
    response_model=StorageLocationTestResult,
    openapi_extra={
        "parameters": [
            {
                "name": "X-FreeSDN-Storage-Probe-Actor",
                "in": "header",
                "required": False,
                "schema": {"type": "string", "format": "uuid", "minLength": 36, "maxLength": 36},
                "description": "Initiating browser account. Send with the organization header; both must match current authentication. Grants no permission. Non-browser clients may omit both.",
            },
            {
                "name": "X-FreeSDN-Storage-Probe-Organization",
                "in": "header",
                "required": False,
                "schema": {"type": "string", "format": "uuid", "minLength": 36, "maxLength": 36},
                "description": "Initiating browser organization. Equality assertion only, never a target-organization override. Send with the actor header or omit both.",
            },
        ]
    },
)
async def test_storage_location(
    location_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
) -> Any:
    # align with create/update — the test endpoint
    # triggers a real outbound connection to the configured storage host, so
    # it must carry the same admin-only gate; without it any authenticated
    # user could trigger SSRF probes against internal hosts.
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin required")
    org_id = _org_id(current_user)
    existing = await BackupService(session).get_storage_location(location_id)
    if not existing or existing.organization_id != org_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Storage location not found")
    authority = await StorageProbeAuthority.capture(request, current_user, session)
    service = BackupService(session)
    service.org_id = authority.organization_id
    return await service.test_storage_location(
        location_id,
        created_by_id=authority.actor_id,
        authorize=authority.check,
        authorize_native=authority.check_deadline,
    )


# ---------------------------------------------------------------------------
# Main backups router
# ---------------------------------------------------------------------------

router = APIRouter()

# Mount storage-locations sub-router FIRST
router.include_router(storage_router, prefix="/storage-locations", tags=["Storage Locations"])


# ── Stats ──────────────────────────────────────────────────────────────────


@router.get("/stats", response_model=BackupStats)
async def get_backup_stats(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("backup.view"))],
    site_id: UUID | None = None,
) -> Any:
    """Get aggregate backup statistics."""
    org_id = _org_id(current_user)
    # validate the explicit site_id against the caller's per-user grant.
    assert_can_access_site(current_user, site_id, detail="Site not found")
    return await BackupService(session).get_stats(
        site_id=site_id,
        organization_id=org_id,
    )


@router.get("/database-status", response_model=DatabaseBackupStatusResponse)
async def get_database_backup_status(
    current_user: Annotated[CurrentUser, Depends(require_permissions("backup.view"))],
) -> Any:
    """State of the encrypted PostgreSQL/LogDB dumps made by the pg-backup service.

    This is the instance's disaster-recovery backup (every organization's data), so
    only an unscoped administrator may read it. On a fresh install it reports
    ``disabled`` / ``no_key`` until a public key is installed with
    ``scripts/backup-keygen.sh``; the API cannot install a key itself, by design,
    so a compromised web session can never redirect where backups are encrypted to.
    """
    if not (is_unscoped_superuser(current_user) or is_unscoped_org_admin(current_user)):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Administrator access required")
    return read_database_backup_status().as_dict()


# ── Export / Import ────────────────────────────────────────────────────────


@router.get("/export")
async def export_config(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    include_devices: bool = True,
    include_vlans: bool = True,
    include_ssids: bool = True,
    include_users: bool = True,
    include_automation: bool = True,
    include_settings: bool = True,
    compress: bool = False,
) -> Any:
    """
    Instant configuration export (pfSense-style).
    Returns a JSON file download.

    Passwords, keys and other fields known to hold a secret are left out. Free text
    (names, descriptions, the notes of a device, the names of subnets) is included as
    typed, also when somebody wrote a password in it.
    """
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin required")
    org_id = _org_id(current_user)
    await _record(session, current_user, AuditAction.EXPORT, "configuration", users=include_users)

    data = await BackupService(session).export_config(
        include_devices=include_devices,
        include_vlans=include_vlans,
        include_ssids=include_ssids,
        include_users=include_users,
        include_automation=include_automation,
        include_settings=include_settings,
        compress=compress,
        organization_id=org_id,
    )

    ts = utc_stamp()
    if compress:
        filename = _safe_download_filename(f"freesdn_config_{ts}.json.gz", "config.json.gz")
        media = "application/gzip"
    else:
        filename = _safe_download_filename(f"freesdn_config_{ts}.json", "config.json")
        media = "application/json"

    return Response(
        content=data,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _may_import(caller: Any) -> None:
    if not is_unscoped_superuser(caller):  # scope-aware
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Super admin required for import (aligned with /restore)",
        )


_configuration = uploaded(_may_import, NoFields, MAX_CONFIG_IMPORT_BYTES)


def _file(
    received: Annotated[tuple[UploadFile, NoFields], Depends(_configuration)],
) -> UploadFile:
    return received[0]


@router.post("/import", response_model=ImportResult, openapi_extra=form_schema())
async def import_config(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
    file: Annotated[UploadFile, Depends(_file)],
    dry_run: bool = Query(True),
    overwrite_existing: bool = Query(False),
) -> Any:
    """
    Import sites, controllers, devices and user profiles from a configuration file.

    Accepted: a .fsdn snapshot of this installation, encrypted or not, and the JSON file
    of Export, gzip-compressed or not. Not accepted: a Full backup (.fsdnvault), a .fsdn
    encrypted by another installation, and a file with a record of another organization.

    A record that was deleted here after the export is left out, with the records that
    belong to it, and a stored credential that is gone is left out of its device. The
    reply counts them, and `message` names them.

    Use dry_run=true to preview what would be imported. Super administrators only, as
    for a restore.
    """
    _may_import(current_user)
    org_id = _org_id(current_user)

    # Enforce file size limit — read in chunks
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_CONFIG_IMPORT_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"File too large. Maximum size is {MAX_CONFIG_IMPORT_BYTES // (1024 * 1024)} MB",
            )
        chunks.append(chunk)
    contents = b"".join(chunks)

    if not dry_run:
        await _record(
            session,
            current_user,
            AuditAction.IMPORT,
            "configuration",
            name=(file.filename or "")[:200] or None,
            overwrite=overwrite_existing,
        )
    try:
        result = await BackupService(session).import_config(
            contents,
            dry_run=dry_run,
            overwrite_existing=overwrite_existing,
            organization_id=org_id,
        )
    except HTTPException:
        # An answer of its own: a controller being written to refused its new settings
        # (503, Retry-After), nothing applied.
        raise
    except Exception as exc:
        # The request dependency rolls back the transaction. Do not let an
        # unexpected database/parser failure reach traceback-reporting middleware.
        log.error("Config import failed for organization %s (%s)", org_id, type(exc).__name__)
        raise HTTPException(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "Configuration import failed; check the configuration and retry.",
        ) from None
    # A rejected file used to come back as HTTP 200 with success=false. The
    # Backups page never checks `success` and never renders `message`, so a
    # file the importer refused (raw JSON export, an encrypted .fsdn from
    # /download, a corrupt archive) opened the preview dialog showing
    # "Sites 0 / Devices 0 / Version Unknown" and then produced a green
    # "Import complete" toast. Answer with the status the outcome deserves so
    # axios rejects and the operator sees WHY.
    if not result.get("success", False):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            reply_text(result.get("message") or "Import rejected"),
        )
    return result


# ── Schedules ──────────────────────────────────────────────────────────────


@router.get("/schedules", response_model=list[BackupScheduleResponse])
async def list_schedules(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("backup.view"))],
    site_id: UUID | None = None,
    is_enabled: bool | None = None,
) -> Any:
    org_id = _org_id(current_user)
    # validate an explicit site_id, then narrow the org-wide result to
    # the caller's granted sites (no-op for super_admin / org_admin).
    assert_can_access_site(current_user, site_id, detail="Site not found")
    schedules = await BackupService(session).list_schedules(
        site_id=site_id,
        is_enabled=is_enabled,
        organization_id=org_id,
    )
    return _scope_rows_to_grants(current_user, schedules)


@router.get("/schedules/{schedule_id}", response_model=BackupScheduleResponse)
async def get_schedule(
    schedule_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("backup.view"))],
) -> Any:
    org_id = _org_id(current_user)
    s = await BackupService(session).get_schedule_for_organization(schedule_id, org_id)
    if not s:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found")
    # enforce the per-user site grant on the resolved schedule. One of the whole
    # organization is not shown to a site-limited user, as in the list.
    if s.site_id is None and reachable_site_ids(current_user) is not None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found")
    assert_can_access_site(current_user, s.site_id, detail="Schedule not found")
    return s


@router.post(
    "/schedules",
    response_model=BackupScheduleResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_schedule(
    data: BackupScheduleCreate,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin required")
    org_id = _org_id(current_user)
    # Verify the target site belongs to the user's organization
    dump = data.model_dump(exclude_unset=True)
    if dump.get("site_id"):
        site = await session.get(Site, dump["site_id"])
        if not site or site.organization_id != org_id or site.deleted_at is not None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Site not found")
    await _assert_devices_at_site(session, data.device_ids, data.site_id, org_id)
    if data.storage_location_id is not None:
        dump["storage_type"] = await _type_of_storage(
            session, dump.get("storage_type"), data.storage_location_id, org_id
        )
    dump["organization_id"] = org_id
    await _record(
        session,
        current_user,
        AuditAction.CREATE,
        "schedule",
        name=data.name,
        site_id=dump.get("site_id"),
    )
    try:
        return await BackupService(session).create_schedule(**dump)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, reply_text(exc)) from exc


@router.put("/schedules/{schedule_id}", response_model=BackupScheduleResponse)
async def update_schedule(
    schedule_id: UUID,
    data: BackupScheduleUpdate,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin required")
    org_id = _org_id(current_user)
    existing = await BackupService(session).get_schedule_for_organization(schedule_id, org_id)
    if not existing:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found")
    updates = data.model_dump(exclude_unset=True)
    if updates.get("site_id"):
        site = await session.get(Site, updates["site_id"])
        if not site or site.organization_id != org_id or site.deleted_at is not None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found")
    # What the row already has may be sent back as it is, also when it is refused today.
    if updates.get("backup_type") not in (None, existing.backup_type, *BACKUP_TYPES):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"Unknown backup type. Use one of: {', '.join(BACKUP_TYPES)}.",
        )
    devices = updates.get("device_ids", existing.device_ids) or []
    site_id = updates.get("site_id", existing.site_id)
    if site_id != existing.site_id or {str(v) for v in devices} != set(existing.device_ids or []):
        await _assert_devices_at_site(session, devices, site_id, org_id)
    stored = existing.storage_type, existing.storage_location_id
    location_id = updates.get("storage_location_id", existing.storage_location_id)
    if (updates.get("storage_type") or stored[0], location_id) != stored and location_id:
        updates["storage_type"] = await _type_of_storage(
            session, updates.get("storage_type"), location_id, org_id
        )
    await _record(
        session,
        current_user,
        AuditAction.UPDATE,
        "schedule",
        name=existing.name,
        resource_id=schedule_id,
        site_id=existing.site_id,
        fields=sorted(updates),
    )
    try:
        s = await BackupService(session).update_schedule(schedule_id, **updates)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, reply_text(exc)) from exc
    if not s:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found")
    return s


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_schedule(
    schedule_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> None:
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin required")
    org_id = _org_id(current_user)
    existing = await BackupService(session).get_schedule_for_organization(schedule_id, org_id)
    if not existing:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found")
    await _record(
        session,
        current_user,
        AuditAction.DELETE,
        "schedule",
        name=existing.name,
        resource_id=schedule_id,
        site_id=existing.site_id,
    )
    ok = await BackupService(session).delete_schedule(schedule_id)
    if not ok:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found")


class ToggleBody(BaseModel):
    # Needed: a body that named the state otherwise ({"enabled": false}) was answered with
    # "ok" and switched the schedule on (E1738).
    is_enabled: bool


@router.post("/schedules/{schedule_id}/toggle")
async def toggle_schedule(
    schedule_id: UUID,
    body: ToggleBody,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Toggle a schedule on/off."""
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin required")
    org_id = _org_id(current_user)
    existing = await BackupService(session).get_schedule_for_organization(schedule_id, org_id)
    if not existing:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found")
    await _record(
        session,
        current_user,
        AuditAction.UPDATE,
        "schedule",
        name=existing.name,
        resource_id=schedule_id,
        site_id=existing.site_id,
        fields=["is_enabled"],
        is_enabled=body.is_enabled,
    )
    try:
        s = await BackupService(session).toggle_schedule(schedule_id, body.is_enabled)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, reply_text(exc)) from exc
    if not s:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Schedule not found")
    return {"ok": True}


# ── Restore ────────────────────────────────────────────────────────────────


@router.post("/restore", response_model=RestoreJobResponse)
async def restore_backup(
    data: RestoreRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[User, Depends(get_current_active_user)],
) -> Any:
    """Restore from a backup. Use dry_run=true to preview changes."""
    if not is_unscoped_superuser(current_user):  # scope-aware
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Super admin required for restore")
    org_id = _org_id(current_user)
    svc = BackupService(session)
    backup = await svc.get_backup_for_organization(data.backup_id, org_id)
    if not backup:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Backup not found")
    claims = getattr(current_user, "token_claims", None) or {}
    if (
        not data.dry_run
        and (data.restore_users or backup.include_secrets)
        and claims.get("auth_method") == "api_key"
    ):
        # The accounts, keys and sign-in providers of the archive are logins that outlive
        # the key, as an account made with it would be (E504).
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Sign in to restore a backup that brings accounts back; an API key cannot do it",
        )
    if not data.dry_run:
        await _record(
            session,
            current_user,
            AuditAction.RESTORE,
            "backup",
            name=backup.name,
            resource_id=backup.id,
            site_id=backup.site_id,
            full=bool(backup.include_secrets),
            users=data.restore_users,
            overwrite=data.overwrite_existing,
        )
    try:
        return await svc.restore_from_backup(
            data.backup_id,
            restore_devices=data.restore_devices,
            restore_vlans=data.restore_vlans,
            restore_ssids=data.restore_ssids,
            restore_users=data.restore_users,
            restore_automation=data.restore_automation,
            overwrite_existing=data.overwrite_existing,
            dry_run=data.dry_run,
            organization_id=org_id,
            initiated_by_id=current_user.id,
            contributors=data.contributors,
            passphrase=data.passphrase,
        )
    except ValueError as e:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            reply_text(
                backup_failure_detail(
                    e, "Backup restore input or storage configuration is invalid."
                )
            ),
        ) from None
    except Exception as exc:
        log.error("Backup restore failed for org=%s (%s)", org_id, type(exc).__name__)
        raise HTTPException(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            reply_text(backup_failure_detail(exc, "Backup restore failed")),
        ) from None


@router.get("/{backup_id}/manifest", response_model=BackupManifestPreview)
async def preview_backup_manifest(
    backup_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("backup.view"))],
) -> Any:
    """Preview a backup's manifest WITHOUT restoring — the per-contributor
    sections + counts + per-contributor restorability. Powers the
    pre-restore selection UI. Super-admin only (same gate as restore,
    since the preview decrypts the archive)."""
    if not is_unscoped_superuser(current_user):  # scope-aware
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Super admin required to preview a backup")
    org_id = _org_id(current_user)
    try:
        return await BackupService(session).preview_backup_manifest(
            backup_id,
            org_id,
        )
    except ValueError as e:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND,
            reply_text(backup_failure_detail(e, "Backup manifest is unavailable.")),
        ) from None
    except Exception as exc:
        log.error("Backup manifest failed for org=%s (%s)", org_id, type(exc).__name__)
        raise HTTPException(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            reply_text(backup_failure_detail(exc, "Backup manifest is unavailable")),
        ) from None


@router.get("/restore/{job_id}", response_model=RestoreJobResponse)
async def get_restore_job(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("backup.view"))],
) -> Any:
    """Get status of a restore job. Super-admin only (same gate as restore, since its
    report names accounts and records of the whole organization)."""
    if not is_unscoped_superuser(current_user):  # scope-aware
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Super admin required for restore")
    org_id = _org_id(current_user)
    job = await BackupService(session).get_restore_job_for_organization(job_id, org_id)
    if not job:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Restore job not found")
    return job


# ── Backup CRUD ────────────────────────────────────────────────────────────


@router.get("/", response_model=BackupListResponse)
async def list_backups(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("backup.view"))],
    site_id: UUID | None = None,
    backup_type: str | None = None,
    status_filter: str | None = Query(None, alias="status"),
    storage_type: str | None = None,
    search: str | None = Query(None, max_length=256),
    page: int = Query(1, ge=1),
    per_page: int = Query(20, ge=1, le=200),
) -> Any:
    """List backups with filters and pagination."""
    org_id = _org_id(current_user)
    # validate an explicit site_id against the caller's per-user grant.
    assert_can_access_site(current_user, site_id, detail="Site not found")
    # Site-limited callers must not see sibling-site backups. Push the grant
    # into the QUERY rather than filtering the page afterwards.
    #
    # The previous version paginated in SQL and then filtered those 20 rows in
    # Python, overwriting total/pages with the post-filter counts. If the newest
    # 20 backups belonged to a site the caller was not granted, they were shown
    # "No backups" and a total of 0 while their own site's backups sat on page
    # 2 -- the rows were not hidden so much as never reached. Filtering in SQL
    # also makes the pagination arithmetic honest again.
    reachable = reachable_site_ids(current_user)
    grants = list(reachable) if reachable is not None else None
    return await BackupService(session).list_backups(
        site_id=site_id,
        backup_type=backup_type,
        status=status_filter,
        storage_type=storage_type,
        search=search,
        page=page,
        per_page=per_page,
        organization_id=org_id,
        accessible_site_ids=grants,
    )


@router.get("/{backup_id}", response_model=BackupResponse)
async def get_backup(
    backup_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("backup.view"))],
) -> Any:
    org_id = _org_id(current_user)
    backup = await BackupService(session).get_backup_for_organization(backup_id, org_id)
    if not backup:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Backup not found")
    # enforce the per-user site grant on the resolved backup. One of the whole organization
    # is not shown to a site-limited user, as in the list.
    if backup.site_id is None and reachable_site_ids(current_user) is not None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Backup not found")
    assert_can_access_site(current_user, backup.site_id, detail="Backup not found")
    return backup


@router.post(
    "/",
    response_model=BackupResponse,
    status_code=status.HTTP_201_CREATED,
    openapi_extra=vault_consumption_openapi("create"),
)
async def create_backup(
    data: BackupCreate,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
) -> Any:
    """
    Create and execute a backup.

    - Full backup: all config data
    - Device-specific: only selected devices
    - Supports local, S3, SFTP, FTP, Google Drive, Dropbox, WebDAV storage
    """
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin required")
    # A full vault carries account credentials and can recover platform access.
    # Match the restore authority; choosing the sealing passphrase is not an
    # authorization grant. Config snapshots retain the existing admin policy.
    if data.include_secrets and not is_unscoped_superuser(current_user):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Super admin required for a full vault backup"
        )
    org_id = _org_id(current_user)
    # Verify the target site belongs to the user's organization
    if data.site_id:
        site = await session.get(Site, data.site_id)
        if not site or site.organization_id != org_id or site.deleted_at is not None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Site not found")
    # "Run now" of a schedule sends the devices it was saved with, and one of them can be
    # deleted or moved by now: its own runs go on without that one (E1734).
    await _assert_devices_at_site(
        session, data.device_ids, data.site_id, org_id, one_is_enough=True
    )
    sent_type = data.storage_type if "storage_type" in data.model_fields_set else None
    if sent_type and data.storage_location_id:
        # It sends the type of the schedule as well, which may be from before E1678, or from
        # before the location got another one. Its own runs take the type of the location.
        saved = await BackupService(session).list_schedules(organization_id=org_id)
        if (sent_type, data.storage_location_id) in {
            (row.storage_type, row.storage_location_id) for row in saved
        }:
            sent_type = None
    storage_type = (
        await _type_of_storage(session, sent_type, data.storage_location_id, org_id)
        or data.storage_type
    )

    try:
        # Before a vault's one-time permission is used up or a failed row is written.
        require_storage_location(storage_type, data.storage_location_id)
        if data.include_secrets:
            _browser_context(request, current_user)
        await _record(
            session,
            current_user,
            AuditAction.BACKUP,
            "backup",
            name=data.name,
            site_id=data.site_id,
            full=data.include_secrets,
            storage_type=storage_type,
        )
        if data.include_secrets:
            return await create_confirmed_vault(session, request, current_user, data)
        return await BackupService(session).create_backup(
            name=data.name,
            description=data.description,
            backup_type=data.backup_type,
            site_id=data.site_id,
            device_ids=data.device_ids,
            include_devices=data.include_devices,
            include_vlans=data.include_vlans,
            include_ssids=data.include_ssids,
            include_users=data.include_users,
            include_automation=data.include_automation,
            storage_type=storage_type,
            storage_location_id=data.storage_location_id,
            is_encrypted=data.is_encrypted,
            include_secrets=data.include_secrets,
            passphrase=data.passphrase,
            retention_days=data.retention_days,
            created_by_id=current_user.id,
            organization_id=org_id,  # NOTE C4: tenant-scope
        )
    except HTTPException:
        raise
    except ValueError as e:
        # Operator-actionable input error (e.g. a Full backup without a passphrase) —
        # surface it rather than the generic 500 below, which hides the cause.
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            reply_text(
                backup_failure_detail(e, "Backup input or storage configuration is invalid.")
            ),
        ) from None
    except Exception as exc:
        # Provider/database tracebacks may contain credentials or decrypted
        # archive input. Keep correlation IDs and the class, never raw text.
        log.error(
            "Backup creation failed for org=%s user=%s (%s)",
            org_id,
            current_user.id,
            type(exc).__name__,
        )
        detail = backup_failure_detail(exc, "Backup creation failed")
        if isinstance(exc, BackupRecoveryError) and exc.reply:
            detail = reply_text(exc.reply)
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, detail) from None


async def _record_download(session: AsyncSession, user: CurrentUser, backup: Backup) -> None:
    await _record(
        session,
        user,
        AuditAction.EXPORT,
        "backup",
        name=backup.name,
        resource_id=backup.id,
        site_id=backup.site_id,
        full=bool(backup.include_secrets),
    )


@router.get(
    "/{backup_id}/download",
    response_class=Response,
    openapi_extra=vault_consumption_openapi("download_recorded"),
)
async def download_backup(
    backup_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
) -> Any:
    """Download a backup file."""
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin required")
    org_id = _org_id(current_user)
    svc = BackupService(session)
    backup = await svc.get_backup_for_organization(backup_id, org_id)
    if not backup:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Backup not found")

    # Enforce the account-secret boundary before reading any storage bytes.
    if backup.include_secrets and not is_unscoped_superuser(current_user):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Super admin required to download a full vault backup"
        )

    # Each answer below is a plan or the bytes: nothing left the server before its row.
    if backup.include_secrets:
        vault = await confirmed_vault_download(request, current_user, backup)
        await _record_download(session, current_user, backup)
        return vault

    try:
        authority, backend = await BackupDownloadAuthority.start(request, current_user, backup)
        local_source = await svc.local_download_source(backup, backend=backend)
        if local_source is not None:
            settings = get_settings()
            filename = (backup.storage_path or "").rsplit("/", 1)[-1]
            safe_name = _safe_download_filename(filename, f"backup_{backup_id}.fsdn")
            await _record_download(session, current_user, backup)
            return LocalDownloadResponse(
                local_source,
                DownloadPool(
                    Path(settings.BACKUP_DOWNLOAD_SPOOL),
                    slots=settings.BACKUP_DOWNLOAD_SLOTS,
                    limit=MAX_BACKUP_IMPORT_BYTES,
                    free_floor=settings.BACKUP_DOWNLOAD_FREE_BYTES,
                ),
                safe_name,
                seconds=settings.BACKUP_DOWNLOAD_SECONDS,
                authorize=authority.check,
            )
        remote_source = svc.webdav_download_source(backup, backend=backend)
        if remote_source is not None:
            settings = get_settings()
            filename = (backup.storage_path or "").rsplit("/", 1)[-1]
            safe_name = _safe_download_filename(filename, f"backup_{backup_id}.fsdn")
            await _record_download(session, current_user, backup)
            return RemoteDownloadResponse(
                remote_source,
                DownloadPool(
                    Path(settings.BACKUP_DOWNLOAD_SPOOL),
                    slots=settings.BACKUP_DOWNLOAD_SLOTS,
                    limit=MAX_BACKUP_IMPORT_BYTES,
                    free_floor=settings.BACKUP_DOWNLOAD_FREE_BYTES,
                ),
                safe_name,
                seconds=settings.BACKUP_DOWNLOAD_SECONDS,
                authorize=authority.check,
            )
        result = await svc.download_backup(backup_id, backend=backend)
        await authority.check()
    except HTTPException:
        raise
    except (BackupInputError, BackupArtifactError) as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, reply_text(exc)) from None
    except Exception as exc:
        log.error("Backup download failed for org=%s (%s)", org_id, type(exc).__name__)
        raise HTTPException(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            reply_text(backup_failure_detail(exc, "Backup file is unavailable")),
        ) from None
    if not result:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Backup file not found")
    await _record_download(session, current_user, backup)

    data, filename = result
    # NOTE H7: sanitize before embedding in the header — storage_path is
    # operator-controlled and could otherwise inject CRLF / quotes.
    safe_name = _safe_download_filename(filename, f"backup_{backup_id}.fsdn")
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            # download_backup has verified exactly data against this catalog
            # snapshot. Legacy absence remains explicitly unverified.
            "X-FreeSDN-Artifact-Integrity": (
                "verified" if backup.artifact_integrity == "recorded" else "legacy_unverified"
            ),
        },
    )


async def _legacy_vault_response(
    backup_id: UUID,
    request: Request,
    session: AsyncSession,
    user: CurrentUser,
    operation: str,
) -> Response:
    if not is_unscoped_superuser(user):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Super admin required to download a full vault backup"
        )
    backup = await BackupService(session).get_backup_for_organization(backup_id, _org_id(user))
    if backup is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Backup not found")
    vault = await confirmed_vault_download(request, user, backup, operation=operation)
    if operation == "download_legacy":  # an observation answers with a checksum only
        await _record_download(session, user, backup)
    return vault


@router.post(
    "/{backup_id}/vault-observation", openapi_extra=vault_consumption_openapi("observe_legacy")
)
async def observe_legacy_vault(
    backup_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
) -> Any:
    """Observe legacy bytes with fresh permission and explicit acknowledgment.

    JSON body: {"legacy_acknowledged": true}. The one-use proof is carried only
    in X-FreeSDN-Vault-Proof. The response contains a current observed identity
    and a new purpose-bound proof without extending authentication freshness.
    """
    return await _legacy_vault_response(backup_id, request, session, current_user, "observe_legacy")


@router.post(
    "/{backup_id}/vault-download",
    response_class=Response,
    openapi_extra=vault_consumption_openapi("download_legacy"),
)
async def download_legacy_vault(
    backup_id: UUID,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
) -> Any:
    """Download the exact legacy observation under its one-use proof.

    JSON body includes legacy_acknowledged:true and the unchanged
    observed_identity {version, bytes, sha256}. Current bytes are checked before
    delivery; the resulting integrity label remains legacy_unverified.
    """
    return await _legacy_vault_response(
        backup_id, request, session, current_user, "download_legacy"
    )


@router.delete("/{backup_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_backup(
    backup_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
) -> None:
    """Delete a backup and its storage file."""
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin required")
    org_id = _org_id(current_user)
    svc = BackupService(session)
    backup = await svc.get_backup_for_organization(backup_id, org_id)
    if not backup:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Backup not found")

    await _record(
        session,
        current_user,
        AuditAction.DELETE,
        "backup",
        name=backup.name,
        resource_id=backup_id,
        site_id=backup.site_id,
        full=bool(backup.include_secrets),
        storage_type=backup.storage_type,
        storage_path=backup.storage_path,
    )
    ok = await svc.delete_backup(backup_id)
    if not ok:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Backup not found")


@router.post("/{backup_id}/forget", status_code=status.HTTP_204_NO_CONTENT)
async def forget_backup(
    backup_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(get_current_active_user)],
) -> None:
    """Remove a backup's record without deleting its file.

    For a record the delete cannot remove: its destination cannot prune, or the file is
    already gone and the destination answers in a way FreeSDN cannot tell apart from a
    refused read. FreeSDN does not touch the destination: remove the file there
    yourself if it is still present. Recorded in the audit log with the file's path.
    """
    if not is_unscoped_org_admin(current_user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin required")
    org_id = _org_id(current_user)
    svc = BackupService(session)
    backup = await svc.get_backup_for_organization(backup_id, org_id)
    if not backup:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Backup not found")
    name, storage_type, storage_path = backup.name, backup.storage_type, backup.storage_path

    if not await svc.forget_backup(backup_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Backup not found")
    # In the forgetting transaction: the record goes only with its audit row.
    await AuditService(session).log(
        action=AuditAction.DELETE,
        resource_type=ResourceType.BACKUP,
        resource_id=backup_id,
        resource_name=name,
        actor_id=current_user.id,
        actor_email=getattr(current_user, "email", None),
        organization_id=org_id,
        extra_metadata={
            "record_only": True,
            "storage_type": storage_type,
            "storage_path": storage_path,
        },
        tags=["backup", "forget"],
        strict=True,
    )
    await session.commit()
