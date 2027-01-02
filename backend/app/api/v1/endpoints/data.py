# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Data Import/Export Endpoints
============================================

REST API for data import/export operations:
  GET    /summary          - Job summary (recent exports/imports)
  POST   /exports          - Start an export job
  GET    /exports           - List export jobs
  GET    /exports/{id}      - Get export job status
  GET    /exports/{id}/download - Download exported file
  POST   /imports/validate  - Validate/preview an import file
  POST   /imports           - Start an import job
  GET    /imports            - List import jobs
  GET    /imports/{id}       - Get import job status
  POST   /imports/{id}/rollback - Rollback a completed import

Every route asks for an administrator, the reads too: an export holds the email and
role of every user and the address of every controller and device (E952).
"""

import contextlib
import logging
from collections.abc import Iterator
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import CursorResult, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.background import BackgroundTask

from app.api.v1.deps import get_current_active_user
from app.core.dependencies import changes_nothing, is_unscoped_org_admin
from app.core.private_files import open_private, unlink_private, write_private
from app.core.security_utils import MAX_CONFIG_IMPORT_BYTES
from app.core.site_access import assert_can_access_site
from app.core.upload_form import form_schema, uploaded
from app.db import get_session
from app.models import User
from app.models.import_export import ConflictResolution, ImportSource
from app.schemas.import_export import (
    DataJobSummary,
    ExportJobListResponse,
    ExportJobResponse,
    ExportRequest,
    ImportJobListResponse,
    ImportJobResponse,
    ImportValidationResult,
)
from app.services.audit import log_request_change
from app.services.import_export import (
    DATA_DIR,
    DataImportExportService,
    exported_file_is_limited,
)

logger = logging.getLogger(__name__)

router = APIRouter()

Svc = DataImportExportService

# DoS guard: upper bound on the in-memory ExportJob scan used by the
# site-limited /exports branch (ExportJob.site_ids is JSONB, so the per-user
# site-grant visibility filter can't be pushed into SQL). Without a cap a
# site-limited user could force the whole org's ExportJob table into memory.
# Generous enough to fully cover normal orgs; pathological orgs see the
# most-recent window. Proper fix = SQL-native JSONB membership filtering.
_EXPORT_SCAN_CAP = 2000


def require_admin(user: User) -> None:
    # Scope-aware: a scoped key narrowed below admin must not pass.
    if not is_unscoped_org_admin(user):
        raise HTTPException(status_code=403, detail="Admin access required")


def _org_id(user: User) -> Any:
    """Extract organization_id from the current user, raising if absent."""
    oid = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(400, detail="Organization context required")
    return oid


def _export_visible_to(user: User, job: Any) -> bool:
    """Per-user site-grant visibility for an export job.

    An :class:`ExportJob` carries ``site_ids`` (JSONB list of the site UUIDs the
    export targets). The data-export endpoints previously filtered only on
    ``organization_id``, so a site-limited operator could list / read / download
    a SIBLING site's export — or an org-wide export containing every site's data.

    Rules (no-op for super_admin / org_admin / grant-less users, exactly like
    ``can_access_site``):
      * non site-limited user  → always visible (returns True).
      * site-limited user, job targets specific ``site_ids`` → visible only if
        EVERY targeted site is within the user's grant.
      * site-limited user, job has EMPTY ``site_ids`` → org-wide export (data
        across all sites); NOT visible — it would leak sibling-site data.
      * site-limited user, a file made before an export with ``site_ids`` was
        limited to them → NOT visible: it holds the whole organization.
    """
    if not getattr(user, "is_site_limited", False):
        return True
    raw_ids = getattr(job, "site_ids", None) or []
    if not raw_ids:
        # Org-wide export spans every site → off-limits to a site-limited user.
        return False
    for sid in raw_ids:
        try:
            site_uuid = sid if isinstance(sid, UUID) else UUID(str(sid))
        except (ValueError, TypeError):
            # Unparseable site id → fail closed.
            return False
        if not user.can_access_site(site_uuid):
            return False
    return exported_file_is_limited(job)


# =============================================================================
# Summary
# =============================================================================


@router.get("/summary", response_model=DataJobSummary)
async def get_job_summary(
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_active_user),
) -> Any:
    """Get summary of import/export activity scoped to user's organization."""
    from app.models.import_export import ExportJob, ImportJob, JobStatus

    require_admin(user)
    org_id = _org_id(user)

    # Fetch org-scoped summary (all counters constrained to this organization)
    data = await Svc.get_job_summary(session, organization_id=org_id)

    # Filter recent exports to this organization AND the caller's site grant.
    # (A site-limited user must not see sibling-site / org-wide export jobs.)
    data["recent_exports"] = [
        ExportJobResponse.model_validate(e)
        for e in data["recent_exports"]
        if e.organization_id == org_id and _export_visible_to(user, e)
    ]
    # Filter recent imports to this organization (imports carry no site dimension)
    data["recent_imports"] = [
        ImportJobResponse.model_validate(i)
        for i in data["recent_imports"]
        if i.organization_id == org_id
    ]

    # Recount totals scoped to organization (and to the caller's site grant for
    # exports, which are site-targetable).
    if "total_exports" in data:
        if getattr(user, "is_site_limited", False):
            org_exports = (
                (
                    await session.execute(
                        select(ExportJob).where(ExportJob.organization_id == org_id)
                    )
                )
                .scalars()
                .all()
            )
            data["total_exports"] = sum(1 for e in org_exports if _export_visible_to(user, e))
        else:
            count_exports = select(func.count(ExportJob.id)).where(
                ExportJob.organization_id == org_id
            )
            data["total_exports"] = (await session.execute(count_exports)).scalar_one()
    if "total_imports" in data:
        count_imports = select(func.count(ImportJob.id)).where(ImportJob.organization_id == org_id)
        data["total_imports"] = (await session.execute(count_imports)).scalar_one()

    # active_jobs from the service is already org-scoped. For a site-limited
    # caller the EXPORT portion must also honour the per-user site grant
    # (ExportJob.site_ids is JSONB, not a SQL-AND-able column), exactly like
    # total_exports above. Recompute the visible active-export count and add the
    # org-scoped active-import count (imports carry no site dimension).
    if getattr(user, "is_site_limited", False):
        active_export_rows = (
            (
                await session.execute(
                    select(ExportJob).where(
                        ExportJob.organization_id == org_id,
                        ExportJob.status.in_([JobStatus.PENDING, JobStatus.IN_PROGRESS]),
                    )
                )
            )
            .scalars()
            .all()
        )
        visible_active_exports = sum(1 for e in active_export_rows if _export_visible_to(user, e))
        data["active_jobs"] = visible_active_exports + data.get("active_imports", 0)
    # Drop the helper components so they are not passed to DataJobSummary(**data)
    # (the schema has no such fields).
    data.pop("active_exports", None)
    data.pop("active_imports", None)

    return DataJobSummary(**data)


async def _record_data_job(
    session: AsyncSession,
    request: Request | None,
    user: User,
    job: Any,
    action: str,
    changes: dict[str, Any] | None = None,
) -> None:
    """Record who made, downloaded, started or rolled back an export or import (E955)"""
    await log_request_change(
        session,
        request,
        actor=user,
        action=action,
        resource_type=action.partition(".")[0],
        resource=job,
        organization_id=job.organization_id,
        changes=changes,
    )


async def _close_unqueued(session: AsyncSession, job: Any, nothing: str) -> bool:
    """End a job the broker did not take, with the reason: it read "pending" for good, and
    no worker was ever told about it (E536). False when it is not pending any more: the
    broker had taken it, only its answer was lost, and a worker has the job (E1189)."""
    from app.models.import_export import JobStatus

    model = type(job)
    closed = await session.execute(
        update(model)
        .where(model.id == job.id, model.status == JobStatus.PENDING)
        .values(
            status=JobStatus.FAILED,
            completed_at=datetime.now(UTC),
            error_message=(
                f"It could not be queued: the task queue did not answer. Nothing was {nothing}; "
                "start it again"
            ),
        )
        .execution_options(synchronize_session=False)
    )
    await session.commit()
    await session.refresh(job)
    return bool(cast(CursorResult[Any], closed).rowcount)


# =============================================================================
# Exports
# =============================================================================


@router.post(
    "/exports",
    response_model=ExportJobResponse,
    status_code=201,
    dependencies=[Depends(changes_nothing)],
)
async def create_export(
    body: ExportRequest,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_active_user),
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """Start a new export job (runs in background)."""
    require_admin(user)
    org_id = _org_id(user)
    # Per-user site-grant: a caller may only export sites they can access.
    # require_admin already restricts this route to org/super admins (never
    # site-limited), but assert defensively in case the grant model evolves.
    for sid in body.site_ids or []:
        assert_can_access_site(user, sid, detail="Export job not found")
    job = await Svc.create_export_job(
        session,
        export_format=body.format,
        scope=body.scope,
        entity_types=body.entity_types,
        entity_filters=body.entity_filters,
        organization_id=org_id,
        site_ids=body.site_ids,
        created_by=user.id,
    )
    # Stored before the queue has the job: a worker that takes it at once holds the row
    # until the job ends, and writing the id after that made the answer wait (E1194).
    job.celery_task_id = str(uuid4())
    await session.commit()

    # Dispatch Celery task
    from app.tasks.import_export import run_export_job

    try:
        run_export_job.apply_async(args=[str(job.id)], task_id=job.celery_task_id)
    except Exception as exc:
        # Broker unavailable / disconnected: the job row is committed but could
        # not be queued. Surface 503 so the client knows the export won't run
        # instead of leaking a kombu OperationalError as a generic 500.
        if await _close_unqueued(session, job, "exported"):
            raise HTTPException(
                status_code=503, detail="Export service temporarily unavailable"
            ) from exc

    await _record_data_job(
        session,
        request,
        user,
        job,
        "data_export.create",
        {
            "format": str(body.format),
            "scope": str(body.scope),
            "entity_types": body.entity_types or [],
            "site_ids": [str(sid) for sid in body.site_ids or []],
        },
    )
    await session.commit()

    return ExportJobResponse.model_validate(job)


@router.get("/exports", response_model=ExportJobListResponse)
async def list_exports(
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_active_user),
    limit: int = Query(20, ge=1, le=100),
) -> Any:
    """List export jobs scoped to the current user's organization."""
    from app.models.import_export import ExportJob

    require_admin(user)
    org_id = _org_id(user)
    base = select(ExportJob).where(ExportJob.organization_id == org_id)

    if getattr(user, "is_site_limited", False):
        # Per-user site grant: ExportJob.site_ids is a JSONB list, so visibility
        # cannot be expressed as a single AND-able column predicate. Fetch the
        # org-scoped jobs and filter through the same rule used for single-
        # resource reads, then report the visible total.
        all_rows = (
            (
                await session.execute(
                    base.order_by(ExportJob.created_at.desc()).limit(_EXPORT_SCAN_CAP)
                )
            )
            .scalars()
            .all()
        )
        visible = [j for j in all_rows if _export_visible_to(user, j)]
        total = len(visible)
        items = visible[:limit]
    else:
        count_q = select(func.count(ExportJob.id)).where(ExportJob.organization_id == org_id)
        total = (await session.execute(count_q)).scalar_one()
        result = await session.execute(base.order_by(ExportJob.created_at.desc()).limit(limit))
        items = list(result.scalars().all())

    return ExportJobListResponse(
        items=[ExportJobResponse.model_validate(j) for j in items],
        total=total,
    )


@router.get("/exports/{job_id}", response_model=ExportJobResponse)
async def get_export(
    job_id: UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_active_user),
) -> Any:
    """Get export job status."""
    require_admin(user)
    job = await Svc.get_export_job(session, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Export job not found")
    if job.organization_id != _org_id(user):
        raise HTTPException(status_code=404, detail="Export job not found")
    # Per-user site grant: a site-limited user may not read a sibling-site or
    # org-wide export job (404 shape — no existence oracle).
    if not _export_visible_to(user, job):
        raise HTTPException(status_code=404, detail="Export job not found")
    return ExportJobResponse.model_validate(job)


@router.get("/exports/{job_id}/download")
async def download_export(
    job_id: UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_active_user),
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """Download the exported file."""
    require_admin(user)
    job = await Svc.get_export_job(session, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Export job not found")
    if job.organization_id != _org_id(user):
        raise HTTPException(status_code=404, detail="Export job not found")
    # Per-user site grant: a site-limited user may not download a
    # sibling-site or org-wide export file (404 shape — no existence oracle).
    if not _export_visible_to(user, job):
        raise HTTPException(status_code=404, detail="Export job not found")
    if not job.file_path:
        raise HTTPException(status_code=404, detail="Export file not available")
    path = Path(job.file_path).absolute()
    try:
        path.relative_to(DATA_DIR.absolute())
    except ValueError:
        raise HTTPException(status_code=403, detail="Access denied") from None
    try:
        handle = open_private(path, 256 * 1024 * 1024)
    except OSError:
        raise HTTPException(status_code=404, detail="Export file not available") from None

    extension = "yaml" if job.export_format == "yaml" else "json"
    filename = f"export_{job.id}.{extension}"
    # Committed before the file leaves. The session of the request ends after the answer:
    # a download that is broken off would lose its record, and a slow one would hold the
    # audit log's lock, which every other record waits for. The job is not read again: a
    # rollback here forgets it.
    try:
        await _record_data_job(session, request, user, job, "data_export.download")
        await session.commit()
    except Exception as exc:
        logger.warning("The download of an export was not recorded (%s)", type(exc).__name__)
        with contextlib.suppress(Exception):
            await session.rollback()

    def chunks() -> Iterator[bytes]:
        try:
            while block := handle.read(1024 * 1024):
                yield block
        finally:
            handle.close()

    return StreamingResponse(
        chunks(),
        media_type="application/x-yaml" if extension == "yaml" else "application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        background=BackgroundTask(handle.close),
    )


# =============================================================================
# Import Validation
# =============================================================================


class _ImportFields(BaseModel):
    """The other fields of an import's form. The routes know their values."""

    source_format: str = "freesdn"
    conflict_resolution: str = "skip"


_Import = Annotated[
    tuple[UploadFile, _ImportFields],
    Depends(uploaded(require_admin, _ImportFields, MAX_CONFIG_IMPORT_BYTES)),
]
_SOURCE_FORMAT = {"type": "string", "default": "freesdn"}
_CONFLICTS = {"type": "string", "default": "skip"}


def _file(received: _Import) -> UploadFile:
    return received[0]


def _source_format(received: _Import) -> str:
    return received[1].source_format


def _conflict_resolution(received: _Import) -> str:
    return received[1].conflict_resolution


@router.post(
    "/imports/validate",
    response_model=ImportValidationResult,
    openapi_extra=form_schema(source_format=_SOURCE_FORMAT),
)
async def validate_import_file(
    file: Annotated[UploadFile, Depends(_file)],
    source_format: Annotated[str, Depends(_source_format)] = "freesdn",
    user: User = Depends(get_current_active_user),
) -> Any:
    """Validate and preview an import file before starting import."""
    require_admin(user)

    # Save temp file
    upload_dir = DATA_DIR / "uploads"
    temp_path = upload_dir / f"validate_{uuid4().hex}.upload"

    try:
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
        content = b"".join(chunks)
        write_private(temp_path, content)

        result = await Svc.validate_import_file(str(temp_path), source_format)
        # Failure results from the service may omit source_format. Preserve a
        # valid response contract for rejected files instead of raising a 500.
        return ImportValidationResult(**{"source_format": source_format, **result})
    finally:
        unlink_private(temp_path)


# =============================================================================
# Imports
# =============================================================================


def _known(what: str, value: str, choices: type[StrEnum]) -> str:
    """``value``, or a 422 that names the choices. Any text was stored: one the import does
    not know did nothing to what exists already and was not counted (E1192)."""
    if value not in set(choices):
        raise HTTPException(422, detail=f"Unknown {what}. Use one of: {', '.join(choices)}")
    return value


@router.post(
    "/imports",
    response_model=ImportJobResponse,
    status_code=201,
    openapi_extra=form_schema(source_format=_SOURCE_FORMAT, conflict_resolution=_CONFLICTS),
)
async def create_import(
    file: Annotated[UploadFile, Depends(_file)],
    source_format: Annotated[str, Depends(_source_format)] = "freesdn",
    conflict_resolution: Annotated[str, Depends(_conflict_resolution)] = "skip",
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_active_user),
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """Start a new import job. Uploads file and runs in background."""
    require_admin(user)
    org_id = _org_id(user)
    source_format = _known("source format", source_format, ImportSource)
    conflict_resolution = _known("conflict handling", conflict_resolution, ConflictResolution)

    # Save uploaded file
    upload_dir = DATA_DIR / "uploads"
    dest_path = upload_dir / f"import_{uuid4().hex}.upload"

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
    content = b"".join(chunks)
    write_private(dest_path, content)

    try:
        job = await Svc.create_import_job(
            session,
            source_format=source_format,
            conflict_resolution=conflict_resolution,
            organization_id=org_id,
            original_filename=file.filename[:255] if file.filename else None,
            file_path=str(dest_path),
            file_size_bytes=len(content),
            created_by=user.id,
        )
        # Before the queue has the job, as for an export (E1194).
        job.celery_task_id = str(uuid4())
        await session.commit()
    except Exception:
        # No job names the file, so nothing would ever read it (E1192).
        unlink_private(dest_path)
        raise

    # Dispatch Celery task
    from app.tasks.import_export import run_import_job

    try:
        run_import_job.apply_async(args=[str(job.id)], task_id=job.celery_task_id)
    except Exception as exc:
        # Broker unavailable / disconnected: the job row is committed but could
        # not be queued. Surface 503 so the client knows the import won't run
        # instead of leaking a kombu OperationalError as a generic 500.
        if await _close_unqueued(session, job, "imported"):
            raise HTTPException(
                status_code=503, detail="Import service temporarily unavailable"
            ) from exc

    await _record_data_job(
        session,
        request,
        user,
        job,
        "data_import.create",
        {"format": source_format, "conflict_resolution": conflict_resolution},
    )
    await session.commit()

    return ImportJobResponse.model_validate(job)


@router.get("/imports", response_model=ImportJobListResponse)
async def list_imports(
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_active_user),
    limit: int = Query(20, ge=1, le=100),
) -> Any:
    """List import jobs scoped to the current user's organization."""
    from app.models.import_export import ImportJob

    require_admin(user)
    org_id = _org_id(user)
    base = select(ImportJob).where(ImportJob.organization_id == org_id)
    count_q = select(func.count(ImportJob.id)).where(ImportJob.organization_id == org_id)
    total = (await session.execute(count_q)).scalar_one()
    result = await session.execute(base.order_by(ImportJob.created_at.desc()).limit(limit))
    items = list(result.scalars().all())
    return ImportJobListResponse(
        items=[ImportJobResponse.model_validate(j) for j in items],
        total=total,
    )


@router.get("/imports/{job_id}", response_model=ImportJobResponse)
async def get_import(
    job_id: UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_active_user),
) -> Any:
    """Get import job status."""
    require_admin(user)
    job = await Svc.get_import_job(session, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Import job not found")
    if job.organization_id != _org_id(user):
        raise HTTPException(status_code=404, detail="Import job not found")
    return ImportJobResponse.model_validate(job)


@router.post("/imports/{job_id}/rollback", response_model=ImportJobResponse)
async def rollback_import(
    job_id: UUID,
    session: AsyncSession = Depends(get_session),
    user: User = Depends(get_current_active_user),
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """Rollback a completed import by deleting created entities."""
    require_admin(user)
    org_id = _org_id(user)

    # Verify job belongs to user's organization before rollback
    job_check = await Svc.get_import_job(session, job_id)
    if not job_check:
        raise HTTPException(status_code=404, detail="Import job not found")
    if job_check.organization_id != org_id:
        raise HTTPException(status_code=404, detail="Import job not found")

    result = await Svc.rollback_import(session, job_id)
    if "conflict" in result:
        raise HTTPException(status_code=409, detail=result["conflict"])
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    await _record_data_job(session, request, user, job_check, "data_import.rollback")
    await session.commit()

    job = await Svc.get_import_job(session, job_id)
    return ImportJobResponse.model_validate(job)
