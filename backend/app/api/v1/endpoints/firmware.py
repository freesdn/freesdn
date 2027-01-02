# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Firmware Management API Endpoints
================================================

REST endpoints for firmware lifecycle management.
Matches the frontend firmwareApi client at /api/v1/firmware/*.
"""

import logging
from pathlib import Path
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.deps import get_current_active_user, get_session
from app.core.dependencies import changes_nothing, require_permissions
from app.core.security_utils import MAX_FIRMWARE_UPLOAD_BYTES
from app.core.site_access import assert_can_access_site, site_ids_for_request
from app.core.upload_form import NoFields, file_and_fields, form_schema, read_upload_form
from app.core.url_secrets import reply_text
from app.models import UserRole
from app.models.core import Site
from app.schemas.firmware import (
    CheckUpdatesRequest,
    CompatibilityCheckRequest,
    CompatibilityCheckResponse,
    DeviceFirmwareStatusListResponse,
    DeviceFirmwareStatusResponse,
    DeviceRollbackRequest,
    FirmwareCreate,
    FirmwareListResponse,
    FirmwareResponse,
    FirmwareSummaryResponse,
    FirmwareUpdate,
    ScheduleCreate,
    ScheduleListResponse,
    ScheduleResponse,
    ScheduleUpdate,
    UpgradeJobCreate,
    UpgradeJobListResponse,
    UpgradeJobResponse,
)

logger = logging.getLogger(__name__)

router = APIRouter()


def _org_id(user: Any) -> UUID:
    oid = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(400, detail="Organization context required")
    return oid


def _org_site_filter(organization_id: UUID) -> dict[str, Any]:
    return (
        select(Site.id)
        .where(Site.organization_id == organization_id, Site.deleted_at.is_(None))
        .scalar_subquery()
    )


def require_admin(user: Any) -> None:
    # For the firmware catalog alone: what starts, stops or schedules an upgrade asks for
    # ``firmware:upgrade`` (E660).
    # Scope ceiling: a scoped API key must not satisfy this role-only admin gate
    # via its owner's raw role.
    if getattr(user, "is_scoped", False):
        raise HTTPException(
            status_code=403, detail="Scoped API keys cannot satisfy role-based gates"
        )
    if getattr(user, "role", None) not in (UserRole.ORG_ADMIN, UserRole.SUPER_ADMIN):
        raise HTTPException(status_code=403, detail="Admin access required")


def _validate_site_grant(
    user: Any, site_id: UUID | None, *, detail: str = "Site not found"
) -> None:
    """Per-user site-grant guard.

    No-op for super_admin / org_admin and for a ``None`` site_id; raises 404 for
    a site-limited user lacking the grant. Wraps the canonical
    ``assert_can_access_site`` so site_id query/body params are uniformly guarded.
    """
    assert_can_access_site(user, site_id, detail=detail)


async def _validate_targets(
    session: AsyncSession, user: Any, site_id: UUID | None, device_ids: list[UUID] | None
) -> None:
    """404 for a site or a device that is not of the caller's organization, or not granted.

    404 and not 403, to avoid an existence oracle for foreign ids.
    """
    if not site_id and not device_ids:
        return
    org_sites = (
        (
            await session.execute(
                select(Site.id).where(
                    Site.organization_id == _org_id(user), Site.deleted_at.is_(None)
                )
            )
        )
        .scalars()
        .all()
    )
    if site_id:
        if site_id not in org_sites:
            raise HTTPException(status_code=404, detail="Site not found")
        _validate_site_grant(user, site_id, detail="Site not found")
    if device_ids:
        from app.models.devices import Device

        dev_q = select(Device.id).where(
            Device.id.in_(device_ids),
            Device.site_id.in_(org_sites),
        )
        if site_id:
            dev_q = dev_q.where(Device.site_id == site_id)
        grant_sites = site_ids_for_request(user)
        if grant_sites is not None:
            dev_q = dev_q.where(Device.site_id.in_(list(grant_sites)))
        owned = set((await session.execute(dev_q)).scalars().all())
        if set(device_ids) - owned:
            raise HTTPException(status_code=404, detail="Device not found")


async def _refuse_a_second_entry(session: AsyncSession, user: Any, new: FirmwareCreate) -> None:
    from app.services.firmware import PersistentFirmwareService as svc

    if await svc.in_catalog(session, _org_id(user), new.vendor, new.model, new.version):
        raise HTTPException(
            status_code=409,
            detail=f"{new.vendor} {new.model} {new.version} is in the catalogue already. "
            "Delete that entry before you add it again.",
        )


def _refuse_catalog_schedule() -> None:
    """Refuses (422) a catalog firmware schedule that would run (saved new, kept or
    turned on, or run now) while no catalog executor is connected: each of its jobs
    fails without reaching a device (SORT B44). Reads, a save that leaves a schedule
    off (turning it off among them) and deletes are not refused."""
    from app.services.firmware import (
        CATALOG_EXECUTION_AVAILABLE,
        CATALOG_SCHEDULE_UNAVAILABLE,
    )

    if not CATALOG_EXECUTION_AVAILABLE:
        raise HTTPException(status_code=422, detail=CATALOG_SCHEDULE_UNAVAILABLE)


# =========================================================================
# Firmware Repository
# =========================================================================


@router.get("/", response_model=FirmwareListResponse)
async def list_firmwares(
    vendor: str | None = None,
    model: str | None = None,
    device_type: str | None = None,
    release_type: str | None = None,
    is_latest: bool | None = None,
    is_critical: bool | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:read")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    result = await svc.list_firmwares(
        session,
        vendor=vendor,
        model=model,
        device_type=device_type,
        release_type=release_type,
        is_latest=is_latest,
        is_critical=is_critical,
        organization_id=organization_id,
        page=page,
        page_size=page_size,
    )
    return result


@router.get("/summary", response_model=FirmwareSummaryResponse)
async def get_summary(
    site_id: UUID | None = None,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:read")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    _validate_site_grant(user, site_id)
    return await svc.get_summary(
        session,
        site_id=site_id,
        organization_id=organization_id,
        site_ids=site_ids_for_request(user),
    )


@router.post("/", response_model=FirmwareResponse, status_code=201)
async def create_firmware(
    data: FirmwareCreate,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    require_admin(user)
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    await _refuse_a_second_entry(session, user, data)
    payload = data.model_dump(exclude_unset=True)
    payload["organization_id"] = organization_id
    fw = await svc.create_firmware(session, payload)
    await session.commit()
    return fw


@router.put("/{firmware_id}", response_model=FirmwareResponse)
async def update_firmware(
    firmware_id: UUID,
    data: FirmwareUpdate,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    require_admin(user)
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    fw = await svc.get_firmware(session, firmware_id)
    if not fw or fw.organization_id != organization_id:
        raise HTTPException(status_code=404, detail="Firmware not found")
    payload = data.model_dump(exclude_unset=True)
    payload.pop("organization_id", None)
    fw = await svc.update_firmware(session, firmware_id, payload)
    await session.commit()
    return fw


@router.delete("/{firmware_id}", status_code=204)
async def delete_firmware(
    firmware_id: UUID,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(get_current_active_user),
) -> None:
    require_admin(user)
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    fw = await svc.get_firmware(session, firmware_id)
    if not fw or fw.organization_id != organization_id:
        raise HTTPException(status_code=404, detail="Firmware not found")
    deleted = await svc.delete_firmware(session, firmware_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Firmware not found")
    await session.commit()


@router.post(
    "/upload", response_model=FirmwareResponse, status_code=201, openapi_extra=form_schema()
)
async def upload_firmware(
    request: Request,
    vendor: str = Query(...),
    model: str = Query(...),
    version: str = Query(...),
    release_type: str = Query("stable"),
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    require_admin(user)

    from app.services.firmware import PersistentFirmwareService as svc

    try:
        new = FirmwareCreate(vendor=vendor, model=model, version=version, release_type=release_type)
    except ValidationError as exc:
        # As for the same fields in a body: a blank vendor answered 500 (E1679).
        raise RequestValidationError(
            [{**error, "loc": ("query", *error["loc"])} for error in exc.errors()]
        ) from None
    await _refuse_a_second_entry(session, user, new)
    organization_id = _org_id(user)

    # The caller may do this: only now is the file read, to the volume it stays on (E1911).
    # In memory a large one ran the API out of it. A slow upload holds no transaction.
    await session.commit()
    form = await read_upload_form(
        request, str(await svc.receiving_folder()), limit=MAX_FIRMWARE_UPLOAD_BYTES
    )
    try:
        file, _ = file_and_fields(form, NoFields)
        if not file.size:
            raise HTTPException(status_code=422, detail="This file is empty. Choose another one.")
        # Once more: another one can have come in while this one was on its way.
        await _refuse_a_second_entry(session, user, new)
        try:
            fw = await svc.upload_firmware(
                session,
                received=Path(file.file.name),
                filename=file.filename or "firmware.bin",
                vendor=new.vendor,
                model=new.model,
                version=new.version,
                release_type=new.release_type,
                organization_id=organization_id,
            )
        except ValueError as exc:
            # They name the stored file: one of dots or slashes alone leaves nothing of it.
            raise HTTPException(
                status_code=422,
                detail="The vendor, the model, the version and the file name need a letter or a "
                "digit.",
            ) from exc
        return fw
    finally:
        await form.close()


@router.post("/{firmware_id}/cache", status_code=200)
async def cache_firmware(
    firmware_id: UUID,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(get_current_active_user),
) -> dict[str, Any]:
    require_admin(user)
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    fw = await svc.get_firmware(session, firmware_id)
    if not fw or fw.organization_id != organization_id:
        raise HTTPException(status_code=404, detail="Firmware not found")
    try:
        fw = await svc.cache_firmware(session, firmware_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=reply_text(exc)) from exc
    except (TimeoutError, OSError) as exc:
        raise HTTPException(status_code=502, detail="Firmware download failed") from exc
    except Exception as exc:
        logger.warning("Firmware cache failed: %s", type(exc).__name__)
        raise HTTPException(status_code=502, detail="Firmware download failed") from exc
    await session.commit()
    return {"status": "cached", "firmware_id": str(firmware_id)}


# =========================================================================
# Device Firmware Status
# =========================================================================


@router.get("/devices/status", response_model=DeviceFirmwareStatusListResponse)
async def list_device_status(
    site_id: UUID | None = None,
    device_type: str | None = None,
    vendor: str | None = None,
    update_available: bool | None = None,
    critical_only: bool = False,
    search: str | None = Query(None, max_length=255),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:read")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    _validate_site_grant(user, site_id)
    return await svc.list_device_status(
        session,
        site_id=site_id,
        device_type=device_type,
        vendor=vendor,
        update_available=update_available,
        critical_only=critical_only,
        search=search,
        organization_id=organization_id,
        site_ids=site_ids_for_request(user),
        page=page,
        page_size=page_size,
    )


@router.get("/devices/{device_id}/status", response_model=DeviceFirmwareStatusResponse)
async def get_device_status(
    device_id: UUID,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:read")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    status = await svc.get_device_status(session, device_id)
    org_sites = (
        (
            await session.execute(
                select(Site.id).where(
                    Site.organization_id == organization_id, Site.deleted_at.is_(None)
                )
            )
        )
        .scalars()
        .all()
    )
    if not status or status.site_id not in org_sites:
        raise HTTPException(status_code=404, detail="Device firmware status not found")
    # a site-limited caller may only read status for a
    # device in their granted sites (404 — no existence oracle).
    _validate_site_grant(user, status.site_id, detail="Device firmware status not found")
    return status


# Saves each device's firmware status, so a site it reaches needs a write grant,
# as any POST's does: not marked ``changes_nothing`` (S3 follow-up). It leaves the
# module device sync, which writes every site's devices, to the system's own runs.
@router.post("/devices/check")
async def check_updates(
    data: CheckUpdatesRequest,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:read")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    _validate_site_grant(user, data.site_id)
    result = await svc.check_updates(
        session,
        device_ids=data.device_ids,
        site_id=data.site_id,
        organization_id=organization_id,
        site_ids=site_ids_for_request(user),
        sync_registry=False,
    )
    await session.commit()
    return result


@router.post("/devices/{device_id}/rollback")
async def rollback_device(
    device_id: UUID,
    data: DeviceRollbackRequest,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:upgrade")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    # Verify device belongs to org before rollback
    status = await svc.get_device_status(session, device_id)
    org_sites = (
        (
            await session.execute(
                select(Site.id).where(
                    Site.organization_id == organization_id, Site.deleted_at.is_(None)
                )
            )
        )
        .scalars()
        .all()
    )
    if not status or status.site_id not in org_sites:
        raise HTTPException(status_code=404, detail="Device firmware status not found")
    # site-grant boundary on the rollback action.
    _validate_site_grant(user, status.site_id, detail="Device firmware status not found")

    # The org + site-grant checks above run FIRST so an unauthorized caller
    # still gets 404 rather than learning the endpoint exists at all.
    #
    # 501 matches how this codebase already reports an operation the vendor
    # layer cannot perform (see the FreePBX trunk-write endpoints). The
    # previous 200 + "Rollback initiated" was indistinguishable from a real
    # rollback.
    raise HTTPException(
        # literal 501: `status` is shadowed by the local device-status variable
        status_code=501,
        detail=(
            "Firmware rollback is not implemented: no adapter exposes a "
            "rollback primitive. Re-flash the desired version through the "
            "normal upgrade path instead."
        ),
    )


# =========================================================================
# Compatibility Check
# =========================================================================


@router.post(
    "/compatibility/check",
    response_model=CompatibilityCheckResponse,
    dependencies=[Depends(changes_nothing)],
)
async def check_compatibility(
    data: CompatibilityCheckRequest,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:read")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    # Verify the firmware image belongs to the user's org
    fw = await svc.get_firmware(session, data.firmware_id)
    if not fw or fw.organization_id != organization_id:
        raise HTTPException(status_code=404, detail="Firmware not found")
    return await svc.check_compatibility(
        session,
        data.firmware_id,
        data.device_ids,
        organization_id=organization_id,
        site_ids=site_ids_for_request(user),
    )


# =========================================================================
# Upgrade Jobs
# =========================================================================


def _validate_job_access(user: Any, job: Any) -> None:
    """An omitted site never means omitted ownership or unrestricted targets."""
    if not job or job.organization_id != _org_id(user):
        raise HTTPException(status_code=404, detail="Job not found")
    grants = site_ids_for_request(user)
    if grants is not None:
        targets = job.target_site_ids
        if not targets or not set(targets).issubset({str(site) for site in grants}):
            raise HTTPException(status_code=404, detail="Job not found")
    _validate_site_grant(user, job.site_id, detail="Job not found")


@router.get("/jobs", response_model=UpgradeJobListResponse)
async def list_jobs(
    status: str | None = None,
    site_id: UUID | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:read")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    _validate_site_grant(user, site_id)
    return await svc.list_jobs(
        session,
        status=status,
        site_id=site_id,
        organization_id=organization_id,
        site_ids=site_ids_for_request(user),
        page=page,
        page_size=page_size,
    )


@router.get("/jobs/{job_id}", response_model=UpgradeJobResponse)
async def get_job(
    job_id: UUID,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:read")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    job = await svc.get_job(session, job_id)
    _validate_job_access(user, job)

    return job


@router.post("/jobs", response_model=UpgradeJobResponse, status_code=201)
async def create_job(
    data: UpgradeJobCreate,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:upgrade")),
) -> dict[str, Any]:
    if data.scheduled_at is not None:
        # Nothing starts a job at its time: it was stored, and the job ran at once (E821).
        raise HTTPException(
            status_code=422,
            detail="FreeSDN cannot start a firmware job at a planned time. Nothing was "
            "started. Leave the time out to run the job now",
        )
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    payload = data.model_dump(exclude_unset=True)
    # Cross-tenant guard: every device_id must belong to a site in the caller's
    # org AND (for a site-limited admin) one of their granted sites. Otherwise a
    # job could be queued against foreign device IDs and dispatched to Celery.
    await _validate_targets(session, user, payload.get("site_id"), payload.get("device_ids"))

    # Cross-tenant guard: firmware_id (if provided) must belong to the org.
    firmware_id = payload.get("firmware_id")
    if firmware_id:
        fw = await svc.get_firmware(session, firmware_id)
        if not fw or fw.organization_id != organization_id:
            raise HTTPException(status_code=404, detail="Firmware not found")

    payload["organization_id"] = organization_id
    job = await svc.create_job(session, payload, user_id=user.id)
    await svc.run_upgrade_job(session, job.id)
    await session.commit()

    return job


@router.post("/jobs/{job_id}/cancel")
async def cancel_job(
    job_id: UUID,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:upgrade")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    existing = await svc.get_job(session, job_id)
    _validate_job_access(user, existing)

    job = await svc.cancel_job(session, job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")
    await session.commit()
    return {"status": job.status, "job_id": str(job_id)}


@router.post("/jobs/{job_id}/retry", response_model=UpgradeJobResponse)
async def retry_job(
    job_id: UUID,
    failed_only: bool = Query(True),
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:upgrade")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    existing = await svc.get_job(session, job_id)
    _validate_job_access(user, existing)

    new_job = await svc.retry_job(session, job_id, failed_only=failed_only)
    if not new_job:
        raise HTTPException(status_code=404, detail="Job not found")
    await svc.run_upgrade_job(session, new_job.id)
    await session.commit()

    return new_job


# =========================================================================
# Schedules
# =========================================================================


@router.get("/schedules", response_model=ScheduleListResponse)
async def list_schedules(
    site_id: UUID | None = None,
    is_enabled: bool | None = None,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:read")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    _validate_site_grant(user, site_id)
    items = await svc.list_schedules(
        session,
        site_id=site_id,
        is_enabled=is_enabled,
        organization_id=organization_id,
        site_ids=site_ids_for_request(user),
    )
    return {"items": items, "total": len(items), "page": 1, "page_size": len(items) or 20}


@router.post("/schedules", response_model=ScheduleResponse, status_code=201)
async def create_schedule(
    data: ScheduleCreate,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:upgrade")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    payload = data.model_dump(exclude_unset=True)
    await _validate_targets(session, user, payload.get("site_id"), payload.get("device_ids"))
    _refuse_catalog_schedule()
    payload["organization_id"] = organization_id
    schedule = await svc.create_schedule(session, payload, user_id=user.id)
    await session.commit()
    return schedule


@router.put("/schedules/{schedule_id}", response_model=ScheduleResponse)
async def update_schedule(
    schedule_id: UUID,
    data: ScheduleUpdate,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:upgrade")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    existing = await svc.get_schedule(session, schedule_id)
    if not existing or existing.organization_id != organization_id:
        raise HTTPException(status_code=404, detail="Schedule not found")
    # site-grant boundary on updating a schedule.
    _validate_site_grant(user, existing.site_id, detail="Schedule not found")
    payload = data.model_dump(exclude_unset=True)
    payload.pop("organization_id", None)
    # A site-limited admin cannot re-target the schedule to a site outside
    # their grants either.
    if "site_id" in payload:
        _validate_site_grant(user, payload.get("site_id"), detail="Schedule not found")
    if payload.get("site_id") or payload.get("device_ids"):
        # What the row already has may be sent back as it is, also when it is gone by now.
        site_id = payload.get("site_id") or existing.site_id
        kept = [UUID(str(v)) for v in existing.device_ids or []]
        # An empty list is a choice too: the devices of the old site go (E1736).
        sent = payload.get("device_ids")
        device_ids = kept if sent is None else sent
        if site_id != existing.site_id or set(device_ids) != set(kept):
            await _validate_targets(session, user, site_id, device_ids)
    # Refused when the schedule is on after the save (kept or turned on); a save that
    # leaves it off, turning it off among them, is not.
    enabled = payload.get("is_enabled")
    on_after = existing.is_enabled if enabled is None else enabled
    if on_after:
        _refuse_catalog_schedule()
    schedule = await svc.update_schedule(session, schedule_id, payload)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    await session.commit()
    return schedule


@router.delete("/schedules/{schedule_id}", status_code=204)
async def delete_schedule(
    schedule_id: UUID,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:upgrade")),
) -> None:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    existing = await svc.get_schedule(session, schedule_id)
    if not existing or existing.organization_id != organization_id:
        raise HTTPException(status_code=404, detail="Schedule not found")
    # site-grant boundary on deleting a schedule.
    _validate_site_grant(user, existing.site_id, detail="Schedule not found")
    deleted = await svc.delete_schedule(session, schedule_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Schedule not found")
    await session.commit()


class ScheduleToggleIn(BaseModel):
    """The state a schedule is to have. Any other field is refused: a body was not read at
    all, and ``{"is_enabled": false}`` switched a schedule on that was off (E1738)."""

    model_config = ConfigDict(extra="forbid")

    is_enabled: bool | None = Field(
        default=None, description="On or off. Left out, the schedule is switched over"
    )


@router.post("/schedules/{schedule_id}/toggle")
async def toggle_schedule(
    schedule_id: UUID,
    body: ScheduleToggleIn | None = None,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:upgrade")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    existing = await svc.get_schedule(session, schedule_id)
    if not existing or existing.organization_id != organization_id:
        raise HTTPException(status_code=404, detail="Schedule not found")
    # site-grant boundary on toggling a schedule.
    _validate_site_grant(user, existing.site_id, detail="Schedule not found")
    if body is not None and body.is_enabled is not None and body.is_enabled == existing.is_enabled:
        return {"id": str(existing.id), "is_enabled": existing.is_enabled}
    if not existing.is_enabled:
        # Turning it on; turning it off is not refused.
        _refuse_catalog_schedule()

    schedule = await svc.toggle_schedule(session, schedule_id)
    if not schedule:
        raise HTTPException(status_code=404, detail="Schedule not found")
    await session.commit()
    return {"id": str(schedule.id), "is_enabled": schedule.is_enabled}


@router.post("/schedules/{schedule_id}/run-now", response_model=UpgradeJobResponse)
async def run_schedule_now(
    schedule_id: UUID,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:upgrade")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    existing = await svc.get_schedule(session, schedule_id)
    if not existing or existing.organization_id != organization_id:
        raise HTTPException(status_code=404, detail="Schedule not found")
    # site-grant boundary on running a schedule now.
    _validate_site_grant(user, existing.site_id, detail="Schedule not found")
    _refuse_catalog_schedule()

    job = await svc.run_schedule_now(session, schedule_id)
    if not job:
        raise HTTPException(status_code=404, detail="Schedule not found")
    await session.commit()

    # Dispatch the job
    try:
        from app.tasks.firmware import run_firmware_upgrade

        run_firmware_upgrade.delay(str(job.id))
    except Exception as e:
        logger.warning("Could not dispatch scheduled firmware task: %s", e)

    return job


# =========================================================================
# Single Firmware Lookup (declared AFTER static paths to prevent
# /{firmware_id} from shadowing /jobs, /schedules, etc.)
# =========================================================================


@router.get("/{firmware_id}", response_model=FirmwareResponse)
async def get_firmware(
    firmware_id: UUID,
    session: AsyncSession = Depends(get_session),
    user: Any = Depends(require_permissions("firmware:read")),
) -> dict[str, Any]:
    from app.services.firmware import PersistentFirmwareService as svc

    organization_id = _org_id(user)
    fw = await svc.get_firmware(session, firmware_id)
    if not fw or fw.organization_id != organization_id:
        raise HTTPException(status_code=404, detail="Firmware not found")
    return fw
