# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Bulk Operations Tasks
=====================================

Celery tasks for executing bulk operations:
  - push_config: Push config to multiple devices
  - reboot: Reboot multiple devices
  - firmware_update: Stage firmware updates

Supports staged rollouts with automatic rollback on failure.
"""

import asyncio
import logging
import time
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.celery_app import celery_app
from app.core.url_secrets import reply_text
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.models.devices import Device
from app.models.enterprise import (
    BulkOperation,
    BulkOperationStatus,
    LifecycleState,
)
from app.services.enterprise import (
    BulkOperationService,
    TemplateResolver,
)

logger = logging.getLogger("freesdn.tasks.bulk_operations")


# ==========================================================================
# Resolve target device IDs from a bulk target specification
# ==========================================================================


async def _resolve_device_ids(db: AsyncSession, target: dict[str, Any], org_id: UUID) -> list[UUID]:
    """
    Resolve a BulkTarget spec to a concrete list of device UUIDs.

    Supported scopes:
      - site:         all managed devices in a site
      - device_group: all managed devices in a device group
      - tag:          all managed devices with a specific tag
      - device_list:  explicit list of device IDs
    """
    from app.models.core import Site
    from app.models.enterprise import DeviceGroup, DeviceGroupMembership, DeviceTag

    scope = target.get("scope")
    scope_id = target.get("scope_id")
    device_ids_raw = target.get("device_ids", [])
    tag = target.get("tag")
    device_type = target.get("device_type")

    conditions = [
        Device.lifecycle_state == LifecycleState.MANAGED,
        Device.deleted_at == None,  # noqa: E711
    ]
    if device_type:
        conditions.append(Device.device_type == device_type)

    if scope == "device_list" and device_ids_raw:
        requested_ids = [UUID(d) if isinstance(d, str) else d for d in device_ids_raw]
        result = await db.execute(
            select(Device.id)
            .join(Site, Device.site_id == Site.id)
            .where(
                Device.id.in_(requested_ids),
                Site.organization_id == org_id,
                *conditions,
            )
        )
        return [row[0] for row in result.all()]

    if scope == "site":
        result = await db.execute(
            select(Device.id)
            .join(Site, Device.site_id == Site.id)
            .where(
                Site.id == UUID(str(scope_id)),
                Site.organization_id == org_id,
                *conditions,
            )
        )
        return [row[0] for row in result.all()]

    elif scope == "device_group":
        result = await db.execute(
            select(Device.id)
            .join(DeviceGroupMembership, DeviceGroupMembership.device_id == Device.id)
            .join(DeviceGroup, DeviceGroupMembership.group_id == DeviceGroup.id)
            .join(Site, Device.site_id == Site.id)
            .where(
                DeviceGroupMembership.group_id == UUID(str(scope_id)),
                DeviceGroup.organization_id == org_id,
                Site.organization_id == org_id,
                *conditions,
            )
        )
        return [row[0] for row in result.all()]

    elif scope == "tag":
        result = await db.execute(
            select(Device.id)
            .join(DeviceTag, DeviceTag.device_id == Device.id)
            .join(Site, Device.site_id == Site.id)
            .where(
                # Tags are persisted ``.strip().lower()`` (enterprise.py, the
                # tag-assignment handler), but this is the operator's raw input.
                # A bulk op scoped to "Production" matched no rows and reported a
                # successful zero-device operation. Same class as the release
                # filter: a raw parameter compared against a normalised column.
                #
                # Both comparison sites must normalise identically -- this one
                # picks the devices, and _resolve_bulk_target_site_ids picks the
                # sites the permission check runs against. Normalising only one
                # would authorise against a different set than it executes on.
                DeviceTag.tag == (tag or "").strip().lower(),
                Site.organization_id == org_id,
                *conditions,
            )
        )
        return [row[0] for row in result.all()]

    return []


# ==========================================================================
# Execute bulk operation
# ==========================================================================


@celery_app.task(  # type: ignore[untyped-decorator]
    name="bulk_operations.execute",
    bind=True,
    max_retries=0,
    queue="sync",
    soft_time_limit=600,
    time_limit=720,
)
def execute_bulk_operation(
    self: Any,
    job_id: str,
    triggered_by_user_id: str | None = None,
    required_permission: str | None = None,
) -> None:
    """
    Execute a bulk operation job.

    Handles staged rollouts: processes devices in stages based on the
    rollout strategy, pausing between stages and checking failure thresholds
    for automatic rollback.

    ``triggered_by_user_id`` and ``required_permission`` let the
    task re-verify the submitter still holds the permission on every target
    site at execution time (guarding against permissions being revoked
    between queue submission and execution).
    """
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(
            _execute_bulk_operation(
                job_id,
                triggered_by_user_id=triggered_by_user_id,
                required_permission=required_permission,
            )
        )
    except Exception as e:
        logger.exception("Bulk operation %s crashed: %s", job_id, e)
    finally:
        loop.close()


async def _load_user_for_authz(
    db: AsyncSession,
    user_id: UUID,
) -> Any | None:
    """Load the triggering user + their site access rows for re-auth checks."""
    from app.core.dependencies import CurrentUser, _load_user_permissions
    from app.core.organization_access import organization_admits
    from app.models import User

    result = await db.execute(
        select(User)
        .options(selectinload(User.site_access))
        .where(User.id == user_id, User.deleted_at == None)  # noqa: E711
    )
    user_obj = result.scalar_one_or_none()
    if user_obj is None or not user_obj.is_active:
        return None
    # A member of a deleted or deactivated organization no longer acts.
    if not await organization_admits(db, user_obj):
        return None

    perms = await _load_user_permissions(user_obj)
    site_accesses = (
        user_obj.site_access if hasattr(user_obj, "site_access") and user_obj.site_access else []
    )
    return CurrentUser(
        user=user_obj,
        permissions=perms,
        accessible_site_ids={sa.site_id for sa in site_accesses},
        site_access_levels={sa.site_id: sa.access_level for sa in site_accesses},
    )


async def _execute_bulk_operation(
    job_id: str,
    triggered_by_user_id: str | None = None,
    required_permission: str | None = None,
) -> None:
    """Async implementation of the bulk operation executor."""
    async with AsyncSessionLocal() as db:
        svc = BulkOperationService(db)
        # Use SELECT ... FOR UPDATE to prevent concurrent execution of same job
        from sqlalchemy import select as sa_select

        from app.models.enterprise import BulkOperation

        result = await db.execute(
            sa_select(BulkOperation)
            .where(BulkOperation.id == UUID(job_id))
            .with_for_update(skip_locked=True)
        )
        job = result.scalar_one_or_none()
        if not job:
            logger.error("Bulk operation %s not found or locked by another worker", job_id)
            return

        if job.status != BulkOperationStatus.PENDING:
            logger.warning("Bulk operation %s is not pending (status=%s)", job_id, job.status)
            return

        # resolve the submitting user (if recorded) so we can
        # re-check site-level permission for each device at execution time.
        authz_user: Any | None = None
        if triggered_by_user_id and required_permission:
            try:
                authz_user = await _load_user_for_authz(db, UUID(triggered_by_user_id))
            except Exception:
                logger.exception(
                    "Bulk op %s: failed to load triggering user %s for re-auth",
                    job_id,
                    triggered_by_user_id,
                )
                authz_user = None
            if authz_user is None:
                logger.warning(
                    "Bulk op %s: triggering user %s is no longer valid — aborting",
                    job_id,
                    triggered_by_user_id,
                )
                await svc.complete_job(
                    job,
                    BulkOperationStatus.FAILED,
                    error_message="Triggering user revoked or deleted",
                )
                return

        # Resolve device IDs
        device_ids = await _resolve_device_ids(db, job.target, job.organization_id)
        job.devices_total = len(device_ids)
        job = await svc.start_job(job)

        if not device_ids:
            await svc.complete_job(job, BulkOperationStatus.COMPLETED)
            return

        strategy = job.rollout_strategy or {}
        stages = strategy.get("stages", [])
        is_staged = strategy.get("strategy") == "staged" and stages

        if is_staged:
            await _execute_staged(
                db,
                svc,
                job,
                device_ids,
                stages,
                authz_user=authz_user,
                required_permission=required_permission,
            )
        else:
            await _execute_immediate(
                db,
                svc,
                job,
                device_ids,
                authz_user=authz_user,
                required_permission=required_permission,
            )


async def _execute_immediate(
    db: AsyncSession,
    svc: BulkOperationService,
    job: BulkOperation,
    device_ids: list[UUID],
    authz_user: Any | None = None,
    required_permission: str | None = None,
) -> None:
    """Execute all devices at once (no staging)."""
    for device_id in device_ids:
        if svc.should_rollback(job):
            logger.warning("Bulk operation %s: failure threshold exceeded, stopping", job.id)
            await svc.complete_job(
                job,
                BulkOperationStatus.FAILED,
                error_message="Failure threshold exceeded",
            )
            return

        await _execute_on_device(
            db,
            svc,
            job,
            device_id,
            authz_user=authz_user,
            required_permission=required_permission,
        )

    final_status = (
        BulkOperationStatus.COMPLETED if job.devices_failed == 0 else BulkOperationStatus.FAILED
    )
    await svc.complete_job(job, final_status)


async def _execute_staged(
    db: AsyncSession,
    svc: BulkOperationService,
    job: BulkOperation,
    device_ids: list[UUID],
    stages: list[dict[str, Any]],
    authz_user: Any | None = None,
    required_permission: str | None = None,
) -> None:
    """Execute in stages with wait periods between stages."""
    processed = 0

    for stage_idx, stage in enumerate(stages):
        job.current_stage = stage_idx
        await db.commit()

        count = svc.get_stage_device_count(job, stage_idx)
        stage_devices = device_ids[processed : processed + count]
        wait_minutes = stage.get("wait_minutes", 0)

        logger.info(
            "Bulk operation %s: stage %d — processing %d devices",
            job.id,
            stage_idx + 1,
            len(stage_devices),
        )

        for device_id in stage_devices:
            if svc.should_rollback(job):
                logger.warning(
                    "Bulk operation %s: failure threshold exceeded at stage %d",
                    job.id,
                    stage_idx + 1,
                )
                await svc.complete_job(
                    job,
                    BulkOperationStatus.FAILED,
                    error_message=f"Failure threshold exceeded at stage {stage_idx + 1}",
                )
                return

            await _execute_on_device(
                db,
                svc,
                job,
                device_id,
                authz_user=authz_user,
                required_permission=required_permission,
            )

        processed += len(stage_devices)

        # Wait between stages (skip on last stage)
        if stage_idx < len(stages) - 1 and wait_minutes > 0:
            logger.info(
                "Bulk operation %s: waiting %d minutes before next stage",
                job.id,
                wait_minutes,
            )
            await asyncio.sleep(wait_minutes * 60)

    # Process any remaining devices not covered by stages
    if processed < len(device_ids):
        remaining = device_ids[processed:]
        for device_id in remaining:
            await _execute_on_device(
                db,
                svc,
                job,
                device_id,
                authz_user=authz_user,
                required_permission=required_permission,
            )

    final_status = (
        BulkOperationStatus.COMPLETED if job.devices_failed == 0 else BulkOperationStatus.FAILED
    )
    await svc.complete_job(job, final_status)


async def _execute_on_device(
    db: AsyncSession,
    svc: BulkOperationService,
    job: BulkOperation,
    device_id: UUID,
    authz_user: Any | None = None,
    required_permission: str | None = None,
) -> None:
    """Execute the bulk operation on a single device."""
    start = time.monotonic()
    try:
        result = await db.execute(
            select(Device)
            .options(selectinload(Device.site), selectinload(Device.controller))
            .where(Device.id == device_id)
        )
        device = result.scalar_one_or_none()
        if not device:
            await svc.record_device_result(job, device_id, "skipped", error="Device not found")
            return

        if not device.site or device.site.organization_id != job.organization_id:
            await svc.record_device_result(
                job,
                device_id,
                "skipped",
                error="Device outside organization scope",
            )
            return

        # re-check site-level permission at execution time in case
        # the triggering user's permissions or site access changed between
        # queueing and execution.
        if authz_user is not None and required_permission:
            if not authz_user.has_site_permission(required_permission, site_id=device.site_id):
                logger.warning(
                    "Bulk op %s: permission %s revoked for user %s on site %s — skipping device %s",
                    job.id,
                    required_permission,
                    authz_user.id,
                    device.site_id,
                    device_id,
                )
                await svc.record_device_result(
                    job,
                    device_id,
                    "skipped",
                    error="permission_revoked",
                )
                return

        # Each write goes through the staging chokepoint (a configuration push
        # or firmware upgrade is a ledger row, a reboot an audited action), is
        # refused in read-only mode before the device is contacted, and waits
        # for the device's turn, like the same change made from the UI.
        actor = getattr(job, "triggered_by", None)
        if job.operation == "push_config":
            await _push_config_to_device(db, device, job.config, actor_id=actor)
        elif job.operation == "reboot":
            await _reboot_device(db, device, actor_id=actor)
        elif job.operation == "firmware_update":
            await _firmware_update_device(db, device, job.config, actor_id=actor)
        else:
            await svc.record_device_result(
                job,
                device_id,
                "skipped",
                error=f"Unknown operation: {job.operation}",
            )
            return

        duration_ms = int((time.monotonic() - start) * 1000)
        await svc.record_device_result(job, device_id, "success", duration_ms=duration_ms)

    except Exception as exc:
        duration_ms = int((time.monotonic() - start) * 1000)
        logger.error(
            "Bulk operation %s failed on device %s: %s",
            job.id,
            device_id,
            exc,
        )
        await svc.record_device_result(
            job,
            device_id,
            "failed",
            error=reply_text(str(exc)),
            duration_ms=duration_ms,
        )


# ==========================================================================
# Per-operation executors
# ==========================================================================


def _adapter_for_device(device: Device) -> Any:
    """Build a configured adapter from ``device``'s controller row.

    These three operations previously did ``from app.adapters import
    adapter_factory`` -- a name that has never existed in this codebase. The
    ImportError was swallowed by the broad ``except Exception`` in
    ``_execute_on_device``, so every bulk operation recorded every device as
    "failed" and the job completed FAILED having touched nothing. A
    ``# type: ignore[attr-defined]`` on each import is what kept mypy from
    saying so.

    ``build_adapter_for_controller`` is the sanctioned form (it decrypts the
    stored secrets and handles cloud-mode Omada); it is SYNCHRONOUS and takes
    the Controller ROW, not the Device -- both of which the old call got wrong.
    """
    from app.services.adapter_factory import build_adapter_for_controller

    ctrl = getattr(device, "controller", None)
    if ctrl is None:
        raise RuntimeError(
            f"device {device.id} has no controller; it cannot be reached for a bulk operation"
        )
    return build_adapter_for_controller(ctrl)


def _raise_if_adapter_failed(result: Any, device: Device, operation: str) -> None:
    """Turn a non-throwing ``AdapterResult(success=False)`` into a failure.

    Adapters report failure two ways -- a raised exception AND a returned result
    whose ``success`` is False (that is why ``raise_for_adapter_result`` exists).
    The bulk executors ignored the return value entirely, so once the calls were
    fixed a device that REFUSED the operation would still have been recorded as
    a success for the whole job.
    """
    if result is None:
        return
    if getattr(result, "success", True):
        return
    reason = getattr(result, "message", None) or getattr(result, "error", None) or "no reason given"
    raise RuntimeError(f"{operation} refused by device {device.id}: {reason}")


def _refuse_in_read_only_mode(device: Device, operation: str) -> None:
    """A reboot is an action, not staged; read-only mode still refuses it first."""
    from app.services.adapter_staging import AdapterStagingService

    if AdapterStagingService.is_read_only():
        raise RuntimeError(
            f"{operation} refused for device {device.id}: read-only mode is on, "
            "so device writes are refused"
        )


def _require_adapter_capability(adapter: Any, device: Device, *methods: str) -> None:
    """Fail with an honest message when this vendor's adapter cannot do it.

    ``diff_config`` / ``push_full_config`` are implemented by a single adapter
    today. Without this check the operator gets an AttributeError recorded as a
    device failure, which reads like the device rejected the change rather than
    like FreeSDN not supporting it for that vendor.
    """
    # hasattr() is not the right question. BaseAdapter defines these methods and
    # returns AdapterResult.fail(error_code="NOT_SUPPORTED"), so an adapter that
    # never overrode them still answers hasattr() with True. The capability check
    # passed, the base placeholder ran, and the operator saw a DEVICE failure for
    # something FreeSDN simply does not implement for that vendor.
    #
    # Today no adapter overrides push_full_config or diff_config at all, so bulk
    # push_config cannot apply drift anywhere; reboot_device is overridden by six.
    # Compare against the base to tell a real implementation from the placeholder.
    from app.adapters.base import BaseAdapter

    def _is_real(name: str) -> bool:
        impl = getattr(type(adapter), name, None)
        if impl is None:
            return False
        return impl is not getattr(BaseAdapter, name, None)

    missing = [m for m in methods if not _is_real(m)]
    if missing:
        raise NotImplementedError(
            f"the {getattr(device, 'model', None) or 'device'} adapter does not support "
            f"this bulk operation (missing: {', '.join(missing)})"
        )


async def _push_config_to_device(
    db: AsyncSession,
    device: Device,
    config: dict[str, Any] | None,
    *,
    actor_id: UUID | None = None,
) -> None:
    """Push resolved config to a single device via its adapter.

    A firewall gateway's row gets the same records-only refusal as any other device:
    it said "has no controller" instead (lab, 2026-12-10), which named the wrong reason.
    """
    adapter, _target = await _bulk_adapter(db, device)
    # Checked before anything is resolved, staged or sent: no adapter
    # implements push_full_config yet, so a bulk config push cannot apply
    # anywhere. The reason is the device's result in the job.
    from app.services.device_writes import FullConfigPushUnsupported, full_config_push_refusal

    refusal = full_config_push_refusal(adapter, "Bulk config push", records_only=True)
    if refusal is not None:
        raise FullConfigPushUnsupported(refusal)
    _require_adapter_capability(
        adapter, device, "get_running_config", "normalize_config", "diff_config"
    )

    resolver = TemplateResolver(db)
    desired = await resolver.resolve(device)

    # Merge explicit config payload if provided
    if config:
        from app.services.enterprise import deep_merge

        desired = deep_merge(desired, config)

    async with adapter:
        # Every call here was wrong against BaseAdapter; the import repair only
        # got far enough for them to start failing instead of ImportError-ing:
        #   get_running_config(device_id)       -- was called with no argument
        #   normalize_config(config)            -- is async; was not awaited
        #   diff_config(desired, running)       -- args reversed, and unawaited
        #   push_full_config(device_id, config) -- was called without the device id
        # Mirrors the working contract in services/enterprise.py.
        device_ref = device.external_id or device.mac_address
        running = await adapter.get_running_config(device_ref)
        normalized_desired = await adapter.normalize_config(desired)
        diff = await adapter.diff_config(normalized_desired, running)

        if diff:
            from app.services.device_writes import write_device_config

            # Staged and applied here (``direct.bulk.config_push``): the row
            # records who started the bulk job, what changed and the result.
            result = await write_device_config(
                db,
                device,
                actor_id=actor_id,
                feature="bulk.config_push",
                operation="update",
                payload={"changes": len(diff)},
                perform=lambda: adapter.push_full_config(device_ref, normalized_desired),
            )
            _raise_if_adapter_failed(result, device, "push_config")
            logger.info("Config pushed to device %s (%d changes)", device.id, len(diff))
        else:
            logger.info("Device %s already compliant", device.id)


async def _gateway_of(db: AsyncSession, device: Device) -> Any | None:
    """The firewall gateway a ``gateway:<id>`` device row stands for: the live gateway
    of the device's organization, else None (the row is not a gateway's)."""
    from app.modules.firewall.models import GatewayConnection

    prefix, _, raw_id = (getattr(device, "external_id", None) or "").partition(":")
    if prefix != "gateway" or getattr(device, "controller", None) is not None:
        return None
    try:
        gateway_id = UUID(raw_id)
    except ValueError:
        return None
    gw = (
        await db.execute(
            select(GatewayConnection).where(
                GatewayConnection.id == gateway_id,
                GatewayConnection.deleted_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    org_id = getattr(getattr(device, "site", None), "organization_id", None)
    if gw is None or gw.org_id != org_id:
        return None
    return gw


async def _bulk_adapter(db: AsyncSession, device: Device) -> tuple[Any, str]:
    """The adapter a bulk operation reaches ``device`` through, and the id that adapter
    knows it by. A firewall gateway's device row (``gateway:<id>``) has no controller:
    it goes through the gateway's own adapter, as the gateway pages do. Any other
    device goes through its controller."""
    gw = await _gateway_of(db, device)
    if gw is not None:
        from app.modules.gateway.adapter_helpers import build_adapter

        return build_adapter(gw), str(gw.id)
    return _adapter_for_device(device), device.external_id or device.mac_address


async def _reboot_device(db: AsyncSession, device: Device, *, actor_id: UUID | None = None) -> None:
    """Reboot a device via its adapter (an audited action).

    Every gateway in a bulk reboot failed with "has no controller", so a reboot across
    the firewalls reached none of them (lab, 2026-12-10); see ``_bulk_adapter``.
    """
    from app.services.device_writes import device_action

    adapter, target = await _bulk_adapter(db, device)
    # The interface is ``reboot_device(device_id)``. This probed for a bare
    # ``reboot()``, which no adapter the factory returns implements, so every
    # bulk reboot raised NotImplementedError and was recorded as a device
    # failure -- the operation could never succeed.
    _require_adapter_capability(adapter, device, "reboot_device")
    _refuse_in_read_only_mode(device, "reboot")

    async def _reboot() -> Any:
        async with adapter:
            return await adapter.reboot_device(target)

    async def _still_writable() -> None:
        # Again in the device's turn, on the switch as it is now (RO-1).
        _refuse_in_read_only_mode(device, "reboot")

    result = await device_action(
        db,
        device,
        actor_id=actor_id,
        action="reboot_device",
        parameters={"source": "bulk operation"},
        perform=_reboot,
        recheck=_still_writable,
    )
    _raise_if_adapter_failed(result, device, "reboot")
    logger.info("Reboot sent to device %s", device.id)


async def _firmware_update_device(
    db: AsyncSession,
    device: Device,
    config: dict[str, Any] | None,
    *,
    actor_id: UUID | None = None,
) -> None:
    """Trigger firmware update on a device via its adapter."""
    # No firmware_url REQUIREMENT. It is a leftover from the old
    # ``firmware_update(url, version)`` call shape, which was not the interface;
    # ``BaseAdapter.upgrade_firmware(device_id)`` takes only the device and
    # installs whatever version the controller has selected. Meanwhile the
    # shipped UI renders the config textarea for push_config ONLY, so a firmware
    # job created from the UI arrives with config=None and used to die on this
    # line before touching an adapter -- the operation could not be run from the
    # product at all.
    #
    # The values are still accepted and logged when an API caller supplies them,
    # so the operator's intent is recorded even though the adapter contract
    # cannot honour a specific artifact today.
    firmware_url = (config or {}).get("firmware_url")
    firmware_version = (config or {}).get("firmware_version")

    adapter = _adapter_for_device(device)
    # The interface is ``upgrade_firmware(device_id)``. This called
    # ``firmware_update(url, version)`` -- a name only OPNsense exposes,
    # and there it takes no positional arguments, so the call raised
    # TypeError. The URL/version belong to the firmware service, not to
    # this layer; they are logged for the operator and the adapter is
    # asked to upgrade the device it manages.
    _require_adapter_capability(adapter, device, "upgrade_firmware")
    from app.services.device_writes import write_device_config

    async def _upgrade() -> Any:
        async with adapter:
            return await adapter.upgrade_firmware(device.external_id or device.mac_address)

    # Staged and applied here (``direct.bulk.firmware``); read-only mode refuses
    # it before the device is contacted.
    result = await write_device_config(
        db,
        device,
        actor_id=actor_id,
        feature="bulk.firmware",
        operation="update",
        payload={"firmware_version": firmware_version or "latest"},
        perform=_upgrade,
    )
    _raise_if_adapter_failed(result, device, "firmware_update")
    logger.info(
        "Firmware update triggered for device %s (requested %s / %s)",
        device.id,
        firmware_version or "latest",
        firmware_url,
    )
