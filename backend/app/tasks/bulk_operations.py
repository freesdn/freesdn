# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Bulk Operations Tasks
=====================================

Celery tasks for executing bulk operations:
  - push_config: Push config to multiple devices
  - reboot: Reboot multiple devices
  - firmware_update: Stage firmware updates

Supports staged rollouts that stop when too many devices failed. What was done to a device
stays: nothing is rolled back.
"""

import asyncio
import logging
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.adapters.base import UNSETTLED_RESULT_CODES
from app.adapters.exceptions import (
    AdapterConnectionError,
    AdapterTimeoutError,
    DeviceNotFoundError,
    DeviceOfflineError,
)
from app.core.adapter_result import adapter_result_field
from app.core.celery_app import celery_app
from app.core.url_secrets import exception_text, reply_text
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.models.devices import (
    Device,
    DeviceStatus,
    DeviceType,
    known_device_type,
    normalize_device_status,
)
from app.models.enterprise import (
    BulkOperation,
    BulkOperationStatus,
    LifecycleState,
)
from app.services.box_row import NotTheBoxError, RestartHeldError, refuse_another_box
from app.services.enterprise import (
    MAY_HAVE_BEEN_REACHED,
    RUN_STATE,
    BulkOperationService,
    TemplateResolver,
    left_out_count,
    run_state,
)
from app.services.managed_devices import restart_permission, why_not_managed

logger = logging.getLogger("freesdn.tasks.bulk_operations")

#: A task run starts no further device after this long and hands the rest to a new run,
#: well inside its soft time limit (``soft_time_limit`` below).
RUN_BUDGET_SECONDS = 240
#: The longest countdown one message carries. A Redis broker delivers a message again
#: once it is unacknowledged for its visibility timeout, and one waiting out a countdown
#: is, so a longer pause goes in steps.
WAIT_STEP_SECONDS = 900


# ==========================================================================
# Resolve target device IDs from a bulk target specification
# ==========================================================================

#: The operations that take a device out of service while they run.
_INTERRUPTING_OPERATIONS = frozenset({"reboot", "firmware_update"})
#: The devices such an operation takes when it names a whole site, group or tag. A
#: firewall takes the site offline, and with it FreeSDN's own way to the devices after it;
#: a storage server or hypervisor stops the machines on it; a recorder or telephone system
#: stops too. Those it takes only when they are named one by one.
_TAKEN_TOGETHER = frozenset({DeviceType.SWITCH, DeviceType.ACCESS_POINT})
_SCOPE_WORDS = {"site": "site", "device_group": "group", "tag": "tag"}


@dataclass(frozen=True)
class BulkTargetDevices:
    """What a bulk target means now."""

    #: The devices to act on.
    devices: list[Device] = field(default_factory=list)
    #: Every other device the target names, with the reason it is left out.
    left_out: dict[UUID, str] = field(default_factory=dict)
    #: The managed devices the operation takes only when they are named one by one, with
    #: that as the reason. A job lists them among its results, whatever its scope.
    by_hand: dict[UUID, str] = field(default_factory=dict)
    #: The sites the submitter needs the permission on.
    site_ids: set[UUID] = field(default_factory=set)

    @property
    def nothing_matched(self) -> str:
        """Why there is nothing to do, for a target without a device to act on."""
        reasons = self.left_out | self.by_hand
        if not reasons:
            return "No device matched the target"
        why = "; ".join(dict.fromkeys(reasons.values()))
        return f"No device matched: the target's {len(reasons)} are left out ({why})"


async def bulk_target_devices(
    db: AsyncSession, target: dict[str, Any], org_id: UUID, operation: str
) -> BulkTargetDevices:
    """
    Resolve a BulkTarget spec to the devices it means.

    Supported scopes:
      - site:         all managed devices in a site
      - device_group: all managed devices in a device group
      - tag:          all managed devices with a specific tag
      - device_list:  explicit list of device IDs

    Used by the permission check before a job is queued and by the job itself, so that
    what is authorised is what is acted on. Which devices count as managed is
    :func:`app.services.managed_devices.why_not_managed` (E544). A reboot or a firmware
    update of a site, group or tag takes its switches and access points only
    (``_TAKEN_TOGETHER``).
    """
    from app.models.core import Site
    from app.models.enterprise import DeviceGroup, DeviceGroupMembership, DeviceTag

    scope = target.get("scope")
    scope_id = UUID(str(target["scope_id"])) if target.get("scope_id") else None
    device_type = target.get("device_type")
    named = list(dict.fromkeys(UUID(str(d)) for d in target.get("device_ids") or []))

    stmt = (
        select(Device)
        # What a restart of it asks depends on its controller (``restart_permission``).
        .options(selectinload(Device.controller))
        .join(Site, Device.site_id == Site.id)
        .where(Site.organization_id == org_id, Device.deleted_at.is_(None))
    )
    if scope == "device_list" and named:
        stmt = stmt.where(Device.id.in_(named))
    elif scope == "site" and scope_id is not None:
        stmt = stmt.where(Site.id == scope_id)
    elif scope == "device_group" and scope_id is not None:
        stmt = (
            stmt.join(DeviceGroupMembership, DeviceGroupMembership.device_id == Device.id)
            .join(DeviceGroup, DeviceGroupMembership.group_id == DeviceGroup.id)
            .where(
                DeviceGroupMembership.group_id == scope_id,
                DeviceGroup.organization_id == org_id,
            )
        )
    elif scope == "tag" and target.get("tag"):
        # Tags are persisted ``.strip().lower()`` (enterprise.py, the tag-assignment
        # handler), but this is the operator's raw input. A bulk op scoped to
        # "Production" matched no rows and reported a successful zero-device operation.
        stmt = stmt.join(DeviceTag, DeviceTag.device_id == Device.id).where(
            DeviceTag.tag == target["tag"].strip().lower()
        )
    else:
        return BulkTargetDevices()
    if device_type and scope != "device_list":
        stmt = stmt.where(Device.device_type == device_type)

    together = operation in _INTERRUPTING_OPERATIONS and scope != "device_list"
    devices: list[Device] = []
    left_out: dict[UUID, str] = {}
    by_hand: dict[UUID, str] = {}
    site_ids: set[UUID] = set()
    # One order at every run: that of the list, else by name. The database's own order
    # changes with every update of a row, and decided which devices were the first stage.
    rows = list((await db.execute(stmt.order_by(Device.name, Device.id))).scalars().all())
    if scope == "device_list":
        rows.sort(key=lambda device: named.index(device.id))
    for device in rows:
        reason = why_not_managed(device)
        if reason is None and device_type and device.device_type != device_type:
            reason = f'it is not of the type "{device_type}"'
        if reason is not None:
            left_out[device.id] = reason
        elif together and known_device_type(device.device_type) not in _TAKEN_TOGETHER:
            by_hand[device.id] = (
                f"left out of a {_SCOPE_WORDS[str(scope)]}-wide job: choose it by hand"
            )
        else:
            devices.append(device)
        # A named device is answered for by name, so its site is asked for as well.
        if reason is None or scope == "device_list":
            site_ids.add(device.site_id)
    if scope == "device_list":
        found = {device.id for device in devices} | set(left_out)
        left_out |= {d: "it does not exist (any more)" for d in named if d not in found}
    elif scope == "site" and scope_id is not None:
        site_ids.add(scope_id)
    return BulkTargetDevices(devices, left_out, by_hand, site_ids)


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
    step: int = 0,
    not_before: str | None = None,
) -> None:
    """
    Execute one run of a bulk operation job.

    A job is a chain of runs: each stage of a staged rollout is a run of its own, and so
    is the rest of a stage too long for one. The pause between stages is the next run's
    countdown (``not_before``), not a sleep: a sleep held the worker until the time
    limit killed the run in the first pause, and the job stayed "running" for ever.
    ``step`` is the run's number; the job is claimed for it in the database, so a message
    delivered twice does nothing the second time.

    ``triggered_by_user_id`` and ``required_permission`` let every run
    re-verify the submitter still holds the permission on every target
    site at execution time (guarding against permissions being revoked
    between queue submission and execution).
    """
    try:
        asyncio.run(
            _execute_bulk_operation(
                job_id,
                triggered_by_user_id=triggered_by_user_id,
                required_permission=required_permission,
                step=step,
                not_before=not_before,
            )
        )
    except Exception as e:
        logger.exception("Bulk operation %s crashed: %s", job_id, e)
        asyncio.run(_fail_after_crash(job_id, type(e).__name__))


async def _fail_after_crash(job_id: str, error_type: str) -> None:
    """End a job whose run crashed: no other run follows it."""
    async with AsyncSessionLocal() as db:
        svc = BulkOperationService(db)
        job = await svc.get_job(UUID(job_id))
        if job is not None:
            await svc.complete_job(
                job,
                BulkOperationStatus.FAILED,
                error_message=(
                    f"Stopped by an internal error ({error_type}). " + MAY_HAVE_BEEN_REACHED
                ),
            )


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


def _queue_run(
    job_id: str,
    step: int,
    *,
    triggered_by_user_id: str | None,
    required_permission: str | None,
    not_before: datetime | None = None,
) -> None:
    """Send the message for run ``step``, to start at ``not_before`` (now when None)."""
    wait = 0.0
    if not_before is not None:
        wait = max(0.0, (not_before - datetime.now(UTC)).total_seconds())
    execute_bulk_operation.apply_async(
        args=[job_id],
        kwargs={
            "triggered_by_user_id": triggered_by_user_id,
            "required_permission": required_permission,
            "step": step,
            "not_before": not_before.isoformat() if not_before is not None else None,
        },
        queue="sync",
        countdown=min(wait, WAIT_STEP_SECONDS),
    )


def _stage_ends(svc: BulkOperationService, job: BulkOperation) -> list[tuple[int, int]]:
    """Each stage as (devices handled when it ends, minutes to wait after it); an
    immediate job is one stage. The last stage takes every device left over."""
    total = job.devices_total - left_out_count(job)
    strategy = job.rollout_strategy or {}
    stages = strategy.get("stages") or []
    if strategy.get("strategy") != "staged" or not stages:
        return [(total, 0)]
    ends: list[tuple[int, int]] = []
    done = 0
    for index, stage in enumerate(stages):
        done = min(total, done + svc.get_stage_device_count(job, index))
        ends.append((done, int(stage.get("wait_minutes") or 0)))
        if done == total:
            break
    ends[-1] = (total, 0)
    return ends


async def _execute_bulk_operation(
    job_id: str,
    triggered_by_user_id: str | None = None,
    required_permission: str | None = None,
    step: int = 0,
    not_before: str | None = None,
) -> None:
    """Async implementation of the bulk operation executor (one run)."""
    started = time.monotonic()

    def _next(next_step: int, at: datetime | None = None) -> None:
        _queue_run(
            job_id,
            next_step,
            triggered_by_user_id=triggered_by_user_id,
            required_permission=required_permission,
            not_before=at,
        )

    async with AsyncSessionLocal() as db:
        svc = BulkOperationService(db)

        due = datetime.fromisoformat(not_before) if not_before else None
        if due is not None and due > datetime.now(UTC):
            # A step of a longer pause: wait on, unless the job ended meanwhile.
            if await svc.still_waiting(UUID(job_id), step):
                _next(step, due)
            return

        job = await svc.claim_run(UUID(job_id), step)
        if job is None:
            logger.warning(
                "Bulk operation %s: run %d is not due (ended, cancelled or already taken)",
                job_id,
                step,
            )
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

        # The devices are the ones the job was started for; each run asks again which of
        # them the target still names (one may be deleted or moved during a pause).
        target = await bulk_target_devices(db, job.target, job.organization_id, job.operation)
        if step == 0 and not await _begin(db, svc, job, target):
            return
        device_ids = [UUID(d) for d in run_state(job).get("device_ids", [])]

        await _execute_run(
            db,
            svc,
            job,
            device_ids,
            target,
            next_run=lambda at=None: _next(step + 1, at),
            deadline=started + RUN_BUDGET_SECONDS,
            authz_user=authz_user,
            required_permission=required_permission,
        )


async def _begin(
    db: AsyncSession, svc: BulkOperationService, job: BulkOperation, target: BulkTargetDevices
) -> bool:
    """Settle in a job's first run which devices it is for, and name the ones it leaves
    out: those of a list, and those to be chosen by hand. False when that leaves nothing
    to do: the job ended."""
    state = dict(run_state(job))
    if "device_ids" not in state:
        # Stored by a version that only reached devices whose lifecycle state is
        # "managed", and still waiting at the upgrade: it keeps to those. A site's reboot
        # that did nothing then must not reboot the whole site by itself now (E544).
        state["device_ids"] = [
            str(d.id) for d in target.devices if d.lifecycle_state == LifecycleState.MANAGED
        ]
    device_ids = state["device_ids"]
    named = dict(target.by_hand)
    if job.target.get("scope") == "device_list":
        named |= {d: f"Left out: {why}" for d, why in target.left_out.items()} | {
            d.id: "Left out: FreeSDN did not act on it when the job was made"
            for d in target.devices
        }
    left_out = {d: why for d, why in named.items() if str(d) not in device_ids}
    job.target = {**job.target, RUN_STATE: {**state, "left_out": len(left_out)}}
    job.devices_total = len(device_ids) + len(left_out)
    await db.commit()
    for device_id, why in left_out.items():
        await svc.record_device_result(job, device_id, "skipped", error=why)
    if device_ids:
        return True
    reason = target.nothing_matched
    if target.devices:
        reason = "No device matched when this job was made; start it again"
    await svc.complete_job(job, BulkOperationStatus.FAILED, error_message=reason)
    return False


async def _execute_run(
    db: AsyncSession,
    svc: BulkOperationService,
    job: BulkOperation,
    device_ids: list[UUID],
    target: BulkTargetDevices,
    *,
    next_run: Any,
    deadline: float,
    authz_user: Any | None = None,
    required_permission: str | None = None,
) -> None:
    """Work on the devices of the stage the job is in, then end the job or queue the
    next run: the next stage after its pause, or the rest of this one."""
    ends = _stage_ends(svc, job)
    # Every device handled has one result, so their number is the job's position. The
    # ones left out at the start come first and are not part of any stage.
    position = len(job.device_results) - left_out_count(job)
    still_target = {device.id for device in target.devices}
    stage = next((i for i, (end, _) in enumerate(ends) if end > position), len(ends) - 1)
    end, wait_minutes = ends[stage]
    first = ends[stage - 1][0] if stage else 0
    if job.current_stage != stage:
        job.current_stage = stage
        await db.commit()
    logger.info(
        "Bulk operation %s: stage %d, devices %d to %d of %d",
        job.id,
        stage + 1,
        min(position + 1, end),
        end,
        len(device_ids),
    )

    async def _too_many_failures() -> bool:
        if not svc.should_rollback(job, first, end):
            return False
        where = f" at stage {stage + 1}" if len(ends) > 1 else ""
        logger.warning("Bulk operation %s: failure threshold exceeded%s", job.id, where)
        await svc.complete_job(
            job, BulkOperationStatus.FAILED, error_message=f"Failure threshold exceeded{where}"
        )
        return True

    for device_id in device_ids[position:end]:
        if await _too_many_failures():
            return
        # Asked before every device: the cancel comes from another process.
        if not await svc.is_running(job):
            logger.info("Bulk operation %s: no longer running, stopping", job.id)
            return
        if time.monotonic() >= deadline:
            next_run()
            return
        if device_id not in still_target:
            # One to choose by hand is here when an earlier version made the job with it.
            why = target.left_out.get(device_id)
            await svc.record_device_result(
                job,
                device_id,
                "skipped",
                error=target.by_hand.get(device_id)
                or (f"Left out: {why}" if why else "Device is no longer in the target"),
            )
            continue
        await _execute_on_device(
            db,
            svc,
            job,
            device_id,
            authz_user=authz_user,
            required_permission=required_permission,
        )

    if end < len(device_ids):
        if await _too_many_failures() or not await svc.is_running(job):
            return
        next_run(datetime.now(UTC) + timedelta(minutes=wait_minutes) if wait_minutes else None)
        return

    if job.devices_completed == 0 and job.devices_failed == 0:
        # Every device was skipped: "completed" read as if the job had done something.
        await svc.complete_job(
            job,
            BulkOperationStatus.FAILED,
            error_message="No device was changed: each was skipped, for the reason beside it",
        )
        return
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
            needed = {required_permission}
            if job.operation == "reboot":
                needed.add(restart_permission(device))
            if not all(authz_user.has_site_permission(p, site_id=device.site_id) for p in needed):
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

        if normalize_device_status(device.status) is DeviceStatus.OFFLINE:
            raise _NotReachable("not reachable: it is offline")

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

    except (_NotReachable, NotImplementedError) as exc:
        # Nothing was tried. As a failure, one phone or camera of a site stopped the
        # reboot of all its switches at the failure limit (E544).
        await svc.record_device_result(job, device_id, "skipped", error=reply_text(exc))

    except (NotTheBoxError, RestartHeldError) as exc:
        await svc.record_device_result(job, device_id, "skipped", error=reply_text(str(exc.detail)))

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
            error=reply_text(exc),
            duration_ms=duration_ms,
        )


# ==========================================================================
# Per-operation executors
# ==========================================================================


class _NotReachable(RuntimeError):
    """The device was not reached, so nothing was sent to it: no controller and no gateway
    stands behind its row, it is offline, or its controller does not answer or know it."""


class _Session:
    """The adapter's session for one write, which knows whether it was opened."""

    def __init__(self, adapter: Any) -> None:
        self._adapter = adapter
        self._opened = False

    async def __aenter__(self) -> None:
        await self._adapter.__aenter__()
        self._opened = True

    async def __aexit__(self, *exc: Any) -> None:
        await self._adapter.__aexit__(*exc)

    @contextmanager
    def reaches_the_device(self) -> Iterator[None]:
        """:class:`_NotReachable` when the session could not be opened, or the controller
        has no such device (online): as a failure, one device that is gone ended the job
        for all the others. An error once the session was open is raised as it is, since
        the device may have taken the write."""
        try:
            yield
        except (AdapterConnectionError, AdapterTimeoutError, OSError) as exc:
            if self._opened:
                raise
            raise _NotReachable(f"not reachable: {exception_text(exc)}") from exc
        except (DeviceNotFoundError, DeviceOfflineError) as exc:
            raise _NotReachable(f"not reachable: {exception_text(exc)}") from exc


def _raise_if_not_listed(result: Any) -> None:
    """The answer of a controller that has no such device (any more)."""
    if adapter_result_field(result, "error_code") == "NOT_FOUND":
        raise _NotReachable("not reachable: its controller does not list it")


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
        raise _NotReachable(
            f"device {device.id} has no controller; it cannot be reached for a bulk operation"
        )
    return build_adapter_for_controller(ctrl, device)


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
    if getattr(result, "error_code", None) in UNSETTLED_RESULT_CODES:
        # A router that restarts at once often sends no answer: that is no refusal (E1259).
        raise RuntimeError(f"{operation} of device {device.id} may have been made: {reason}")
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
    adapter, device_ref = await _bulk_adapter(db, device)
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
    from app.services.adapter_factory import device_id_for

    adapter = _adapter_for_device(device)
    return adapter, device_id_for(adapter, device)


async def _reboot_device(db: AsyncSession, device: Device, *, actor_id: UUID | None = None) -> None:
    """Reboot a device via its adapter (an audited action).

    Every gateway in a bulk reboot failed with "has no controller", so a reboot across
    the firewalls reached none of them (lab, 2026-12-10); see ``_bulk_adapter``.
    """
    from app.services.adapter_opnsense_firewall import refuse_a_held_restart
    from app.services.device_writes import device_action

    adapter, target = await _bulk_adapter(db, device)
    # The interface is ``reboot_device(device_id)``. This probed for a bare
    # ``reboot()``, which no adapter the factory returns implements, so every
    # bulk reboot raised NotImplementedError and was recorded as a device
    # failure -- the operation could never succeed.
    _require_adapter_capability(adapter, device, "reboot_device")
    _refuse_in_read_only_mode(device, "reboot")

    session = _Session(adapter)
    record_id = getattr(device, "controller_id", None) or target

    async def _reboot() -> Any:
        async with session:
            await refuse_a_held_restart(db, record_id, adapter)
            return await adapter.reboot_device(target)

    async def _still_writable() -> None:
        # Again in the device's turn, on the switch as it is now (RO-1).
        _refuse_in_read_only_mode(device, "reboot")

    with session.reaches_the_device():
        result = await device_action(
            db,
            device,
            actor_id=actor_id,
            action="reboot_device",
            parameters={"source": "bulk operation"},
            perform=_reboot,
            recheck=_still_writable,
            through_gateway=True,
        )
    _raise_if_not_listed(result)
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
    # A request that names an artifact or a version is refused when it is made
    # (``BulkOperationCreate``, E552): the adapter contract cannot honour one.
    adapter = _adapter_for_device(device)
    # The interface is ``upgrade_firmware(device_id)``. This called
    # ``firmware_update(url, version)`` -- a name only OPNsense exposes,
    # and there it takes no positional arguments, so the call raised
    # TypeError. The URL/version belong to the firmware service, not to
    # this layer; the adapter is asked to upgrade the device it manages.
    _require_adapter_capability(adapter, device, "upgrade_firmware")
    await refuse_another_box(db, device, actor_id=actor_id)
    from app.services.adapter_factory import device_id_for
    from app.services.device_writes import write_device_config

    session = _Session(adapter)

    async def _upgrade() -> Any:
        async with session:
            return await adapter.upgrade_firmware(device_id_for(adapter, device))

    # Staged and applied here (``direct.bulk.firmware``); read-only mode refuses
    # it before the device is contacted.
    with session.reaches_the_device():
        result = await write_device_config(
            db,
            device,
            actor_id=actor_id,
            feature="bulk.firmware",
            operation="update",
            payload={"firmware_version": "latest"},
            perform=_upgrade,
        )
    _raise_if_not_listed(result)
    _raise_if_adapter_failed(result, device, "firmware_update")
    logger.info("Firmware update triggered for device %s", device.id)
