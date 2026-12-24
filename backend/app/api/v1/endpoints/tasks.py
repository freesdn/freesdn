# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Task Monitoring API
=================================

REST API for monitoring and managing background tasks.
"""

import logging
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.core.celery_app import celery_app
from app.core.dependencies import (
    CurrentUser,
    get_current_active_user,
    is_unscoped_superuser,
    require_permissions,
)
from app.core.url_secrets import reply_text
from app.tasks.base import (
    TaskProgress,
    TaskStatus,
    get_active_tasks,
    get_task_progress,
    get_task_result,
    progress_store,
    revoke_task,
)

router = APIRouter(tags=["tasks"])
logger = logging.getLogger(__name__)


MANUALLY_TRIGGERABLE_TASKS: dict[str, dict[str, Any]] = {
    "backup.run_scheduled": {
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "backup.cleanup_expired": {
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "firmware.check_scheduled": {
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "firmware.refresh_status": {
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "sync.check_controller_health": {
        # Same lane as its beat entry (celery_app.py): a short probe, not I/O work.
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "sync.sync_module_devices": {
        "queue": "sync",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "security.scan_brute_force": {
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "security.expire_ip_blocks": {
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "security.cleanup_audit_data": {
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "security.detect_anomalies": {
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "agents.health_check": {
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "agents.cleanup_stuck_tasks": {
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "agents.cleanup_stale": {
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "agents.purge_heartbeats": {
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "agents.purge_orphan_heartbeats": {
        "queue": "default",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "radius.sync_dot1x_events": {
        "queue": "sync",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
    "radius.check_health": {
        "queue": "sync",
        "allow_args": False,
        "allow_kwargs": False,
        "superadmin_only": True,
    },
}


def _task_accepts_organization_id(task: Any) -> bool:
    """True when ``task``'s signature can receive an ``organization_id`` kwarg.

    The manual-trigger endpoint scopes a run to the caller's organization, but
    the allowlisted jobs are global scheduled sweeps that take no arguments.
    Passing the kwarg to those raises ``TypeError`` inside the worker before the
    body runs, so the trigger silently did nothing. Check before injecting.
    """
    import inspect

    run = getattr(task, "run", task)
    try:
        params = inspect.signature(run).parameters
    except (TypeError, ValueError):  # pragma: no cover - builtin/exotic callable
        return False
    if "organization_id" in params:
        return True
    return any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())


def build_task_kwargs(
    task: Any, caller_kwargs: dict[str, Any], organization_id: Any
) -> dict[str, Any]:
    """Build the kwargs the manual-trigger endpoint dispatches with.

    Extracted so a test can pin the ACTUAL behaviour rather than re-deriving it:
    a test that called ``_task_accepts_organization_id`` itself would keep
    passing if the endpoint stopped consulting it.

    Tenant safety is preserved: where the task takes an organization scope it is
    forced to the caller's org, overwriting anything supplied. Where it does not,
    the kwarg is stripped -- both so the worker does not raise ``TypeError``
    before the body runs, and so a caller cannot smuggle it in.
    """
    kwargs = dict(caller_kwargs)
    if _task_accepts_organization_id(task):
        kwargs["organization_id"] = str(organization_id)
    else:
        kwargs.pop("organization_id", None)
    return kwargs


# ===========================================
# Tenant helpers
# ===========================================


def _org_id(user: Any) -> UUID:
    oid = getattr(user, "organization_id", None)
    if not oid:
        raise HTTPException(400, detail="Organization context required")
    return oid


def _check_task_org(progress: Any, organization_id: UUID) -> None:
    """Verify that a task belongs to the requesting user's organization.

    Fails closed: if the progress row has no organization_id recorded
    we cannot verify ownership, so we deny access with a generic 404.
    """
    if not progress:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found",
        )
    if progress.organization_id is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found",
        )
    if str(progress.organization_id) != str(organization_id):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found",
        )


# ===========================================
# Request/Response Models
# ===========================================


class TaskSubmitResponse(BaseModel):
    """Response when a task is submitted."""

    task_id: str
    task_name: str
    status: str = "queued"
    message: str = "Task submitted successfully"


class TaskProgressResponse(BaseModel):
    """Task progress response."""

    task_id: str
    task_name: str
    status: TaskStatus
    progress: int
    current: int = 0
    total: int = 0
    message: str = ""
    result: Any = None
    error: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    retries: int = 0
    max_retries: int = 3


class TaskResultResponse(BaseModel):
    """Task result response."""

    task_id: str
    task_name: str
    status: TaskStatus
    result: Any = None
    error: str | None = None
    traceback: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration_seconds: float | None = None
    retries: int = 0


class TaskListResponse(BaseModel):
    """List of tasks response."""

    tasks: list[TaskProgressResponse]
    total: int


class WorkerInfo(BaseModel):
    """Celery worker information."""

    hostname: str
    status: str
    active_tasks: int
    processed: int
    pid: int | None = None
    software: str | None = None
    pool: str | None = None


class CeleryStatsResponse(BaseModel):
    """Celery cluster statistics."""

    workers: list[WorkerInfo]
    total_workers: int
    total_active_tasks: int
    queues: dict[str, int]


class TaskRevokeRequest(BaseModel):
    """Request to revoke a task."""

    terminate: bool = False


class TaskTriggerRequest(BaseModel):
    """Request to manually trigger a task."""

    task_name: str
    args: list[Any] = Field(default_factory=list)
    kwargs: dict[str, Any] = Field(default_factory=dict)
    queue: str | None = None


# ===========================================
# Task Progress Endpoints
# ===========================================


@router.get("/progress/{task_id}", response_model=TaskProgressResponse)
async def get_task_progress_endpoint(
    task_id: str,
    current_user: CurrentUser = Depends(get_current_active_user),
) -> Any:
    """
    Get progress for a specific task.

    Returns real-time progress information including:
    - Current status
    - Progress percentage
    - Current/total items processed
    - Status message
    """
    organization_id = _org_id(current_user)
    progress = get_task_progress(task_id)

    if progress:
        _check_task_org(progress, organization_id)
        return TaskProgressResponse(
            task_id=progress.task_id,
            task_name=progress.task_name,
            status=progress.status,
            progress=progress.progress,
            current=progress.current,
            total=progress.total,
            message=reply_text(progress.message),
            result=progress.result,
            error=reply_text(progress.error),
            started_at=progress.started_at,
            completed_at=progress.completed_at,
            retries=progress.retries,
            max_retries=progress.max_retries,
        )

    # Fall back to Celery result — only for tasks without progress-store data.
    # Because the Celery result backend does not store organization_id,
    # we cannot verify ownership and must deny access.
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="Task not found",
    )


@router.get("/result/{task_id}", response_model=TaskResultResponse)
async def get_task_result_endpoint(
    task_id: str,
    current_user: CurrentUser = Depends(get_current_active_user),
) -> Any:
    """
    Get the result of a completed task.

    Returns the final result or error information.
    """
    organization_id = _org_id(current_user)
    result = get_task_result(task_id)

    if result:
        _check_task_org(result, organization_id)
        return TaskResultResponse(
            task_id=result.task_id,
            task_name=result.task_name,
            status=result.status,
            result=result.result,
            error=reply_text(result.error),
            traceback=result.traceback,
            started_at=result.started_at,
            completed_at=result.completed_at,
            duration_seconds=result.duration_seconds,
            retries=result.retries,
        )

    # No result in the progress store — cannot verify ownership via the
    # raw Celery result backend, so deny access.
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="Task not found",
    )


@router.get("/active", response_model=TaskListResponse)
async def list_active_tasks_endpoint(
    current_user: CurrentUser = Depends(get_current_active_user),
) -> Any:
    """
    List all active (running or pending) tasks for the current organization.
    """
    organization_id = _org_id(current_user)
    active = get_active_tasks(organization_id=str(organization_id))

    return TaskListResponse(
        tasks=[
            TaskProgressResponse(
                task_id=p.task_id,
                task_name=p.task_name,
                status=p.status,
                progress=p.progress,
                current=p.current,
                total=p.total,
                message=reply_text(p.message),
                started_at=p.started_at,
                retries=p.retries,
                max_retries=p.max_retries,
            )
            for p in active
        ],
        total=len(active),
    )


# ===========================================
# Task Control Endpoints
# ===========================================


@router.delete("/{task_id}", response_model=dict[str, Any])
async def revoke_task_endpoint(
    task_id: str,
    request: TaskRevokeRequest = None,
    current_user: CurrentUser = Depends(require_permissions("tasks:manage")),
) -> Any:
    """
    Revoke (cancel) a running or pending task.

    **Requires permission:** tasks:manage

    Args:
        task_id: ID of task to revoke
        terminate: If true, send SIGTERM to worker process

    ``revoked`` is false when the task goes on or is over already: a running task is only
    stopped with ``terminate``.
    """
    organization_id = _org_id(current_user)
    request = request or TaskRevokeRequest()

    # Verify the task belongs to this organization before revoking
    progress = get_task_progress(task_id)
    if not progress:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found",
        )
    _check_task_org(progress, organization_id)

    revoked = revoke_task(task_id, terminate=request.terminate)

    return {
        "task_id": task_id,
        "revoked": revoked,
        "terminated": request.terminate,
    }


@router.post("/trigger", response_model=TaskSubmitResponse)
async def trigger_task(
    request: TaskTriggerRequest,
    current_user: CurrentUser = Depends(require_permissions("tasks:manage")),
) -> Any:
    """
    Manually trigger a task.

    **Requires permission:** tasks:manage

    This allows administrators to manually run scheduled tasks
    or trigger one-off background jobs.

    The caller's organization_id is injected into the task kwargs
    automatically; any user-supplied organization_id is overwritten.
    """
    organization_id = _org_id(current_user)

    config = MANUALLY_TRIGGERABLE_TASKS.get(request.task_name)
    if not config:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Task cannot be triggered manually",
        )

    if config.get("superadmin_only") and not is_unscoped_superuser(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only super admins can manually trigger this task",
        )

    if request.args and not config.get("allow_args", False):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This task does not accept manual positional arguments",
        )

    if request.kwargs and not config.get("allow_kwargs", False):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This task does not accept manual keyword arguments",
        )

    expected_queue = config["queue"]
    if request.queue and request.queue != expected_queue:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Task must run on queue '{expected_queue}'",
        )

    # Validate task exists
    try:
        task = celery_app.tasks.get(request.task_name)
        if not task:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Task '{request.task_name}' not found",
            )
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Task '{request.task_name}' not found",
        )

    task_kwargs = dict(request.kwargs)
    # Enforce tenant safety: where a task DOES take an organization scope, it always
    # runs under the CALLER's org, overwriting anything the caller supplied (audit
    # #13). That guarantee is kept below.
    #
    # But it must only be injected into tasks whose signature accepts it. Every
    # entry in MANUALLY_TRIGGERABLE_TASKS today is a global scheduled sweep with a
    # zero-argument signature, so injecting it unconditionally meant the worker
    # raised ``TypeError: unexpected keyword argument 'organization_id'`` before
    # entering the task body -- for all 17 entries. The endpoint returned "queued"
    # and nothing ever ran. Ownership for audit/progress is tracked separately
    # (``seed_progress`` below), which is where it belongs.
    task_kwargs = build_task_kwargs(task, task_kwargs, organization_id)

    # Reserve the identity and owner before the broker can deliver the message.
    # Never overwrite worker progress after publishing: a fast task may already
    # have completed by the time apply_async returns.
    task_id = str(uuid4())
    if not progress_store.seed_progress(
        task_id,
        TaskProgress(
            task_id=task_id,
            task_name=request.task_name,
            organization_id=str(organization_id),
            status=TaskStatus.PENDING,
            message="Task awaiting worker",
        ),
    ):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Task ownership could not be reserved; task was not submitted",
        )

    try:
        task.apply_async(
            task_id=task_id,
            args=request.args,
            kwargs=task_kwargs,
            queue=expected_queue,
        )
    except Exception:
        # The broker may have accepted the message before acknowledgement failed.
        # Retain the owner and any worker result; do not delete, requeue or mark
        # the run failed. The caller can inspect this exact ID before retrying.
        logger.warning("Task submission acknowledgement unavailable (task_id=%s)", task_id)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "message": "Task submission outcome is unknown; inspect this task before retrying",
                "task_id": task_id,
            },
        ) from None

    logger.info(
        f"Task {request.task_name} triggered by {current_user.user.email} "
        f"(org={organization_id}): {task_id}"
    )

    return TaskSubmitResponse(
        task_id=task_id,
        task_name=request.task_name,
        status="queued",
        message="Task submitted successfully",
    )


# ===========================================
# Celery Cluster Endpoints
# ===========================================


@router.get("/workers", response_model=CeleryStatsResponse)
async def get_worker_stats(
    current_user: CurrentUser = Depends(require_permissions("tasks:view")),
) -> Any:
    """
    Get Celery worker statistics.

    **Requires permission:** tasks:view

    Returns information about all connected workers including:
    - Active tasks
    - Processed count
    - Worker status
    """
    _org_id(current_user)  # enforce org context

    # Get worker stats using Celery inspect
    inspect = celery_app.control.inspect()

    # Active tasks
    active = inspect.active() or {}

    # Worker stats
    stats = inspect.stats() or {}

    # Queue lengths (approximate)
    # Note: This requires redis-py
    # Read from the BROKER database (1 in the shipped compose). This asked
    # database 0, where no queue lives, and reported 0 pending everywhere.
    try:
        from app.core.metrics import celery_queue_lengths

        queues = celery_queue_lengths()
    except Exception:
        queues = {}

    workers = []
    for hostname, worker_stats in stats.items():
        active_count = len(active.get(hostname, []))
        workers.append(
            WorkerInfo(
                hostname=hostname,
                status="online",
                active_tasks=active_count,
                processed=worker_stats.get("total", {}).get("total", 0),
                pid=worker_stats.get("pid"),
                software=worker_stats.get("broker", {}).get("transport"),
                pool=worker_stats.get("pool", {}).get("implementation"),
            )
        )

    return CeleryStatsResponse(
        workers=workers,
        total_workers=len(workers),
        total_active_tasks=sum(w.active_tasks for w in workers),
        queues=queues,
    )


@router.get("/scheduled", response_model=list[dict[str, Any]])
async def get_scheduled_tasks(
    current_user: CurrentUser = Depends(require_permissions("tasks:view")),
) -> Any:
    """
    Get list of scheduled periodic tasks.

    **Requires permission:** tasks:view

    Returns the beat schedule configuration.
    """
    _org_id(current_user)  # enforce org context

    schedule = celery_app.conf.beat_schedule or {}

    return [
        {
            "name": name,
            "task": config.get("task"),
            "schedule": str(config.get("schedule")),
            "options": config.get("options", {}),
        }
        for name, config in schedule.items()
    ]


@router.get("/registered", response_model=list[str])
async def get_registered_tasks(
    current_user: CurrentUser = Depends(require_permissions("tasks:view")),
) -> Any:
    """
    Get list of all registered task names.

    **Requires permission:** tasks:view
    """
    _org_id(current_user)  # enforce org context

    return sorted(celery_app.tasks.keys())
