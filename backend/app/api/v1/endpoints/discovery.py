# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Discovery Endpoints
=================================

Endpoints for:
- Network scanning (subnet scan, port scan, service probing)
- Controller-based discovery (via adapters)
- Fingerprinting
- Driver listing
"""

import asyncio
import json
import logging
import time
from datetime import datetime, timedelta
from functools import partial
from typing import Annotated, Any, Self
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from pydantic import (
    BaseModel,
    Field,
    ModelWrapValidatorHandler,
    PrivateAttr,
    ValidationError,
    field_validator,
    model_validator,
)
from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.adapters.exceptions import AdapterConnectionError, AdapterNotFoundError
from app.adapters.maturity import get_maturity
from app.adapters.registry import get_adapter_registry
from app.core.controller_diagnostics import NOTHING_CONTACTED
from app.core.crypto import decrypt_credential, is_encrypted
from app.core.dependencies import (
    CurrentUser,
    changes_nothing,
    is_unscoped_superuser,
    org_scope_or_platform,
    require_permissions,
    require_unsaved_probe,
)
from app.core.site_access import (
    assert_can_access_site,
    assert_can_probe_unsaved,
    site_ids_for_request,
    site_scope_filter,
)
from app.core.tenancy import tenant_filter
from app.core.tls_errors import tls_verify_failure
from app.core.url_host import url_host
from app.core.url_secrets import exception_text, reply_text
from app.db import get_session
from app.models import Controller, Site
from app.models.core import ControllerStatus
from app.schemas import MessageResponse
from app.schemas.discovery import (
    DiscoveredHostSchema,
    DriverDetailsSchema,
    DriverMatchSchema,
    DriverSchema,
    FingerprintRequestSchema,
    FingerprintResultSchema,
    ScanProgressSchema,
    ScanRequestSchema,
    ScanResultsSchema,
    ScanStartedResponse,
)
from app.services.agent_topology import without_the_second_protocol
from app.services.discovery import DiscoveryError, DiscoveryService
from app.services.public_host import CONFIRM_PUBLIC_HOST, judged_host, look_up, tested_address

logger = logging.getLogger(__name__)


def _task_error_handler(task: asyncio.Task) -> None:  # type: ignore[type-arg]
    if task.cancelled():
        return
    exc = task.exception()
    if exc:
        logger.error("Background task failed: %s", exc, exc_info=exc)


ORG_CREDENTIAL_TEST = (
    "Testing an organization-level credential needs the settings:write permission."
)

router = APIRouter()


# ===========================================
# Scan Store — process-local, mirrored to Redis
# ===========================================
# The note that used to sit here said the in-memory dict was fine because "the
# default deployment is single-worker". That has not been true since
# WEB_CONCURRENCY landed: docker-compose.yml ships `WEB_CONCURRENCY:-2` and
# docker-entrypoint.sh defaults the same, so gunicorn pre-forks two workers
# behind ONE Caddy upstream pool. `_active_scans` lives in whichever worker
# accepted POST /scan; every follow-up (progress, results, latest, history,
# cancel, delete) lands there only about half the time and 404s in the other.
#
# That is not a visible error to the operator. The frontend poller swallows a
# 404 while polling, so what actually happens is: the progress bar stops, the
# separate GET /scan/{id}/results after `status == completed` 404s too, polling
# has already been torn down, `scanResults` stays null, and there is no retry
# and no message. Discovery is how devices get adopted, so the scan simply has
# to be run again.
#
# The scanner object and the asyncio task cannot be serialised, so they stay
# local. Only what the read endpoints actually consume — the ScanProgress
# snapshot and the accumulated hosts, both already JSON-shaped — is mirrored to
# Redis, stamped with organization_id/owner_user_id so `_scan_visible_to` gates
# a mirrored read exactly as it gates a local one.
#
# Redis is best-effort everywhere below: if it is unreachable every endpoint
# degrades to precisely the old local-only behaviour rather than failing.

import contextlib

from app.services.scanner import (
    DiscoveredHost,
    NetworkScanner,
    ScanConfig,
    ScanMethod,
    ScanProgress,
    ScanStatus,
)

_active_scans: dict[str, dict[str, Any]] = {}
# Strong refs for fire-and-forget event-bus publish tasks: the loop only weakly
# references tasks, so a bare create_task can be GC-killed mid-publish.
_BG_TASKS: set["asyncio.Task[Any]"] = set()
# scan_id -> { "scanner": NetworkScanner, "progress": ScanProgress, "results": list[DiscoveredHost], "task": asyncio.Task }

#: Maximum number of concurrent scans to prevent memory exhaustion
_MAX_ACTIVE_SCANS = 20

#: Redis keys for the cross-worker mirror.
_SCAN_KEY = "freesdn:discovery:scan:{}"
_SCAN_CANCEL_KEY = "freesdn:discovery:scan:{}:cancel"
_SCAN_INDEX_KEY = "freesdn:discovery:scans"
#: Deletion tombstone. A DELETE that lands on the worker which does NOT own the
#: scan can only drop the mirror and then ask the owning worker to cancel --
#: and an ordinary cancellation is *required* to publish a final snapshot (that
#: is the only way "cancelled" ever leaves the owning process). Those two
#: requirements contradict each other: the owning task's teardown republished
#: the terminal snapshot and re-added the index entry, so the scan the operator
#: deleted came straight back into history and sat there for the full TTL. The
#: tombstone is what tells the two apart -- _mirror_scan will not publish over
#: one, so "cancel" still gets its final snapshot and "delete" does not.
_SCAN_TOMBSTONE_KEY = "freesdn:discovery:scan:{}:deleted"
#: Long enough to adopt devices from a finished scan, short enough that a
#: forgotten scan does not sit in Redis forever.
_SCAN_TTL_S = 3600
#: A /16 can legally expand to 262,144 targets. Rewriting a multi-megabyte
#: value on every progress tick would cost more than the mirror is worth, so
#: cap what is mirrored and SAY SO in the response errors list - an operator
#: who silently saw a short device list would adopt the wrong set.
_MIRROR_MAX_HOSTS = 2000
#: Progress fires once per port-scan batch; on a large subnet that is hundreds
#: of times. Non-terminal snapshots are throttled to this interval.
_MIRROR_MIN_INTERVAL_S = 2.0
#: How often the owning worker checks for a cancel issued on another worker.
_CANCEL_POLL_INTERVAL_S = 2.0

_TERMINAL_STATUSES = {"completed", "cancelled", "failed"}

#: scan_id -> monotonic expiry. The same tombstone, process-locally, so the
#: owning worker's own DELETE cannot lose the race against its task teardown
#: while a Redis round trip is in flight -- and so the guard still holds when
#: Redis is down.
_deleted_scans: dict[str, float] = {}
#: Bound on the above. Scan ids are uuid4 so an entry is never consulted again
#: after its scan is gone; this only stops a long-lived worker growing the dict.
_MAX_DELETED_TOMBSTONES = 1024


def _remember_deleted(scan_id: str) -> None:
    """Record locally that ``scan_id`` was deleted, so nothing republishes it."""
    now = time.monotonic()
    for expired in [sid for sid, exp in _deleted_scans.items() if exp <= now]:
        _deleted_scans.pop(expired, None)
    _deleted_scans[scan_id] = now + _SCAN_TTL_S
    while len(_deleted_scans) > _MAX_DELETED_TOMBSTONES:
        _deleted_scans.pop(next(iter(_deleted_scans)))


def _locally_deleted(scan_id: str) -> bool:
    expiry = _deleted_scans.get(scan_id)
    if expiry is None:
        return False
    if expiry <= time.monotonic():
        _deleted_scans.pop(scan_id, None)
        return False
    return True


# One async client per event loop. get_async_redis() builds a fresh client (and
# pool) per call, which would mean a new connect + AUTH on every progress tick
# and every cancel poll.
_scan_redis: Any = None
_scan_redis_loop: asyncio.AbstractEventLoop | None = None


async def _scan_store() -> Any:
    """Return the mirror handle, or None when Redis is unusable.

    Callers below bind this to ``store``, never ``client``: the staging
    chokepoint ratchet (tests/security/test_staging_chokepoint_ratchet.py)
    reads an awaited mutating method on a receiver named ``adapter`` or
    ``client`` as a direct-to-device write, and ``store.set(...)`` on Redis is
    not one. Renaming keeps the ratchet strict on this file rather than pinning
    the whole of discovery.py as a known exception.
    """
    global _scan_redis, _scan_redis_loop
    try:
        loop = asyncio.get_running_loop()
        if _scan_redis is None or _scan_redis_loop is not loop:
            from app.core.redis_client import get_async_redis

            _scan_redis = get_async_redis(
                decode_responses=True, socket_timeout=2, socket_connect_timeout=2
            )
            _scan_redis_loop = loop
        return _scan_redis
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("Discovery scan mirror unavailable: %s", exc)
        return None


def _progress_snapshot(prog: ScanProgress | None) -> dict[str, Any] | None:
    """ScanProgress -> the exact field set ScanProgressSchema consumes."""
    if prog is None:
        return None
    return {
        "scan_id": prog.scan_id,
        "status": prog.status.value if hasattr(prog.status, "value") else str(prog.status),
        "total_hosts": prog.total_hosts,
        "scanned_hosts": prog.scanned_hosts,
        "discovered_hosts": prog.discovered_hosts,
        "current_phase": prog.current_phase,
        "phase_progress": prog.phase_progress,
        "progress_pct": prog.progress_pct,
        "hosts_found": list(prog.hosts_found),
        "errors": reply_text(list(prog.errors)),
        "elapsed_seconds": prog.elapsed_seconds,
        "estimated_remaining_seconds": prog.estimated_remaining_seconds,
        "started_at": prog.started_at.isoformat() if prog.started_at else None,
        "completed_at": prog.completed_at.isoformat() if prog.completed_at else None,
    }


def _snapshot(scan_id: str, entry: dict[str, Any], *, cap: int | None) -> dict[str, Any]:
    """Render a live entry into the same plain-dict shape Redis stores.

    Both read paths go through this, so a local read and a mirrored read of the
    same scan cannot drift apart in shape.
    """
    scanner = entry.get("scanner")
    hosts: list[DiscoveredHost] = entry.get("results", []) or []
    kept = hosts if cap is None else hosts[:cap]
    return {
        "scan_id": scan_id,
        "organization_id": entry.get("organization_id"),
        "owner_user_id": entry.get("owner_user_id"),
        "targets": list(scanner.config.targets) if scanner and scanner.config else [],
        "progress": _progress_snapshot(entry.get("progress")),
        "results": [h.to_dict() for h in kept],
        "results_truncated": cap is not None and len(hosts) > cap,
        "total_discovered": len(hosts),
    }


def _is_terminal(snap: dict[str, Any]) -> bool:
    prog = snap.get("progress")
    return bool(prog) and prog.get("status") in _TERMINAL_STATUSES


async def _scan_is_deleted(store: Any, scan_id: str) -> bool:
    """True when a DELETE has been issued for this scan, on any worker."""
    if _locally_deleted(scan_id):
        return True
    if store is None:
        return False
    try:
        return bool(await store.get(_SCAN_TOMBSTONE_KEY.format(scan_id)))
    except Exception as exc:
        # Fail OPEN: an unreadable tombstone must not stop a live scan being
        # mirrored, which is the behaviour every read endpoint depends on.
        logger.debug("Could not read deletion tombstone for scan %s: %s", scan_id, exc)
        return False


async def _unpublish(store: Any, scan_id: str) -> None:
    """Drop the snapshot and index entry only.

    Deliberately leaves the cancel flag alone: delete_scan raises that flag
    *after* forgetting the mirror, so clearing it here would wipe the very
    thing that stops the scan on the worker that owns it.
    """
    if store is None:
        return
    with contextlib.suppress(Exception):
        await store.delete(_SCAN_KEY.format(scan_id))
        await store.zrem(_SCAN_INDEX_KEY, scan_id)


async def _mirror_scan(scan_id: str, entry: dict[str, Any], *, force: bool = False) -> None:
    """Publish the scan readable state so any worker can serve it."""
    if not scan_id or scan_id == "unknown":
        return
    if _locally_deleted(scan_id):
        return
    snap = _snapshot(scan_id, entry, cap=_MIRROR_MAX_HOSTS)
    terminal = _is_terminal(snap)
    now = time.monotonic()
    if not force and not terminal and now < entry.get("_next_mirror", 0.0):
        return
    entry["_next_mirror"] = now + _MIRROR_MIN_INTERVAL_S

    store = await _scan_store()
    if store is None:
        return
    # A scan deleted on another worker must not be resurrected by the terminal
    # publish its own cancellation triggers.
    if await _scan_is_deleted(store, scan_id):
        return
    prog = snap.get("progress") or {}
    started = prog.get("started_at")
    try:
        score = datetime.fromisoformat(started).timestamp() if started else time.time()
    except ValueError:
        score = time.time()
    try:
        # One key holds progress AND results, so a poller that reads
        # "completed" can never race ahead of the hosts that go with it.
        await store.set(_SCAN_KEY.format(scan_id), json.dumps(snap), ex=_SCAN_TTL_S)
        await store.zadd(_SCAN_INDEX_KEY, {scan_id: score})
        await store.expire(_SCAN_INDEX_KEY, _SCAN_TTL_S)
    except Exception as exc:
        logger.debug("Could not mirror discovery scan %s: %s", scan_id, exc)
        return
    # The check above cannot cover a DELETE that lands between it and the writes
    # (three round trips of window). Re-read and undo, so the two orderings
    # converge on "deleted" instead of on whichever request finished last.
    if await _scan_is_deleted(store, scan_id):
        await _unpublish(store, scan_id)


async def _load_mirrored_scan(scan_id: str) -> dict[str, Any] | None:
    """Read one mirrored scan, or None when absent/unreadable."""
    store = await _scan_store()
    if store is None:
        return None
    try:
        raw = await store.get(_SCAN_KEY.format(scan_id))
        return json.loads(raw) if raw else None
    except Exception as exc:
        logger.debug("Could not read mirrored discovery scan %s: %s", scan_id, exc)
        return None


async def _list_mirrored_scans(limit: int) -> list[dict[str, Any]]:
    """Most-recent-first mirrored scans, pruning index entries that expired."""
    store = await _scan_store()
    if store is None:
        return []
    try:
        scan_ids = await store.zrevrange(_SCAN_INDEX_KEY, 0, max(limit, 1) - 1)
    except Exception as exc:
        logger.debug("Could not list mirrored discovery scans: %s", exc)
        return []
    snaps: list[dict[str, Any]] = []
    stale: list[str] = []
    for scan_id in scan_ids:
        snap = await _load_mirrored_scan(scan_id)
        if snap is None:
            stale.append(scan_id)
            continue
        snaps.append(snap)
    if stale:
        with contextlib.suppress(Exception):
            await store.zrem(_SCAN_INDEX_KEY, *stale)
    return snaps


async def _resolve_scan(scan_id: str, current_user: Any) -> dict[str, Any] | None:
    """Local entry first, mirrored snapshot second; None when not visible."""
    entry = _active_scans.get(scan_id)
    if entry is not None:
        if not _scan_visible_to(entry, current_user):
            return None
        return _snapshot(scan_id, entry, cap=None)
    snap = await _load_mirrored_scan(scan_id)
    if snap is None or not _scan_visible_to(snap, current_user):
        return None
    return snap


async def _request_remote_cancel(scan_id: str) -> None:
    """Ask whichever worker owns the scan to stop it."""
    store = await _scan_store()
    if store is None:
        return
    with contextlib.suppress(Exception):
        await store.set(_SCAN_CANCEL_KEY.format(scan_id), "1", ex=_SCAN_TTL_S)


async def _forget_mirrored_scan(scan_id: str) -> None:
    """Drop a scan from the mirror (delete_scan must not leave a ghost).

    Writes the deletion tombstone FIRST. Removing the snapshot on its own is
    not enough: the cancellation this delete goes on to request ends in a
    forced ``_mirror_scan`` on the owning worker, which would publish the scan
    straight back.
    """
    store = await _scan_store()
    if store is None:
        return
    with contextlib.suppress(Exception):
        await store.set(_SCAN_TOMBSTONE_KEY.format(scan_id), "1", ex=_SCAN_TTL_S)
    with contextlib.suppress(Exception):
        await store.delete(_SCAN_KEY.format(scan_id), _SCAN_CANCEL_KEY.format(scan_id))
        await store.zrem(_SCAN_INDEX_KEY, scan_id)


def _spawn_bg(coro: Any) -> None:
    """Fire-and-forget with a strong ref (a bare create_task can be GC-killed)."""
    task = asyncio.create_task(coro)
    _BG_TASKS.add(task)
    task.add_done_callback(_BG_TASKS.discard)
    task.add_done_callback(_task_error_handler)


async def _watch_for_remote_cancel(
    scan_id: str, scanner: NetworkScanner, task: "asyncio.Task[Any]"
) -> None:
    """Honour a cancel that was issued on a different worker.

    POST /scan/{id}/cancel can only touch the scanner object in the worker that
    started the scan. When it lands on the other one it can do no more than set
    a flag, so without this poll "cancel" is a silent no-op about half the time
    and the scan runs to completion anyway.
    """
    key = _SCAN_CANCEL_KEY.format(scan_id)
    while not task.done():
        await asyncio.sleep(_CANCEL_POLL_INTERVAL_S)
        store = await _scan_store()
        if store is None:
            continue
        try:
            flagged = await store.get(key)
        except Exception:
            continue
        if flagged:
            # Read the tombstone BEFORE cancelling. A DELETE issued on another
            # worker is encoded as "forget the mirror, then ask for a cancel",
            # and nothing else on this side would ever learn the scan is gone:
            # it would keep being served out of _active_scans and keep showing
            # up in this worker's half of the history.
            if await _scan_is_deleted(store, scan_id):
                _remember_deleted(scan_id)
                _active_scans.pop(scan_id, None)
            scanner.cancel()
            if not task.done():
                task.cancel()
            return


def _evict_completed_scans() -> None:
    """Remove completed/failed scans from the in-memory store."""
    to_remove = []
    for scan_id, entry in _active_scans.items():
        task = entry.get("task")
        if task and task.done():
            to_remove.append(scan_id)
    for scan_id in to_remove:
        _active_scans.pop(scan_id, None)


def _scan_visible_to(entry: dict[str, Any], current_user: Any) -> bool:
    """Tenant-isolation check for an in-memory scan entry.

    _active_scans is a process-global pool shared across all tenants;
    each entry is stamped with the owning organization_id at creation.
    A non-superuser may only see scans owned by their own org.
    """
    if is_unscoped_superuser(current_user):
        return True
    owner_org = entry.get("organization_id")
    user_org = str(current_user.organization_id) if current_user.organization_id else None
    return owner_org is not None and owner_org == user_org


# ===========================================
# Network Scan Endpoints
# ===========================================


@router.post("/scan", response_model=ScanStartedResponse)
async def start_scan(
    request: ScanRequestSchema,
    current_user: Annotated[CurrentUser, Depends(require_unsaved_probe("discovery:run"))],
    background_tasks: BackgroundTasks,
    session: AsyncSession = Depends(get_session),
) -> Any:
    """
    Start a network scan.

    Accepts target IPs, CIDRs, or ranges and kicks off an async
    4-phase discovery pipeline (protocol discovery -> port scan ->
    service probing -> hostname resolution).
    """
    # Addresses of the caller's choosing, with no site to check (S3, b3).
    assert_can_probe_unsaved(current_user)
    if request.site_id and not await _is_a_site_of(session, request.site_id, current_user):
        raise HTTPException(status_code=404, detail="Site not found")
    # SECURITY: Evict completed scans and enforce max active scan limit
    _evict_completed_scans()
    if len(_active_scans) >= _MAX_ACTIVE_SCANS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Maximum concurrent scans ({_MAX_ACTIVE_SCANS}) reached. "
            "Please wait for existing scans to complete.",
        )

    # SECURITY: defense-in-depth — the pydantic schema already
    # capped CIDR sizes, but reject again here to protect any caller that
    # bypasses the schema or constructs ScanRequestSchema programmatically.
    from app.schemas.discovery import _validate_scan_target

    try:
        for _t in list(request.targets) + list(request.exclude_targets or []):
            _validate_scan_target(_t)
    except ValueError as _e:
        raise HTTPException(status_code=400, detail=reply_text(_e)) from _e

    import asyncio

    # Build ScanConfig from request (the schema knows only real methods)
    methods = [ScanMethod(m) for m in request.scan_methods]
    if not methods:
        methods = [ScanMethod.TCP_CONNECT, ScanMethod.MDNS, ScanMethod.SSDP]

    config = ScanConfig(targets=request.targets, exclude_targets=request.exclude_targets)
    config.methods = methods
    if request.tcp_ports:
        config.tcp_ports = request.tcp_ports
    if request.options:
        config.max_concurrent_hosts = request.options.max_concurrent_hosts
        config.max_concurrent_ports = request.options.max_concurrent_ports
        config.tcp_timeout = request.options.tcp_timeout
        config.probe_services = request.options.probe_services
        config.resolve_hostnames = request.options.resolve_hostnames

    scanner = NetworkScanner(config)

    from app.services.scanner import TargetExpansionLimitError, expand_targets

    # expand_targets fully materializes targets+excludes into a set
    # (bounded by _MAX_EXPAND_HOSTS). Run it off the event loop so even a
    # worst-case bounded expansion can't stall the async worker, and surface the
    # limit as a clean 400 rather than a 500.
    try:
        total = len(await asyncio.to_thread(expand_targets, config.targets, config.exclude_targets))
    except TargetExpansionLimitError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=reply_text(exc))

    # Start scan in background. Stamp the owning org (and user) so the
    # results/progress endpoints can enforce tenant isolation — without
    # this, _active_scans is a global pool any discovery:run user could
    # read another tenant's scan from by ID, and /scans/latest returns
    # whichever scan ran most recently across ALL tenants.
    scan_entry: dict[str, Any] = {
        "scanner": scanner,
        "progress": None,
        "results": [],
        "task": None,
        "organization_id": (
            str(current_user.organization_id) if current_user.organization_id else None
        ),
        "owner_user_id": str(current_user.id),
    }

    async def _run_scan():
        try:
            async for host in scanner.scan(progress_callback=_on_progress):
                scan_entry["results"].append(host)
        except asyncio.CancelledError:
            if scan_entry.get("progress"):
                scan_entry["progress"].status = ScanStatus.CANCELLED
            raise
        except Exception as e:
            logger.error("Scan failed: %s", e)
            if scan_entry.get("progress"):
                scan_entry["progress"].status = ScanStatus.FAILED
                scan_entry["progress"].errors.append(exception_text(e))
        finally:
            # Unthrottled, and covers the failure and cancellation paths too:
            # this is the write another worker's GET /results depends on, and
            # a poller that has just seen "completed" asks for the hosts
            # immediately.
            #
            # Spawned rather than awaited HERE specifically: this finally runs
            # while the task is being torn down, and a second task.cancel()
            # (cancel_scan and _watch_for_remote_cancel can each issue one)
            # interrupts whatever the finally is awaiting -- confirmed against
            # the interpreter, not assumed. Awaiting the mirror here would
            # therefore drop the final snapshot, the one write the mirror
            # exists for. The regression test pins that the snapshot IS
            # published; it does not reproduce the double-cancel timing.
            prog = scan_entry.get("progress")
            if prog is not None:
                if prog.completed_at is None:  # Cancelled or failed: the scanner set none
                    prog.completed_at = datetime.now(UTC)
                    prog.elapsed_seconds = (prog.completed_at - prog.started_at).total_seconds()
                _spawn_bg(_mirror_scan(prog.scan_id, scan_entry, force=True))

    def _on_progress(progress: ScanProgress):
        scan_entry["progress"] = progress
        _active_scans[progress.scan_id] = scan_entry
        # Mirror for the OTHER gunicorn worker. Throttled inside _mirror_scan;
        # scheduled rather than awaited because this callback is synchronous.
        _spawn_bg(_mirror_scan(progress.scan_id, scan_entry))
        # Also try to broadcast via event bus
        try:
            from app.core.events import discovery_event, get_event_bus

            bus = get_event_bus()
            _bg = asyncio.create_task(
                bus.publish(
                    discovery_event(
                        "scan_progress",
                        organization_id=scan_entry.get("organization_id"),
                        scan_id=progress.scan_id,
                        status=progress.status.value
                        if hasattr(progress.status, "value")
                        else str(progress.status),
                        phase=progress.current_phase,
                        progress_pct=progress.progress_pct,
                        discovered=progress.discovered_hosts,
                        total=progress.total_hosts,
                    )
                )
            )
            _BG_TASKS.add(_bg)  # strong ref so it isn't GC-killed mid-publish
            _bg.add_done_callback(_BG_TASKS.discard)
            _bg.add_done_callback(_task_error_handler)
        except Exception:
            pass

    task = asyncio.create_task(_run_scan())
    scan_entry["task"] = task

    # Wait briefly for scan_id to be available (progress callback fires quickly)
    await asyncio.sleep(0.3)

    scan_id = "unknown"
    if scan_entry["progress"]:
        scan_id = scan_entry["progress"].scan_id
    elif scanner.progress:
        scan_id = scanner.progress.scan_id
        scan_entry["progress"] = scanner.progress

    _active_scans[scan_id] = scan_entry
    # Publish immediately: the frontend starts polling progress the moment this
    # response lands, and that first poll has an even chance of hitting the
    # other worker.
    await _mirror_scan(scan_id, scan_entry, force=True)
    _spawn_bg(_watch_for_remote_cancel(scan_id, scanner, task))

    return ScanStartedResponse(
        scan_id=scan_id,
        status="running",
        total_targets=total,
        message=f"Scan started for {total} targets",
    )


@router.get("/scan/{scan_id}/progress", response_model=ScanProgressSchema)
async def get_scan_progress(
    scan_id: str,
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
) -> Any:
    """Get live progress of an active scan."""
    snap = await _resolve_scan(scan_id, current_user)
    if not snap or not snap.get("progress"):
        raise HTTPException(status_code=404, detail="Scan not found")

    return ScanProgressSchema(**snap["progress"])


@router.get("/scan/{scan_id}/results", response_model=ScanResultsSchema)
async def get_scan_results(
    scan_id: str,
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
) -> Any:
    """Get results of a completed or in-progress scan."""
    snap = await _resolve_scan(scan_id, current_user)
    if snap is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return _results_response(snap)


def _adoption_fingerprint(vendor: str | None, hostname: str | None) -> dict[str, Any]:
    """The fingerprint a scan and an adoption score a host with (the same data, so the
    scan shows the driver /adopt picks; the scan scored without it, so a host one
    vendor point short showed no driver and was then adopted with one)."""
    return {"vendor": vendor, "hostname": hostname}


def _scan_driver_match(host: dict[str, Any]) -> DriverMatchSchema | None:
    """The driver /adopt would pick for a scanned host, or None below the threshold."""
    matches = _score_drivers(
        vendor=host.get("vendor"),
        device_type=host.get("device_type"),
        open_ports=host.get("open_ports") or [],
        fingerprint_data=_adoption_fingerprint(host.get("vendor"), host.get("hostname")),
    )
    if not matches or matches[0]["match_score"] < _MANAGEABLE_SCORE:
        return None
    best = matches[0]
    driver = next(d for d in DRIVER_REGISTRY if d["id"] == best["driver_id"])
    return DriverMatchSchema(
        driver_id=best["driver_id"],
        driver_name=best["driver_name"],
        vendor=best["vendor"],
        confidence=best["match_score"],
        adapter_type=driver.get("adapter_type"),
        match_reasons=best["match_reasons"],
    )


def _results_response(snap: dict[str, Any]) -> ScanResultsSchema:
    """Build the results payload from either a local or a mirrored snapshot."""
    scan_id = snap["scan_id"]
    prog = snap.get("progress")

    devices = []
    for d in snap.get("results", []):
        match = _scan_driver_match(d)
        devices.append(
            DiscoveredHostSchema(
                ip_address=d["ip_address"],
                mac_address=d.get("mac_address"),
                hostname=d.get("hostname"),
                vendor=d.get("vendor"),
                vendor_confidence=d.get("vendor_confidence", 0),
                device_type=d.get("device_type"),
                open_ports=d.get("open_ports", []),
                services=d.get("services", {}),
                discovered_via=d.get("discovered_via", []),
                discovered_at=d.get("discovered_at"),
                mdns_services=d.get("mdns_services", []),
                ssdp_info=d.get("ssdp_info"),
                likely_device_types=d.get("likely_device_types", []),
                http_title=d.get("http_title"),
                http_server=d.get("http_server"),
                # The driver adoption would pick (the same score and threshold as
                # /adopt): no scanned host ever had one, so the page showed every host
                # as new, and a host was "manageable" when it had any likely type.
                driver_match=match,
                is_manageable=match is not None,
            )
        )

    errors = list(prog.get("errors", [])) if prog else []
    total_discovered = snap.get("total_discovered", len(devices))
    if snap.get("results_truncated"):
        # Never let the operator adopt from a silently shortened list.
        errors.append(
            f"Only the first {len(devices)} of {total_discovered} discovered hosts are "
            "available from this worker; re-run the scan against a narrower range."
        )

    return ScanResultsSchema(
        scan_id=scan_id,
        status=prog.get("status", "unknown") if prog else "unknown",
        started_at=prog.get("started_at") if prog else None,
        completed_at=prog.get("completed_at") if prog else None,
        elapsed_seconds=prog.get("elapsed_seconds", 0) if prog else 0,
        total_targets=prog.get("total_hosts", 0) if prog else 0,
        total_discovered=total_discovered,
        total_manageable=sum(1 for d in devices if d.is_manageable),
        devices=devices,
        errors=errors,
    )


@router.get("/scans/latest/results", response_model=ScanResultsSchema)
async def get_latest_scan_results(
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
) -> Any:
    """Get results from the most recent scan."""
    # Both pools, not just this worker's: "latest" used to mean "latest among
    # the scans that happen to live in whichever worker answered", so refreshing
    # the page alternated between two different answers.
    snaps = await _visible_scans(current_user, limit=_MAX_ACTIVE_SCANS)

    latest: dict[str, Any] | None = None
    latest_time: str | None = None
    for snap in snaps:
        prog = snap.get("progress") or {}
        started = prog.get("started_at")
        if started and (latest_time is None or started > latest_time):
            latest_time = started
            latest = snap

    if latest is None:
        raise HTTPException(status_code=404, detail="No scans found")

    return _results_response(latest)


async def _visible_scans(current_user: Any, *, limit: int) -> list[dict[str, Any]]:
    """Every scan the caller may see, from this worker AND the mirror.

    Local wins on a tie: it is at least as fresh as the mirror and is never
    truncated.
    """
    by_id: dict[str, dict[str, Any]] = {}
    for snap in await _list_mirrored_scans(limit):
        if _scan_visible_to(snap, current_user):
            by_id[snap["scan_id"]] = snap
    for scan_id, entry in _active_scans.items():
        if _scan_visible_to(entry, current_user):
            by_id[scan_id] = _snapshot(scan_id, entry, cap=None)
    return list(by_id.values())


@router.post("/scan/{scan_id}/cancel", response_model=MessageResponse)
async def cancel_scan(
    scan_id: str,
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
) -> Any:
    """Cancel an active scan."""
    entry = _active_scans.get(scan_id)
    if entry is not None:
        if not _scan_visible_to(entry, current_user):
            raise HTTPException(status_code=404, detail="Scan not found")

        scanner: NetworkScanner = entry["scanner"]
        scanner.cancel()

        task = entry.get("task")
        if task and not task.done():
            task.cancel()

        # Also raise the flag, so the owning worker stops even if THIS worker
        # only holds a stale entry for the same id.
        await _request_remote_cancel(scan_id)
        return MessageResponse(message=f"Scan {scan_id} cancelled")

    # The scan is running in the other worker: its scanner object is out of
    # reach from here, so raise the flag its _watch_for_remote_cancel poll
    # reads. Before this, a cancel that landed on the wrong worker 404'd and
    # the scan ran on regardless.
    snap = await _load_mirrored_scan(scan_id)
    if snap is None or not _scan_visible_to(snap, current_user):
        raise HTTPException(status_code=404, detail="Scan not found")

    await _request_remote_cancel(scan_id)
    return MessageResponse(message=f"Scan {scan_id} cancellation requested")


@router.delete("/scan/{scan_id}", response_model=MessageResponse)
async def delete_scan(
    scan_id: str,
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
) -> Any:
    """Delete scan results."""
    # Tenant isolation: only the owning org may delete a scan. Mirrors the
    # visibility check in get_scan_results / cancel_scan — without it a caller
    # could pop another org's scan out of the shared in-memory pool (IDOR).
    entry = _active_scans.get(scan_id)
    if entry is None:
        snap = await _load_mirrored_scan(scan_id)
        if snap is None or not _scan_visible_to(snap, current_user):
            raise HTTPException(status_code=404, detail="Scan not found")
        # Owned by the other worker: drop the mirror, or the scan reappears in
        # history the moment it next publishes progress. Order matters --
        # _forget_mirrored_scan clears the cancel key too, so raising the flag
        # FIRST would delete the very thing that stops the running scan.
        await _forget_mirrored_scan(scan_id)
        await _request_remote_cancel(scan_id)
        return MessageResponse(message=f"Scan {scan_id} deleted")

    if not _scan_visible_to(entry, current_user):
        raise HTTPException(status_code=404, detail="Scan not found")

    # Tombstone BEFORE task.cancel(): the cancelled task's `finally` publishes a
    # forced terminal snapshot, and it gets to run as soon as this coroutine
    # awaits anything -- so _forget_mirrored_scan below is already too late to
    # be the only guard.
    _remember_deleted(scan_id)
    _active_scans.pop(scan_id, None)
    task = entry.get("task")
    if task and not task.done():
        task.cancel()
    await _forget_mirrored_scan(scan_id)

    return MessageResponse(message=f"Scan {scan_id} deleted")


# ===========================================
# Fingerprint Endpoints
# ===========================================


@router.post("/fingerprint", response_model=FingerprintResultSchema)
async def fingerprint_device(
    request: FingerprintRequestSchema,
    current_user: Annotated[CurrentUser, Depends(require_unsaved_probe("discovery:run"))],
) -> Any:
    """
    Fingerprint a specific device by IP.
    Attempts vendor-specific API probes to identify the device.
    """
    assert_can_probe_unsaved(current_user)
    ip = request.ip_address
    ports = request.ports
    result = FingerprintResultSchema(ip_address=ip, probes_tried=[], probes_succeeded=[])

    from app.core.discovery_http import MAX_REQUESTS, DiscoveryProbe
    from app.services.scanner import UNIFI_NAME

    result.raw_data = {"identity_verified": False, "credentials_used": False}
    probe = DiscoveryProbe(ip)
    try:
        await probe.prepare()
    except (ValueError, TimeoutError):
        raise HTTPException(
            status_code=400, detail="Invalid or unresolvable discovery target"
        ) from None
    # Only validated literals enter URL construction; bracket IPv6 authority.
    ip = f"[{probe.pinned}]" if ":" in probe.pinned else probe.pinned
    client = probe
    for port in ports:
        for scheme in ["https", "http"]:
            url = f"{scheme}://{ip}:{port}"
            try:
                resp = await client.get(f"{url}/", follow_redirects=False)
                body = resp.text.lower()
                server = (resp.headers.get("server") or "").lower()

                # Omada controller probe
                if "omada" in body or "tplink" in body:
                    result.probes_tried.append("omada")
                    try:
                        info_resp = await client.get(f"{url}/api/v2/info")
                        if info_resp.status_code == 200:
                            data = info_resp.json()
                            result.vendor = "tp-link"
                            result.device_type = "omada_controller"
                            result.model = data.get("result", {}).get("controllerName")
                            result.firmware_version = data.get("result", {}).get("controllerVer")
                            result.probes_succeeded.append("omada")
                            result.confidence = 0.95
                    except Exception:
                        pass

                # Hikvision ISAPI probe
                if "hikvision" in body or "hikvision" in server or "davinci" in server:
                    result.probes_tried.append("isapi")
                    try:
                        import re

                        info_resp = await client.get(f"{url}/ISAPI/System/deviceInfo", timeout=3.0)
                        if info_resp.status_code in (200, 401):
                            result.vendor = "hikvision"
                            result.device_type = "camera" if 554 in ports else "nvr"
                            if info_resp.status_code == 200:
                                text = info_resp.text
                                model_m = re.search(r"<model>(.*?)</model>", text, re.I)
                                fw_m = re.search(
                                    r"<firmwareVersion>(.*?)</firmwareVersion>", text, re.I
                                )
                                sn_m = re.search(r"<serialNumber>(.*?)</serialNumber>", text, re.I)
                                if model_m:
                                    result.model = model_m.group(1)
                                if fw_m:
                                    result.firmware_version = fw_m.group(1)
                                if sn_m:
                                    result.serial_number = sn_m.group(1)
                                result.probes_succeeded.append("isapi")
                                result.confidence = 0.95
                            else:
                                result.confidence = 0.7
                    except Exception:
                        pass

                # MikroTik RouterOS probe
                if "mikrotik" in body or "routeros" in body or "webfig" in body:
                    result.probes_tried.append("mikrotik")
                    result.vendor = "mikrotik"
                    result.device_type = "router"
                    result.confidence = 0.8
                    result.probes_succeeded.append("mikrotik")

                # pfSense probe
                if "pfsense" in body:
                    result.probes_tried.append("pfsense")
                    result.vendor = "netgate"
                    result.device_type = "firewall"
                    result.confidence = 0.85
                    result.probes_succeeded.append("pfsense")

                # OPNsense probe
                if "opnsense" in body:
                    result.probes_tried.append("opnsense")
                    result.vendor = "deciso"
                    result.device_type = "firewall"
                    result.confidence = 0.85
                    result.probes_succeeded.append("opnsense")

                # Grandstream probe
                if "grandstream" in body:
                    result.probes_tried.append("grandstream")
                    result.vendor = "grandstream"
                    # the driver list's type: "voip" matched no driver
                    result.device_type = "voip_phone"
                    result.confidence = 0.8
                    result.probes_succeeded.append("grandstream")

                # UniFi probe
                if UNIFI_NAME.search(body) or "ubiquiti" in body:
                    result.probes_tried.append("unifi")
                    result.vendor = "ubiquiti"
                    result.device_type = "unifi_controller"
                    result.confidence = 0.85
                    result.probes_succeeded.append("unifi")

                # A page that names nobody: the vendor's own API (identify_by_api).
                if result.confidence == 0:
                    import re

                    from app.services.scanner import identify_by_api

                    title = re.search(r"<title>(.*?)</title>", body, re.DOTALL)
                    found = await identify_by_api(
                        client.get, url, ports=set(ports), title=title.group(1) if title else ""
                    )
                    if found:
                        result.probes_tried.append("vendor_api")
                        result.vendor, result.device_type = found
                        result.confidence = 0.85
                        result.probes_succeeded.append("vendor_api")

                if result.confidence > 0:
                    break

            except Exception:
                continue

        if result.confidence >= 0.9:
            break

    result.raw_data.update(
        probe_requests=probe.requests,
        incomplete=probe.limited,
        request_limit=MAX_REQUESTS,
    )
    return result


# ===========================================
# Driver Endpoints
# ===========================================

# One driver per shipped adapter, plus ``generic``. The ids are stored on adopted
# devices (``devices.driver_id``) and scored by ``_score_drivers``, so they stay
# fixed; the version and the read/write maturity come from the adapter's manifest
# and ``app/adapters/maturity.py`` when the list is served (``_driver_view``).
# tests/api/test_discovery_drivers.py fails when an adapter has no driver.
DRIVER_REGISTRY: list[dict[str, Any]] = [
    {
        "id": "omada_controller",
        "name": "TP-Link Omada Controller",
        "vendor": "tp-link",
        "adapter_type": "omada",
        "device_types": ["omada_controller", "access_point", "switch", "gateway"],
        "description": "TP-Link Omada SDN Controller adapter. Discovers and manages APs, switches, and gateways.",
        "capabilities": ["discovery", "monitoring", "firmware", "configuration", "clients"],
        "supported_models": ["OC200", "OC300", "Software Controller"],
    },
    {
        "id": "hikvision_isapi",
        "name": "Hikvision ISAPI",
        "vendor": "hikvision",
        "adapter_type": "hikvision",
        "device_types": ["camera", "nvr", "dvr"],
        "description": "Hikvision camera/NVR adapter via ISAPI protocol.",
        "capabilities": ["discovery", "monitoring", "firmware", "streams"],
        "supported_models": ["DS-2CD series", "DS-7600 series", "DS-9600 series"],
    },
    {
        "id": "opnsense_api",
        "name": "OPNsense Firewall",
        "vendor": "deciso",
        "adapter_type": "opnsense",
        "device_types": ["firewall", "router", "gateway"],
        "description": "OPNsense firewall adapter via REST API.",
        "capabilities": ["discovery", "monitoring", "firewall_rules", "vpn", "dhcp"],
        "supported_models": ["OPNsense 23.x", "OPNsense 24.x"],
    },
    {
        "id": "pfsense_api",
        "name": "pfSense Firewall",
        "vendor": "netgate",
        "adapter_type": "pfsense",
        "device_types": ["firewall", "router", "gateway"],
        "description": "pfSense firewall adapter via REST API.",
        "capabilities": ["discovery", "monitoring", "firewall_rules", "vpn", "dhcp"],
        "supported_models": ["pfSense CE", "pfSense Plus"],
    },
    {
        "id": "mikrotik_routeros",
        "name": "MikroTik RouterOS",
        "vendor": "mikrotik",
        "adapter_type": "mikrotik",
        "device_types": ["router", "switch", "access_point"],
        "description": "MikroTik RouterOS adapter via REST API.",
        "capabilities": ["discovery", "monitoring", "configuration", "firmware"],
        "supported_models": ["RB series", "CCR series", "CRS series", "hAP series"],
    },
    {
        "id": "unifi_network",
        "name": "Ubiquiti UniFi Network",
        "vendor": "ubiquiti",
        "adapter_type": "unifi",
        "device_types": ["unifi_controller", "access_point", "switch", "gateway"],
        "description": "UniFi Network application adapter. Discovers APs, switches, gateways and clients.",
        "capabilities": ["discovery", "monitoring", "clients", "configuration"],
        "supported_models": ["UniFi Network Application", "UniFi OS consoles"],
    },
    {
        "id": "unifi_protect",
        "name": "UniFi Protect",
        "vendor": "ubiquiti",
        "adapter_type": "unifi_protect",
        "device_types": ["camera", "nvr"],
        "description": "UniFi Protect adapter. Cameras and their streams through the Protect console.",
        "capabilities": ["discovery", "monitoring", "streams"],
        "supported_models": ["UniFi Protect"],
    },
    {
        "id": "openwrt_ubus",
        "name": "OpenWrt Router",
        "vendor": "openwrt",
        "adapter_type": "openwrt",
        "device_types": ["router", "access_point", "gateway"],
        "description": "OpenWrt adapter over rpcd/ubus: interfaces, firewall, DHCP, WireGuard.",
        "capabilities": [
            "discovery",
            "monitoring",
            "configuration",
            "firewall_rules",
            "dhcp",
            "vpn",
        ],
        "supported_models": ["OpenWrt with rpcd"],
    },
    {
        "id": "freepbx",
        "name": "FreePBX / Asterisk",
        "vendor": "sangoma",
        "adapter_type": "freepbx",
        "device_types": ["pbx"],
        "description": "FreePBX adapter: extensions, trunks and calls.",
        "capabilities": ["discovery", "monitoring", "configuration"],
        "supported_models": ["FreePBX", "Asterisk"],
    },
    {
        "id": "grandstream_gxp",
        "name": "Grandstream IP Phones",
        "vendor": "grandstream",
        "adapter_type": "grandstream",
        "device_types": ["voip_phone"],
        "description": "Grandstream IP phone adapter over the phone's web API.",
        "capabilities": ["discovery", "monitoring", "configuration"],
        "supported_models": ["GXP series"],
    },
    {
        "id": "proxmox_ve",
        "name": "Proxmox VE",
        "vendor": "proxmox",
        "adapter_type": "proxmox",
        "device_types": ["hypervisor", "server"],
        "description": "Proxmox VE adapter: nodes, virtual machines and containers.",
        "capabilities": ["discovery", "monitoring"],
        "supported_models": ["Proxmox VE"],
    },
    {
        "id": "onvif_camera",
        "name": "ONVIF Camera",
        "vendor": "onvif",
        "adapter_type": "onvif",
        "device_types": ["camera", "nvr"],
        "description": "Generic ONVIF adapter for cameras without a vendor adapter.",
        "capabilities": ["discovery", "monitoring", "streams"],
        "supported_models": ["ONVIF Profile S devices"],
    },
    {
        "id": "truenas",
        "name": "TrueNAS Storage",
        "vendor": "ixsystems",
        "adapter_type": "truenas",
        "device_types": ["storage", "server"],
        "description": "TrueNAS adapter: pools, datasets, shares and replication.",
        "capabilities": ["discovery", "monitoring", "configuration"],
        "supported_models": ["TrueNAS"],
    },
    {
        # Catch-all fallback for adopt-with-auto-match when no vendor adapter
        # fits — IoT sensors, generic desktops, phones without a SIP API.
        # The device is tracked in inventory but has no management plane.
        "id": "generic",
        "name": "Generic Tracked Device",
        "vendor": "generic",
        "adapter_type": "generic",
        "device_types": ["other", "iot_device", "voip_phone", "switch", "router", "camera"],
        "description": "Inventory-only tracking. No management plane.",
        "capabilities": ["inventory"],
        "supported_models": ["*"],
    },
]


def _offered(entry: dict[str, Any]) -> bool:
    """Whether a driver is offered: its adapter is not hidden (``HIDDEN_ADAPTERS``)."""
    from app.adapters.maturity import HIDDEN_ADAPTERS

    return entry.get("adapter_type") not in HIDDEN_ADAPTERS


# The kind of device each known type is. A host's type rules a driver out only when the
# driver manages no device of that kind. Network gear and video are broad kinds: the
# registry lists the types a driver is known for, not every type its devices report (a
# UniFi gateway reports "router", a MikroTik or OpenWrt box "firewall"). Every other known
# type is its own kind (a PBX is not a phone, a hypervisor not a storage box). A type with
# no kind here (other, unknown, iot, an intercom) rules nothing out; the score decides.
_DEVICE_KIND: dict[str, str] = {
    "switch": "network",
    "router": "network",
    "access_point": "network",
    "gateway": "network",
    "firewall": "network",
    "omada_controller": "network",
    "unifi_controller": "network",
    "camera": "video",
    "nvr": "video",
    "dvr": "video",
    "voip_phone": "voip_phone",
    "pbx": "pbx",
    "hypervisor": "hypervisor",
    "server": "server",
    "storage": "storage",
}


def _driver_fits(entry: dict[str, Any], device_type: str | None) -> bool:
    """Whether a driver can manage a host of this type (see ``_DEVICE_KIND``)."""
    kind = _DEVICE_KIND.get(device_type or "")
    if kind is None:
        return True
    return any(_DEVICE_KIND.get(t) == kind for t in entry["device_types"])


def _type_to_match(requested: str | None, host: Any) -> str | None:
    """The device type an adoption matches drivers on: the request's, unless it says
    nothing (empty, ``other`` or ``unknown``); then what discovery stored for the host."""
    if requested and requested not in ("other", "unknown"):
        return requested
    stored = getattr(host, "device_type", None) if host is not None else None
    return stored or requested


def _driver_view(entry: dict[str, Any]) -> dict[str, Any]:
    """A registry entry with what its adapter declares: the manifest's version
    and the project's maturity record for reads and writes (never self-claimed)."""
    view = dict(entry)
    adapter_type = entry["adapter_type"]
    if adapter_type == "generic":
        return view
    try:
        view["version"] = get_adapter_registry().get_manifest(adapter_type).version
    except AdapterNotFoundError:
        view["version"] = None
    info = get_maturity(adapter_type)
    view["read_maturity"] = str(info.maturity)
    view["write_maturity"] = str(info.write_maturity)
    return view


@router.get("/drivers", response_model=list[DriverSchema])
async def list_drivers(
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
) -> Any:
    """List all available device drivers (a hidden adapter's are not offered)."""
    return [DriverSchema(**_driver_view(d)) for d in DRIVER_REGISTRY if _offered(d)]


@router.get("/drivers/{driver_id}", response_model=DriverDetailsSchema)
async def get_driver_details(
    driver_id: str,
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
) -> Any:
    """Get details for a specific driver."""
    for d in DRIVER_REGISTRY:
        if d["id"] == driver_id and _offered(d):
            return DriverDetailsSchema(**_driver_view(d))
    raise HTTPException(status_code=404, detail="Driver not found")


# ===========================================
# Controller Discovery Endpoints
# ===========================================


@router.post("/controllers/{controller_id}", response_model=dict[str, Any])
async def discover_controller(
    controller_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    background_tasks: BackgroundTasks,
    sync: bool = False,
) -> Any:
    """
    Trigger device discovery for a specific controller.

    - **sync**: If True, run synchronously and return results. If False, run in background.
    """
    query = select(Controller).where(
        Controller.id == controller_id, Controller.deleted_at.is_(None)
    )

    if not is_unscoped_superuser(current_user):
        query = query.join(Site).where(Site.organization_id == current_user.organization_id)

    result = await session.execute(query)
    controller = result.scalar_one_or_none()

    if not controller:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Controller not found")

    # Per-user site grant: a site-limited caller must hold the controller's site.
    assert_can_access_site(current_user, controller.site_id, detail="Controller not found")

    # "started" was the answer to these too, then nothing ran and no event came (E1513).
    refused = None
    if controller.is_pbx_pair:
        refused = f"{controller.name!r} is a PBX: it is managed under VoIP."
    elif controller.stands_for_phones:
        refused = NOTHING_CONTACTED
    elif not controller.is_active:
        refused = "This controller is disabled, so it was not synced. Enable it first."
    elif controller.status == ControllerStatus.SYNCING:
        refused = "A sync of this controller is already running."
    if refused:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=refused)

    discovery_service = DiscoveryService(session)

    if sync:
        await session.commit()  # no transaction stays open while the controller answers
        try:
            stats = await discovery_service.discover_controller(controller_id)
            return {"status": "completed", "controller_id": str(controller_id), "stats": stats}
        except DiscoveryError as e:
            logger.error("Discovery failed for controller %s: %s", controller_id, e, exc_info=True)
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Discovery operation failed"
            )
    else:
        # NOTE: do NOT pass the request-scoped `session` — it is closed by the
        # time the background task runs. _run_discovery_task opens its own.
        background_tasks.add_task(
            _run_discovery_task,
            controller_id,
        )
        return {
            "status": "started",
            "controller_id": str(controller_id),
            "message": "Discovery started in background",
        }


@router.post("/sites/{site_id}", response_model=dict[str, Any])
async def discover_site(
    site_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    background_tasks: BackgroundTasks,
) -> Any:
    """Trigger device discovery for all controllers in a site."""
    query = select(Site).where(Site.id == site_id, Site.deleted_at.is_(None))

    if not is_unscoped_superuser(current_user):
        query = query.where(Site.organization_id == current_user.organization_id)

    result = await session.execute(query)
    site = result.scalar_one_or_none()

    if not site:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Site not found")

    # Per-user site grant: a site-limited caller must hold this site.
    assert_can_access_site(current_user, site.id, detail="Site not found")

    # NOTE: do NOT pass the request-scoped `session` — it is closed by the
    # time the background task runs. _run_site_discovery_task opens its own.
    background_tasks.add_task(
        _run_site_discovery_task,
        site_id,
    )

    return {
        "status": "started",
        "site_id": str(site_id),
        "message": "Discovery started for all controllers in site",
    }


@router.post("/all", response_model=dict[str, Any])
async def discover_all(
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    background_tasks: BackgroundTasks,
) -> Any:
    """Trigger device discovery for all controllers.

    SECURITY: the underlying service used to select EVERY controller
    in the database with no org/site scope, so a non-superuser (or a
    site-limited caller) could open adapter connections against every other
    tenant's controllers and against sibling sites they were never granted.
    Scope the run to the caller's org and — for a site-limited caller — to
    their granted site set. super_admin (no org) runs unscoped as before.
    """
    # only an UNSCOPED super_admin runs the all-tenant maintenance path
    # (org_scope None). A scoped super_admin key (organization_id None) must NOT
    # fall through to it — org_scope_or_platform returns None only for an unscoped
    # super_admin and fails closed (403) for a scoped/no-org caller.
    org_scope = org_scope_or_platform(current_user)
    # Per-user site grant: a site-limited caller only discovers granted sites.
    # site_ids=None means "no per-user restriction" (org_admin / super_admin).
    site_scope = (
        list(current_user.accessible_site_ids or [])
        if getattr(current_user, "is_site_limited", False)
        else None
    )

    # NOTE: do NOT pass the request-scoped `session` — it is closed by the
    # time the background task runs. _run_all_discovery_task opens its own.
    background_tasks.add_task(
        _run_all_discovery_task,
        None,
        org_scope,
        site_scope,
    )

    return {"status": "started", "message": "Discovery started for all controllers"}


# ===========================================
# Device Adoption & Onboarding Endpoints
# ===========================================

from datetime import UTC

from app.models import (
    AgentTask,
    AgentTaskStatus,
    AgentTaskType,
    Credential,
    Device,
    DeviceStatus,
    RemoteAgent,
)
from app.models.devices import DiscoveredHost as HostRow
from app.models.devices import normalize_device_type
from app.services.discovered_hosts import (
    device_has_mac,
    hold_device,
    hosts_to_adopt,
    in_one_transaction,
    is_address,
    is_mac,
    lock_hosts,
    make_host_the_device,
    mark_adopted,
    no_host_s_fault,
    stored_mac,
    was_rolled_back,
)


class AdoptDeviceRequest(BaseModel):
    """Request to adopt a discovered device.

    Field caps mirror the DB columns (devices.devices.name VARCHAR(255),
    .ip_address VARCHAR(45), .device_type VARCHAR(50), .driver_id is
    looked up against DRIVER_REGISTRY so a stray 5000-char value is
    pure waste). ``tags`` was unbounded list and bypassed any sane
    storage limit on discovery_data JSONB.
    """

    ip_address: str = Field(..., min_length=1, max_length=45)
    name: str = Field(..., min_length=1, max_length=255)
    site_id: UUID
    # `driver_id` is now optional. When omitted, the server runs the
    # match-driver scorer against the matching DiscoveredHost row (if
    # any) and either picks the best match or falls back to "generic".
    # This is what makes auto-adopt from the agent ergonomic.
    driver_id: str | None = Field(None, max_length=64)
    credential_id: UUID | None = None
    device_type: str = Field(default="other", max_length=50)
    mac_address: str | None = Field(None, max_length=17)
    controller_id: UUID | None = None
    tags: list[str] = Field(default_factory=list, max_length=32)
    auto_provision: bool = False
    same_device: bool = Field(
        default=False,
        description="The user confirms that this host is the device that has this IP address "
        "already. No device is created: that one gets the host's MAC address and keeps "
        "everything else. Needs mac_address. Only for one host at a time, and not for a "
        "device that has another MAC address or gets it from a controller or a module.",
    )
    device_id: UUID | None = Field(
        None,
        description="The user confirms, as with same_device, that this host is this device of "
        "the site, which may have another IP address: it gets the host's. If the device has "
        "the host's MAC address already, also while another device still has that IP address: "
        "the message names it then.",
    )

    @field_validator("tags")
    @classmethod
    def _cap_tags(cls, v: list[str]) -> list[str]:
        for t in v:
            if not isinstance(t, str) or len(t) > 64:
                raise ValueError("each tag must be a string <= 64 chars")
        return v


class AdoptDeviceResponse(BaseModel):
    """Response after adopting a device."""

    device_id: UUID
    name: str
    status: str
    driver_id: str
    message: str


class BulkAdoptRequest(BaseModel):
    """Bulk adopt multiple devices.

    Capped at 100 entries — a 5000-device payload was accepted and
    persisted in one transaction (5000 devices created in the lab
    during the audit; cleaned up immediately). 100 covers realistic
    onboarding batches; larger imports should be split.
    """

    devices: list[AdoptDeviceRequest] = Field(..., min_length=1, max_length=100)


class BulkAdoptResponse(BaseModel):
    """Bulk adoption results."""

    total: int
    succeeded: int
    failed: int
    results: list[dict[str, Any]]


class TestCredentialRequest(BaseModel):
    """Test credentials against a target.

    Caps mirror the credentials endpoint baseline (username <= 512,
    password <= 16384 to cover PEM-key-shaped secrets used by some
    vendors). Without caps a 100 KB password slipped past pydantic
    and reached the httpx auth header.
    """

    ip_address: str = Field(..., min_length=1, max_length=64)
    driver_id: str | None = Field(None, max_length=64)
    credential_id: UUID | None = None
    username: str | None = Field(None, max_length=512)
    password: str | None = Field(None, max_length=16384)
    port: int | None = Field(None, ge=1, le=65535)
    verify_ssl: bool = True


class TestCredentialResponse(BaseModel):
    """Result of credential test."""

    success: bool
    message: str
    device_info: dict[str, Any] | None = None
    capabilities: list[str] = []


class MatchDriverRequest(BaseModel):
    """Request to match drivers for a device.

    fingerprint_data is a free-form JSONB that used to be unbounded —
    a 100 KB payload was happily accepted and walked through the
    driver-scoring loop. Cap entries + per-string value length to
    keep the per-request memory bounded.
    """

    ip_address: str = Field(..., min_length=1, max_length=64)
    mac_address: str | None = Field(None, max_length=17)
    open_ports: list[int] = Field(default_factory=list, max_length=128)
    vendor: str | None = Field(None, max_length=128)
    device_type: str | None = Field(None, max_length=64)
    fingerprint_data: dict[str, Any] = Field(default_factory=dict)

    @field_validator("open_ports")
    @classmethod
    def _validate_ports(cls, v: list[int]) -> list[int]:
        for p in v:
            if not (1 <= p <= 65535):
                raise ValueError(f"invalid TCP port {p}: must be 1-65535")
        return v

    @field_validator("fingerprint_data")
    @classmethod
    def _cap_fp(cls, v: dict[str, Any]) -> dict[str, Any]:
        if len(v) > 64:
            raise ValueError("fingerprint_data must contain at most 64 keys")
        for key, val in v.items():
            if not isinstance(key, str) or len(key) > 128:
                raise ValueError("fingerprint_data keys must be strings <= 128 chars")
            if isinstance(val, str) and len(val) > 4096:
                raise ValueError(f"fingerprint_data['{key}'] exceeds 4096 chars")
        return v


class MatchDriverResponse(BaseModel):
    """Driver matching result."""

    matches: list[dict[str, Any]]
    recommended_driver: dict[str, Any] | None = None
    is_manageable: bool = False
    suggestions: list[str] = []


class AgentScanRequest(BaseModel):
    """Request agent-based L2/L3 deep scan."""

    agent_id: UUID
    targets: list[str] = Field(..., min_length=1, max_length=256)
    scan_type: str = "full"

    @field_validator("scan_type")
    @classmethod
    def _validate_scan_type(cls, v: str) -> str:
        # "deep" is the Discovery page's word up to 27.01.0-beta.2; no agent has it.
        if v == "deep":
            return "full"
        allowed = {"quick", "camera", "voip", "iot", "port", "windows", "full"}
        if v not in allowed:
            raise ValueError(f"scan_type must be one of {sorted(allowed)}")
        return v

    @field_validator("targets")
    @classmethod
    def _validate_agent_targets(cls, values: list[str]) -> list[str]:
        """Cap CIDR sizes to protect agents from OOM."""
        from app.schemas.discovery import _validate_agent_scan_target

        return [_validate_agent_scan_target(v) for v in values]


class AgentScanResponse(BaseModel):
    """Response for agent scan request."""

    task_id: UUID
    agent_id: UUID
    status: str
    message: str


def _can_access_referenced_site(current_user, site_id) -> bool:
    """Per-user site-grant check for a referenced row's ``site_id``.

    Returns True (no-op) for a NULL site_id (org-level resource) and for any
    caller object that does not expose ``can_access_site`` (e.g. a minimal
    system/test principal) — the org-scope check upstream still applies.
    Mirrors ``assert_can_access_site`` semantics but returns a bool so the
    boolean reference-helpers below can short-circuit cleanly.
    """
    if site_id is None:
        return True
    check = getattr(current_user, "can_access_site", None)
    if check is None:
        return True
    return bool(check(site_id))


async def _credential_in_org(session, credential_id, current_user) -> bool:
    """True if the credential exists and belongs to the caller's org.

    SECURITY: also enforces the per-user site grant on the
    credential's ``site_id``. A site-limited caller granted Site A could
    otherwise attach a SITE-SCOPED credential belonging to sibling Site B
    (same org) to a device they adopt. A NULL site_id (org-level credential)
    is intentionally allowed — the grant check is a no-op for it.
    """
    if credential_id is None:
        return True
    q = select(Credential.id, Credential.site_id).where(
        Credential.id == credential_id,
        Credential.deleted_at.is_(None),
    )
    if not is_unscoped_superuser(current_user):
        if current_user.organization_id is None:
            return False
        q = q.where(Credential.organization_id == current_user.organization_id)
    row = (await session.execute(q)).first()
    if row is None:
        return False
    # Per-user site grant: block a site-scoped sibling-site credential.
    return _can_access_referenced_site(current_user, row.site_id)


async def _controller_in_org(session, controller_id, current_user) -> bool:
    """True if the controller exists and belongs to the caller's org
    (resolved via its Site).

    SECURITY: also enforces the per-user site grant on the
    controller's ``site_id`` (NOT NULL on Controller). A site-limited caller
    granted Site A could otherwise attach sibling Site B's controller to a
    device they adopt — a cross-site reference. ``can_access_site`` is a
    no-op for super_admin / org_admin / grant-less callers.
    """
    if controller_id is None:
        return True
    q = (
        select(Controller.id, Controller.site_id)
        .join(Site, Controller.site_id == Site.id)
        .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
    )
    if not is_unscoped_superuser(current_user):
        if current_user.organization_id is None:
            return False
        q = q.where(Site.organization_id == current_user.organization_id)
    row = (await session.execute(q)).first()
    if row is None:
        return False
    # Per-user site grant: block a sibling-site controller reference.
    return _can_access_referenced_site(current_user, row.site_id)


async def _site_in_org(session, site_id, current_user) -> bool:
    """True if the site exists and belongs to the caller's org. Held until the adoption
    is saved, as in ``adopt_device``."""
    q = (
        select(Site.id)
        .where(Site.id == site_id, Site.deleted_at.is_(None))
        .with_for_update(read=True)
    )
    if not is_unscoped_superuser(current_user):
        if current_user.organization_id is None:
            return False
        q = q.where(Site.organization_id == current_user.organization_id)
    return (await session.execute(q)).scalar_one_or_none() is not None


async def _is_a_site_of(session: AsyncSession, site_id: str, current_user: CurrentUser) -> bool:
    """Whether the text names a site that the caller may see."""
    try:
        wanted = UUID(site_id)
    except ValueError:
        return False
    return await _site_in_org(session, wanted, current_user) and _can_access_referenced_site(
        current_user, wanted
    )


def _refuse_no_device(request: AdoptDeviceRequest, host: HostRow | None) -> None:
    """ValueError for what is no device: "nonsense" was adopted as an address, and shown
    online (E1681). A MAC address that an older scan stored with the host is let through."""
    if not request.name.strip():
        raise ValueError("A device needs a name")
    if not is_address(request.ip_address):
        raise ValueError(f'"{request.ip_address}" is not an IP address')
    mac = request.mac_address
    if mac and not is_mac(mac) and (host is None or host.mac_address != stored_mac(mac)):
        raise ValueError(f'"{mac}" is not a MAC address')


_MAC_IS_TAKEN = "Another device already has the MAC address of this host"


async def _mac_is_taken(
    session: AsyncSession, mac_address: str | None, by_other_than: UUID | None = None
) -> bool:
    """Whether another device has this MAC address."""
    if not mac_address:
        return False
    query = select(Device.id).where(device_has_mac(mac_address), Device.deleted_at.is_(None))
    if by_other_than is not None:
        query = query.where(Device.id != by_other_than)
    return await session.scalar(query.limit(1)) is not None


async def _why_mac_is_taken(
    session: AsyncSession,
    request: AdoptDeviceRequest,
    host: HostRow | None,
    at_address: list[Device],
) -> str | None:
    """Why no device can be made of a host, if one that is not at its address has its MAC
    address already."""
    mac = request.mac_address or (host.mac_address if host else None)
    if not mac:
        return None
    having = list(
        await session.scalars(
            select(Device).where(device_has_mac(mac), Device.deleted_at.is_(None)).limit(2)
        )
    )
    if not having:
        return None
    device = having[0]
    if len(having) > 1 or device.site_id != request.site_id:
        return _MAC_IS_TAKEN  # The user may not see that site
    if device in at_address:
        return None
    why = f"{device.name} already has the MAC address of this host"
    if host is None or host.ip_address != request.ip_address or _keeps_its_mac(device, mac):
        return why
    return (
        f"{why}. If it has moved, adopt it with the device_id {device.id}: "
        f"{_what_changes(device, host)}. Leave it as it is when the device has both addresses"
    )


def _what_changes(device: Device, host: HostRow) -> str:
    """What an adoption of the host with the device_id does to the device."""
    before = f"from {device.ip_address} " if device.ip_address else ""
    return f"this changes the IP address of {device.name} {before}to {host.ip_address}"


def _is_of_a_source(device: Device) -> bool:
    """Whether a controller or a module says which addresses the device has."""
    return device.controller_id is not None or device.external_id is not None


def _keeps_its_mac(device: Device, host_mac: str) -> str | None:
    """Why the user cannot give the device the MAC address of a host, if so. There is no way
    to take one back, and a source that names its device's own would write it again."""
    if _is_of_a_source(device):
        return f"{device.name} gets its MAC address from its controller or its module"
    known = device.mac_address
    if known and stored_mac(known) != stored_mac(host_mac):
        return f"{device.name} has the MAC address {known}, so this host is another machine"
    return None


async def _which_device_it_may_be(session: AsyncSession, host: HostRow | None) -> str | None:
    """Why a bulk adoption makes no device of a host that was seen at the address of one the
    user has: whether it is that one only the user knows, and "adopt all" does not ask."""
    if host is None or host.adopted_device_id is None:
        return None
    device = await session.scalar(
        select(Device).where(Device.id == host.adopted_device_id, Device.deleted_at.is_(None))
    )
    if device is None:
        return None
    return (
        f"This host may be {device.name} at a new address. If it is, adopt it with the "
        f"device_id {device.id}: {_what_changes(device, host)}. If it is another machine, a "
        "single adoption makes a device of it, not a bulk one"
    )


async def _whose_address(
    session: AsyncSession, at_address: list[Device], host: HostRow | None, ip_address: str
) -> str:
    """Which devices have the address of the host the user adopts, and what the user can do."""
    mac = host.mac_address if host and host.ip_address == ip_address else None
    keep = [_keeps_its_mac(device, mac) for device in at_address] if mac else []
    if None in keep:
        names = " and ".join(device.name for device in at_address)
        how = "same_device" if len(keep) == 1 else "its device_id"
        text = (
            f": {names}. If this host is that device, adopt it with {how} to give "
            f"the device the MAC address {mac}"
        )
    else:
        text = "".join(f". {why}" for why in keep)
    for device in at_address:
        if _is_of_a_source(device):
            continue
        its_host = HostRow.adopted_device_id == device.id
        if device.mac_address:
            its_host = or_(its_host, HostRow.mac_address == stored_mac(device.mac_address))
        seen = await session.scalar(
            select(HostRow)
            .where(
                HostRow.site_id == device.site_id,
                HostRow.ip_address != ip_address,
                HostRow.is_adopted.is_(False),
                HostRow.deleted_at.is_(None),
                its_host,
            )
            .order_by(HostRow.last_seen.desc())
            .limit(1)
        )
        if seen is not None:
            where = (
                f"{device.name} was seen at {seen.ip_address}. If it has moved there,"
                if device.mac_address
                else f"If {device.name} is the host {seen.mac_address} at {seen.ip_address},"
            )
            text += (
                f". {where} adopt that host with the device_id {device.id} first, then this "
                f"one: {_what_changes(device, seen)}"
            )
        elif mac and None not in keep:
            text += f". Change the IP address of {device.name} first, if it has another one now"
    return text


async def _adopt_as_known_device(
    session: AsyncSession,
    current_user: CurrentUser,
    site: Site,
    request: AdoptDeviceRequest,
    host: HostRow | None,
    at_address: list[Device],
) -> AdoptDeviceResponse:
    """The user says which device this host is: the one they name or, if they name none, the
    one that has its IP address."""
    from sqlalchemy.exc import IntegrityError

    from app.services.audit import AuditAction, AuditService, ResourceType

    def refused(why: str) -> HTTPException:
        return HTTPException(status_code=409, detail=why)

    ip = request.ip_address
    names = " and ".join(known.name for known in at_address)
    if request.device_id is not None:
        device = await session.scalar(
            select(Device).where(
                Device.id == request.device_id,
                Device.site_id == site.id,
                Device.deleted_at.is_(None),
            )
        )
        if device is None:
            raise HTTPException(status_code=404, detail="Device not found")
        # Of two devices that changed places, each has the address the other one has now.
        # The first to be corrected gets it while the second still has it.
        its_own = host is not None and (
            host.adopted_device_id == device.id
            or (device.mac_address and stored_mac(device.mac_address) == host.mac_address)
        )
        if at_address and device not in at_address and not its_own:
            raise refused(f"Device with IP {ip} already exists in this site: {names}")
    elif not at_address:
        raise refused(f"No device in this site has the IP {ip} any more")
    elif len(at_address) > 1:
        raise refused(f"{names} have the IP {ip}. Name the one that this host is with device_id")
    else:
        device = at_address[0]

    if host is None or not host.mac_address or host.ip_address != ip:
        raise refused(f"No host with this MAC address can be adopted at {ip}")
    if not await hold_device(session, device, ip):
        raise HTTPException(status_code=404, detail="Device not found")
    keeps = _keeps_its_mac(device, host.mac_address)
    if keeps:
        raise refused(keeps)
    if await _mac_is_taken(session, host.mac_address, device.id):
        raise refused(_MAC_IS_TAKEN)

    before = {"mac_address": device.mac_address, "ip_address": device.ip_address}
    try:
        await make_host_the_device(session, host, device)
    except IntegrityError:
        await session.rollback()
        raise refused(_MAC_IS_TAKEN) from None
    await AuditService(db=session).log(
        action=AuditAction.UPDATE,
        resource_type=ResourceType.DEVICE,
        resource_id=device.id,
        resource_name=device.name,
        organization_id=site.organization_id,
        site_id=site.id,
        actor_id=current_user.id,
        previous_state=before,
        new_state={"mac_address": device.mac_address, "ip_address": device.ip_address},
        extra_metadata={"action": "device_is_discovered_host", "host_id": str(host.id)},
    )
    still = [known for known in at_address if known is not device]
    theirs_to_correct = [known.name for known in still if not _is_of_a_source(known)]
    of_a_source = [known.name for known in still if _is_of_a_source(known)]
    await session.commit()
    await session.refresh(device)
    message = (
        f"Device '{device.name}' now has the MAC address {device.mac_address} "
        f"and the IP address {device.ip_address}"
    )
    if theirs_to_correct:
        message += (
            f". {' and '.join(theirs_to_correct)} still has that IP address: correct it there too"
        )
    if of_a_source:
        message += (
            f". {' and '.join(of_a_source)} still has that IP address, which comes from its "
            "controller or its module: it changes when that one reports another"
        )
    return AdoptDeviceResponse(
        device_id=device.id,
        name=device.name,
        status=str(device.status),
        driver_id=device.driver_id or "generic",
        message=message,
    )


@router.post("/adopt", response_model=AdoptDeviceResponse)
async def adopt_device(
    request: AdoptDeviceRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:write"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """
    Adopt a discovered device into the inventory.

    Creates a Device record: "adopting" until its controller's next sync reports it, or
    online at once without a controller, since nothing would report it later.
    """
    from datetime import datetime

    from sqlalchemy.exc import IntegrityError

    # Verify site exists, and hold it until the adoption is saved: a site being deleted
    # meanwhile would keep the new device (E488).
    site_query = (
        select(Site)
        .where(Site.id == request.site_id, Site.deleted_at.is_(None))
        .with_for_update(read=True, of=Site)
    )
    if not is_unscoped_superuser(current_user):
        site_query = site_query.where(Site.organization_id == current_user.organization_id)
    site_result = await session.execute(site_query)
    site = site_result.scalar_one_or_none()
    if not site:
        raise HTTPException(status_code=404, detail="Site not found")

    # Per-user site grant: a site-limited caller must hold the target site.
    assert_can_access_site(current_user, site.id, detail="Site not found")

    confirmed = request.same_device or request.device_id is not None
    if confirmed:
        # No device is created, one that exists is changed.
        if not current_user.has_site_permission("device:update", site.id):
            raise HTTPException(
                status_code=403, detail="Insufficient site access for device update"
            )
        if not request.mac_address:
            raise HTTPException(
                status_code=400, detail="same_device and device_id need the host's mac_address"
            )
        # The device's own rows change too, and a scan locks them all by their ids.
        theirs = select(Device.id).where(
            Device.site_id == site.id,
            or_(Device.ip_address == request.ip_address, Device.id == request.device_id),
            Device.deleted_at.is_(None),
        )
        await lock_hosts(
            session,
            HostRow.site_id == site.id,
            or_(
                HostRow.ip_address == request.ip_address,
                HostRow.mac_address == stored_mac(request.mac_address),
                HostRow.adopted_device_id.in_(theirs),
            ),
        )

    # Look up the matching DiscoveredHost (by mac primary, ip fallback).
    # We use it for two things:
    #   - feeding open_ports/vendor into the auto-driver-match
    #   - marking is_adopted=True after the device is created
    dh_q = hosts_to_adopt(request.site_id, request.ip_address, request.mac_address)
    # Row-level lock (FOR UPDATE) so two concurrent adopts of the SAME discovered
    # host serialize: the second waits, then re-reads is_adopted=True and finds no
    # matching row — instead of both reading the row, both creating a Device
    # (different MACs slip past uq_devices_mac_alive), and the second silently
    # overwriting the first's adopted_device_id back-reference.
    discovered_host = (await session.execute(dh_q.limit(1).with_for_update())).scalar_one_or_none()
    try:
        _refuse_no_device(request, discovered_host)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=reply_text(exc)
        ) from exc

    # Resolve driver_id — auto-pick if not provided.
    if not request.driver_id:
        request.driver_id = _auto_pick_driver(
            vendor=discovered_host.vendor if discovered_host else None,
            device_type=_type_to_match(request.device_type, discovered_host),
            open_ports=list(discovered_host.open_ports or []) if discovered_host else [],
            fingerprint_data=_adoption_fingerprint(
                discovered_host.vendor if discovered_host else None,
                discovered_host.hostname if discovered_host else None,
            ),
        )

    # Verify driver exists and is offered: a hidden adapter's driver (UniFi Protect for
    # 27.01) is refused by its id too (project decision 2026-12-19, row 129).
    driver = next(
        (d for d in DRIVER_REGISTRY if d["id"] == request.driver_id and _offered(d)), None
    )
    if not driver:
        raise HTTPException(status_code=400, detail=f"Unknown driver: {request.driver_id}")

    # Verify credential + controller are org-scoped (prevent attaching
    # another tenant's credential/controller to your device).
    if not await _credential_in_org(session, request.credential_id, current_user):
        raise HTTPException(status_code=404, detail="Credential not found")
    if not await _controller_in_org(session, request.controller_id, current_user):
        raise HTTPException(status_code=404, detail="Controller not found")

    # Check for existing devices with same IP in site. Nothing keeps two from having it.
    at_address = list(
        await session.scalars(
            select(Device)
            .where(
                Device.site_id == request.site_id,
                Device.ip_address == request.ip_address,
                Device.deleted_at.is_(None),
            )
            .order_by(Device.created_at, Device.id)
        )
    )
    if confirmed:
        return await _adopt_as_known_device(
            session, current_user, site, request, discovered_host, at_address
        )
    taken = await _why_mac_is_taken(session, request, discovered_host, at_address)
    if at_address:
        detail = f"Device with IP {request.ip_address} already exists in this site"
        detail += (
            f". {taken}"
            if taken
            else await _whose_address(session, at_address, discovered_host, request.ip_address)
        )
        raise HTTPException(status_code=409, detail=detail)
    if taken:
        raise HTTPException(status_code=409, detail=taken)

    # Atomic tier-quota check (SELECT FOR UPDATE on org row, close TOCTOU).
    from app.services.organization import OrganizationService

    org_svc = OrganizationService(session)
    await org_svc._check_quota(site.organization_id, "devices")

    # Without a controller nothing reads the device to end its adoption: it is online by
    # the adoption itself, as in a bulk adoption. It stayed "adopting" until an agent saw
    # it (E550). Not for good: the stale sweep makes it unknown when nothing sees it.
    is_standalone = request.controller_id is None
    now = datetime.now(UTC)

    # Create device
    device = Device(
        name=request.name,
        ip_address=request.ip_address,
        mac_address=stored_mac(request.mac_address) if request.mac_address else None,
        device_type=normalize_device_type(request.device_type),
        site_id=request.site_id,
        controller_id=request.controller_id,
        driver_id=request.driver_id,
        credential_id=request.credential_id,
        status=DeviceStatus.ONLINE if is_standalone else DeviceStatus.ADOPTING,
        last_seen=now if is_standalone else None,
        is_adopted=True,
        adopted_at=now,
        adopted_by=current_user.id,
        manufacturer=driver.get("vendor"),
        discovery_method="manual_adopt",
        discovery_data={"tags": request.tags},
    )
    session.add(device)
    # The existence check above (site_id + ip_address) is read-then-write and
    # races with a concurrent adopt of the same device. The DB backstop is the
    # partial-unique ``uq_devices_mac_alive`` index (one ALIVE device per real
    # MAC), so a same-MAC race that slips past the SELECT collides at flush. Map
    # that to a clean 409 instead of leaking an opaque 500 / IntegrityError.
    try:
        await session.flush()  # get device.id without final commit yet
    except IntegrityError:
        await session.rollback()
        raise HTTPException(
            status_code=409,
            detail=f"Device with IP {request.ip_address} already exists in this site",
        )

    # Close the loop: mark the discovered_host as adopted so it disappears
    # from the queue. Without this the list_discovered_hosts endpoint
    # (which defaults show_adopted=False) keeps returning the same row
    # forever.
    await mark_adopted(session, discovered_host, device)

    await session.commit()
    await session.refresh(device)

    # Emit event
    # NOTE: EventBus.publish() takes a single Event dataclass — passing
    # (event_type, payload_dict) silently TypeError'd inside the
    # try/except and adopters never saw a real-time WebSocket update.
    try:
        from app.core.events import Event, EventCategory, get_event_bus

        await get_event_bus().publish(
            Event(
                event_type="device.adopted",
                category=EventCategory.DEVICE,
                payload={
                    "device_id": str(device.id),
                    "name": device.name,
                    "ip_address": device.ip_address,
                    "driver_id": request.driver_id,
                },
                organization_id=(
                    str(current_user.organization_id) if current_user.organization_id else None
                ),
            )
        )
    except Exception:
        logger.exception("Failed to publish device.adopted event")

    return AdoptDeviceResponse(
        device_id=device.id,
        name=device.name,
        status=str(device.status),
        driver_id=request.driver_id,
        message=f"Device '{device.name}' adopted successfully",
    )


@router.post("/adopt/bulk", response_model=BulkAdoptResponse)
async def bulk_adopt_devices(
    request: BulkAdoptRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:write"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Adopt multiple devices at once."""
    # Not after a lost connection: were the first ones stored, it would say that their own
    # devices were there already.
    return await in_one_transaction(
        session, lambda: _adopt_hosts(request, current_user, session), again=was_rolled_back
    )


async def _adopt_hosts(
    request: BulkAdoptRequest, current_user: CurrentUser, session: AsyncSession
) -> BulkAdoptResponse:
    """What :func:`bulk_adopt_devices` does, without the commit."""
    from datetime import datetime

    from sqlalchemy import inspect
    from sqlalchemy.exc import DBAPIError, IntegrityError

    if inspect(current_user.user).expired:
        await session.refresh(current_user.user)  # The first try was rolled back

    # The sites first, held in the order of their ids, then the hosts, all of them and by
    # their ids, as every scan takes them. Locked one after the other in the order of the
    # request, two requests, or one and a scan, waited for each other.
    sites = [
        site_id
        for site_id in sorted({item.site_id for item in request.devices})
        if await _site_in_org(session, site_id, current_user)
        and _can_access_referenced_site(current_user, site_id)
    ]
    macs = [stored_mac(item.mac_address) for item in request.devices if item.mac_address]
    await lock_hosts(
        session,
        HostRow.site_id.in_(sites),
        or_(
            HostRow.ip_address.in_([item.ip_address for item in request.devices]),
            HostRow.mac_address.in_(macs),
        ),
    )

    # Atomic tier-quota check for the full batch. Counts existing devices
    # in the caller's org and adds ``len(request.devices)`` — if the caller
    # is super_admin without an org we skip (no org to rate-limit against).
    if current_user.organization_id is not None:
        from app.services.organization import OrganizationService

        org_svc = OrganizationService(session)
        await org_svc._check_quota(
            current_user.organization_id,
            "devices",
            increment=len(request.devices),
        )

    results = []
    succeeded = 0
    failed = 0

    for device_req in request.devices:
        try:
            # Per-item tenant checks — the batch endpoint must validate
            # EVERY referenced ID, not just rely on a blanket org filter.
            # Without this, a caller could adopt into another tenant's
            # site or attach a foreign credential/controller by ID.
            if not await _site_in_org(session, device_req.site_id, current_user):
                raise ValueError("Site not found")
            if device_req.same_device or device_req.device_id is not None:
                raise ValueError("same_device and device_id are for one host at a time")
            # Per-user site grant: a site-limited caller must hold each target site.
            assert_can_access_site(current_user, device_req.site_id, detail="Site not found")
            if not await _credential_in_org(session, device_req.credential_id, current_user):
                raise ValueError("Credential not found")
            if not await _controller_in_org(session, device_req.controller_id, current_user):
                raise ValueError("Controller not found")

            # Look up matching DiscoveredHost (used for both auto-match
            # and is_adopted bookkeeping).
            dh_q = hosts_to_adopt(device_req.site_id, device_req.ip_address, device_req.mac_address)
            # Row-level lock (FOR UPDATE): serialize concurrent adopts of the same
            # discovered host so only one wins (see adopt_device above).
            discovered_host = (
                await session.execute(dh_q.limit(1).with_for_update())
            ).scalar_one_or_none()
            _refuse_no_device(device_req, discovered_host)

            # Auto-pick driver if not provided
            driver_id = device_req.driver_id or _auto_pick_driver(
                vendor=discovered_host.vendor if discovered_host else None,
                device_type=_type_to_match(device_req.device_type, discovered_host),
                open_ports=(list(discovered_host.open_ports or []) if discovered_host else []),
                fingerprint_data=_adoption_fingerprint(
                    discovered_host.vendor if discovered_host else None,
                    discovered_host.hostname if discovered_host else None,
                ),
            )

            # Verify driver (offered only, as for a single adoption: row 129)
            driver = next(
                (d for d in DRIVER_REGISTRY if d["id"] == driver_id and _offered(d)),
                None,
            )
            if not driver:
                raise ValueError(f"Unknown driver: {driver_id}")

            # Check for existing
            existing_q = select(Device).where(
                Device.site_id == device_req.site_id,
                Device.ip_address == device_req.ip_address,
                Device.deleted_at.is_(None),
            )
            at_address = list(await session.scalars(existing_q))
            taken = await _why_mac_is_taken(session, device_req, discovered_host, at_address)
            if at_address:
                whose = (
                    f". {taken}"
                    if taken
                    else await _whose_address(
                        session, at_address, discovered_host, device_req.ip_address
                    )
                )
                raise ValueError(f"Device already exists: {device_req.ip_address}{whose}")
            taken = taken or await _which_device_it_may_be(session, discovered_host)
            if taken:
                raise ValueError(taken)

            # Status on adopt depends on whether anything will drive the
            # device to ONLINE. A controller-backed device goes through
            # ADOPTING while the controller-sync task validates it. A
            # standalone agent-discovered device (no controller) has no
            # handshake to wait on — agent re-observation is its liveness
            # signal — so it lands ONLINE immediately with last_seen set.
            # Otherwise it would hang in ADOPTING forever.
            now = datetime.now(UTC)
            is_standalone = device_req.controller_id is None
            device = Device(
                name=device_req.name,
                ip_address=device_req.ip_address,
                mac_address=stored_mac(device_req.mac_address) if device_req.mac_address else None,
                device_type=normalize_device_type(device_req.device_type),
                site_id=device_req.site_id,
                controller_id=device_req.controller_id,
                driver_id=driver_id,
                credential_id=device_req.credential_id,
                status=DeviceStatus.ONLINE if is_standalone else DeviceStatus.ADOPTING,
                last_seen=now if is_standalone else None,
                is_adopted=True,
                adopted_at=now,
                adopted_by=current_user.id,
                manufacturer=driver.get("vendor"),
                discovery_method="bulk_adopt",
            )
            # A savepoint for each host. What the database refuses of one ended the whole
            # transaction, and with it the hosts the answer had as adopted.
            async with session.begin_nested():
                session.add(device)
                await session.flush()
                await mark_adopted(session, discovered_host, device)

            succeeded += 1
            results.append(
                {
                    "ip_address": device_req.ip_address,
                    "status": "adopted",
                    "name": device_req.name,
                    "driver_id": driver_id,
                    "device_id": str(device.id),
                }
            )

        except Exception as e:
            if no_host_s_fault(e):
                raise
            why: str | Exception = e
            if isinstance(e, IntegrityError):  # Adopted by somebody else at the same moment
                why = _MAC_IS_TAKEN
            elif isinstance(e, DBAPIError):  # Its text is the statement
                logger.warning("A host of a bulk adoption could not be stored", exc_info=True)
                why = "The database could not store this device"
            failed += 1
            results.append(
                {
                    "ip_address": device_req.ip_address,
                    "status": "failed",
                    "error": reply_text(why),
                }
            )

    return BulkAdoptResponse(
        total=len(request.devices),
        succeeded=succeeded,
        failed=failed,
        results=results,
    )


@router.post(
    "/test-credentials",
    response_model=TestCredentialResponse,
    dependencies=[Depends(changes_nothing)],
)
async def test_credentials(
    request: TestCredentialRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
    session: Annotated[AsyncSession, Depends(get_session)],
    confirm_public_host: Annotated[bool, Query(description=CONFIRM_PUBLIC_HOST)] = False,
) -> Any:
    """
    Test credentials against a target device.

    Can use either stored credentials (by credential_id) or
    inline username/password.
    """
    import httpx

    if not request.credential_id:
        # Typed-in credentials name no record and no site; a stored one is checked at
        # its own site, or needs settings:write when it has none (S3-2).
        assert_can_probe_unsaved(current_user)

    username = request.username
    password = request.password

    # Resolve stored credential — MUST be org-scoped. Without this, a
    # caller could pass another tenant's credential_id together with an
    # ip_address they control and have the server decrypt that tenant's
    # secret and send it to the attacker's target (cross-tenant
    # credential exfiltration). Scope the lookup to the caller's org
    # (superuser may use any) exactly like the credentials CRUD does.
    if request.credential_id:
        cred_q = select(Credential).where(
            Credential.id == request.credential_id,
            Credential.deleted_at.is_(None),
        )
        if not is_unscoped_superuser(current_user):
            if current_user.organization_id is None:
                raise HTTPException(status_code=404, detail="Credential not found")
            cred_q = cred_q.where(Credential.organization_id == current_user.organization_id)
        cred_result = await session.execute(cred_q)
        cred = cred_result.scalar_one_or_none()
        if not cred:
            raise HTTPException(status_code=404, detail="Credential not found")
        # Per-user site grant: a site-limited caller must not be able
        # to decrypt-and-exfiltrate a SITE-SCOPED credential belonging to a
        # sibling site (same org). NULL site_id (org-level credential) is a
        # no-op via assert_can_access_site's None short-circuit.
        # The route changes nothing (``changes_nothing``), but testing a STORED
        # credential sends its decrypted secret to the address the caller names, so
        # it needs a write grant at the credential's site, as POST
        # /credentials/{id}/test does (S3). Typed-in
        # credentials expose nothing stored; they need a write grant on some site,
        # as every test of an unsaved address does (checked above).
        assert_can_access_site(
            current_user, cred.site_id, detail="Credential not found", need="write"
        )
        if cred.site_id is None and not current_user.has_permission("settings:write"):
            # An organization-level credential belongs to no site, so no grant covers
            # it: testing it is for whoever may manage it, as the credential CRUD
            # (``settings:write``) is (S3-2: a site admin held
            # ``discovery:run`` and sent its secret to an address of its choosing). It
            # can list the credential, so a 403 hides nothing.
            raise HTTPException(status_code=403, detail=ORG_CREDENTIAL_TEST)
        username = cred.username
        password = cred.encrypted_password or ""
        if password and is_encrypted(password):
            password = decrypt_credential(password)

    if not username:
        raise HTTPException(
            status_code=400, detail="Username is required (inline or via credential_id)"
        )

    target = request.ip_address
    port = request.port or 443

    # SECURITY: Validate target IP to prevent SSRF against loopback/metadata
    from app.core.security_utils import safe_http_request, validate_target_host

    addresses = await look_up(target)
    try:
        validate_target_host(target, addresses=addresses)
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=reply_text(f"Invalid target: {exception_text(e)}"),
        )

    # a STORED credential's decrypted plaintext must NOT egress to a
    # caller-chosen PUBLIC host (low-priv credential exfiltration — the direct
    # sibling of the firewall saved-gateway test fix). For the stored-credential
    # branch, pin to the validated IP and require it be private/on-prem; testing
    # an arbitrary public host requires the caller to supply INLINE credentials
    # (no stored secret is exposed in that case).
    if request.credential_id:
        # (residual hardening): testing a stored credential necessarily
        # sends its plaintext somewhere, so make every such test DETECTABLE — log
        # the actor + credential + requested destination (a public-host attempt is
        # rejected below, but the attempt is still recorded for monitoring).
        logger.warning(
            "AUDIT stored-credential test: actor=%s credential_id=%s requested_target=%s",
            getattr(current_user, "id", None),
            request.credential_id,
            request.ip_address,
        )
        from app.core.security_utils import is_private_ip, resolve_and_pin_host

        try:
            target = resolve_and_pin_host(target, allow_private=True, addresses=addresses)
        except ValueError as e:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=reply_text(f"Invalid target: {exception_text(e)}"),
            )
        if not is_private_ip(target):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "A stored credential may only be tested against a private/on-prem "
                    "address; supply inline username/password to test a public host."
                ),
            )
    elif password:
        # A typed one is asked about first, as in every other test (E828).
        try:
            target = await tested_address(
                "device",
                target,
                verified=request.verify_ssl,
                purpose="credential test",
                confirmed=confirm_public_host,
                current_user=current_user,
                addresses=addresses,
            )
        except AdapterConnectionError:
            return TestCredentialResponse(
                success=False, message="Could not connect to target device"
            )

    try:
        device_info = {}
        # The device answered, but nothing it said was about the login.
        unchecked: str | None = None
        certificate: str | None = None
        speaks_tls = False
        silent = False
        for scheme in ["https", "http"]:
            if speaks_tls:
                # Plain HTTP can only fail on such a port, and the login would be readable
                # on its way there (E1733).
                break
            verify_ssl = request.verify_ssl if scheme == "https" else True
            try:
                # Plain HTTP has no certificate to hold a name to: it goes where was judged.
                host = target if scheme == "https" else judged_host(target, addresses)
                url = f"{scheme}://{url_host(host)}:{port}"
                # SSRF-04: route through the IP-pinned safe_http_request. A bare
                # HOSTNAME target validated above is re-resolved by raw httpx at
                # request time, so a low-TTL attacker DNS record (public at
                # validate-time, 127.0.0.1/169.254.169.254 at request-time) would
                # bounce this authenticated probe to internal/metadata hosts.
                # safe_http_request resolves ONCE, validates every IP, pins the
                # connection to it, and sets Host for SNI/vhost. follow_redirects
                # stays False (a 3xx Location would re-introduce the same hole).
                #
                # Discovery targets are almost always private-LAN
                # devices (10/8, 172.16/12, 192.168/16). validate_target_host above
                # already accepted the target after blocking loopback, link-local,
                # and metadata addresses (which safe_http_request ALSO enforces via
                # _NEVER_BYPASSABLE_PROPERTIES regardless of allow_hosts). Passing
                # allow_hosts lets the transport layer honour that decision instead
                # of silently blocking every RFC-1918 target. The stored-credential
                # path (credential_id branch) uses the same target variable so both
                # paths receive identical transport treatment.
                ask = partial(
                    safe_http_request,
                    "GET",
                    f"{url}/",
                    verify_tls=verify_ssl,
                    follow_redirects=False,
                    timeout=10,
                    allow_hosts=frozenset({host.strip("[]")}),
                )
                # Asked without the login first where the handshake got no answer. A slow TLS
                # port has one too, "400, this port requires TLS": only one that asks for a
                # login gets it.
                resp = await ask(auth=None) if silent and password else None
                if resp is None or resp.status_code in (401, 403):
                    resp = await ask(auth=(username, password) if password else None)
                speaks_tls = scheme == "https"
                device_info["status_code"] = resp.status_code
                device_info["server"] = resp.headers.get("server", "")
                device_info["url"] = url
                if scheme == "https":
                    device_info["verify_ssl"] = request.verify_ssl

                if 300 <= resp.status_code < 400:
                    # A redirect (a sign-in page, the HTTPS address, another host) is
                    # not a sign-in: the credentials were not checked, yet any answer
                    # under 400 read "Authentication successful" (S13 follow-up).
                    unchecked = f"The device answered with a redirect (HTTP {resp.status_code})"
                    continue
                if 200 <= resp.status_code < 300:
                    # A page that opens without a login says nothing about this one: most
                    # devices show their sign-in form to everybody, and any made-up login
                    # was successful (E1677). It counts where the device refuses others.
                    unchecked = "The device did not ask for a login"
                    if password and (await ask(auth=None)).status_code in (401, 403):
                        return TestCredentialResponse(
                            success=True,
                            message=f"Authentication successful via {scheme.upper()}",
                            device_info=device_info,
                            capabilities=["monitoring"],
                        )
                    continue
                if resp.status_code == 401:
                    asks_for = resp.headers.get("www-authenticate", "")
                    if asks_for and "basic" not in asks_for.lower():
                        # Only a Basic login was sent, which such a device never looks at.
                        unchecked = "The device asks for a kind of login this test cannot make"
                        continue
                    return TestCredentialResponse(
                        success=False,
                        message="Authentication failed (401 Unauthorized)",
                        device_info=device_info,
                    )
                unchecked = f"The device answered with HTTP {resp.status_code}"
            except (httpx.TransportError, ValueError) as exc:
                certificate = tls_verify_failure(exc) or certificate
                # A certificate that was refused, or a request that got no answer over TLS.
                never_stood = (httpx.ConnectError, httpx.ConnectTimeout, ValueError)
                speaks_tls |= bool(certificate) or not isinstance(exc, never_stood)
                # Nothing came back to the handshake: a TLS port that is slow, or one of plain
                # HTTP only, as a camera's port 80. The test ended here, as failed (E1758).
                silent = isinstance(exc, httpx.ConnectTimeout)
                # ValueError = safe_http_request rejected a DNS-rebind to a
                # blocked IP; treat like an unreachable target (no SSRF bounce).
                continue

        if unchecked is not None:
            return TestCredentialResponse(
                success=False,
                message=f"{unchecked}; the credentials could not be checked",
                device_info=device_info,
            )
        return TestCredentialResponse(
            success=False,
            message=(
                f"Could not connect to target device. {certificate}"
                if certificate
                else "Could not connect to target device"
            ),
        )

    except Exception as e:
        # Strip URL fragments from httpx exceptions before surfacing —
        # raw str(e) often includes the full target URL plus auth bits.
        # Same redaction pattern used by controllers.py.
        import re as _re

        safe_msg = _re.sub(r"https?://\S+", "<redacted-url>", exception_text(e))[:200]
        logger.warning("test_credentials failed: %s", e, exc_info=True)
        return TestCredentialResponse(
            success=False,
            message=reply_text(
                f"Connection failed: {safe_msg}" if safe_msg else "Connection failed"
            ),
        )


_DRIVER_PORT_HINTS: dict[str, set[int]] = {
    "omada_controller": {8043, 8088, 443, 80},
    "hikvision_isapi": {80, 443, 554, 8000},
    "opnsense_api": {443, 80},
    "pfsense_api": {443, 80},
    "mikrotik_routeros": {8728, 8729, 80, 443},
    "unifi_network": {8443, 443, 8080},
    "unifi_protect": {7443, 443, 7447},
    "openwrt_ubus": {80, 443},
    "freepbx": {80, 443, 5060},
    "grandstream_gxp": {80, 443, 5060},
    "proxmox_ve": {8006},
    "onvif_camera": {80, 554},
    "truenas": {80, 443},
}


# The score at which a driver manages a host: /match-drivers' is_manageable, the
# auto-pick in /adopt, and the driver a scan result shows.
_MANAGEABLE_SCORE = 0.5


def _vendor_names_driver(vendor: str, driver: dict[str, Any]) -> bool:
    """Whether a discovered vendor names the driver's maker or its product.

    Discovery names products ("opnsense", "pfsense", "unifi_controller",
    "omada_controller"), the registry names makers ("deciso", "netgate", "ubiquiti",
    "tp-link"): compared with the maker alone, OPNsense, pfSense, UniFi and Omada
    never scored above the threshold and were adopted as generic devices.
    """
    found = vendor.strip().lower()
    maker = driver["vendor"].lower()
    product = (driver.get("adapter_type") or "").lower()
    if found == maker or found in maker:
        return True
    return bool(product) and product != "generic" and found.split("_")[0] == product


def _score_drivers(
    *,
    vendor: str | None,
    device_type: str | None,
    open_ports: list[int] | None,
    fingerprint_data: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Score all DRIVER_REGISTRY entries against a host's fingerprint.

    Shared by /match-drivers (operator workflow) and the auto-match
    fallback inside /adopt and /adopt/bulk. The `generic` driver is
    intentionally excluded — it's a fallback the caller picks, not a
    "match" the scorer should recommend.
    """
    fp_vendor = (fingerprint_data or {}).get("vendor")
    matches: list[dict[str, Any]] = []
    for driver in DRIVER_REGISTRY:
        if (
            driver["id"] == "generic"
            or not _offered(driver)
            or not _driver_fits(driver, device_type)
        ):
            continue
        score = 0.0
        reasons: list[str] = []
        if vendor and _vendor_names_driver(vendor, driver):
            score += 0.4
            reasons.append(f"Vendor match: {vendor}")
        if device_type and device_type in driver["device_types"]:
            score += 0.3
            reasons.append(f"Device type match: {device_type}")
        expected_ports = _DRIVER_PORT_HINTS.get(driver["id"], set())
        if open_ports and expected_ports:
            overlap = set(open_ports) & expected_ports
            if overlap:
                port_score = len(overlap) / len(expected_ports)
                score += 0.2 * port_score
                reasons.append(f"Port match: {sorted(overlap)}")
        if fp_vendor and fp_vendor.lower() == driver["vendor"].lower():
            score += 0.1
            reasons.append("Fingerprint vendor confirmed")
        if score > 0.1:
            matches.append(
                {
                    "driver_id": driver["id"],
                    "driver_name": driver["name"],
                    "vendor": driver["vendor"],
                    "match_score": round(min(score, 1.0), 2),
                    "match_reasons": reasons,
                    "warnings": [],
                    "capabilities": driver.get("capabilities", []),
                    "device_types": driver["device_types"],
                }
            )
    matches.sort(key=lambda m: m["match_score"], reverse=True)
    return matches


def _auto_pick_driver(
    *,
    vendor: str | None,
    device_type: str | None,
    open_ports: list[int] | None,
    fingerprint_data: dict[str, Any] | None,
    min_score: float = _MANAGEABLE_SCORE,
) -> str:
    """Return the best driver_id for a host, or "generic" if no confident match.

    Used by /adopt and /adopt/bulk when caller omits driver_id.
    `min_score=0.5` is the same threshold /match-drivers uses for
    `is_manageable=True` — anything below that is "we don't really know,
    track as inventory".
    """
    matches = _score_drivers(
        vendor=vendor,
        device_type=device_type,
        open_ports=open_ports,
        fingerprint_data=fingerprint_data,
    )
    if matches and matches[0]["match_score"] >= min_score:
        return str(matches[0]["driver_id"])
    return "generic"


@router.post("/match-drivers", response_model=MatchDriverResponse)
async def match_drivers(
    request: MatchDriverRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
) -> Any:
    """
    Match available drivers against device characteristics.

    Uses port signatures, vendor info, and fingerprint data to
    rank the best matching drivers.
    """
    matches = _score_drivers(
        vendor=request.vendor,
        device_type=request.device_type,
        open_ports=request.open_ports,
        fingerprint_data=request.fingerprint_data,
    )

    recommended = matches[0] if matches else None
    is_manageable = bool(recommended and recommended["match_score"] >= _MANAGEABLE_SCORE)

    suggestions = []
    if not matches:
        suggestions.append("No matching drivers found. The device may not be supported yet.")
    elif not is_manageable:
        suggestions.append("Low confidence match. Consider fingerprinting the device first.")

    return MatchDriverResponse(
        matches=matches,
        recommended_driver=recommended,
        is_manageable=is_manageable,
        suggestions=suggestions,
    )


# ===========================================
# Agent-Based Discovery Endpoints
# ===========================================


@router.post("/agent-scan", response_model=AgentScanResponse)
async def start_agent_scan(
    request: AgentScanRequest,
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """
    Dispatch a network scan task to a remote agent.

    The agent performs L2/L3 OS-level discovery (ARP, ICMP,
    mDNS, SSDP, SNMP) from the local network segment.
    Results are posted back via the agent task API.
    """
    # Verify agent exists, is not deleted, and belongs to the caller's org.
    # without the org constraint a caller could dispatch tasks into
    # another tenant's agent queue (cross-tenant write).
    agent_q = select(RemoteAgent).where(
        RemoteAgent.id == request.agent_id,
        RemoteAgent.deleted_at.is_(None),
        RemoteAgent.organization_id == current_user.organization_id,
    )
    agent_result = await session.execute(agent_q)
    agent = agent_result.scalar_one_or_none()
    if not agent:
        raise HTTPException(status_code=404, detail="Agent not found")

    # (cont.): also enforce per-user site grants for site-limited callers.
    from app.core.site_access import assert_can_access_site

    assert_can_access_site(current_user, agent.site_id, detail="Agent not found")

    if agent.status != "online":
        raise HTTPException(status_code=400, detail=f"Agent is {agent.status}, must be online")

    # The agent's live WebSocket is the only way work reaches it.
    #
    # This endpoint used to INSERT the AgentTask row below and stop there,
    # returning "Scan task dispatched to agent 'X'" and publishing
    # ``discovery.agent_scan_started``. Nothing dispatched anything. The only
    # consumer of a PENDING AgentTask row is ``GET /agents/{id}/tasks/pending``,
    # documented as "called by the agent process to poll for work" -- and the
    # shipped agent never calls it. It wires ``ws_client.on_command`` straight
    # to its TaskExecutor and receives work exclusively over the socket
    # (agent/src/freesdn_agent/daemon/main.py:114). There is no poller.
    #
    # So the row sat at PENDING forever, the Discovery page showed its "scan
    # started" toast, and its status poll returned "pending" until the operator
    # gave up. ``POST /agents/{id}/scan`` next door has always done this
    # correctly; this one was written against a polling model that was never
    # built.
    from datetime import datetime as _dt

    from app.api.v1.endpoints.agents import get_agent_registry
    from app.services.remote_agent import AgentCommand, AgentCommandType, scan_for_agent

    registry = await get_agent_registry(session)
    connection = registry.find_connection(str(agent.id), agent.site_id, db_status=agent.status)
    if connection is None:
        raise HTTPException(
            status_code=409,
            detail=f"Agent has no active WebSocket connection (DB status: {agent.status})",
        )

    # "deep" was a quick scan on older agents all along.
    scan_type, note = scan_for_agent(agent, request.scan_type)

    # Create agent task — the tracking record the UI polls, not the delivery
    # mechanism.
    task = AgentTask(
        agent_id=agent.id,
        task_type=AgentTaskType.SCAN_NETWORK,
        task_data={
            "targets": request.targets,
            "scan_type": scan_type,
            "requested_by": str(current_user.id),
        },
        result={"note": note} if note else None,
        priority=3,  # Higher priority for discovery
        status=AgentTaskStatus.PENDING,
    )
    session.add(task)
    await session.commit()
    await session.refresh(task)

    # Mark running before the push, so the UI never shows "pending" against a
    # command already on the wire.
    task.status = AgentTaskStatus.RUNNING
    task.started_at = _dt.now(UTC)
    await session.commit()

    registry.register_interactive_task(str(task.id))
    try:
        await connection.send_command(
            AgentCommand(
                id=str(task.id),
                type=AgentCommandType.SCAN_NETWORK,
                payload={"scan_type": scan_type, "targets": request.targets},
                priority=3,
                # The agent's own limit (E355). A port scan of one /24 needs more than
                # the five minutes this was; it stopped there and reported nothing.
                timeout_seconds=1800.0,
            ),
            wait_result=False,
        )
    except Exception as exc:
        registry.unregister_interactive_task(str(task.id))
        task.status = AgentTaskStatus.FAILED
        task.error_message = reply_text(f"Dispatch failed: {exception_text(exc)}")
        task.completed_at = _dt.now(UTC)
        await session.commit()
        logger.exception("Agent scan dispatch failed for agent %s", agent.id)
        raise HTTPException(
            status_code=409,
            detail="Agent disconnected before the scan could be dispatched",
        ) from exc

    # Emit event for WebSocket notification
    # NOTE: see comment on the device.adopted publish above — publish()
    # takes an Event dataclass, not (str, dict).
    try:
        from app.core.events import Event, EventCategory, get_event_bus

        await get_event_bus().publish(
            Event(
                event_type="discovery.agent_scan_started",
                category=EventCategory.SYSTEM,
                payload={
                    "task_id": str(task.id),
                    "agent_id": str(agent.id),
                    "agent_name": agent.name,
                    "targets": request.targets,
                },
                organization_id=(
                    str(current_user.organization_id) if current_user.organization_id else None
                ),
            )
        )
    except Exception:
        logger.exception("Failed to publish discovery.agent_scan_started event")

    return AgentScanResponse(
        task_id=task.id,
        agent_id=agent.id,
        status="running",
        message=f"Scan dispatched to agent '{agent.name}'" + (f". {note}" if note else ""),
    )


@router.get("/agent-scan/{task_id}", response_model=dict[str, Any])
async def get_agent_scan_status(
    task_id: UUID,
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get the status and results of an agent scan task."""
    task_q = select(AgentTask).options(selectinload(AgentTask.agent)).where(AgentTask.id == task_id)
    task_result = await session.execute(task_q)
    task = task_result.scalar_one_or_none()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    if not is_unscoped_superuser(current_user) and (
        not task.agent or task.agent.organization_id != current_user.organization_id
    ):
        raise HTTPException(status_code=404, detail="Task not found")

    # Per-user site grant: the companion write path (start_agent_scan)
    # asserts the agent's site, but this read-by-id did not — a site-limited
    # caller could read the status/results of a scan dispatched to an agent in
    # a sibling site. No-op for super_admin / org_admin / grant-less callers.
    if task.agent is not None:
        assert_can_access_site(current_user, task.agent.site_id, detail="Task not found")

    return {
        "task_id": str(task.id),
        "agent_id": str(task.agent_id),
        "status": task.status,
        "progress": task.progress,
        "result": task.result,
        "error_message": reply_text(task.error_message),
        "started_at": task.started_at.isoformat() if task.started_at else None,
        "completed_at": task.completed_at.isoformat() if task.completed_at else None,
    }


# ===========================================
# Scan History
# ===========================================


@router.get("/scans/history", response_model=list[dict[str, Any]])
async def list_scan_history(
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
    limit: int = Query(default=20, le=100),
) -> Any:
    """Get recent scan history."""
    # Tenant isolation: the scan pool is shared across all orgs, so
    # _visible_scans filters on _scan_visible_to BEFORE the limit slice - the
    # cap has to count only scans the caller may see. It also merges this
    # worker's entries with the mirror, because a list built from one worker's
    # dict alternated between two different sets on every refresh.
    snaps = await _visible_scans(current_user, limit=limit)

    def _started_sort_key(snap: dict[str, Any]) -> str:
        prog = snap.get("progress") or {}
        return prog.get("started_at") or ""

    history = []
    for snap in sorted(snaps, key=_started_sort_key, reverse=True)[:limit]:
        prog = snap.get("progress") or {}
        history.append(
            {
                "scan_id": snap["scan_id"],
                "status": prog.get("status", "unknown"),
                "started_at": prog.get("started_at"),
                "targets": snap.get("targets", []),
                "total_discovered": snap.get("total_discovered", 0),
                "progress": prog.get("progress_pct", 0),
            }
        )
    return history


# ===========================================
# Discovered Hosts — Agent ingestion + list
# ===========================================
#
# Storage backing for what the agent finds on the network before
# adoption. The audit (commit message) found three broken paths:
#
#   * GUI-initiated agent scans → no backend endpoint at all
#   * Backend-dispatched scans → resolved as Future result, never persisted
#   * Daemon-scheduled scans → WS scan_result with no handler → silently dropped
#
# These endpoints + the WS handler in services/remote_agent (registered
# at app startup) close all three.
# ===========================================


class _DiscoveredHostIn(BaseModel):
    """Single host as reported by the agent's ScanResult.to_dict()."""

    ip_address: str = Field(..., min_length=1, max_length=45)
    mac_address: str | None = Field(None, max_length=17)
    hostname: str | None = Field(None, max_length=255)
    vendor: str | None = Field(None, max_length=128)
    vendor_confidence: int | None = Field(None, ge=0, le=100)
    device_type: str | None = Field(None, max_length=64)
    # Which scanner(s) saw this host — agent passes a list, "arp",
    # "ping", "mdns", "ssdp", "lldp", "cdp", "snmp", "netbios", etc.
    # Was missing from the schema in the first cut so all values
    # were silently discarded by pydantic.
    discovered_via: list[str] = Field(default_factory=list, max_length=32)
    open_ports: list[int] = Field(default_factory=list, max_length=2048)
    services: dict[str, Any] = Field(default_factory=dict)
    mdns_services: list[str] = Field(default_factory=list, max_length=256)
    ssdp_info: dict[str, Any] | None = None
    http_title: str | None = Field(None, max_length=255)
    http_server: str | None = Field(None, max_length=255)
    likely_device_types: list[str] = Field(default_factory=list, max_length=16)
    recommended_driver: str | None = Field(None, max_length=64)
    # L2 topology hints
    lldp_chassis_id: str | None = Field(None, max_length=255)
    lldp_port_id: str | None = Field(None, max_length=255)
    lldp_system_name: str | None = Field(None, max_length=255)
    lldp_capabilities: list[str] | None = None


class DiscoveryResultsRequest(BaseModel):
    """Payload for POST /api/v1/discovery/results.

    The agent posts a batch of discovery findings here after running a
    scan. Each batch is associated with a single site (the site the
    agent is registered to). The host list is capped at 5000 per call
    to bound the per-request memory + DB write cost; agents with bigger
    finds should chunk.
    """

    site_id: UUID
    results: list[_DiscoveredHostIn] = Field(..., min_length=1, max_length=5000)


class DiscoveryResultsResponse(BaseModel):
    """Summary of what the upsert produced.

    `routed` is a per-site count of how many rows landed where, with
    keys as site_id strings. When auto-routing is on (default), rows
    whose IP matches another site's subnets are persisted to that
    site instead of the request's ``site_id`` — so an agent at Site A
    can hit /discovery/results with site_id=Site B and the rows will
    still land in Site C. ``site_id`` in the
    response remains the *request's* site_id (i.e. the fallback bucket
    for IPs that don't match any site's subnets).
    """

    created: int
    updated: int
    skipped: int
    site_id: UUID
    routed: dict[str, int] = Field(default_factory=dict)


@router.post(
    "/results",
    response_model=DiscoveryResultsResponse,
    summary="Agent → backend: push discovery results",
)
async def push_discovery_results(
    payload: DiscoveryResultsRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:write"))],
) -> Any:
    """Ingest a batch of agent discovery results into devices.discovered_hosts.

    Authorization: ``discovery:write`` (admin / org_admin / site_admin).
    Cross-tenant guard: site_id must belong to the caller's org.
    """
    from app.services.discovered_hosts import announce_found_again, upsert_batch

    # Cross-tenant guard
    site_q = await session.execute(
        select(Site).where(Site.id == payload.site_id, Site.deleted_at.is_(None))
    )
    site = site_q.scalar_one_or_none()
    if not site:
        raise HTTPException(status_code=404, detail="Site not found")
    if not is_unscoped_superuser(current_user):
        if site.organization_id != current_user.organization_id:
            raise HTTPException(status_code=404, detail="Site not found")

    # Per-user site grant: a site-limited caller must hold this site.
    assert_can_access_site(current_user, site.id, detail="Site not found")

    store = partial(
        upsert_batch,
        session,
        site_id=payload.site_id,
        organization_id=site.organization_id,
        # Future: when the WS handler also goes through here it will
        # know which agent it came from. The HTTP path is operator-
        # initiated (current_user.id is the actor), so we leave the
        # discovered_by_agent_id NULL on this call. Operator-attributed
        # discoveries can still be filtered by checking the audit log.
        discovered_by_agent_id=None,
        hosts=[h.model_dump() for h in payload.results],
        # constrain auto-routing to the caller's granted
        # sites. None for super/org-admin (unrestricted org-wide routing).
        allowed_site_ids=site_ids_for_request(current_user),
    )
    summary = await in_one_transaction(session, store)
    await announce_found_again(session)
    return DiscoveryResultsResponse(site_id=payload.site_id, **summary)


@router.get(
    "/discovered-hosts",
    response_model=list[dict[str, Any]],
    summary="List hosts the agent has seen but not yet adopted",
)
async def list_discovered_hosts(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
    site_id: UUID | None = Query(None, description="Filter by site"),
    show_adopted: bool = Query(False, description="Include already-adopted hosts"),
    show_ignored: bool = Query(False, description="Include ignored hosts"),
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> Any:
    """List discovered hosts (unadopted by default).

    ``known_as`` is the controller or device, at a site the caller may see, that has the MAC
    address of the host or, if none has, its IP address. Its ``ip_address`` is the one that
    FreeSDN has for it, null if it has none. A different address than the host's means that
    the MAC address matched: the device was seen at another address.

    Authorization: ``discovery:run`` (operator+). Org-scoped automatically.
    """
    from app.models.devices import DiscoveredHost

    q = select(DiscoveredHost).where(DiscoveredHost.deleted_at.is_(None))

    # Org scope + per-user site grant in one canonical predicate.
    q = q.where(tenant_filter(DiscoveredHost, current_user))

    if site_id:
        q = q.where(DiscoveredHost.site_id == site_id)
    if not show_adopted:
        q = q.where(DiscoveredHost.is_adopted.is_(False))
    if not show_ignored:
        q = q.where(DiscoveredHost.ignored.is_(False))

    # The hosts of one scan have nearly the same time; the id gives them one order for paging.
    q = q.order_by(DiscoveredHost.last_seen.desc(), DiscoveredHost.id).offset(offset).limit(limit)
    rows = (await session.execute(q)).scalars().all()

    # Build the known-entity index once and tag each host with what
    # FreeSDN already knows about it (controller appliance, or a
    # managed/controller-synced device). This is what lets the agent
    # say "this is your MikroTik" instead of showing it as brand-new.
    from app.services.discovered_hosts import (
        build_known_entity_index,
        match_known_entity,
    )

    # a scoped super_admin key (organization_id None) must NOT build a
    # platform-wide entity index. org_scope_or_platform returns None only for an
    # unscoped super_admin and fails closed otherwise.
    index_org = org_scope_or_platform(current_user)
    # the visible rows above are already site-grant filtered, but the
    # enrichment index must be too — otherwise a site-limited viewer could learn
    # a sibling-site controller/device name via an IP/MAC collision. site_ids_for_
    # request is None for unrestricted callers (no-op) and the granted set for a
    # site-limited caller (fail-closed when empty).
    known_index = await build_known_entity_index(
        session,
        organization_id=index_org,
        site_id=site_id,
        allowed_site_ids=site_ids_for_request(current_user),
    )

    return [
        {
            "id": str(r.id),
            "site_id": str(r.site_id),
            "organization_id": str(r.organization_id),
            "ip_address": r.ip_address,
            "mac_address": r.mac_address,
            "hostname": r.hostname,
            "vendor": r.vendor,
            "device_type": r.device_type,
            "discovered_via": r.discovered_via or [],
            "open_ports": r.open_ports or [],
            "services": r.services or {},
            "mdns_services": r.mdns_services or [],
            "ssdp_info": r.ssdp_info,
            "http_title": r.http_title,
            "http_server": r.http_server,
            "lldp_chassis_id": r.lldp_chassis_id,
            "lldp_port_id": r.lldp_port_id,
            "lldp_system_name": r.lldp_system_name,
            "lldp_capabilities": r.lldp_capabilities,
            "likely_device_types": r.likely_device_types or [],
            "recommended_driver": r.recommended_driver,
            "is_adopted": r.is_adopted,
            "adopted_device_id": str(r.adopted_device_id) if r.adopted_device_id else None,
            "ignored": r.ignored,
            "first_seen": r.first_seen.isoformat() if r.first_seen else None,
            "last_seen": r.last_seen.isoformat() if r.last_seen else None,
            "discovered_by_agent_id": str(r.discovered_by_agent_id)
            if r.discovered_by_agent_id
            else None,
            "known_as": match_known_entity(
                known_index,
                ip_address=r.ip_address,
                mac_address=r.mac_address,
            ),
        }
        for r in rows
    ]


@router.get(
    "/topology-edges",
    response_model=list[dict[str, Any]],
    summary="L2 topology edges observed by agents (LLDP / CDP)",
)
async def list_topology_edges(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
    site_id: UUID | None = Query(None),
    protocol: str | None = Query(None, max_length=8),
    limit: int = Query(500, ge=1, le=2000),
    offset: int = Query(0, ge=0),
) -> Any:
    """Return the agent-observed L2 edges for the topology view.

    Each row is one ``(agent_local_interface) ↔ (neighbor_chassis,
    neighbor_port)`` observation. The UI's existing React Flow
    topology view can render these as edges between nodes; the
    nodes themselves come from devices.devices + the new
    discovered_hosts table.

    Org-scoped automatically.
    """
    from app.models.devices import TopologyEdge

    q = select(TopologyEdge).where(TopologyEdge.deleted_at.is_(None))

    # Org scope + per-user site grant in one canonical predicate.
    q = q.where(tenant_filter(TopologyEdge, current_user))

    if site_id:
        q = q.where(TopologyEdge.site_id == site_id)
    if protocol:
        q = q.where(TopologyEdge.protocol == protocol)

    q = q.order_by(TopologyEdge.last_seen.desc()).offset(offset).limit(limit)
    rows = (await session.execute(q)).scalars().all()

    return [
        {
            "id": str(r.id),
            "site_id": str(r.site_id),
            "protocol": r.protocol,
            "local_interface": r.local_interface,
            "neighbor_chassis_id": r.neighbor_chassis_id,
            "neighbor_chassis_subtype": r.neighbor_chassis_subtype,
            "neighbor_port_id": r.neighbor_port_id,
            "neighbor_port_subtype": r.neighbor_port_subtype,
            "neighbor_port_description": r.neighbor_port_description,
            "neighbor_system_name": r.neighbor_system_name,
            "neighbor_system_description": r.neighbor_system_description,
            "neighbor_capabilities": r.neighbor_capabilities or [],
            "neighbor_mgmt_address": r.neighbor_mgmt_address,
            "vlan_id": r.vlan_id,
            "neighbor_device_id": str(r.neighbor_device_id) if r.neighbor_device_id else None,
            "discovered_by_agent_id": str(r.discovered_by_agent_id)
            if r.discovered_by_agent_id
            else None,
            "first_seen": r.first_seen.isoformat() if r.first_seen else None,
            "last_seen": r.last_seen.isoformat() if r.last_seen else None,
        }
        for r in rows
    ]


#: How long a link that a running agent heard stays on the map (E1107). The agent reports
#: every announcement it hears and has no interval of its own: a neighbour repeats itself
#: every 30 seconds (LLDP) or 60 (CDP) unless it is set otherwise. An hour is 60 of the
#: slower ones: enough for a longer interval, a restart of the agent or a short outage.
LINK_HEARD_WITHIN = timedelta(hours=1)

#: The same for a link from a scan in the agent's window, which names no agent. It listens
#: only while somebody scans, so a day, and the hour a scan may take (as MAC_SEEN_WITHIN).
LINK_SCANNED_WITHIN = timedelta(hours=25)


async def build_discovery_topology(
    session: AsyncSession,
    *,
    organization_id: UUID | None,
    site_id: UUID | None = None,
    include_adopted: bool = True,
    is_superuser: bool = False,
    limit: int = 500,
    current_user: CurrentUser | None = None,
) -> dict[str, Any]:
    """Pure assembly of the discovery topology graph.

    Extracted from the endpoint so it can be unit-tested without the
    full HTTP auth stack. Returns the same {nodes, edges, subnets}
    shape the endpoint exposes.

    When ``current_user`` is supplied the per-user site grant
    (``site_scope_filter``) is applied to BOTH the DiscoveredHost and
    TopologyEdge queries so a site-limited caller never sees sibling-site
    nodes/edges. It is a no-op for super_admin / org_admin.
    """
    import ipaddress

    from app.models.devices import DiscoveredHost, TopologyEdge

    if not is_superuser and not organization_id:
        return {"nodes": [], "edges": [], "subnets": []}

    # 1. Load discovered_hosts
    hq = select(DiscoveredHost).where(DiscoveredHost.deleted_at.is_(None))
    if not is_superuser:
        hq = hq.where(DiscoveredHost.organization_id == organization_id)
    if current_user is not None:
        hq = hq.where(site_scope_filter(current_user, DiscoveredHost.site_id))
    if site_id:
        hq = hq.where(DiscoveredHost.site_id == site_id)
    if not include_adopted:
        hq = hq.where(DiscoveredHost.is_adopted.is_(False))
    hq = hq.where(DiscoveredHost.ignored.is_(False))
    hq = hq.order_by(DiscoveredHost.last_seen.desc()).limit(limit)
    hosts = (await session.execute(hq)).scalars().all()

    # 2. Load site subnets so we can group hosts by claimed CIDR
    site_ids = {h.site_id for h in hosts}
    sites_by_id: dict[UUID, Site] = {}
    if site_ids:
        sq = select(Site).where(Site.id.in_(site_ids), Site.deleted_at.is_(None))
        for s in (await session.execute(sq)).scalars().all():
            sites_by_id[s.id] = s

    # 3. Build subnet network list for membership checks
    site_networks: list[tuple[Any, str, str]] = []
    seen_subnet_keys: set[str] = set()
    subnet_summary: list[dict[str, Any]] = []
    for s in sites_by_id.values():
        for sub in s.subnets or []:
            cidr = (sub or {}).get("cidr")
            if not cidr:
                continue
            try:
                network = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            key = f"{s.id}:{cidr}"
            if key in seen_subnet_keys:
                continue
            seen_subnet_keys.add(key)
            label = (sub or {}).get("name") or cidr
            site_networks.append((network, key, label))
            subnet_summary.append(
                {
                    "id": key,
                    "cidr": cidr,
                    "label": label,
                    "site_id": str(s.id),
                    "site_name": s.name,
                    "vlan_id": (sub or {}).get("vlan_id"),
                    "host_count": 0,
                }
            )
    site_networks.sort(key=lambda t: -t[0].prefixlen)

    def _subnet_for_ip(ip: str) -> str | None:
        try:
            target = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for network, key, _label in site_networks:
            if target in network:
                return key
        return None

    # 4. Build nodes
    nodes: list[dict[str, Any]] = []
    subnet_counts: dict[str, int] = {}
    host_to_subnet: dict[str, str] = {}
    for h in hosts:
        subnet_key = _subnet_for_ip(h.ip_address)
        if subnet_key:
            subnet_counts[subnet_key] = subnet_counts.get(subnet_key, 0) + 1
            host_to_subnet[str(h.id)] = subnet_key
        nodes.append(
            {
                "id": str(h.id),
                "type": "host",
                "ip_address": h.ip_address,
                "mac_address": h.mac_address,
                "hostname": h.hostname,
                "vendor": h.vendor,
                "device_type": h.device_type,
                "discovered_via": h.discovered_via or [],
                "is_adopted": h.is_adopted,
                "adopted_device_id": str(h.adopted_device_id) if h.adopted_device_id else None,
                "site_id": str(h.site_id),
                "subnet_id": subnet_key,
                "last_seen": h.last_seen.isoformat() if h.last_seen else None,
            }
        )
    for s_entry in subnet_summary:
        s_entry["host_count"] = subnet_counts.get(s_entry["id"], 0)
        nodes.append(
            {
                "id": s_entry["id"],
                "type": "subnet",
                "cidr": s_entry["cidr"],
                "label": s_entry["label"],
                "site_id": s_entry["site_id"],
                "site_name": s_entry["site_name"],
                "vlan_id": s_entry["vlan_id"],
                "host_count": s_entry["host_count"],
            }
        )

    # 5. Build edges — virtual host→subnet + real LLDP/CDP
    edges: list[dict[str, Any]] = []
    for host_id, subnet_id in host_to_subnet.items():
        edges.append(
            {
                "id": f"virt-{host_id}-{subnet_id}",
                "source": host_id,
                "target": subnet_id,
                "type": "subnet_member",
            }
        )

    now = datetime.now(UTC)
    eq = select(TopologyEdge).where(
        TopologyEdge.deleted_at.is_(None),
        # A cable that was moved left its old link on the map for good (E1107).
        or_(
            TopologyEdge.last_seen >= now - LINK_HEARD_WITHIN,
            and_(
                TopologyEdge.discovered_by_agent_id.is_(None),
                TopologyEdge.last_seen >= now - LINK_SCANNED_WITHIN,
            ),
        ),
    )
    if not is_superuser:
        eq = eq.where(TopologyEdge.organization_id == organization_id)
    if current_user is not None:
        eq = eq.where(site_scope_filter(current_user, TopologyEdge.site_id))
    if site_id:
        eq = eq.where(TopologyEdge.site_id == site_id)
    eq = eq.order_by(TopologyEdge.last_seen.desc()).limit(limit)
    edge_rows = (await session.execute(eq)).scalars().all()
    for e in without_the_second_protocol(edge_rows):
        local_node_id = f"agent-iface:{e.local_interface}"
        edges.append(
            {
                "id": str(e.id),
                "source": local_node_id,
                "target": e.neighbor_chassis_id,
                "protocol": e.protocol,
                # ``source`` is the same for the eth0 of two agents: this tells them apart
                # (E858). None for a link that no agent reported.
                "agent_id": str(e.discovered_by_agent_id) if e.discovered_by_agent_id else None,
                "local_interface": e.local_interface,
                "neighbor_system_name": e.neighbor_system_name,
                "neighbor_port_id": e.neighbor_port_id,
                "vlan_id": e.vlan_id,
                "neighbor_device_id": str(e.neighbor_device_id) if e.neighbor_device_id else None,
                "last_seen": e.last_seen.isoformat() if e.last_seen else None,
                "type": e.protocol or "lldp",
            }
        )

    return {
        "nodes": nodes,
        "edges": edges,
        "subnets": [s for s in subnet_summary if s["host_count"] > 0],
    }


@router.get(
    "/topology",
    response_model=dict[str, Any],
    summary="Agent-discovered topology graph (nodes + edges + subnet groups)",
)
async def get_discovery_topology(
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:run"))],
    site_id: UUID | None = Query(None, description="Filter by site"),
    include_adopted: bool = Query(
        True,
        description="Include adopted discovered_hosts (linked to Device rows)",
    ),
    limit: int = Query(500, ge=1, le=2000),
) -> Any:
    """Assemble a render-ready topology graph from agent discoveries.

    Returns three layers:
    - **nodes** — DiscoveredHost rows + one synthetic "subnet" node per
      site CIDR. Hosts attach to their subnet via a virtual edge so
      React Flow can group visually.
    - **edges** — real LLDP/CDP rows from devices.topology_edges + the
      virtual subnet-member edges.
    - **subnets** — detected subnet groupings with cidr/label/host count.

    Each host node carries is_adopted, vendor, hostname, mac,
    discovered_via so the FE can color/style. Capped at 500 by default.
    """
    return await build_discovery_topology(
        session,
        organization_id=current_user.organization_id,
        site_id=site_id,
        include_adopted=include_adopted,
        is_superuser=is_unscoped_superuser(current_user),
        limit=limit,
        current_user=current_user,
    )


class _TopologyEdgeIn(BaseModel):
    """One LLDP/CDP edge captured by a GUI-mode agent's brief sniff."""

    local_interface: str = Field(..., min_length=1, max_length=64)
    neighbor_chassis_id: str = Field(..., min_length=1, max_length=64)
    neighbor_port_id: str = Field(..., min_length=1, max_length=64)
    protocol: str = Field(default="lldp", max_length=8)
    neighbor_system_name: str | None = Field(None, max_length=255)
    neighbor_chassis_subtype: str | None = Field(None, max_length=16)
    neighbor_port_subtype: str | None = Field(None, max_length=16)
    neighbor_port_description: str | None = Field(None, max_length=255)
    neighbor_system_description: str | None = Field(None, max_length=2000)
    neighbor_capabilities: list[str] | None = None
    neighbor_mgmt_address: str | None = Field(None, max_length=45)
    vlan_id: int | None = Field(None, ge=1, le=4094)

    @field_validator("neighbor_mgmt_address", mode="before")
    @classmethod
    def _as_address(cls, value: Any) -> Any:
        from app.services.agent_topology import neighbor_address

        return neighbor_address(value)


class _TopologyEdgesRequest(BaseModel):
    site_id: UUID
    edges: list[_TopologyEdgeIn] = Field(..., min_length=1, max_length=500)
    _left_out: int = PrivateAttr(default=0)

    @model_validator(mode="wrap")
    @classmethod
    def _count_the_bad_ones(cls, data: Any, handler: ModelWrapValidatorHandler[Self]) -> Self:
        """How many neighbours were left out, for the answer."""
        request = handler(data)
        sent = data.get("edges") if isinstance(data, dict) else None
        if isinstance(sent, list):
            request._left_out = len(sent) - len(request.edges)
        return request

    @field_validator("edges", mode="before")
    @classmethod
    def _without_the_bad_ones(cls, edges: Any) -> Any:
        """One neighbour whose texts do not fit does not cost the others of a scan (E1134).
        It is named in the log; a request with nothing right in it is refused as before."""
        if not isinstance(edges, list) or len(edges) > 500:
            return edges
        good: list[Any] = []
        for number, edge in enumerate(edges, 1):
            try:
                good.append(_TopologyEdgeIn.model_validate(edge))
            except ValidationError as exc:
                name = edge.get("neighbor_chassis_id") if isinstance(edge, dict) else None
                logger.warning(
                    "Topology edge %d of %d (neighbour %.100r) was left out: %s",
                    number,
                    len(edges),
                    name,
                    "; ".join(
                        f"{'.'.join(map(str, error['loc']))}: {error['msg']}"
                        for error in exc.errors()
                    ),
                )
        return good or edges


@router.post(
    "/topology-edges/batch",
    summary="Agent → backend: batch push LLDP/CDP edges (GUI mode)",
)
async def push_topology_edges(
    payload: _TopologyEdgesRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    current_user: Annotated[CurrentUser, Depends(require_permissions("discovery:write"))],
) -> Any:
    """Companion to POST /discovery/results for the LLDP path.

    The GUI agent can't use the WS topology_update channel (it doesn't
    keep a long-lived WS connection), so this REST endpoint accepts a
    batch of edges captured during a brief sniff window. Same
    org-scoping + upsert logic the WS handler uses; just delivered
    over REST.
    """
    from app.services.agent_topology import upsert_topology_edges_batch
    from app.services.discovered_hosts import plain_from_agent

    site_q = await session.execute(
        select(Site).where(Site.id == payload.site_id, Site.deleted_at.is_(None))
    )
    site = site_q.scalar_one_or_none()
    if not site:
        raise HTTPException(404, "Site not found")
    if not is_unscoped_superuser(current_user):
        if site.organization_id != current_user.organization_id:
            raise HTTPException(404, "Site not found")

    # Per-user site grant: a site-limited caller must hold this site.
    assert_can_access_site(current_user, site.id, detail="Site not found")

    # A neighbour wrote these texts. What identifies an edge must be left after the cleaning.
    edges = [
        edge
        for edge in (plain_from_agent(e.model_dump()) for e in payload.edges)
        if edge["local_interface"] and edge["neighbor_chassis_id"] and edge["neighbor_port_id"]
    ]

    # Single existing-row query + one flush for the whole batch
    # — replaces the previous 2×N per-edge round trips.
    created, updated = await upsert_topology_edges_batch(
        session,
        site_id=payload.site_id,
        organization_id=site.organization_id,
        edges=edges,
        discovered_by_agent_id=None,
    )

    await session.commit()
    return {
        "created": created,
        "updated": updated,
        # Those that did not fit, and those with nothing left after the cleaning
        "skipped": payload._left_out + len(payload.edges) - len(edges),
        "site_id": str(payload.site_id),
    }


# ===========================================
# Background Task Helpers
# ===========================================


async def _run_discovery_task(controller_id: UUID):
    # SECURITY/CORRECTNESS: open a FRESH session here. These helpers run from
    # FastAPI BackgroundTasks AFTER the response is sent, at which point the
    # request-scoped Depends(get_session) session has already been committed
    # and CLOSED (get_session's `async with` exits when the request ends).
    # Reusing it raised on first use and silently failed the discovery run.
    from app.db import async_session_factory

    async with async_session_factory() as session:
        try:
            discovery_service = DiscoveryService(session)
            await discovery_service.discover_controller(controller_id)
        except Exception as e:
            logger.error("Background discovery failed for %s: %s", controller_id, e)


async def _run_site_discovery_task(site_id: UUID):
    from app.db import async_session_factory

    async with async_session_factory() as session:
        try:
            discovery_service = DiscoveryService(session)
            await discovery_service.discover_all(site_id=site_id)
        except Exception as e:
            logger.error("Background site discovery failed for %s: %s", site_id, e)


async def _run_all_discovery_task(
    site_id: UUID | None,
    organization_id: UUID | None = None,
    site_ids: list[UUID] | None = None,
):
    from app.db import async_session_factory

    async with async_session_factory() as session:
        try:
            discovery_service = DiscoveryService(session)
            await discovery_service.discover_all(
                site_id=site_id,
                organization_id=organization_id,
                site_ids=site_ids,
            )
        except Exception as e:
            logger.error("Background full discovery failed: %s", e)
