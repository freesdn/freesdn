# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Durable, read-only observation of acknowledged Proxmox operations.

The staging status records dispatch, not provider completion. This observer
never calls an applier, retries a write, or infers success from missing history.
Provider error text is deliberately not copied into the public observation:
task logs can contain URLs, credentials and guest-controlled output.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.validation import validate_upid
from app.db.session import CelerySessionLocal
from app.models.core import Controller, Site
from app.models.staging import AdapterPendingChange
from app.services.adapter_proxmox_vm import build_proxmox_adapter

# PVE::UPID::decode accepts an extended pstart for hosts with long uptime.
# Keep URL metacharacters excluded; API-token principals contain '!'.
_UPID = re.compile(
    r"UPID:([A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?):"
    r"[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8,9}:[0-9A-Fa-f]{8}:"
    r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.@-]*:[A-Za-z0-9_.@!-]+:"
)
_TERMINAL = {"succeeded", "warnings", "failed"}
# These adapters return a raw task ID instead of an explicit {upid: ...} slot.
# Even vzdump's synchronous "OK" can mean no matching VM was backed up; it
# must not be mistaken for an observed completed backup.
_REQUIRED_TASK_FEATURES = {
    "proxmox.storage.delete_volume",
    "proxmox.storage.upload",
    "proxmox.vm.create",
    "proxmox.container.create",
    "proxmox.snapshot.create",
    "proxmox.snapshot.delete",
    "proxmox.snapshot.rollback",
    "proxmox.backup.run",
    "proxmox.backup.restore",
    "proxmox.vm.destroy",
    "proxmox.container.destroy",
    "proxmox.vm.clone",
    "proxmox.vm.migrate",
    "proxmox.container.clone",
    "proxmox.container.migrate",
    *(
        f"proxmox.vm.{action}"
        for action in ("start", "stop", "shutdown", "reboot", "suspend", "resume")
    ),
    *(f"proxmox.container.{action}" for action in ("start", "stop", "shutdown", "reboot")),
}


#: Migrations to another cluster that the request itself made (``HypervisorService``). Proxmox
#: copies the guest in a task that goes on after the request, as for a staged one; the row stayed
#: "applied" when that task failed, and no guard saw it (E914).
DIRECT_MIGRATION_FEATURES = frozenset(
    {"direct.hypervisor.vm.remote_migrate", "direct.hypervisor.container.remote_migrate"}
)
REMOTE_MIGRATION_FEATURES = DIRECT_MIGRATION_FEATURES | {
    "proxmox.vm.remote_migrate",
    "proxmox.container.remote_migrate",
}


def is_followed(feature: str) -> bool:
    """Whether the task of a change of this feature is followed, and the guards see it."""
    return feature.startswith("proxmox.") or feature in DIRECT_MIGRATION_FEATURES


def followed_changes() -> ColumnElement[bool]:
    """:func:`is_followed` for a query."""
    return or_(
        AdapterPendingChange.feature.startswith("proxmox."),
        AdapterPendingChange.feature.in_(sorted(DIRECT_MIGRATION_FEATURES)),
    )


#: How long after a read that settled nothing the task is read again.
_READ_AGAIN = timedelta(minutes=5)
#: And after the first one that got no answer. The guest takes no other change meanwhile: a
#: snapshot was done, and one slow answer held its guest for five minutes more (E1658).
_READ_SOON = timedelta(minutes=1)


def awaits_second_read(change: AdapterPendingChange) -> bool:
    """Whether a read of this task failed and the one that counts is still to come (E981).

    One lost answer says nothing about a restore that runs for hours: resolved then, it no
    longer holds its guest or a node restart back. Nor do two, a minute apart: the third
    read, five minutes later, settles it. Bounded, as the next read may never come: no
    worker runs, or the cluster stopped answering and is not asked.
    """
    task = change.provider_task or {}
    if task.get("failed_reads") not in (1, 2):
        return False
    return datetime.now(UTC) - datetime.fromisoformat(task["checked_at"]) < 2 * _READ_AGAIN


def task_node(upid: Any) -> str | None:
    if not isinstance(upid, str) or len(upid) > 512:
        return None
    match = _UPID.fullmatch(upid)
    if not match or ".." in upid:
        return None
    validate_upid(upid)
    return match[1]


def accepted_task(feature: str, response: dict[str, Any]) -> dict[str, Any] | None:
    """Extract only the adapter's task slot, never nested guest output."""
    if not is_followed(feature):
        return None
    data = response.get("data", response)
    if feature == "proxmox.firewall.operation":
        if isinstance(data, dict) and data.get("firewall_operation") in (
            "create",
            "update",
            "delete",
            "move",
            "options",
        ):
            return {"status": "pending", "detail": "firewall_awaiting_configuration_readback"}
        return {"status": "unknown", "detail": "invalid_firewall_acknowledgement"}
    if feature == "proxmox.cluster.task_stop":
        upid = data.get("task_stop") if isinstance(data, dict) else None
        node = task_node(upid)
        if node and isinstance(data, dict) and data.get("node") == node:
            return {
                "id": upid,
                "node": node,
                "status": "pending",
                "detail": "task_stop_awaiting_observation",
            }
        return {"status": "unknown", "detail": "invalid_task_stop_acknowledgement"}
    candidate = data.get("upid") if isinstance(data, dict) else data
    explicit_task = isinstance(data, dict) and "upid" in data
    node = task_node(candidate)
    if node:
        return {"id": candidate, "node": node, "status": "pending"}
    if feature == "proxmox.backup.job":
        if isinstance(data, dict) and data.get("backup_job") in ("create", "update", "delete"):
            return {"status": "pending", "detail": "backup_job_awaiting_configuration_readback"}
        return {"status": "unknown", "detail": "invalid_backup_job_acknowledgement"}
    from app.services.hypervisor_certificates import ACTIONS as CERTIFICATE_ACTIONS
    from app.services.hypervisor_certificates import FEATURES as CERTIFICATE_FEATURES

    if feature in CERTIFICATE_FEATURES:
        action = data.get("certificate_operation") if isinstance(data, dict) else None
        if action in ("upload", "delete") and CERTIFICATE_ACTIONS[action][0] == feature:
            return {"status": "pending", "detail": "certificate_awaiting_readback"}
        return {"status": "unknown", "detail": "invalid_certificate_acknowledgement"}
    from app.services.hypervisor_cluster_operations import ACTIONS, FEATURES, NODE_POWER_MANUAL

    if feature in FEATURES:
        action = data.get("cluster_operation") if isinstance(data, dict) else None
        if isinstance(action, str) and action in ACTIONS and ACTIONS[action][0] == feature:
            if not action.startswith("node."):
                return {"status": "pending", "detail": "ha_configuration_awaiting_readback"}
            assert isinstance(data, dict)
            manual = data.get("node_power_observation")
            if manual is None:
                return {"status": "pending", "detail": "node_power_awaiting_readback"}
            if (
                action == "node.shutdown"
                and isinstance(manual, str)
                and manual in NODE_POWER_MANUAL
            ):
                return {"status": "unknown", "detail": NODE_POWER_MANUAL[manual]}
        return {"status": "unknown", "detail": "invalid_cluster_acknowledgement"}
    from app.services.hypervisor_guest_changes import accepted_readback

    verified = accepted_readback(feature, data)
    if verified is not None:
        return verified
    if (
        feature in _REQUIRED_TASK_FEATURES
        or explicit_task
        or (isinstance(candidate, str) and candidate.startswith("UPID:"))
    ):
        # The provider accepted HTTP, but did not give a usable task handle.
        # Retain uncertainty without persisting untrusted content as an ID.
        return {"status": "unknown", "detail": "invalid_task_id"}
    return None


MIGRATION_FEATURES = frozenset({"proxmox.vm.migrate", "proxmox.container.migrate"})
# Proxmox's HA manager takes a queued request on its next round (about 10 s).
_HA_SETTLE = timedelta(seconds=60)


async def _migration_readback(
    adapter: Any, change: AdapterPendingChange, now: datetime
) -> dict[str, Any]:
    """Where the guest is once its migrate task finished.

    A finished task is not proof the guest moved, as for creation, deletion and guest
    changes: for an HA resource the task hands the request to Proxmox's HA manager, which
    moves the guest on a later round, or not. (On VE 9.3 a request an HA rule forbids
    already fails the task: "ha-manager migrate vm:201 pve2 failed: exit code 2", lab
    2026-12-07.) So success needs the guest on the target node; while HA is still moving it
    (or has not had its round yet) the observation keeps running.
    """
    payload = change.payload or {}
    target = payload.get("target")
    # The guest the migration moved, chosen as both appliers chose it (`_coerce_vmid`:
    # the row's target first, then the payload): a request carrying two different ids
    # was verified against the payload's guest while the other one was moved (gate 02
    # follow-up).
    candidate = change.target_id if change.target_id is not None else payload.get("vmid")
    try:
        vmid = str(int(str(candidate))) if candidate is not None else ""
    except ValueError:
        vmid = ""
    result = await adapter.get_cluster_resources("vm")
    rows = result.data if result.success and isinstance(result.data, list) else []
    row = next((r for r in rows if isinstance(r, dict) and str(r.get("vmid")) == vmid), None)
    if not isinstance(target, str) or not vmid or row is None:
        return {"status": "unknown", "detail": "guest_location_not_verified"}
    node = row.get("node")
    if not isinstance(node, str) or not node:
        # A listed guest that does not say where it is has an unreadable location, not
        # a wrong one.
        return {"status": "unknown", "detail": "guest_location_not_verified"}
    if node == target:
        return {}
    if row.get("hastate") in {"migrate", "relocate"} or (
        change.applied_at is not None and now - change.applied_at < _HA_SETTLE
    ):
        return {"status": "running", "detail": "migration_in_progress"}
    return {"status": "failed", "detail": "guest_not_on_target_node"}


async def observe_task(session: AsyncSession, change: AdapterPendingChange) -> None:
    """Observe one locked row; caller commits the result before releasing it."""
    now = datetime.now(UTC)
    previous = change.provider_task or {}
    if previous.get("status") in _TERMINAL:
        change.provider_task_next_poll_at = None
        return
    observation: dict[str, Any] = {
        "id": previous.get("id"),
        "node": previous.get("node"),
        "status": "unknown",
        "checked_at": now.isoformat(),
        "detail": "observation_unavailable",
    }
    ended = False
    upid = previous.get("id")
    node = task_node(upid)
    from app.services.hypervisor_backup_jobs import is_reviewed_backup_job
    from app.services.hypervisor_certificates import is_reviewed_certificate
    from app.services.hypervisor_cluster_operations import is_reviewed_cluster_operation
    from app.services.hypervisor_creation import is_reviewed_creation
    from app.services.hypervisor_deletion import is_reviewed_deletion
    from app.services.hypervisor_firewall_operations import is_reviewed_firewall
    from app.services.hypervisor_guest_changes import is_reviewed_guest_change
    from app.services.hypervisor_storage_operations import is_reviewed_storage
    from app.services.hypervisor_task_control import is_reviewed_task_stop

    firewall = is_reviewed_firewall(change)
    task_stop = is_reviewed_task_stop(change)
    backup_job = is_reviewed_backup_job(change)
    storage_operation = is_reviewed_storage(change)
    certificate = is_reviewed_certificate(change)
    cluster_operation = is_reviewed_cluster_operation(change)
    creation = is_reviewed_creation(change)
    deletion = is_reviewed_deletion(change)
    guest_change = is_reviewed_guest_change(change)
    from app.services.hypervisor_cluster_operations import (
        NODE_POWER_FEATURES,
        NODE_POWER_MANUAL,
        NODE_POWER_WINDOW,
    )

    node_power = cluster_operation and change.feature in NODE_POWER_FEATURES
    if node_power and previous.get("detail") in NODE_POWER_MANUAL.values():
        # A shutdown no other node can report: nothing to ask, the operator verifies it.
        change.provider_task_next_poll_at = None
        return
    has_task = isinstance(upid, str) and node is not None and previous.get("node") == node
    if (
        not has_task
        and not guest_change
        and not cluster_operation
        and not certificate
        and not backup_job
        and not task_stop
        and not firewall
    ):
        observation.update(id=None, node=None, detail="invalid_task_id")
        change.provider_task = observation
        change.provider_task_next_poll_at = None
        return

    # Freeze target ownership while using its credentials. A reassigned,
    # deleted, inactive or cross-tenant controller must receive no request.
    target = (
        await session.execute(
            select(Controller, Site)
            .join(Site, Site.id == Controller.site_id)
            .where(Controller.id == change.controller_id)
            .with_for_update(read=True, of=(Controller, Site))
        )
    ).one_or_none()
    if (
        target is None
        or target.Controller.controller_type not in ("proxmox", "pve")
        or target.Controller.deleted_at is not None
        or not target.Controller.is_active
        or not target.Controller.sync_enabled
        or target.Site.deleted_at is not None
        or not target.Site.is_active
        or target.Site.organization_id != change.organization_id
        # The /gateway-proxmox-* routes stage cluster-scoped changes without a site,
        # so they stay bound to the controller's organization; a change staged with a
        # site still needs the controller in that site. Requiring the site for both
        # left every task from those routes "unknown" for good, and the guest guard
        # then refused every later change to that guest (lab VE 9.3, 2026-12-07).
        or (change.site_id is not None and target.Site.id != change.site_id)
    ):
        observation["detail"] = "target_unavailable_or_scope_changed"
    else:
        # One request group per cluster across every poller and process
        # (app/core/device_slot.py), and nothing while the shared breaker says
        # the cluster stopped answering (the health check probes it; this
        # observer only peeks). A skipped observation changes nothing and is
        # retried shortly; it is not "observation unavailable".
        from app.core.device_breaker import CLOSED, controller_breaker, controller_key
        from app.core.device_poll import device_poll
        from app.core.device_slot import controller_slot_key

        skip: timedelta | None = None
        if controller_breaker.peek(controller_key(target.Controller.id)) != CLOSED:
            skip = timedelta(minutes=5)
        else:
            async with device_poll(
                slot_key=controller_slot_key(target.Controller),
                breaker=None,
                breaker_key=None,
                holder="Proxmox task observer",
            ) as turn:
                if turn.skipped:
                    skip = timedelta(seconds=60)
                else:
                    adapter = None
                    try:
                        # Includes authentication, GET retries and disconnect. The outer
                        # worker deadline is a second bound; cancellation only loses a GET.
                        async with asyncio.timeout(10):
                            adapter = await build_proxmox_adapter(target.Controller)
                            if firewall:
                                from app.services.hypervisor_firewall_operations import (
                                    readback as firewall_readback,
                                )

                                observation.update(await firewall_readback(adapter, change))
                                result = None
                            elif task_stop:
                                from app.services.hypervisor_task_control import (
                                    readback as task_stop_readback,
                                )

                                observation.update(await task_stop_readback(adapter, change))
                                result = None
                            elif backup_job:
                                from app.services.hypervisor_backup_jobs import (
                                    readback as backup_job_readback,
                                )

                                observation.update(await backup_job_readback(adapter, change))
                                result = None
                            elif certificate and not has_task:
                                from app.services.hypervisor_certificates import (
                                    readback as certificate_readback,
                                )

                                observation.update(
                                    await certificate_readback(adapter, change, None)
                                )
                                result = None
                            elif cluster_operation:
                                from app.services.hypervisor_cluster_operations import (
                                    readback as cluster_readback,
                                )

                                observation.update(await cluster_readback(adapter, change))
                                result = None
                            elif not has_task:
                                from app.services.hypervisor_guest_changes import (
                                    readback,
                                    validated_plan,
                                )

                                observation.update(await readback(adapter, validated_plan(change)))
                                result = None
                            else:
                                assert isinstance(node, str) and isinstance(upid, str)
                                result = await adapter.get_task_status(node, upid)
                            if result is not None and result.success and result.data is not None:
                                task = result.data
                                ended = task.status == "stopped"
                                if task.upid != upid or task.node != node:
                                    observation["detail"] = "task_identity_mismatch"
                                elif task.status == "running":
                                    observation.update(status="running", detail=None)
                                elif task.status == "stopped" and task.exitstatus:
                                    if task.exitstatus == "OK":
                                        observation.update(status="succeeded", detail=None)
                                    elif re.fullmatch(r"WARNINGS: [0-9]+", task.exitstatus):
                                        observation.update(
                                            status="warnings", detail="provider_warnings"
                                        )
                                    elif (
                                        task.exitstatus == "unexpected status"
                                        or task.exitstatus.startswith(
                                            "unable to get last line from task log"
                                        )
                                    ):
                                        observation["detail"] = "provider_result_unavailable"
                                    else:
                                        observation.update(
                                            status="failed", detail="provider_task_failed"
                                        )
                                else:
                                    observation["detail"] = "provider_result_unavailable"
                                if storage_operation and observation["status"] == "failed":
                                    observation.update(
                                        status="unknown", detail="storage_provider_task_failed"
                                    )
                                if storage_operation and observation["status"] in {
                                    "succeeded",
                                    "warnings",
                                }:
                                    from app.services.hypervisor_storage_operations import (
                                        readback as storage_readback,
                                    )

                                    had_warnings = observation["status"] == "warnings"
                                    observation.update(
                                        status="unknown", detail="storage_state_not_verified"
                                    )
                                    assert isinstance(upid, str)
                                    observation.update(
                                        await storage_readback(adapter, change, upid)
                                    )
                                    if had_warnings and observation["status"] == "succeeded":
                                        observation.update(
                                            status="warnings",
                                            detail="storage_verified_with_warnings",
                                        )
                                if certificate and observation["status"] == "failed":
                                    # ACME may fail after installing files but before proxy
                                    # reload/revocation completes. Do not unlock a blind retry.
                                    observation.update(
                                        status="unknown", detail="certificate_provider_task_failed"
                                    )
                                if certificate and observation["status"] in {
                                    "succeeded",
                                    "warnings",
                                }:
                                    from app.services.hypervisor_certificates import (
                                        readback as certificate_readback,
                                    )

                                    had_warnings = observation["status"] == "warnings"
                                    observation.update(
                                        status="unknown", detail="certificate_not_verified"
                                    )
                                    observation.update(
                                        await certificate_readback(adapter, change, upid)
                                    )
                                    if had_warnings and observation["status"] == "succeeded":
                                        observation.update(
                                            status="warnings",
                                            detail="certificate_endpoint_verified_with_warnings",
                                        )
                                if creation and observation["status"] == "succeeded":
                                    from app.services.hypervisor_creation import (
                                        readback as creation_readback,
                                    )

                                    assert isinstance(upid, str)
                                    observation.update(
                                        status="unknown", detail="guest_creation_not_verified"
                                    )
                                    observation.update(
                                        await creation_readback(adapter, change, upid)
                                    )
                                if deletion and observation["status"] == "succeeded":
                                    from app.services.hypervisor_deletion import (
                                        readback as deletion_readback,
                                    )

                                    observation.update(
                                        status="unknown", detail="guest_absence_not_verified"
                                    )
                                    assert isinstance(upid, str)
                                    observation.update(
                                        await deletion_readback(adapter, change, upid)
                                    )
                                if guest_change and observation["status"] == "succeeded":
                                    from app.services.hypervisor_guest_changes import (
                                        readback,
                                        validated_plan,
                                    )

                                    # A completed provider task is insufficient if the intended
                                    # state cannot be verified. Failure here must reset success.
                                    observation.update(
                                        status="unknown", detail="guest_state_not_verified"
                                    )
                                    observation.update(
                                        await readback(adapter, validated_plan(change))
                                    )
                                if change.feature in MIGRATION_FEATURES and observation[
                                    "status"
                                ] in {
                                    "succeeded",
                                    "warnings",
                                }:
                                    # The task ending is not the guest moving. Unverified until
                                    # the guest is seen on the target node, so a location read
                                    # that raises or runs out of time keeps the row observed
                                    # (polled again) instead of leaving success in place.
                                    had_warnings = observation["status"] == "warnings"
                                    observation.update(
                                        status="unknown", detail="guest_location_not_verified"
                                    )
                                    located = await _migration_readback(adapter, change, now)
                                    if located:
                                        observation.update(located)
                                    elif had_warnings:
                                        observation.update(
                                            status="warnings", detail="provider_warnings"
                                        )
                                    else:
                                        observation.update(status="succeeded", detail=None)
                    except Exception:
                        # Missing history, permissions, timeout and malformed provider data
                        # all mean unobserved, never failed or successful execution.
                        observation["detail"] = "observation_unavailable"
                    finally:
                        if adapter is not None:
                            with contextlib.suppress(Exception):
                                async with asyncio.timeout(2):
                                    await adapter.disconnect()
        if skip is not None:
            watched = NODE_POWER_WINDOW if node_power else timedelta(days=7)
            if change.applied_at is None or now - change.applied_at <= watched:
                change.provider_task_next_poll_at = now + skip
                return
            # Seven days without one observation: the expiry below applies,
            # exactly as after a failed observation.

    if observation["status"] in _TERMINAL:
        observation["finished_at"] = now.isoformat()
        change.provider_task_next_poll_at = None
    elif node_power and (change.applied_at is None or now - change.applied_at > NODE_POWER_WINDOW):
        # Project decision 2026-12-08: no answer within about 15 minutes leaves the row
        # unknown, as before node power was observed; the operator resolves it.
        observation.update(status="unknown", detail="node_power_requires_manual_verification")
        change.provider_task_next_poll_at = None
    elif node_power:
        # A node going down or coming back answers nothing for a while (even the API,
        # when it is the node FreeSDN talks to): look again shortly, whatever was seen.
        change.provider_task_next_poll_at = now + timedelta(seconds=30)
    elif observation["status"] == "running":
        change.provider_task_next_poll_at = now + timedelta(seconds=30)
    elif change.applied_at is not None and now - change.applied_at > timedelta(days=7):
        # Do not poll missing/expired history forever. Keep the uncertainty
        # visible for manual verification; long-running observed tasks continue.
        if guest_change or certificate:
            # A saved-but-inactive configuration must not become an unresolvable
            # pending row when automatic observation expires.
            observation["status"] = "unknown"
        observation["detail"] = "manual_verification_required"
        change.provider_task_next_poll_at = None
    else:
        change.provider_task_next_poll_at = now + _READ_AGAIN
        if has_task and not ended and observation["detail"] == "observation_unavailable":
            # Counted in a row: a read that succeeds starts over. Not when the task was read
            # as ended and only the check of what it did failed: it cannot still be running.
            observation["failed_reads"] = previous.get("failed_reads", 0) + 1
            if observation["failed_reads"] == 1:
                change.provider_task_next_poll_at = now + _READ_SOON
    change.provider_task = observation


async def poll_due_tasks() -> dict[str, int]:
    """Bounded work with DB claims; multiple workers safely skip locked rows."""
    polled = 0
    deadline = time.monotonic() + 40
    while polled < 20 and time.monotonic() < deadline:
        async with CelerySessionLocal() as session:
            change = (
                await session.execute(
                    select(AdapterPendingChange)
                    .where(
                        AdapterPendingChange.status == "applied",
                        followed_changes(),
                        AdapterPendingChange.provider_task_next_poll_at <= datetime.now(UTC),
                    )
                    .order_by(
                        AdapterPendingChange.provider_task_next_poll_at, AdapterPendingChange.id
                    )
                    .limit(1)
                    .with_for_update(skip_locked=True)
                    .execution_options(populate_existing=True)
                )
            ).scalar_one_or_none()
            if change is None:
                break
            await observe_task(session, change)
            await session.commit()
            polled += 1
    return {"polled": polled}
