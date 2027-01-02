# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Reviewed node power and HA configuration changes with durable write claims.

The provider exposes no task IDs or atomic review-digest preconditions for these
commands. Node power completion is observed for a bounded window (project decision
2026-12-08): a reboot is done when the node answers again with a boot time after the
apply, a shutdown when the cluster the controller talks to reports the node offline.
A shutdown nobody else can report (a single node, or the node the controller talks
to) stays for the operator to verify. HA readback proves configuration only, never
failover, quorum preservation or guest health.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterOutcomeUnknownError
from app.adapters.proxmox.adapter import HA_GROUPS_REPLACED, HA_RULES_ABSENT, MISSING_PRIVILEGE
from app.adapters.proxmox.permissions import has_privileges
from app.adapters.validation import validate_upid
from app.core.dependencies import CurrentUser
from app.core.site_access import assert_site_access_for_request
from app.core.url_secrets import reply_text
from app.models.core import Controller, Site
from app.models.staging import AdapterPendingChange
from app.modules.hypervisor.schemas import (
    ClusterOperationRequest,
    ClusterOperationResponse,
    HAGroupCreateRequest,
    HAResourceCreateRequest,
    HARuleRequest,
)
from app.schemas.gateway_vpn import ProviderTaskResponse
from app.services.adapter_preflight_common import confirmation_required, payload_confirmed
from app.services.adapter_proxmox_vm import build_proxmox_adapter, close_proxmox_adapter
from app.services.hypervisor_operations import HypervisorOperationService

ACTIONS = {
    "node.reboot": ("proxmox.node.reboot", "create"),
    "node.shutdown": ("proxmox.node.shutdown", "create"),
    "ha.resource.create": ("proxmox.ha.resource", "create"),
    "ha.resource.delete": ("proxmox.ha.resource", "delete"),
    "ha.group.create": ("proxmox.ha.group", "create"),
    "ha.group.delete": ("proxmox.ha.group", "delete"),
    # Proxmox VE 9 replaced HA groups with HA rules (lab PVE 9.3.1, 2026-12-08).
    "ha.rule.create": ("proxmox.ha.rule", "create"),
    "ha.rule.update": ("proxmox.ha.rule", "update"),
    "ha.rule.delete": ("proxmox.ha.rule", "delete"),
}
FEATURES = {feature for feature, _ in ACTIONS.values()}
NODE_POWER_FEATURES = frozenset({"proxmox.node.reboot", "proxmox.node.shutdown"})
# How long a node reboot or shutdown is watched before the row is left for the operator
# ("about 10-15 minutes", project decision 2026-12-08). A nested lab node reboots in ~2.
NODE_POWER_WINDOW = timedelta(minutes=15)
# A shutdown that no other node can report, and the row detail that says so.
NODE_POWER_MANUAL = {
    "single_node": "single_node_shutdown_requires_manual_verification",
    "connected_node": "connected_node_shutdown_requires_manual_verification",
}
_CONTROL = {"request_id", "force", "confirmed", "expected_digest"}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}")
_NODE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}")
_SID = re.compile(r"(?:vm|ct):[1-9][0-9]{2,8}")
# Proxmox's pve-configid; a rule FreeSDN writes is at most 63 long, one it lists any length.
_RULE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{1,62}")
_RULE_LISTED = re.compile(r"[A-Za-z][A-Za-z0-9_-]+")
# What Proxmox says a guest does: "stopped", "unknown" on a node that does not answer, and
# QEMU's own names for a virtual machine (its RunState).
_GUEST_STATES = frozenset(
    {
        "colo",
        "debug",
        "finish-migrate",
        "guest-panicked",
        "inmigrate",
        "internal-error",
        "io-error",
        "paused",
        "postmigrate",
        "preconfig",
        "prelaunch",
        "restore-vm",
        "running",
        "save-vm",
        "shutdown",
        "stopped",
        "suspended",
        "unknown",
        "watchdog",
    }
)
_KEY = {"resources": "sid", "groups": "group", "rules": "rule"}


def _kind(action: str) -> str:
    return (
        "resources"
        if action.startswith("ha.resource.")
        else ("rules" if action.startswith("ha.rule.") else "groups")
    )


def validate_target(action: str, target: str) -> None:
    pattern = (
        _SID
        if action.startswith("ha.resource.")
        else _RULE
        if action.startswith("ha.rule.")
        else (_NODE if action.startswith("node.") else _NAME)
    )
    if action not in ACTIONS or not isinstance(target, str) or not pattern.fullmatch(target):
        raise HTTPException(400, detail="Invalid cluster operation target")


def is_reviewed_cluster_operation(change: Any) -> bool:
    version = (change.payload or {}).get("cluster_operation_version")
    return change.feature in FEATURES and type(version) is int and version == 1


def validated_plan(change: Any) -> dict[str, Any]:
    raw = change.payload or {}
    try:
        if not is_reviewed_cluster_operation(change):
            raise ValueError("version")
        action, target = raw["action"], raw["target"]
        validate_target(action, target)
        body_type: type[ClusterOperationRequest] = ClusterOperationRequest
        if action == "ha.resource.create":
            body_type = HAResourceCreateRequest
        elif action == "ha.group.create":
            body_type = HAGroupCreateRequest
        elif action in ("ha.rule.create", "ha.rule.update"):
            body_type = HARuleRequest
        options = raw["options"]
        if not isinstance(options, dict) or _CONTROL.intersection(options):
            raise ValueError("options")
        body = body_type(request_id=UUID(int=0), expected_digest=raw["expected_digest"], **options)
        clean = body.model_dump(exclude=_CONTROL)
        if action == "ha.resource.create" and clean["sid"] != target:
            raise ValueError("sid")
        if action == "ha.group.create" and clean["group"] != target:
            raise ValueError("group")
        if body_type is HARuleRequest and clean["rule"] != target:
            raise ValueError("rule")
        plan = {
            "cluster_operation_version": 1,
            "action": action,
            "target": target,
            "expected_digest": body.expected_digest,
            "options": clean,
        }
        if (
            (change.feature, change.operation) != ACTIONS[action]
            or change.target_id != target
            or {k: v for k, v in raw.items() if k != "confirmed"} != plan
        ):
            raise ValueError("contract")
        return plan
    except (ValueError, KeyError, TypeError, AttributeError):
        raise HTTPException(
            400, detail="A reviewed cluster operation plan is required; review legacy intents again"
        ) from None


def _rows(value: Any, key: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or any(
        not isinstance(row, dict) or not isinstance(row.get(key), str) or not row[key]
        for row in value
    ):
        raise HTTPException(502, detail="Cluster review returned malformed inventory")
    if len({row[key] for row in value}) != len(value):
        raise HTTPException(502, detail="Cluster review returned duplicate identities")
    return sorted(value, key=lambda row: row[key])


def _ha_rows(value: Any, kind: str) -> list[dict[str, Any]]:
    key = _KEY[kind]
    rows = _rows(value, key)
    pattern = {"resources": _SID, "groups": _NAME, "rules": _RULE_LISTED}[kind]
    if any(not pattern.fullmatch(row[key]) for row in rows):
        raise HTTPException(502, detail="HA configuration returned invalid identities")
    return rows


def _flag(value: Any) -> bool:
    if value in (None, "", 0, "0"):
        return False
    if value in (1, "1"):
        return True
    raise HTTPException(502, detail="HA configuration returned malformed rules")


def _rule_view(row: dict[str, Any]) -> dict[str, Any]:
    """A rule as Proxmox lists it, in a stable form. Its ``digest`` and ``order`` are left
    out, and its resources and nodes sorted: Proxmox lists a storage's content types in
    a different order on each read (lab, 2026-12-08), so no list order is trusted."""
    nodes = []
    for item in str(row.get("nodes") or "").split(","):
        name, _, priority = item.strip().partition(":")
        if name:
            if not _NODE.fullmatch(name) or (priority and not priority.isdigit()):
                raise HTTPException(502, detail="HA configuration returned malformed rules")
            nodes.append({"node": name, "priority": int(priority) if priority else None})
    return {
        "rule": row["rule"],
        "type": str(row.get("type") or ""),
        "resources": sorted(
            sid for sid in (r.strip() for r in str(row.get("resources") or "").split(",")) if sid
        ),
        "nodes": sorted(nodes, key=lambda n: n["node"]),
        "affinity": str(row.get("affinity") or "positive"),
        "strict": _flag(row.get("strict")),
        "disabled": _flag(row.get("disable")),
        "comment": str(row.get("comment") or ""),
    }


def _planned_rule(options: dict[str, Any]) -> dict[str, Any]:
    return {
        "rule": options["rule"],
        "type": options["type"],
        "resources": sorted(options["resources"]),
        "nodes": sorted(options["nodes"], key=lambda n: n["node"]),
        "affinity": options["affinity"],
        "strict": options["strict"],
        "disabled": options["disabled"],
        "comment": options["comment"],
    }


async def _require_whole_task_list(adapter: Any, node: str) -> None:
    """Proxmox does not refuse the task list of a node without Sys.Audit there, it leaves the
    tasks of others out. Part of the review, so that a person hears it before they confirm
    (E1023); the send reviews again."""
    granted = await adapter.get_task_control_permissions(node)
    if not granted.success:
        raise HTTPException(
            502,
            detail=f"The account's rights on /nodes/{node} could not be read; no write was sent",
        )
    if not has_privileges(granted.data, "Sys.Audit"):
        raise HTTPException(
            403,
            detail=(
                f"A node restart or shutdown requires Sys.Audit on /nodes/{node}, to see which "
                "tasks are running there; no write was sent"
            ),
        )


async def review_state(adapter: Any, action: str, target: str, group: str = "") -> dict[str, Any]:
    validate_target(action, target)
    if group and (action != "ha.resource.create" or not _NAME.fullmatch(group)):
        raise HTTPException(400, detail="Invalid selected HA group")
    result = await adapter.get_cluster_operation_state(
        include_groups=action.startswith("ha.group.") or bool(group),
        include_rules=action.startswith("ha.rule."),
    )
    if not result.success and result.error in (HA_GROUPS_REPLACED, HA_RULES_ABSENT):
        raise HTTPException(409, detail=reply_text(result.error))
    if not result.success or not isinstance(result.data, dict):
        raise HTTPException(502, detail="Cluster impact could not be read; no write was sent")
    raw = result.data
    # /cluster/resources filters guests by VM.Audit. Require inherited visibility
    # as a minimum, but do not claim this detects every ACL/pool override.
    permissions = raw.get("permissions")
    if not isinstance(permissions, dict) or not has_privileges(
        permissions.get("/vms"), "VM.Audit", propagate=True
    ):
        raise HTTPException(403, detail="Cluster review requires propagating VM.Audit on /vms")
    status = _rows(raw.get("status"), "id")
    nodes = []
    clusters = []
    connected = None
    for row in status:
        if row.get("type") == "node":
            name = row.get("name")
            if (
                not isinstance(name, str)
                or not _NODE.fullmatch(name)
                or row.get("online") not in (0, 1)
            ):
                raise HTTPException(502, detail="Node membership could not be verified")
            nodes.append({"name": name, "online": row["online"]})
            if row.get("local") in (1, "1"):
                # The node answering this API; outside the digest, so a review made
                # before this was read still matches.
                connected = name
        elif row.get("type") == "cluster":
            if not isinstance(row.get("name"), str) or row.get("quorate") not in (0, 1):
                raise HTTPException(502, detail="Cluster quorum could not be read")
            clusters.append({"name": row["name"], "quorate": row["quorate"]})
        else:
            raise HTTPException(502, detail="Unexpected cluster membership entry")
    if not nodes or len({n["name"] for n in nodes}) != len(nodes) or len(clusters) > 1:
        raise HTTPException(502, detail="Cluster membership is incomplete")
    if (not clusters and len(nodes) != 1) or (clusters and clusters[0]["quorate"] != 1):
        raise HTTPException(409, detail="Cluster is not demonstrably quorate; operation refused")
    if action.startswith("node.") and not any(
        n["name"] == target and n["online"] == 1 for n in nodes
    ):
        raise HTTPException(409, detail="The reviewed node is not online")
    if action.startswith("node."):
        await _require_whole_task_list(adapter, target)
    online = {n["name"] for n in nodes if n["online"] == 1}
    guests = []
    if not isinstance(raw.get("guests"), list):
        raise HTTPException(502, detail="Guest inventory could not be read")
    for guest in raw["guests"]:
        if (
            not isinstance(guest, dict)
            or type(guest.get("vmid")) is not int
            or not 100 <= guest["vmid"] <= 999999999
            or guest.get("type") not in ("qemu", "lxc")
            or guest.get("node") not in {n["name"] for n in nodes}
            # One guest in io-error, or suspended, refused every node and HA operation
            # (E1389). The review names the state as Proxmox does.
            or str(guest.get("status")) not in _GUEST_STATES
            or not isinstance(guest.get("name", ""), str)
        ):
            raise HTTPException(502, detail="Guest impact inventory is malformed")
        if guest["status"] == "unknown" and guest["node"] in online:
            # Every guest of an offline node is unknown. On a node that is up it can be
            # running, and what the operation would interrupt is not known.
            raise HTTPException(
                502,
                detail=(
                    f"The status of guest {guest['vmid']} on node {guest['node']} is unknown "
                    "although the node is online; no write was sent"
                ),
            )
        guests.append(
            {
                k: guest.get(k, "" if k == "name" else 0)
                for k in ("vmid", "type", "node", "status", "name", "template")
            }
        )
    if len({g["vmid"] for g in guests}) != len(guests):
        raise HTTPException(502, detail="Guest impact contains duplicate identities")
    resources = _ha_rows(raw.get("resources"), "resources")
    groups = _ha_rows(raw["groups"], "groups") if "groups" in raw else []
    snapshot = {
        "action": action,
        "target": target,
        "selected_group": group,
        "cluster": clusters[0] if clusters else {"name": "standalone", "quorate": None},
        "nodes": sorted(nodes, key=lambda n: n["name"]),
        "guests": sorted(guests, key=lambda g: g["vmid"]),
        "resources": resources,
        "groups": groups,
    }
    if "rules" in raw:
        # Only a rule review reads rules, so other reviews' digests are as before.
        snapshot["rules"] = [_rule_view(row) for row in _ha_rows(raw["rules"], "rules")]
    digest = hashlib.sha256(
        json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return {"expected_digest": digest, "snapshot": snapshot, "connected_node": connected}


def _check_options(plan: dict[str, Any], snapshot: dict[str, Any]) -> None:
    action, target, options = plan["action"], plan["target"], plan["options"]
    resources, groups = snapshot["resources"], snapshot["groups"]
    if action.startswith("ha."):
        kind = _kind(action)
        rows = {"resources": resources, "groups": groups, "rules": snapshot.get("rules", [])}
        exists = any(row[_KEY[kind]] == target for row in rows[kind])
        if exists == action.endswith("create"):
            raise HTTPException(409, detail="HA target already exists or was removed; review again")
    if action in ("ha.rule.create", "ha.rule.update"):
        # Proxmox refuses unmanaged resources in a rule as well; say so before any call.
        if not set(options["resources"]) <= {row["sid"] for row in resources}:
            raise HTTPException(
                409, detail="An HA rule may only name HA resources; add the guest to HA first"
            )
        if not {n["node"] for n in options["nodes"]} <= {n["name"] for n in snapshot["nodes"]}:
            raise HTTPException(409, detail="HA rule nodes must be cluster members")
    if action == "ha.rule.update":
        current = next(r for r in snapshot["rules"] if r["rule"] == target)
        if current["type"] != options["type"]:
            raise HTTPException(
                409, detail="An HA rule's type cannot change; delete it and create a new one"
            )
    if action == "ha.resource.create":
        kind, vmid = target.split(":")
        if not any(
            g["vmid"] == int(vmid)
            and g["type"] == ("qemu" if kind == "vm" else "lxc")
            and not g["template"]
            for g in snapshot["guests"]
        ):
            raise HTTPException(
                409, detail="An existing non-template guest of the selected type is required"
            )
        if options["group"] and not any(g["group"] == options["group"] for g in groups):
            raise HTTPException(409, detail="The selected HA group is unavailable")
    if action == "ha.group.delete" and any(r.get("group") == target for r in resources):
        raise HTTPException(409, detail="HA group is still referenced by resources")
    if action == "ha.group.create":
        names = []
        for entry in options["nodes"].split(","):
            parts = entry.split(":")
            if (
                len(parts) > 2
                or not _NODE.fullmatch(parts[0])
                or (len(parts) == 2 and (not parts[1].isdigit() or int(parts[1]) > 1000000))
            ):
                raise HTTPException(400, detail="Invalid HA group node priority list")
            names.append(parts[0])
        if len(set(names)) != len(names) or not set(names) <= {
            n["name"] for n in snapshot["nodes"]
        }:
            raise HTTPException(409, detail="HA group nodes must be distinct cluster members")


# A guest's console open in a browser is a task as well, and nothing is lost with it. The
# node's own shells ("vncshell", "spiceshell") are not among these: a package upgrade may be
# running in one.
_CONSOLE_TASKS = {"vncproxy", "vzvncproxy", "termproxy", "spiceproxy"}
# How many tasks are asked for their status before a node goes down.
_TASK_READS = 20


async def _listed_tasks(adapter: Any, node: str) -> list[Any]:
    result = await adapter.get_tasks(node, limit=200, source="active")
    if not result.success:
        raise HTTPException(
            502, detail="The running tasks of the node could not be read; no write was sent"
        )
    return [t for t in result.data if t.is_running and t.task_type not in _CONSOLE_TASKS]


async def _refuse_over_running_tasks(adapter: Any, node: str) -> None:
    """The last look before a node goes down (E981): a clone, backup or restore that runs on
    it would be cut off. Pending Changes does not know those started in Proxmox itself, by a
    schedule, or whose change was resolved while Proxmox did not answer."""
    listed = await _listed_tasks(adapter, node)
    # The list is up to about ten seconds old, the status of a task looks for its process: a
    # guest stopped just now does not count. A task whose status is not read counts as running.
    ended = set()
    with contextlib.suppress(Exception):
        async with asyncio.timeout(10):
            for task in listed[:_TASK_READS]:
                now = await adapter.get_task_status(node, validate_upid(task.upid))
                if now.success and now.data.status == "stopped":
                    ended.add(task.upid)
    left = [t for t in listed if t.upid not in ended]
    if listed and not left:
        # Those reads can take ten seconds, and a task may have started meanwhile (E1024). Read
        # once more, not until it is quiet: what is new in the list counts as running.
        left = [t for t in await _listed_tasks(adapter, node) if t.upid not in ended]
    running = sorted({f"{t.task_type} {t.id}".strip() for t in left})
    if running:
        more = f" and {len(running) - 5} more" if len(running) > 5 else ""
        raise HTTPException(
            409,
            detail=(
                f"Tasks are still running on node {node} and would be cut off: "
                f"{', '.join(running[:5])}{more}. Wait for them or stop them, then review "
                "again. If one cannot be stopped, such as a backup to a storage that is gone, "
                "restart or shut down the node in Proxmox itself."
            ),
        )


async def apply_cluster_operation(domain: Any, change: Any) -> AdapterResult:
    plan = validated_plan(change)
    if not payload_confirmed(change.payload):
        raise confirmation_required(
            "Cluster operations require explicit confirmation", confirm_with="confirmed"
        )
    target = (
        await domain.db.execute(
            select(Controller, Site)
            .join(Site, Site.id == Controller.site_id)
            .where(
                Controller.id == change.controller_id,
                Controller.controller_type.in_(("proxmox", "pve")),
                Controller.deleted_at.is_(None),
                Controller.is_active.is_(True),
                Controller.sync_enabled.is_(True),
                Site.organization_id == change.organization_id,
                Site.id == change.site_id,
                Site.deleted_at.is_(None),
                Site.is_active.is_(True),
            )
            .with_for_update(read=True, of=(Controller, Site))
            .execution_options(populate_existing=True)
        )
    ).one_or_none()
    if target is None:
        raise HTTPException(404, detail="Active Proxmox controller not found")
    assert_site_access_for_request(target.Site.id, detail="site not found")
    ctrl = target.Controller
    adapter = None
    try:
        adapter = await build_proxmox_adapter(ctrl)
        group = plan["options"].get("group", "") if plan["action"] == "ha.resource.create" else ""
        current = await review_state(adapter, plan["action"], plan["target"], group)
        if current["expected_digest"] != plan["expected_digest"]:
            raise HTTPException(409, detail="Cluster impact changed since review; review again")
        _check_options(plan, current["snapshot"])
        action, target, options = plan["action"], plan["target"], plan["options"]
        if action.startswith("node."):
            await _refuse_over_running_tasks(adapter, target)
            method = adapter.reboot_node if action == "node.reboot" else adapter.shutdown_node
            result = await method(target, confirmed=True, force=True)
        elif action == "ha.resource.create":
            result = await adapter.create_ha_resource(**options, force=True)
        elif action == "ha.resource.delete":
            result = await adapter.delete_ha_resource(target, force=True)
        elif action == "ha.group.create":
            result = await adapter.create_ha_group(**options, force=True)
        elif action == "ha.group.delete":
            result = await adapter.delete_ha_group(target, force=True)
        elif action == "ha.rule.create":
            result = await adapter.create_ha_rule(**options, force=True)
        elif action == "ha.rule.update":
            previous = next(r for r in current["snapshot"]["rules"] if r["rule"] == target)
            result = await adapter.update_ha_rule(
                **options, previous_affinity=previous["affinity"], force=True
            )
        else:
            result = await adapter.delete_ha_rule(target, force=True)
        if not result.success:
            # Proxmox checks Sys.Console at / for every HA change (VE 9.3.1 schema; the
            # lab token without it was refused, 2026-12-08): say which privilege is
            # missing. The adapter builds that text itself; any other refusal stays bare.
            if isinstance(result.error, str) and result.error.startswith(MISSING_PRIVILEGE):
                return AdapterResult.fail(result.error)
            return AdapterResult.fail("Provider rejected cluster operation")
        if result.data is not None:
            raise AdapterOutcomeUnknownError(
                "Unexpected cluster acknowledgement", adapter_id="proxmox"
            )
        # Every native method here returns null, never an observable task ID.
        acknowledgement: dict[str, Any] = {"cluster_operation": plan["action"]}
        if action == "node.shutdown":
            # Only another node can report a shutdown; with none left to ask, the row
            # says so at once instead of watching a silent API for 15 minutes.
            if len(current["snapshot"]["nodes"]) == 1:
                acknowledgement["node_power_observation"] = "single_node"
            elif current.get("connected_node") == target:
                acknowledgement["node_power_observation"] = "connected_node"
        return AdapterResult.ok(acknowledgement)
    finally:
        if adapter is not None:
            await close_proxmox_adapter(adapter)


async def _node_power_readback(adapter: Any, change: Any, plan: dict[str, Any]) -> dict[str, str]:
    """Whether the node did what was asked. Never "failed": a node that has not gone
    down or come back yet keeps the row running, and the observer leaves it unknown
    once NODE_POWER_WINDOW has passed (proxmox_task_tracking.observe_task)."""
    applied = change.applied_at
    if applied is None:
        return {"status": "unknown", "detail": "node_power_requires_manual_verification"}
    target = plan["target"]
    if plan["action"] == "node.reboot":
        # Taken before the read: the node's uptime then errs long, never short.
        elapsed = (datetime.now(UTC) - applied).total_seconds()
        result = await adapter.get_node_status(target)
        info = result.data if result.success else None
        uptime = getattr(info, "uptime", None)
        if getattr(info, "node", None) != target or type(uptime) is not int or uptime <= 0:
            # Down, or on its way back: /nodes/{node}/status only answers from the node.
            return {"status": "running", "detail": "node_reboot_awaiting_return"}
        if uptime < elapsed:
            # Booted after the apply was acknowledged: a new boot time.
            return {"status": "succeeded", "detail": "node_back_with_new_boot_time"}
        return {"status": "running", "detail": "node_reboot_not_observed_yet"}
    result = await adapter.get_cluster_status()
    members = getattr(result.data, "nodes", None) if result.success else None
    row = next((n for n in members or [] if getattr(n, "node", None) == target), None)
    if row is not None and row.status == "offline":
        return {"status": "succeeded", "detail": "node_reported_offline_by_cluster"}
    return {"status": "running", "detail": "node_shutdown_awaiting_report"}


async def readback(adapter: Any, change: Any) -> dict[str, str]:
    plan = validated_plan(change)
    if plan["action"].startswith("node."):
        return await _node_power_readback(adapter, change, plan)
    kind = _kind(plan["action"])
    result = await adapter.get_ha_configuration(kind)
    if not result.success:
        return {"status": "unknown", "detail": "ha_configuration_unavailable"}
    rows = _ha_rows(result.data, kind)
    actual = next((row for row in rows if row[_KEY[kind]] == plan["target"]), None)
    matched = actual is None
    if kind == "rules" and not plan["action"].endswith("delete"):
        matched = actual is not None and _rule_view(actual) == _planned_rule(plan["options"])
    elif plan["action"].endswith("create"):
        from app.services.hypervisor_guest_changes import _matches

        # Provider omits these documented defaults from the raw HA file.
        defaults: dict[str, Any] = (
            {"max_relocate": 1, "max_restart": 1, "state": "started"} if kind == "resources" else {}
        )
        matched = actual is not None and _matches({**defaults, **actual}, plan["options"])
    return {
        "status": "succeeded" if matched else "unknown",
        "detail": ("ha_configuration_verified" if matched else "ha_configuration_not_verified"),
    }


async def guard_cluster_conflicts(db: AsyncSession, change: AdapterPendingChange) -> None:
    """Arbitrate all staged Proxmox claims against disruptive cluster operations.

    A brief controller lock covers the conflict check and durable claim commit.
    Independent registrations and external/native operators are outside this lock.
    """
    from app.services.proxmox_task_tracking import followed_changes, is_followed

    if not is_followed(change.feature) or change.controller_id is None:
        return
    key = f"cluster-operation:{change.organization_id}:{change.controller_id}"
    lock = int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big", signed=True)
    await db.execute(select(func.pg_advisory_xact_lock(lock)))
    query = select(AdapterPendingChange.id).where(
        AdapterPendingChange.organization_id == change.organization_id,
        AdapterPendingChange.controller_id == change.controller_id,
        AdapterPendingChange.id != change.id,
        followed_changes(),
        or_(
            AdapterPendingChange.status.in_(["applying", "reconciliation_required"]),
            (AdapterPendingChange.status == "applied")
            & AdapterPendingChange.provider_task["status"].astext.in_(
                ["pending", "running", "unknown"]
            ),
        ),
    )
    from app.services.hypervisor_backup_jobs import FEATURE as BACKUP_JOB_FEATURE
    from app.services.hypervisor_certificates import FEATURES as CERTIFICATE_FEATURES
    from app.services.hypervisor_firewall_operations import FEATURE as FIREWALL_FEATURE
    from app.services.hypervisor_storage_operations import FEATURES as STORAGE_FEATURES
    from app.services.hypervisor_task_control import FEATURE as TASK_STOP_FEATURE
    from app.services.hypervisor_task_control import validated_plan as task_stop_plan

    disruptive = (
        FEATURES
        | CERTIFICATE_FEATURES
        | STORAGE_FEATURES
        | {BACKUP_JOB_FEATURE, TASK_STOP_FEATURE, FIREWALL_FEATURE}
    )
    if change.feature == TASK_STOP_FEATURE:
        plan = task_stop_plan(change)
        # Let an operator stop the exact accepted worker that caused the
        # conflict. Do not bypass unrelated claims, or another stop request.
        original_worker = (
            (AdapterPendingChange.status == "applied")
            & (AdapterPendingChange.feature != TASK_STOP_FEATURE)
            & (AdapterPendingChange.provider_task["id"].astext == plan["upid"])
            & (AdapterPendingChange.provider_task["node"].astext == plan["node"])
        )
        query = query.where(~func.coalesce(original_worker, False))
    if change.feature not in disruptive:
        query = query.where(AdapterPendingChange.feature.in_(disruptive))
    if await db.scalar(query.limit(1)) is not None:
        raise HTTPException(
            409,
            detail="A cluster or guest operation is active or unresolved; inspect Pending Changes",
        )


class HypervisorClusterOperationService:
    def __init__(self, db: AsyncSession, user: CurrentUser) -> None:
        self.ops = HypervisorOperationService(db, user)

    async def review(
        self, controller_id: UUID, action: str, target: str, group: str = ""
    ) -> dict[str, Any]:
        if self.ops.user.is_scoped or not self.ops.user.has_min_role("site_admin"):
            raise HTTPException(403, detail="An unscoped site-admin role is required")
        validate_target(action, target)
        ctrl, site = await self.ops._target(controller_id)
        assert_site_access_for_request(site.id, detail="site not found")
        adapter = None
        try:
            adapter = await build_proxmox_adapter(ctrl)
            return await review_state(adapter, action, target, group)
        finally:
            if adapter is not None:
                await close_proxmox_adapter(adapter)

    async def submit(
        self, controller_id: UUID, action: str, target: str, body: ClusterOperationRequest
    ) -> ClusterOperationResponse:
        from app.services.adapter_proxmox_ha import GatewayProxmoxHaService

        validate_target(action, target)
        if body.force is not True or self.ops.staging.is_read_only():
            raise HTTPException(
                403, detail="Cluster operations require ADAPTER_READ_ONLY=false and force=true"
            )
        if body.confirmed is not True:
            raise confirmation_required(
                "Cluster operations require explicit confirmation", confirm_with="confirmed"
            )
        feature, operation = ACTIONS[action]
        change = await self.ops._record(
            controller_id,
            body.request_id,
            feature,
            operation,
            target,
            {
                "cluster_operation_version": 1,
                "action": action,
                "target": target,
                "expected_digest": body.expected_digest,
                "options": body.model_dump(exclude=_CONTROL),
            },
        )
        change_id = change.id
        if change.status == "pending":
            domain = GatewayProxmoxHaService(self.ops.db)

            async def apply(c: Any) -> AdapterResult:
                return await apply_cluster_operation(domain, c)

            try:
                change = await self.ops.staging.apply_change(
                    change_id,
                    force=True,
                    confirmed=True,
                    actor_id=self.ops.user.id,
                    applier=self.ops.guard_applier(change, apply),
                )
            except HTTPException:
                saved = await self.ops._existing(change_id)
                if saved is None or saved.status == "pending":
                    raise
                change = saved
        task = change.provider_task
        return ClusterOperationResponse(
            action=action,
            target=target,
            request_id=body.request_id,
            change_id=change_id,
            status=change.status,
            provider_task=ProviderTaskResponse.model_validate(task) if task else None,
            failure_reason=change.failure_reason if change.status == "failed" else None,
            message="Request recorded. Check Pending Changes; acceptance does not prove completion.",
        )
