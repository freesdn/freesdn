# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Cluster safety through real PostgreSQL claims and provider HTTP contracts."""

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.parse import parse_qs
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from pydantic import ValidationError

from app.adapters.apply_context import apply_window
from app.adapters.proxmox.adapter import HA_GROUPS_REPLACED, HA_RULES_ABSENT
from app.adapters.proxmox.client import ProxmoxApiError
from app.core.dependencies import CurrentUser, get_current_active_user
from app.core.site_access import current_user_var
from app.models.core import User
from app.models.staging import AdapterPendingChange
from app.modules.hypervisor import api
from app.modules.hypervisor.schemas import (
    ClusterOperationRequest,
    HAGroupCreateRequest,
    HAResourceCreateRequest,
    HARuleRequest,
)
from app.services import hypervisor_cluster_operations as cluster
from app.services import proxmox_task_tracking as tracking
from app.services.adapter_proxmox_ha import GatewayProxmoxHaService
from app.services.adapter_staging import AdapterStagingService
from tests.adapters.test_proxmox_write_outcomes import connected
from tests.services.test_hypervisor_power import power as power
from tests.services.test_hypervisor_power import rows
from tests.services.test_hypervisor_power import submit as submit_guest


@pytest.fixture
async def system(power, monkeypatch):
    c = power
    c.state = SimpleNamespace(
        status=[
            {"id": "cluster", "type": "cluster", "name": "fixture", "quorate": 1},
            {"id": "node/pve1", "type": "node", "name": "pve1", "online": 1},
            {"id": "node/pve2", "type": "node", "name": "pve2", "online": 1},
        ],
        guests=[
            {"vmid": 101, "type": "qemu", "node": "pve1", "name": "database", "status": "running"},
            {"vmid": 102, "type": "lxc", "node": "pve2", "name": "service", "status": "stopped"},
        ],
        resources=[],
        groups=[],
        rules=[],
        answers={},
        permissions={"/vms": {"VM.Audit": 1}, "/nodes/pve1": {"Sys.Audit": 1}},
        mode="accepted",
        writes=[],
        unavailable=None,
        entered=asyncio.Event(),
        release=asyncio.Event(),
        ack=None,
        # /nodes/pve1/status: up for a day, so a reboot has not happened yet.
        node_status={"uptime": 86400},
        tasks=[],
        # Tasks still listed as running whose process is gone.
        ended=set(),
        # What happens on the node while a task is asked for its status.
        meanwhile=lambda: None,
    )

    async def dispatch(request):
        c.calls.append((request.method, request.url.path))
        state = c.state
        if request.method != "GET":
            state.writes.append(request)
            state.entered.set()
            if state.mode == "wait":
                await state.release.wait()
            if state.mode == "timeout":
                raise httpx.ReadTimeout("private upstream diagnostic", request=request)
            if state.mode == "reject":
                return httpx.Response(400, json={"errors": {"purge": "unsupported parameter"}})
            if state.mode == "denied":
                # What the lab's Proxmox VE 9.3.1 answered a token without Sys.Console.
                return httpx.Response(
                    403,
                    json={"data": None},
                    extensions={"reason_phrase": b"Permission check failed (/, Sys.Console)"},
                )
            values = {
                k: v[0]
                for k, v in parse_qs(request.content.decode(), keep_blank_values=True).items()
            }
            kind = (
                "resources"
                if "/resources" in request.url.path
                else "rules"
                if "/rules" in request.url.path
                else "groups"
            )
            if "/ha/" in request.url.path and state.mode != "unchanged":
                key = {"resources": "sid", "groups": "group", "rules": "rule"}[kind]
                if request.method == "POST":
                    getattr(state, kind).append(values)
                elif request.method == "PUT":
                    for row in getattr(state, kind):
                        if row[key] == request.url.path.rsplit("/", 1)[1]:
                            for field in values.pop("delete", "").split(","):
                                row.pop(field, None)
                            row.update(values)
                else:
                    setattr(
                        state,
                        kind,
                        [
                            row
                            for row in getattr(state, kind)
                            if row[key] != request.url.path.rsplit("/", 1)[1]
                        ],
                    )
            return httpx.Response(200, json={"data": state.ack})
        permissions = state.permissions
        if isinstance(permissions, dict):
            path = request.url.params.get("path")
            permissions = {p: granted for p, granted in permissions.items() if p == path}
            if request.url.path == "/access/permissions":
                if isinstance(permissions.get(path), Exception):
                    raise permissions[path]
                if isinstance(permissions.get(path), httpx.Response):
                    return permissions[path]
        values = {
            "/access/permissions": permissions,
            "/cluster/status": state.status,
            "/cluster/resources": state.guests,
            "/cluster/ha/resources": state.resources,
            "/cluster/ha/groups": state.groups,
            "/cluster/ha/rules": state.rules,
            "/nodes/pve1/status": state.node_status,
            "/nodes/pve1/tasks": state.tasks,
        }
        if request.url.path == "/nodes/pve1/tasks":
            assert request.url.params["source"] == "active"
        if request.url.path in state.answers:
            return state.answers[request.url.path]
        if request.url.path == state.unavailable:
            return httpx.Response(403, json={"errors": {"scope": "private diagnostic"}})
        if request.url.path.startswith("/nodes/pve1/tasks/"):
            upid = request.url.path.split("/")[4]
            status = "stopped" if upid in state.ended else "running"
            state.meanwhile()
            return httpx.Response(
                200, json={"data": {"upid": upid, "node": "pve1", "status": status}}
            )
        assert request.url.path in values, request.url.path
        return httpx.Response(200, json={"data": values[request.url.path]})

    async def builder(_):
        return connected(dispatch)[0]

    monkeypatch.setattr(cluster, "build_proxmox_adapter", builder)
    monkeypatch.setattr(tracking, "build_proxmox_adapter", builder)
    yield c


def target_for(action):
    return (
        "pve1"
        if action.startswith("node.")
        else "vm:101"
        if action.startswith("ha.resource.")
        else "primary"
    )


async def reviewed(c, action="node.reboot", **options):
    target = options.pop("target", target_for(action))
    if action == "ha.resource.delete":
        c.state.resources = [{"sid": target, "state": "started"}]
    elif action == "ha.group.delete":
        c.state.groups = [{"group": target, "nodes": "pve1,pve2"}]
    if action.startswith("ha.rule."):
        c.state.resources = [{"sid": "vm:101", "state": "started"}, {"sid": "ct:102"}]
        if not action.endswith("create") and not c.state.rules:
            c.state.rules = [rule_row(target)]
    async with c.sessions() as db:
        review = await cluster.HypervisorClusterOperationService(db, c.user).review(
            c.controller,
            action,
            target,
            options.get("group", "") if action == "ha.resource.create" else "",
        )
    controls = {
        "request_id": c.request,
        "expected_digest": review["expected_digest"],
        "force": True,
        "confirmed": True,
    }
    body = (
        HAResourceCreateRequest(**controls, sid=target, **options)
        if action == "ha.resource.create"
        else HAGroupCreateRequest(**controls, group=target, **{"nodes": "pve1:2,pve2:1", **options})
        if action == "ha.group.create"
        else HARuleRequest(**controls, rule=target, **{**RULE, **options})
        if action in ("ha.rule.create", "ha.rule.update")
        else ClusterOperationRequest(**controls)
    )
    return body


# A node-affinity rule as FreeSDN would send it, and one as the lab's Proxmox VE 9.3.1
# lists it (2026-12-08): affinity and strict listed even at their defaults, plus a
# digest and an order that are not part of the rule.
RULE = {
    "type": "node-affinity",
    "resources": ["vm:101", "ct:102"],
    "nodes": [{"node": "pve1", "priority": 2}, {"node": "pve2", "priority": 1}],
}


def rule_row(rule, **fields):
    return {
        "rule": rule,
        "type": "node-affinity",
        "resources": "vm:101",
        "nodes": "pve1:1",
        "affinity": "positive",
        "strict": 0,
        "digest": "d" * 40,
        "order": 1,
        **fields,
    }


async def submit(c, body, action="node.reboot", *, target=None):
    async with c.sessions() as db:
        return await cluster.HypervisorClusterOperationService(db, c.user).submit(
            c.controller, action, target or target_for(action), body
        )


@pytest.mark.parametrize("action", cluster.ACTIONS)
async def test_claim_receipt_replay_and_honest_completion(system, action):
    c = system
    body = await reviewed(c, action)
    receipt = await submit(c, body, action)
    assert receipt.status == "applied" and receipt.provider_task.id is None
    assert (await submit(c, body, action)).change_id == receipt.change_id
    assert len(c.state.writes) == 1
    assert len(await rows(c)) == 1
    write = c.state.writes[0]
    if action == "ha.resource.delete":
        assert write.url.params["purge"] == "0"
    if action.startswith("node."):
        assert parse_qs(write.content.decode()) == {"command": [action.split(".")[1]]}
    await tracking.poll_due_tasks()
    saved = (await rows(c))[0]
    # The node is still up on the boot it had; the node power tests below follow it.
    assert _shown(saved) == {
        "node.reboot": ("running", "node_reboot_not_observed_yet"),
        "node.shutdown": ("running", "node_shutdown_awaiting_report"),
    }.get(action, ("succeeded", "ha_configuration_verified"))
    assert len(c.state.writes) == 1


@pytest.mark.parametrize("has_rules", [False, True], ids=["VE 8", "VE 9"])
async def test_ha_membership_can_be_removed_on_an_older_proxmox(system, has_rules):
    """E1388: ``purge`` came with the HA rules of VE 9. An older one refuses the whole request
    for it, so a guest could never be taken out of HA; one with rules is not asked again
    without it, as that removes the guest from its rules."""
    c = system
    c.state.resources = [{"sid": "vm:101", "state": "started"}]
    if not has_rules:
        c.state.answers["/cluster/ha/rules"] = httpx.Response(501, json={"data": None})
    adapter, asked = await cluster.build_proxmox_adapter(None), []
    original = adapter._client.delete

    async def delete(path, *, force=False, params=None):
        asked.append(params)
        if params:
            raise ProxmoxApiError("Parameter verification failed", status_code=400)
        return await original(path, force=force, params=params)

    adapter._client.delete = delete
    with apply_window():
        result = await adapter.delete_ha_resource("vm:101", force=True)
    assert result.success is not has_rules
    assert asked == ([{"purge": 0}] if has_rules else [{"purge": 0}, None])
    assert c.state.resources == ([{"sid": "vm:101", "state": "started"}] if has_rules else [])


@pytest.mark.parametrize("state", ["io-error", "internal-error", "suspended", "guest-panicked"])
async def test_a_guest_in_trouble_does_not_block_the_cluster(system, state):
    """E1389: one guest whose disk is full refused the restart of every node, and HA."""
    c = system
    c.state.guests[1]["status"] = state
    async with c.sessions() as db:
        review = await cluster.HypervisorClusterOperationService(db, c.user).review(
            c.controller, "node.reboot", "pve1", ""
        )
    shown = {g["vmid"]: g["status"] for g in review["snapshot"]["guests"]}
    assert shown == {101: "running", 102: state}


def _shown(saved):
    return saved.provider_task["status"], saved.provider_task["detail"]


async def _observe(c, *, applied_ago=None):
    """One more observation round, with the apply moved back by ``applied_ago``."""
    async with c.sessions() as db:
        change = await db.get(AdapterPendingChange, (await rows(c))[0].id)
        if applied_ago is not None:
            change.applied_at = datetime.now(UTC) - applied_ago
        change.provider_task_next_poll_at = datetime.now(UTC) - timedelta(seconds=1)
        await db.commit()
    await tracking.poll_due_tasks()
    return (await rows(c))[0]


async def test_node_reboot_is_done_when_the_node_is_back_with_a_new_boot_time(system):
    # Project decision 2026-12-08: a reboot counts as done when the node is back with a
    # new boot time, i.e. its uptime is shorter than the time since the apply.
    c = system
    receipt = await submit(c, await reviewed(c), "node.reboot")
    assert receipt.provider_task.status == "pending"
    await tracking.poll_due_tasks()
    saved = (await rows(c))[0]
    assert _shown(saved) == ("running", "node_reboot_not_observed_yet")
    assert saved.provider_task_next_poll_at <= datetime.now(UTC) + timedelta(seconds=30)
    # Down: only the node itself answers /nodes/{node}/status (Proxmox says 595).
    c.state.answers["/nodes/pve1/status"] = httpx.Response(595, json={"data": None})
    saved = await _observe(c, applied_ago=timedelta(minutes=1))
    assert _shown(saved) == ("running", "node_reboot_awaiting_return")
    # Up again on a boot from before the apply (90 s > 60 s): not this reboot.
    del c.state.answers["/nodes/pve1/status"]
    c.state.node_status = {"uptime": 90}
    saved = await _observe(c, applied_ago=timedelta(minutes=1))
    assert _shown(saved) == ("running", "node_reboot_not_observed_yet")
    # Booted 20 s ago, after the apply a minute ago.
    c.state.node_status = {"uptime": 20}
    saved = await _observe(c, applied_ago=timedelta(minutes=1))
    assert _shown(saved) == ("succeeded", "node_back_with_new_boot_time")
    assert saved.provider_task_next_poll_at is None
    assert len(c.state.writes) == 1


async def test_node_shutdown_is_done_when_the_cluster_reports_it_offline(system):
    # Project decision 2026-12-08: a shutdown is done when the other cluster nodes report
    # it offline; here pve2, the node FreeSDN talks to, reports pve1.
    c = system
    c.state.status[2]["local"] = 1
    receipt = await submit(c, await reviewed(c, "node.shutdown"), "node.shutdown")
    assert receipt.provider_task.status == "pending"
    await tracking.poll_due_tasks()
    assert _shown((await rows(c))[0]) == ("running", "node_shutdown_awaiting_report")
    c.state.status[1]["online"] = 0
    saved = await _observe(c)
    assert _shown(saved) == ("succeeded", "node_reported_offline_by_cluster")
    assert saved.provider_task_next_poll_at is None
    assert len(c.state.writes) == 1


@pytest.mark.parametrize("layout", ["single_node", "connected_node"])
async def test_a_shutdown_no_other_node_can_report_stays_manual(system, layout):
    # A single node, or the node FreeSDN talks to, cannot report its own shutdown: the
    # row says so at once and nothing is asked afterwards.
    c = system
    if layout == "single_node":
        c.state.status = [
            {"id": "node/pve1", "type": "node", "name": "pve1", "online": 1, "local": 1}
        ]
        c.state.guests = [g for g in c.state.guests if g["node"] == "pve1"]
    else:
        c.state.status[1]["local"] = 1
    receipt = await submit(c, await reviewed(c, "node.shutdown"), "node.shutdown")
    detail = f"{layout}_shutdown_requires_manual_verification"
    assert (receipt.provider_task.status, receipt.provider_task.detail) == ("unknown", detail)
    c.calls.clear()
    await tracking.poll_due_tasks()
    saved = (await rows(c))[0]
    assert _shown(saved) == ("unknown", detail)
    assert saved.provider_task_next_poll_at is None and not c.calls


async def test_a_single_node_reboot_is_still_observed(system):
    # Only a shutdown needs another node; a lone node answers again after a reboot.
    c = system
    c.state.status = [{"id": "node/pve1", "type": "node", "name": "pve1", "online": 1}]
    c.state.guests = [g for g in c.state.guests if g["node"] == "pve1"]
    await submit(c, await reviewed(c), "node.reboot")
    c.state.node_status = {"uptime": 20}
    saved = await _observe(c, applied_ago=timedelta(minutes=2))
    assert _shown(saved) == ("succeeded", "node_back_with_new_boot_time")


@pytest.mark.parametrize("action", ["node.reboot", "node.shutdown"])
async def test_node_power_without_an_answer_is_left_unknown_after_the_window(system, action):
    # Project decision 2026-12-08: after about 10-15 minutes without an answer the row
    # stays unknown, as before node power was observed, and polling stops.
    c = system
    await submit(c, await reviewed(c, action), action)
    c.state.answers["/nodes/pve1/status"] = httpx.Response(595, json={"data": None})
    saved = await _observe(c, applied_ago=cluster.NODE_POWER_WINDOW - timedelta(minutes=1))
    assert saved.provider_task["status"] == "running"
    saved = await _observe(c, applied_ago=cluster.NODE_POWER_WINDOW + timedelta(minutes=1))
    assert _shown(saved) == ("unknown", "node_power_requires_manual_verification")
    assert saved.provider_task_next_poll_at is None


@pytest.mark.parametrize(
    "ack",
    [
        {"cluster_operation": "node.reboot", "node_power_observation": "single_node"},
        {"cluster_operation": "node.shutdown", "node_power_observation": "someone_else"},
        {"cluster_operation": "node.shutdown", "node_power_observation": ["single_node"]},
    ],
)
def test_a_node_power_acknowledgement_names_only_known_manual_cases(ack):
    feature = cluster.ACTIONS[ack["cluster_operation"]][0]
    assert tracking.accepted_task(feature, {"data": ack}) == {
        "status": "unknown",
        "detail": "invalid_cluster_acknowledgement",
    }


@pytest.mark.parametrize("action", cluster.ACTIONS)
@pytest.mark.parametrize(
    "mode,expected", [("timeout", "reconciliation_required"), ("reject", "failed")]
)
async def test_write_failure_never_replays_or_falls_back(system, action, mode, expected):
    c = system
    body = await reviewed(c, action)
    c.state.mode = mode
    receipt = await submit(c, body, action)
    assert receipt.status == expected
    assert (await submit(c, body, action)).change_id == receipt.change_id
    assert len(c.state.writes) == 1
    assert "private" not in str((await rows(c))[0].failure_reason)


@pytest.mark.parametrize("mutation", ["guest", "ha", "membership", "quorum", "permissions"])
async def test_fresh_review_change_refuses_dispatch(system, mutation):
    c = system
    body = await reviewed(c)
    if mutation == "guest":
        c.state.guests[0]["node"] = "pve2"
    if mutation == "ha":
        c.state.resources.append({"sid": "vm:101"})
    if mutation == "membership":
        c.state.status[2]["online"] = 0
    if mutation == "quorum":
        c.state.status[0]["quorate"] = 0
    if mutation == "permissions":
        c.state.permissions = {}
    receipt = await submit(c, body)
    assert receipt.status == "failed" and not c.state.writes
    assert receipt.failure_reason  # why, on the receipt itself


def _task(kind, about="", **fields):
    upid = f"UPID:pve1:00001234:00ABCDEF:00000000:{kind}:{about}:root@pam:"
    return {"upid": upid, "type": kind, "id": about, "user": "root@pam", **fields}


def _status_path(task):
    return f"/nodes/pve1/tasks/{task['upid']}/status"


@pytest.mark.parametrize("action", ["node.reboot", "node.shutdown"])
@pytest.mark.parametrize(
    ("running", "named"),
    [
        ([_task("qmclone", "101", status="RUNNING")], "qmclone 101"),
        ([_task("vzdump"), _task("qmrestore", "105")], "qmrestore 105, vzdump"),
        # A package upgrade started in Proxmox runs in the node's shell.
        ([_task("vncshell")], "vncshell"),
        ([_task("spiceshell")], "spiceshell"),
        ([_task("qmclone", str(vmid)) for vmid in range(101, 109)], "qmclone 105 and 3 more"),
    ],
    ids=["clone", "backup and restore", "node shell", "spice shell", "many"],
)
async def test_a_node_does_not_go_down_over_a_running_task(system, action, running, named):
    """E981: no change holds the restart back when the task was started in Proxmox, or its
    change was resolved while Proxmox did not answer."""
    c = system
    body = await reviewed(c, action)
    c.state.tasks = running
    receipt = await submit(c, body, action)
    assert receipt.status == "failed" and not c.state.writes
    assert f"{named}. Wait for them or stop them" in receipt.failure_reason
    # The way out of a hung task, which neither ends nor can be stopped.
    assert "If one cannot be stopped" in receipt.failure_reason
    assert receipt.failure_reason.endswith("restart or shut down the node in Proxmox itself.")

    c.state.tasks = []
    c.request = uuid4()
    assert (await submit(c, await reviewed(c, action), action)).status == "applied"
    # The last thing asked before the node is told to go down.
    assert c.calls[-2:] == [("GET", "/nodes/pve1/tasks"), ("POST", "/nodes/pve1/status")]


async def test_an_open_console_or_an_ended_task_does_not_hold_a_restart_back(system):
    c = system
    c.state.tasks = [_task("vncproxy", "101"), _task("vzdump", status="OK", endtime=1)]
    assert (await submit(c, await reviewed(c))).status == "applied"
    assert len(c.state.writes) == 1


async def test_a_task_that_ended_just_now_does_not_hold_a_restart_back(system):
    """E981: Proxmox lists a task as running for some seconds after its process is gone."""
    c = system
    stopped, clone = _task("qmstop", "101"), _task("qmclone", "102")
    c.state.tasks = [stopped, clone]
    c.state.ended = {stopped["upid"]}
    receipt = await submit(c, await reviewed(c))
    assert receipt.status == "failed" and not c.state.writes
    assert "cut off: qmclone 102. Wait" in receipt.failure_reason

    c.state.ended.add(clone["upid"])
    c.request = uuid4()
    assert (await submit(c, await reviewed(c))).status == "applied"
    assert len(c.state.writes) == 1


TASK_LIST = ("GET", "/nodes/pve1/tasks")


@pytest.mark.parametrize("action", ["node.reboot", "node.shutdown"])
async def test_a_task_that_starts_during_the_last_look_is_seen(system, action):
    """E1024: the list was read before up to ten seconds of status reads, and a backup that
    started meanwhile was cut off."""
    c = system
    stopped, backup = _task("qmstop", "101"), _task("vzdump")
    c.state.tasks = [stopped]
    c.state.ended = {stopped["upid"]}
    c.state.meanwhile = lambda: c.state.tasks.append(backup)
    receipt = await submit(c, await reviewed(c, action), action)
    assert receipt.status == "failed" and not c.state.writes
    assert "cut off: vzdump. Wait" in receipt.failure_reason
    # Read once more, and the new task is not asked for its status.
    assert c.calls[-3:] == [TASK_LIST, ("GET", _status_path(stopped)), TASK_LIST]


async def test_the_task_list_is_read_once_more_and_not_again(system):
    """E1024: also when it still lists the task that ended; without a task, once."""
    c = system
    stopped = _task("qmstop", "101")
    c.state.tasks = [stopped]
    c.state.ended = {stopped["upid"]}
    assert (await submit(c, await reviewed(c))).status == "applied"
    down = ("POST", "/nodes/pve1/status")
    assert c.calls[-4:] == [TASK_LIST, ("GET", _status_path(stopped)), TASK_LIST, down]


async def test_a_node_does_not_go_down_when_the_second_list_cannot_be_read(system):
    c = system
    stopped = _task("qmstop", "101")
    c.state.tasks = [stopped]
    c.state.ended = {stopped["upid"]}
    c.state.meanwhile = lambda: setattr(c.state, "unavailable", "/nodes/pve1/tasks")
    receipt = await submit(c, await reviewed(c))
    assert receipt.status == "failed" and not c.state.writes
    assert "running tasks of the node could not be read" in receipt.failure_reason


async def test_a_task_whose_status_cannot_be_read_counts_as_running(system):
    c = system
    clone = _task("qmclone", "101")
    c.state.tasks = [clone]
    c.state.unavailable = _status_path(clone)
    receipt = await submit(c, await reviewed(c))
    assert receipt.status == "failed" and not c.state.writes
    assert "cut off: qmclone 101. Wait" in receipt.failure_reason


async def test_only_so_many_tasks_are_asked_for_their_status(system):
    """E981: those beyond the limit count as running."""
    c = system
    c.state.tasks = [_task("qmstop", str(vmid)) for vmid in range(101, 131)]
    c.state.ended = {task["upid"] for task in c.state.tasks}
    receipt = await submit(c, await reviewed(c))
    assert receipt.status == "failed" and not c.state.writes
    assert "cut off: qmstop 121, " in receipt.failure_reason
    asked = [path for _, path in c.calls if path.startswith("/nodes/pve1/tasks/")]
    assert asked == [_status_path(task) for task in c.state.tasks[:20]]


@pytest.mark.parametrize("action", ["node.reboot", "node.shutdown"])
@pytest.mark.parametrize("granted", [{}, {"Sys.PowerMgmt": 1}])
async def test_a_node_does_not_go_down_when_tasks_may_be_hidden(system, action, granted):
    """E981: without Sys.Audit on the node Proxmox lists the token's own tasks only. E1023:
    the review says so, and not only the send, after the person confirmed."""
    c = system
    body = await reviewed(c, action)
    c.state.permissions["/nodes/pve1"] = granted
    with pytest.raises(HTTPException) as refused:
        await reviewed(c, action)
    assert refused.value.status_code == 403
    assert "requires Sys.Audit on /nodes/pve1" in refused.value.detail

    # The right was taken away after the review.
    receipt = await submit(c, body, action)
    assert receipt.status == "failed" and not c.state.writes
    assert receipt.failure_reason == refused.value.detail


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(595, json={"data": None}),
        httpx.ReadTimeout("private upstream diagnostic"),
        "malformed",
    ],
    ids=["no answer from the node", "timeout", "malformed"],
)
async def test_unread_rights_are_not_a_missing_right(system, answer):
    """E1023: at the review as at the send."""
    c = system
    body = await reviewed(c)
    c.state.permissions["/nodes/pve1"] = answer
    with pytest.raises(HTTPException) as refused:
        await reviewed(c)
    assert refused.value.status_code == 502
    assert "rights on /nodes/pve1 could not be read" in refused.value.detail
    receipt = await submit(c, body)
    assert receipt.status == "failed" and not c.state.writes
    assert receipt.failure_reason == refused.value.detail


async def test_an_ha_change_does_not_need_the_rights_on_a_node(system):
    c = system
    del c.state.permissions["/nodes/pve1"]
    body = await reviewed(c, "ha.resource.create")
    assert (await submit(c, body, "ha.resource.create")).status == "applied"


async def test_a_grant_on_the_node_alone_is_enough(system):
    c = system
    c.state.permissions["/nodes/pve1"] = {"Sys.Audit": 0}  # granted, not passed on
    assert (await submit(c, await reviewed(c))).status == "applied"


async def test_a_node_does_not_go_down_when_its_tasks_cannot_be_read(system):
    c = system
    body = await reviewed(c)
    c.state.unavailable = "/nodes/pve1/tasks"
    receipt = await submit(c, body)
    assert receipt.status == "failed" and not c.state.writes
    assert "running tasks of the node could not be read" in receipt.failure_reason


@pytest.mark.parametrize(
    "attribute,value",
    [
        ("permissions", {"/vms": {"VM.Audit": 0}}),
        ("permissions", []),
        ("guests", None),
        ("guests", [{"vmid": "101"}]),
        ("resources", {}),
        ("resources", [{"sid": "vm:101"}, {"sid": "vm:101"}]),
        ("status", []),
        ("status", [{"id": "node/pve1", "type": "node", "name": "pve1"}]),
    ],
)
async def test_review_fail_closed_for_incomplete_inventory(system, attribute, value):
    setattr(system.state, attribute, value)
    with pytest.raises(HTTPException):
        await reviewed(system)
    assert not system.state.writes and not await rows(system)


@pytest.mark.parametrize(
    "path",
    [
        "/access/permissions",
        "/cluster/status",
        "/cluster/resources",
        "/cluster/ha/resources",
        "/cluster/ha/groups",
    ],
)
async def test_read_errors_do_not_become_empty_impact(system, path):
    system.state.unavailable = path
    with pytest.raises(HTTPException):
        await reviewed(system, "ha.group.create")
    assert not system.state.writes


@pytest.mark.parametrize("action", [a for a in cluster.ACTIONS if a.startswith("ha.")])
async def test_ha_readback_must_match_intent(system, action):
    c = system
    body = await reviewed(c, action)
    c.state.mode = "unchanged"
    assert (await submit(c, body, action)).status == "applied"
    await tracking.poll_due_tasks()
    assert (await rows(c))[0].provider_task["status"] == "unknown"


async def test_observation_unavailable_does_not_claim_shutdown(system):
    c = system
    body = await reviewed(c, "node.shutdown")
    await submit(c, body, "node.shutdown")
    c.state.unavailable = "/cluster/status"
    await tracking.poll_due_tasks()
    saved = (await rows(c))[0]
    assert _shown(saved) == ("running", "node_shutdown_awaiting_report")
    # No answer for the whole window: unknown, and the operator can resolve it.
    saved = await _observe(c, applied_ago=cluster.NODE_POWER_WINDOW + timedelta(minutes=1))
    assert _shown(saved) == ("unknown", "node_power_requires_manual_verification")
    async with c.sessions() as db:
        await AdapterStagingService(db).discard(
            saved.id, organization_id=c.org, actor_id=c.user.id, force=True
        )
    assert (await rows(c))[0].status == "discarded" and len(c.state.writes) == 1


@pytest.mark.parametrize("action", cluster.ACTIONS)
async def test_unknown_acknowledgement_requires_reconciliation(system, action):
    body = await reviewed(system, action)
    system.state.ack = "OK"
    assert (await submit(system, body, action)).status == "reconciliation_required"
    assert len(system.state.writes) == 1


@pytest.mark.parametrize(
    "action,options",
    [
        ("ha.group.create", {"nodes": "pve1,pve1"}),
        ("ha.group.create", {"nodes": "pve9"}),
        ("ha.group.create", {"nodes": "pve1:bad"}),
        ("ha.resource.create", {"target": "ct:101"}),
        ("ha.resource.create", {"target": "vm:999"}),
    ],
)
async def test_invalid_ha_targets_never_dispatch(system, action, options):
    body = await reviewed(system, action, **options)
    receipt = await submit(system, body, action, target=options.get("target"))
    assert receipt.status == "failed" and not system.state.writes


async def test_group_delete_refuses_references(system):
    c = system
    c.state.resources = [{"sid": "vm:101", "group": "primary"}]
    body = await reviewed(c, "ha.group.delete")
    assert (await submit(c, body, "ha.group.delete")).status == "failed"
    assert not c.state.writes


@pytest.mark.parametrize("gate", ["force", "confirmed", "read_only"])
async def test_explicit_gates_before_record_or_write(system, monkeypatch, gate):
    c = system
    body = await reviewed(c)
    if gate == "read_only":
        monkeypatch.setattr(AdapterStagingService, "is_read_only", staticmethod(lambda: True))
    else:
        body = body.model_copy(update={gate: False})
    with pytest.raises(HTTPException):
        await submit(c, body)
    assert not await rows(c) and not c.state.writes


async def test_concurrent_same_intent_dispatches_once(system):
    c = system
    body = await reviewed(c)
    c.state.mode = "wait"
    first = asyncio.create_task(submit(c, body))
    await asyncio.wait_for(c.state.entered.wait(), 5)
    try:
        second = await submit(c, body)
        assert second.status == "applying" and len(c.state.writes) == 1
    finally:
        c.state.release.set()
    assert (await first).change_id == second.change_id


@pytest.mark.parametrize(
    "direction", ["cluster_then_guest", "guest_then_cluster", "cluster_then_cluster"]
)
async def test_unresolved_conflict_blocks_other_requests(system, direction):
    c = system
    body = await reviewed(c)
    if direction == "guest_then_cluster":
        await submit_guest(c)
        with pytest.raises(HTTPException) as exc:
            await submit(c, body.model_copy(update={"request_id": uuid4()}))
    else:
        await submit(c, body)
        with pytest.raises(HTTPException) as exc:
            if direction == "cluster_then_guest":
                await submit_guest(c, request_id=uuid4())
            else:
                await submit(c, body.model_copy(update={"request_id": uuid4()}))
    assert exc.value.status_code == 409
    assert len(c.state.writes) == (0 if direction == "guest_then_cluster" else 1)


@pytest.mark.parametrize(
    "field,value",
    [
        ("target", "pve2"),
        ("expected_digest", "b" * 64),
        ("cluster_operation_version", True),
        ("options", {"purge": 1}),
    ],
)
async def test_tampered_or_unreviewed_generic_plan_cannot_reach_credentials(system, field, value):
    c = system
    body = await reviewed(c)
    plan = {
        "cluster_operation_version": 1,
        "action": "node.reboot",
        "target": "pve1",
        "expected_digest": body.expected_digest,
        "options": {},
        "confirmed": True,
    }
    # A syntactically valid changed digest is caught by the final fresh read.
    plan[field] = value
    change = SimpleNamespace(
        feature="proxmox.node.reboot",
        operation="create",
        target_id="pve1",
        payload=plan,
        controller_id=c.controller,
        organization_id=c.org,
        site_id=c.site,
    )
    async with c.sessions() as db:
        with pytest.raises(HTTPException):
            await cluster.apply_cluster_operation(GatewayProxmoxHaService(db), change)
    assert not c.state.writes


@pytest.mark.parametrize("guard", ["accepted", "foreign_org", "site_grant", "scoped", "role"])
async def test_http_contract_and_authorization(system, guard):
    c = system
    body = await reviewed(c)
    c.calls.clear()
    user = (
        c.user
        if guard == "accepted"
        else CurrentUser(
            User(
                id=c.user.id,
                organization_id=uuid4() if guard == "foreign_org" else c.org,
                role="viewer" if guard == "role" else "site_admin",
            ),
            ["*"],
            scoped=guard == "scoped",
            accessible_site_ids={uuid4()} if guard == "site_grant" else set(),
        )
    )

    async def auth():
        token = current_user_var.set(user)
        try:
            yield user
        finally:
            current_user_var.reset(token)

    async def session():
        async with c.sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(api.router, prefix="/hypervisor")
    app.dependency_overrides[get_current_active_user] = auth
    app.dependency_overrides[api.get_db] = session
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        url = f"/hypervisor/controllers/{c.controller}/nodes/pve1/reboot"
        response = await client.post(url, json=body.model_dump(mode="json"))
        if guard == "accepted":
            # Watched for a new boot time since the project's decision of 2026-12-08.
            assert response.status_code == 202
            assert response.json()["provider_task"]["detail"] == "node_power_awaiting_readback"
            assert response.json()["provider_task"]["status"] == "pending"
            assert (await client.post(url, params={"confirmed": True})).status_code == 422
        else:
            assert response.status_code in {403, 404} and not c.calls


@pytest.mark.parametrize(
    "field,value",
    [("confirmed", "true"), ("force", "true"), ("purge", 1), ("expected_digest", "bad")],
)
def test_strict_control_contract(field, value):
    with pytest.raises(ValidationError):
        ClusterOperationRequest(
            **{"request_id": uuid4(), "expected_digest": "a" * 64, field: value}
        )


async def test_digest_ignores_volatile_usage_but_covers_ha_configuration(system):
    c = system
    before = await reviewed(c)
    c.state.guests[0]["cpu"] = 0.87
    c.state.guests.reverse()
    after = await reviewed(c)
    assert before.expected_digest == after.expected_digest
    c.state.resources.append({"sid": "vm:101", "state": "started"})
    assert (await reviewed(c)).expected_digest != before.expected_digest


async def test_distinct_intents_cannot_dispatch_concurrently(system):
    c = system
    body = await reviewed(c)
    c.state.mode = "wait"
    first = asyncio.create_task(submit(c, body))
    await asyncio.wait_for(c.state.entered.wait(), 5)
    try:
        with pytest.raises(HTTPException) as exc:
            await submit(c, body.model_copy(update={"request_id": uuid4()}))
        assert exc.value.status_code == 409
        assert len(c.state.writes) == 1
    finally:
        c.state.release.set()
        await first


async def test_cancelled_dispatch_preserves_durable_claim(system):
    c = system
    body = await reviewed(c)
    c.state.mode = "wait"
    operation = asyncio.create_task(submit(c, body))
    await asyncio.wait_for(c.state.entered.wait(), 5)
    operation.cancel()
    with pytest.raises(asyncio.CancelledError):
        await operation
    assert (await submit(c, body)).status == "applying"
    assert len(c.state.writes) == 1


@pytest.mark.parametrize("unavailable", [False, True])
async def test_ha_observation_failure_remains_unknown(system, unavailable):
    c = system
    body = await reviewed(c, "ha.resource.create")
    await submit(c, body, "ha.resource.create")
    if unavailable:
        c.state.unavailable = "/cluster/ha/resources"
    else:
        c.state.resources = [{"sid": "vm:101"}, {"sid": "vm:101"}]
    await tracking.poll_due_tasks()
    assert (await rows(c))[0].provider_task["status"] == "unknown"


@pytest.mark.parametrize("action", cluster.ACTIONS)
async def test_http_routes_dispatch_only_reviewed_contracts(system, action):
    c = system
    body = await reviewed(c, action)

    async def auth():
        return c.user

    async def session():
        async with c.sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(api.router, prefix="/hypervisor")
    app.dependency_overrides[get_current_active_user] = auth
    app.dependency_overrides[api.get_db] = session
    target = target_for(action)
    kind = {"node": "", "resource": "resources", "group": "groups", "rule": "rules"}[
        action.split(".")[1] if action.startswith("ha.") else "node"
    ]
    suffix = (
        f"nodes/{target}/{action.split('.')[1]}"
        if action.startswith("node.")
        else f"ha/{kind}" + ("" if action.endswith("create") else f"/{target}")
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        base = f"/hypervisor/controllers/{c.controller}"
        review = await client.get(
            base + "/cluster-operations/review", params={"action": action, "target": target}
        )
        assert (
            review.status_code == 200 and review.json()["expected_digest"] == body.expected_digest
        )
        method = (
            "DELETE"
            if action.endswith("delete")
            else ("PUT" if action.endswith("update") else "POST")
        )
        response = await client.request(
            method, base + "/" + suffix, json=body.model_dump(mode="json")
        )
        assert response.status_code == 202, response.text
        assert response.json()["status"] == "applied" and len(c.state.writes) == 1


@pytest.mark.parametrize("flag", [0, False, "0", 1.0, "true", None])
async def test_cluster_review_still_requires_propagating_guest_visibility(system, flag):
    c = system
    c.state.permissions["/vms"]["VM.Audit"] = flag
    with pytest.raises(HTTPException):
        await reviewed(c)
    assert not c.state.writes and not await rows(c)


async def test_guest_visibility_stops_propagating_after_review_blocks_cluster_write(system):
    c = system
    body = await reviewed(c)
    c.state.permissions["/vms"]["VM.Audit"] = 0
    assert (await submit(c, body)).status == "failed"
    assert not c.state.writes


# Proxmox VE 9 HA rules (lab PVE 9.3.1, 2026-12-08: VE 9 replaced HA groups with rules).


def sent(c):
    return {k: v[0] for k, v in parse_qs(c.state.writes[0].content.decode()).items()}


@pytest.mark.parametrize(
    "action,options,expected",
    [
        (
            "ha.rule.create",
            {},
            {
                "rule": "primary",
                "type": "node-affinity",
                "resources": "vm:101,ct:102",
                "nodes": "pve1:2,pve2:1",
            },
        ),
        (
            "ha.rule.create",
            {"affinity": "negative", "strict": True, "disabled": True, "comment": "lab"},
            {
                "rule": "primary",
                "type": "node-affinity",
                "resources": "vm:101,ct:102",
                "nodes": "pve1:2,pve2:1",
                "affinity": "negative",
                "strict": "1",
                "disable": "1",
                "comment": "lab",
            },
        ),
        (
            "ha.rule.create",
            {"type": "resource-affinity", "nodes": [], "affinity": "negative"},
            {
                "rule": "primary",
                "type": "resource-affinity",
                "resources": "vm:101,ct:102",
                "affinity": "negative",
            },
        ),
        (
            "ha.rule.update",
            {"nodes": [{"node": "pve2"}]},
            {
                "type": "node-affinity",
                "resources": "vm:101,ct:102",
                "nodes": "pve2",
                "strict": "0",
                "disable": "0",
                "delete": "comment",
            },
        ),
    ],
)
async def test_rule_writes_send_what_proxmox_documents(system, action, options, expected):
    """POST and PUT /cluster/ha/rules as the VE 9.3.1 API schema has them: a node-affinity
    rule's affinity only when negative (VE 9.3 is the first documented with it); an edit
    sends every setting, an empty comment as a deletion."""
    c = system
    body = await reviewed(c, action, **options)
    assert (await submit(c, body, action)).status == "applied"
    assert sent(c) == expected
    assert c.state.writes[0].method == ("POST" if action.endswith("create") else "PUT")
    await tracking.poll_due_tasks()
    assert (await rows(c))[0].provider_task["detail"] == "ha_configuration_verified"


async def test_an_edit_away_from_negative_sends_positive(system):
    c = system
    c.state.rules = [rule_row("primary", affinity="negative")]
    body = await reviewed(c, "ha.rule.update")
    assert (await submit(c, body, "ha.rule.update")).status == "applied"
    assert sent(c)["affinity"] == "positive"
    await tracking.poll_due_tasks()
    assert (await rows(c))[0].provider_task["status"] == "succeeded"


async def test_rule_delete_sends_nothing_but_the_name(system):
    c = system
    body = await reviewed(c, "ha.rule.delete")
    assert (await submit(c, body, "ha.rule.delete")).status == "applied"
    write = c.state.writes[0]
    assert write.method == "DELETE" and write.url.path.endswith("/cluster/ha/rules/primary")
    assert not write.content


async def test_rule_digest_ignores_listing_order_digest_and_order(system):
    """Proxmox lists a storage's content types in a different order on each read (lab,
    2026-12-08); a rule's resources and nodes are lists too, so the review must not
    trust their order, nor the file digest and order Proxmox adds to each row."""
    c = system
    c.state.rules = [rule_row("primary", resources="vm:101,ct:102", nodes="pve1:1,pve2")]
    first = (await reviewed(c, "ha.rule.delete")).expected_digest
    c.state.rules = [
        rule_row(
            "primary", resources="ct:102,vm:101", nodes="pve2,pve1:1", digest="e" * 40, order=7
        )
    ]
    assert (await reviewed(c, "ha.rule.delete")).expected_digest == first
    c.state.rules = [rule_row("primary", resources="vm:101,ct:102", nodes="pve1:1,pve2", strict=1)]
    assert (await reviewed(c, "ha.rule.delete")).expected_digest != first


@pytest.mark.parametrize(
    "action,options,rules",
    [
        ("ha.rule.create", {"resources": ["vm:101", "ct:999"]}, []),
        ("ha.rule.create", {"nodes": [{"node": "pve9"}]}, []),
        ("ha.rule.create", {}, [rule_row("primary")]),
        ("ha.rule.update", {}, [rule_row("unrelated")]),
        ("ha.rule.update", {"type": "resource-affinity", "nodes": []}, []),
        ("ha.rule.delete", {}, [rule_row("unrelated")]),
    ],
)
async def test_rule_writes_refused_before_any_call(system, action, options, rules):
    """An unmanaged resource (Proxmox refuses those too), a node outside the cluster, a
    rule that already exists or is not there, a type change: refused, nothing sent."""
    c = system
    c.state.rules = rules
    body = await reviewed(c, action, **options)
    assert (await submit(c, body, action)).status == "failed"
    assert not c.state.writes


@pytest.mark.parametrize(
    "fields",
    [
        {"nodes": []},
        {"type": "resource-affinity", "nodes": [], "resources": ["vm:101"]},
        {"type": "resource-affinity", "strict": True, "nodes": []},
        {"type": "resource-affinity"},
        {"resources": ["vm:101", "vm:101"]},
        {"resources": ["qemu:101"]},
        {"nodes": [{"node": "pve1"}, {"node": "pve1", "priority": 1}]},
        {"strict": "true"},
        {"rule": "9lives"},
        {"rule": "x"},
    ],
)
def test_rule_request_shape(fields):
    with pytest.raises(ValidationError):
        HARuleRequest(
            request_id=uuid4(), expected_digest="a" * 64, **{"rule": "primary", **RULE, **fields}
        )


async def test_rules_on_an_older_proxmox_and_groups_on_ve9_say_which_it_has(system):
    c = system
    c.state.answers["/cluster/ha/rules"] = httpx.Response(
        501, json={"data": None, "message": "Method 'GET /cluster/ha/rules' not implemented"}
    )
    with pytest.raises(HTTPException) as exc:
        await reviewed(c, "ha.rule.create")
    assert exc.value.status_code == 409 and exc.value.detail == HA_RULES_ABSENT
    c.state.answers["/cluster/ha/groups"] = httpx.Response(
        500,
        json={
            "data": None,
            "message": "cannot index groups: ha groups have been migrated to rules\n",
        },
    )
    with pytest.raises(HTTPException) as exc:
        await reviewed(c, "ha.group.create")
    assert exc.value.status_code == 409 and exc.value.detail == HA_GROUPS_REPLACED
    assert not c.state.writes and not await rows(c)


@pytest.mark.parametrize("row", [{"strict": "yes"}, {"nodes": "pve1:high"}, {"rule": "-x"}])
async def test_malformed_rule_listing_fails_closed(system, row):
    c = system
    c.state.rules = [{**rule_row("other"), **row}]
    with pytest.raises(HTTPException) as exc:
        await reviewed(c, "ha.rule.create")
    assert exc.value.status_code == 502 and not c.state.writes


async def test_rule_edit_path_must_name_the_body_rule(system):
    c = system
    body = await reviewed(c, "ha.rule.update")

    async def auth():
        return c.user

    async def session():
        async with c.sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(api.router, prefix="/hypervisor")
    app.dependency_overrides[get_current_active_user] = auth
    app.dependency_overrides[api.get_db] = session
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        response = await client.put(
            f"/hypervisor/controllers/{c.controller}/ha/rules/other",
            json=body.model_dump(mode="json"),
        )
    assert response.status_code == 400 and not c.state.writes and not await rows(c)


@pytest.mark.parametrize("action", [a for a in cluster.ACTIONS if a.startswith("ha.")])
async def test_a_missing_privilege_is_named(system, action):
    """Proxmox checks Sys.Console at / for every HA change; the lab token without it got
    "403 Permission check failed (/, Sys.Console)" (VE 9.3.1, 2026-12-08). The receipt
    names the privilege instead of "Provider rejected cluster operation"."""
    c = system
    body = await reviewed(c, action)
    c.state.mode = "denied"
    assert (await submit(c, body, action)).status == "failed"
    reason = (await rows(c))[0].failure_reason
    assert "Sys.Console on /" in reason and len(c.state.writes) == 1


@pytest.mark.parametrize("action", ["node.reboot", "ha.resource.delete"])
async def test_a_cluster_with_an_offline_node_can_be_reviewed(system, action):
    """E148: the guests of an offline node have the status "unknown", which the review took
    for a malformed inventory: no cluster operation worked while one node was down."""
    c = system
    c.state.status[2]["online"] = 0
    c.state.guests[1] = {"id": "lxc/102", "vmid": 102, "type": "lxc", "node": "pve2"} | {
        "status": "unknown"
    }
    receipt = await submit(c, await reviewed(c, action), action)
    assert receipt.status == "applied" and len(c.state.writes) == 1


@pytest.mark.parametrize("action", ["node.shutdown", "ha.resource.delete"])
async def test_a_guest_of_unknown_status_on_an_online_node_is_refused(system, action):
    """E148: only the guests of an offline node are "unknown" by nature. On the node that is
    being powered off, a guest that may be running was passed on as nothing to interrupt."""
    c = system
    c.state.guests[0]["status"] = "unknown"
    with pytest.raises(HTTPException) as refused:
        await reviewed(c, action)
    assert refused.value.status_code == 502 and not c.state.writes
    guest = c.state.guests[0]
    assert f"guest {guest['vmid']} on node {guest['node']}" in refused.value.detail


async def test_a_guest_status_proxmox_does_not_use_stays_refused(system):
    c = system
    c.state.guests[1]["status"] = "fine"
    with pytest.raises(HTTPException) as refused:
        await reviewed(c)
    assert refused.value.status_code == 502 and not c.state.writes
