# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E914: every followed Proxmox change whose outcome is unknown can be resolved.

Such a row holds its guest back. The reviewed changes and the migrations could be cleared, a
backup, restore, snapshot, clone or power action could not, and its guest stayed held for good.
Resolving acknowledges the row; nothing is sent to Proxmox.
"""

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi import HTTPException

from app.api.v1.endpoints.adapter_omada_vpn import (
    _required_apply_permission,
    _required_apply_role,
)
from app.core.dependencies import CurrentUser
from app.models.core import User, UserRole
from app.models.staging import AdapterPendingChange
from app.services import (
    adapter_proxmox_backup,
    adapter_proxmox_cluster,
    adapter_proxmox_container,
    adapter_proxmox_firewall,
    adapter_proxmox_ha,
    adapter_proxmox_node,
    adapter_proxmox_snapshot,
    adapter_proxmox_storage,
    adapter_proxmox_vm,
)
from app.services.proxmox_task_tracking import DIRECT_MIGRATION_FEATURES, poll_due_tasks
from tests.adapters.test_proxmox_write_outcomes import UPID
from tests.services.test_hypervisor_guest_changes import guest as guest
from tests.services.test_hypervisor_guest_changes import submit
from tests.services.test_hypervisor_power import power as power
from tests.services.test_proxmox_direct_migration_followed import cluster as cluster
from tests.services.test_proxmox_direct_migration_followed import page as page

STAGED = {
    feature
    for service in (
        adapter_proxmox_backup,
        adapter_proxmox_cluster,
        adapter_proxmox_container,
        adapter_proxmox_firewall,
        adapter_proxmox_ha,
        adapter_proxmox_node,
        adapter_proxmox_snapshot,
        adapter_proxmox_storage,
        adapter_proxmox_vm,
    )
    for feature, _operation in service._APPLY
}
# What a site administrator has to resolve, as they have to apply it.
SITE_ADMIN = DIRECT_MIGRATION_FEATURES | {
    "proxmox.backup.prune",
    "proxmox.backup.restore",
    "proxmox.container.destroy",
    "proxmox.container.remote_migrate",
    "proxmox.node.certificate_delete",
    "proxmox.node.certificate_upload",
    "proxmox.node.reboot",
    "proxmox.node.shutdown",
    "proxmox.snapshot.delete",
    "proxmox.snapshot.rollback",
    "proxmox.storage.delete_volume",
    "proxmox.vm.cloudinit",
    "proxmox.vm.cloudinit_regenerate",
    "proxmox.vm.destroy",
    "proxmox.vm.guest_agent_exec",
    "proxmox.vm.guest_agent_file_write",
    "proxmox.vm.remote_migrate",
}
UNKNOWN = {"id": UPID, "node": "pve1", "status": "unknown", "detail": "observation_unavailable"}


async def _row(c, feature, task=UNKNOWN, **payload):
    async with c.sessions() as db:
        row = AdapterPendingChange(
            organization_id=c.org,
            site_id=c.site,
            controller_id=c.controller,
            feature=feature,
            operation="create",
            status="applied",
            payload={"node": "pve1", "vmid": 101, **payload},
            applied_response={"data": UPID},
            provider_task=task,
        )
        db.add(row)
        await db.commit()
        return row.id


async def _resolve(page, change, force=True):
    return await page.post(f"/gateway-vpn/changes/{change}/discard", params={"force": force})


@pytest.mark.parametrize("feature", sorted(STAGED | DIRECT_MIGRATION_FEATURES))
async def test_an_unknown_outcome_can_be_resolved(cluster, page, feature):
    change = await _row(cluster, feature)
    assert (await _resolve(page, change, force=False)).status_code == 409
    resolved = await _resolve(page, change)
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["status"] == "discarded"
    task = resolved.json()["provider_task"]
    # Never made a success.
    assert (task["status"], task["detail"]) == ("unknown", "operator_resolved_unknown_outcome")
    assert cluster.calls == []


@pytest.mark.parametrize(
    "feature",
    [
        "proxmox.backup.run",
        "proxmox.backup.restore",
        "proxmox.snapshot.create",
        "proxmox.vm.clone",
        "proxmox.vm.stop",
    ],
)
async def test_a_resolved_change_no_longer_holds_its_guest(cluster, page, feature):
    change = await _row(cluster, feature)
    with pytest.raises(HTTPException) as refused:
        await submit(cluster, "config")
    assert refused.value.status_code == 409
    assert (await _resolve(page, change)).status_code == 200
    assert (await submit(cluster, "config")).status == "applied"


@pytest.mark.parametrize("task", ["pending", "running", "succeeded", "warnings", "failed", None])
async def test_only_an_unknown_outcome_can_be_resolved(cluster, page, task):
    known = {**UNKNOWN, "status": task} if task else None
    for feature in ("proxmox.backup.run", "proxmox.vm.start"):
        change = await _row(cluster, feature, known)
        assert (await _resolve(page, change)).status_code == 409


async def test_a_change_that_is_not_followed_cannot_be_resolved(cluster, page):
    change = await _row(cluster, "direct.hypervisor.node.apt_refresh")
    assert (await _resolve(page, change)).status_code == 409


LOST = httpx.Response(595, json={"data": None})
# What Proxmox says of a task that is no longer in its log.
FORGOTTEN = httpx.Response(400, json={"errors": {"upid": "no such task"}})


@pytest.fixture
def read(cluster):
    """One more read of the task of a change; ``answer`` in place of the task's own."""
    plain = cluster.handler

    async def once(change, answer=None):
        async def dispatch(request):
            if answer is not None and "/tasks/" in request.url.path:
                return httpx.Response(answer.status_code, content=answer.content)
            return await plain(request)

        cluster.handler = dispatch
        async with cluster.sessions() as db:
            row = await db.get(AdapterPendingChange, change)
            row.applied_at = row.applied_at or datetime.now(UTC)
            row.provider_task_next_poll_at = datetime.now(UTC) - timedelta(seconds=1)
            await db.commit()
        assert await poll_due_tasks() == {"polled": 1}
        async with cluster.sessions() as db:
            return (await db.get(AdapterPendingChange, change)).provider_task["status"]

    return once


RUNNING = {"id": UPID, "node": "pve1", "status": "running"}


async def test_one_lost_answer_does_not_let_a_running_restore_go(cluster, page, read):
    """E981: resolved after one failed read, a restore that still ran no longer held its guest
    or a node restart back."""
    change = await _row(cluster, "proxmox.backup.restore", RUNNING)
    assert await read(change, LOST) == "unknown"
    refused = await _resolve(page, change)
    assert refused.status_code == 409
    assert "asked again within 5 minutes" in refused.json()["detail"]

    # It ran all along, and the next lost answer is again the first one.
    cluster.guest.task_status = "running"
    assert await read(change) == "running"
    assert (await _resolve(page, change)).status_code == 409
    for _ in range(2):
        assert await read(change, LOST) == "unknown"
        assert (await _resolve(page, change)).status_code == 409

    assert await read(change, LOST) == "unknown"
    assert (await _resolve(page, change)).status_code == 200


async def test_a_task_is_read_again_soon_after_one_lost_answer(cluster, read):
    """E1658: a snapshot was done, and one slow answer held its guest for five minutes more."""
    change = await _row(cluster, "proxmox.snapshot.create", RUNNING)
    for answer, minutes in ((LOST, 1), (LOST, 5), (LOST, 5)):
        began = datetime.now(UTC)
        assert await read(change, answer) == "unknown"
        async with cluster.sessions() as db:
            due = (await db.get(AdapterPendingChange, change)).provider_task_next_poll_at
        assert timedelta(0) <= due - began - timedelta(minutes=minutes) < timedelta(seconds=30)


async def test_a_task_proxmox_no_longer_knows_can_be_resolved(cluster, page, read):
    """E981: no read of it will ever succeed."""
    change = await _row(cluster, "proxmox.vm.clone", RUNNING)
    for _ in range(2):
        assert await read(change, FORGOTTEN) == "unknown"
        assert (await _resolve(page, change)).status_code == 409
    assert await read(change, FORGOTTEN) == "unknown"
    assert (await _resolve(page, change)).status_code == 200


@pytest.mark.parametrize("why", ["no worker runs", "the cluster is not asked"])
async def test_a_second_read_that_never_comes_is_not_waited_for(
    cluster, page, read, monkeypatch, why
):
    """E981: nobody is left without a way to resolve a change."""
    change = await _row(cluster, "proxmox.backup.run", RUNNING)
    assert await read(change, LOST) == "unknown"
    if why == "the cluster is not asked":
        monkeypatch.setattr("app.core.device_breaker.controller_breaker.peek", lambda _key: "open")
        for _ in range(3):
            assert await read(change) == "unknown"
    assert (await _resolve(page, change)).status_code == 409
    async with cluster.sessions() as db:
        row = await db.get(AdapterPendingChange, change)
        since = (datetime.now(UTC) - timedelta(minutes=11)).isoformat()
        row.provider_task = {**row.provider_task, "checked_at": since}
        await db.commit()
    assert (await _resolve(page, change)).status_code == 200


def test_resolving_takes_what_applying_takes():
    features = STAGED | DIRECT_MIGRATION_FEATURES
    assert {_required_apply_permission(feature) for feature in features} == {"hypervisor:write"}
    assert {f for f in features if _required_apply_role(f) == "site_admin"} == SITE_ADMIN


@pytest.mark.parametrize(
    ("role", "permissions", "feature", "status"),
    [
        (UserRole.VIEWER, ["hypervisor:read"], "proxmox.backup.run", 403),
        (UserRole.OPERATOR, ["hypervisor:read"], "proxmox.vm.start", 403),
        (UserRole.OPERATOR, ["hypervisor:write"], "proxmox.vm.start", 200),
        (UserRole.OPERATOR, ["hypervisor:write"], "proxmox.backup.restore", 403),
        (UserRole.OPERATOR, ["hypervisor:write"], "proxmox.snapshot.rollback", 403),
        (UserRole.SITE_ADMIN, ["hypervisor:write"], "proxmox.backup.restore", 200),
    ],
)
async def test_who_may_resolve(cluster, page, role, permissions, feature, status):
    change = await _row(cluster, feature)
    user = User(id=cluster.user.id, organization_id=cluster.org, role=role)
    cluster.user = CurrentUser(user, permissions)
    assert (await _resolve(page, change)).status_code == status


@pytest.mark.parametrize("feature", ["proxmox.backup.run", "proxmox.backup.restore"])
async def test_no_secret_of_a_backup_or_restore_is_shown(cluster, page, feature):
    """Their appliers read none, but nothing refuses a restore staged with one beside."""
    secrets = {
        "cipassword": "guest-secret",
        "target_endpoint": "apitoken=PVEAPIToken=root@pam!m=token-secret,host=192.0.2.9",
        "options": {"encryption_key": "archive-secret"},
    }
    change = await _row(cluster, feature, archive="local:backup/vzdump.vma.zst", **secrets)
    resolved = await _resolve(page, change)
    assert resolved.status_code == 200, resolved.text
    listed = await page.get(
        f"/gateway-vpn/changes/by-gateway/{cluster.controller}",
        params={"vendor": "proxmox", "status": "all"},
    )
    assert [row["id"] for row in listed.json()] == [str(change)]
    for shown in (resolved.json(), *listed.json()):
        assert "-secret" not in json.dumps(shown)
        assert shown["payload"]["archive"] == "local:backup/vzdump.vma.zst"
