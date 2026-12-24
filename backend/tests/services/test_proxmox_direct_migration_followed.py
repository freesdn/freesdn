# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E914: a migration to another cluster, made by the request itself, is followed to its end.

Proxmox answers with a task and copies the guest for minutes after. The row said "applied" and
nothing read that task: a failed migration looked done, and no guard knew the guest was moving.
"""

from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from sqlalchemy import select

from app.api.v1.endpoints import adapter_omada_vpn
from app.core.dependencies import get_current_user
from app.db.session import get_session
from app.models.core import Controller
from app.models.staging import AdapterPendingChange
from app.modules.hypervisor.schemas import RemoteMigrateContainerRequest
from app.modules.hypervisor.service import HypervisorService
from app.services.adapter_proxmox_container import GatewayProxmoxContainerService
from app.services.adapter_proxmox_vm import GatewayProxmoxVmService
from app.services.adapter_staging import AdapterStagingService
from app.services.hypervisor_cluster_operations import guard_cluster_conflicts
from app.services.proxmox_task_tracking import poll_due_tasks
from tests.adapters.test_proxmox_write_outcomes import UPID
from tests.services.test_hypervisor_guest_changes import guest as guest
from tests.services.test_hypervisor_guest_changes import submit
from tests.services.test_hypervisor_power import power as power
from tests.services.test_hypervisor_power import rows

KINDS = [("vm", "qemu"), ("container", "lxc")]


@pytest.fixture
async def cluster(guest, monkeypatch):
    """The guest's cluster; ``sent`` holds the migrations it was asked for."""
    guest.sent = []
    guest.answer = UPID
    plain = guest.handler

    async def dispatch(request):
        if request.url.path.endswith("/remote_migrate"):
            guest.sent.append(request.url.path)
            return httpx.Response(200, json={"data": guest.answer})
        return await plain(request)

    guest.handler = dispatch
    monkeypatch.setattr(
        HypervisorService,
        "_get_adapter",
        staticmethod(GatewayProxmoxVmService._get_proxmox_adapter),
    )
    return guest


@pytest.fixture
async def page(cluster):
    """The routes of Pending Changes, where a held operator is sent to look."""
    app = FastAPI()
    app.include_router(adapter_omada_vpn.router)

    async def session():
        async with cluster.sessions() as db:
            yield db

    app.dependency_overrides[get_session] = session
    app.dependency_overrides[get_current_user] = lambda: cluster.user
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


async def _migrate(c, kind="vm", delete_source=False):
    # model_construct: the check of the other cluster's host is not what these tests are about.
    request = RemoteMigrateContainerRequest.model_construct(
        target_host="pve-b.example.net",
        target_port=8006,
        target_user="root@pam!migrate",
        target_token="token-secret",
        target_fingerprint=None,
        target_storage="local-lvm",
        target_bridge="vmbr0",
        online=True,
        restart=False,
        delete_source=delete_source,
        confirmed=True,
    )
    async with c.sessions() as db:
        controller = await db.get(Controller, c.controller)
        call = getattr(HypervisorService(db), f"remote_migrate_{kind}")
        return await call(controller, "pve1", 101, request)


async def _apply_staged_migration(c, kind="vm", **options):
    """Apply the migration that waits in Pending Changes (a refused one stays there), or stage
    it first."""
    feature = f"proxmox.{kind}.remote_migrate"
    async with c.sessions() as db:
        staging = AdapterStagingService(db)
        change_id = await db.scalar(
            select(AdapterPendingChange.id).where(
                AdapterPendingChange.feature == feature, AdapterPendingChange.status == "pending"
            )
        )
        if change_id is None:
            change = await staging.stage_change(
                organization_id=c.org,
                site_id=c.site,
                controller_id=c.controller,
                feature=feature,
                operation="create",
                target_id="101",
                payload={
                    "node": "pve1",
                    "vmid": 101,
                    "target_endpoint": "host=pve-b.example.net",
                    "target_storage": "local-lvm",
                    "target_bridge": "vmbr0",
                    **options,
                },
                actor_id=c.user.id,
            )
            change_id = change.id
        service = {"vm": GatewayProxmoxVmService, "container": GatewayProxmoxContainerService}[kind]
        return await staging.apply_change(
            change_id,
            force=True,
            confirmed=True,
            actor_id=c.user.id,
            applier=service(db).build_applier(None),
        )


MIGRATIONS = {"direct": _migrate, "staged": _apply_staged_migration}


async def _other(c, feature, **values):
    async with c.sessions() as db:
        db.add(
            AdapterPendingChange(
                organization_id=c.org,
                site_id=c.site,
                controller_id=c.controller,
                feature=feature,
                operation="create",
                payload={"node": "pve1"},
                **values,
            )
        )
        await db.commit()


@pytest.mark.parametrize(("kind", "vm_type"), KINDS)
@pytest.mark.parametrize(
    ("task_exit", "ended"), [("OK", "succeeded"), ("migration aborted", "failed")]
)
async def test_the_end_of_the_task_is_recorded(cluster, kind, vm_type, task_exit, ended):
    reply = await _migrate(cluster, kind)
    assert reply.data == {"upid": UPID, "vmid": 101}
    assert cluster.sent == [f"/nodes/pve1/{vm_type}/101/remote_migrate"]
    (row,) = await rows(cluster)
    assert row.status == "applied"
    assert row.provider_task == {"id": UPID, "node": "pve1", "status": "pending"}

    cluster.guest.task_exit = task_exit
    assert await poll_due_tasks() == {"polled": 1}

    (row,) = await rows(cluster)
    assert row.provider_task["status"] == ended
    assert row.provider_task_next_poll_at is None
    assert len(cluster.sent) == 1


@pytest.mark.parametrize(("kind", "vm_type"), KINDS)
async def test_a_moving_guest_takes_no_other_change(cluster, kind, vm_type):
    await _migrate(cluster, kind)
    with pytest.raises(HTTPException) as refused:
        await submit(cluster, "config", vm_type)
    assert refused.value.status_code == 409
    assert cluster.guest.writes == []

    # The refused change waits; the same request goes through once the guest has moved.
    await poll_due_tasks()
    assert (await submit(cluster, "config", vm_type)).status == "applied"


async def test_a_node_is_not_restarted_under_a_moving_guest(cluster):
    await _migrate(cluster)
    reboot = SimpleNamespace(
        id=uuid4(),
        feature="proxmox.node.reboot",
        organization_id=cluster.org,
        controller_id=cluster.controller,
        payload={"node": "pve1"},
    )
    async with cluster.sessions() as db:
        with pytest.raises(HTTPException) as refused:
            await guard_cluster_conflicts(db, reboot)
    assert refused.value.status_code == 409


async def test_a_migration_does_not_start_while_a_node_restarts(cluster):
    """As for its staged twin."""
    await _other(cluster, "proxmox.node.reboot", status="applying")
    with pytest.raises(HTTPException) as refused:
        await _migrate(cluster)
    assert refused.value.status_code == 409
    assert cluster.sent == []
    assert sorted(row.status for row in await rows(cluster)) == ["applying", "failed"]


@pytest.mark.parametrize("how", MIGRATIONS)
@pytest.mark.parametrize("kind", ["vm", "container"])
async def test_a_migration_does_not_start_while_its_guest_is_changed(cluster, kind, how):
    """The other way round of E914: a disk being resized, or a change with an unknown end."""
    await _other(cluster, f"proxmox.{kind}.config", target_id="101", status="applying")
    with pytest.raises(HTTPException) as refused:
        await MIGRATIONS[how](cluster, kind)
    assert refused.value.status_code == 409
    assert "Pending Changes" in str(refused.value.detail)
    assert cluster.sent == []


@pytest.mark.parametrize("how", MIGRATIONS)
@pytest.mark.parametrize(("kind", "vm_type"), KINDS)
async def test_a_migration_does_not_wait_for_the_guests_restart(cluster, kind, vm_type, how):
    """E914: new cores or memory are saved and wait up to 7 days for the guest's restart, in a
    row that nobody can resolve. Another change of that guest still waits for it."""
    cluster.guest.mode = "pending_restart"
    receipt = await submit(cluster, "config", vm_type)
    assert receipt.provider_task.detail == "configuration_pending_restart"
    with pytest.raises(HTTPException) as refused:
        await submit(cluster, "config", vm_type, request_id=uuid4(), cores=6)
    assert refused.value.status_code == 409

    await MIGRATIONS[how](cluster, kind)
    assert cluster.sent == [f"/nodes/pve1/{vm_type}/101/remote_migrate"]


@pytest.mark.parametrize(
    ("how", "delete_source"),
    [("direct", True), ("staged", True), ("staged", "true"), ("staged", 1)],
)
@pytest.mark.parametrize(("kind", "vm_type"), KINDS)
async def test_a_migration_that_deletes_the_source_waits_for_the_guests_restart(
    cluster, kind, vm_type, how, delete_source
):
    """E914: Proxmox does not take the saved values to the other cluster (from its source; the
    lab cluster confirms it later), and with the source they would be lost without a word."""
    cluster.guest.mode = "pending_restart"
    await submit(cluster, "config", vm_type)
    with pytest.raises(HTTPException) as refused:
        await MIGRATIONS[how](cluster, kind, delete_source=delete_source)
    assert refused.value.status_code == 409
    assert "restart the guest first" in refused.value.detail
    assert "migrate without deleting the source" in refused.value.detail
    assert cluster.sent == []

    # The guest was restarted: it runs with the saved values.
    cluster.guest.current = None
    await poll_due_tasks()
    await MIGRATIONS[how](cluster, kind, delete_source=delete_source)
    assert cluster.sent == [f"/nodes/pve1/{vm_type}/101/remote_migrate"]


@pytest.mark.parametrize("how", MIGRATIONS)
@pytest.mark.parametrize(
    "task",
    [
        {"id": UPID, "node": "pve1", "status": "pending"},
        {"id": UPID, "node": "pve1", "status": "running", "detail": None},
        {"status": "unknown", "detail": "manual_verification_required"},
    ],
    ids=["pending", "running", "unknown"],
)
async def test_a_migration_waits_for_any_other_unfinished_task(cluster, how, task):
    """E914: most of these rows have no detail at all."""
    await _other(cluster, "proxmox.vm.clone", target_id="101", status="applied", provider_task=task)
    with pytest.raises(HTTPException) as refused:
        await MIGRATIONS[how](cluster)
    assert refused.value.status_code == 409
    assert cluster.sent == []


@pytest.mark.parametrize("how", MIGRATIONS)
async def test_a_migration_does_not_wait_for_another_guest(cluster, how):
    await _other(cluster, "proxmox.vm.config", target_id="102", status="applying")
    await MIGRATIONS[how](cluster)
    assert cluster.sent == ["/nodes/pve1/qemu/101/remote_migrate"]


async def test_a_migration_with_an_unreadable_end_can_be_resolved(cluster, page):
    """It holds the guest back, so an operator has to see it and be able to clear it."""
    cluster.answer = "not a task"
    await _migrate(cluster)
    with pytest.raises(HTTPException):
        await submit(cluster, "config")

    listed = await page.get(
        f"/gateway-vpn/changes/by-gateway/{cluster.controller}",
        params={"vendor": "proxmox", "status": "all"},
    )
    held = [c for c in listed.json() if c["feature"] == "direct.hypervisor.vm.remote_migrate"]
    assert [c["provider_task"]["status"] for c in held] == ["unknown"], listed.text
    resolved = await page.post(
        f"/gateway-vpn/changes/{held[0]['id']}/discard", params={"force": True}
    )
    assert (resolved.status_code, resolved.json()["status"]) == (200, "discarded"), resolved.text

    assert (await submit(cluster, "config")).status == "applied"


async def test_a_running_migration_cannot_be_resolved_away(cluster, page):
    await _migrate(cluster)
    (row,) = await rows(cluster)
    refused = await page.post(f"/gateway-vpn/changes/{row.id}/discard", params={"force": True})
    assert refused.status_code == 409


async def test_other_direct_writes_stay_out_of_the_proxmox_list(cluster, page):
    """Only the migrations are followed; a guest command leaves no task behind."""
    await _other(cluster, "direct.hypervisor.guest_agent.exec", status="applied")
    listed = await page.get(
        f"/gateway-vpn/changes/by-gateway/{cluster.controller}",
        params={"vendor": "proxmox", "status": "all"},
    )
    assert (listed.status_code, listed.json()) == (200, [])
