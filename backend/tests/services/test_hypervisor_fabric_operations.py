# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Every hypervisor Fabric operation reaches Proxmox once an operator signs it off (E141).

Real staging rows and the real applier; Proxmox itself is a fake HTTP transport.

``hypervisor.vm.migrate`` staged ``target_node`` while its applier reads ``target``, the
power, migrate and clone operations offered containers although they stage a change of a
virtual machine, and a node's reboot and shutdown were refused by staging every time.
"""

from urllib.parse import parse_qs
from uuid import UUID

import httpx
import pytest

from app.api.v1.endpoints.adapter_omada_vpn import _service_for_feature
from app.core.fabric.execution import OperationContext
from app.core.fabric.executor import OperationExecutor
from app.models.staging import AdapterPendingChange
from app.modules.hypervisor.module import HypervisorModule
from app.services.adapter_proxmox_snapshot import GatewayProxmoxSnapshotService
from app.services.adapter_proxmox_vm import GatewayProxmoxVmService
from app.services.adapter_staging import AdapterStagingService
from tests.adapters.test_proxmox_write_outcomes import UPID
from tests.services.test_hypervisor_power import power as power
from tests.services.test_hypervisor_power import rows

OPERATIONS = {op.id: op for op in HypervisorModule().get_operations()}
GUEST = "/nodes/pve1/qemu/101"

# What each operation is given besides the guest, and the request Proxmox then gets.
REQUESTS = {
    "hypervisor.vm.snapshot": (
        {"snapname": "before", "description": "by an automation"},
        f"{GUEST}/snapshot",
        {"snapname": ["before"], "description": ["by an automation"]},
    ),
    "hypervisor.vm.start": ({}, f"{GUEST}/status/start", {}),
    "hypervisor.vm.stop": ({}, f"{GUEST}/status/stop", {}),
    "hypervisor.vm.shutdown": ({}, f"{GUEST}/status/shutdown", {}),
    "hypervisor.vm.reboot": ({}, f"{GUEST}/status/reboot", {}),
    "hypervisor.vm.suspend": ({}, f"{GUEST}/status/suspend", {}),
    "hypervisor.vm.resume": ({}, f"{GUEST}/status/resume", {}),
    "hypervisor.vm.migrate": (
        {"target_node": "pve2", "online": True},
        f"{GUEST}/migrate",
        {"target": ["pve2"], "online": ["1"]},
    ),
    "hypervisor.vm.clone": (
        {"newid": 201, "name": "copy"},
        f"{GUEST}/clone",
        {"newid": ["201"], "name": ["copy"], "full": ["1"]},
    ),
}


@pytest.fixture
async def proxmox(power, monkeypatch):
    power.writes = []

    async def answer(request):
        if request.method != "GET":
            body = parse_qs(request.content.decode(), keep_blank_values=True)
            power.writes.append((request.url.path, body))
        return httpx.Response(200, json={"data": UPID})

    power.handler = answer
    monkeypatch.setattr(
        GatewayProxmoxSnapshotService,
        "_get_proxmox_adapter",
        staticmethod(GatewayProxmoxVmService._get_proxmox_adapter),
    )
    return power


async def invoke(c, op_id, **params):
    async with c.sessions() as db:
        return await OperationExecutor().execute(
            OPERATIONS[op_id],
            OperationContext(
                organization_id=c.org,
                params={"controller_id": str(c.controller), "node": "pve1", "vmid": 101, **params},
                actor_id=c.user.id,
                db=db,
            ),
        )


async def sign_off(c, change_id):
    async with c.sessions() as db:
        change = await db.get(AdapterPendingChange, UUID(change_id))
        applier = _service_for_feature(change.feature, db).build_applier(change)
        return await AdapterStagingService(db).apply_change(
            change.id, force=True, applier=applier, actor_id=c.user.id
        )


def test_every_offered_operation_is_covered_here():
    """E141: an operation joins the catalog with the request it sends, or not at all."""
    assert set(OPERATIONS) == set(REQUESTS)


@pytest.mark.parametrize("op_id", sorted(REQUESTS))
async def test_a_signed_off_operation_sends_its_request(proxmox, op_id):
    """E141: what the executor stages is what the applier takes."""
    params, path, body = REQUESTS[op_id]
    staged = await invoke(proxmox, op_id, **params)
    assert staged.success, staged.error
    assert proxmox.writes == []  # staged only

    change = await sign_off(proxmox, staged.staged_change_id)
    assert (change.status, change.failure_reason) == ("applied", None)
    assert proxmox.writes == [(path, body)]


async def test_a_container_snapshot_goes_to_the_container(proxmox):
    staged = await invoke(proxmox, "hypervisor.vm.snapshot", snapname="before", vm_type="lxc")
    assert staged.success, staged.error
    assert (await sign_off(proxmox, staged.staged_change_id)).status == "applied"
    assert proxmox.writes == [("/nodes/pve1/lxc/101/snapshot", {"snapname": ["before"]})]


@pytest.mark.parametrize("op_id", sorted(set(REQUESTS) - {"hypervisor.vm.snapshot"}))
async def test_an_operation_on_a_vm_refuses_a_container(proxmox, op_id):
    """E141: the change would have gone to a virtual machine's path with the container's id."""
    assert "vm_type" not in OPERATIONS[op_id].input_schema["properties"]
    refused = await invoke(proxmox, op_id, vm_type="lxc", **REQUESTS[op_id][0])
    assert not refused.success and "containers" in refused.error
    assert await rows(proxmox) == []


async def test_a_key_the_change_does_not_take_is_named(proxmox):
    """E915: a saved connection that passes such a key failed with "could not stage change"."""
    refused = await invoke(proxmox, "hypervisor.vm.clone", newid=201, target_storage="fast")
    assert (refused.success, refused.error_code) == (False, "STAGE_FAILED")
    assert "does not take 'target_storage'" in refused.error
    assert await rows(proxmox) == []


async def test_a_migration_without_a_node_is_refused_before_it_is_staged(proxmox):
    refused = await invoke(proxmox, "hypervisor.vm.migrate")
    assert not refused.success and "target_node" in refused.error
    assert await rows(proxmox) == []
