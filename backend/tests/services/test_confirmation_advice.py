# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E516: what a refused change tells the operator to do has to work.

It said "re-stage with confirmed=true", and staging strips that field: the confirmation
belongs in the apply request.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

from app.models.staging import AdapterPendingChange
from app.modules.hypervisor.service import HypervisorService
from app.services import adapter_proxmox_preflight as proxmox
from app.services.adapter_mikrotik_preflight import enforce_mikrotik_preflight
from app.services.adapter_omada_preflight import enforce_omada_preflight
from app.services.adapter_opnsense_preflight import enforce_opnsense_preflight
from app.services.adapter_pfsense_preflight import enforce_pfsense_preflight
from app.services.adapter_proxmox_node import GatewayProxmoxNodeService
from app.services.adapter_staging import AdapterStagingService
from app.services.adapter_unifi_preflight import enforce_unifi_preflight
from tests.adapters.test_proxmox_apply import (
    _make_backup_service,
    _make_change,
    _make_snapshot_service,
)
from tests.adapters.test_proxmox_write_outcomes import UPID, connected
from tests.services.test_hypervisor_power import power as power


async def _proxmox_gate():
    proxmox.enforce_proxmox_preflight("proxmox.node.reboot", "create", {"confirmed": False})


async def _proxmox_device_gate():
    await proxmox.preflight_gate(None, "proxmox.snapshot.rollback", "create", {})


async def _unifi_gate():
    enforce_unifi_preflight("unifi.devices.restart", "update", {"confirmed": False})


async def _mikrotik_gate():
    enforce_mikrotik_preflight("mikrotik.firewall.nat_rule", "delete", {"confirmed": False})


async def _mikrotik_fetch_gate():
    enforce_mikrotik_preflight("mikrotik.system.tool_fetch", "create", {"confirmed": False})


async def _omada_gate():
    enforce_omada_preflight("omada", "firmware.upgrade", "create", {"confirmed": False})


async def _opnsense_gate():
    enforce_opnsense_preflight("opnsense.system.backup_delete", "create", {"confirmed": False})


async def _pfsense_gate():
    enforce_pfsense_preflight("pfsense.firewall.rule", "delete", {"confirmed": False})


async def _snapshot_delete():
    service, _ = _make_snapshot_service()
    change = _make_change(
        "proxmox.snapshot.delete",
        "delete",
        target_id="before-upgrade",
        payload={"node": "pve1", "vmid": 101, "vm_type": "qemu"},
    )
    await service.build_applier(change)(change)


async def _backup_prune():
    service, _ = _make_backup_service()
    change = _make_change(
        "proxmox.backup.prune", "create", payload={"node": "pve1", "storage": "local"}
    )
    await service.build_applier(change)(change)


@pytest.mark.parametrize(
    "refuse",
    [
        _proxmox_gate,
        _proxmox_device_gate,
        _unifi_gate,
        _mikrotik_gate,
        _mikrotik_fetch_gate,
        _omada_gate,
        _opnsense_gate,
        _pfsense_gate,
        _snapshot_delete,
        _backup_prune,
    ],
)
async def test_the_advice_is_to_apply_again_with_the_confirmation(monkeypatch, refuse):
    if refuse is _backup_prune:
        # The applier's own check, behind the shared one that normally answers first.
        monkeypatch.setattr(proxmox, "preflight_gate", AsyncMock())
    with pytest.raises(HTTPException) as refused:
        await refuse()
    assert refused.value.status_code == 409
    assert "re-apply with confirmed=true" in refused.value.detail
    assert "re-stage" not in refused.value.detail


async def test_a_fetch_by_the_router_says_what_it_does():
    """E573: only the page asked before a router fetched from an address of the caller's
    choice. It is not irreversible, so the question says what happens instead."""
    with pytest.raises(HTTPException) as refused:
        await _mikrotik_fetch_gate()
    assert "makes the router fetch from the given address" in refused.value.detail
    assert "irreversible" not in refused.value.detail
    enforce_mikrotik_preflight("mikrotik.system.tool_fetch", "create", {"confirmed": True})
    # Writing its own configuration to a file on the router asks nothing.
    enforce_mikrotik_preflight("mikrotik.system.export_config", "create", {"confirmed": False})


async def test_a_restore_is_not_said_to_overwrite_a_guest(monkeypatch):
    """FreeSDN never sends Proxmox's overwrite flag, so a VMID in use is refused."""
    monkeypatch.setattr(proxmox, "preflight_gate", AsyncMock())
    service, adapter = _make_backup_service()
    change = _make_change("proxmox.backup.restore", "create", payload={"node": "pve1"})
    with pytest.raises(HTTPException) as staged:
        await service.build_applier(change)(change)
    adapter.restore_backup.assert_not_awaited()
    with pytest.raises(ValueError, match="cannot be applied on the direct path") as direct:
        await HypervisorService(MagicMock()).restore_backup(
            SimpleNamespace(id=uuid4()), "pve1", "qemu", "local:backup/x", 101
        )
    for text in (staged.value.detail, str(direct.value)):
        assert "overwrites" not in text
        assert "Proxmox refuses a VMID in use" in text


async def test_a_refused_service_restart_can_be_applied_again(power, monkeypatch):
    """E573: only the applier asked for this confirmation, after the change was claimed, so
    a refused restart had failed and could not be applied again."""
    sent = []

    def dispatch(request):
        sent.append(request.url.path)
        return httpx.Response(200, json={"data": UPID})

    monkeypatch.setattr(
        GatewayProxmoxNodeService,
        "_get_proxmox_adapter",
        AsyncMock(side_effect=lambda *_: connected(dispatch)[0]),
    )

    async def stage():
        async with power.sessions() as db:
            change = await AdapterStagingService(db).stage_change(
                organization_id=power.org,
                site_id=power.site,
                controller_id=power.controller,
                feature="proxmox.node.service_action",
                operation="create",
                target_id="corosync",
                payload={"node": "pve1", "action": "restart"},
                actor_id=power.user.id,
            )
            return change.id

    async def apply(change_id, confirmed):
        async with power.sessions() as db:
            return await AdapterStagingService(db).apply_change(
                change_id,
                force=True,
                confirmed=confirmed,
                applier=GatewayProxmoxNodeService(db).build_applier(None),
                actor_id=power.user.id,
            )

    first = await stage()
    with pytest.raises(HTTPException) as refused:
        await apply(first, False)
    assert refused.value.status_code == 409
    assert "re-apply with confirmed=true" in refused.value.detail
    async with power.sessions() as db:
        assert (await db.get(AdapterPendingChange, first)).status == "pending"
    assert sent == []

    # What the text says to do.
    assert (await apply(first, True)).status == "applied"
    assert sent == ["/nodes/pve1/services/corosync/restart"]
