"""Proxmox gateway services refuse at stage time what their applier cannot apply.

Found by the lab sweep (nested VE 9.3.1 cluster, 2026-12-10): ``POST
/gateway-proxmox-ceph/{id}/changes/proxmox.ceph.pool`` answered 201 and left a pending
change although Ceph has no writes (the same for replication), and every area took any
``proxmox.<area>.<name>``: the change could only fail at apply. Each service now declares
its apply table as ``STAGED_WRITES``.
"""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from app.services import (
    adapter_proxmox_backup,
    adapter_proxmox_ceph,
    adapter_proxmox_cluster,
    adapter_proxmox_container,
    adapter_proxmox_firewall,
    adapter_proxmox_ha,
    adapter_proxmox_node,
    adapter_proxmox_replication,
    adapter_proxmox_snapshot,
    adapter_proxmox_storage,
    adapter_proxmox_vm,
)

SERVICES = {
    "backup": (adapter_proxmox_backup, "GatewayProxmoxBackupService"),
    "ceph": (adapter_proxmox_ceph, "GatewayProxmoxCephService"),
    "cluster": (adapter_proxmox_cluster, "GatewayProxmoxClusterService"),
    "container": (adapter_proxmox_container, "GatewayProxmoxContainerService"),
    "firewall": (adapter_proxmox_firewall, "GatewayProxmoxFirewallService"),
    "ha": (adapter_proxmox_ha, "GatewayProxmoxHaService"),
    "node": (adapter_proxmox_node, "GatewayProxmoxNodeService"),
    "replication": (adapter_proxmox_replication, "GatewayProxmoxReplicationService"),
    "snapshot": (adapter_proxmox_snapshot, "GatewayProxmoxSnapshotService"),
    "storage": (adapter_proxmox_storage, "GatewayProxmoxStorageService"),
    "vm": (adapter_proxmox_vm, "GatewayProxmoxVmService"),
}


def _service(area: str):
    module, name = SERVICES[area]
    cls = getattr(module, name)
    return module, cls.__new__(cls)


@pytest.mark.parametrize("area", sorted(SERVICES))
def test_the_apply_table_is_what_can_be_staged(area: str) -> None:
    module, svc = _service(area)
    assert svc.STAGED_WRITES is module._APPLY


@pytest.mark.parametrize("area", sorted(SERVICES))
def test_every_applicable_change_stages(area: str) -> None:
    module, svc = _service(area)
    for feature, operation in module._APPLY:
        payload, target = svc.prepare_staged_change(
            feature=feature, operation=operation, payload={"a": 1}, target_id="t"
        )
        assert payload == {"a": 1}
        assert target == "t"


@pytest.mark.parametrize("area", sorted(SERVICES))
def test_an_unknown_change_is_refused_before_anything(area: str) -> None:
    _, svc = _service(area)
    with pytest.raises(HTTPException) as exc:
        svc.prepare_staged_change(
            feature=f"proxmox.{area}.not_real", operation="create", payload={}, target_id="x"
        )
    assert exc.value.status_code == 400
    assert "nothing was staged" in str(exc.value.detail)


@pytest.mark.parametrize("area", ["ceph", "replication"])
def test_read_only_areas_stage_nothing(area: str) -> None:
    module, svc = _service(area)
    assert module._APPLY == {}
    with pytest.raises(HTTPException) as exc:
        svc.prepare_staged_change(
            feature=f"proxmox.{area}.pool", operation="create", payload={}, target_id="x"
        )
    assert exc.value.status_code == 400
    assert "FreeSDN cannot apply it" in str(exc.value.detail)


def test_a_known_feature_with_the_wrong_operation_says_which_it_takes() -> None:
    _, svc = _service("snapshot")
    with pytest.raises(HTTPException) as exc:
        svc.prepare_staged_change(
            feature="proxmox.snapshot.delete", operation="create", payload={}, target_id="s"
        )
    assert exc.value.status_code == 400
    assert "it takes delete" in str(exc.value.detail)
