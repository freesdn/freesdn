# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A Proxmox read that failed is an error, not an empty list (E142), and two reads that
gave a wrong answer: the resource type filter (E155) and the fleet's task counts (E144)."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI

from app.adapters.base import AdapterResult
from app.adapters.proxmox.adapter import MISSING_PRIVILEGE, ProxmoxAdapter, _ceph_failure
from app.adapters.proxmox.client import ProxmoxApiError
from app.adapters.proxmox.models import ProxmoxCephStatus, ProxmoxNodeInfo, ProxmoxTask
from app.core.dependencies import CurrentUser, get_current_active_user
from app.models.core import User
from app.modules.hypervisor import api
from app.modules.hypervisor.service import HypervisorService

READS = {
    "/cluster/resources": "get_cluster_resources",
    "/nodes": "get_nodes",
    "/vms": "get_all_vms",
    "/nodes/pve1/vms": "get_vms",
    "/nodes/pve1/containers": "get_containers",
    "/nodes/pve1/qemu/101/snapshots": "get_snapshots",
    "/nodes/pve1/storage": "get_storage",
    "/nodes/pve1/storage/local/content": "get_storage_content",
    "/nodes/pve1/network": "get_node_network",
    "/nodes/pve1/rrd": "get_node_rrd",
    "/nodes/pve1/qemu/101/rrd": "get_vm_rrd",
    "/nodes/pve1/lxc/101/rrd": "get_container_rrd",
    "/pools": "get_pools",
}


@pytest.fixture
async def page(monkeypatch):
    """The module's own routes over an adapter whose reads the test sets."""
    adapter = AsyncMock(spec=ProxmoxAdapter)
    adapter.__aenter__.return_value = adapter
    controller = SimpleNamespace(id=uuid4(), name="pve", host="192.0.2.50")
    monkeypatch.setattr(
        HypervisorService, "_get_adapter", staticmethod(AsyncMock(return_value=adapter))
    )
    monkeypatch.setattr(api, "_get_controller", AsyncMock(return_value=controller))
    app = FastAPI()
    app.include_router(api.router, prefix="/hypervisor")
    user = CurrentUser(User(id=uuid4(), organization_id=uuid4(), role="viewer"), ["*"])
    app.dependency_overrides[get_current_active_user] = lambda: user
    app.dependency_overrides[api.get_db] = lambda: MagicMock()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=f"http://test/hypervisor/controllers/{controller.id}",
    ) as client:
        yield SimpleNamespace(client=client, adapter=adapter)


@pytest.mark.parametrize("path", READS)
async def test_a_failed_read_is_not_an_empty_list(page, path):
    """E142: a cluster that did not answer showed as one without nodes, guests or storage."""
    read = getattr(page.adapter, READS[path])
    read.return_value = AdapterResult.fail("https://pve.lan:8006 said no")
    reply = await page.client.get(path)
    assert reply.status_code == 502
    assert "unavailable" in reply.json()["detail"]
    assert "pve.lan" not in reply.text  # the adapter's own text stays out

    read.return_value = AdapterResult.ok([])
    reply = await page.client.get(path)
    assert (reply.status_code, reply.json()) == (200, [])


async def test_a_missing_privilege_is_named(page):
    """E142: what the operator has to grant is said, as the neighbouring reads do."""
    missing = f"{MISSING_PRIVILEGE}Sys.Audit"
    page.adapter.get_node_network.return_value = AdapterResult.fail(missing)
    reply = await page.client.get("/nodes/pve1/network")
    assert reply.status_code == 502 and "Sys.Audit" in reply.json()["detail"]


async def test_the_resource_type_filter_knows_guests(page):
    """E155: Proxmox takes vm, storage, node or sdn; qemu and lxc were sent as they came."""
    everything = [
        {"id": "node/pve1", "type": "node", "node": "pve1", "status": "online"},
        {"id": "qemu/101", "type": "qemu", "vmid": 101, "node": "pve1", "status": "running"},
        {"id": "lxc/102", "type": "lxc", "vmid": 102, "node": "pve1", "status": "stopped"},
    ]

    async def cluster_resources(kind=None):
        if kind not in (None, "vm", "storage", "node", "sdn"):
            return AdapterResult.fail("Parameter verification failed.")
        kinds = {"vm": ("qemu", "lxc")}.get(kind, (kind,))
        return AdapterResult.ok([r for r in everything if kind is None or r["type"] in kinds])

    page.adapter.get_cluster_resources.side_effect = cluster_resources
    for kind, ids in {
        "qemu": ["qemu/101"],
        "lxc": ["lxc/102"],
        "node": ["node/pve1"],
        "storage": [],
        None: ["node/pve1", "qemu/101", "lxc/102"],
    }.items():
        reply = await page.client.get("/cluster/resources", params={"type": kind} if kind else {})
        assert (reply.status_code, [r["id"] for r in reply.json()]) == (200, ids), kind


def _task(status, kind="qmstart"):
    return ProxmoxTask(upid="UPID", node="pve1", task_type=kind, status=status)


def _cluster(monkeypatch, tasks):
    """A fleet service whose clusters answer ``tasks``: host -> node -> tasks, or None."""

    async def get_adapter(controller):
        nodes = tasks[controller.host]
        adapter = AsyncMock(spec=ProxmoxAdapter)
        adapter.__aenter__.return_value = adapter
        adapter.__aexit__.return_value = None
        adapter.get_nodes.return_value = (
            AdapterResult.fail("offline")
            if nodes is None
            else AdapterResult.ok(
                [
                    ProxmoxNodeInfo(node=n, status="offline" if t == "down" else "online")
                    for n, t in nodes.items()
                ]
            )
        )

        async def get_tasks(node, limit=50):
            assert nodes[node] != "down", "an offline node was asked"
            return AdapterResult.fail("x") if nodes[node] is None else AdapterResult.ok(nodes[node])

        adapter.get_tasks.side_effect = get_tasks
        return adapter

    monkeypatch.setattr(HypervisorService, "_get_adapter", staticmethod(get_adapter))
    return HypervisorService(MagicMock()), [
        SimpleNamespace(id=host, host=host, name=host) for host in tasks
    ]


async def test_task_counts_take_every_online_node_and_proxmoxs_own_words(monkeypatch):
    """E144: only the first online node was read, and an error counted as OK when its text
    held those letters ("broken pipe") or none of the expected words."""
    service, controllers = _cluster(
        monkeypatch,
        {
            "a": {
                "pve1": [_task("OK"), _task("WARNINGS: 2", "vzdump"), _task("")],
                "pve2": [
                    _task("broken pipe"),
                    _task("interrupted by signal"),
                    _task("got no worker upid - start worker task was not OK"),
                ],
                "pve3": "down",
            }
        },
    )
    counts = (await service.get_fleet_task_statistics(controllers)).aggregate
    assert (counts.total, counts.ok, counts.warning, counts.error, counts.running) == (
        6,
        1,
        1,
        3,
        1,
    )
    assert counts.by_type == {"qmstart": 5, "vzdump": 1}


async def test_a_cluster_that_was_not_read_has_no_task_counts(monkeypatch):
    """E144: an unread cluster was listed with zeros, as one that ran no tasks. One node
    without an answer leaves the others counted, and no cluster fails the overview."""
    service, controllers = _cluster(
        monkeypatch,
        {
            "unreachable": None,
            "refused": {"pve1": None},
            "partly": {"pve1": None, "pve2": [_task("OK")]},
            "idle": {"pve1": []},
        },
    )
    fleet = await service.get_fleet_task_statistics(controllers)
    assert {host: stats.total for host, stats in fleet.controllers.items()} == {
        "partly": 1,
        "idle": 0,
    }
    assert (fleet.aggregate.total, fleet.aggregate.ok) == (1, 1)


async def test_only_a_node_without_ceph_has_no_ceph(page):
    """E509: every failed Ceph status read answered 404, so a revoked token or a node that
    is offline showed as a cluster without Ceph."""
    read = page.adapter.get_ceph_status
    # Proxmox's own words from a node without Ceph, and from one where the packages are
    # installed and Ceph was never set up, through the adapter's reading of them.
    for words, reason in (
        ("binary not installed: /usr/bin/ceph-mon", "Ceph is not installed on node pve1"),
        (
            "pveceph configuration not initialized",
            "Ceph is installed but not set up on node pve1",
        ),
    ):
        read.return_value = _ceph_failure(
            ProxmoxApiError(f"API error 500: {words}", status_code=500), "pve1"
        )
        for path in ("status", "detail"):
            reply = await page.client.get(f"/nodes/pve1/ceph/{path}")
            assert (reply.status_code, reply.json()["detail"]) == (404, reason)

    for failure in (
        ProxmoxApiError("Authentication expired or invalid", status_code=401),
        ProxmoxApiError("Request timed out: GET /nodes/pve1/ceph/status"),
        ProxmoxApiError("API error 595: No route to host", status_code=595),
    ):
        read.return_value = _ceph_failure(failure, "pve1")
        reply = await page.client.get("/nodes/pve1/ceph/status")
        assert (reply.status_code, reply.json()["detail"]) == (502, "Ceph status unavailable")

    read.return_value = AdapterResult.fail(f"{MISSING_PRIVILEGE}Sys.Audit on /.")
    reply = await page.client.get("/nodes/pve1/ceph/status")
    assert reply.status_code == 502 and "Sys.Audit" in reply.json()["detail"]


CEPH_PARTS = {
    "osds": "get_ceph_osd",
    "pools": "get_ceph_pools",
    "monitors": "get_ceph_mon",
    "mds": "get_ceph_mds",
    "fs": "get_ceph_fs",
    "crush_rules": "get_ceph_crush_rules",
}


async def test_the_ceph_detail_names_what_it_could_not_read(page):
    """E509: a part that failed was null with a 200, like a cluster without OSDs."""
    raw = {"health": {"status": "HEALTH_OK"}}
    page.adapter.get_ceph_status.return_value = AdapterResult.ok(ProxmoxCephStatus(raw=raw))
    for method in CEPH_PARTS.values():
        getattr(page.adapter, method).return_value = AdapterResult.ok([{"name": "a"}])
    reply = await page.client.get("/nodes/pve1/ceph/detail")
    assert reply.status_code == 200 and reply.json()["unavailable"] == []

    page.adapter.get_ceph_osd.return_value = AdapterResult.fail("ProxmoxApiError")
    page.adapter.get_ceph_fs.side_effect = RuntimeError("lost")
    detail = (await page.client.get("/nodes/pve1/ceph/detail")).json()
    assert detail["unavailable"] == ["osds", "fs"]
    assert (detail["osds"], detail["fs"]) == (None, None)
    assert detail["status"] == raw and detail["pools"] == [{"name": "a"}]


async def test_the_ceph_detail_without_its_status_keeps_the_rest(page):
    """E509: only the status read failed and the page got a 502 for the parts it had."""
    for method in CEPH_PARTS.values():
        getattr(page.adapter, method).return_value = AdapterResult.ok([{"name": "a"}])
    page.adapter.get_ceph_osd.return_value = AdapterResult.fail("ProxmoxApiError")
    read = page.adapter.get_ceph_status
    for failure in (AdapterResult.fail("ProxmoxApiError"), RuntimeError("lost")):
        read.side_effect = [failure]
        reply = await page.client.get("/nodes/pve1/ceph/detail")
        assert reply.status_code == 200
        detail = reply.json()
        assert detail["unavailable"] == ["status", "osds"]
        assert (detail["status"], detail["osds"]) == (None, None)
        assert detail["pools"] == [{"name": "a"}]

    # A node without Ceph is still a 404, whatever the other reads say.
    missing = ProxmoxApiError("binary not installed: /usr/bin/ceph-mon", status_code=500)
    read.side_effect = [_ceph_failure(missing, "pve1")]
    assert (await page.client.get("/nodes/pve1/ceph/detail")).status_code == 404


async def test_no_ceph_detail_when_nothing_could_be_read(page):
    """E509: everything was null with a 200 when the node did not answer at all."""
    for method in ("get_ceph_status", *CEPH_PARTS.values()):
        getattr(page.adapter, method).return_value = AdapterResult.fail("ProxmoxApiError")
    reply = await page.client.get("/nodes/pve1/ceph/detail")
    assert (reply.status_code, reply.json()["detail"]) == (502, "Ceph status unavailable")
