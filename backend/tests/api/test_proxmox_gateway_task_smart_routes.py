"""Gateway Proxmox reads found broken by the lab sweep (nested VE 9.3.1 cluster, 2026-12-10).

* ``/gateway-proxmox-cluster/{id}/tasks/{upid}/status`` and ``/log`` checked the UPID with
  the generic id validator, which refuses ``@``: every real UPID (``...:root@pam:``) got
  400 "invalid upid format" before the service, whose own UPID check would have passed it.
* ``/gateway-proxmox-node/{id}/nodes/{node}/disks/{disk}/smart`` sent the bare name
  (``sda``) to Proxmox, which wants the device path and refused with 400 "Parameter
  verification failed", so the route always answered 502.
* ``/gateway-proxmox-cluster/{id}/tasks`` kept only dicts from the adapter's task objects,
  so the list was always empty (E143, 2026-12-21).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder

from app.adapters.base import AdapterResult
from app.api.v1.endpoints import adapter_proxmox_cluster as cluster_ep
from app.services.adapter_proxmox_cluster import GatewayProxmoxClusterService
from app.services.adapter_proxmox_node import GatewayProxmoxNodeService
from tests.adapters.test_proxmox_write_outcomes import connected

# The shape of a real UPID from the lab cluster: an empty task id and a realm user.
UPID = "UPID:pve1:00082D65:009AED67:6B1A374C:aptupdate::root@pam:"


class _ClusterSvc:
    seen: dict[str, Any] = {}

    def __init__(self, session: object) -> None:
        pass

    async def get_task_status(self, cid, org, node, upid):
        _ClusterSvc.seen = {"node": node, "upid": upid}
        return {"upid": upid}

    async def get_task_log(self, cid, org, node, upid, start, limit):
        _ClusterSvc.seen = {"node": node, "upid": upid, "start": start, "limit": limit}
        return {"upid": upid, "items": []}


@pytest.fixture
def cluster_svc(monkeypatch: pytest.MonkeyPatch) -> type[_ClusterSvc]:
    _ClusterSvc.seen = {}
    monkeypatch.setattr(cluster_ep, "GatewayProxmoxClusterService", _ClusterSvc)
    return _ClusterSvc


USER = SimpleNamespace(organization_id=uuid4())


async def test_task_status_takes_a_real_upid(cluster_svc: type[_ClusterSvc]) -> None:
    out = await cluster_ep.get_task_status(uuid4(), UPID, USER, None, node="pve1")
    assert out == {"upid": UPID}
    assert cluster_svc.seen == {"node": "pve1", "upid": UPID}


async def test_task_log_takes_a_real_upid(cluster_svc: type[_ClusterSvc]) -> None:
    await cluster_ep.get_task_log(uuid4(), UPID, USER, None, node="pve1", start=0, limit=50)
    assert cluster_svc.seen == {"node": "pve1", "upid": UPID, "start": 0, "limit": 50}


@pytest.mark.parametrize("bad", ["UPID:pve1:../../etc", "UPID:pve1/x", "a b", ""])
async def test_task_routes_still_refuse_a_bad_upid(
    cluster_svc: type[_ClusterSvc], bad: str
) -> None:
    for call in (
        cluster_ep.get_task_status(uuid4(), bad, USER, None, node="pve1"),
        cluster_ep.get_task_log(uuid4(), bad, USER, None, node="pve1", start=0, limit=50),
    ):
        with pytest.raises(HTTPException) as exc:
            await call
        assert exc.value.status_code == 400
    assert cluster_svc.seen == {}


class _Adapter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.closed = False

    async def get_disk_smart(self, node: str, disk: str) -> AdapterResult:
        self.calls.append((node, disk))
        return AdapterResult.ok({"health": "PASSED", "type": "text"})

    async def disconnect(self) -> None:
        self.closed = True


async def test_disk_smart_sends_the_device_path(monkeypatch: pytest.MonkeyPatch) -> None:
    adapter = _Adapter()
    svc = GatewayProxmoxNodeService.__new__(GatewayProxmoxNodeService)

    async def _get(controller_id, organization_id):
        return adapter

    monkeypatch.setattr(svc, "_get_proxmox_adapter", _get)
    out = await svc.get_disk_smart(uuid4(), uuid4(), "pve1", "sda")
    assert adapter.calls == [("pve1", "/dev/sda")]
    assert adapter.closed
    assert out["disk"] == "sda"
    assert out["data"]["health"] == "PASSED"


@pytest.mark.parametrize("bad", ["../sda", "sda/../x", "a b"])
async def test_disk_smart_refuses_a_bad_name(monkeypatch: pytest.MonkeyPatch, bad: str) -> None:
    adapter = _Adapter()
    svc = GatewayProxmoxNodeService.__new__(GatewayProxmoxNodeService)

    async def _get(controller_id, organization_id):
        return adapter

    monkeypatch.setattr(svc, "_get_proxmox_adapter", _get)
    with pytest.raises(HTTPException) as exc:
        await svc.get_disk_smart(uuid4(), uuid4(), "pve1", bad)
    assert exc.value.status_code == 400
    assert adapter.calls == []


async def test_the_task_list_shows_the_nodes_tasks(monkeypatch: pytest.MonkeyPatch) -> None:
    """E143: the list was empty on every cluster. Who ran a task stays masked."""
    running = UPID.replace("aptupdate::", "qmstart:101:")
    tasks = [
        {
            "upid": UPID,
            "node": "pve1",
            "pid": 535909,
            "pstart": 10153319,
            "starttime": 1766300400,
            "endtime": 1766300405,
            "type": "aptupdate",
            "id": "",
            "user": "root@pam",
            "status": "OK",
        },
        {
            "upid": running,
            "node": "pve1",
            "pid": 535910,
            "pstart": 10153320,
            "starttime": 1766300410,
            "type": "qmstart",
            "id": "101",
            "user": "root@pam",
            "status": "RUNNING",
        },
    ]

    async def _get(controller_id, organization_id):
        return connected(lambda _request: httpx.Response(200, json={"data": tasks}))[0]

    svc = GatewayProxmoxClusterService.__new__(GatewayProxmoxClusterService)
    monkeypatch.setattr(svc, "_get_proxmox_adapter", _get)
    items = jsonable_encoder(await svc.get_tasks(uuid4(), uuid4(), "pve1"))["items"]
    assert [(t["upid"], t["task_type"], t["status"], t["user"]) for t in items] == [
        (UPID, "aptupdate", "OK", "***"),
        (running, "qmstart", "", "***"),
    ]


async def test_a_status_answer_without_a_task_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """An answer that says it went well and holds no task ended in a 500."""
    adapter = AsyncMock()
    adapter.get_task_status.return_value = AdapterResult.ok(None)
    svc = GatewayProxmoxClusterService.__new__(GatewayProxmoxClusterService)
    monkeypatch.setattr(svc, "_get_proxmox_adapter", AsyncMock(return_value=adapter))
    with pytest.raises(HTTPException) as failed:
        await svc.get_task_status(uuid4(), uuid4(), "pve1", UPID)
    assert (failed.value.status_code, failed.value.detail) == (502, "Proxmox cluster query failed")


async def test_a_tasks_status_hides_who_ran_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """E433: the list masked the user and the status of the same task showed it."""
    task = {
        "upid": UPID,
        "node": "pve1",
        "pid": 535909,
        "pstart": 10153319,
        "starttime": 1766300400,
        "type": "aptupdate",
        "id": "",
        "user": "root@pam",
        "status": "stopped",
        "exitstatus": "OK",
    }

    async def _get(controller_id, organization_id):
        return connected(lambda _request: httpx.Response(200, json={"data": task}))[0]

    svc = GatewayProxmoxClusterService.__new__(GatewayProxmoxClusterService)
    monkeypatch.setattr(svc, "_get_proxmox_adapter", _get)
    reply = jsonable_encoder(await svc.get_task_status(uuid4(), uuid4(), "pve1", UPID))
    assert reply["upid"] == UPID
    assert reply["data"] == {
        "upid": UPID,
        "node": "pve1",
        "task_type": "aptupdate",
        "status": "stopped",
        "user": "***",
        "starttime": 1766300400,
        "pid": 535909,
        "exitstatus": "OK",
    }
