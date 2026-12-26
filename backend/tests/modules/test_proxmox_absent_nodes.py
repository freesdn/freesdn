"""A Proxmox node gone from its cluster is aged, not kept online (baseline review B27).

A node the cluster stopped listing kept its last stored status: nothing aged it, the
stale sweep marked its device offline and the next module import put the stored online
back, every cycle. Nodes are now aged on complete cluster reads only, and an import of
a node row no longer lets an older observation reverse a newer state.
"""

from __future__ import annotations

import ast
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select, update

from app.adapters.base import AdapterResult
from app.adapters.proxmox.models import ProxmoxNodeInfo
from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.modules.hypervisor.models import ProxmoxNode
from app.modules.hypervisor.module import HypervisorModule
from app.modules.hypervisor.service import HypervisorService
from app.services.device_sync import DeviceSyncService

APP = Path(__file__).resolve().parents[2] / "app"


class _Lost(BaseException):
    """A node read that never came back (gather keeps it as a result)."""


class _Adapter:
    def __init__(self, nodes: list[str] | None, *, lose: str | None = None) -> None:
        self.nodes, self.lose = nodes, lose

    async def __aenter__(self) -> _Adapter:
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        return None

    async def get_nodes(self) -> AdapterResult:
        if self.nodes is None:
            return AdapterResult.fail("cluster unreachable")
        return AdapterResult.ok(
            [
                SimpleNamespace(
                    node=name,
                    status="online",
                    maxcpu=4,
                    cpu=0.1,
                    maxmem=1,
                    mem=1,
                    maxdisk=1,
                    disk=1,
                    uptime=1,
                    pve_version="9",
                    kernel_version="6",
                    cpu_model="x",
                    level="",
                )
                for name in self.nodes
            ]
        )

    async def answers(self) -> None:
        return None

    async def get_node_status(self, node: str) -> AdapterResult:
        if node == self.lose:
            raise _Lost(node)
        return AdapterResult.fail("no detail")


class _Rows:
    def __init__(self, rows: list[Any]) -> None:
        self.rows = rows

    def scalars(self) -> _Rows:
        return self

    def all(self) -> list[Any]:
        return list(self.rows)


class _Db:
    def __init__(self, rows: list[Any]) -> None:
        self.rows = rows

    async def execute(self, _statement: Any) -> _Rows:
        return _Rows(self.rows)

    def add(self, row: Any) -> None:
        self.rows.append(row)

    async def flush(self) -> None:
        return None


def _node(name: str, seen_ago: timedelta, status: str = "online") -> Any:
    return SimpleNamespace(
        node_name=name, status=status, last_seen=datetime.now(UTC) - seen_ago, ip_address="x"
    )


async def _cycle(rows: list[Any], adapter: _Adapter, monkeypatch: pytest.MonkeyPatch) -> int:
    async def _get_adapter(_controller: Any) -> _Adapter:
        return adapter

    monkeypatch.setattr(HypervisorService, "_get_adapter", staticmethod(_get_adapter))
    return await HypervisorService(_Db(rows)).sync_nodes(  # type: ignore[arg-type]
        uuid4(), site_id=None, controller=SimpleNamespace(host="pve")
    )


async def test_a_node_the_cluster_stopped_listing_goes_offline_after_the_grace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    kept, gone = _node("pve1", timedelta(0)), _node("pve2", timedelta(minutes=10))
    rows = [kept, gone]

    # Three cycles: absent within the grace, past it, and still gone.
    await _cycle(rows, _Adapter(["pve1"]), monkeypatch)
    assert gone.status == "online"
    gone.last_seen = datetime.now(UTC) - timedelta(minutes=31)
    await _cycle(rows, _Adapter(["pve1"]), monkeypatch)
    assert gone.status == "offline"
    await _cycle(rows, _Adapter(["pve1"]), monkeypatch)

    assert (gone.status, kept.status) == ("offline", "online")
    assert gone in rows  # the row stays, with its last_seen, as the node's history
    assert gone.last_seen < datetime.now(UTC) - timedelta(minutes=30)


@pytest.mark.parametrize(
    "adapter",
    [_Adapter(None), _Adapter([]), _Adapter(["pve1", "pve3"], lose="pve3")],
    ids=["failed read", "empty list", "a node lost on the way"],
)
async def test_a_failed_or_partial_read_ages_no_node(
    adapter: _Adapter, monkeypatch: pytest.MonkeyPatch
) -> None:
    gone = _node("pve2", timedelta(hours=2))
    rows = [_node("pve1", timedelta(0)), gone]

    for _ in range(3):
        await _cycle(rows, adapter, monkeypatch)

    assert gone.status == "online"


def test_the_import_window_is_the_stale_sweeps() -> None:
    """The import's stale window and the node grace are the sweep's 30 minutes."""
    from app.modules.hypervisor.service import NODE_ABSENT_GRACE
    from app.services.device_sync import DEVICE_STALE_AFTER

    tree = ast.parse((APP / "tasks" / "sync.py").read_text(encoding="utf-8"))
    sweep = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "_mark_stale_devices_offline"
    )
    minutes = [
        kw.value.value
        for node in ast.walk(sweep)
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "timedelta"
        for kw in node.keywords
        if kw.arg == "minutes"
    ]
    assert minutes == [DEVICE_STALE_AFTER / timedelta(minutes=1)]
    assert NODE_ABSENT_GRACE == DEVICE_STALE_AFTER


def test_only_the_node_source_dates_its_status() -> None:
    [source] = HypervisorModule().get_device_sources()
    assert source.status_dated_by_last_seen


# ---------------------------------------------------------------------------
# Database: the import and the stale sweep on a node row
# ---------------------------------------------------------------------------


async def _world(db_session: Any) -> Any:
    org = Organization(name="B27", slug="b27-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="B27", slug="b27-" + uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        id=uuid4(),
        site_id=site.id,
        name="pve",
        controller_type="proxmox",
        host="192.0.2.10",
        port=8006,
    )
    db_session.add(ctrl)
    await db_session.flush()
    node = ProxmoxNode(
        controller_id=ctrl.id,
        site_id=site.id,
        node_name="pve2",
        status="online",
        last_seen=datetime.now(UTC) - timedelta(hours=2),
    )
    db_session.add(node)
    await db_session.flush()
    return SimpleNamespace(org=org, site=site, node=node)


async def _import(db_session: Any, world: Any) -> None:
    [source] = HypervisorModule().get_device_sources()
    await DeviceSyncService._sync_source_batch(
        db_session, source, {world.site.id}, world.site.id, {world.site.id: world.org.id}
    )
    await db_session.flush()


async def _device(db_session: Any, world: Any) -> Any:
    return (
        await db_session.execute(
            select(Device.status, Device.last_seen).where(
                Device.external_id == f"pve:{world.node.id}"
            )
        )
    ).one()


@pytest.mark.parametrize("swept", ["offline", "unknown"])
async def test_an_import_does_not_put_back_online_what_the_sweep_marked(
    db_session: Any, swept: str
) -> None:
    """Unknown is what the sweep gives a node whose controller is not polled (E1240)."""
    world = await _world(db_session)
    await _import(db_session, world)
    ext = f"pve:{world.node.id}"
    # The stale sweep: not seen for two hours.
    await db_session.execute(update(Device).where(Device.external_id == ext).values(status=swept))

    for _ in range(3):
        await _import(db_session, world)
        assert (await _device(db_session, world)).status == swept

    # A fresh read of the node brings it back.
    world.node.last_seen = datetime.now(UTC)
    await db_session.flush()
    await _import(db_session, world)
    assert (await _device(db_session, world)).status == "online"


async def test_an_older_node_row_does_not_reverse_a_newer_device_reading(
    db_session: Any,
) -> None:
    world = await _world(db_session)
    world.node.last_seen = datetime.now(UTC) - timedelta(minutes=10)
    await db_session.flush()
    await _import(db_session, world)
    ext = f"pve:{world.node.id}"
    later = datetime.now(UTC) - timedelta(minutes=1)
    # A status poll saw the node down after the cluster read the node row came from.
    await db_session.execute(
        update(Device).where(Device.external_id == ext).values(status="offline", last_seen=later)
    )

    await _import(db_session, world)

    device = await _device(db_session, world)
    assert device.status == "offline"
    assert abs(device.last_seen - later) < timedelta(seconds=1)


async def test_an_offline_node_keeps_what_is_known_of_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """E153: Proxmox lists an offline node by name only, and the sync wrote those blanks
    over its version, kernel, processor and sizes. A node whose detail read fails keeps
    its version the same way."""

    class _Partial(_Adapter):
        async def get_nodes(self) -> AdapterResult:
            return AdapterResult.ok(
                [
                    ProxmoxNodeInfo(node="pve1", status="offline"),
                    ProxmoxNodeInfo(
                        node="pve2", status="online", maxcpu=16, maxmem=64, maxdisk=500, uptime=9
                    ),
                ]
            )

    known = {
        "cpu_count": 8,
        "memory_total": 32,
        "storage_total": 100,
        "pve_version": "pve-manager/9.3.1",
        "kernel_version": "6.17.2-1-pve",
        "cpu_model": "Xeon",
        "subscription_level": "c",
    }
    rows = [_node("pve1", timedelta(0)), _node("pve2", timedelta(0))]
    for row in rows:
        vars(row).update(known, uptime=1000, memory_used=5)

    assert await _cycle(rows, _Partial([]), monkeypatch) == 2
    down, up = (vars(row) for row in rows)
    assert {name: down[name] for name in known} == known
    assert (down["status"], down["uptime"], down["memory_used"]) == ("offline", 0, 0)
    assert {name: up[name] for name in known} == {
        **known,
        "cpu_count": 16,
        "memory_total": 64,
        "storage_total": 500,
        "subscription_level": "",  # an online node says so when it has none
    }
