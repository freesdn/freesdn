# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The storage inventory says which disks are free for a new pool.

The Storage page's "New pool" dialog offered every disk no listed pool names, and
``pool.query`` leaves out ``boot-pool``, so the boot disks read as free too (UI
agent, 2026-12-07; the apply then refused them). Each disk now carries
``unused`` from ``disk.details`` (the shape the lab TrueNAS 25.10.8 answered) and
the ``exported_pool`` a free disk still holds; None when the appliance cannot say.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.truenas.adapter import TrueNASAdapter
from app.adapters.truenas.models import Disk, Pool, SystemInfo
from app.api.v1.endpoints import controllers


def _row(name: str, serial: str, **extra: Any) -> dict[str, Any]:
    row = {"name": name, "devname": name, "serial": serial, "exported_zpool": None}
    row.update(extra)
    return row


class _Api:
    def __init__(self, rows: Any = None, fail: bool = False) -> None:
        self.rows = rows if rows is not None else []
        self.fail = fail

    async def unused_disks(self) -> list[dict[str, Any]]:
        if self.fail:
            raise RuntimeError("socket closed")
        return self.rows


def _adapter(api: Any) -> TrueNASAdapter:
    a = TrueNASAdapter(host="nas.lab", api_key="k", verify_ssl=False)
    a._transport = "ws"
    a._api = api
    return a


async def test_unused_disks_by_name_with_an_exported_pool() -> None:
    rows = [_row("sdb", "D1"), _row("sdc", "D2", exported_zpool="old-tank")]
    assert await _adapter(_Api(rows)).get_unused_disks() == {
        "sdb": {"exported_pool": None, "duplicate_serial": False},
        "sdc": {"exported_pool": "old-tank", "duplicate_serial": False},
    }


@pytest.mark.parametrize("api", [_Api(fail=True), SimpleNamespace()])
async def test_unknown_is_none_not_none_free(api: Any) -> None:
    assert await _adapter(api).get_unused_disks() is None


class _InventoryAdapter:
    _transport = "ws"

    def __init__(self, unused: dict[str, dict[str, Any]] | None) -> None:
        self._unused = unused

    async def __aenter__(self) -> _InventoryAdapter:
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None

    async def get_system_info_model(self) -> SystemInfo:
        return SystemInfo(version="25.10.8")

    async def get_pools(self) -> list[Pool]:
        topology = {"data": [{"type": "DISK", "disk": "sdd", "children": []}]}
        return [Pool(name="tank", status="ONLINE", healthy=True, topology=topology)]

    async def get_disks(self) -> list[Disk]:
        return [Disk(name=n, serial=n.upper(), size=1) for n in ("sda", "sdb", "sdc", "sdd")]

    async def get_unused_disks(self) -> dict[str, dict[str, Any]] | None:
        return self._unused

    async def get_datasets(self) -> list[Any]:
        return []

    async def get_snapshots(self) -> list[Any]:
        return []

    async def get_alerts(self) -> list[Any]:
        return []

    async def get_disk_temperatures(self) -> dict[str, float]:
        return {}

    async def get_services(self) -> list[Any]:
        return []

    async def get_data_protection(self) -> dict[str, int]:
        return {"snapshot_tasks": 0, "replication": 0, "cloudsync": 0}


async def _inventory(monkeypatch: pytest.MonkeyPatch, unused: Any) -> dict[str, dict[str, Any]]:
    ctrl = SimpleNamespace(id=uuid4(), type="truenas", name="nas", host="nas.lab")

    async def _fake(*_args: Any) -> tuple[Any, Any]:
        return ctrl, _InventoryAdapter(unused)

    monkeypatch.setattr(controllers, "_get_controller_and_adapter", _fake)
    body = await controllers.get_controller_storage(ctrl.id, None, None)  # type: ignore[arg-type]
    return {d["name"]: d for d in body["disks"]}


async def test_the_boot_disk_is_not_offered(monkeypatch: pytest.MonkeyPatch) -> None:
    # sda: boot-pool (not in pool.query); sdd: in tank; sdb, sdc: free, sdc holds an
    # exported pool
    unused = {
        "sdb": {"exported_pool": None, "duplicate_serial": False},
        "sdc": {"exported_pool": "old-tank", "duplicate_serial": False},
    }
    disks = await _inventory(monkeypatch, unused)
    assert {n: (d["pool"], d["unused"], d["exported_pool"]) for n, d in disks.items()} == {
        "sda": (None, False, None),
        "sdb": (None, True, None),
        "sdc": (None, True, "old-tank"),
        "sdd": ("tank", False, None),
    }


async def test_an_appliance_that_cannot_say_reads_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    disks = await _inventory(monkeypatch, None)
    assert {d["unused"] for d in disks.values()} == {None}
    assert {d["exported_pool"] for d in disks.values()} == {None}
