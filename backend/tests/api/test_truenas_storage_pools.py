# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""What the Storage page says of a TrueNAS pool: how much fits (E900), how many disks it can
lose, the state of each disk, and the tasks that protect it (E906).

The adapter is the real one; only its connection is a stand-in.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.truenas.ws_client import (
    WS_METHOD_CLOUDSYNC,
    WS_METHOD_REPLICATION,
    TrueNASAPIError,
    TrueNASWSClient,
)
from tests.api.test_truenas_storage_unread import _Api, _storage

TB = 10**12


def _disk(name: str, status: str = "ONLINE", errors: int = 0) -> dict[str, Any]:
    stats = {"read_errors": errors, "write_errors": 0, "checksum_errors": 0}
    return {"type": "DISK", "disk": name, "status": status, "stats": stats, "children": []}


def _vdev(kind: str, *children: dict[str, Any]) -> dict[str, Any]:
    return {"type": kind, "status": "ONLINE", "children": list(children)}


class _Nas(_Api):
    """An appliance with one pool, ``tank``."""

    def __init__(self, *data: dict[str, Any], datasets: Any = (), **groups: Any) -> None:
        super().__init__()
        self.topology = {"data": list(data), **groups}
        self.datasets = list(datasets)

    async def list_pools(self) -> list[dict[str, Any]]:
        return [
            {
                "id": 1,
                "name": "tank",
                "status": "ONLINE",
                "healthy": True,
                "topology": self.topology,
                "size": 12 * TB,
                "allocated": 3 * TB,
                "free": 9 * TB,
            }
        ]

    async def list_datasets(self) -> list[dict[str, Any]]:
        return self.datasets

    async def list_disks(self) -> list[dict[str, Any]]:
        return [{"name": f"sd{x}", "serial": x, "size": 4 * TB} for x in "abcd"]


def _dataset(name: str, used: int, available: int) -> dict[str, Any]:
    return {
        "id": name,
        "name": name,
        "pool": name.split("/")[0],
        "used": {"parsed": used},
        "available": {"parsed": available},
    }


RAIDZ1 = _vdev("RAIDZ1", _disk("sda"), _disk("sdb"), _disk("sdc"))


# ── E900 ─────────────────────────────────────────────────────────────────────


async def test_a_raidz_pool_shows_what_can_be_stored(monkeypatch: pytest.MonkeyPatch) -> None:
    """E900: three 4 TB disks in RAIDZ1 read as 12 TB with 9 TB free; 8 TB fit, 6 are free."""
    datasets = [_dataset("tank/share", TB, 6 * TB), _dataset("tank", 2 * TB, 6 * TB)]
    [pool] = (await _storage(monkeypatch, _Nas(RAIDZ1, datasets=datasets)))["pools"]
    assert (pool["size"], pool["allocated"], pool["free"]) == (8 * TB, 2 * TB, 6 * TB)
    assert pool["usage_percent"] == 25.0


async def test_a_full_pool_has_no_space_left(monkeypatch: pytest.MonkeyPatch) -> None:
    """E900: nothing available is an answer, not a dataset that was not read."""
    datasets = [_dataset("tank", 8 * TB, 0)]
    [pool] = (await _storage(monkeypatch, _Nas(RAIDZ1, datasets=datasets)))["pools"]
    assert (pool["size"], pool["free"], pool["usage_percent"]) == (8 * TB, 0, 100.0)


@pytest.mark.parametrize("datasets", [[], [_dataset("tank/share", TB, TB)]])
async def test_without_the_root_dataset_the_raw_numbers_stand(
    monkeypatch: pytest.MonkeyPatch, datasets: Any
) -> None:
    [pool] = (await _storage(monkeypatch, _Nas(RAIDZ1, datasets=datasets)))["pools"]
    assert (pool["size"], pool["allocated"], pool["free"]) == (12 * TB, 3 * TB, 9 * TB)
    assert pool["usage_percent"] == 25.0


# ── E906 ─────────────────────────────────────────────────────────────────────

RAIDZ2 = _vdev("RAIDZ2", *(_disk(f"sd{x}") for x in "efgh"))
MIRROR = _vdev("MIRROR", _disk("sda"), _disk("sdb"))
MIRROR3 = _vdev("MIRROR", _disk("sda"), _disk("sdb"), _disk("sdc"))


@pytest.mark.parametrize(
    ("data", "kind", "width"),
    [
        ([RAIDZ2, _disk("sda")], "STRIPE", 1),
        ([RAIDZ2, MIRROR], "MIRROR", 2),
        ([MIRROR3, RAIDZ1], "RAIDZ1", 3),
        ([RAIDZ2, RAIDZ2], "RAIDZ2", 4),
        ([_disk("sda"), _disk("sdb")], "STRIPE", 1),
        # A single disk while it is being replaced protects nothing either.
        ([MIRROR, _vdev("REPLACING", _disk("sdc"), _disk("sdd"))], "STRIPE", 1),
    ],
)
async def test_a_pool_is_as_safe_as_its_weakest_vdev(
    monkeypatch: pytest.MonkeyPatch, data: list[dict[str, Any]], kind: str, width: int
) -> None:
    """E906: it showed its first one."""
    [pool] = (await _storage(monkeypatch, _Nas(*data)))["pools"]
    assert pool["redundancy"] == {"type": kind, "vdevs": len(data), "width": width}


@pytest.mark.parametrize(
    ("group", "vdev", "kind", "width"),
    [
        ("special", _disk("sda"), "STRIPE", 1),
        ("dedup", _disk("sda"), "STRIPE", 1),
        ("special", MIRROR, "MIRROR", 2),
        ("special", _vdev("MIRROR", *(_disk(f"sd{x}") for x in "abcd")), "RAIDZ2", 4),
        # A pool goes on without these.
        ("log", _disk("sda"), "RAIDZ2", 4),
        ("cache", _disk("sda"), "RAIDZ2", 4),
        ("spare", _disk("sda"), "RAIDZ2", 4),
    ],
)
async def test_a_special_or_dedup_vdev_is_as_needed_as_the_data(
    monkeypatch: pytest.MonkeyPatch, group: str, vdev: dict[str, Any], kind: str, width: int
) -> None:
    """E906: what they hold is nowhere else. RAIDZ2 with a single special disk read as
    RAIDZ2, and is lost with that disk. The count stays the data vdevs'."""
    [pool] = (await _storage(monkeypatch, _Nas(RAIDZ2, **{group: [vdev]})))["pools"]
    assert pool["redundancy"] == {"type": kind, "vdevs": 1, "width": width}


@pytest.mark.parametrize("nested", ["REPLACING", "SPARE"])
async def test_both_disks_of_a_replacement_keep_their_state(
    monkeypatch: pytest.MonkeyPatch, nested: str
) -> None:
    """E906: the failing disk and the one taking its place were in no pool, without state
    or errors. A spare in use is listed among the spares too, without them."""
    failing, taking_over = _disk("sdb", "FAULTED", 9), _disk("sdd", "ONLINE", 1)
    nas = _Nas(
        _vdev("RAIDZ1", _disk("sda"), _vdev(nested, failing, taking_over), _disk("sdc")),
        spare=[_disk("sdd", "INUSE")] if nested == "SPARE" else [],
    )
    disks = {d["name"]: d for d in (await _storage(monkeypatch, nas))["disks"]}
    assert [
        (d["pool"], d["vdev_type"], d["zfs_status"], d["read_errors"])
        for d in (disks["sdb"], disks["sdd"])
    ] == [("tank", "RAIDZ1", "FAULTED", 9), ("tank", "RAIDZ1", "ONLINE", 1)]


async def test_a_spare_that_waits_is_listed_as_one(monkeypatch: pytest.MonkeyPatch) -> None:
    nas = _Nas(RAIDZ1, spare=[_disk("sdd", "AVAIL")])
    [spare] = [d for d in (await _storage(monkeypatch, nas))["disks"] if d["name"] == "sdd"]
    assert (spare["pool"], spare["zfs_status"]) == ("tank", "AVAIL")


async def test_a_task_that_is_switched_off_protects_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E906: it counted. One that could not be read is still not 0 (E265)."""
    client = TrueNASWSClient.__new__(TrueNASWSClient)

    async def call(method: str, _params: list[Any]) -> Any:
        if method == WS_METHOD_REPLICATION:
            raise TrueNASAPIError("EFAULT")
        if method == WS_METHOD_CLOUDSYNC:
            return [{"id": 1, "enabled": False}]
        return [{"id": 1, "enabled": True}, {"id": 2, "enabled": False}, {"id": 3}]

    client._call = call  # type: ignore[method-assign]
    nas = _Nas(RAIDZ1)
    nas.data_protection_counts = client.data_protection_counts  # type: ignore[method-assign]
    body = await _storage(monkeypatch, nas)
    assert body["data_protection"] == {"snapshot_tasks": 2, "replication": None, "cloudsync": 0}
    assert body["unread"] == ["replication"]


async def test_a_task_that_pulls_protects_nothing_here(monkeypatch: pytest.MonkeyPatch) -> None:
    """A replication or cloud sync that pulls brings another system's data to this one; it
    counted as a copy of this one's."""
    client = TrueNASWSClient.__new__(TrueNASWSClient)

    async def call(method: str, _params: list[Any]) -> Any:
        if method == WS_METHOD_REPLICATION:
            return [{"id": 1, "direction": "PULL", "enabled": True}]
        if method == WS_METHOD_CLOUDSYNC:
            return [{"id": 1, "direction": "PUSH"}, {"id": 2, "direction": "PULL"}, {"id": 3}]
        return [{"id": 1, "enabled": True}]

    client._call = call  # type: ignore[method-assign]
    nas = _Nas(RAIDZ1)
    nas.data_protection_counts = client.data_protection_counts  # type: ignore[method-assign]
    body = await _storage(monkeypatch, nas)
    assert body["data_protection"] == {"snapshot_tasks": 1, "replication": 0, "cloudsync": 2}
