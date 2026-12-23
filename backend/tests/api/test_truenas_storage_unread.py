# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the Storage page is told when TrueNAS does not give a part (E265), and which
snapshots it is given (E514).

A failed read of the alerts, the services, the temperatures or the task counts was
answered as none, stopped and 0, so an appliance that would not say read as one with no
alerts and no backup tasks. Each number is null then, and ``unread`` names the part.

The adapter is the real one; only its connection is a stand-in.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.truenas.adapter import TrueNASAdapter
from app.adapters.truenas.ws_client import (
    WS_METHOD_REPLICATION,
    TrueNASAPIError,
    TrueNASWSClient,
)
from app.api.v1.endpoints import controllers
from app.modules.storage import module as storage_module
from app.modules.storage import providers
from app.modules.storage.providers import StorageReading

PARTS = [
    "alerts",
    "disk_temperatures",
    "unused_disks",
    "services",
    "snapshot_tasks",
    "replication",
    "cloudsync",
]


class _Api:
    """An appliance that gives its pools and lists; ``fails`` are the parts it does not."""

    def __init__(self, *fails: str, snapshots: list[dict[str, Any]] | None = None) -> None:
        self.fails = set(fails)
        self.snapshots = snapshots or []

    async def get_system_info(self) -> dict[str, Any]:
        return {"version": "25.10.8"}

    async def list_pools(self) -> list[dict[str, Any]]:
        return [{"id": 1, "name": "tank", "status": "ONLINE", "healthy": True, "topology": {}}]

    async def list_disks(self) -> list[dict[str, Any]]:
        return [{"name": "sda", "serial": "A", "size": 1}]

    async def list_datasets(self) -> list[dict[str, Any]]:
        return []

    async def list_snapshots(self) -> list[dict[str, Any]]:
        return self.snapshots

    def _give(self, part: str, value: Any) -> Any:
        if part in self.fails:
            raise AdapterConnectionError("socket closed")
        return value

    async def list_alerts(self) -> list[dict[str, Any]]:
        return self._give("alerts", [])

    async def disk_temperatures(self) -> dict[str, float]:
        return self._give("disk_temperatures", {"sda": 31})

    async def unused_disks(self) -> list[dict[str, Any]]:
        return self._give("unused_disks", [])

    async def list_services(self) -> list[dict[str, Any]]:
        return self._give("services", [{"service": "ssh", "state": "RUNNING", "enable": True}])

    async def data_protection_counts(self) -> dict[str, int | None]:
        return self._give(
            "data_protection", {"snapshot_tasks": 2, "replication": 0, "cloudsync": 0}
        )


class _Nas(TrueNASAdapter):
    def __init__(self, api: Any) -> None:
        super().__init__(host="192.0.2.9", api_key="k", verify_ssl=False)
        self._api = api

    async def __aenter__(self) -> _Nas:
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        return None


async def _storage(monkeypatch: pytest.MonkeyPatch, api: Any) -> dict[str, Any]:
    ctrl = SimpleNamespace(id=uuid4(), type="truenas", name="nas", host="nas.lab")

    async def pair(*_args: Any) -> tuple[Any, Any]:
        return ctrl, _Nas(api)

    monkeypatch.setattr(controllers, "_get_controller_and_adapter", pair)
    return await controllers.get_controller_storage(ctrl.id, None, None)  # type: ignore[arg-type]


async def test_what_the_appliance_does_not_give_is_null_and_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E265: 0 alerts, stopped services, 0 tasks, and no word that nothing was read."""
    body = await _storage(
        monkeypatch,
        _Api("alerts", "disk_temperatures", "unused_disks", "services", "data_protection"),
    )
    assert body["health"]["alert_count"] is None
    assert body["health"]["critical_alert_count"] is None
    # Its pools are fine; whether all is well only its alerts would say.
    assert body["health"]["status"] == "unknown"
    assert "did not give its alerts" in body["health"]["status_reason"]
    assert body["data_protection"] == {
        "snapshot_tasks": None,
        "replication": None,
        "cloudsync": None,
    }
    assert body["alerts"] == [] and body["services"] == []
    assert body["unread"] == PARTS


async def test_a_connection_without_these_reads_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    """E265: the REST fallback of an older appliance has none of them."""

    class _Old:
        get_system_info = _Api.get_system_info
        list_pools = _Api.list_pools
        list_disks = _Api.list_disks
        list_datasets = _Api.list_datasets
        snapshots: list[dict[str, Any]] = []
        list_snapshots = _Api.list_snapshots

    body = await _storage(monkeypatch, _Old())
    assert body["health"]["alert_count"] is None
    assert body["unread"] == PARTS


async def test_an_appliance_that_gives_all_has_real_zeros(monkeypatch: pytest.MonkeyPatch) -> None:
    """E265: 0 means none, and nothing is named."""
    body = await _storage(monkeypatch, _Api())
    assert body["health"]["alert_count"] == 0
    assert body["health"]["critical_alert_count"] == 0
    assert body["health"]["status"] == "ok" and body["health"]["status_reason"] is None
    assert body["data_protection"] == {"snapshot_tasks": 2, "replication": 0, "cloudsync": 0}
    assert body["services"][0]["service"] == "ssh"
    assert body["unread"] == []


async def test_one_count_that_failed_is_not_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    """E265: a failed replication read counted as no replication."""
    client = TrueNASWSClient.__new__(TrueNASWSClient)

    async def call(method: str, _params: list[Any]) -> Any:
        if method == WS_METHOD_REPLICATION:
            raise TrueNASAPIError("EFAULT")
        return [{}]

    client._call = call  # type: ignore[method-assign]
    api = _Api()
    api.data_protection_counts = client.data_protection_counts  # type: ignore[method-assign]
    body = await _storage(monkeypatch, api)
    assert body["data_protection"] == {"snapshot_tasks": 1, "replication": None, "cloudsync": 1}
    assert body["unread"] == ["replication"]


@pytest.mark.parametrize("read", ["get_alerts", "get_disk_temperatures", "get_services"])
async def test_an_answer_of_another_shape_is_not_none_found(read: str) -> None:
    """E265: an error object in place of the list was taken for an empty one."""
    client = TrueNASWSClient.__new__(TrueNASWSClient)

    async def call(_method: str, _params: list[Any]) -> Any:
        return "not what was asked"

    client._call = call  # type: ignore[method-assign]
    assert await getattr(_Nas(client), read)() is None


async def test_storage_health_does_not_count_alerts_it_did_not_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E265: ``storage.health`` answered 0 alerts for such an appliance."""
    ctrl = SimpleNamespace(id=uuid4(), name="nas", controller_type="truenas")

    async def execute(_query: Any) -> Any:
        return SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [ctrl]))

    async def read(_ctrl: Any) -> StorageReading:
        return StorageReading(await _Nas(_Api()).get_pools(), None, None)

    monkeypatch.setattr(providers, "read_controller_storage", read)
    ctx = SimpleNamespace(
        db=SimpleNamespace(execute=execute),
        organization_id=uuid4(),
        accessible_site_ids=None,
        params={},
    )
    result = await storage_module._fabric_storage_health_handler(ctx)
    [entry] = result.output["appliances"]
    assert entry["alerts"] is None and entry["critical_alerts"] is None
    assert entry["unread"] == ["alerts", "disk_temperatures"]
    assert entry["status"] == result.output["status"] == "unknown"
    assert "did not give its alerts" in entry["status_reason"]


@pytest.mark.parametrize(("pool", "word"), [("DEGRADED", "warning"), ("FAULTED", "error")])
async def test_what_is_known_to_be_wrong_stays_said(
    pool: str, word: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E265: "unknown" stands for "ok" only, never for a fault FreeSDN did read."""
    api = _Api("alerts")

    async def pools() -> list[dict[str, Any]]:
        return [{"id": 1, "name": "tank", "status": pool, "healthy": False}]

    api.list_pools = pools  # type: ignore[method-assign]
    body = await _storage(monkeypatch, api)
    assert body["health"]["status"] == word and body["health"]["status_reason"] is None


@pytest.mark.parametrize(
    ("words", "overall"),
    [(["ok", "unknown"], "unknown"), (["unknown", "warning"], "warning"), (["ok", "ok"], "ok")],
)
def test_one_unknown_appliance_makes_the_rollup_unknown(words: list[str], overall: str) -> None:
    """E265: the operation's own status over several appliances."""
    worst = "ok"
    for word in words:
        worst = storage_module._worse(worst, word)
    assert worst == overall


def _snapshot(n: int, made: int | None) -> dict[str, Any]:
    row: dict[str, Any] = {"id": f"tank@s{n}", "dataset": "tank", "snapshot_name": f"s{n}"}
    if made is not None:
        row["properties"] = {"creation": {"rawvalue": str(made)}}
    return row


async def test_the_newest_snapshots_are_the_ones_shown(monkeypatch: pytest.MonkeyPatch) -> None:
    """E514: the first 500 in the appliance's order, by name, left the newest out. One
    without a time goes last; the count stays the whole number."""
    rows = [_snapshot(9999, None)] + [_snapshot(n, 1_700_000_000 + n) for n in range(600)]
    body = await _storage(monkeypatch, _Api(snapshots=rows))
    assert body["snapshot_count"] == 601
    assert [s["id"] for s in body["snapshots"]] == [f"tank@s{n}" for n in range(599, 99, -1)]


async def test_a_snapshot_without_a_time_goes_last(monkeypatch: pytest.MonkeyPatch) -> None:
    """E514."""
    rows = [_snapshot(1, None), _snapshot(2, 1_700_000_000), _snapshot(3, 1_800_000_000)]
    body = await _storage(monkeypatch, _Api(snapshots=rows))
    assert [s["id"] for s in body["snapshots"]] == ["tank@s3", "tank@s2", "tank@s1"]
