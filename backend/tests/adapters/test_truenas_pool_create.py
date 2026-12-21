# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A TrueNAS pool from FreeSDN: ``storage.pool`` / ``create``, staged.

The storage writes (dataset create, snapshot create and delete, scrub, the
backup destination) all need a pool, and FreeSDN could not make one: an
appliance with only empty disks could be watched and nothing else. The owner
asked for pool management on the lab TrueNAS (2026-12-07).

A pool is one data vdev (stripe, mirror, RAIDZ1 to 3) of disks in no pool,
named by device name or serial. Checked when staged (name, layout, disk count)
and again at apply against the appliance's own list of unused disks: a disk in
a pool, one that still holds an exported pool (creating would destroy it), one
whose serial another disk shares, or one named twice refuses the whole change
before ``pool.create`` is called. Deleting a pool is not offered (it destroys
data; the withheld pair's reasoning applies).
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import HTTPException

from app.adapters.apply_context import apply_window
from app.adapters.exceptions import AdapterError, AdapterRefusedError
from app.adapters.truenas.adapter import TrueNASAdapter
from app.adapters.truenas.client import TrueNASAPIError
from app.adapters.truenas.ws_client import TrueNASWSClient
from app.api.v1.endpoints.adapter_truenas_storage import validate_storage_operation
from app.services.adapter_truenas_storage import (
    _APPLY,
    _apply_management,
    _validate_pool_spec,
    validate_storage_payload,
)


def _disk(name: str, serial: str, **extra: Any) -> dict[str, Any]:
    # the shape disk.details answered on the lab TrueNAS 25.10.8
    row = {
        "name": name,
        "devname": name,
        "serial": serial,
        "identifier": "{serial}" + serial,
        "size": 17179869184,
        "exported_zpool": None,
        "imported_zpool": None,
        "duplicate_serial": [],
    }
    row.update(extra)
    return row


UNUSED = [
    _disk("sde", "FSDN-DATA1"),
    _disk("sdb", "FSDN-DATA2"),
    _disk("sdc", "FSDN-DATA3"),
    _disk("sdd", "FSDN-DATA4"),
]


class _Api:
    def __init__(self, unused: list[dict[str, Any]] | None = None, state: str = "SUCCESS"):
        self.unused = UNUSED if unused is None else unused
        self.state = state
        self.created: list[tuple[str, dict[str, Any]]] = []

    async def unused_disks(self) -> list[dict[str, Any]]:
        return self.unused

    async def create_pool(self, name: str, topology: dict[str, Any]) -> int:
        self.created.append((name, topology))
        return 41

    async def job_wait(self, job_id: int, *, timeout: float = 120.0) -> dict[str, Any]:
        assert timeout >= 300, "a pool on real disks takes longer than the default wait"
        result = {"id": 3, "name": self.created[-1][0], "status": "ONLINE"}
        return {"id": job_id, "state": self.state, "error": "boom", "result": result}


@pytest.fixture
def writes_on(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.core.runtime_flags as flags

    monkeypatch.setattr(flags, "is_adapter_read_only", lambda: False)


def _adapter(api: _Api) -> TrueNASAdapter:
    a = TrueNASAdapter(host="nas.lab", api_key="k", verify_ssl=False)
    a._transport = "ws"
    a._api = api  # type: ignore[assignment]
    return a


# ── staging ─────────────────────────────────────────────────────


def test_pool_create_is_routed_and_stages() -> None:
    assert _APPLY[("storage.pool", "create")] == "create_pool"
    assert callable(getattr(TrueNASAdapter, "create_pool", None))
    validate_storage_operation("storage.pool", "create")
    validate_storage_operation("truenas.storage.pool", "create")


@pytest.mark.parametrize("operation", ["delete", "export", "destroy"])
def test_deleting_a_pool_is_not_offered(operation: str) -> None:
    with pytest.raises(HTTPException) as exc:
        validate_storage_operation("storage.pool", operation)
    assert exc.value.status_code == 400


def test_a_spec_is_normalised() -> None:
    assert _validate_pool_spec(
        {"name": " fsdn-tank ", "layout": "raidz1", "disks": ["FSDN-DATA1", " sdb", "sdc"]}
    ) == ("fsdn-tank", "RAIDZ1", ["FSDN-DATA1", "sdb", "sdc"])


@pytest.mark.parametrize(
    "name",
    [
        "",
        "1tank",
        "ta nk",
        "tank/x",
        "mirror",
        "mirror1",
        "raidz-a",
        "draid",
        "spare2",
        "log",
        "c0d0",
        "boot-pool",
        "Boot-Pool",
        "t" * 51,
        "tank;reboot",
    ],
)
def test_a_bad_or_reserved_pool_name_is_refused(name: str) -> None:
    with pytest.raises(HTTPException) as exc:
        _validate_pool_spec({"name": name, "layout": "MIRROR", "disks": ["sdb", "sdc"]})
    assert exc.value.status_code == 400 and "pool name" in exc.value.detail


@pytest.mark.parametrize("name", ["tank", "fsdn-tank", "Tank_2", "logs", "cache", "c-pool"])
def test_ordinary_pool_names_pass(name: str) -> None:
    assert _validate_pool_spec({"name": name, "layout": "STRIPE", "disks": ["sdb"]})[0] == name


@pytest.mark.parametrize(
    ("layout", "too_few"),
    [("STRIPE", 0), ("MIRROR", 1), ("RAIDZ1", 2), ("RAIDZ2", 3), ("RAIDZ3", 4)],
)
def test_each_layout_needs_its_disks(layout: str, too_few: int) -> None:
    disks = [f"sd{chr(98 + n)}" for n in range(too_few)]
    with pytest.raises(HTTPException) as exc:
        _validate_pool_spec({"name": "tank", "layout": layout, "disks": disks})
    assert f"{layout} takes {too_few + 1} to" in exc.value.detail
    assert (
        _validate_pool_spec({"name": "tank", "layout": layout, "disks": [*disks, "sdz"]})[1]
        == layout
    )


@pytest.mark.parametrize(
    ("payload", "words"),
    [
        ({"layout": "RAID5", "disks": ["sdb"]}, "layout must be one of"),
        ({"layout": "DRAID1", "disks": ["sdb"] * 3}, "layout must be one of"),
        ({"layout": "MIRROR", "disks": "sdb,sdc"}, "must be a list"),
        ({"layout": "MIRROR", "disks": ["sdb", 3]}, "must be a list"),
        ({"layout": "MIRROR", "disks": ["sdb", "sdc;rm"]}, "unsafe"),
        ({"layout": "MIRROR", "disks": ["sdb", "../sdc"]}, "unsafe"),
        ({"layout": "MIRROR", "disks": ["sdb", "sdb"]}, "named twice"),
        ({"layout": "STRIPE", "disks": [f"d{n}" for n in range(65)]}, "takes 1 to 64"),
    ],
)
def test_a_bad_layout_or_disk_list_is_refused(payload: dict[str, Any], words: str) -> None:
    with pytest.raises(HTTPException) as exc:
        _validate_pool_spec({"name": "tank", **payload})
    assert words in exc.value.detail


def test_a_bad_spec_is_refused_when_staged_not_only_at_apply() -> None:
    with pytest.raises(HTTPException):
        validate_storage_payload("storage.pool", "create", {"name": "tank", "layout": "MIRROR"})
    with pytest.raises(HTTPException):
        validate_storage_payload("truenas.storage.pool", "create", {})
    validate_storage_payload(
        "storage.pool", "create", {"name": "tank", "layout": "MIRROR", "disks": ["sdb", "sdc"]}
    )
    validate_storage_payload("storage.scrub", "start", {"pool": "tank"})  # not its business


def test_the_route_checks_the_payload() -> None:
    import inspect

    from app.api.v1.endpoints import adapter_truenas_storage as route

    src = inspect.getsource(route.stage_storage_change)
    assert "validate_storage_payload(feature, operation, body.payload)" in src


# ── apply ───────────────────────────────────────────────────────


async def test_the_applier_sends_the_checked_spec_with_the_gate() -> None:
    calls: list[dict[str, Any]] = []

    class _Recording:
        async def create_pool(self, **kwargs: Any) -> dict[str, Any]:
            calls.append(kwargs)
            return {"created": True}

    change = type("C", (), {"feature": "storage.pool", "operation": "create"})()
    await _apply_management(
        _Recording(), change, {"name": "fsdn-tank", "layout": "mirror", "disks": ["sdb", "sdc"]}
    )
    assert calls == [
        {"name": "fsdn-tank", "layout": "MIRROR", "disks": ["sdb", "sdc"], "force": True}
    ]
    with pytest.raises(HTTPException):
        await _apply_management(_Recording(), change, {"name": "log", "layout": "MIRROR"})
    assert len(calls) == 1


async def test_disks_by_serial_or_name_become_one_vdev(writes_on: None) -> None:
    api = _Api()
    made = await _adapter(api).create_pool(
        name="fsdn-tank",
        layout="RAIDZ1",
        disks=["FSDN-DATA1", "sdb", "{serial}FSDN-DATA3"],
        force=True,
    )
    assert api.created == [
        ("fsdn-tank", {"data": [{"type": "RAIDZ1", "disks": ["sde", "sdb", "sdc"]}]})
    ]
    assert made["pool"] == "fsdn-tank" and made["status"] == "ONLINE" and made["created"]
    assert [d["serial"] for d in made["disks"]] == ["FSDN-DATA1", "FSDN-DATA2", "FSDN-DATA3"]


@pytest.mark.parametrize(
    ("unused", "disks", "words"),
    [
        (UNUSED, ["sdb", "sda"], "'sda' is not one of the unused disks (in a pool, or not there)"),
        (
            [_disk("sdb", "X1"), _disk("sdc", "sdb")],
            ["sdb", "sdc"],
            "'sdb' is not one of the unused disks (it matches several)",
        ),
        (
            [_disk("sdb", "X1", exported_zpool="old-tank"), _disk("sdc", "X2")],
            ["sdb", "sdc"],
            "holds the exported pool 'old-tank'",
        ),
        (
            [_disk("sdb", "X1", duplicate_serial=["sdc"]), _disk("sdc", "X2")],
            ["sdb", "sdc"],
            "shares its serial",
        ),
        (UNUSED, ["sde", "FSDN-DATA1"], "named twice"),
    ],
)
async def test_nothing_is_created_unless_every_disk_is_free(
    writes_on: None, unused: list[dict[str, Any]], disks: list[str], words: str
) -> None:
    api = _Api(unused)
    # A refusal, so a staged change keeps this reason (not just "AdapterError")
    with pytest.raises(AdapterRefusedError) as exc:
        await _adapter(api).create_pool(name="tank", layout="MIRROR", disks=disks, force=True)
    assert words in str(exc.value)
    assert api.created == [], "pool.create was called"


async def test_a_failed_job_says_so(writes_on: None) -> None:
    api = _Api(state="FAILED")
    with pytest.raises(AdapterError, match="create ended FAILED: boom"):
        await _adapter(api).create_pool(
            name="tank", layout="MIRROR", disks=["sdb", "sdc"], force=True
        )


async def test_it_needs_the_gate_and_respects_read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.core.runtime_flags as flags

    api = _Api()
    with pytest.raises(AdapterError, match="force-gate not set"):
        await _adapter(api).create_pool(name="tank", layout="MIRROR", disks=["sdb", "sdc"])
    monkeypatch.setattr(flags, "is_adapter_read_only", lambda: True)
    with pytest.raises(AdapterError):
        await _adapter(api).create_pool(
            name="tank", layout="MIRROR", disks=["sdb", "sdc"], force=True
        )
    assert api.created == []
    with apply_window():
        await _adapter(api).create_pool(
            name="tank", layout="MIRROR", disks=["sdb", "sdc"], force=True
        )
    assert len(api.created) == 1


# ── the WebSocket calls ─────────────────────────────────────────


@pytest.mark.parametrize(
    "answer",
    [
        [_disk("sdb", "X1")],  # 25.10, {"type": "UNUSED"}
        {"used": [_disk("sda", "B0")], "unused": [_disk("sdb", "X1")]},  # BOTH shape
    ],
)
async def test_unused_disks_reads_either_shape(answer: Any) -> None:
    client = TrueNASWSClient("nas.lab", api_key="k")
    sent: list[tuple[str, list[Any]]] = []

    async def _call(method: str, params: list[Any]) -> Any:
        sent.append((method, params))
        return answer

    client._call = _call  # type: ignore[method-assign]
    assert [r["name"] for r in await client.unused_disks()] == ["sdb"]
    assert sent == [("disk.details", [{"type": "UNUSED"}])]


async def test_unused_disks_falls_back_to_the_old_method() -> None:
    client = TrueNASWSClient("nas.lab", api_key="k")
    sent: list[str] = []

    async def _call(method: str, params: list[Any]) -> Any:
        sent.append(method)
        if method == "disk.details":
            raise TrueNASAPIError("no such method", status_code=-32601)
        return [_disk("sdb", "X1")]

    client._call = _call  # type: ignore[method-assign]
    assert [r["name"] for r in await client.unused_disks()] == ["sdb"]
    assert sent == ["disk.details", "disk.get_unused"]


async def test_pool_create_sends_name_and_topology_and_returns_the_job() -> None:
    client = TrueNASWSClient("nas.lab", api_key="k")
    sent: list[tuple[str, list[Any]]] = []

    async def _call(method: str, params: list[Any]) -> Any:
        sent.append((method, params))
        return 41

    client._call = _call  # type: ignore[method-assign]
    topology = {"data": [{"type": "MIRROR", "disks": ["sdb", "sdc"]}]}
    assert await client.create_pool("tank", topology) == 41
    assert sent == [("pool.create", [{"name": "tank", "topology": topology}])]
