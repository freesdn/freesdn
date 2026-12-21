# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The drift checks read a MikroTik or OpenWrt brain's replies, not OPNsense's alone.

``_check_brain_vlans`` read ``get_vlan_devices`` as ``{"vlans": [{"tag": ...}]}``,
OPNsense's shape. MikroTik and OpenWrt answer a list of rows with ``vlan_id``, so on
the lab's OpenWrt brain (fsdn-lab, 2026-12-09) the check raised "'list' object has no
attribute 'get'", logged it and reported no events: a VLAN removed from the brain by
hand went unseen. OPNsense cannot be a brain (its API cannot address an interface),
so the VLAN check never worked on a brain that can be one. The DNS check read
MikroTik's bare list of static entries the same way.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.modules.gateway.models import DriftType, NetworkRole
from app.modules.gateway.services import drift_service
from app.modules.gateway.services.drift_service import DriftService


class _Result:
    def __init__(self, rows: list[Any]) -> None:
        self._rows = list(rows)

    def scalar_one_or_none(self) -> Any:
        return self._rows[0] if self._rows else None

    def scalars(self) -> Any:
        return SimpleNamespace(all=lambda: list(self._rows))


class _DB:
    def __init__(self, *results: list[Any]) -> None:
        self._results = list(results)

    async def execute(self, _stmt: Any) -> _Result:
        return _Result(self._results.pop(0) if self._results else [])


# What the lab brains answered (fsdn-lab, 2026-12-09), trimmed to the keys read.
OPENWRT_VLANS = [{"name": "vlan377", "device": "br-lan.377", "vlan_id": 377, "parent": "br-lan"}]
MIKROTIK_VLANS = [{"id": "*9", "name": "fsdn-dist-377", "vlan_id": 377, "interface": "ether2"}]
OPNSENSE_VLANS = {"vlans": [{"device": "vlan01", "tag": 377}], "count": 1}


class _Brain:
    def __init__(self, vlans: Any = (), dns: Any = ()) -> None:
        self.vlans, self.dns = vlans, dns

    async def get_vlan_devices(self) -> AdapterResult:
        return AdapterResult.ok(data=self.vlans)

    async def get_dns_overrides(self) -> AdapterResult:
        return AdapterResult.ok(data=self.dns)


@pytest.fixture
def device(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    holder: dict[str, Any] = {}

    @asynccontextmanager
    async def contact(_gw: Any, adapter: Any, _holder: str) -> Any:
        yield adapter

    monkeypatch.setattr(drift_service, "_may_contact", lambda gw: gw is not None)
    monkeypatch.setattr(drift_service, "_contact", contact)
    monkeypatch.setattr(drift_service, "build_adapter", lambda _gw: holder["adapter"])
    return holder


def _site() -> tuple[Any, Any]:
    gw = SimpleNamespace(id=uuid4(), deleted_at=None, sync_enabled=True)
    role_map = SimpleNamespace(
        organization_id=uuid4(),
        site_id=uuid4(),
        assignments=[SimpleNamespace(role=NetworkRole.BRAIN, gateway_id=gw.id)],
    )
    return gw, role_map


def _vlan(tag: int) -> Any:
    return SimpleNamespace(
        id=uuid4(), organization_id=uuid4(), site_id=uuid4(), vlan_id=tag, name="v", subnet=""
    )


@pytest.mark.parametrize(
    "answer",
    [OPENWRT_VLANS, MIKROTIK_VLANS, OPNSENSE_VLANS],
    ids=["openwrt", "mikrotik", "opnsense"],
)
async def test_a_vlan_the_brain_has_is_not_drift(device, answer) -> None:
    device["adapter"] = _Brain(vlans=answer)
    gw, role_map = _site()

    assert await DriftService(_DB([gw], [_vlan(377)]))._check_brain_vlans(role_map) == []


@pytest.mark.parametrize("answer", [[], {"vlans": [], "count": 0}], ids=["list", "opnsense"])
async def test_a_vlan_removed_from_the_brain_is_reported(device, answer) -> None:
    device["adapter"] = _Brain(vlans=answer)
    gw, role_map = _site()

    [event] = await DriftService(_DB([gw], [_vlan(377)]))._check_brain_vlans(role_map)

    assert event.drift_type == DriftType.RESOURCE_MISSING
    assert event.resource_type == "vlan"
    assert "VLAN 377" in event.message


async def test_a_mikrotik_vlan_named_otherwise_is_still_found_by_its_tag(device) -> None:
    device["adapter"] = _Brain(vlans=[{**MIKROTIK_VLANS[0], "vlan_id": 378}])
    gw, role_map = _site()

    [event] = await DriftService(_DB([gw], [_vlan(377)]))._check_brain_vlans(role_map)
    assert "VLAN 377" in event.message


def _record(hostname: str) -> Any:
    return SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        site_id=uuid4(),
        hostname=hostname,
        value="10.252.77.10",
        record_type="A",
    )


@pytest.mark.parametrize(
    "dns",
    [
        [{".id": "*1", "name": "nas.lab.example", "address": "10.252.77.10"}],
        {"overrides": [{"hostname": "nas.lab.example"}], "count": 1},
        {"overrides": [{"host": "nas", "domain": "lab.example"}], "count": 1},
    ],
    ids=["mikrotik", "openwrt", "opnsense"],
)
async def test_a_dns_record_the_brain_has_is_not_drift(device, dns) -> None:
    device["adapter"] = _Brain(dns=dns)
    gw, role_map = _site()

    events = await DriftService(_DB([gw], [_record("nas.lab.example")]))._check_brain_dns(role_map)
    assert events == []


async def test_a_dns_record_missing_on_a_mikrotik_brain_is_reported(device) -> None:
    device["adapter"] = _Brain(dns=[{".id": "*1", "name": "other.lab.example"}])
    gw, role_map = _site()

    [event] = await DriftService(_DB([gw], [_record("nas.lab.example")]))._check_brain_dns(role_map)
    assert event.resource_type == "dns_record"
