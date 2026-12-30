# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The drift checks know a DHCP scope by every name its interface goes by.

On OPNsense 26.x a VLAN's DHCP scope sits on an assigned interface (``opt1``),
while the distribution engine expects ``vlan<tag>`` and a suppression rule may name
either. The checks compared the scope's ``interface`` alone, so a brain serving the
VLAN was reported as missing its scope, and DHCP left on where a rule suppresses
``vlan20`` went unseen. The adapter now lists the scope's ``names``; the checks
match any of them.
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
    def __init__(self, rows):
        self._rows = list(rows)

    def scalar_one_or_none(self):
        return self._rows[0] if self._rows else None

    def scalars(self):
        return SimpleNamespace(all=lambda: list(self._rows))


class _DB:
    def __init__(self, *results):
        self._results = list(results)

    async def execute(self, _stmt):
        return _Result(self._results.pop(0) if self._results else [])


_OPT1 = {
    "interface": "opt1",
    "enabled": True,
    "range_start": "10.0.20.100",
    "range_end": "10.0.20.199",
    "names": ["opt1", "vlan01", "vlan20"],
}


class _Adapter:
    def __init__(self, scopes: list[dict[str, Any]]) -> None:
        self.scopes = scopes

    async def get_dhcp_leases(self) -> AdapterResult:
        return AdapterResult.ok(data={"leases": [], "count": 0})

    async def get_dhcp_scopes(self) -> AdapterResult:
        return AdapterResult.ok(data={"scopes": self.scopes, "count": len(self.scopes)})


@pytest.fixture
def device(monkeypatch):
    holder: dict[str, Any] = {}

    @asynccontextmanager
    async def contact(_gw, adapter, _holder):
        yield adapter

    monkeypatch.setattr(drift_service, "_may_contact", lambda gw: gw is not None)
    monkeypatch.setattr(drift_service, "_contact", contact)
    monkeypatch.setattr(drift_service, "build_adapter", lambda _gw: holder["adapter"])
    return holder


def _role_map(gw):
    return SimpleNamespace(
        organization_id=uuid4(),
        site_id=uuid4(),
        assignments=[SimpleNamespace(role=NetworkRole.BRAIN, gateway_id=gw.id)],
    )


def _brain_inputs(tag: int):
    gw = SimpleNamespace(
        id=uuid4(), name="gw", vendor="opnsense", deleted_at=None, sync_enabled=True
    )
    vlan = SimpleNamespace(
        id=uuid4(), vlan_id=tag, name=f"v{tag}", subnet=f"10.0.{tag}.0/24", dhcp_enabled=True
    )
    scope = SimpleNamespace(
        id=uuid4(),
        vlan_id=vlan.id,
        organization_id=uuid4(),
        site_id=uuid4(),
        range_start=f"10.0.{tag}.100",
        range_end=f"10.0.{tag}.199",
    )
    return gw, scope, vlan


async def test_a_vlan_scope_on_an_assigned_interface_is_not_missing(device) -> None:
    device["adapter"] = _Adapter([_OPT1])
    gw, scope, vlan = _brain_inputs(20)
    events = await DriftService(_DB([gw], [scope], [vlan]))._check_brain_dhcp(_role_map(gw))
    assert events == []


async def test_a_scope_really_missing_is_still_reported(device) -> None:
    device["adapter"] = _Adapter([_OPT1])
    gw, scope, vlan = _brain_inputs(30)
    [event] = await DriftService(_DB([gw], [scope], [vlan]))._check_brain_dhcp(_role_map(gw))
    assert event.drift_type == DriftType.RESOURCE_MISSING
    assert "vlan30" in event.message


async def test_a_scope_switched_off_does_not_count(device) -> None:
    device["adapter"] = _Adapter(
        [{**_OPT1, "enabled": False}, {"interface": "lan", "enabled": True}]
    )
    gw, scope, vlan = _brain_inputs(20)
    [event] = await DriftService(_DB([gw], [scope], [vlan]))._check_brain_dhcp(_role_map(gw))
    assert event.drift_type == DriftType.RESOURCE_MISSING


@pytest.mark.parametrize("rule_scope", ["vlan20", "opt1", "vlan01", "*"])
async def test_dhcp_left_on_where_a_rule_suppresses_it_is_seen(device, rule_scope) -> None:
    device["adapter"] = _Adapter([_OPT1])
    gw = SimpleNamespace(id=uuid4(), deleted_at=None, sync_enabled=True)
    rule = SimpleNamespace(
        resource_type="dhcp",
        device_id=gw.id,
        scope=rule_scope,
        organization_id=uuid4(),
        site_id=uuid4(),
    )
    [event] = await DriftService(_DB([rule], [gw]))._check_suppressions(_role_map(gw))
    assert event.drift_type == DriftType.SUPPRESSION_VIOLATED
    assert "opt1" in event.message


async def test_dhcp_answering_static_hosts_where_a_rule_suppresses_it_is_seen(device) -> None:
    """an OpenWrt section serving static hosts only hands out no
    range (``enabled`` false) but a DHCP server still answers there; the check took it
    for DHCP suppressed."""
    device["adapter"] = _Adapter(
        [
            {"interface": "lan", "enabled": False, "answers": True},
            {"interface": "wan", "enabled": False, "answers": False},
        ]
    )
    gw = SimpleNamespace(id=uuid4(), deleted_at=None, sync_enabled=True)
    rules = [
        SimpleNamespace(
            resource_type="dhcp",
            device_id=gw.id,
            scope=name,
            organization_id=uuid4(),
            site_id=uuid4(),
        )
        for name in ("lan", "wan")
    ]
    [event] = await DriftService(_DB(rules, [gw]))._check_suppressions(_role_map(gw))
    assert event.drift_type == DriftType.SUPPRESSION_VIOLATED
    assert "lan" in event.message


async def test_a_scope_answering_static_hosts_only_does_not_serve_a_brain(device) -> None:
    """It was "missing" (review of 12-29): a server is there, and a reapply, which that
    event offered, is refused by it."""
    device["adapter"] = _Adapter([{**_OPT1, "enabled": False, "answers": True}])
    gw, scope, vlan = _brain_inputs(20)
    [event] = await DriftService(_DB([gw], [scope], [vlan]))._check_brain_dhcp(_role_map(gw))
    assert event.drift_type == DriftType.RESOURCE_MODIFIED
    assert "to its static hosts only" in event.message


async def test_a_rule_for_another_interface_sees_nothing(device) -> None:
    device["adapter"] = _Adapter([_OPT1, {"interface": "lan", "enabled": False}])
    gw = SimpleNamespace(id=uuid4(), deleted_at=None, sync_enabled=True)
    rules = [
        SimpleNamespace(
            resource_type="dhcp",
            device_id=gw.id,
            scope=name,
            organization_id=uuid4(),
            site_id=uuid4(),
        )
        for name in ("vlan30", "lan", "vlan2")
    ]
    assert await DriftService(_DB(rules, [gw]))._check_suppressions(_role_map(gw)) == []


async def test_an_adapter_without_names_still_matches_its_interface(device) -> None:
    # pfSense, MikroTik and OpenWrt rows carry ``interface`` only.
    device["adapter"] = _Adapter([{"interface": "vlan20", "enabled": True}])
    gw, scope, vlan = _brain_inputs(20)
    assert await DriftService(_DB([gw], [scope], [vlan]))._check_brain_dhcp(_role_map(gw)) == []


async def test_a_brain_whose_only_scope_was_deleted_is_reported(device) -> None:
    """The check compared only when the brain listed some scope: a brain whose one
    scope was deleted listed none, and nothing was reported."""
    device["adapter"] = _Adapter([])
    gw, scope, vlan = _brain_inputs(30)
    [event] = await DriftService(_DB([gw], [scope], [vlan]))._check_brain_dhcp(_role_map(gw))
    assert event.drift_type == DriftType.RESOURCE_MISSING
    assert "vlan30" in event.message


async def test_a_brain_that_cannot_list_its_scopes_is_not_called_drifted(device) -> None:
    class _NoScopes(_Adapter):
        async def get_dhcp_scopes(self) -> AdapterResult:
            return AdapterResult.fail("not supported", error_code="NOT_SUPPORTED")

    device["adapter"] = _NoScopes([])
    gw, scope, vlan = _brain_inputs(30)
    assert await DriftService(_DB([gw], [scope], [vlan]))._check_brain_dhcp(_role_map(gw)) == []


async def test_a_mikrotik_brain_serving_the_vlan_is_not_drifted(device) -> None:
    """The lab CHR's shape: the engine's server sits on the VLAN interface, which carries
    the VLAN's own name; the scope row lists ``vlan<tag>`` among its names."""
    from app.adapters.mikrotik.dhcp_scopes import scopes

    rows = scopes(
        [
            {
                "name": "FreeSdn_vlan30",
                "interface": "guests",
                "address-pool": "p",
                "disabled": "false",
                "invalid": "false",
            }
        ],
        [{"name": "p", "ranges": "10.0.30.100-10.0.30.199"}],
        [{"name": "guests", "vlan-id": "30"}],
    )
    device["adapter"] = _Adapter(rows)
    gw, scope, vlan = _brain_inputs(30)
    assert await DriftService(_DB([gw], [scope], [vlan]))._check_brain_dhcp(_role_map(gw)) == []
