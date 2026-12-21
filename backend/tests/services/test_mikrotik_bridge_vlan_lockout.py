# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik bridges can be made, edited and removed, and no VLAN or bridge write cuts
FreeSDN off.

Before 27.01 the Interfaces tab staged bridge create, edit and delete
(``mikrotik.interfaces.bridge``) and every one was refused at apply: the applier had no
entry for it. And nothing kept a VLAN or bridge write from removing or switching off the
interface FreeSDN reaches the router through (the interface toggle was guarded in
14c5965b4; these were not), which leaves only the router's console to undo it.
Recorded on the lab CHR in ``tests/adapters/test_mikrotik_l2_write_cassette.py``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services.adapter_mikrotik_interfaces import GatewayMikrotikInterfacesService

BRIDGES = [{".id": "*B1", "name": "bridge1"}, {".id": "*B2", "name": "bridge2"}]
VLANS = [
    {".id": "*V1", "name": "vlan10", "vlan-id": "10", "interface": "bridge1"},
    {".id": "*V2", "name": "vlan20", "vlan-id": "20", "interface": "ether2"},
]


class Router:
    """FreeSDN reaches it at 10.0.0.1, which sits on ``held_on``."""

    def __init__(self, held_on: str) -> None:
        self.held_on = held_on
        self.calls: list[tuple[Any, ...]] = []

    async def get_ip_addresses(self) -> list[dict[str, Any]]:
        return [
            {"address": "10.0.0.1/24", "interface": self.held_on},
            {"address": "192.0.2.1/24", "interface": "ether2"},
        ]

    async def get_vlan_interfaces(self) -> list[dict[str, Any]]:
        return VLANS

    async def get_bridge_interfaces(self) -> list[dict[str, Any]]:
        return BRIDGES

    async def add_bridge_interface(self, data: dict[str, Any], *, force: bool = False) -> None:
        self.calls.append(("add_bridge", data))

    async def update_bridge_interface(
        self, bid: str, data: dict[str, Any], *, force: bool = False
    ) -> None:
        self.calls.append(("update_bridge", bid, data))

    async def delete_bridge_interface(self, bid: str, *, force: bool = False) -> None:
        self.calls.append(("delete_bridge", bid))

    async def update_vlan_interface(
        self, vid: str, data: dict[str, Any], *, force: bool = False
    ) -> None:
        self.calls.append(("update_vlan", vid, data))

    async def delete_vlan_interface(self, vid: str, *, force: bool = False) -> None:
        self.calls.append(("delete_vlan", vid))


async def _apply(router: Router, feature: str, operation: str, payload: Any, target: Any) -> None:
    svc = GatewayMikrotikInterfacesService.__new__(GatewayMikrotikInterfacesService)
    svc._resolve_controller_or_gateway = AsyncMock(  # type: ignore[method-assign]
        return_value=SimpleNamespace()
    )
    svc._get_client = AsyncMock(return_value=router)  # type: ignore[method-assign]
    svc._management_address = AsyncMock(return_value="10.0.0.1")  # type: ignore[method-assign]
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature=f"mikrotik.interfaces.{feature}",
        operation=operation,
        payload=payload,
        target_id=target,
    )
    await svc.build_applier(change)(change)


async def test_the_interfaces_tab_bridge_form_applies() -> None:
    router = Router("ether1")
    form = {"name": "bridge3", "comment": "lab", "mtu": "1500"}
    await _apply(router, "bridge", "create", form, None)
    await _apply(router, "bridge", "update", {**form, "mtu": "1400"}, "*B2")
    await _apply(router, "bridge", "delete", None, "*B2")
    assert router.calls == [
        ("add_bridge", form),
        ("update_bridge", "*B2", {**form, "mtu": "1400"}),
        ("delete_bridge", "*B2"),
    ]


async def test_a_bridge_without_a_name_is_refused_before_the_router() -> None:
    router = Router("ether1")
    with pytest.raises(HTTPException) as refused:
        await _apply(router, "bridge", "create", {"comment": "x"}, None)
    assert refused.value.status_code == 400
    assert router.calls == []


@pytest.mark.parametrize(
    ("held_on", "feature", "operation", "payload", "target"),
    [
        ("bridge1", "bridge", "delete", None, "*B1"),
        ("bridge1", "bridge", "update", {"disabled": "yes"}, "*B1"),
        ("bridge1", "bridge", "update", {"disabled": True}, "*B1"),
        ("vlan10", "bridge", "delete", None, "*B1"),  # the VLAN rides on it
        ("vlan10", "vlan", "delete", None, "*V1"),
        ("vlan10", "vlan", "update", {"disabled": "true"}, "*V1"),
        ("vlan10", "vlan", "update", {"vlan-id": "11", "interface": "bridge1"}, "*V1"),
        ("vlan10", "vlan", "update", {"vlan-id": "10", "interface": "bridge2"}, "*V1"),
    ],
    ids=[
        "bridge-removed",
        "bridge-off",
        "bridge-off-bool",
        "bridge-under-vlan",
        "vlan-removed",
        "vlan-off",
        "vlan-new-id",
        "vlan-new-parent",
    ],
)
async def test_the_way_freesdn_comes_in_is_never_cut(
    held_on: str, feature: str, operation: str, payload: Any, target: str
) -> None:
    router = Router(held_on)
    with pytest.raises(HTTPException) as refused:
        await _apply(router, feature, operation, payload, target)
    assert refused.value.status_code == 409
    assert "FreeSDN reaches this router through" in refused.value.detail
    assert router.calls == []


async def test_everything_else_is_left_alone() -> None:
    router = Router("vlan10")
    await _apply(router, "bridge", "update", {"comment": "x"}, "*B1")  # not switched off
    await _apply(router, "bridge", "delete", None, "*B2")  # not on the way in
    await _apply(router, "vlan", "update", {"vlan-id": "10", "interface": "bridge1"}, "*V1")
    await _apply(router, "vlan", "update", {"mtu": "1400"}, "*V1")
    await _apply(router, "vlan", "delete", None, "*V2")
    assert [c[0] for c in router.calls] == [
        "update_bridge",
        "delete_bridge",
        "update_vlan",
        "update_vlan",
        "delete_vlan",
    ]
