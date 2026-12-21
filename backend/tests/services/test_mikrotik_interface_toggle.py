# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A MikroTik interface toggle says what it means, and never cuts FreeSDN off.

Before 27.01 the toggle read ``bool(payload.get("enabled", False))``: the string "false"
switched an interface ON and a payload without the field switched it OFF. Nothing kept
it from switching off the interface FreeSDN reaches the router through (the preflight
rates a toggle as safe), which leaves only the router's console to undo it. Recorded on
the lab CHR in ``tests/adapters/test_mikrotik_l2_write_cassette.py``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services.adapter_mikrotik_interfaces import (
    GatewayMikrotikInterfacesService,
    management_address,
)

IFACES = {"*1": "ether1", "*2": "ether2", "*A": "vlan10", "*B": "vlan20"}


class Router:
    """FreeSDN reaches it at 10.0.0.1, which sits on ``held_on``."""

    def __init__(self, held_on: str = "ether1") -> None:
        self.held_on = held_on
        self.calls: list[tuple[str, str]] = []

    async def get_ip_addresses(self) -> list[dict[str, Any]]:
        return [
            {"address": "10.0.0.1/24", "interface": self.held_on},
            {"address": "192.0.2.1/24", "interface": "ether2"},
        ]

    async def get_vlan_interfaces(self) -> list[dict[str, Any]]:
        return [
            {"name": "vlan10", "interface": "ether1"},
            {"name": "vlan20", "interface": "vlan10"},
        ]

    async def get_interface(self, iid: str) -> dict[str, Any]:
        return {".id": iid, "name": IFACES[iid]}

    async def enable_interface(self, iid: str, *, force: bool = False) -> None:
        self.calls.append(("enable", iid))

    async def disable_interface(self, iid: str, *, force: bool = False) -> None:
        self.calls.append(("disable", iid))


async def _toggle(router: Router, payload: dict[str, Any], target: str) -> None:
    svc = GatewayMikrotikInterfacesService.__new__(GatewayMikrotikInterfacesService)
    svc._resolve_controller_or_gateway = AsyncMock(  # type: ignore[method-assign]
        return_value=SimpleNamespace()
    )
    svc._get_client = AsyncMock(return_value=router)  # type: ignore[method-assign]
    svc._management_address = AsyncMock(return_value="10.0.0.1")  # type: ignore[method-assign]
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature="mikrotik.interfaces.toggle",
        operation="create",
        payload=payload,
        target_id=target,
    )
    await svc.build_applier(change)(change)


@pytest.mark.parametrize(
    ("enabled", "call"),
    [
        (True, "enable"),
        (False, "disable"),
        ("true", "enable"),
        ("false", "disable"),
        (" False ", "disable"),
    ],
)
async def test_enabled_means_what_it_says(enabled: Any, call: str) -> None:
    router = Router()
    await _toggle(router, {"enabled": enabled}, "*2")
    assert router.calls == [(call, "*2")]


@pytest.mark.parametrize("payload", [{}, {"enabled": None}, {"enabled": "yes"}, {"enabled": 0}])
async def test_anything_else_is_refused_before_the_router(payload: dict[str, Any]) -> None:
    router = Router()
    with pytest.raises(HTTPException) as refused:
        await _toggle(router, payload, "*2")
    assert refused.value.status_code == 400
    assert router.calls == []


@pytest.mark.parametrize(
    ("held_on", "target"),
    [("ether1", "*1"), ("vlan10", "*A"), ("vlan10", "*1"), ("vlan20", "*1"), ("vlan20", "*A")],
    ids=["port", "vlan", "vlan-parent", "vlan-grandparent", "vlan-parent-vlan"],
)
async def test_the_interface_freesdn_comes_through_is_not_switched_off(
    held_on: str, target: str
) -> None:
    router = Router(held_on)
    with pytest.raises(HTTPException) as refused:
        await _toggle(router, {"enabled": False}, target)
    assert refused.value.status_code == 409
    assert IFACES[target] in refused.value.detail
    assert router.calls == []


async def test_other_interfaces_and_switching_on_are_left_alone() -> None:
    router = Router("vlan10")
    await _toggle(router, {"enabled": False}, "*2")  # not on the way to FreeSDN
    await _toggle(router, {"enabled": False}, "*B")  # rides on vlan10, does not carry it
    await _toggle(router, {"enabled": True}, "*1")  # switching on is never refused
    assert router.calls == [("disable", "*2"), ("disable", "*B"), ("enable", "*1")]


async def test_the_address_is_the_host_itself_and_junk_is_none() -> None:
    assert await management_address("10.0.0.1") == "10.0.0.1"
    assert await management_address("2001:db8::1") == "2001:db8::1"
    assert await management_address("<not a host name>") is None
    assert await management_address("") is None
