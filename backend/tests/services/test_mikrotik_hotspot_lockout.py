# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A MikroTik hotspot server never runs on the interface FreeSDN reaches the router through.

A running hotspot server sends every host on its interface that has not logged in to its
login page and rejects that host's other traffic to the router: FreeSDN's REST calls
included. Before 27.01 nothing refused switching one on there, or moving a running one
there; only the router's console could undo it. RouterOS creates a server switched off
(7.25), so the Hotspot tab's form, which never says ``disabled``, may still create one.

A server change carrying a comment is refused when it is staged: RouterOS keeps no
comment on a hotspot server and refuses the whole change.

The router here: FreeSDN connects to 192.0.2.1, held by ``mgmt``, a VLAN on ``ether1``;
``ether2`` is a LAN port. Recorded on the lab CHR in
``tests/adapters/test_mikrotik_hotspot_write_cassette.py``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services.adapter_mikrotik_hotspot import GatewayMikrotikHotspotService

MGMT = "192.0.2.1"


class Router:
    host = MGMT

    def __init__(self) -> None:
        self.servers = [
            {".id": "*1", "name": "lan", "interface": "ether2", "disabled": "false"},
            {".id": "*2", "name": "off", "interface": "ether1", "disabled": "true"},
            {".id": "*3", "name": "bypassed", "interface": "mgmt", "disabled": "false"},
            {".id": "*A", "name": "idle", "interface": "mgmt", "disabled": "true"},
        ]
        self.writes: list[tuple[str, Any]] = []

    async def get_ip_addresses(self) -> list[dict[str, Any]]:
        return [
            {"address": f"{MGMT}/24", "interface": "mgmt"},
            {"address": "198.51.100.1/24", "interface": "ether2"},
        ]

    async def get_vlan_interfaces(self) -> list[dict[str, Any]]:
        return [{"name": "mgmt", "interface": "ether1", "vlan-id": "10"}]

    async def get_hotspot_servers(self) -> list[dict[str, Any]]:
        return self.servers

    async def add_hotspot_server(self, data: dict[str, Any], *, force: bool = False) -> None:
        self.writes.append(("add", data))

    async def update_hotspot_server(
        self, sid: str, data: dict[str, Any], *, force: bool = False
    ) -> None:
        self.writes.append((sid, data))

    async def delete_hotspot_server(self, sid: str, *, force: bool = False) -> None:
        self.writes.append(("delete", sid))


async def _apply(
    router: Router, operation: str, payload: Any = None, target: str | None = None
) -> None:
    svc = GatewayMikrotikHotspotService.__new__(GatewayMikrotikHotspotService)
    svc._resolve_controller_or_gateway = AsyncMock(  # type: ignore[method-assign]
        return_value=SimpleNamespace()
    )
    svc._get_client = AsyncMock(return_value=router)  # type: ignore[method-assign]
    svc._management_address = AsyncMock(return_value=MGMT)  # type: ignore[method-assign]
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature="mikrotik.hotspot.server",
        operation=operation,
        payload=payload,
        target_id=target,
    )
    await svc.build_applier(change)(change)


@pytest.mark.parametrize(
    ("operation", "payload", "target"),
    [
        ("create", {"name": "hs", "interface": "mgmt", "disabled": "false"}, None),
        ("create", {"name": "hs", "interface": "ether1", "disabled": "no"}, None),
        ("create", {"name": "hs", "interface": "mgmt", "disabled": False}, None),
        ("update", {"name": "lan", "interface": "mgmt"}, "*1"),
        ("update", {"disabled": "no"}, "*2"),
        # The row as RouterOS finds it, not only by the id as listed (E258).
        ("update", {"disabled": "no"}, "*a"),
        ("update", {"disabled": "no"}, "idle"),
        ("update", {"name": "off", "interface": "ether1", "disabled": "false"}, "*2"),
    ],
    ids=[
        "create-switched-on",
        "create-switched-on-on-the-port-under-it",
        "create-switched-on-bool",
        "move-a-running-one-there",
        "switch-on-one-sitting-there",
        "switch-on-by-the-id-in-lower-case",
        "switch-on-by-its-name",
        "edit-form-switching-it-on",
    ],
)
async def test_a_hotspot_on_freesdns_interface_is_refused(
    operation: str, payload: dict[str, Any], target: str | None
) -> None:
    router = Router()
    with pytest.raises(HTTPException) as refused:
        await _apply(router, operation, payload, target)
    assert refused.value.status_code == 409
    assert "would cut FreeSDN off" in refused.value.detail
    assert "running a hotspot server on it" in refused.value.detail
    assert router.writes == []


@pytest.mark.parametrize(
    ("operation", "payload", "target"),
    [
        ("create", {"name": "hs", "interface": "ether2"}, None),
        ("create", {"name": "hs", "interface": "ether2", "disabled": "false"}, None),
        ("create", {"name": "hs", "interface": "mgmt"}, None),
        ("create", {"name": "hs", "interface": "mgmt", "disabled": "true"}, None),
        ("create", {"name": "hs", "interface": "ether1", "disabled": "yes"}, None),
        ("create", {"name": "hs", "interface": "ether1", "disabled": True}, None),
        ("update", {"name": "lan", "interface": "ether2", "profile": "default"}, "*1"),
        ("update", {"name": "off", "interface": "ether1", "profile": "default"}, "*2"),
        ("update", {"name": "bypassed", "interface": "mgmt", "comment": "x"}, "*3"),
        ("update", {"disabled": "true"}, "*3"),
        ("delete", None, "*3"),
    ],
    ids=[
        "create-on-the-lan",
        "create-switched-on-on-the-lan",
        "create-starts-off",
        "create-switched-off",
        "create-switched-off-yes",
        "create-switched-off-bool",
        "edit-on-the-lan",
        "edit-one-switched-off",
        "edit-one-already-running-there",
        "switch-one-off",
        "delete",
    ],
)
async def test_other_hotspot_writes_go_through(
    operation: str, payload: dict[str, Any] | None, target: str | None
) -> None:
    router = Router()
    await _apply(router, operation, payload, target)
    assert len(router.writes) == 1


@pytest.mark.parametrize(
    "payload",
    [
        {"name": "hs", "interface": "ether2", "comment": "guests"},
        {"name": "hs", "interface": "ether2", "comment": ""},
    ],
    ids=["a-comment", "an-empty-comment"],
)
@pytest.mark.parametrize("operation", ["create", "update"])
def test_a_server_comment_is_refused_when_staged(operation: str, payload: dict[str, Any]) -> None:
    svc = GatewayMikrotikHotspotService.__new__(GatewayMikrotikHotspotService)
    with pytest.raises(HTTPException) as refused:
        svc.prepare_staged_change(
            feature="mikrotik.hotspot.server",
            operation=operation,
            payload=payload,
            target_id="*1" if operation == "update" else None,
        )
    assert refused.value.status_code == 400
    assert "no comment on a hotspot server" in refused.value.detail


def test_other_hotspot_comments_are_staged() -> None:
    svc = GatewayMikrotikHotspotService.__new__(GatewayMikrotikHotspotService)
    garden = {"dst-host": "example.invalid", "action": "allow", "comment": "guests"}
    staged = svc.prepare_staged_change(
        feature="mikrotik.hotspot.walled_garden", operation="create", payload=garden, target_id=None
    )
    assert staged == (garden, None)
    server = {"name": "hs", "interface": "ether2"}
    staged = svc.prepare_staged_change(
        feature="mikrotik.hotspot.server", operation="create", payload=server, target_id=None
    )
    assert staged == (server, None)
