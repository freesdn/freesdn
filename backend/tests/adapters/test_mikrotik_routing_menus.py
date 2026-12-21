# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik OSPF area ranges and BGP instances use the menus RouterOS has.

Before 27.01 the client read and wrote OSPF area ranges at ``/routing/ospf/area-range``,
which RouterOS does not have. It answers 400 "no such command prefix" (lab CHR 7.25.2),
which the read takes for a menu this router lacks: the area ranges always showed as none,
and every create or delete was refused. They sit at ``/routing/ospf/area/range``.

The same router refuses a BGP connection that names no BGP instance ("missing =instance="),
and FreeSDN could neither list nor make one: no BGP peer could be set up through it. BGP
instances are read and staged now (``mikrotik.routing.bgp_instance``).

Both recorded on the lab CHR in ``tests/adapters/test_mikrotik_routing_write_cassette.py``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from app.adapters.mikrotik.client import MikroTikClient
from app.services.adapter_mikrotik_routing import GatewayMikrotikRoutingService

NO_PREFIX = {"detail": "no such command prefix", "error": 400, "message": "Bad Request"}


def _client(body: Any, status: int = 200) -> tuple[MikroTikClient, AsyncMock]:
    c = MikroTikClient(host="192.0.2.1", username="u", password="p", port=80, use_ssl=False)

    def answer(method: str, url: str, *_args: Any, **_kwargs: Any) -> MagicMock:
        resp = MagicMock(status_code=status, text="x")
        # RouterOS acknowledges a removal and an update with an empty list.
        acknowledged = url.endswith("/remove") or url.endswith("/set")
        resp.json.return_value = [] if status < 300 and acknowledged else body
        return resp

    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(side_effect=answer)
    c._client = http
    return c, http.request


def _sent(request: AsyncMock) -> list[tuple[str, str]]:
    return [(call.args[0], call.args[1].rsplit("/rest", 1)[-1]) for call in request.await_args_list]


@pytest.mark.parametrize(
    ("read", "menu"),
    [
        ("get_ospf_area_ranges", "/routing/ospf/area/range"),
        ("get_bgp_instances", "/routing/bgp/instance"),
    ],
)
async def test_reads_use_the_menu_routeros_has(read: str, menu: str) -> None:
    row = {".id": "*1", "name": "x"}
    c, request = _client([row])
    assert await getattr(c, read)() == [row]
    assert _sent(request) == [("GET", menu)]


async def test_a_routeros_without_bgp_instances_has_none() -> None:
    c, _ = _client(NO_PREFIX, status=400)
    assert await c.get_bgp_instances() == []


@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
async def test_ranges_are_added_and_removed_in_the_area_menu() -> None:
    c, request = _client({"ret": "*1"})
    await c.add_ospf_area_range({"area": "backbone", "prefix": "198.51.100.0/24"}, force=True)
    await c.delete_ospf_area_range("*1", force=True)
    assert _sent(request) == [
        ("PUT", "/routing/ospf/area/range"),
        ("POST", "/routing/ospf/area/range/remove"),
    ]


@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
async def test_bgp_instances_are_staged_writes() -> None:
    c, request = _client({"ret": "*1"})
    svc = GatewayMikrotikRoutingService.__new__(GatewayMikrotikRoutingService)
    svc._resolve_controller_or_gateway = AsyncMock(  # type: ignore[method-assign]
        return_value=SimpleNamespace()
    )
    svc._get_client = AsyncMock(return_value=c)  # type: ignore[method-assign]
    for operation, payload, target in (
        ("create", {"name": "bgp1", "as": "64512"}, None),
        ("update", {"router-id": "192.0.2.3"}, "*1"),
        ("delete", None, "*1"),
    ):
        change = SimpleNamespace(
            controller_id=uuid4(),
            organization_id=uuid4(),
            feature="mikrotik.routing.bgp_instance",
            operation=operation,
            payload=payload,
            target_id=target,
        )
        await svc.build_applier(change)(change)
    assert _sent(request) == [
        ("PUT", "/routing/bgp/instance"),
        ("POST", "/routing/bgp/instance/set"),
        ("POST", "/routing/bgp/instance/remove"),
    ]
