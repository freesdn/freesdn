# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A dedicated OPNsense user with exactly the privileges it needs.

OPNsense compares an address with the patterns of a privilege letter by letter: ``get_arp*``
does not cover ``getArp``, so six reads worked with "All pages" only. Tried on the lab
OPNsense 26.7 with a user of 52 privileges: the old names answered 403, these 200 (E1634).
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.adapters.opnsense.client import OPNsenseAPIError, OPNsenseClient

#: What ACL.xml of OPNsense 26.7 lists, and the name FreeSDN used.
READS = [
    ("get_interface_statistics", "interface/get_interface_statistics", "getInterfaceStatistics"),
    ("get_arp_table", "interface/get_arp", "getArp"),
    ("get_ndp_table", "interface/get_ndp", "getNdp"),
    ("get_routing_table", "interface/get_routes", "getRoutes"),
    ("get_disk_usage", "system/system_disk", "systemDisk"),
    ("get_temperature", "system/system_temperature", "systemTemperature"),
]
FORBIDDEN = {"status": 403, "message": "Forbidden"}


async def ask(name: str, answers: dict[str, httpx.Response]) -> tuple[Any, list[str]]:
    """Call the client's read ``name``; every address without an answer is a 403."""
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        return answers.get(request.url.path, httpx.Response(403, json=FORBIDDEN))

    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    client._client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), base_url="https://192.0.2.1"
    )
    try:
        return await getattr(client, name)(), asked
    except OPNsenseAPIError as exc:
        return exc, asked
    finally:
        await client._client.aclose()


@pytest.mark.parametrize(("name", "listed", "former"), READS)
async def test_a_read_uses_the_name_the_privileges_list(
    name: str, listed: str, former: str
) -> None:
    path = f"/api/diagnostics/{listed}"
    answer, asked = await ask(name, {path: httpx.Response(200, json={"rows": []})})
    assert answer == {"rows": []}
    assert asked == [path]


@pytest.mark.parametrize(("name", "listed", "former"), READS)
@pytest.mark.parametrize("status", [403, 404])
async def test_a_version_that_lists_the_former_name_still_answers(
    name: str, listed: str, former: str, status: int
) -> None:
    path = f"/api/diagnostics/{listed}"
    old = f"/api/diagnostics/{listed.split('/')[0]}/{former}"
    answer, asked = await ask(
        name,
        {
            path: httpx.Response(status, json={"status": status}),
            old: httpx.Response(200, json={"rows": [1]}),
        },
    )
    assert answer == {"rows": [1]}
    assert asked == [path, old]


async def test_a_failure_of_the_box_is_not_asked_for_twice() -> None:
    path = "/api/diagnostics/interface/get_arp"
    answer, asked = await ask("get_arp_table", {path: httpx.Response(400, json={"message": "x"})})
    assert isinstance(answer, OPNsenseAPIError) and answer.status_code == 400
    assert asked == [path]


async def test_a_missing_privilege_is_named_with_where_to_give_it() -> None:
    """The page showed "Forbidden" and nothing else (E1635)."""
    answer, _ = await ask("get_interfaces", {})
    assert isinstance(answer, OPNsenseAPIError) and answer.status_code == 403
    assert "has no privilege for /api/interfaces/overview." in str(answer)
    assert "System > Access > Users" in str(answer)


async def test_the_old_ipsec_tunnel_table_needs_all_pages() -> None:
    answer, _ = await ask("get_ipsec_tunnels", {})
    assert 'only the privilege "All pages" covers its old IPsec tunnel table' in str(answer)
