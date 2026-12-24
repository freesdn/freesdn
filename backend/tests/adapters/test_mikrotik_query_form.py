# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a RouterOS read filters by reaches the router as it is.

RouterOS does not take a ``+`` in a query for a space (lab CHR 7.25.2, 2026-12-22): the
entries of an address list named ``lab one`` came back as none, and the check that asks
before a write could cut FreeSDN off (E529) took the list for an empty one. The router
here reads a query as RouterOS does.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from urllib.parse import unquote

import httpx
import pytest

import app.adapters.mikrotik.client as mikrotik_client
from app.adapters.apply_context import counting_device_writes
from app.adapters.mikrotik.client import MikroTikClient

NAMES = ["lab one", "lab-two", "lab+one", "50% & more=1", "office/lan?", "a#b"]


class Router:
    def __init__(self) -> None:
        self.asked: list[str] = []

    def answer(self, request: httpx.Request) -> httpx.Response:
        raw = request.url.raw_path.decode()
        self.asked.append(raw)
        if request.method == "POST":
            # RouterOS 7.25.3, lab CHR, 2026-12-22.
            assert raw == "/rest/ip/firewall/address-list/print"
            body = json.loads(request.content)
            assert body.pop("count-only") == ""
            [wanted] = body.pop(".query")
            assert body == {}
            return httpx.Response(
                200, json={"ret": str([f"list={n}" for n in NAMES].count(wanted))}
            )
        path, _, query = raw.partition("?")
        key = "chain" if path.endswith("/filter") else "list"
        rows = [{".id": f"*{n}", key: name} for n, name in enumerate(NAMES, 1)]
        for part in filter(None, query.split("&")):
            name, _, value = part.partition("=")
            rows = [row for row in rows if row.get(unquote(name)) == unquote(value)]
        return httpx.Response(200, json=rows)


@pytest.fixture
def router() -> Router:
    return Router()


@pytest.fixture
async def client(router: Router) -> AsyncIterator[MikroTikClient]:
    made = MikroTikClient(host="192.0.2.1", username="u", password="p")
    made._client = httpx.AsyncClient(
        base_url=made.base_url, transport=httpx.MockTransport(router.answer)
    )
    yield made
    await made.close()


@pytest.mark.parametrize("name", NAMES)
async def test_a_list_is_found_by_its_name(client: MikroTikClient, name: str) -> None:
    rows = await client.get_firewall_address_lists(list_name=name)
    assert [row["list"] for row in rows] == [name]


async def test_the_rules_of_a_chain_are_found_by_its_name(client: MikroTikClient) -> None:
    rows = await client.get_firewall_filter_rules(chain="lab one")
    assert [row["chain"] for row in rows] == ["lab one"]


async def test_counting_rows_is_a_read(
    client: MikroTikClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E784: a count is a POST. It is neither refused in read-only mode nor counted among a
    change's writes, and only of the menus it is meant for."""
    monkeypatch.setattr(mikrotik_client, "_is_adapter_read_only", lambda: True)
    with counting_device_writes() as ledger:
        assert await client.count_rows("/ip/firewall/address-list", "list=lab one") == 1
        assert await client.count_rows("/ip/firewall/address-list", "list=nothing") == 0
    assert not ledger.took_any()
    with pytest.raises(ValueError):
        await client.count_rows("/system/reboot")


async def test_the_form_on_the_wire(client: MikroTikClient, router: Router) -> None:
    """A space as ``%20`` and a plus as ``%2B``; without a filter there is no query."""
    await client.get_firewall_address_lists(list_name="lab one")
    await client.get_firewall_address_lists(list_name="lab+one")
    await client.get_firewall_address_lists()
    assert router.asked == [
        "/rest/ip/firewall/address-list?list=lab%20one",
        "/rest/ip/firewall/address-list?list=lab%2Bone",
        "/rest/ip/firewall/address-list",
    ]
