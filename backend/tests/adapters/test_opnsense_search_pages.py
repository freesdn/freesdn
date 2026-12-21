# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A tunnel's removal reads OPNsense's WireGuard and OpenVPN saved searches whole.

OPNsense answers a search a page at a time. The removal asked one page of 1000 rows
and refused a listing short of its total, which is right, but only after an earlier
step could already have deleted part of the tunnel (gate 10). The client now
reads every page; pages that do not join up are not joined, and the removal still
refuses the first page as incomplete.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from app.adapters.opnsense.adapter import OPNsenseAdapter, _listing_gap

SEARCHES = [
    ("get_wireguard_servers", "/api/wireguard/server/searchServer"),
    ("get_wireguard_peers", "/api/wireguard/client/searchClient"),
    ("get_openvpn_instances", "/api/openvpn/instances/search"),
]


def _rows(n: int) -> list[dict[str, Any]]:
    return [{"uuid": f"u-{i}", "name": f"n-{i}", "description": f"d-{i}"} for i in range(n)]


async def _client(listed: list[dict[str, Any]], **odd: Any) -> tuple[Any, list[dict]]:
    """A client whose searches page ``listed`` as OPNsense does. ``odd``: page -> what
    that page answers instead (another total, an empty page, a row of another page)."""
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s", verify_ssl=True)
    adapter._api.max_retries = 1
    asked: list[dict] = []

    async def response(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content or b"{}")
        asked.append(body)
        page, size = body["current"], body["rowCount"]
        answer = {
            "rows": listed[(page - 1) * size : page * size],
            "rowCount": size,
            "total": len(listed),
            "current": page,
        }
        answer.update(odd.get(f"page{page}", {}))
        return httpx.Response(200, json=answer)

    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(response)
    )
    return adapter, asked


@pytest.mark.parametrize(("method", "path"), SEARCHES, ids=[s[0] for s in SEARCHES])
@pytest.mark.parametrize("n", [1001, 2000, 2500])
async def test_a_listing_over_one_page_is_read_whole(method: str, path: str, n: int) -> None:
    adapter, asked = await _client(_rows(n))
    try:
        answer = await getattr(adapter._api, method)()
    finally:
        await adapter.disconnect()

    assert _listing_gap(answer, "search") is None
    assert [row["uuid"] for row in answer["rows"]] == [f"u-{i}" for i in range(n)]
    # The first page is asked as before (the lab recordings ask it so).
    assert asked[0] == {"current": 1, "rowCount": 1000}
    assert [a["current"] for a in asked] == list(range(1, -(-n // 1000) + 1))


@pytest.mark.parametrize("n", [0, 3, 1000])
async def test_a_listing_of_one_page_is_asked_once(n: int) -> None:
    adapter, asked = await _client(_rows(n))
    try:
        answer = await adapter._api.get_openvpn_instances()
    finally:
        await adapter.disconnect()

    assert _listing_gap(answer, "search") is None and len(answer["rows"]) == n
    assert asked == [{"current": 1, "rowCount": 1000}]


@pytest.mark.parametrize(
    "odd",
    [
        {"page2": {"total": 1002}},  # the listing changed between the pages
        {"page2": {"rows": []}},  # a page short of what the total said
        {"page2": {"current": 1}},  # another page than the one asked
        {"page2": {"rows": [{"uuid": "u-0"}]}},  # a row the first page had
    ],
    ids=["another total", "an empty page", "another page", "a row twice"],
)
async def test_pages_that_do_not_join_up_are_refused(odd: dict[str, Any]) -> None:
    adapter, _ = await _client(_rows(1001), **odd)
    try:
        answer = await adapter._api.get_wireguard_peers()
    finally:
        await adapter.disconnect()

    assert _listing_gap(answer, "search") == "the search answered 1000 of 1001 rows"
