# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The fresh network read behind an Omada VLAN update or delete is whole or refused.

``get_networks_fresh`` is what an update or a delete by tag reads. A page without its
rows or its row count parsed as an empty list (``OmadaPaginatedData`` defaults), so a
malformed answer read as "no networks": a delete by tag found nothing to delete and a
create saw no clash (tracked Medium 12). Each page is now checked as the shared read
checks a list read whole.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.omada.client import OmadaApiClient
from app.adapters.omada.exceptions import OmadaApiError

ROWS = [{"id": f"net-{n}", "name": f"VLAN {n}", "vlan": n} for n in range(1, 151)]


def _client(pages: dict[int, Any]) -> OmadaApiClient:
    client = OmadaApiClient.__new__(OmadaApiClient)
    client.config = SimpleNamespace(is_cloud=False)  # type: ignore[assignment]

    async def _request(_method: str, _path: str, *, params: dict[str, Any], **_kw: Any) -> Any:
        page = next(v for k, v in params.items() if "age" in k and "ize" not in k)
        return pages[page]

    client._request = _request  # type: ignore[method-assign]
    return client


def _page(n: int, rows: list[dict[str, Any]], total: int = len(ROWS)) -> dict[str, Any]:
    return {"totalRows": total, "currentPage": n, "currentSize": 100, "data": rows}


async def test_a_list_on_two_pages_is_read_whole() -> None:
    client = _client({1: _page(1, ROWS[:100]), 2: _page(2, ROWS[100:])})

    assert await client.get_networks_fresh("site-1") == ROWS


@pytest.mark.parametrize(
    "answer",
    [
        {},
        {"totalRows": 2},
        {"data": None, "totalRows": 2},
        {"data": [], "currentPage": 1},
        {"data": "rows", "totalRows": 2},
        None,
    ],
    ids=["empty", "no-rows", "null-rows", "no-count", "text-rows", "nothing"],
)
async def test_a_malformed_page_is_refused_not_read_as_no_networks(answer) -> None:
    client = _client({1: answer})

    with pytest.raises(OmadaApiError):
        await client.get_networks_fresh("site-1")


async def test_a_count_that_changes_between_pages_is_refused() -> None:
    client = _client({1: _page(1, ROWS[:100]), 2: _page(2, ROWS[100:], total=151)})

    with pytest.raises(OmadaApiError, match="changed its row count"):
        await client.get_networks_fresh("site-1")


async def test_a_row_given_twice_is_refused() -> None:
    client = _client({1: _page(1, ROWS[:100]), 2: _page(2, ROWS[99:149])})

    with pytest.raises(OmadaApiError, match="twice"):
        await client.get_networks_fresh("site-1")


async def test_an_empty_site_is_an_empty_list() -> None:
    client = _client({1: _page(1, [], total=0)})

    assert await client.get_networks_fresh("site-1") == []


@pytest.mark.parametrize("answered", ["2", 2.0, " 2", "two", True, [1]])
async def test_a_page_answered_under_another_number_in_any_form_is_refused(answered) -> None:
    """12-17 evening logic review (Medium): a page number written as text or as a float
    was not compared, so the second page answered as the first read as the first."""
    first = _page(1, ROWS[:100])
    first["currentPage"] = answered
    client = _client({1: first, 2: _page(2, ROWS[100:])})

    with pytest.raises(OmadaApiError, match="when asked for page 1"):
        await client.get_networks_fresh("site-1")


@pytest.mark.parametrize("answered", ["1", 1.0, None])
async def test_the_page_asked_for_in_any_form_is_read(answered) -> None:
    first = _page(1, ROWS[:100])
    first["currentPage"] = answered
    client = _client({1: first, 2: _page(2, ROWS[100:])})

    assert await client.get_networks_fresh("site-1") == ROWS
