# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Firewall rules, IDS rules and IDS alerts past the first page of OPNsense's search (E541).

FreeSDN asked for one page (1,000 rules, 500 alerts), dropped the reply's own total and gave
the number it had read as the total: a rule past the first thousand was missing from the
page and could not be switched, and nothing said so. Synthetic HTTP transport; no device.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest

from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.modules.firewall import gateway_api
from app.modules.firewall.gateway_service import GatewayService

RULES = "/api/firewall/filter/searchRule"
IDS_RULES = "/api/ids/settings/searchInstalledRules"
ALERTS = "/api/ids/service/queryAlerts"


def _rule(number: int) -> dict[str, Any]:
    uuid = f"00000000-0000-4000-8000-{number:012d}"
    # Marked as 26.x lists the old page's rules: nothing else is then read for them.
    return {"uuid": uuid, "description": f"rule {number}", "legacy": "1", "action": "pass"}


def _ids_rule(number: int) -> dict[str, Any]:
    return {"sid": 2000000 + number, "msg": f"signature {number}", "enabled": "1"}


def _alert(number: int) -> dict[str, Any]:
    return {"alert": f"alert {number}", "src_ip": "198.51.100.7", "timestamp": ""}


class _Box:
    """An OPNsense whose searches answer page by page. ``moves``: a rule deleted on the
    box between two pages moves every later one up."""

    def __init__(self, rows: list[dict[str, Any]], *, moves: bool = False) -> None:
        self.rows, self.moves = list(rows), moves
        self.asked: list[tuple[str, int, int]] = []
        self.searched: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert request.url.path in (RULES, IDS_RULES, ALERTS), request.url.path
        body = json.loads(request.content)
        page, size = int(body["current"]), int(body["rowCount"])
        self.asked.append((request.url.path, page, size))
        self.searched.append(body.get("searchPhrase", ""))
        held = [row for row in self.rows if self.searched[-1] in json.dumps(row)]
        found = held[(page - 1) * size : page * size]
        answer = {"rows": found, "rowCount": size, "total": len(held), "current": page}
        if self.moves:
            self.rows.insert(0, _rule(999999))
        return httpx.Response(200, json=answer)


def _page(box: _Box, monkeypatch: pytest.MonkeyPatch) -> GatewayService:
    """The gateway pages' reads of ``box``."""
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
    adapter._api._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(box)
    )
    service = GatewayService(db=None)  # type: ignore[arg-type]

    async def adapter_for(*_a: Any) -> Any:
        @asynccontextmanager
        async def connected() -> AsyncIterator[Any]:
            yield SimpleNamespace(id=uuid4(), vendor="opnsense"), adapter

        return connected()

    monkeypatch.setattr(service, "_adapter_for", adapter_for)
    return service


@pytest.mark.parametrize(
    ("read", "row", "field"),
    [
        ("get_live_firewall_rules", _rule, "total"),
        ("get_live_ids_rules", _ids_rule, "count"),
    ],
    ids=["firewall-rules", "ids-rules"],
)
async def test_rules_past_the_first_thousand_are_listed(
    read: str, row: Any, field: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = _Box([row(n) for n in range(2300)])
    shown = await getattr(_page(box, monkeypatch), read)(uuid4(), uuid4())
    assert (len(shown["rules"]), shown[field], shown.get("truncated")) == (2300, 2300, False)
    assert [(page, size) for _path, page, size in box.asked] == [(1, 1000), (2, 1000), (3, 1000)]


@pytest.mark.parametrize(
    ("read", "row", "field"),
    [
        ("get_live_firewall_rules", _rule, "total"),
        ("get_live_ids_rules", _ids_rule, "count"),
    ],
    ids=["firewall-rules", "ids-rules"],
)
async def test_more_rules_than_are_read_are_said(
    read: str, row: Any, field: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The read stops after ten pages (an IDS rule set has tens of thousands)."""
    box = _Box([row(n) for n in range(12500)])
    shown = await getattr(_page(box, monkeypatch), read)(uuid4(), uuid4())
    assert (len(shown["rules"]), shown[field], shown.get("truncated")) == (10000, 12500, True)
    assert len(box.asked) == 10


async def test_one_page_of_the_ids_rules_is_one_request(monkeypatch: pytest.MonkeyPatch) -> None:
    """E541: an IDS rule set has tens of thousands of rules, more than are read at once: a
    page of them, and those that match a search, can be asked for."""
    box = _Box([_ids_rule(n) for n in range(12500)])
    service, user = _page(box, monkeypatch), SimpleNamespace(organization_id=uuid4())

    last = await gateway_api.get_ids_rules(uuid4(), user, service, page=125, page_size=100)

    assert [rule["sid"] for rule in last["rules"]] == list(range(2012400, 2012500))
    assert (last["count"], last["truncated"], box.asked) == (12500, True, [(IDS_RULES, 125, 100)])
    found = await gateway_api.get_ids_rules(uuid4(), user, service, search="signature 1234")
    assert [rule["sid"] for rule in found["rules"]] == [2001234, *range(2012340, 2012350)]
    assert (found["count"], found["truncated"]) == (11, False)
    assert box.searched[-1] == "signature 1234" and len(box.asked) == 2


async def test_more_alerts_than_are_read_are_said(monkeypatch: pytest.MonkeyPatch) -> None:
    box = _Box([_alert(n) for n in range(1200)])
    page = _page(box, monkeypatch)
    shown = await page.get_live_ids_alerts(uuid4(), uuid4())
    assert (len(shown["alerts"]), shown["count"], shown.get("truncated")) == (500, 1200, True)
    shown = await page.get_live_ids_alerts(uuid4(), uuid4(), limit=2000)
    assert (len(shown["alerts"]), shown["count"], shown.get("truncated")) == (1200, 1200, False)
    assert [size for _path, _page_no, size in box.asked] == [500, 2000]


async def test_a_short_list_is_one_request(monkeypatch: pytest.MonkeyPatch) -> None:
    box = _Box([_rule(n) for n in range(3)])
    shown = await _page(box, monkeypatch).get_live_firewall_rules(uuid4(), uuid4())
    assert (shown["total"], shown.get("truncated"), len(box.asked)) == (3, False, 1)


async def test_a_rule_that_moved_to_the_next_page_is_listed_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rule added on the box between two pages moves the last one of the first page to
    the second."""
    box = _Box([_rule(n) for n in range(1500)], moves=True)
    shown = await _page(box, monkeypatch).get_live_firewall_rules(uuid4(), uuid4())
    names = [rule["description"] for rule in shown["rules"]]
    assert len(names) == len(set(names)) == 1500
