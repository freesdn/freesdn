# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1313: the gateway's live routing table.

FreeSDN asked for ``insight/routing/table``, and 5.15, 6.2 and 6.3 answered "Invalid request
parameters.": the last part is the kind of device, ``gateway`` or ``switch`` (the controllers'
own code and page). The rows are those of the class ``OsgRoutingVO``; the lab's 6.3.0.111 has
no gateway and answered an empty list (2026-12-29), so no real row was seen."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok, _page
from tests.adapters.omada.test_snmp_syslog_on_6_3 import _install

ROUTING = f"/sites/{SITE}/insight/routing/"


def _row(number: int, to: str, hop: str, **more: Any) -> dict[str, Any]:
    row = {"id": number, "destinationIp": [to], "nextHop": hop, "interfaceName": "WAN", "metric": 0}
    return row | more


class _Omada(FakeLanController):
    def __init__(self) -> None:
        super().__init__()
        self.rows: list[dict[str, Any]] = []

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if not path.startswith(ROUTING):
            return super().route(path, params)
        if path.removeprefix(ROUTING) not in ("gateway", "switch"):
            return _err(-1001, "Invalid request parameters.")
        return _ok(_page(self.rows if path.endswith("gateway") else [], params))


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> _Omada:
    ctrl = _Omada()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


V4 = [_row(1, "0.0.0.0/0", "192.0.2.1"), _row(2, "198.51.100.0/24", "0.0.0.0")]
V6 = [_row(3, "2001:db8::/32", "2001:db8::1"), _row(4, "::/0", "2001:db8::1")]


async def test_the_routes_of_the_gateway_are_read(fake: _Omada) -> None:
    """E1313."""
    fake.rows = [*V4, *V6]
    client = (await _adapter())._client

    assert await client.get_routing_table(SITE) == V4
    assert await client.get_routing_table(SITE, family="ipv6") == V6


async def test_a_long_table_is_read_to_its_end(fake: _Omada) -> None:
    """E1313: the controller answers it in pages."""
    fake.rows = [_row(n, f"198.51.100.{n % 250}/32", "192.0.2.1") for n in range(230)]

    assert len(await (await _adapter())._client.get_routing_table(SITE)) == 230


async def test_a_site_without_a_gateway_has_no_routes(fake: _Omada) -> None:
    """E1313: as the lab answered."""
    assert await (await _adapter())._client.get_routing_table(SITE) == []
