# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A page of one vendor asked for the controller of another (E1363).

Most Proxmox pages signed in to a pfSense with the Proxmox method: a firewall that locks out
who fails to sign in may lock FreeSDN out for that. And a change for another vendor was
stored, to fail when it was applied.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from sqlalchemy import func, select

from app.adapters.proxmox.adapter import ProxmoxAdapter
from app.main import app
from app.models.staging import AdapterPendingChange
from tests.account_helpers import signed_in
from tests.api.test_controller_host_address import _stored
from tests.api.test_controller_host_address import page as page

ONE_ID = re.compile(r"/api/v1/gateway-proxmox-[a-z]+/\{controller_id\}/[a-z-]+")
READS = sorted(
    path
    for path, asked in app.openapi()["paths"].items()
    if ONE_ID.fullmatch(path) and "get" in asked and not path.endswith("/changes")
)


@pytest.fixture
def signed_in_to(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    tried: list[str] = []

    async def connect(self: Any) -> bool:
        tried.append(self.host)
        return False

    monkeypatch.setattr(ProxmoxAdapter, "connect", connect)
    return tried


async def test_no_proxmox_page_signs_in_to_a_firewall(page: Any, signed_in_to: list[str]) -> None:
    row = await _stored(page, "pfsense", "10.77.0.5", 443)
    assert len(READS) > 12
    async with signed_in(page.admin) as client:
        for path in READS:
            answer = await client.get(path.format(controller_id=row.id))
            if answer.status_code == 422:  # a page that needs a query, refused before all else
                continue
            assert answer.status_code == 400, (path, answer.text)
            assert "requires a 'proxmox' controller; got 'pfsense'" in answer.text, path
    assert signed_in_to == []


@pytest.mark.parametrize(
    ("kind", "route", "payload"),
    [
        ("pfsense", "gateway-proxmox-ha/{}/changes/proxmox.ha.resource", {"sid": "vm:101"}),
        ("proxmox", "gateway-pfsense-dns/{}/changes/pfsense.dns.override", {"host": "a"}),
    ],
)
async def test_no_change_is_stored_for_another_kind(
    page: Any, kind: str, route: str, payload: dict[str, Any]
) -> None:
    row = await _stored(page, kind, "10.77.0.5", 443)
    async with signed_in(page.admin) as client:
        answer = await client.post(
            f"/api/v1/{route.format(row.id)}?operation=create", json={"payload": payload}
        )
    assert answer.status_code == 400, answer.text
    stored = select(func.count()).select_from(AdapterPendingChange)
    assert await page.db.scalar(stored.where(AdapterPendingChange.controller_id == row.id)) == 0
