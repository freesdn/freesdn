# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The imported rules of an OPNsense's old rules page between two downloads (E211, E217).

The sync downloads config.xml, where those rules are, every few hours only. A sync in
between read the API's rules alone and replaced the imported ones with them, so the old
page's rules were gone until the next download. The real adapter over a synthetic
client; real PostgreSQL.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import OPNsenseAPIError
from app.core.crypto import encrypt_dict
from app.models.core import Organization, Site
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.models import ImportedFirewallRule
from app.modules.gateway.services import sync_service
from app.modules.gateway.services.sync_service import SyncService

OLD_PAGE = """<opnsense><filter>
<rule><type>block</type><interface>lan</interface><descr>old block</descr></rule>
<rule><type>pass</type><interface>lan</interface><descr>old pass</descr></rule>
</filter></opnsense>"""


def _api_rule(description: str) -> dict[str, str]:
    return {"uuid": str(uuid4()), "description": description, "action": "pass"}


class _Box:
    """The device sections the sync reads: the real adapter's rules, nothing else."""

    def __init__(self) -> None:
        self.adapter = OPNsenseAdapter(host="192.0.2.9", username="k", password="s")
        self.api = AsyncMock()
        self.api.download_config_xml.return_value = OLD_PAGE
        self.adapter._api = self.api
        self.get_firewall_rules = self.adapter.get_firewall_rules

    def lists(self, *rules: dict[str, Any]) -> None:
        self.api.get_firewall_rules.return_value = {"rows": list(rules), "total": len(rules)}

    async def __aenter__(self) -> _Box:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False


@pytest_asyncio.fixture
async def f(db_session, monkeypatch: pytest.MonkeyPatch):
    org = Organization(name="Lab", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    gw = GatewayConnection(
        org_id=org.id,
        site_id=site.id,
        name="opnsense",
        vendor="opnsense",
        host="192.0.2.9",
        credentials=encrypt_dict({"api_key": "k"}),
        settings={},
    )
    db_session.add(gw)
    await db_session.flush()
    box = _Box()
    fetched: set[Any] = set()
    monkeypatch.setattr(sync_service, "build_adapter", lambda _gw: box)
    monkeypatch.setattr(sync_service, "_config_xml_due", lambda gid: gid not in fetched)
    monkeypatch.setattr(sync_service, "_mark_config_xml_fetched", fetched.add)

    async def sync() -> list[str]:
        await SyncService(db_session).sync_gateway(gw.id)
        found = await db_session.scalars(
            select(ImportedFirewallRule.name)
            .where(ImportedFirewallRule.device_id == gw.id)
            .order_by(ImportedFirewallRule.rule_index)
        )
        return list(found)

    return SimpleNamespace(box=box, fetched=fetched, sync=sync)


async def test_the_old_pages_rules_stay_between_two_downloads(f) -> None:
    f.box.lists(_api_rule("api 1"))
    assert await f.sync() == ["api 1", "old block", "old pass"]
    # Later syncs read the API's rules only; those change as they do on the box.
    f.box.lists(_api_rule("api 1"), _api_rule("api 2"))
    assert await f.sync() == ["api 1", "api 2", "old block", "old pass"]
    f.box.lists(_api_rule("api 2"))
    assert await f.sync() == ["api 2", "old block", "old pass"]
    assert f.box.api.download_config_xml.await_count == 1
    # The next download replaces them all.
    f.fetched.clear()
    f.box.api.download_config_xml.return_value = "<opnsense><filter/></opnsense>"
    assert await f.sync() == ["api 2"]


async def test_a_refused_download_keeps_the_rules_and_is_tried_again(f) -> None:
    """E217: a config.xml FreeSDN could not read deleted every imported rule."""
    f.box.lists()
    assert await f.sync() == ["old block", "old pass"]
    f.fetched.clear()
    refused = OPNsenseAPIError("OPNsense API 403", status_code=403)
    f.box.api.download_config_xml.side_effect = refused
    assert await f.sync() == ["old block", "old pass"]
    assert not f.fetched

    # With a rule from the API too: that one is read, and the others stay.
    f.box.lists(_api_rule("api 1"))
    assert await f.sync() == ["api 1", "old block", "old pass"]
    assert not f.fetched
