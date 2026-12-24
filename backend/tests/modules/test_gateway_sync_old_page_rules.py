# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The imported rules of an OPNsense's old rules page between two downloads (E211, E217),
and what a download that times out leaves of the sync (E1061).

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

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import select

from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterConnectionError
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import OPNsenseAPIError
from app.core.config import settings
from app.core.crypto import encrypt_dict
from app.models.core import Organization, Site
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.models import ImportedFirewallRule, ImportedNATRule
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
    monkeypatch.setattr(
        sync_service, "_mark_config_xml_fetched", lambda gid, *_wait: fetched.add(gid)
    )

    async def sync() -> list[str]:
        await SyncService(db_session).sync_gateway(gw.id)
        found = await db_session.scalars(
            select(ImportedFirewallRule.name)
            .where(ImportedFirewallRule.device_id == gw.id)
            .order_by(ImportedFirewallRule.rule_index)
        )
        return list(found)

    return SimpleNamespace(box=box, fetched=fetched, sync=sync, gw=gw, db=db_session)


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


@pytest.mark.parametrize("api_rules", [(), ("api 1",)], ids=["no-api-rule", "an-api-rule"])
async def test_a_download_that_times_out_fails_the_rules_only_and_is_not_repeated(
    f, api_rules: tuple[str, ...]
) -> None:
    """E1061: up to 25.x a firewall whose rules are all on the old page lists none, and a
    config.xml that timed out ended the whole sync at this first section, as a device that
    does not answer. The download, minutes of work for the box, came again every sync."""
    f.box.lists(*map(_api_rule, api_rules))
    f.box.api.download_config_xml.side_effect = AdapterConnectionError(
        "OPNsense get_raw error: ", adapter_id="opnsense"
    )
    f.box.get_nat_rules = AsyncMock(
        return_value=AdapterResult.ok(data={"rows": [{"uuid": "n1", "description": "out"}]})
    )

    assert await f.sync() == list(api_rules)
    await f.db.refresh(f.gw)
    assert (f.gw.sync_status, f.gw.last_sync_error, f.gw.is_online) == ("success", None, True)
    nat = await f.db.scalars(
        select(ImportedNATRule.name).where(ImportedNATRule.device_id == f.gw.id)
    )
    assert list(nat) == ["out"]

    assert await f.sync() == list(api_rules)
    assert f.box.api.download_config_xml.await_count == 1
    # After the wait it is asked for again, and what it says is stored.
    f.fetched.clear()
    f.box.api.download_config_xml.side_effect = None
    assert await f.sync() == [*api_rules, "old block", "old pass"]


@pytest.mark.parametrize(
    ("failure", "waits"),
    [
        (httpx.ReadTimeout(""), 1800),
        (httpx.ConnectTimeout(""), None),
        (httpx.ConnectError(""), None),
        (None, int(settings.GATEWAY_CONFIG_XML_REFRESH_SECONDS)),
    ],
    ids=["read-timeout", "connect-timeout", "no-connection", "downloaded"],
)
async def test_a_failed_download_is_asked_for_again_sooner(
    monkeypatch: pytest.MonkeyPatch, failure: Exception | None, waits: int | None
) -> None:
    """E1061: after a config.xml that did not come, the old page's rules were not read for
    the same 6 hours as after one that did, while every sync said success."""
    kept: dict[str, int] = {}
    valkey = SimpleNamespace(
        exists=lambda key: key in kept, set=lambda key, _value, ex: kept.update({key: ex})
    )
    monkeypatch.setattr("app.core.celery_app._get_solo_redis", lambda: valkey)
    box, asked = _Box(), []
    box.lists()

    async def download() -> str:
        asked.append(1)
        if failure is not None:
            raise AdapterConnectionError("OPNsense get_raw error: ") from failure
        return OLD_PAGE

    box.api.download_config_xml = download
    gateway_id = uuid4()
    for _sync in range(2):
        reads = await SyncService(AsyncMock())._read_device(box, gateway_id)
        assert reads.device_failure is None

    assert list(kept.values()) == ([] if waits is None else [waits])
    assert len(asked) == (2 if waits is None else 1)


async def test_a_firewall_that_does_not_answer_the_search_still_ends_the_sync(f) -> None:
    """E1061: only the download's failure stays with the rules. A box that does not answer
    the search is not sent the other sections."""
    f.box.api.get_firewall_rules.side_effect = AdapterConnectionError("", adapter_id="opnsense")
    f.box.get_nat_rules = AsyncMock()
    assert await f.sync() == []
    await f.db.refresh(f.gw)
    assert f.gw.sync_status == "failed"
    f.box.get_nat_rules.assert_not_awaited()
    assert not f.fetched
