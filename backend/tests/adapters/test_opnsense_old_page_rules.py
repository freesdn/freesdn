# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The rules of an OPNsense's old rules page beside the ones of its API.

Before 26.x the API's search lists only the rules made through it. E211: one such rule
(FreeSDN's first, say) hid every rule of the old page, on the page and in the imported
rules. E217: a config.xml that could not be downloaded or read was "no rules".
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.opnsense import adapter as adapter_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import OPNsenseAPIError

API_RULE = {"uuid": "663db1bc-6cce-415a-9a72-8d55c26e14de", "description": "through the API"}
OLD_PAGE = """<opnsense><filter>
<rule><type>block</type><interface>lan</interface><descr>old block</descr></rule>
<rule><type>pass</type><interface>lan</interface><descr>old pass</descr></rule>
</filter></opnsense>"""


def _adapter(rows: list[dict[str, Any]], config: Any) -> OPNsenseAdapter:
    adapter = OPNsenseAdapter(host="192.0.2.9", username="k", password="s")
    api = MagicMock()
    api.get_firewall_rules = AsyncMock(return_value={"rows": rows, "total": len(rows)})
    api.download_config_xml = AsyncMock(
        side_effect=config if isinstance(config, Exception) else None, return_value=config
    )
    adapter._api = api
    return adapter


def _names(data: dict[str, Any]) -> list[str]:
    return [rule["description"] for rule in data["rules"]]


async def test_a_rule_made_through_the_api_does_not_hide_the_old_pages() -> None:
    """E211."""
    result = await _adapter([API_RULE], OLD_PAGE).get_firewall_rules()
    assert result.success, result.error
    assert _names(result.data) == ["through the API", "old block", "old pass"]
    assert result.data["count"] == 3 and "legacy_skipped" not in result.data


async def test_a_sync_that_skips_the_download_says_so_with_api_rules_too() -> None:
    """E211: without the mark the sync took the API's rules for all there are."""
    adapter = _adapter([API_RULE], OLD_PAGE)
    result = await adapter.get_firewall_rules(legacy_fallback=False)
    assert _names(result.data) == ["through the API"]
    assert result.data["legacy_skipped"] is True
    adapter._api.download_config_xml.assert_not_awaited()


async def test_a_search_that_lists_the_old_pages_rules_downloads_nothing() -> None:
    """E211: 26.x lists them itself, marked; read from config.xml too they came twice."""
    marked = {"uuid": "02f4bab031b57d1e30553ce08e0ec131", "description": "a", "legacy": "1"}
    adapter = _adapter([API_RULE, marked], OLD_PAGE)
    result = await adapter.get_firewall_rules()
    assert _names(result.data) == ["through the API", "a"]
    adapter._api.download_config_xml.assert_not_awaited()


@pytest.mark.parametrize(
    "config",
    [OPNsenseAPIError("OPNsense API 403", status_code=403), "<opnsense><filter>", ""],
    ids=["refused", "cut-short", "empty"],
)
async def test_a_config_that_cannot_be_read_is_not_no_rules(config: Any) -> None:
    """E217: the page showed an unprotected firewall, and the sync deleted the imported
    rules."""
    result = await _adapter([], config).get_firewall_rules()
    assert not result.success


async def test_the_apis_rules_are_shown_when_the_old_pages_cannot_be_read() -> None:
    """E217: partial, and marked as such for the sync."""
    refused = OPNsenseAPIError("OPNsense API 403", status_code=403)
    result = await _adapter([API_RULE], refused).get_firewall_rules()
    assert result.success and _names(result.data) == ["through the API"]
    assert result.data["legacy_skipped"] is True


async def test_a_firewall_without_rules_still_reads_as_none() -> None:
    """E217: a config.xml that says so is not a failure."""
    result = await _adapter([], "<opnsense><filter/></opnsense>").get_firewall_rules()
    assert result.success and result.data["rules"] == []


#: What the client raises for a download that hit its read time-out.
TIMED_OUT = AdapterConnectionError("OPNsense get_raw error: ", adapter_id="opnsense")


@pytest.mark.parametrize("rows", [[], [API_RULE]], ids=["no-api-rule", "an-api-rule"])
async def test_a_download_that_did_not_end_is_told_from_a_refused_one(
    rows: list[dict[str, Any]],
) -> None:
    """E1061: the sync waits before it asks for config.xml again after a time-out, which
    is the whole download's work for the firewall, and not after a plain refusal."""
    timed_out = await _adapter(rows, TIMED_OUT).get_firewall_rules()
    assert timed_out.success is bool(rows)
    assert (timed_out.data or {}).get("config_xml_unread") is True

    refused = OPNsenseAPIError("OPNsense API 403", status_code=403)
    result = await _adapter(rows, refused).get_firewall_rules()
    assert "config_xml_unread" not in (result.data or {})


@pytest.mark.parametrize("rows", [[], [API_RULE]], ids=["no-api-rule", "an-api-rule"])
@pytest.mark.parametrize(
    ("failure", "asked"),
    [(httpx.ReadTimeout(""), True), (httpx.ConnectTimeout(""), False)],
    ids=["read-timeout", "no-connection"],
)
async def test_a_download_no_connection_was_made_for_is_told(
    rows: list[dict[str, Any]], failure: Exception, asked: bool
) -> None:
    """E1061: it was no work for the firewall, so the sync need not wait."""
    adapter = _adapter(rows, OLD_PAGE)

    async def download() -> str:
        raise AdapterConnectionError("OPNsense get_raw error: ") from failure

    adapter._api.download_config_xml = download
    data = (await adapter.get_firewall_rules()).data
    assert data["config_xml_unread"] is True
    assert ("config_xml_not_asked" in data) is not asked


async def test_a_download_that_never_ends_keeps_the_rules_already_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1061: a config.xml that comes too slowly ran into the sync's limit for the whole
    section, and the rules the API had listed before it were lost with it."""
    monkeypatch.setattr(adapter_module, "_CONFIG_DOWNLOAD_LIMIT", 0.05, raising=False)
    adapter = _adapter([API_RULE], OLD_PAGE)

    async def slowly() -> str:
        await asyncio.sleep(2)
        return OLD_PAGE

    adapter._api.download_config_xml = slowly
    result = await adapter.get_firewall_rules()
    assert result.success and _names(result.data) == ["through the API"]
    assert result.data["legacy_skipped"] is True and result.data["config_xml_unread"] is True
