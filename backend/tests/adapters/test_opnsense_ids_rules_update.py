# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense IDS rules with real ET Open rulesets: updates and rule switches say what
happened.

Lab OPNsense 26.7 with ET Open downloaded (2026-12-06):

* turning a rule on or off with IDS turned off (the default) failed: the change is
  saved, but OPNsense's reload is ``installRules.py && pkill -USR2 suricata`` and the
  signal fails with no Suricata ("Error (1)"), so FreeSDN reported a failure;
* "update IDS rules" said "started", but OPNsense waits for the download; its
  action ignores errors, so the answer proves nothing: the rulesets' own download
  dates are read back instead.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import NotAppliedError, OPNsenseClient

RELOAD_FAILED = NotAppliedError(
    "OPNsense changed the IDS rules but could not reload them: Error (1)"
)


def _adapter(state: str) -> tuple[OPNsenseAdapter, AsyncMock]:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    api.get_ids_status.return_value = {"status": state}
    api.toggle_ids_rule.return_value = {"result": "saved"}
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


# ─── switching a rule ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("state", "why"),
    [("disabled", "IDS is turned off"), ("stopped", "Suricata is not running")],
)
@pytest.mark.parametrize(("enabled", "done"), [(True, "turned on"), (False, "turned off")])
async def test_a_rule_switched_while_suricata_is_not_running_is_saved(
    state: str, why: str, enabled: bool, done: str
) -> None:
    adapter, api = _adapter(state)
    api.reload_ids_rules.side_effect = RELOAD_FAILED
    result = await adapter.toggle_ids_rule("2000536", enabled)
    assert result.success, result.error
    assert result.data == {"result": "saved", "reloaded": False, "status": state}
    assert result.message == (
        f"IDS rule 2000536 {done} in OPNsense's settings. {why}, so nothing was "
        "reloaded: the rule takes effect when IDS is next applied."
    )


async def test_a_failed_reload_of_a_running_suricata_is_a_failure() -> None:
    adapter, api = _adapter("running")
    api.reload_ids_rules.side_effect = RELOAD_FAILED
    result = await adapter.toggle_ids_rule("2000536", True)
    assert not result.success and "could not reload them: Error (1)" in str(result.error)


async def test_a_running_suricata_reloads() -> None:
    adapter, api = _adapter("running")
    api.reload_ids_rules.return_value = {"status": "OK\n\n"}
    result = await adapter.toggle_ids_rule("2000536", False)
    assert result.success and result.data["reloaded"] is True
    assert result.message == "IDS rule changed and rules reloaded"
    api.get_ids_status.assert_not_awaited()


# ─── updating the rules ──────────────────────────────────────────────────────


def _ruleset(name: str, enabled: str, downloaded: str | None) -> dict[str, Any]:
    return {
        "filename": name,
        "description": f"ET open/{name[:-6]}",
        "enabled": enabled,
        "modified_local": downloaded,
    }


async def test_an_update_reports_each_enabled_ruleset_with_its_date() -> None:
    adapter, api = _adapter("disabled")
    api.update_ids_rules_download.return_value = {"status": "OK\n\n"}
    api.list_ids_rulesets.return_value = [
        _ruleset("emerging-scan.rules", "1", "2026/12/06 7:28"),
        _ruleset("emerging-dns.rules", "0", None),
    ]
    result = await adapter.update_ids_rules()
    assert result.success, result.error
    assert result.message == "IDS rules updated: 1 ruleset downloaded and installed"
    assert result.data == {
        "status": "OK",
        "rulesets": [
            {
                "filename": "emerging-scan.rules",
                "description": "ET open/emerging-scan",
                "downloaded": "2026/12/06 7:28",
            }
        ],
    }


async def test_an_enabled_ruleset_without_a_file_is_not_updated() -> None:
    adapter, api = _adapter("disabled")
    api.update_ids_rules_download.return_value = {"status": "OK\n\n"}
    api.list_ids_rulesets.return_value = [
        _ruleset("emerging-scan.rules", "1", "2026/12/06 7:28"),
        _ruleset("emerging-dns.rules", "1", None),
    ]
    result = await adapter.update_ids_rules()
    assert not result.success
    assert "did not download emerging-dns.rules" in str(result.error)


async def test_no_enabled_ruleset_means_nothing_to_download() -> None:
    adapter, api = _adapter("disabled")
    api.update_ids_rules_download.return_value = {"status": "OK\n\n"}
    api.list_ids_rulesets.return_value = [_ruleset("emerging-dns.rules", "0", None)]
    result = await adapter.update_ids_rules()
    assert result.success and result.data["rulesets"] == []
    assert result.message == (
        "No IDS ruleset is enabled on OPNsense, so there was nothing to download"
    )


@pytest.mark.parametrize(("status", "ok"), [("OK\n\n", True), ("template error", False)])
async def test_the_client_reads_the_update_status(status: str, ok: bool) -> None:
    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    client.post = AsyncMock(return_value={"status": status})  # type: ignore[method-assign]
    if ok:
        assert await client.update_ids_rules_download(force=True) == {"status": status}
    else:
        with pytest.raises(NotAppliedError, match="could not update the IDS rules"):
            await client.update_ids_rules_download(force=True)


# ─── the rulesets the IDS tab lists ─────────────────────────────────────────


async def test_the_ids_tab_lists_the_rulesets_the_firewall_offers() -> None:
    # Lab 26.7 (2026-12-07): listRulesets offers 68; the read used to be
    # getRulesetproperties ({"properties": []}), so the tab listed none.
    adapter, api = _adapter("disabled")
    api.list_ids_rulesets.return_value = [
        _ruleset("emerging-dns.rules", "1", "2026/12/06 10:21"),
        {
            **_ruleset("abuse.ch.sslblacklist.rules", "0", None),
            "documentation_url": "https://sslbl.abuse.ch/",
        },
    ]
    result = await adapter.get_ids_rulesets()
    assert result.success, result.error
    assert result.data == {
        "rulesets": [
            {
                "name": "emerging-dns.rules",
                "description": "ET open/emerging-dns",
                "enabled": True,
                "downloaded": "2026/12/06 10:21",
                "documentation_url": "",
            },
            {
                "name": "abuse.ch.sslblacklist.rules",
                "description": "ET open/abuse.ch.sslblacklist",
                "enabled": False,
                "downloaded": "",
                "documentation_url": "https://sslbl.abuse.ch/",
            },
        ],
        "count": 2,
    }
    from app.modules.firewall.gateway_tables import table_rows

    assert [r["name"] for r in table_rows(result.data, "rulesets")] == [
        "emerging-dns.rules",
        "abuse.ch.sslblacklist.rules",
    ]


async def test_a_failed_rulesets_read_says_so() -> None:
    adapter, api = _adapter("disabled")
    api.list_ids_rulesets.side_effect = RuntimeError("boom")
    result = await adapter.get_ids_rulesets()
    assert not result.success
