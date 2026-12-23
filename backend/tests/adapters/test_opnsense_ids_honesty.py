# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense's IDS writes say what the firewall did, not what was asked.

Found on the lab's OPNsense 26.7 (2026-12-06), each answered as a success:

* start, stop and restart answer "OK" whatever happened: with IDS turned off in
  its settings a start leaves Suricata stopped and FreeSDN said "IDS started";
* ``toggleRule`` with a SID no installed rule has changes nothing and answers an
  empty list: FreeSDN said "IDS rule changed";
* ``dropAlertLog`` needs the log's file name; FreeSDN sent none, OPNsense answered
  ``{"status": "failed"}`` and FreeSDN said "IDS alert log cleared";
* ``reconfigure`` (apply) and ``reloadRules`` answer their result in ``status``
  ("error installing ids rules (...)"), which nobody read.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock

import pytest

import app.adapters.opnsense.adapter as adapter_mod
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import (
    NotAppliedError,
    OPNsenseAPIError,
    OPNsenseClient,
    OPNsenseNotFoundError,
)


@pytest.fixture(autouse=True)
def _no_settle_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(adapter_mod, "_IDS_SETTLE_S", 0)
    monkeypatch.setattr(adapter_mod, "_IDS_RULE_SEVERITY", {}, raising=False)


def _client(gets: dict[str, Any], posts: dict[str, Any]) -> tuple[OPNsenseClient, list]:
    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    sent: list[tuple[str, Any]] = []

    async def _get(path: str, *_a: Any, **_k: Any) -> Any:
        return gets[path]

    async def _post(path: str, body: Any = None, *_a: Any, **_k: Any) -> Any:
        sent.append((path, body))
        return posts[path]

    client.get = _get  # type: ignore[method-assign]
    client.post = _post  # type: ignore[method-assign]
    return client, sent


def _adapter(*states: str) -> tuple[OPNsenseAdapter, AsyncMock]:
    """An adapter whose IDS status reads answer ``states`` in turn (the last repeats)."""
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    replies = list(states)

    async def _status() -> dict[str, Any]:
        return {"status": replies.pop(0) if len(replies) > 1 else replies[0]}

    api.get_ids_status.side_effect = _status
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


# ─── alerts ──────────────────────────────────────────────────────────────────


# The class of each rule in these tests, as ``getRuleInfo`` gives it on the lab's 26.7.
RULE_CLASS = {
    2006446: "web-application-attack",
    2000536: "attempted-recon",
    2100366: "misc-activity",
    2210000: "tcp-connection",
    9000001: "##none##",
}


def _alerts(*sids: Any) -> dict[str, Any]:
    """Alerts as OPNsense 26.7 lists them: its script writes the signature's text over
    Suricata's ``alert`` object, so the severity in it is gone."""
    return {
        "rows": [
            {
                "timestamp": "2026-12-22T01:00:00.000000+0100",
                "event_type": "alert",
                "in_iface": "vtnet1",
                "src_ip": "198.51.100.77",
                "src_port": 40000,
                "dest_ip": "192.0.2.20",
                "dest_port": 443,
                "proto": "TCP",
                "alert": f"rule {sid}",
                "alert_sid": sid,
                "alert_action": "blocked",
                "filepos": 1200,
                "fileid": "none",
            }
            for sid in sids
        ]
    }


def _rules(api: AsyncMock) -> list[str]:
    """Installed rules on ``api``; the signature ids it is asked for."""
    asked: list[str] = []

    async def _rule(sid: str) -> dict[str, Any]:
        asked.append(sid)
        known = RULE_CLASS.get(int(sid))
        return {} if known is None else {"sid": int(sid), "classtype": known}

    api.get_ids_rule.side_effect = _rule
    return asked


def _said(result: Any) -> list[str]:
    assert result.success, result.error
    return [str(alert["severity"]) for alert in result.data["alerts"]]


async def test_an_alerts_severity_is_its_rules() -> None:
    """E216: no alert row names a severity, so every OPNsense alert was "medium". Its rule's
    class says it (Suricata's own priority); a rule without a known class, or one no longer
    installed, says nothing and stays "medium". Each rule is asked for once."""
    adapter, api = _adapter("running")
    asked = _rules(api)
    api.get_ids_alerts.return_value = _alerts(
        2006446, 2000536, 2006446, 2100366, 2210000, 9000001, 4242
    )
    expected = ["critical", "high", "critical", "medium", "low", "medium", "medium"]
    result = await adapter.get_ids_alerts()
    assert _said(result) == expected
    assert {alert["action"] for alert in result.data["alerts"]} == {"blocked"}
    assert asked == ["2006446", "2000536", "2100366", "2210000", "9000001", "4242"]
    # Another adapter for the same firewall asks for none again; another firewall's does.
    again, again_api = _adapter("running")
    again_asked = _rules(again_api)
    again._api.port = api.port
    again_api.get_ids_alerts.return_value = _alerts(2006446, 4242)
    assert _said(await again.get_ids_alerts()) == ["critical", "medium"]
    assert again_asked == []
    again.host = "192.0.2.2"
    await again.get_ids_alerts()
    assert again_asked == ["2006446", "4242"]


async def test_an_alert_read_looks_up_a_few_rules_at_a_time() -> None:
    """E216: a log full of different signatures is worked through read by read."""
    adapter, api = _adapter("running")
    asked = _rules(api)
    sids = [*range(1, adapter_mod._IDS_LOOKUPS + 3), 2006446]
    api.get_ids_alerts.return_value = _alerts(*sids)
    assert _said(await adapter.get_ids_alerts())[-1] == "medium"
    assert len(asked) == adapter_mod._IDS_LOOKUPS
    assert _said(await adapter.get_ids_alerts())[-1] == "critical"
    assert asked == [str(sid) for sid in sids]


@pytest.mark.parametrize("fails", ["refused", "hangs"])
async def test_a_rule_that_cannot_be_looked_up_does_not_fail_the_alerts(
    fails: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E216: the alerts are shown, the lookups end for this read, and the next one tries
    again; what was learnt stays."""
    monkeypatch.setattr(adapter_mod, "_IDS_LOOKUP_S", 0.05)
    adapter, api = _adapter("running")
    asked = _rules(api)
    answers = api.get_ids_rule.side_effect

    async def _second_fails(sid: str) -> dict[str, Any]:
        if sid == "2000536":
            asked.append(sid)
            if fails == "hangs":
                await asyncio.sleep(5)
            raise OPNsenseAPIError("OPNsense API 403", status_code=403)
        return await answers(sid)

    api.get_ids_rule.side_effect = _second_fails
    api.get_ids_alerts.return_value = _alerts(2006446, 2000536, 2210000)
    assert _said(await adapter.get_ids_alerts()) == ["critical", "medium", "medium"]
    assert asked == ["2006446", "2000536"]
    api.get_ids_rule.side_effect = answers
    assert _said(await adapter.get_ids_alerts()) == ["critical", "high", "low"]


async def test_a_rule_is_asked_for_by_its_signature_id() -> None:
    path = "/api/ids/settings/getRuleInfo/2000536"
    client, _sent = _client({path: {"sid": 2000536, "classtype": "attempted-recon"}}, {})
    assert (await client.get_ids_rule("2000536"))["classtype"] == "attempted-recon"
    client, _sent = _client({path: []}, {})
    assert await client.get_ids_rule("2000536") == {}


async def test_an_alerts_severity_is_suricatas_number_or_a_word() -> None:
    """E216: where a row does name a severity, 1 is the most severe."""
    adapter, api = _adapter("running")
    given = [1, "2", 3, 4, 255, "high", "Critical", "low", None, "", "?"]
    api.get_ids_alerts.return_value = {"rows": [{"alert_severity": s} for s in given]}
    result = await adapter.get_ids_alerts()
    assert result.success, result.error
    assert [str(a["severity"]) for a in result.data["alerts"]] == [
        "critical",
        "high",
        "medium",
        "low",
        "low",
        "high",
        "critical",
        "low",
        "medium",
        "medium",
        "medium",
    ]


# ─── rules ───────────────────────────────────────────────────────────────────


async def test_an_unknown_sid_is_not_found_not_changed() -> None:
    client, _ = _client({}, {"/api/ids/settings/toggleRule/2999999/1": []})
    with pytest.raises(OPNsenseNotFoundError, match="no installed IDS rule with SID 2999999"):
        await client.toggle_ids_rule("2999999", True, force=True)

    adapter, api = _adapter("running")
    api.toggle_ids_rule.side_effect = OPNsenseNotFoundError("no rule")
    result = await adapter.toggle_ids_rule("2999999", True)
    assert not result.success and result.error_code == "NOT_FOUND"
    api.reload_ids_rules.assert_not_awaited()


async def test_a_known_sid_is_changed() -> None:
    client, _ = _client({}, {"/api/ids/settings/toggleRule/9000001/0": {"result": "saved"}})
    assert await client.toggle_ids_rule("9000001", False, force=True) == {"result": "saved"}


@pytest.mark.parametrize(
    ("status", "ok"), [("OK\n\n", True), ("ok", True), ("template error", False)]
)
async def test_the_rule_reload_reads_its_status(status: str, ok: bool) -> None:
    client, _ = _client({}, {"/api/ids/service/reloadRules": {"status": status}})
    if ok:
        await client.reload_ids_rules(force=True)
    else:
        with pytest.raises(NotAppliedError, match="could not reload them: template error"):
            await client.reload_ids_rules(force=True)


# ─── the alert log ───────────────────────────────────────────────────────────

LOGS = "/api/ids/service/getAlertLogs"
DROP = "/api/ids/service/dropAlertLog"


async def test_the_alert_log_is_dropped_by_name() -> None:
    client, sent = _client(
        {LOGS: [{"filename": "eve.json", "size": 3371, "sequence": None}]}, {DROP: {"status": "ok"}}
    )
    result = await client.drop_ids_alert_log(force=True)
    assert sent == [(DROP, {"filename": "eve.json"})]
    assert result == {"status": "ok", "dropped": True, "filename": "eve.json"}


async def test_no_alert_log_means_nothing_is_sent() -> None:
    # OPNsense answers "ok" to a drop of a file it does not have.
    client, sent = _client({LOGS: []}, {DROP: {"status": "ok"}})
    assert (await client.drop_ids_alert_log(force=True))["dropped"] is False
    assert sent == []


async def test_a_refused_drop_is_not_a_cleared_log() -> None:
    client, _ = _client({LOGS: [{"filename": "eve.json"}]}, {DROP: {"status": "failed"}})
    with pytest.raises(NotAppliedError, match="did not clear the IDS alert log eve.json"):
        await client.drop_ids_alert_log(force=True)


@pytest.mark.parametrize("name", ["../etc/passwd", "eve.json/x", "stats.log", "eve.json.1x", ""])
async def test_only_alert_logs_can_be_dropped(name: str) -> None:
    client, sent = _client({LOGS: []}, {})
    with pytest.raises(ValueError):
        await client.drop_ids_alert_log(name, force=True)
    assert sent == []

    adapter, api = _adapter("running")
    api.drop_ids_alert_log.side_effect = ValueError("IDS alert log must be eve.json")
    result = await adapter.drop_ids_alert_log(name)
    assert not result.success and result.error_code == "INVALID_CONFIG"


async def test_the_adapter_says_when_there_was_no_log() -> None:
    adapter, api = _adapter("disabled")
    api.drop_ids_alert_log.return_value = {"status": "ok", "dropped": False, "filename": "eve.json"}
    result = await adapter.drop_ids_alert_log()
    assert result.success and result.data["already_absent"] is True
    assert result.message == "There is no IDS alert log to clear"
    api.drop_ids_alert_log.assert_awaited_once_with("eve.json", force=False)


# ─── apply ───────────────────────────────────────────────────────────────────


async def test_an_apply_that_failed_is_not_updated() -> None:
    client, _ = _client(
        {}, {"/api/ids/service/reconfigure": {"status": "error installing ids rules (x)"}}
    )
    with pytest.raises(NotAppliedError, match="could not apply them: error installing"):
        await client.apply_ids_changes(force=True)

    adapter, api = _adapter("running")
    api.update_ids_settings.return_value = {"result": "saved"}
    api.apply_ids_changes.side_effect = NotAppliedError(
        "OPNsense saved the IDS settings but could not apply them: error installing ids rules (x)"
    )
    result = await adapter.update_ids_settings({"ids": {"general": {"enabled": "1"}}})
    assert not result.success and result.error_code is None
    assert "could not apply them: error installing ids rules (x)" in str(result.error)


async def test_settings_that_leave_suricata_stopped_are_not_updated() -> None:
    adapter, api = _adapter("stopped")
    api.update_ids_settings.return_value = {"result": "saved"}
    result = await adapter.update_ids_settings({"ids": {"general": {"enabled": "1"}}})
    assert not result.success and "Suricata is not running" in str(result.error)
    assert api.get_ids_status.await_count == adapter_mod._IDS_SETTLE_READS


@pytest.mark.parametrize("state", ["running", "disabled"])
async def test_settings_applied_report_the_state(state: str) -> None:
    adapter, api = _adapter(state)
    api.update_ids_settings.return_value = {"result": "saved"}
    result = await adapter.update_ids_settings({"ids": {"general": {"enabled": "1"}}})
    assert result.success and result.data == {"result": "saved", "status": state}


# ─── the service ─────────────────────────────────────────────────────────────


@pytest.mark.parametrize("verb", ["start_ids", "restart_ids"])
async def test_ids_turned_off_is_not_started(verb: str) -> None:
    adapter, api = _adapter("disabled")
    result = await getattr(adapter, verb)()
    assert not result.success and result.error_code == "CONFLICT"
    assert "turned off in its OPNsense settings" in str(result.error)
    getattr(api, verb).assert_not_awaited()


async def test_a_start_reports_what_opnsense_then_shows() -> None:
    adapter, api = _adapter("stopped", "running")
    result = await adapter.start_ids()
    assert result.success and result.message == "IDS started"
    api.start_ids.assert_awaited_once()

    adapter, api = _adapter("stopped")
    result = await adapter.start_ids()
    assert not result.success and "Suricata is stopped" in str(result.error)


async def test_a_running_ids_is_not_started_again() -> None:
    adapter, api = _adapter("running")
    result = await adapter.start_ids()
    assert result.success and result.data["already_running"] is True
    api.start_ids.assert_not_awaited()


async def test_a_restart_reports_what_opnsense_then_shows() -> None:
    adapter, api = _adapter("running")
    result = await adapter.restart_ids()
    assert result.success and result.message == "IDS restarted"
    api.restart_ids.assert_awaited_once()


@pytest.mark.parametrize(
    ("state", "message"),
    [
        ("disabled", "IDS is turned off in its settings and was not running"),
        ("stopped", "IDS was not running"),
    ],
)
async def test_an_ids_not_running_is_not_stopped(state: str, message: str) -> None:
    adapter, api = _adapter(state)
    result = await adapter.stop_ids()
    assert result.success and result.message == message and result.data["already_stopped"]
    api.stop_ids.assert_not_awaited()


async def test_a_stop_reports_what_opnsense_then_shows() -> None:
    adapter, api = _adapter("running", "stopped")
    result = await adapter.stop_ids()
    assert result.success and result.message == "IDS stopped"
    api.stop_ids.assert_awaited_once()

    adapter, api = _adapter("running")
    result = await adapter.stop_ids()
    assert not result.success and "still running" in str(result.error)
