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

from typing import Any
from unittest.mock import AsyncMock

import pytest

import app.adapters.opnsense.adapter as adapter_mod
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import NotAppliedError, OPNsenseClient, OPNsenseNotFoundError


@pytest.fixture(autouse=True)
def _no_settle_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(adapter_mod, "_IDS_SETTLE_S", 0)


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
