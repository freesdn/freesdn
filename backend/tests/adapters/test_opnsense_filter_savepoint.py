# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense firewall apply behind a savepoint and auto-revert.

FreeSDN reaches the firewall over the network, so a rule that blocks FreeSDN
used to lock it out for good: the old apply loaded the rules with no way back.
The apply now takes a savepoint, loads the rules with the revision of the
history entry from before the change (OPNsense restores that after 60 seconds
unless cancelled), checks that the API still answers on a new connection, and
only then cancels the rollback. A savepoint's own revision names no entry, so
without one nothing comes back (E802).
Synthetic HTTP transport only; nothing is contacted.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterError,
    AdapterOutcomeUnknownError,
)
from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.client import (
    LOAD_NOT_PUT_BACK,
    ConfigRestorePoint,
    FirewallKeepUnknown,
    FirewallLoadStopped,
    FirewallRestoreFailed,
    FirewallRollbackPending,
    FirewallSavepointError,
    OPNsenseAPIError,
    OPNsenseClient,
    OPNsenseUnsettledWriteError,
    load_guard_code,
)

REV = "1764835200.12"  # a savepoint's: the time in config.xml, in no entry's name
BEFORE = "1764835100.5306"
POINT = ConfigRestorePoint(backup_id=f"config-{BEFORE}.xml", revision=BEFORE)
SAVEPOINT = "/api/firewall/filter/savepoint"
LOAD = "/api/firewall/filter/apply"  # without a revision: no timer
APPLY = f"/api/firewall/filter/apply/{BEFORE}"
CANCEL = f"/api/firewall/filter/cancelRollback/{BEFORE}"


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)
    monkeypatch.setattr(client_module, "_PROBE_PAUSE_SECONDS", 0)
    monkeypatch.setattr(client_module, "_TIMER_ENDS_SECONDS", 0, raising=False)


def _client(answers: dict[str, Any], calls: list[str]) -> OPNsenseClient:
    def peer(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        answer = answers.get(request.url.path, {"status": "ok"})
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, httpx.Response):
            return answer
        return httpx.Response(200, json=answer)

    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    client._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(peer)
    )
    return client


def _probe(monkeypatch: pytest.MonkeyPatch, answers: bool) -> list[int]:
    seen: list[int] = []

    async def _answers(self: OPNsenseClient) -> bool:
        seen.append(1)
        return answers

    monkeypatch.setattr(OPNsenseClient, "_answers_on_a_new_connection", _answers)
    return seen


async def test_rules_load_behind_a_savepoint_and_the_rollback_is_cancelled(monkeypatch):
    probes = _probe(monkeypatch, True)
    calls: list[str] = []
    client = _client({SAVEPOINT: {"status": "ok", "revision": REV}, APPLY: {"status": "OK"}}, calls)

    out = await client.apply_firewall_changes(force=True, restore_to=POINT)

    assert calls == [SAVEPOINT, APPLY, CANCEL]
    assert probes == [1]
    assert out == {"status": "OK"}


@pytest.mark.parametrize(
    "reply",
    [
        {"status": "failed"},
        {"status": "ok"},
        {"status": "ok", "revision": ""},
        {"status": "ok", "revision": "../../etc"},
        {"status": "ok", "revision": "abc"},
        [],
    ],
)
async def test_no_savepoint_means_no_apply(monkeypatch, reply):
    probes = _probe(monkeypatch, True)
    calls: list[str] = []
    client = _client({SAVEPOINT: reply}, calls)

    with pytest.raises(FirewallSavepointError, match="no firewall savepoint"):
        await client.apply_firewall_changes(force=True)

    assert calls == [SAVEPOINT]
    assert probes == []


async def test_a_box_without_the_savepoint_api_loads_nothing_and_says_why(monkeypatch):
    # OPNsense 26.7 (lab box, 2026-12-05): /api/firewall/filter/savepoint is 404.
    probes = _probe(monkeypatch, True)
    calls: list[str] = []
    client = _client(
        {SAVEPOINT: httpx.Response(404, json={"errorMessage": "Endpoint not found"})}, calls
    )

    with pytest.raises(FirewallSavepointError, match="OPNsense 26.7 removed it") as caught:
        await client.apply_firewall_changes(force=True)

    assert caught.value.status_code == 404
    assert calls == [SAVEPOINT]
    assert probes == []


async def test_a_lockout_is_left_for_opnsense_to_roll_back(monkeypatch):
    _probe(monkeypatch, False)
    calls: list[str] = []
    client = _client({SAVEPOINT: {"status": "ok", "revision": REV}}, calls)

    with pytest.raises(FirewallRollbackPending, match="within 60 seconds"):
        await client.apply_firewall_changes(force=True, restore_to=POINT)

    assert CANCEL not in calls


@pytest.mark.parametrize("entry", ["config-1764835100.5306.xml", ""])
@pytest.mark.parametrize(
    "answers",
    [None, httpx.ReadTimeout("no answer"), httpx.Response(502, text="Bad Gateway")],
    ids=["loaded", "no-answer", "server-error"],
)
async def test_a_lockout_with_no_entry_from_before_is_said_to_stay(monkeypatch, answers, entry):
    """E802: it was said that OPNsense loads the rules again within 60 seconds, and recorded
    as a rollback that is coming. OPNsense looks for a history file named as the revision,
    and a savepoint's names none, so it restores nothing. E826: after a server error to the
    load nobody looked, and nothing was recorded."""
    _probe(monkeypatch, False)
    calls: list[str] = []
    lost = {} if answers is None else dict.fromkeys((LOAD, f"{LOAD}/{REV}"), answers)
    client = _client({SAVEPOINT: {"status": "ok", "revision": REV}, **lost}, calls)
    by_hand = ConfigRestorePoint(backup_id=entry, revision=None, by_hand=True)

    with pytest.raises(FirewallRestoreFailed) as cut_off:
        await client.apply_firewall_changes(force=True, restore_to=by_hand if entry else None)

    said = str(cut_off.value)
    assert load_guard_code(cut_off.value) == LOAD_NOT_PUT_BACK
    assert "Nothing puts the previous rules back" in said and "60 seconds" not in said
    assert ("restore configuration history entry " + entry in said) is bool(entry)


async def test_a_load_with_no_entry_that_stops_answering_promises_nothing(monkeypatch):
    """E802: FreeSDN still gets in, and whether the rules run is not known."""
    _probe(monkeypatch, True)
    lost = dict.fromkeys((LOAD, f"{LOAD}/{REV}"), httpx.ReadTimeout("no answer"))
    client = _client({SAVEPOINT: {"status": "ok", "revision": REV}, **lost}, [])

    with pytest.raises(FirewallLoadStopped, match="not know whether they run") as stopped:
        await client.apply_firewall_changes(force=True)

    assert "timer" not in str(stopped.value) and "60 seconds" not in str(stopped.value)


async def test_a_load_with_no_entry_a_server_error_answered_is_not_known(monkeypatch):
    """E826: FreeSDN looked, and still gets in: OPNsense's own error says the rest."""
    probes = _probe(monkeypatch, True)
    refused = dict.fromkeys((LOAD, f"{LOAD}/{REV}"), httpx.Response(502, text="Bad Gateway"))
    client = _client({SAVEPOINT: {"status": "ok", "revision": REV}, **refused}, [])

    with pytest.raises(OPNsenseUnsettledWriteError, match="502"):
        await client.apply_firewall_changes(force=True)

    assert probes == [1]


async def test_with_no_entry_the_rules_stay_and_no_timer_is_started(monkeypatch):
    """E802: rules that run and stay were reported as ones that may come back. E826: the
    timer that would restore nothing kept the next load from having one."""
    _probe(monkeypatch, True)
    calls: list[str] = []
    client = _client({SAVEPOINT: {"status": "ok", "revision": REV}, LOAD: {"status": "OK"}}, calls)

    assert await client.apply_firewall_changes(force=True) == {"status": "OK"}
    assert calls == [SAVEPOINT, LOAD]


async def test_a_connection_lost_during_the_apply_is_left_to_roll_back(monkeypatch):
    probes = _probe(monkeypatch, True)
    calls: list[str] = []
    client = _client(
        {SAVEPOINT: {"status": "ok", "revision": REV}, APPLY: httpx.ConnectError("reset")}, calls
    )

    with pytest.raises(AdapterConnectionError, match="restores the previous firewall rules"):
        await client.apply_firewall_changes(force=True, restore_to=POINT)

    assert CANCEL not in calls
    assert probes == []


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(400, json={"message": "no such revision"}),
        httpx.Response(403, json={"message": "forbidden"}),
    ],
)
async def test_a_refused_cancel_says_the_rules_will_be_restored(monkeypatch, answer):
    """OPNsense answered and refused: its rollback timer still runs."""
    _probe(monkeypatch, True)
    calls: list[str] = []
    client = _client({SAVEPOINT: {"status": "ok", "revision": REV}, CANCEL: answer}, calls)

    with pytest.raises(FirewallRollbackPending, match="refused to cancel") as refused:
        await client.apply_firewall_changes(force=True, restore_to=POINT)
    assert not isinstance(refused.value, FirewallKeepUnknown)
    assert "restores the previous firewall rules" in str(refused.value)


@pytest.mark.parametrize("status", ["failed", "error"])
async def test_a_cancel_not_confirmed_ok_is_not_taken_as_kept(monkeypatch, status):
    """An answer that does not say OK did not cancel the rollback; it was taken as done,
    and the rules came back a minute after FreeSDN reported them kept. A ``failed``
    answer is refused by the client itself, the others by the status check: either way
    the previous rules are said to come back."""
    _probe(monkeypatch, True)
    calls: list[str] = []
    client = _client(
        {SAVEPOINT: {"status": "ok", "revision": REV}, CANCEL: {"status": status}}, calls
    )

    with pytest.raises(FirewallRollbackPending) as refused:
        await client.apply_firewall_changes(force=True, restore_to=POINT)
    assert not isinstance(refused.value, FirewallKeepUnknown)
    assert "restores the previous firewall rules" in str(refused.value)
    assert "did not confirm" in str(refused.value) or "refused to cancel" in str(refused.value)


async def test_a_cancel_answered_ok_with_newlines_keeps_the_rules(monkeypatch):
    """OPNsense's own answer to the cancel (lab cassettes)."""
    _probe(monkeypatch, True)
    calls: list[str] = []
    client = _client(
        {SAVEPOINT: {"status": "ok", "revision": REV}, CANCEL: {"status": "OK\n\n"}}, calls
    )

    await client.apply_firewall_changes(force=True, restore_to=POINT)
    assert calls[-1] == CANCEL


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(500, json={"status": "error"}),
        httpx.Response(502, text="bad gateway"),
        httpx.Response(302, headers={"location": "https://192.0.2.1/"}),
        httpx.ReadTimeout("no answer"),
        httpx.RemoteProtocolError("cut"),
    ],
)
async def test_a_cancel_with_no_clear_answer_promises_neither_outcome(monkeypatch, answer):
    """S13 review: an unanswered cancel may already have succeeded, so the message must
    not promise that the previous rules come back."""
    _probe(monkeypatch, True)
    calls: list[str] = []
    client = _client({SAVEPOINT: {"status": "ok", "revision": REV}, CANCEL: answer}, calls)

    with pytest.raises(FirewallKeepUnknown) as unknown:
        await client.apply_firewall_changes(force=True, restore_to=POINT)
    message = str(unknown.value)
    assert "does not know whether the firewall kept the new rules" in message
    assert "If the cancel did not take" in message
    assert isinstance(unknown.value, AdapterOutcomeUnknownError)
    assert isinstance(unknown.value, AdapterConnectionError)


async def test_read_only_mode_refuses_before_the_savepoint(monkeypatch):
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: True)
    calls: list[str] = []
    client = _client({}, calls)

    with pytest.raises(AdapterError, match="ADAPTER_READ_ONLY"):
        await client.apply_firewall_changes(force=True)

    assert calls == []


class TestProbe:
    """The probe opens a NEW client each try: pf keeps the states of open ones."""

    @staticmethod
    def _status(monkeypatch: pytest.MonkeyPatch, outcomes: list[Any]) -> list[int]:
        made: list[int] = []

        async def _get_status(self: OPNsenseClient) -> dict[str, Any]:
            made.append(id(self))
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        monkeypatch.setattr(OPNsenseClient, "get_system_status", _get_status)
        return made

    async def test_answers_after_a_retry_on_fresh_clients(self, monkeypatch):
        made = self._status(
            monkeypatch, [AdapterConnectionError("down", adapter_id="opnsense"), {"status": "ok"}]
        )
        client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
        assert await client._answers_on_a_new_connection() is True
        assert len(made) == 2 and id(client) not in made

    async def test_an_auth_refusal_still_proves_the_firewall_answers(self, monkeypatch):
        self._status(monkeypatch, [AdapterAuthenticationError("no", adapter_id="opnsense")])
        client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
        assert await client._answers_on_a_new_connection() is True

    async def test_gives_up_inside_the_rollback_window(self, monkeypatch):
        made = self._status(
            monkeypatch, [httpx.ConnectTimeout("t"), httpx.ConnectError("r"), httpx.ReadError("x")]
        )
        client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
        assert await client._answers_on_a_new_connection() is False
        assert len(made) == client_module._PROBE_ATTEMPTS
        budget = client_module._PROBE_ATTEMPTS * client_module._PROBE_TIMEOUT_SECONDS
        assert budget + 2 * 2.0 < client_module._ROLLBACK_SECONDS / 2


class TestAdapterShowsTheRollback:
    """The adapter reports a failure by class name only; these say what happens next."""

    @staticmethod
    def _adapter(apply_error: Exception) -> Any:
        from unittest.mock import AsyncMock, MagicMock

        from app.adapters.opnsense.adapter import OPNsenseAdapter

        a = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
        a._api = MagicMock()
        a._api.config_restore_point = AsyncMock(return_value=None)
        a._api.add_firewall_rule = AsyncMock(return_value={"uuid": "x"})
        a._api.apply_firewall_changes = AsyncMock(side_effect=apply_error)
        return a

    async def test_a_lockout_tells_the_user_the_rules_come_back(self):
        a = self._adapter(FirewallRollbackPending("restores within 60 seconds", adapter_id="x"))
        result = await a.create_firewall_rule({"description": "t"})
        assert result.success is False
        assert result.error == "restores within 60 seconds"

    async def test_other_failures_still_show_only_the_class(self):
        a = self._adapter(OPNsenseAPIError("device text that may hold anything"))
        result = await a.create_firewall_rule({"description": "t"})
        assert result.error == "OPNsenseAPIError"


async def test_a_read_only_refusal_is_a_policy_error(monkeypatch):
    """It was a plain AdapterError, which the API answers with 502, not 403."""
    from app.adapters.exceptions import AdapterReadOnlyError

    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: True)
    calls: list[str] = []
    client = _client({}, calls)
    with pytest.raises(AdapterReadOnlyError):
        await client.add_firewall_rule({"description": "t"}, force=True)
    assert calls == []


@pytest.mark.parametrize("answer", [{}, {"result": "ok"}, []])
async def test_a_cancel_answered_without_a_status_is_not_taken_as_kept(monkeypatch, answer):
    """12-17 evening review (Medium): an answer naming no status was read as a cancel
    that took; it says neither, so neither outcome is promised."""
    _probe(monkeypatch, True)
    calls: list[str] = []
    client = _client({SAVEPOINT: {"status": "ok", "revision": REV}, CANCEL: answer}, calls)

    with pytest.raises(FirewallKeepUnknown, match="does not know whether"):
        await client.apply_firewall_changes(force=True, restore_to=POINT)
    assert calls[-1] == CANCEL
