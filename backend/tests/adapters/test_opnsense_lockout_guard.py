# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Loading firewall rules with a way back on OPNsense 26.7 and later.

OPNsense 26.7 removed the firewall savepoint and the rollback timer
(opnsense/core #10411). FreeSDN now guards the load itself: it notes the
configuration history entry from BEFORE the rule write, loads, checks that a
NEW connection still gets in, and if not puts that entry back
(``/api/core/backup/revert_backup``) and reloads over the connection that is
still open. Up to 26.1 the rollback timer now gets that same pre-write
revision: a savepoint taken after the write already holds the new rules.
Synthetic HTTP transport only; nothing is contacted.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.client import (
    ConfigRestorePoint,
    FirewallLockoutReverted,
    FirewallRestoreFailed,
    FirewallSavepointError,
    OPNsenseAPIError,
    OPNsenseClient,
    SourceNatModeError,
)

BEFORE = "config-1764835100.5306.xml"
POINT = ConfigRestorePoint(backup_id=BEFORE, revision="1764835100.5306")
SAVEPOINT = "/api/firewall/filter/savepoint"
LOAD = "/api/firewall/filter/apply"
HISTORY = "/api/core/backup/backups/this"
REVERT = f"/api/core/backup/revert_backup/{BEFORE}"
STATUS = "/api/core/system/status"
NO_SAVEPOINT = httpx.Response(404, json={"errorMessage": "Endpoint not found"})
# Requests over the guard's own connection (opened by the load) are recorded
# with this prefix; the adapter's long-lived client records the bare path.
G_LOAD = f"guard {LOAD}"
G_REVERT = f"guard {REVERT}"
G_STATUS = f"guard {STATUS}"
# The shipped timings, read before the fixtures below shorten them.
REAL_KEEPALIVE = client_module._KEEPALIVE_SECONDS
REAL_PROBE_BUDGET = (
    client_module._PROBE_ATTEMPTS * client_module._PROBE_TIMEOUT_SECONDS
    + (client_module._PROBE_ATTEMPTS - 1) * client_module._PROBE_PAUSE_SECONDS
)


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)
    monkeypatch.setattr(client_module, "_PROBE_PAUSE_SECONDS", 0)
    monkeypatch.setattr(client_module, "_TIMER_ENDS_SECONDS", 0, raising=False)
    monkeypatch.setattr(client_module, "_KEEPALIVE_SECONDS", 0.01)
    monkeypatch.setattr(client_module, "_LATE_LOAD_SECONDS", 0, raising=False)
    monkeypatch.setattr(client_module, "_LOAD_ENDS_SECONDS", 0, raising=False)


@pytest.fixture(autouse=True)
def siblings(monkeypatch: pytest.MonkeyPatch) -> list[OPNsenseClient]:
    """New-connection clients reach the same synthetic firewall."""
    made: list[OPNsenseClient] = []
    real = OPNsenseClient._sibling

    def sibling(
        self: OPNsenseClient,
        *,
        timeout: float,
        read_timeout: float,
        hold_seconds: float | None = None,
    ) -> OPNsenseClient:
        new = real(self, timeout=timeout, read_timeout=read_timeout, hold_seconds=hold_seconds)
        wire = getattr(self, "_test_wire", None)
        made.append(new)
        return wire(new, "guard") if wire else new

    monkeypatch.setattr(OPNsenseClient, "_sibling", sibling)
    return made


def _client(answers: dict[str, Any], calls: list[str]) -> OPNsenseClient:
    def peer(request: httpx.Request, label: str) -> httpx.Response:
        path = request.url.path
        calls.append(path if label == "main" else f"{label} {path}")
        answer = answers.get(path, {"status": "ok"})
        if callable(answer) and not isinstance(answer, httpx.Response):
            answer = answer()
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, httpx.Response):
            return answer
        return httpx.Response(200, json=answer)

    def wire(client: OPNsenseClient, label: str) -> OPNsenseClient:
        client._client = httpx.AsyncClient(
            base_url="https://192.0.2.1",
            transport=httpx.MockTransport(lambda request: peer(request, label)),
        )
        client._test_wire = wire  # type: ignore[attr-defined]
        return client

    return wire(OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True), "main")


def _probe(monkeypatch: pytest.MonkeyPatch, answers: list[bool], pause: float = 0) -> list[int]:
    """Each call to the new-connection probe takes the next answer."""
    seen: list[int] = []

    async def _answers(self: OPNsenseClient, *, deadline: float | None = None) -> bool:
        seen.append(1)
        if pause:
            await asyncio.sleep(pause)
        return answers[len(seen) - 1]

    monkeypatch.setattr(OPNsenseClient, "_answers_on_a_new_connection", _answers)
    return seen


def _no_keepalive(calls: list[str]) -> list[str]:
    """Without what the guard only reads: its open connection, and the history."""
    return [c for c in calls if c not in (G_STATUS, "guard /api/core/backup/backups/this")]


class TestRestorePoint:
    async def test_the_newest_history_entry_is_the_configuration_now(self):
        calls: list[str] = []
        history = {
            "items": [
                {"id": BEFORE, "time": "1764835100.53"},
                {"id": "config-1764835000.1.xml", "time": "1764835000.1"},
            ]
        }
        client = _client({HISTORY: history}, calls)
        point = await client.config_restore_point()
        assert point == POINT
        assert calls == [HISTORY]

    async def test_a_same_microsecond_entry_has_no_revision_for_the_timer(self):
        client = _client({HISTORY: {"items": [{"id": "config-1764835100.53_123456.xml"}]}}, [])
        point = await client.config_restore_point()
        assert point.backup_id == "config-1764835100.53_123456.xml"
        assert point.revision is None

    @pytest.mark.parametrize(
        "history",
        [
            {"items": []},
            {"items": [{"id": "../../conf/config.xml"}]},
            {"items": [{"id": "config-abc.xml"}]},
            {"items": [{}]},
            {},
            [],
        ],
    )
    async def test_no_usable_entry_means_no_restore_point(self, history):
        client = _client({HISTORY: history}, [])
        with pytest.raises(FirewallSavepointError, match="nothing was written"):
            await client.config_restore_point()

    async def test_the_history_says_who_saved_what(self):
        """E208: newest first; the box's own scripts save as ``(root)``. An entry without
        an id is left out."""
        saved = {"username": "fsdn@192.0.2.9", "description": "/api/firewall/filter/addRule"}
        items = [
            {"id": "config-1764835200.1.xml", "time": "1764835200.1", **saved},
            {"id": BEFORE, "username": "(root)", "description": "Updated plugin interface"},
            {"username": "nobody"},
        ]
        client = _client({HISTORY: {"items": items}}, [])
        newest, oldest = await client.config_history()
        assert (newest.username, newest.description) == (saved["username"], saved["description"])
        assert (newest.saved_at, oldest.backup_id) == (1764835200.1, BEFORE)
        assert oldest.saved_at == 1764835100.5306


class TestOPNsense267OwnGuard:
    async def test_rules_that_let_freesdn_in_stay_loaded(self, monkeypatch, siblings):
        probes = _probe(monkeypatch, [True])
        calls: list[str] = []
        client = _client({SAVEPOINT: NO_SAVEPOINT, LOAD: {"status": "OK"}}, calls)

        out = await client.apply_firewall_changes(force=True, restore_to=POINT)

        assert out == {"status": "OK"}
        # The load opens the guard's own connection, closed when it is done.
        assert _no_keepalive(calls) == [SAVEPOINT, G_LOAD]
        assert probes == [1]
        # A second one is opened before it, for a load that gets no answer, and a third
        # reads the history, so that neither of the two can be used up by it (E208).
        assert len(siblings) == 3
        for sibling in siblings:
            assert sibling._client is None
            assert sibling._hold_seconds == client_module._GUARD_HOLD_SECONDS
        assert client._client is not None and not client._client.is_closed

    async def test_a_lockout_puts_the_configuration_from_before_back(self, monkeypatch):
        probes = _probe(monkeypatch, [False, True])
        calls: list[str] = []
        client = _client(
            {SAVEPOINT: NO_SAVEPOINT, LOAD: {"status": "OK"}, REVERT: {"status": "reverted"}},
            calls,
        )

        with pytest.raises(
            FirewallLockoutReverted, match="put the configuration from before"
        ) as caught:
            await client.apply_firewall_changes(force=True, restore_to=POINT)

        # Not raised while handling the savepoint 404 (the log read as if the
        # 404 had caused it).
        assert caught.value.__context__ is None
        # Load, lockout found, revert to the entry from BEFORE the write, reload.
        assert _no_keepalive(calls) == [SAVEPOINT, G_LOAD, G_REVERT, G_LOAD]
        assert probes == [1, 1]

    async def test_the_open_connection_is_kept_warm_and_never_cut(self, monkeypatch):
        """The probe takes a while: the keepalive reads over the guard's
        connection in the meantime, then stops between requests (cancelling
        one mid-flight would close the connection that carries the restore).
        The adapter's long-lived client is not used for any of it: it may be
        near the web server's per-connection request cap."""
        _probe(monkeypatch, [False, True], pause=0.05)
        calls: list[str] = []
        client = _client(
            {SAVEPOINT: NO_SAVEPOINT, LOAD: {"status": "OK"}, REVERT: {"status": "reverted"}},
            calls,
        )
        held = client._client

        with pytest.raises(FirewallLockoutReverted):
            await client.apply_firewall_changes(force=True, restore_to=POINT)

        assert calls.count(G_STATUS) >= 2
        assert calls.index(G_REVERT) > max(i for i, c in enumerate(calls) if c == G_STATUS)
        assert STATUS not in calls and LOAD not in calls
        assert client._client is held and not held.is_closed

    def test_the_guard_stays_inside_the_web_servers_limits(self):
        """OPNsense's lighttpd closes a connection after 15 requests or 30 s
        idle. The guard sends the load, a keepalive every _KEEPALIVE_SECONDS
        while the probe runs, the revert and the reload."""
        assert REAL_KEEPALIVE < 30 / 2
        requests = 1 + int(REAL_PROBE_BUDGET // REAL_KEEPALIVE) + 2
        assert requests <= 15 // 2

    async def test_the_guards_own_pool_keeps_its_one_connection(self, monkeypatch):
        """httpx drops an idle pooled connection after 5 s by default and opens
        a new one on the next request, which the new rules may block: on the
        lab OPNsense (2026-12-05) the guard lost its way back exactly so while
        pf still held the old connection's state. The guard's client keeps one
        connection for longer than any pause between its requests; the
        adapter's ordinary client keeps httpx's defaults."""
        seen: list[dict[str, Any]] = []
        real = client_module.build_async_client

        def build(**kwargs: Any) -> httpx.AsyncClient:
            seen.append(kwargs)
            return real(**kwargs)

        monkeypatch.setattr(client_module, "build_async_client", build)
        client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
        guard = client._sibling(
            timeout=60, read_timeout=30, hold_seconds=client_module._GUARD_HOLD_SECONDS
        )
        await client.connect()
        await guard.connect()
        try:
            assert "limits" not in seen[0]
            limits = seen[1]["limits"]
            assert limits.max_connections == 1
            assert limits.keepalive_expiry is not None
            longest_pause = REAL_KEEPALIVE + client_module._PROBE_TIMEOUT_SECONDS
            assert limits.keepalive_expiry >= 2 * longest_pause
            assert limits.keepalive_expiry < 120
        finally:
            await client.close()
            await guard.close()

    async def test_an_answer_of_any_other_kind_proves_the_way_in(self, monkeypatch):
        """E208: a key that may not read the status page is still let in to be told so."""
        calls: list[str] = []
        refused = httpx.Response(403, json={"status": 403, "message": "Forbidden"})
        client = _client({SAVEPOINT: NO_SAVEPOINT, LOAD: {"status": "OK"}, STATUS: refused}, calls)
        out = await client.apply_firewall_changes(force=True, restore_to=POINT)
        assert out == {"status": "OK"} and G_REVERT not in calls

    @pytest.mark.parametrize(
        ("status", "server"),
        [(403, "nginx"), (200, "nginx"), (500, "OPNsense"), (403, "OPNsense")],
    )
    async def test_an_answer_unlike_the_boxs_own_is_no_way_in(self, monkeypatch, status, server):
        """E208: a new port forward can send FreeSDN to another web server, and any status
        but four counted as the firewall's. It is one when the same server answers in the
        same way as before the load."""
        monkeypatch.setattr(client_module, "_PROBE_BUSY_SECONDS", 0.05)
        calls: list[str] = []

        def answer() -> httpx.Response:
            if G_LOAD in calls and G_REVERT not in calls:
                return httpx.Response(status, json={}, headers={"server": server})
            return httpx.Response(200, json={}, headers={"server": "OPNsense"})

        load = {SAVEPOINT: NO_SAVEPOINT, LOAD: {"status": "OK"}, REVERT: {"status": "reverted"}}
        client = _client({**load, STATUS: answer}, calls)
        with pytest.raises(FirewallLockoutReverted):
            await client.apply_firewall_changes(force=True, restore_to=POINT)
        assert G_REVERT in calls

    @pytest.mark.parametrize("status", [502, 503, 504])
    async def test_a_box_busy_after_the_load_is_waited_for(self, monkeypatch, status):
        """E208: OPNsense answers 502 to 504 for some seconds after a reload, and three of
        those in a row put a good rule set back. Busy for good, it is put back."""
        monkeypatch.setattr(client_module, "_PROBE_BUSY_SECONDS", 5.0, raising=False)
        calls: list[str] = []
        busy_for = 40

        def answer() -> httpx.Response:
            busy = sum(c == G_STATUS for c in calls) <= busy_for
            return httpx.Response(status if busy else 200, json={})

        load = {SAVEPOINT: NO_SAVEPOINT, LOAD: {"status": "OK"}, REVERT: {"status": "reverted"}}
        client = _client({**load, STATUS: answer}, calls)
        out = await client.apply_firewall_changes(force=True, restore_to=POINT)
        assert out == {"status": "OK"} and G_REVERT not in calls

        monkeypatch.setattr(client_module, "_PROBE_BUSY_SECONDS", 0.05, raising=False)
        busy_for = 10**9
        with pytest.raises(FirewallRestoreFailed):
            await client.apply_firewall_changes(force=True, restore_to=POINT)
        assert G_REVERT in calls

    @pytest.mark.parametrize(("server", "renewed"), [("OPNsense", True), ("nginx", False)])
    async def test_only_the_boxs_own_answer_renews_the_way_back(self, server, renewed):
        """E208: the open connection is replaced before the web server closes it for its
        number of requests. A new one that a port forward sends elsewhere is no way back."""
        other = httpx.Response(200, json={}, headers={"server": server})
        client = _client({STATUS: other}, [])
        client._answered_before = ("OPNsense", 2)
        open_one = client._client
        try:
            assert await client._renew_connection() is renewed
            assert (client._client is not open_one) is renewed
            assert open_one.is_closed is renewed
        finally:
            await client.close()

    async def test_a_load_that_drops_the_connection_is_taken_back(self, monkeypatch):
        _probe(monkeypatch, [False, True])
        calls: list[str] = []
        loads: list[int] = []

        def load() -> Any:
            loads.append(1)
            if len(loads) == 1:
                return httpx.ReadError("connection reset during the load")
            return {"status": "OK"}

        client = _client(
            {SAVEPOINT: NO_SAVEPOINT, LOAD: load, REVERT: {"status": "reverted"}}, calls
        )

        with pytest.raises(FirewallLockoutReverted):
            await client.apply_firewall_changes(force=True, restore_to=POINT)

        assert _no_keepalive(calls) == [SAVEPOINT, G_LOAD, G_REVERT, G_LOAD]

    async def test_a_refused_revert_names_the_entry_to_restore_by_hand(self, monkeypatch):
        _probe(monkeypatch, [False])
        calls: list[str] = []
        client = _client(
            {SAVEPOINT: NO_SAVEPOINT, LOAD: {"status": "OK"}, REVERT: {"status": "not_found"}},
            calls,
        )

        with pytest.raises(FirewallRestoreFailed) as caught:
            await client.apply_firewall_changes(force=True, restore_to=POINT)

        assert BEFORE in str(caught.value)
        assert "System > Configuration > History" in str(caught.value)
        assert _no_keepalive(calls) == [SAVEPOINT, G_LOAD, G_REVERT]

    async def test_a_failed_revert_call_names_the_entry_too(self, monkeypatch):
        _probe(monkeypatch, [False])
        calls: list[str] = []
        client = _client(
            {SAVEPOINT: NO_SAVEPOINT, LOAD: {"status": "OK"}, REVERT: httpx.ReadError("gone")},
            calls,
        )

        with pytest.raises(FirewallRestoreFailed, match=BEFORE):
            await client.apply_firewall_changes(force=True, restore_to=POINT)

    async def test_still_unreachable_after_the_restore_says_so(self, monkeypatch):
        _probe(monkeypatch, [False, False])
        client = _client(
            {SAVEPOINT: NO_SAVEPOINT, LOAD: {"status": "OK"}, REVERT: {"status": "reverted"}}, []
        )

        with pytest.raises(FirewallRestoreFailed, match="still cannot reach"):
            await client.apply_firewall_changes(force=True, restore_to=POINT)

    async def test_without_a_restore_point_nothing_is_loaded(self, monkeypatch):
        probes = _probe(monkeypatch, [True])
        calls: list[str] = []
        client = _client({SAVEPOINT: NO_SAVEPOINT}, calls)

        with pytest.raises(FirewallSavepointError, match="OPNsense 26.7 removed it"):
            await client.apply_firewall_changes(force=True)

        assert calls == [SAVEPOINT]
        assert probes == []

    async def test_read_only_mode_refuses_the_restore_like_any_write(self, monkeypatch):
        """The restore is a write: it goes through the same gate (with the
        same force) as the load before it."""
        _probe(monkeypatch, [False])
        client = _client({SAVEPOINT: NO_SAVEPOINT, LOAD: {"status": "OK"}}, [])
        flips = iter([False, False, True])
        monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: next(flips, True))

        with pytest.raises(FirewallRestoreFailed, match="AdapterReadOnlyError"):
            await client.apply_firewall_changes(force=True, restore_to=POINT)


class TestOPNsense261RollsBackToBeforeTheWrite:
    async def test_the_timer_gets_the_revision_from_before_the_write(self, monkeypatch):
        _probe(monkeypatch, [True])
        calls: list[str] = []
        later = "1764835200.1234"
        client = _client({SAVEPOINT: {"status": "ok", "revision": later}}, calls)

        await client.apply_firewall_changes(force=True, restore_to=POINT)

        assert calls == [
            SAVEPOINT,
            f"{LOAD}/{POINT.revision}",
            f"/api/firewall/filter/cancelRollback/{POINT.revision}",
        ]

    async def test_an_entry_without_a_revision_loads_nothing(self, monkeypatch):
        probes = _probe(monkeypatch, [True])
        calls: list[str] = []
        client = _client({SAVEPOINT: {"status": "ok", "revision": "1764835200.1234"}}, calls)
        point = ConfigRestorePoint(backup_id="config-1764835100.53_9.xml", revision=None)

        with pytest.raises(FirewallSavepointError, match="no revision"):
            await client.apply_firewall_changes(force=True, restore_to=point)

        assert calls == [SAVEPOINT]
        assert probes == []


class TestAdapterNotesTheRestorePointFirst:
    @staticmethod
    def _adapter(history: Any) -> tuple[Any, list[str]]:
        from app.adapters.opnsense.adapter import OPNsenseAdapter

        order: list[str] = []
        a = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
        a._api = MagicMock()

        async def point() -> Any:
            order.append("restore_point")
            if isinstance(history, Exception):
                raise history
            return history

        async def write(*_a: Any, **_k: Any) -> dict[str, Any]:
            order.append("write")
            return {"uuid": "x"}

        async def load(**kw: Any) -> dict[str, Any]:
            order.append(f"load:{kw.get('restore_to')}")
            return {"status": "OK"}

        a._api.config_restore_point = AsyncMock(side_effect=point)
        for name in (
            "add_firewall_rule",
            "update_firewall_rule",
            "delete_firewall_rule",
            "toggle_firewall_rule",
        ):
            setattr(a._api, name, AsyncMock(side_effect=write))
        a._api.apply_firewall_changes = AsyncMock(side_effect=load)
        return a, order

    @pytest.mark.parametrize(
        "call",
        [
            lambda a: a.create_firewall_rule({"description": "t"}),
            lambda a: a.update_firewall_rule("0b5cc7a0-6e15-4c5a-9a59-7f2a1c3d4e5f", {}),
            lambda a: a.delete_firewall_rule("0b5cc7a0-6e15-4c5a-9a59-7f2a1c3d4e5f"),
            lambda a: a.toggle_firewall_rule("0b5cc7a0-6e15-4c5a-9a59-7f2a1c3d4e5f", False),
        ],
    )
    async def test_every_rule_write_notes_where_to_go_back_before_writing(self, call):
        a, order = self._adapter(POINT)
        result = await call(a)
        assert result.success is True
        assert order == ["restore_point", "write", f"load:{POINT}"]

    @pytest.mark.parametrize(("enabled", "said"), [(True, "enabled"), (False, "disabled")])
    async def test_a_toggle_says_what_it_did(self, enabled, said):
        # Lab 26.7 through the gateway page: the answer was a bare "OK".
        a, _ = self._adapter(POINT)
        result = await a.toggle_firewall_rule("0b5cc7a0-6e15-4c5a-9a59-7f2a1c3d4e5f", enabled)
        assert result.message == f"Rule {said} and applied"

    async def test_a_key_that_may_not_read_the_history_still_writes(self):
        a, order = self._adapter(OPNsenseAPIError("OPNsense API 403", status_code=403))
        result = await a.create_firewall_rule({"description": "t"})
        assert result.success is True
        assert order == ["restore_point", "write", "load:None"]

    async def test_other_history_failures_stop_before_the_write(self):
        a, order = self._adapter(OPNsenseAPIError("OPNsense API server error 500", status_code=500))
        result = await a.create_firewall_rule({"description": "t"})
        assert result.success is False
        assert order == ["restore_point"]

    async def test_a_lockout_that_was_taken_back_is_shown_as_it_is(self):
        a, _ = self._adapter(POINT)
        a._api.apply_firewall_changes = AsyncMock(
            side_effect=FirewallLockoutReverted("put the configuration back", adapter_id="x")
        )
        result = await a.create_firewall_rule({"description": "t"})
        assert result.success is False
        assert result.error == "put the configuration back"

    async def test_a_failed_restore_is_shown_as_it_is(self):
        a, _ = self._adapter(POINT)
        a._api.apply_firewall_changes = AsyncMock(
            side_effect=FirewallRestoreFailed(f"restore {BEFORE} by hand", adapter_id="x")
        )
        result = await a.create_firewall_rule({"description": "t"})
        assert result.error == f"restore {BEFORE} by hand"


# ── NAT (lab finding, 27.01) ───────────────────────────────────────────────
# A NAT load is the same ``filter reload`` as a rule load and can cut FreeSDN
# off the same way: the lab's 26.7 lost FreeSDN to a port forward of WAN 443
# until the guard put the configuration back.

DNAT = "/api/firewall/d_nat"
DNAT_LOAD = f"{DNAT}/apply"
G_DNAT_LOAD = f"guard {DNAT_LOAD}"
SNAT_SETTINGS = "/api/firewall/source_nat/get"
RULE_ID = "0b5cc7a0-6e15-4c5a-9a59-7f2a1c3d4e5f"


def _snat_mode(selected: str) -> dict[str, Any]:
    """``/api/firewall/source_nat/get`` as OPNsense 26.7 answers it."""
    modes = ("automatic", "hybrid", "advanced", "disabled")
    return {
        "filter": {
            "general": {
                "snat_mode": {
                    m: {"value": m.title(), "selected": 1 if m == selected else 0} for m in modes
                }
            }
        }
    }


class TestPortForwardPaths:
    async def test_every_port_forward_call_goes_to_the_d_nat_controller(self):
        """``/api/firewall/dnat`` is a 404 on 26.7: every read and write failed."""
        calls: list[str] = []
        client = _client({f"{DNAT}/getRule/{RULE_ID}": {"rule": {"target": "192.0.2.50"}}}, calls)
        await client.get_port_forwards()
        await client.get_port_forward_rules()
        await client.get_port_forward_rule(RULE_ID)
        await client.add_port_forward_rule({"target": "192.0.2.50"})
        await client.update_port_forward_rule(RULE_ID, {"local-port": "8080"})
        await client.delete_port_forward_rule(RULE_ID)
        assert calls == [
            f"{DNAT}/searchRule",
            f"{DNAT}/searchRule",
            f"{DNAT}/getRule/{RULE_ID}",
            f"{DNAT}/addRule",
            f"{DNAT}/getRule/{RULE_ID}",
            f"{DNAT}/setRule/{RULE_ID}",
            f"{DNAT}/delRule/{RULE_ID}",
        ]


class TestNatLoadsAreGuarded:
    async def test_a_port_forward_that_lets_freesdn_in_stays_loaded(self, monkeypatch):
        probes = _probe(monkeypatch, [True])
        calls: list[str] = []
        client = _client({DNAT_LOAD: {"status": "ok"}}, calls)

        out = await client.apply_port_forward_changes(force=True, restore_to=POINT)

        assert out == {"status": "ok"}
        # Its own load over the guard's connection; no savepoint (the timer up
        # to 26.1 restores the Filter model, which has no port forwards).
        assert _no_keepalive(calls) == [G_DNAT_LOAD]
        assert probes == [1]

    async def test_a_port_forward_that_cuts_freesdn_off_is_put_back(self, monkeypatch):
        probes = _probe(monkeypatch, [False, True])
        calls: list[str] = []
        client = _client({DNAT_LOAD: {"status": "ok"}, REVERT: {"status": "reverted"}}, calls)

        with pytest.raises(FirewallLockoutReverted):
            await client.apply_port_forward_changes(force=True, restore_to=POINT)

        assert _no_keepalive(calls) == [G_DNAT_LOAD, G_REVERT, G_LOAD]
        assert probes == [1, 1]

    async def test_no_port_forward_load_without_a_way_back(self, monkeypatch):
        probes = _probe(monkeypatch, [True])
        calls: list[str] = []
        client = _client({}, calls)

        with pytest.raises(FirewallSavepointError, match="saved but not active"):
            await client.apply_port_forward_changes(force=True)

        assert calls == [] and probes == []

    async def test_source_nat_loads_as_the_filter_rules_do(self, monkeypatch):
        """Source NAT lives in the Filter model: one load, one way back."""
        _probe(monkeypatch, [True])
        calls: list[str] = []
        client = _client({SAVEPOINT: NO_SAVEPOINT, LOAD: {"status": "OK"}}, calls)

        await client.apply_source_nat_changes(force=True, restore_to=POINT)

        assert _no_keepalive(calls) == [SAVEPOINT, G_LOAD]
        assert "/api/firewall/source_nat/apply" not in calls


class TestSourceNatMode:
    @pytest.mark.parametrize(("mode", "said"), [("automatic", "automatic"), ("disabled", "off")])
    async def test_a_rule_opnsense_would_never_use_is_refused(self, mode, said):
        """In automatic (the default) and disabled mode 26.7 saved the lab's rule,
        answered "saved", and neither loaded nor listed it."""
        calls: list[str] = []
        client = _client({SNAT_SETTINGS: _snat_mode(mode)}, calls)

        with pytest.raises(SourceNatModeError, match=said) as refused:
            await client.add_source_nat_rule({"target": "192.0.2.1"}, force=True)
        assert refused.value.status_code == 409
        assert "Nothing was written" in str(refused.value)
        with pytest.raises(SourceNatModeError):
            await client.update_source_nat_rule(RULE_ID, {"descr": "x"}, force=True)

        assert calls == [SNAT_SETTINGS, SNAT_SETTINGS]

    @pytest.mark.parametrize("mode", ["hybrid", "advanced"])
    async def test_modes_that_use_manual_rules_write(self, mode):
        calls: list[str] = []
        held = {"/api/firewall/source_nat/getRule/" + RULE_ID: {"rule": {"descr": "y"}}}
        client = _client({SNAT_SETTINGS: _snat_mode(mode), **held}, calls)

        await client.add_source_nat_rule({"target": "192.0.2.1"}, force=True)
        await client.update_source_nat_rule(RULE_ID, {"descr": "x"}, force=True)

        assert calls == [
            SNAT_SETTINGS,
            "/api/firewall/source_nat/addRule",
            SNAT_SETTINGS,
            f"/api/firewall/source_nat/getRule/{RULE_ID}",
            f"/api/firewall/source_nat/setRule/{RULE_ID}",
        ]

    async def test_a_mode_given_as_text_is_read_too(self):
        client = _client({SNAT_SETTINGS: {"filter": {"general": {"snat_mode": "automatic"}}}}, [])
        with pytest.raises(SourceNatModeError):
            await client.add_source_nat_rule({}, force=True)

    async def test_an_opnsense_without_the_settings_endpoint_is_not_checked(self):
        calls: list[str] = []
        client = _client({SNAT_SETTINGS: NO_SAVEPOINT}, calls)
        await client.add_source_nat_rule({}, force=True)
        assert calls == [SNAT_SETTINGS, "/api/firewall/source_nat/addRule"]

    async def test_another_failure_to_read_the_mode_writes_nothing(self):
        calls: list[str] = []
        refused = httpx.Response(403, json={"message": "no privilege"})
        client = _client({SNAT_SETTINGS: refused}, calls)
        with pytest.raises(OPNsenseAPIError) as caught:
            await client.add_source_nat_rule({}, force=True)
        assert not isinstance(caught.value, SourceNatModeError)
        assert calls == [SNAT_SETTINGS]

    async def test_deleting_a_rule_is_never_refused(self):
        """A rule saved in the wrong mode must stay removable."""
        calls: list[str] = []
        client = _client({SNAT_SETTINGS: _snat_mode("automatic")}, calls)
        await client.delete_source_nat_rule(RULE_ID, force=True)
        assert calls == [f"/api/firewall/source_nat/delRule/{RULE_ID}"]


class TestAdapterNatWrites:
    @staticmethod
    def _adapter(point: Any = POINT) -> tuple[Any, list[str]]:
        from app.adapters.opnsense.adapter import OPNsenseAdapter

        order: list[str] = []
        a = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
        a._api = MagicMock()

        async def restore_point() -> Any:
            order.append("restore_point")
            return point

        async def write(*_a: Any, **_k: Any) -> dict[str, Any]:
            order.append("write")
            return {"uuid": RULE_ID}

        async def load(**kw: Any) -> dict[str, Any]:
            order.append(f"load:{kw.get('restore_to')}")
            return {"status": "ok"}

        a._api.config_restore_point = AsyncMock(side_effect=restore_point)
        for name in (
            "add_source_nat_rule",
            "update_source_nat_rule",
            "delete_source_nat_rule",
            "add_port_forward_rule",
            "update_port_forward_rule",
            "delete_port_forward_rule",
        ):
            setattr(a._api, name, AsyncMock(side_effect=write))
        a._api.apply_source_nat_changes = AsyncMock(side_effect=load)
        a._api.apply_port_forward_changes = AsyncMock(side_effect=load)
        return a, order

    @pytest.mark.parametrize(
        "call",
        [
            lambda a: a.create_source_nat_rule({}),
            lambda a: a.update_source_nat_rule(RULE_ID, {}),
            lambda a: a.delete_source_nat_rule(RULE_ID),
            lambda a: a.create_port_forward({}),
            lambda a: a.update_port_forward(RULE_ID, {}),
            lambda a: a.delete_port_forward(RULE_ID),
        ],
    )
    async def test_every_nat_write_notes_where_to_go_back_before_writing(self, call):
        a, order = self._adapter()
        result = await call(a)
        assert result.success is True
        assert order == ["restore_point", "write", f"load:{POINT}"]

    async def test_a_source_nat_rule_opnsense_would_not_use_says_why(self):
        a, order = self._adapter()
        a._api.add_source_nat_rule = AsyncMock(
            side_effect=SourceNatModeError("source NAT is automatic", status_code=409)
        )
        result = await a.create_source_nat_rule({})
        assert result.success is False
        assert result.error == "source NAT is automatic"
        assert result.error_code == "CONFLICT"
        assert order == ["restore_point"]

    @pytest.mark.parametrize(
        "exc",
        [
            FirewallLockoutReverted("put the configuration back", adapter_id="x"),
            FirewallRestoreFailed(f"restore {BEFORE} by hand", adapter_id="x"),
            FirewallSavepointError("saved but not active"),
        ],
    )
    async def test_a_guarded_port_forward_load_is_shown_as_it_is(self, exc):
        a, _ = self._adapter()
        a._api.apply_port_forward_changes = AsyncMock(side_effect=exc)
        result = await a.create_port_forward({})
        assert result.success is False
        assert result.error == str(exc)

    async def test_port_forwards_are_read_in_the_d_nat_names(self):
        """d_nat's searchRule flattens the nested model (lab 26.7 row)."""
        a, _ = self._adapter()
        a._api.get_port_forward_rules = AsyncMock(
            return_value={
                "rows": [
                    {
                        "uuid": RULE_ID,
                        "disabled": "0",
                        "interface": "wan",
                        "protocol": "tcp",
                        "source.network": "192.0.2.20",
                        "source.port": "",
                        "destination.network": "wanip",
                        "destination.port": "8443",
                        "target": "192.0.2.50",
                        "local-port": "443",
                        "descr": "web",
                        "log": "1",
                    },
                    {"uuid": "off", "disabled": "1", "descr": "off"},
                ]
            }
        )
        result = await a.get_port_forwards()
        first, off = result.data["port_forwards"]
        assert first["enabled"] is True and off["enabled"] is False
        assert (first["source_net"], first["destination_net"]) == ("192.0.2.20", "wanip")
        assert (first["destination_port"], first["target_ip"]) == ("8443", "192.0.2.50")
        assert (first["target_port"], first["description"]) == ("443", "web")
        assert first["log"] is True and off["protocol"] == "tcp"


# --- Traffic shaper loads (2026-12-06) -----------------------------------------
#
# A shaper reload ran with no way back on any version: a pipe of a few Kbit/s on
# traffic that includes FreeSDN's own connections slows them until the firewall
# no longer answers in time, and OPNsense has no rollback timer for the shaper.

SHAPER_LOAD = "/api/trafficshaper/service/reconfigure"
G_SHAPER_LOAD = f"guard {SHAPER_LOAD}"
SHAPER_ID = "5f0c6a52-1b7e-4f8d-9d1e-2a3b4c5d6e7f"


class TestShaperLoadsAreGuarded:
    async def test_a_shaper_change_that_lets_freesdn_in_stays_loaded(self, monkeypatch):
        probes = _probe(monkeypatch, [True])
        calls: list[str] = []
        client = _client({SHAPER_LOAD: {"status": "ok"}}, calls)

        out = await client.apply_shaper_changes(force=True, restore_to=POINT)

        assert out == {"status": "ok"}
        assert _no_keepalive(calls) == [G_SHAPER_LOAD]
        assert probes == [1]

    async def test_a_shaper_change_that_cuts_freesdn_off_is_put_back(self, monkeypatch):
        probes = _probe(monkeypatch, [False, True])
        calls: list[str] = []
        client = _client({SHAPER_LOAD: {"status": "ok"}, REVERT: {"status": "reverted"}}, calls)

        with pytest.raises(FirewallLockoutReverted, match="traffic shaper") as caught:
            await client.apply_shaper_changes(force=True, restore_to=POINT)

        # The put-back reloads the shaper (ipfw), not the filter (pf).
        assert _no_keepalive(calls) == [G_SHAPER_LOAD, G_REVERT, G_SHAPER_LOAD]
        assert "previous traffic shaper settings" in str(caught.value)
        assert probes == [1, 1]

    async def test_a_shaper_put_back_that_fails_says_how_to_undo_it(self, monkeypatch):
        _probe(monkeypatch, [False, False])
        calls: list[str] = []
        client = _client({SHAPER_LOAD: {"status": "ok"}, REVERT: {"status": "reverted"}}, calls)

        with pytest.raises(FirewallRestoreFailed) as caught:
            await client.apply_shaper_changes(force=True, restore_to=POINT)

        assert BEFORE in str(caught.value) and "traffic shaper" in str(caught.value)

    async def test_no_shaper_load_without_a_way_back(self, monkeypatch):
        probes = _probe(monkeypatch, [True])
        calls: list[str] = []
        client = _client({}, calls)

        with pytest.raises(FirewallSavepointError, match="saved but not active"):
            await client.apply_shaper_changes(force=True)

        assert calls == [] and probes == []

    async def test_a_rule_put_back_still_reloads_the_filter(self, monkeypatch):
        """The rule guard's put-back is unchanged by the shaper's."""
        _probe(monkeypatch, [False, True])
        calls: list[str] = []
        client = _client({DNAT_LOAD: {"status": "ok"}, REVERT: {"status": "reverted"}}, calls)

        with pytest.raises(FirewallLockoutReverted, match="new rules"):
            await client.apply_port_forward_changes(force=True, restore_to=POINT)

        assert _no_keepalive(calls)[-1] == G_LOAD


class TestAdapterShaperWrites:
    @staticmethod
    def _adapter(point: Any = POINT) -> tuple[Any, list[str]]:
        from app.adapters.opnsense.adapter import OPNsenseAdapter

        order: list[str] = []
        a = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
        a._api = MagicMock()

        async def restore_point() -> Any:
            order.append("restore_point")
            return point

        async def write(*_a: Any, **_k: Any) -> dict[str, Any]:
            order.append("write")
            return {"uuid": SHAPER_ID, "result": "saved"}

        async def load(**kw: Any) -> dict[str, Any]:
            order.append(f"load:{kw.get('restore_to')}")
            return {"status": "ok"}

        a._api.config_restore_point = AsyncMock(side_effect=restore_point)
        for kind in ("pipe", "queue", "rule"):
            for verb in ("add", "update", "delete"):
                setattr(a._api, f"{verb}_shaper_{kind}", AsyncMock(side_effect=write))
        a._api.apply_shaper_changes = AsyncMock(side_effect=load)
        return a, order

    @pytest.mark.parametrize(
        "call",
        [
            lambda a: a.create_shaper_pipe({"description": "p", "bandwidth": 10}),
            lambda a: a.update_shaper_pipe(SHAPER_ID, {"bandwidth": 20}),
            lambda a: a.delete_shaper_pipe(SHAPER_ID),
            lambda a: a.create_shaper_queue({"description": "q", "pipe": SHAPER_ID}),
            lambda a: a.update_shaper_queue(SHAPER_ID, {"weight": 70}),
            lambda a: a.delete_shaper_queue(SHAPER_ID),
            lambda a: a.create_shaper_rule({"description": "r", "target": SHAPER_ID}),
            lambda a: a.update_shaper_rule(SHAPER_ID, {"enabled": "0"}),
            lambda a: a.delete_shaper_rule(SHAPER_ID),
        ],
    )
    async def test_every_shaper_write_notes_where_to_go_back_before_writing(self, call):
        a, order = self._adapter()
        result = await call(a)
        assert result.success is True, result.error
        assert order == ["restore_point", "write", f"load:{POINT}"]

    async def test_a_put_back_shaper_change_says_so(self):
        a, _order = self._adapter()
        a._api.apply_shaper_changes = AsyncMock(
            side_effect=FirewallLockoutReverted(
                "The new traffic shaper settings would have cut FreeSDN off", adapter_id="opnsense"
            )
        )
        result = await a.update_shaper_pipe(SHAPER_ID, {"bandwidth": 1})
        assert result.success is False
        assert "would have cut FreeSDN off" in str(result.error)


class TestTooSlowIsCutOff:
    """Lab, 2026-12-06: with a 1 Kbit/s pipe on FreeSDN's inbound traffic one status
    read over a new connection still answered in about 8 s, so the guard kept the
    change while FreeSDN's next requests timed out."""

    async def test_a_shaper_load_gives_the_probe_a_deadline_from_a_read_before_it(
        self, monkeypatch
    ):
        deadlines: list[float | None] = []

        async def _answers(self: OPNsenseClient, *, deadline: float | None = None) -> bool:
            deadlines.append(deadline)
            return True

        monkeypatch.setattr(OPNsenseClient, "_answers_on_a_new_connection", _answers)
        calls: list[str] = []
        client = _client({SHAPER_LOAD: {"status": "ok"}}, calls)

        await client.apply_shaper_changes(force=True, restore_to=POINT)

        # One read on a new connection before the load sets the yardstick.
        assert calls[0] == G_STATUS and _no_keepalive(calls) == [G_SHAPER_LOAD]
        assert deadlines == [client_module._SLOW_PROBE_FLOOR_SECONDS]

    async def test_a_rule_load_has_no_deadline(self, monkeypatch):
        deadlines: list[float | None] = []

        async def _answers(self: OPNsenseClient, *, deadline: float | None = None) -> bool:
            deadlines.append(deadline)
            return True

        monkeypatch.setattr(OPNsenseClient, "_answers_on_a_new_connection", _answers)
        client = _client({DNAT_LOAD: {"status": "ok"}}, [])
        await client.apply_port_forward_changes(force=True, restore_to=POINT)
        assert deadlines == [None]

    async def test_an_answer_after_the_deadline_is_no_answer(self, monkeypatch):
        async def slow_status(self: OPNsenseClient) -> dict[str, Any]:
            await asyncio.sleep(0.2)
            return {"status": "ok"}

        monkeypatch.setattr(OPNsenseClient, "get_system_status", slow_status)
        client = _client({}, [])
        assert await client._answers_on_a_new_connection(deadline=0.05) is False
        assert await client._answers_on_a_new_connection(deadline=1.0) is True

    async def test_the_deadline_scales_with_a_slow_link(self, monkeypatch):
        async def status(self: OPNsenseClient) -> dict[str, Any]:
            await asyncio.sleep(0.02)
            return {"status": "ok"}

        monkeypatch.setattr(OPNsenseClient, "get_system_status", status)
        monkeypatch.setattr(client_module, "_SLOW_PROBE_FLOOR_SECONDS", 0.01)
        client = _client({}, [])
        deadline = await client._slow_probe_deadline()
        assert deadline >= client_module._SLOW_PROBE_FACTOR * 0.02


class TestASlowPipeIsRefused:
    """Lab, 2026-12-06: under a 1 Kbit/s pipe the guard put the old shaper
    configuration back but its reload request never got through, so the firewall
    stayed out of reach. FreeSDN does not make a pipe that slow."""

    @pytest.mark.parametrize(("bandwidth", "metric"), [(1, "Kbit"), (63, "Kbit")])
    def test_a_pipe_below_the_floor_is_refused(self, bandwidth: int, metric: str) -> None:
        from pydantic import ValidationError

        from app.modules.firewall.schemas import ShaperPipeRequest

        with pytest.raises(ValidationError, match="Check the unit"):
            ShaperPipeRequest(bandwidth=bandwidth, bandwidth_metric=metric)

    @pytest.mark.parametrize(("bandwidth", "metric"), [(64, "Kbit"), (1, "Mbit"), (1, "Gbit")])
    def test_a_pipe_at_or_above_the_floor_is_made(self, bandwidth: int, metric: str) -> None:
        from app.modules.firewall.schemas import SHAPER_PIPE_FLOOR_KBIT, ShaperPipeRequest

        pipe = ShaperPipeRequest(bandwidth=bandwidth, bandwidth_metric=metric)
        assert pipe.bandwidth == bandwidth
        assert SHAPER_PIPE_FLOOR_KBIT == 64

    def test_the_default_unit_is_kbit_so_a_bare_1_is_refused(self) -> None:
        from pydantic import ValidationError

        from app.modules.firewall.schemas import ShaperPipeRequest

        with pytest.raises(ValidationError):
            ShaperPipeRequest(bandwidth=1)
