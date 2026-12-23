# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Tests for the firewall/gateway health monitor transition logic.

Pure (no DB, no network): _fw_transitions decides which firewall.event.* fire
given a prev snapshot vs the current reading — IDS-critical by signature SET (no
re-alert on re-trigger), WAN up/down by per-gateway status, and reachability.
"""
from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.tasks import firewall_monitor
from app.tasks.firewall_monitor import _fw_snapshot, _fw_transitions, _read_current


def _gw():
    return SimpleNamespace(id=uuid.uuid4(), name="edge-fw", vendor="opnsense", host="10.0.0.1", org_id=uuid.uuid4())


def _types(evs) -> set[str]:
    return {e.event_type for e in evs}


class TestFirewallTransitions:
    def test_ids_critical_new_signature(self) -> None:
        prev = {"reachable": True, "gateways": {}, "critical_sids": ["2001219"]}
        cur = {"gateways": {}, "critical_sids": ["2001219", "2100498"]}
        evs = _fw_transitions(prev, cur, True, _gw())
        assert "firewall.event.ids_critical" in _types(evs)
        ev = next(e for e in evs if e.event_type == "firewall.event.ids_critical")
        assert ev.payload["new_signatures"] == ["2100498"] and ev.payload["count"] == 1

    def test_ids_critical_carries_source_ips(self) -> None:
        # The event must carry the attacker source IPs so a Connection can
        # auto-respond (ids_critical → firewall.block_ip).
        prev = {"reachable": True, "gateways": {}, "critical_sids": []}
        cur = {
            "gateways": {}, "critical_sids": ["2100498"],
            "critical_src_ips": ["203.0.113.7", "198.51.100.9"],
            # Newest first: the first alert of a signature not told of yet (E216).
            "critical_alerts": [("2001219", "192.0.2.4"), ("2100498", "203.0.113.7")],
        }
        ev = next(
            e for e in _fw_transitions(prev, cur, True, _gw())
            if e.event_type == "firewall.event.ids_critical"
        )
        assert ev.payload["source_ips"] == ["198.51.100.9", "203.0.113.7"]  # sorted
        assert ev.payload["source_ip"] == "203.0.113.7"  # convenience: the newest new one

    def test_ids_no_realert_on_same_signature(self) -> None:
        prev = {"reachable": True, "gateways": {}, "critical_sids": ["2001219"]}
        cur = {"gateways": {}, "critical_sids": ["2001219"]}
        assert _fw_transitions(prev, cur, True, _gw()) == []

    def test_wan_down_edge(self) -> None:
        prev = {"reachable": True, "gateways": {"WAN": "up"}, "critical_sids": []}
        cur = {"gateways": {"WAN": "down"}, "critical_sids": []}
        assert "firewall.event.wan_down" in _types(_fw_transitions(prev, cur, True, _gw()))

    def test_wan_recovery_edge(self) -> None:
        prev = {"reachable": True, "gateways": {"WAN": "down"}, "critical_sids": []}
        cur = {"gateways": {"WAN": "up"}, "critical_sids": []}
        assert "firewall.event.wan_up" in _types(_fw_transitions(prev, cur, True, _gw()))

    def test_no_event_on_steady_down(self) -> None:
        prev = {"reachable": True, "gateways": {"WAN": "down"}, "critical_sids": []}
        cur = {"gateways": {"WAN": "down"}, "critical_sids": []}
        assert _fw_transitions(prev, cur, True, _gw()) == []

    def test_unreachable_then_online(self) -> None:
        evs = _fw_transitions({"reachable": True}, None, False, _gw())
        assert _types(evs) == {"firewall.event.gateway_unreachable"}
        evs2 = _fw_transitions({"reachable": False}, {"gateways": {}, "critical_sids": []}, True, _gw())
        assert "firewall.event.gateway_online" in _types(evs2)

    def test_events_carry_org_and_source(self) -> None:
        gw = _gw()
        evs = _fw_transitions({"reachable": True, "gateways": {"WAN": "up"}}, {"gateways": {"WAN": "down"}}, True, gw)
        e = evs[0]
        assert str(e.organization_id) == str(gw.org_id) and e.source == "firewall"

    def test_snapshot_shape(self) -> None:
        assert _fw_snapshot(False, None) == {"reachable": False}
        snap = _fw_snapshot(True, {"gateways": {"WAN": "up"}, "critical_sids": ["1"]})
        assert snap["reachable"] is True and snap["gateways"] == {"WAN": "up"} and snap["critical_sids"] == ["1"]

    def test_a_signal_that_was_not_read_keeps_what_the_last_poll_knew(self) -> None:
        """E118: a WAN still down and a signature still firing were alerted again after
        every read that failed and every time the gateway had been away."""
        known = {"reachable": True, "gateways": {"WAN": "down"}, "critical_sids": ["1"]}
        now = {"gateways": {"WAN": "down"}, "critical_sids": ["1"], "critical_src_ips": []}

        for reachable, cur in ((True, {"gateways": None, "critical_sids": None}), (False, None)):
            between = _fw_snapshot(reachable, cur, known)
            assert between == {**known, "reachable": reachable}
            again = _types(_fw_transitions(between, now, True, _gw()))
            assert again <= {"firewall.event.gateway_online"}

    def test_a_signal_that_was_read_replaces_the_last_one(self) -> None:
        """E118: an empty answer is an answer."""
        known = {"reachable": True, "gateways": {"WAN": "down"}, "critical_sids": ["1"]}
        cur = {"gateways": {}, "critical_sids": []}
        assert _fw_snapshot(True, cur, known) == {"reachable": True, **cur}


class TestReadCurrentTimeout:
    """A gateway that connects but then stalls a read must not hang the whole
    poll cycle — each read is bounded by ``_READ_TIMEOUT`` and a timeout is
    swallowed (that signal is skipped, reachability still applies)."""

    @pytest.mark.asyncio
    async def test_hung_read_times_out_and_degrades(self, monkeypatch) -> None:
        monkeypatch.setattr(firewall_monitor, "_READ_TIMEOUT", 0.05)

        class _Hang:
            async def get_gateway_status(self):
                await asyncio.sleep(1.0)  # exceeds patched timeout

            async def get_ids_alerts(self):
                await asyncio.sleep(1.0)

        cur = await _read_current(_Hang())
        # Both reads timed out → suppressed → "not read" (E118: they were "no WAN is
        # down" and "no signature fires"); no exception escapes.
        assert cur == {"gateways": None, "critical_sids": None}

    @pytest.mark.asyncio
    async def test_normal_reads_populate(self, monkeypatch) -> None:
        monkeypatch.setattr(firewall_monitor, "_READ_TIMEOUT", 5.0)

        class _OK:
            async def get_gateway_status(self):
                return SimpleNamespace(
                    success=True, data={"gateways": [{"name": "WAN", "status": "up"}]}
                )

            async def get_ids_alerts(self):
                return SimpleNamespace(
                    success=True,
                    data={"alerts": [
                        {"alert_sid": "111", "severity": "critical"},
                        {"alert_sid": "222", "severity": "low"},
                    ]},
                )

        cur = await _read_current(_OK())
        assert cur["gateways"] == {"WAN": "up"}
        assert cur["critical_sids"] == ["111"]

    async def test_suricatas_most_severe_alert_is_critical(self, monkeypatch) -> None:
        """E216: an OPNsense alert's row names no severity, its rule's class does, so the
        "critical IDS alert" event never came from an OPNsense."""
        from app.adapters.opnsense import adapter as adapter_module
        from app.adapters.opnsense.adapter import OPNsenseAdapter

        monkeypatch.setattr(adapter_module, "_IDS_RULE_SEVERITY", {}, raising=False)
        classes = {"2006446": "web-application-attack", "2001219": "attempted-recon"}
        adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
        adapter._api = AsyncMock()
        adapter._api.get_ids_alerts.return_value = {
            "rows": [
                {"alert": "sql", "alert_sid": 2006446, "src_ip": "198.51.100.77"},
                {"alert": "ssh", "alert_sid": 2001219, "src_ip": "198.51.100.41"},
            ]
        }
        adapter._api.get_ids_rule.side_effect = lambda sid: {"classtype": classes[sid]}

        class _Box:
            get_ids_alerts = staticmethod(adapter.get_ids_alerts)

        cur = await _read_current(_Box())
        assert cur["critical_sids"] == ["2006446"]
        assert cur["critical_src_ips"] == ["198.51.100.77"]

    async def test_only_critical_alerts_of_the_last_hour_are_told_of(self) -> None:
        """E216: a firewall lists its last 500 alerts, days of them. At the first poll after
        an update every one was new, and the event's address, which a Connection blocks, was
        the first of all of them in text order."""

        def alert(sid: str, source_ip: str, minutes_ago: float | None) -> dict:
            row = {"alert_sid": sid, "severity": "critical", "source_ip": source_ip}
            if minutes_ago is not None:
                at = datetime.now(timezone(timedelta(hours=1))) - timedelta(minutes=minutes_ago)
                row["timestamp"] = at.strftime("%Y-%m-%dT%H:%M:%S.%f%z")
            return row

        def box(*alerts: dict) -> SimpleNamespace:
            answer = SimpleNamespace(success=True, data={"alerts": list(alerts)})
            return SimpleNamespace(get_ids_alerts=AsyncMock(return_value=answer))

        old = [alert("111", "192.0.2.1", 4000), alert("222", "192.0.2.2", 61)]
        before = await _read_current(box(*old))
        assert _fw_transitions({"reachable": True}, before, True, _gw()) == []

        new = [alert("333", "198.51.100.9", 20), alert("333", "203.0.113.7", 5)]
        cur = await _read_current(box(alert("444", "192.0.2.4", None), *old, *new))
        (event,) = _fw_transitions({"reachable": True}, cur, True, _gw())
        # One that does not say when it was counts as new, after those that do.
        assert event.payload["new_signatures"] == ["333", "444"]
        assert event.payload["source_ips"] == ["192.0.2.4", "198.51.100.9", "203.0.113.7"]
        assert event.payload["source_ip"] == "203.0.113.7"

    async def test_an_alert_raised_during_a_long_outage_is_told_of_after_it(self) -> None:
        """E216: with a fixed hour, an attack of two hours ago was never told of when FreeSDN
        could not read the firewall for three."""

        def box(minutes_ago: float) -> SimpleNamespace:
            at = datetime.now(UTC) - timedelta(minutes=minutes_ago)
            row = {"alert_sid": "111", "severity": "critical", "timestamp": at.isoformat()}
            answer = SimpleNamespace(success=True, data={"alerts": [row]})
            return SimpleNamespace(get_ids_alerts=AsyncMock(return_value=answer))

        read_at = (datetime.now(UTC) - timedelta(hours=3)).isoformat()
        seen = {"reachable": True, "critical_sids": [], "alerts_read_at": read_at}
        down = _fw_snapshot(False, None, seen)
        for minutes_ago, told in ((120, {"firewall.event.ids_critical"}), (200, set())):
            cur = await _read_current(box(minutes_ago), None, down.get("alerts_read_at"))
            events = _fw_transitions({**down, "reachable": True}, cur, True, _gw())
            assert _types(events) == told
        assert _fw_snapshot(True, cur, down)["alerts_read_at"] > read_at

    @pytest.mark.parametrize("ahead", [-5, 5], ids=["behind", "ahead"])
    async def test_an_alerts_age_is_by_the_firewalls_own_clock(self, ahead: int) -> None:
        """E216: a firewall whose clock is hours off wrote alerts that looked too old to
        tell of, or days-old ones that looked new."""
        from app.adapters.opnsense.adapter import OPNsenseAdapter

        zone = timezone(timedelta(hours=1))
        box_now = datetime.now(zone) + timedelta(hours=ahead)

        def alert(sid: str, minutes_ago: float) -> dict:
            at = box_now - timedelta(minutes=minutes_ago)
            return {
                "alert_sid": sid,
                "severity": "critical",
                "timestamp": at.strftime("%Y-%m-%dT%H:%M:%S.%f%z"),
            }

        adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
        adapter._api = AsyncMock()
        adapter._api.get_system_time.return_value = {
            "datetime": box_now.strftime("%a %b %d %H:%M:%S CET %Y")
        }
        adapter._api.get_gateway_status.side_effect = RuntimeError("not asked here")
        answer = SimpleNamespace(success=True, data={"alerts": [alert("1", 5), alert("2", 90)]})
        adapter.get_ids_alerts = AsyncMock(return_value=answer)  # type: ignore[method-assign]
        cur = await _read_current(adapter)
        assert cur["critical_sids"] == ["1"]

    def test_an_outage_does_not_make_told_alerts_new(self) -> None:
        """E216: a poll that did not reach the firewall forgot the signatures told of."""
        cur = {"gateways": {}, "critical_sids": ["111"], "alert_sids": ["111"]}
        told = _fw_snapshot(True, cur, {"reachable": True})
        down = _fw_snapshot(False, None, told)
        assert "firewall.event.ids_critical" not in _types(_fw_transitions(down, cur, True, _gw()))

    async def test_a_signature_told_of_is_not_told_of_again(self) -> None:
        """E216: its rule could not be looked up in one poll (or the alerts could not be
        read), so it is not critical there. The poll after that must not tell of it, and
        block its address, once more. Gone from the log, it is new when it comes back."""

        class _Box:
            def __init__(self, *alerts: tuple[str, str], ok: bool = True) -> None:
                rows = [{"alert_sid": sid, "severity": severity} for sid, severity in alerts]
                self.answer = SimpleNamespace(success=ok, error="refused", data={"alerts": rows})

            async def get_ids_alerts(self) -> SimpleNamespace:
                return self.answer

        async def poll(prev: dict, box: _Box) -> tuple[set[str], dict]:
            cur = await _read_current(box)
            return _types(_fw_transitions(prev, cur, True, _gw())), _fw_snapshot(True, cur, prev)

        told, seen = await poll({"reachable": True}, _Box(("111", "critical")))
        assert told == {"firewall.event.ids_critical"}
        for box in (_Box(("111", "medium")), _Box(ok=False), _Box(("111", "critical"))):
            told, seen = await poll(seen, box)
            assert told == set()
        told, seen = await poll(seen, _Box(("222", "low")))
        assert told == set()
        told, seen = await poll(seen, _Box(("111", "critical")))
        assert told == {"firewall.event.ids_critical"}
