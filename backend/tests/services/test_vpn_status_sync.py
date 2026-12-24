# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A saved VPN connection shows what its tunnel daemon says.

Found on the lab (2026-12-06): FreeSDN's own OpenVPN client, imported from a lab
OPNsense export, came up in two seconds and OPNsense listed its session, yet the
connection's record said "connecting" for good. The two-minute sync wrote the
daemons' list into the table BY DISPLAY NAME ("OpenVPN (ovpn-<id>)", the wg
interface, "Tailscale (<tailnet>)"), names no user ever chose: each live tunnel got
a new record with no organization, which nobody sees, and the user's record was
never touched. ``sync_live_connections`` now asks each daemon about each saved
connection by the name FreeSDN gave it.

Fixing that exposed the health check: it pings each connection's endpoint with
``tailscale ping``, which fails for a plain OpenVPN or WireGuard endpoint, and
turned every such connection that was "connected" into "error" with a down alert;
the sync would have turned it back two minutes later, every cycle. For tunnel types
the daemon decides now, and the sync sends their down and restored alerts.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import func, select

from app.models.core import Organization
from app.models.vpn import VPNConnectionRecord
from app.services import vpn_alerts, vpn_integration
from app.services.vpn_integration import PersistentVPNService


class _Daemons:
    """The tunnel daemons: per connection for OpenVPN and WireGuard (by the name
    FreeSDN gives them), one each for Tailscale and NetBird."""

    def __init__(self) -> None:
        self.asked: list[str] = []
        self.ovpn: dict[str, str] = {}
        self.wg: dict[str, str] = {}
        self.tailscale = SimpleNamespace(
            get_status=AsyncMock(return_value=SimpleNamespace(backend_state="Running"))
        )
        self.netbird = SimpleNamespace(get_status=AsyncMock(return_value={"connected": True}))
        self.reasons: dict[str, str] = {}
        self.openvpn = SimpleNamespace(
            get_status=AsyncMock(side_effect=self._ovpn),
            get_reason=AsyncMock(side_effect=lambda name: self.reasons.get(name)),
        )
        self.wg_stats: dict[str, Any] = {}
        self.wireguard = SimpleNamespace(
            get_status=AsyncMock(side_effect=self._wg),
            get_reason=AsyncMock(side_effect=lambda iface: self.reasons.get(iface)),
            get_interface_status=AsyncMock(side_effect=lambda i: self.wg_stats.get(i)),
        )

    async def _ovpn(self, name: str) -> dict[str, Any]:
        self.asked.append(name)
        return {"name": name, "status": self.ovpn.get(name, "not_configured")}

    async def _wg(self, iface: str) -> dict[str, Any]:
        self.asked.append(iface)
        return {"name": iface, "status": self.wg.get(iface, "not_configured")}


@pytest.fixture
def daemons(monkeypatch: pytest.MonkeyPatch) -> _Daemons:
    d = _Daemons()
    monkeypatch.setattr(vpn_integration, "get_vpn_manager", lambda: d)
    return d


@pytest.fixture
def alerts(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    a = SimpleNamespace(on_connection_down=AsyncMock(), on_connection_restored=AsyncMock())
    monkeypatch.setattr(vpn_alerts, "VPNAlertService", lambda _session: a)
    return a


async def _org(db: Any) -> Organization:
    org = Organization(name="Sync Org", slug=f"sync-{uuid4().hex[:8]}")
    db.add(org)
    await db.flush()
    return org


async def _conn(db: Any, org: Organization, vpn_type: str, status: str, **kw: Any):
    rec = VPNConnectionRecord(
        name=kw.pop("name", f"{vpn_type} office"),
        vpn_type=vpn_type,
        status=status,
        organization_id=org.id,
        **kw,
    )
    db.add(rec)
    await db.flush()
    return rec


async def _orgless(db: Any) -> int:
    return int(
        (
            await db.execute(
                select(func.count())
                .select_from(VPNConnectionRecord)
                .where(VPNConnectionRecord.organization_id.is_(None))
            )
        ).scalar_one()
    )


async def test_the_users_openvpn_record_shows_the_tunnel_up(db_session, daemons, alerts) -> None:
    org = await _org(db_session)
    rec = await _conn(db_session, org, "openvpn", "connecting", name="lab-opnsense-ovpn")
    daemons.ovpn[f"ovpn-{rec.id.hex}"] = "connected"
    orgless = await _orgless(db_session)

    assert await PersistentVPNService.sync_live_connections(db_session) >= 1

    assert (rec.status, rec.connected_at is not None) == ("connected", True)
    assert await _orgless(db_session) == orgless  # no record of nobody's
    alerts.on_connection_down.assert_not_awaited()
    alerts.on_connection_restored.assert_not_awaited()  # a first connect is no restore


async def test_wireguard_is_asked_by_its_interface_and_the_shared_daemons_once(
    db_session, daemons, alerts
) -> None:
    org, other = await _org(db_session), await _org(db_session)
    wg = await _conn(db_session, org, "wireguard", "connecting")
    daemons.wg[f"wg{wg.id.hex[:12]}"] = "connected"
    tailnets = [await _conn(db_session, o, "tailscale", "connecting") for o in (org, other)]
    mesh = await _conn(db_session, org, "netbird", "connecting")

    assert await PersistentVPNService.sync_live_connections(db_session) >= 4

    assert [r.status for r in (wg, *tailnets, mesh)] == ["connected"] * 4
    assert daemons.tailscale.get_status.await_count == 1
    assert daemons.netbird.get_status.await_count == 1


async def test_a_drop_alerts_once_and_its_return_is_a_restore(db_session, daemons, alerts) -> None:
    org = await _org(db_session)
    rec = await _conn(
        db_session, org, "openvpn", "connected", connected_at=datetime(2026, 12, 6, tzinfo=UTC)
    )
    name = f"ovpn-{rec.id.hex}"

    daemons.ovpn[name] = "connecting"  # the daemon lost the server and retries
    await PersistentVPNService.sync_live_connections(db_session)
    await PersistentVPNService.sync_live_connections(db_session)
    assert (rec.status, rec.connected_at) == ("connecting", None)
    alerts.on_connection_down.assert_awaited_once()
    assert "connecting" in alerts.on_connection_down.await_args.args[1]
    assert "down_alert_at" in rec.extra_data

    daemons.ovpn[name] = "connected"
    await PersistentVPNService.sync_live_connections(db_session)
    assert rec.status == "connected"
    alerts.on_connection_restored.assert_awaited_once()
    assert "down_alert_at" not in rec.extra_data


async def test_why_an_openvpn_tunnel_is_not_up_is_on_the_record(
    db_session, daemons, alerts
) -> None:
    """The lab case: a config openvpn could not use said "connecting" and nothing else."""
    org = await _org(db_session)
    rec = await _conn(db_session, org, "openvpn", "connecting", extra_data={"keep": 1})
    name = f"ovpn-{rec.id.hex}"
    daemons.ovpn[name] = "connecting"
    daemons.reasons[name] = "RESOLVE: Cannot resolve host address: 10.250.0.11:udp"

    await PersistentVPNService.sync_live_connections(db_session)
    assert rec.status == "connecting"
    assert rec.extra_data == {"keep": 1, "tunnel_reason": daemons.reasons[name]}

    daemons.ovpn[name] = "connected"
    await PersistentVPNService.sync_live_connections(db_session)
    assert (rec.status, rec.extra_data) == ("connected", {"keep": 1})


async def test_why_a_wireguard_tunnel_is_not_up_is_on_the_record(
    db_session, daemons, alerts
) -> None:
    org = await _org(db_session)
    rec = await _conn(db_session, org, "wireguard", "connecting")
    iface = f"wg{rec.id.hex[:12]}"
    daemons.wg[iface] = "disconnected"
    daemons.reasons[iface] = "A key in the configuration is not a valid WireGuard key"

    await PersistentVPNService.sync_live_connections(db_session)
    assert rec.status == "error"
    assert rec.extra_data == {"tunnel_reason": daemons.reasons[iface]}

    daemons.wg[iface] = "connected"
    await PersistentVPNService.sync_live_connections(db_session)
    assert rec.status == "connected"
    assert "tunnel_reason" not in (rec.extra_data or {})


async def test_a_daemon_that_stopped_is_an_error_not_a_user_disconnect(
    db_session, daemons, alerts
) -> None:
    org = await _org(db_session)
    rec = await _conn(db_session, org, "wireguard", "connected")
    daemons.wg[f"wg{rec.id.hex[:12]}"] = "disconnected"

    await PersistentVPNService.sync_live_connections(db_session)

    assert rec.status == "error"
    alerts.on_connection_down.assert_awaited_once()


async def test_what_the_user_disconnected_and_what_cannot_be_asked_stay(
    db_session, daemons, alerts
) -> None:
    org = await _org(db_session)
    off = await _conn(db_session, org, "openvpn", "disconnected", name="off")
    daemons.ovpn[f"ovpn-{off.id.hex}"] = "connected"  # still tearing down
    ts = await _conn(db_session, org, "tailscale", "connected")
    daemons.tailscale.get_status.return_value = SimpleNamespace(backend_state="Error")
    other = await _conn(db_session, org, "ipsec", "connecting")

    await PersistentVPNService.sync_live_connections(db_session)

    assert f"ovpn-{off.id.hex}" not in daemons.asked
    assert (off.status, ts.status, other.status) == ("disconnected", "connected", "connecting")
    alerts.on_connection_down.assert_not_awaited()


@pytest.mark.parametrize("status", ["not_configured", "disconnected"])
async def test_a_netbird_node_that_somebody_connected_is_up(
    db_session, daemons, alerts, status: str
) -> None:
    """E866: connected outside FreeSDN its record stayed as it was for good, and every health
    check of the working mesh said "not up". Its Disconnect takes the node down, so one that
    is up was connected since. A node that is down leaves the record alone."""
    org = await _org(db_session)
    rec = await _conn(db_session, org, "netbird", status)

    daemons.netbird.get_status.return_value = {"connected": False, "management_state": "Idle"}
    await PersistentVPNService.sync_live_connections(db_session)
    assert rec.status == status

    daemons.netbird.get_status.return_value = {"connected": True}
    await PersistentVPNService.sync_live_connections(db_session)

    assert (rec.status, rec.connected_at is not None) == ("connected", True)
    alerts.on_connection_down.assert_not_awaited()
    alerts.on_connection_restored.assert_not_awaited()


async def test_a_record_of_no_organization_is_not_touched(db_session, daemons, alerts) -> None:
    rec = VPNConnectionRecord(name=f"stray {uuid4().hex[:6]}", vpn_type="netbird", status="error")
    db_session.add(rec)
    await db_session.flush()

    await PersistentVPNService.sync_live_connections(db_session)

    assert rec.status == "error"


# ── the health check's ping ───────────────────────────────────────


_AS_IT_WAS: Any = object()


def _run_health_check(
    monkeypatch: pytest.MonkeyPatch, conn: Any, latency: float | None, later: Any = _AS_IT_WAS
):
    """``later``: the record as the check finds it after the ping, None when it is gone."""
    from app.core import redis_client
    from app.tasks import vpn as vpn_task

    class _Result:
        def scalars(self) -> Any:
            return SimpleNamespace(all=lambda: [conn])

    class _Session:
        execute = AsyncMock(return_value=_Result())
        scalar = AsyncMock(return_value=conn if later is _AS_IT_WAS else later)
        commit = AsyncMock()
        rollback = AsyncMock()

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

    alerts = SimpleNamespace(
        on_connection_down=AsyncMock(),
        on_connection_restored=AsyncMock(),
        on_health_degraded=AsyncMock(),
    )
    lock = SimpleNamespace(set=lambda *_a, **_k: True, delete=lambda *_a: None, close=lambda: None)
    monkeypatch.setattr(vpn_task, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(vpn_task, "_get_logdb", lambda: _Session)
    monkeypatch.setattr(redis_client, "get_sync_redis", lambda: lock)
    monkeypatch.setattr(vpn_alerts, "VPNAlertService", lambda _session: alerts)
    recorded = AsyncMock()
    ts_ping, icmp = AsyncMock(return_value=latency), AsyncMock(return_value=latency)
    monkeypatch.setattr(PersistentVPNService, "record_health_check", recorded)
    monkeypatch.setattr(vpn_integration.TailscaleService, "ping", ts_ping)
    monkeypatch.setattr(vpn_integration, "icmp_ping", icmp)
    out = vpn_task.check_vpn_health.run()
    assert out["checked"] == (1 if later is _AS_IT_WAS else 0)
    alerts.recorded, alerts.ts_ping, alerts.icmp_ping = recorded, ts_ping, icmp
    return alerts


def _record(vpn_type: str, status: str) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid4(),
        name="office",
        vpn_type=vpn_type,
        status=status,
        endpoint="192.0.2.11",  # TEST-NET-1; the ping is faked
        remote_ip=None,
        extra_data={},
        latency_ms=None,
        rx_bytes=0,
        tx_bytes=0,
        connected_at=datetime(2026, 12, 6, tzinfo=UTC),
    )


@pytest.mark.parametrize("vpn_type", sorted(vpn_integration.DAEMON_STATUS_VPN_TYPES))
def test_an_unanswered_ping_does_not_take_a_tunnel_down(
    monkeypatch: pytest.MonkeyPatch, vpn_type: str
) -> None:
    conn = _record(vpn_type, "connected")
    alerts = _run_health_check(monkeypatch, conn, None)
    assert conn.status == "connected"
    alerts.on_connection_down.assert_not_awaited()


@pytest.mark.parametrize("vpn_type", sorted(vpn_integration.DAEMON_STATUS_VPN_TYPES))
def test_an_answered_ping_does_not_announce_a_restore(
    monkeypatch: pytest.MonkeyPatch, vpn_type: str
) -> None:
    """It fired "restored" every cycle for a tunnel that was not "connected"."""
    conn = _record(vpn_type, "connecting")
    alerts = _run_health_check(monkeypatch, conn, 12.0)
    assert conn.status == "connecting"
    alerts.on_connection_restored.assert_not_awaited()


def test_the_ping_still_decides_for_other_types(monkeypatch: pytest.MonkeyPatch) -> None:
    """The control: a type whose status no daemon tells still goes down and up with the
    address inside its tunnel."""
    down = _record("ipsec", "connected")
    down.remote_ip = "10.20.0.1"
    _run_health_check(monkeypatch, down, None).on_connection_down.assert_awaited_once()
    assert down.status == "error"
    up = _record("ipsec", "error")
    up.remote_ip = "10.20.0.1"
    seen = _run_health_check(monkeypatch, up, 12.0)
    seen.icmp_ping.assert_awaited_once_with("10.20.0.1")
    seen.on_connection_restored.assert_awaited_once()
    assert up.status == "connected"
    row = _recorded(seen)
    assert (row["is_healthy"], row["status"], row["error_message"]) == (True, "connected", None)


@pytest.mark.parametrize("status", ["connected", "error", "not_configured", "disconnected"])
@pytest.mark.parametrize("vpn_type", ["ipsec", "zerotier", "generic"])
def test_an_answering_endpoint_does_not_say_that_the_tunnel_is_up(
    monkeypatch: pytest.MonkeyPatch, vpn_type: str, status: str
) -> None:
    """E866: a type FreeSDN cannot connect read "connected", healthy, as soon as the far
    side's public address answered a ping. It is unchecked, an old "connected" too, and
    nobody is told of a loss or a return that was not seen: only an endpoint that was told
    to be gone is told to answer again."""
    conn = _record(vpn_type, status)

    alerts = _run_health_check(monkeypatch, conn, 900.0)

    assert (conn.status, conn.latency_ms) == ("not_configured", 900.0)
    row = _recorded(alerts)
    assert (row["is_healthy"], row["status"], row["latency_ms"]) == (False, "not_configured", 900.0)
    assert row["error_message"] == "192.0.2.11 answers; the tunnel itself was not checked"
    alerts.on_connection_down.assert_not_awaited()
    assert alerts.on_connection_restored.await_count == int(status == "error")
    alerts.on_health_degraded.assert_not_awaited()  # not the tunnel's round trip


@pytest.mark.parametrize("vpn_type", ["ipsec", "zerotier", "generic"])
def test_an_endpoint_that_stops_answering_is_told_once(
    monkeypatch: pytest.MonkeyPatch, vpn_type: str
) -> None:
    """E866: without its endpoint the tunnel cannot be up. The second miss in a row makes the
    record "error" with one alert, and the next answer closes it. One lost ping sent an alert
    each time, that a connection nobody knew was up had been lost."""
    conn = _record(vpn_type, "not_configured")

    def _check(latency: float | None) -> Any:
        conn.extra_data.pop("last_health_check_at", None)  # due again
        return _run_health_check(monkeypatch, conn, latency)

    def _nothing(alerts: Any) -> None:
        alerts.on_connection_down.assert_not_awaited()
        alerts.on_connection_restored.assert_not_awaited()

    # It never answered: many drop pings, and nothing was lost.
    for _ in range(3):
        _nothing(_check(None))
        assert conn.status == "not_configured"

    # One lost ping, twice, with an answer between.
    for latency in (9.0, None, 9.0, None):
        _nothing(_check(latency))
        assert (conn.status, conn.latency_ms) == ("not_configured", latency)

    gone = _check(None)
    gone.on_connection_down.assert_awaited_once_with(
        conn,
        "192.0.2.11 did not answer two health checks in a row",
        message="the endpoint does not answer",
    )
    row = _recorded(gone)
    assert (row["status"], row["error_message"]) == ("error", "Ping to 192.0.2.11 failed")
    assert conn.status == "error"

    for _ in range(3):
        _nothing(_check(None))
        assert conn.status == "error"

    back = _check(9.0)
    back.on_connection_restored.assert_awaited_once_with(
        conn,
        latency_ms=9.0,
        message="the endpoint answers again; the tunnel itself was not checked",
    )
    back.on_connection_down.assert_not_awaited()
    assert conn.status == "not_configured"
    _nothing(_check(9.0))


def test_an_old_connected_that_rested_on_the_endpoint_ends_without_a_word(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E866: at the next check, whether that one is answered or not."""
    conn = _record("ipsec", "connected")

    alerts = _run_health_check(monkeypatch, conn, None)

    assert conn.status == "not_configured"
    alerts.on_connection_down.assert_not_awaited()


async def test_the_words_for_an_endpoint_are_not_those_for_a_connection() -> None:
    """E866: it said that the VPN connection was "lost", and later "restored"."""
    service = vpn_alerts.VPNAlertService(AsyncMock())
    seen = SimpleNamespace(event=AsyncMock(), publish=AsyncMock(), notify=AsyncMock())
    service._record_event = seen.event  # type: ignore[method-assign]
    service._publish = seen.publish  # type: ignore[method-assign]
    service._try_notify = seen.notify  # type: ignore[method-assign]
    conn: Any = SimpleNamespace(**vars(_record("ipsec", "error")), organization_id=uuid4())

    await service.on_connection_down(conn, "no answer", message="the endpoint does not answer")
    await service.on_connection_restored(conn, 9.0, message="the endpoint answers again")

    assert [call.kwargs["title"] for call in seen.event.await_args_list] == [
        'VPN connection "office": the endpoint does not answer',
        'VPN connection "office": the endpoint answers again',
    ]
    assert [(call.args[0], call.args[1]["message"]) for call in seen.publish.await_args_list] == [
        ("vpn.connection.down", "the endpoint does not answer"),
        ("vpn.connection.restored", "the endpoint answers again"),
    ]
    seen.notify.assert_awaited_once_with(
        conn.organization_id, "VPN office: the endpoint does not answer", "no answer"
    )

    # The control: a connection that was up.
    await service.on_connection_down(conn, "no handshake")
    await service.on_connection_restored(conn)
    assert [call.kwargs["title"] for call in seen.event.await_args_list[2:]] == [
        'VPN connection "office" lost',
        'VPN connection "office" restored',
    ]
    assert all("message" not in call.args[1] for call in seen.publish.await_args_list[2:])


async def test_a_wireguard_record_shows_its_handshake_and_bytes(
    db_session, daemons, alerts
) -> None:
    """The lab case (2026-12-09): FreeSDN's connection to the lab OpenWrt had a handshake
    and traffic both ways, and its record said no handshake and 0 bytes for good:
    nothing wrote them. Counters past 2 GiB fit (the columns were 32-bit)."""
    org = await _org(db_session)
    rec = await _conn(db_session, org, "wireguard", "connected")
    iface = f"wg{rec.id.hex[:12]}"
    daemons.wg[iface] = "connected"
    shook = datetime(2026, 12, 10, 1, 2, 7, tzinfo=UTC)
    daemons.wg_stats[iface] = SimpleNamespace(
        last_handshake=shook, rx_bytes=5_000_000_000, tx_bytes=628
    )

    await PersistentVPNService.sync_live_connections(db_session)
    await db_session.flush()
    await db_session.refresh(rec)

    assert (rec.last_handshake, rec.rx_bytes, rec.tx_bytes) == (shook, 5_000_000_000, 628)

    daemons.wg[iface] = "disconnected"  # down: the last numbers stay
    await PersistentVPNService.sync_live_connections(db_session)
    assert (rec.status, rec.last_handshake, rec.rx_bytes) == ("error", shook, 5_000_000_000)


# ── how the health check pings, and what it records (fsdn-lab, 2026-12-10) ──


def test_each_type_is_pinged_the_way_it_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every connection was pinged with ``tailscale ping``, which answers only for
    tailnet nodes: a WireGuard far side never answered it."""
    tailnet = _record("tailscale", "connected")
    tailnet.endpoint, tailnet.remote_ip = "100.64.0.7", None
    seen = _run_health_check(monkeypatch, tailnet, 3.0)
    seen.ts_ping.assert_awaited_once_with("100.64.0.7")
    seen.icmp_ping.assert_not_awaited()

    tunnel = _record("wireguard", "connected")
    tunnel.remote_ip = "198.18.44.1"  # the far side's tunnel address, not its WAN
    seen = _run_health_check(monkeypatch, tunnel, 0.4)
    seen.icmp_ping.assert_awaited_once_with("198.18.44.1")
    seen.ts_ping.assert_not_awaited()

    ipsec = _record("ipsec", "connected")
    seen = _run_health_check(monkeypatch, ipsec, 9.0)
    seen.icmp_ping.assert_awaited_once_with("192.0.2.11")
    assert ipsec.status == "not_configured"  # its endpoint answers, no more than that


def _recorded(alerts: Any) -> dict[str, Any]:
    alerts.recorded.assert_awaited_once()
    return alerts.recorded.await_args.kwargs


def test_a_tunnel_its_daemon_reports_up_is_recorded_healthy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Its far side may drop pings; the record said "error" every cycle while the
    tunnel carried traffic."""
    up = _record("wireguard", "connected")
    row = _recorded(_run_health_check(monkeypatch, up, None))
    assert (row["is_healthy"], row["status"], row["error_message"]) == (True, "connected", None)

    down = _record("wireguard", "error")
    row = _recorded(_run_health_check(monkeypatch, down, None))
    assert (row["is_healthy"], row["status"]) == (False, "error")
    assert row["error_message"] == "Ping to 192.0.2.11 failed"


@pytest.mark.parametrize("status", ["error", "disconnected", "connecting"])
@pytest.mark.parametrize(
    "vpn_type", sorted(vpn_integration.DAEMON_STATUS_VPN_TYPES - {"tailscale"})
)
def test_a_tunnel_that_is_down_is_not_healthy_because_its_address_answers(
    monkeypatch: pytest.MonkeyPatch, vpn_type: str, status: str
) -> None:
    """E866: the far side's address answers over the internet or another route too. The
    history said "connected" with that way's round trip while the tunnel was down."""
    conn = _record(vpn_type, status)
    conn.latency_ms = 8.0

    row = _recorded(_run_health_check(monkeypatch, conn, 12.0))

    assert (row["is_healthy"], row["status"], row["latency_ms"]) == (False, "error", None)
    assert row["error_message"] == (
        f"The tunnel is not up ({status}); 192.0.2.11 answers another way"
    )
    assert (conn.status, conn.latency_ms) == (status, None)


@pytest.mark.parametrize("latency", [None, 12.0])
@pytest.mark.parametrize("meanwhile", ["another address", "removed, or being saved"])
def test_a_ping_does_not_answer_for_an_address_saved_meanwhile(
    monkeypatch: pytest.MonkeyPatch, latency: float | None, meanwhile: str
) -> None:
    """E885: the old address did not answer, and the new record was "error" with an alert."""
    conn = _record("ipsec", "connected")
    conn.remote_ip = "10.8.0.1"
    later = None
    if meanwhile == "another address":
        later = _record("ipsec", "connected")
        later.remote_ip = "10.8.0.9"

    alerts = _run_health_check(monkeypatch, conn, latency, later)

    assert (conn.status, conn.latency_ms, conn.extra_data) == ("connected", None, {})
    alerts.recorded.assert_not_awaited()
    alerts.on_connection_down.assert_not_awaited()


async def test_the_record_is_read_again_after_the_ping(db_session: Any) -> None:
    from app.tasks.vpn import _still_pinged_there

    org = await _org(db_session)
    record = await _conn(db_session, org, "ipsec", "connected", remote_ip="10.8.0.1")
    table = VPNConnectionRecord.__table__
    here = table.c.id == record.id

    assert await _still_pinged_there(db_session, record, "icmp:10.8.0.1")
    await db_session.execute(table.update().where(here).values(remote_ip="10.8.0.9"))
    assert not await _still_pinged_there(db_session, record, "icmp:10.8.0.1")
    assert record.remote_ip == "10.8.0.9"
    await db_session.execute(table.delete().where(here))
    assert not await _still_pinged_there(db_session, record, "icmp:10.8.0.9")


def test_a_tailnet_answer_is_a_tunnel_that_is_up(monkeypatch: pytest.MonkeyPatch) -> None:
    """E866: ``tailscale ping`` answers through the tailnet only. Until the next status sync
    the history said "not up" of a node that had just come back."""
    conn = _record("tailscale", "error")

    row = _recorded(_run_health_check(monkeypatch, conn, 12.0))

    assert (row["is_healthy"], row["status"], row["latency_ms"]) == (True, "connected", 12.0)
    assert row["error_message"] is None
    assert conn.status == "error"  # the sync's to change, with its alert


def test_the_latency_alert_names_the_connections_own_threshold(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E327: it always said "> 200ms"."""
    conn = _record("wireguard", "connected")
    conn.extra_data = {"latency_threshold_ms": 50}

    alerts = _run_health_check(monkeypatch, conn, 90.0)

    alerts.on_health_degraded.assert_awaited_once_with(conn, 90.0, 50.0)


def test_the_latest_round_trip_is_kept_for_the_dashboard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    conn = _record("wireguard", "connected")
    _run_health_check(monkeypatch, conn, 0.4)
    assert conn.latency_ms == 0.4
    conn.extra_data = {}  # due again
    _run_health_check(monkeypatch, conn, None)
    assert conn.latency_ms is None


def test_a_check_is_due_when_the_run_starts_a_moment_early(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1153: the task runs every 300 s and each connection is due after 300 s, counted from
    when the last run got to it: 299 s later it was not due, and waited for ten minutes."""

    def last_checked(seconds_ago: int) -> SimpleNamespace:
        conn = _record("ipsec", "connected")
        conn.remote_ip = "10.20.0.1"
        last = datetime.now(UTC) - timedelta(seconds=seconds_ago)
        conn.extra_data = {"last_health_check_at": last.isoformat()}
        return conn

    seen = _run_health_check(monkeypatch, last_checked(299), 12.0)
    seen.icmp_ping.assert_awaited_once_with("10.20.0.1")

    recent = last_checked(100)
    seen = _run_health_check(monkeypatch, recent, 12.0, later=recent)
    seen.icmp_ping.assert_not_awaited()


def test_a_metrics_bucket_of_failed_checks_is_zero_percent_healthy() -> None:
    """``health_pct or 100`` made a bucket where every check failed 100% healthy, and
    a 0 ms average None; SUM over BIGINT is a Decimal."""
    from decimal import Decimal

    from app.api.v1.endpoints.vpn import _metrics_bucket

    bucket = SimpleNamespace(
        bucket=datetime(2026, 12, 10, 4, 5, tzinfo=UTC),
        avg_latency_ms=0.0,
        max_latency_ms=None,
        rx_bytes_delta=Decimal(3_000_000_000),
        tx_bytes_delta=None,
        health_pct=Decimal("0.0"),
    )
    assert _metrics_bucket(bucket) == {
        "time": "2026-12-10T04:05:00+00:00",
        "avg_latency_ms": 0.0,
        "max_latency_ms": None,
        "rx_bytes_delta": 3_000_000_000,
        "tx_bytes_delta": 0,
        "health_pct": 0.0,
    }
