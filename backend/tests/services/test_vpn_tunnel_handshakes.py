# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A keyed WireGuard site-to-site tunnel's health comes from its gateways' handshakes.

The lab tunnel between OPNsense and the CHR (lab, 2026-12-09) got no health row in its
ten minutes up: the health task pinged ``health_check_ip`` or ``endpoint``, and generate
keys stores the far side as ``peer_endpoint`` (host:port). Each gateway reports when it last
completed a handshake with the far side's public key; that is the tunnel's health.
"""

from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.services import vpn_tunnel_handshakes as hs
from app.services.vpn_orchestration import VPNOrchestrationService

KEY_A, KEY_B = "pubA" + "=" * 40, "pubB" + "=" * 40
NOW = 1_800_000_000.0


def _row(key: str, handshake: int, rx: Any = 0, tx: Any = 0) -> dict[str, Any]:
    return {"public_key": key, "latest_handshake": handshake, "transfer_rx": rx, "transfer_tx": tx}


def _side(box: str, key: str, tunnel_id: Any = None, gateway: str = "lab-opnsense") -> Any:
    return hs._Side(tunnel_id or TUNNEL, box, key, gateway)


TUNNEL = uuid4()


def test_a_live_handshake_is_up_and_an_old_one_is_down() -> None:
    live = hs.verdicts([_side("opn", KEY_B)], {"opn": [_row(KEY_B, int(NOW) - 40, "12", 34)]}, NOW)
    assert live[TUNNEL] == hs.HandshakeVerdict(True, None, 12, 34)

    old = hs.verdicts([_side("opn", KEY_B)], {"opn": [_row(KEY_B, int(NOW) - 600)]}, NOW)
    assert old[TUNNEL].healthy is False
    assert old[TUNNEL].message == "No WireGuard handshake for 10 min (read on lab-opnsense)"

    never = hs.verdicts([_side("opn", KEY_B)], {"opn": [_row(KEY_B, 0)]}, NOW)
    assert never[TUNNEL].message == "No WireGuard handshake yet (read on lab-opnsense)"


def test_a_box_without_the_peer_says_so() -> None:
    out = hs.verdicts([_side("opn", KEY_B)], {"opn": [_row("someone-else", int(NOW))]}, NOW)
    assert out[TUNNEL] == hs.HandshakeVerdict(
        False, "lab-opnsense has no WireGuard peer for this tunnel"
    )


def test_either_side_seeing_a_live_handshake_is_enough() -> None:
    sides = [_side("opn", KEY_B), _side("chr", KEY_A, gateway="lab-chr")]
    reads = {"opn": [_row(KEY_B, int(NOW) - 900)], "chr": [_row(KEY_A, int(NOW) - 5)]}
    assert hs.verdicts(sides, reads, NOW)[TUNNEL].healthy is True


async def test_a_box_that_cannot_read_handshakes_gives_no_verdict() -> None:
    """OpenWrt answers an empty list (not available over ubus), an unread box None:
    the tunnel keeps its status rather than turning "error"."""
    from app.adapters.openwrt.adapter import OpenWRTAdapter

    router = OpenWRTAdapter.__new__(OpenWRTAdapter)
    assert await hs._read_box("owrt", "slot", router) is None
    assert hs.verdicts([_side("opn", KEY_B)], {"opn": None}, NOW) == {}


def test_a_box_whose_last_peer_was_removed_says_so() -> None:
    """E1387: it answers without any peer, which counted as not read, and the tunnel
    stayed "active" with nothing behind it."""
    out = hs.verdicts([_side("opn", KEY_B)], {"opn": []}, NOW)
    assert out[TUNNEL] == hs.HandshakeVerdict(
        False, "lab-opnsense has no WireGuard peer for this tunnel"
    )


def test_the_age_counts_from_the_read_of_its_own_box() -> None:
    """E1387: other boxes took two minutes to answer, and a handshake of ninety seconds was
    three and a half minutes old by then: the tunnel turned "error"."""
    sides, reads = [_side("opn", KEY_B)], {"opn": [_row(KEY_B, int(NOW) - 90)]}

    assert hs.verdicts(sides, reads, NOW + 120, {"opn": NOW})[TUNNEL].healthy is True
    assert hs.verdicts(sides, reads, NOW + 120, {"other": NOW})[TUNNEL].healthy is False


# ── one read per box, through its breaker and slot ─────────────────────


class _Breaker:
    def __init__(self, allowed: bool = True, probe: bool = False) -> None:
        self.gate = SimpleNamespace(
            allowed=allowed, probe=probe, skip_message=lambda: "cooling down"
        )
        self.events: list[str] = []

    def check(self, key: str) -> Any:
        return self.gate

    def record_success(self, key: str) -> None:
        self.events.append("success")

    def record_failure(self, key: str, error: str | None = None) -> Any:
        self.events.append(f"failure {error}")

    def release_probe(self, key: str) -> None:
        self.events.append("release")


class _Slots:
    def __init__(self, free: bool = True) -> None:
        self.free = free
        self.held: list[str] = []
        self.waits: list[float] = []

    async def acquire(self, key: str, holder: str, *, wait: float = 0.0, **_: Any) -> Any:
        self.waits.append(wait)
        if not self.free:
            return None
        self.held.append(key)
        return SimpleNamespace(key=key)

    async def abusy_reason(self, key: str) -> str:
        return "Device busy"

    async def arelease(self, lease: Any) -> None:
        self.held.remove(lease.key)


class _Box:
    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.reads = 0

    async def __aenter__(self) -> _Box:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def get_wireguard_handshakes(self) -> Any:
        self.reads += 1
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


@pytest.fixture
def guards(monkeypatch: pytest.MonkeyPatch) -> Any:
    from app.core import device_breaker, device_poll

    g = SimpleNamespace(breaker=_Breaker(), slots=_Slots())
    monkeypatch.setattr(device_breaker, "controller_breaker", g.breaker)
    monkeypatch.setattr(device_poll, "device_slots", g.slots)
    return g


async def test_a_read_returns_the_rows_and_frees_the_slot(guards: Any) -> None:
    box = _Box(AdapterResult.ok(data={"handshakes": [_row(KEY_B, 1)], "count": 1}))
    assert await hs._read_box("c1", "host:10.250.0.11", box) == [_row(KEY_B, 1)]
    assert guards.breaker.events == ["success"]
    assert guards.slots.held == []
    # it waits for the slot: the firewall poll takes the box on the same tick
    assert guards.slots.waits == [hs._SLOT_WAIT]


async def test_a_box_that_is_busy_or_cooling_down_is_not_contacted(guards: Any) -> None:
    box = _Box(AdapterResult.ok(data={"handshakes": []}))
    guards.slots.free = False
    assert await hs._read_box("c1", "k", box) is None
    guards.slots.free = True
    guards.breaker.gate.allowed = False
    assert await hs._read_box("c1", "k", box) is None
    assert box.reads == 0


async def test_an_unreachable_box_counts_against_its_breaker(guards: Any) -> None:
    assert await hs._read_box("c1", "k", _Box(TimeoutError())) is None
    said = "The WireGuard handshakes could not be read (ConnectError)"
    assert await hs._read_box("c1", "k", _Box(AdapterResult.fail(said))) is None
    assert guards.breaker.events == ["failure TimeoutError", f"failure {said}"]
    assert guards.slots.held == []


async def test_a_box_that_answers_an_error_is_not_unreachable(guards: Any) -> None:
    refused = AdapterResult.fail("403 Forbidden")
    assert await hs._read_box("c1", "k", _Box(refused)) is None
    assert guards.breaker.events == ["success"]


# ── which sides are read (real database) ──────────────────────────────


async def _keyed_tunnels(db: Any) -> Any:
    from app.models.core import Controller, Organization, Site
    from app.models.devices import Device
    from app.models.vpn import SiteToSiteTunnel

    org = Organization(name="Tunnels", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    sites = [Site(name=f"s{i}", slug=uuid4().hex, organization_id=org.id) for i in range(8)]
    db.add_all(sites)
    await db.flush()
    ctrls = [
        Controller(
            name=f"fw{i}",
            site_id=sites[i].id,
            controller_type=("opnsense", "mikrotik")[i],
            host=f"192.0.2.1{i}",
            port=443,
        )
        for i in range(2)
    ]
    db.add_all(ctrls)
    await db.flush()
    gws = [
        Device(
            name=("lab-opnsense", "lab-chr")[i],
            site_id=sites[i].id,
            controller_id=ctrls[i].id,
            device_type="gateway",
            mac_address=f"aa:bb:cc:00:02:0{i}",
            status="online",
        )
        for i in range(2)
    ]
    db.add_all(gws)
    await db.flush()

    def tunnel(pair: int, config_a: dict[str, Any], config_b: dict[str, Any], status: str) -> Any:
        return SiteToSiteTunnel(  # one tunnel per pair of sites
            organization_id=org.id,
            site_a_id=sites[2 * pair].id,
            site_b_id=sites[2 * pair + 1].id,
            gateway_a_device_id=gws[0].id,
            gateway_b_device_id=gws[1].id,
            status=status,
            config_a=config_a,
            config_b=config_b,
        )

    keyed = tunnel(0, {"peer_public_key": KEY_B}, {"peer_public_key": KEY_A}, "active")
    second = tunnel(1, {"peer_public_key": KEY_B}, {}, "error")
    ipsec = tunnel(2, {"remote_gateway": "192.0.2.11"}, {}, "active")
    pending = tunnel(3, {"peer_public_key": KEY_B}, {"peer_public_key": KEY_A}, "pending")
    db.add_all([keyed, second, ipsec, pending])
    await db.flush()
    return SimpleNamespace(ctrls=ctrls, keyed=keyed, second=second, ipsec=ipsec)


async def test_keyed_wireguard_sides_are_read_once_per_box(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    made = await _keyed_tunnels(db_session)
    built: list[str] = []

    def _adapter(self: Any, device: Any, ctrl: Any = None) -> Any:
        built.append(device.name)
        return SimpleNamespace(name=device.name)

    monkeypatch.setattr(VPNOrchestrationService, "_gateway_adapter", _adapter)
    boxes, sides = await hs._plan(db_session)

    opn, chr_ = (str(c.id) for c in made.ctrls)
    assert set(boxes) == {opn, chr_}
    assert sorted(built) == ["lab-chr", "lab-opnsense"]  # one adapter per box
    assert {(s.tunnel_id, s.box, s.peer_public_key, s.gateway) for s in sides} == {
        (made.keyed.id, opn, KEY_B, "lab-opnsense"),
        (made.keyed.id, chr_, KEY_A, "lab-chr"),
        (made.second.id, opn, KEY_B, "lab-opnsense"),
    }


async def test_the_reads_happen_after_the_session_closed(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    made = await _keyed_tunnels(db_session)
    closed: list[bool] = []
    answers = {
        "lab-opnsense": [_row(KEY_B, int(time.time()) - 30)],
        "lab-chr": [_row(KEY_A, int(time.time()) - 30)],
    }

    @asynccontextmanager
    async def _factory() -> Any:
        closed.append(False)
        yield db_session
        closed[-1] = True

    async def _read(box: str, slot_key: str, adapter: Any) -> Any:
        assert closed == [True]  # no transaction open while a box is contacted
        return answers[adapter.name]

    monkeypatch.setattr(
        VPNOrchestrationService,
        "_gateway_adapter",
        lambda _self, device, *_: SimpleNamespace(name=device.name),
    )
    monkeypatch.setattr(hs, "_read_box", _read)
    out = await hs.tunnel_handshake_verdicts(_factory)
    assert out[made.keyed.id].healthy is True
    assert out[made.second.id].healthy is True
    assert made.ipsec.id not in out


# ── the health task ────────────────────────────────────────────────────


def _run_task(monkeypatch: pytest.MonkeyPatch, tunnel: Any, verdict: Any) -> tuple[Any, Any]:
    from app.core import redis_client
    from app.services import vpn_alerts
    from app.tasks import vpn as vpn_task

    class _Result:
        def scalars(self) -> Any:
            return SimpleNamespace(all=lambda: [tunnel])

    async def _scalar(stmt: Any) -> Any:
        # The verdict's re-read of the tunnel; otherwise the write ledger, which holds
        # nothing for it (VPNOrchestrationService.provisioned).
        return tunnel if stmt.column_descriptions[0]["name"] == "SiteToSiteTunnel" else None

    class _Session:
        execute = AsyncMock(return_value=_Result())
        scalar = AsyncMock(side_effect=_scalar)
        commit = AsyncMock()
        rollback = AsyncMock()

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

    rows: list[Any] = []

    class _LogDB(_Session):
        def add(self, row: Any) -> None:
            rows.append(row)

    async def _no_ping(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("a tunnel with a handshake verdict is not pinged")

    async def _verdicts(_factory: Any) -> dict[Any, Any]:
        return {tunnel.id: verdict}

    lock = SimpleNamespace(set=lambda *_a, **_k: True, delete=lambda *_a: None, close=lambda: None)
    alerts = SimpleNamespace(on_tunnel_status_change=AsyncMock())
    monkeypatch.setattr(vpn_task, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(vpn_task, "_get_logdb", lambda: _LogDB)
    monkeypatch.setattr(redis_client, "get_sync_redis", lambda: lock)
    monkeypatch.setattr(vpn_alerts, "VPNAlertService", lambda _session: alerts)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _no_ping)
    monkeypatch.setattr(hs, "tunnel_handshake_verdicts", _verdicts)
    return vpn_task.check_tunnel_health.run(), rows


def _tunnel(status: str) -> Any:
    return SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        site_a_id=uuid4(),
        status=status,
        provisioned_at=time.time(),
        config_a={"peer_public_key": KEY_B, "peer_endpoint": "10.250.0.14:51820"},
        config_b={"peer_public_key": KEY_A, "peer_endpoint": "10.250.0.11:51820"},
        error_message=None,
        last_health_check=None,
    )


def test_a_keyed_tunnel_without_a_handshake_turns_error(monkeypatch: pytest.MonkeyPatch) -> None:
    tunnel = _tunnel("active")
    down = hs.HandshakeVerdict(False, "No WireGuard handshake for 9 min (read on lab-chr)")
    out, rows = _run_task(monkeypatch, tunnel, down)
    assert out["checked"] == 1
    assert tunnel.status == "error"
    assert tunnel.error_message == "No WireGuard handshake for 9 min (read on lab-chr)"
    assert [(r.is_healthy, r.error_message) for r in rows] == [(False, down.message)]


def test_a_keyed_tunnel_with_a_handshake_recovers(monkeypatch: pytest.MonkeyPatch) -> None:
    tunnel = _tunnel("error")
    out, rows = _run_task(monkeypatch, tunnel, hs.HandshakeVerdict(True, None, 1200, 3400))
    assert out["checked"] == 1
    assert tunnel.status == "active"
    assert tunnel.error_message is None
    assert [(r.is_healthy, r.rx_bytes, r.tx_bytes) for r in rows] == [(True, 1200, 3400)]


def test_a_verdict_read_for_an_earlier_push_is_not_written(monkeypatch: pytest.MonkeyPatch) -> None:
    """the gateways were read, then the tunnel was
    pushed again, then the check read the tunnel; the old failed handshake marked the
    new push as error. A verdict read for another state is not written."""
    tunnel = _tunnel("active")
    down = hs.HandshakeVerdict(
        False, "No WireGuard handshake for 9 min", observed=("active", tunnel.provisioned_at - 60)
    )

    out, rows = _run_task(monkeypatch, tunnel, down)

    assert tunnel.status == "active"
    assert tunnel.error_message is None
    assert rows == []


def test_a_verdict_read_for_the_state_the_check_sees_is_written(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tunnel = _tunnel("active")
    down = hs.HandshakeVerdict(
        False, "No WireGuard handshake for 9 min", observed=("active", tunnel.provisioned_at)
    )

    _run_task(monkeypatch, tunnel, down)

    assert tunnel.status == "error"


def test_each_verdict_carries_the_state_its_sides_were_planned_for() -> None:
    from uuid import uuid4 as _id

    tunnel_id = _id()
    state = ("active", 1700000000.0)
    sides = [hs._Side(tunnel_id, "box-a", KEY_B, "lab-chr", state)]
    rows = [
        {"public_key": KEY_B, "latest_handshake": 1700000000, "transfer_rx": 1, "transfer_tx": 2}
    ]

    out = hs.verdicts(sides, {"box-a": rows}, 1700000010.0)

    assert out[tunnel_id].observed == state


def test_a_failed_verdict_after_a_one_side_push_says_the_tunnel_changed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """a one-side key push records the side, not the
    tunnel's push time; after it, an old failed handshake was written with its message
    and counters. The failure read is of the earlier state."""
    from app.tasks.vpn import CHANGED_SINCE_PUSHED

    calls = {"n": 0}

    async def _written_meanwhile(self: Any, tunnel: Any) -> bool:
        calls["n"] += 1
        return calls["n"] == 1  # provisioned at the first look, a side written since

    monkeypatch.setattr(VPNOrchestrationService, "provisioned", _written_meanwhile)
    tunnel = _tunnel("active")
    down = hs.HandshakeVerdict(False, "No WireGuard handshake for 9 min", 500, 600)

    out, rows = _run_task(monkeypatch, tunnel, down)

    assert tunnel.status == "error"
    assert tunnel.error_message == CHANGED_SINCE_PUSHED
    assert [(r.error_message, r.rx_bytes, r.tx_bytes) for r in rows] == [
        (CHANGED_SINCE_PUSHED, 0, 0)
    ]


def test_a_changed_verdict_whose_side_write_was_refused_is_not_written(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """the first look saw a one-side write in flight and
    queued "changed since pushed"; the gateway refused it, the tunnel stands as pushed.
    Read again under the hold, the change is gone: nothing is written."""
    calls = {"n": 0}

    async def _refused_meanwhile(self: Any, tunnel: Any) -> bool:
        calls["n"] += 1
        return calls["n"] > 1  # a write in flight at the first look, refused since

    monkeypatch.setattr(VPNOrchestrationService, "provisioned", _refused_meanwhile)
    tunnel = _tunnel("active")

    out, rows = _run_task(monkeypatch, tunnel, hs.HandshakeVerdict(True, None, 1, 2))

    assert tunnel.status == "active"
    assert tunnel.error_message is None
    assert rows == []


def test_an_error_tunnels_healthy_read_before_a_side_write_keeps_no_counters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """a tunnel in error read healthy, then a side
    write landed before the held check; it stays in error and kept the read's counters."""

    async def _written_meanwhile(self: Any, tunnel: Any) -> bool:
        return False

    monkeypatch.setattr(VPNOrchestrationService, "provisioned", _written_meanwhile)
    tunnel = _tunnel("error")

    out, rows = _run_task(monkeypatch, tunnel, hs.HandshakeVerdict(True, None, 1200, 3400))

    assert tunnel.status == "error"
    assert [(r.is_healthy, r.rx_bytes, r.tx_bytes) for r in rows] == [(False, 0, 0)]


def test_a_healthy_read_before_a_side_write_keeps_no_counters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """"changed since pushed" from a healthy read
    kept that read's counters."""
    from app.tasks.vpn import CHANGED_SINCE_PUSHED

    calls = {"n": 0}

    async def _written_meanwhile(self: Any, tunnel: Any) -> bool:
        calls["n"] += 1
        return calls["n"] == 1

    monkeypatch.setattr(VPNOrchestrationService, "provisioned", _written_meanwhile)
    tunnel = _tunnel("active")

    out, rows = _run_task(monkeypatch, tunnel, hs.HandshakeVerdict(True, None, 1200, 3400))

    assert tunnel.status == "error"
    assert [(r.error_message, r.rx_bytes, r.tx_bytes) for r in rows] == [
        (CHANGED_SINCE_PUSHED, 0, 0)
    ]
