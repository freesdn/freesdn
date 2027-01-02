# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
A site-to-site tunnel is "active" only when its config reached the gateways.

Four paths reported a tunnel active, or a change made, with nothing on either
gateway:

1. ``tunnel_action("enable")`` wrote ``status = "active"`` and pushed nothing,
   so "Enable" on an errored tunnel turned it green.
2. ``_reprovision_tunnel`` discarded the adapter's answer (the create path was
   fixed for this earlier, reprovision kept its own copy), marked a tunnel with
   no gateway active, and skipped a side whose gateway was gone.
3. ``check_tunnel_health`` pings the far gateway's public endpoint when no
   health IP is set, so a reachable gateway promoted a never-pushed tunnel.
4. OPNsense's WireGuard push answered "configured" for a config with neither a
   server nor a peer section, which free-form templates usually are.

Disable never touched the gateways, while its confirm said traffic would stop;
its message now says what it does.
"""

from __future__ import annotations

import asyncio
import itertools
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio

from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterRefusedError
from app.api.v1.endpoints import vpn_orchestration as ep
from app.services import adapter_factory
from app.services.vpn_orchestration import VPNOrchestrationService


class _Result:
    def __init__(self, tunnel: Any, devices: list[Any]) -> None:
        self._tunnel, self._devices = tunnel, devices

    def scalar_one_or_none(self) -> Any:
        return self._tunnel

    def scalars(self) -> Any:
        return SimpleNamespace(all=lambda: list(self._devices))


def _db(tunnel: Any = None, devices: list[Any] | None = None) -> Any:
    db = SimpleNamespace()
    db.execute = AsyncMock(return_value=_Result(tunnel, devices or []))
    db.flush = AsyncMock()
    db.commit = AsyncMock()
    return db


_HOSTS = itertools.count(1)


@pytest.fixture(autouse=True)
def _stand_in_db_has_no_ledger(monkeypatch):
    """This file's database is a stand-in that answers the tunnel and its gateways:
    the re-check right before a side is written and the ledger's destinations are
    tested on a real database (``tests/services/test_change_groups.py``)."""
    from app.services.vpn_orchestration import VPNOrchestrationService

    async def _still(self, *_args: Any) -> str | None:
        return None

    async def _none(self, _tunnel: Any) -> dict:
        return {}

    async def _as_recorded(self, tunnel: Any) -> bool:
        return tunnel.provisioned_at is not None

    async def _settled(self, _tunnel: Any) -> set:
        return set()

    async def _free(self, *_args: Any, **_kwargs: Any) -> set:
        return set()

    async def _not_left(self, *_args: Any) -> bool:
        return False

    monkeypatch.setattr(VPNOrchestrationService, "_side_moved", _still)
    # Nor does another tunnel's write hold a gateway (read with the ledger).
    monkeypatch.setattr(VPNOrchestrationService, "gateways_held_by_others", _free)
    # Nor was the other side left on a side's hardware (read with the ledger).
    monkeypatch.setattr(VPNOrchestrationService, "other_side_left_on", _not_left)
    monkeypatch.setattr(VPNOrchestrationService, "_ledger_destinations", _none)
    monkeypatch.setattr(VPNOrchestrationService, "provisioned", _as_recorded)
    monkeypatch.setattr(VPNOrchestrationService, "unsettled_sides", _settled)


def _removed_since_pushed(monkeypatch: pytest.MonkeyPatch) -> None:
    """The ledger holds a removal since the tunnel was pushed (tested on a real
    database: ``test_a_removal_since_the_last_push_means_not_provisioned``)."""
    from app.services.vpn_orchestration import VPNOrchestrationService

    async def _no(self, _tunnel: Any) -> bool:
        return False

    monkeypatch.setattr(VPNOrchestrationService, "provisioned", _no)


def _device(gw_id: Any, site: Any = None) -> Any:
    site = site or uuid4()  # the gateway and its controller on one site
    ctrl = SimpleNamespace(
        site_id=site,
        controller_type="omada",
        # Each gateway its own box (two sides on one box are refused).
        host=f"192.0.2.{next(_HOSTS)}",
        username="viewer",
        password="not-encrypted",
        port=443,
        use_ssl=True,
        verify_ssl=False,
    )
    return SimpleNamespace(id=gw_id, site_id=site, mac_address="aa:bb:cc:dd:ee:ff", controller=ctrl)


def _tunnel(*, gateways: int = 2, status: str = "error", pushed: bool = False) -> Any:
    return SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        site_a_id=uuid4(),
        site_b_id=uuid4(),
        gateway_a_device_id=uuid4() if gateways >= 1 else None,
        gateway_b_device_id=uuid4() if gateways >= 2 else None,
        status=status,
        config_a={"endpoint": "192.0.2.10"},
        config_b={"endpoint": "192.0.2.20"},
        provisioned_at=datetime(2026, 11, 1, tzinfo=UTC) if pushed else None,
        error_message=None,
    )


class _Adapter:
    def __init__(self, result: AdapterResult | Exception) -> None:
        self.result = result
        self.pushes = 0

    async def __aenter__(self) -> _Adapter:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def push_vpn_config(self, device_id: str, config: dict[str, Any]) -> AdapterResult:
        self.pushes += 1
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@pytest.fixture
def adapter(monkeypatch: pytest.MonkeyPatch) -> _Adapter:
    """Every gateway answers with ``adapter.result``; set it per test.

    The database here is a stub, so the push's change group runs in memory
    (tests/fixtures_harness/change_groups.py); the real group, ledger rows
    included, is covered by tests/services/test_change_groups.py.
    """
    import app.services.device_writes as device_writes
    from tests.fixtures_harness.change_groups import run_group

    fake = _Adapter(AdapterResult.ok({}))
    monkeypatch.setattr(adapter_factory, "get_adapter", lambda *_a, **_k: fake)
    monkeypatch.setattr(device_writes, "apply_group_through_staging", run_group)
    return fake


def _gateways(tunnel: Any) -> list[Any]:
    # Each gateway at the site the tunnel names for its side.
    ids = (
        (tunnel.gateway_a_device_id, tunnel.site_a_id),
        (tunnel.gateway_b_device_id, tunnel.site_b_id),
    )
    return [_device(gw, site) for gw, site in ids if gw]


# ── the shared push ──────────────────────────────────────────────


async def test_a_refused_push_is_not_reported_active(adapter: _Adapter) -> None:
    """Every adapter but OPNsense refuses with NOT_SUPPORTED; that is not active."""
    adapter.result = AdapterResult.fail("VPN push not supported", error_code="NOT_SUPPORTED")
    tunnel = _tunnel()
    ok = await VPNOrchestrationService(_db(devices=_gateways(tunnel)))._reprovision_tunnel(tunnel)
    assert ok is False
    assert tunnel.status == "error"
    assert tunnel.provisioned_at is None
    assert "Side a" in tunnel.error_message and "Side b" in tunnel.error_message


async def test_a_tunnel_with_no_gateway_stays_pending(adapter: _Adapter) -> None:
    tunnel = _tunnel(gateways=0)
    ok = await VPNOrchestrationService(_db())._reprovision_tunnel(tunnel)
    assert ok is False
    assert tunnel.status == "pending"
    assert "nothing was pushed" in tunnel.error_message
    assert adapter.pushes == 0


async def test_a_side_whose_gateway_is_gone_is_a_failure(adapter: _Adapter) -> None:
    """The query filters soft-deleted devices, so a removed gateway returns no row."""
    tunnel = _tunnel()
    only_a = [_device(tunnel.gateway_a_device_id, tunnel.site_a_id)]
    ok = await VPNOrchestrationService(_db(devices=only_a))._reprovision_tunnel(tunnel)
    assert ok is False
    assert tunnel.status == "error"
    assert "Side b" in tunnel.error_message and "no longer registered" in tunnel.error_message


async def test_a_push_that_raises_is_a_failure(adapter: _Adapter) -> None:
    adapter.result = ConnectionError("gateway unreachable")
    tunnel = _tunnel()
    ok = await VPNOrchestrationService(_db(devices=_gateways(tunnel)))._reprovision_tunnel(tunnel)
    assert ok is False
    assert tunnel.status == "error"


async def test_both_sides_accepting_is_active(adapter: _Adapter) -> None:
    tunnel = _tunnel()
    tunnel.error_message = "stale reason from an earlier failure"
    ok = await VPNOrchestrationService(_db(devices=_gateways(tunnel)))._reprovision_tunnel(tunnel)
    assert ok is True
    assert tunnel.status == "active"
    assert tunnel.provisioned_at is not None
    assert tunnel.error_message is None
    assert adapter.pushes == 2


# ── the action endpoint ──────────────────────────────────────────


async def _act(monkeypatch: pytest.MonkeyPatch, tunnel: Any, action: str) -> Any:
    monkeypatch.setattr(ep, "_org_id", lambda _user: tunnel.organization_id)
    monkeypatch.setattr(ep, "_assert_tunnel_sites", lambda *_a, **_k: None)
    db = _db(tunnel, _gateways(tunnel))
    resp = await ep.tunnel_action(
        tunnel.id, ep.TunnelActionRequest(action=action), db=db, user=SimpleNamespace()
    )
    db.commit.assert_awaited()
    return resp


async def test_enable_on_a_failed_tunnel_pushes_and_reports_the_refusal(
    monkeypatch: pytest.MonkeyPatch, adapter: _Adapter
) -> None:
    """The bug: this turned the tunnel green without contacting a gateway.

    One push, not two: the sides are one change group, and the first refusal
    stops it (project decision 2026-11-13), so side B is not configured after
    side A refused.
    """
    adapter.result = AdapterResult.fail("VPN push not supported", error_code="NOT_SUPPORTED")
    tunnel = _tunnel(status="error", pushed=False)
    resp = await _act(monkeypatch, tunnel, "enable")
    assert adapter.pushes == 1
    assert resp.success is False
    assert resp.new_status == "error"
    assert "not supported" in resp.error_message


async def test_enable_on_a_never_pushed_tunnel_is_active_only_after_the_push(
    monkeypatch: pytest.MonkeyPatch, adapter: _Adapter
) -> None:
    tunnel = _tunnel(status="disabled", pushed=False)
    resp = await _act(monkeypatch, tunnel, "enable")
    assert adapter.pushes == 2
    assert resp.success is True and resp.new_status == "active"


async def test_enable_after_disable_restores_without_pushing_twice(
    monkeypatch: pytest.MonkeyPatch, adapter: _Adapter
) -> None:
    """Disable leaves the config on the gateways; pushing again would duplicate it."""
    tunnel = _tunnel(status="disabled", pushed=True)
    resp = await _act(monkeypatch, tunnel, "enable")
    assert adapter.pushes == 0
    assert resp.success is True and resp.new_status == "active"


async def test_enable_cannot_clear_a_failed_health_check(
    monkeypatch: pytest.MonkeyPatch, adapter: _Adapter
) -> None:
    tunnel = _tunnel(status="error", pushed=True)
    resp = await _act(monkeypatch, tunnel, "enable")
    assert adapter.pushes == 0
    assert resp.success is False
    assert resp.new_status == "error"
    assert "health check" in resp.message


async def test_disable_does_not_claim_the_traffic_stopped(
    monkeypatch: pytest.MonkeyPatch, adapter: _Adapter
) -> None:
    tunnel = _tunnel(status="active", pushed=True)
    resp = await _act(monkeypatch, tunnel, "disable")
    assert adapter.pushes == 0
    assert resp.new_status == "disabled"
    assert "still on the gateways" in resp.message
    assert "traffic keeps flowing" in resp.message


@pytest.mark.parametrize("record", ["on the tunnel", "in the ledger"])
async def test_disable_after_a_push_that_stopped_partway_says_part_may_be_there(
    monkeypatch: pytest.MonkeyPatch, adapter: _Adapter, record: str
) -> None:
    """a push or teardown that stopped partway leaves the
    tunnel unprovisioned with a side possibly on its gateway; disable said nothing had
    been pushed."""
    from app.services.vpn_orchestration import VPNOrchestrationService

    tunnel = _tunnel(status="error", pushed=False)
    if record == "on the tunnel":
        tunnel.config_a = {**tunnel.config_a, "pushed_to": ["opnsense|192.0.2.10|443"]}
    else:
        monkeypatch.setattr(
            VPNOrchestrationService,
            "_ledger_destinations",
            AsyncMock(return_value={"b": {"opnsense|192.0.2.20|443"}}),
        )
    resp = await _act(monkeypatch, tunnel, "disable")

    assert adapter.pushes == 0
    assert resp.new_status == "disabled"
    assert "part of it may still be on the gateways" in resp.message
    assert "Nothing had been pushed" not in resp.message


@pytest.mark.parametrize("status", ["active", "disabled"])
async def test_enable_after_a_teardown_that_stopped_pushes_both_sides_again(
    monkeypatch: pytest.MonkeyPatch, adapter: _Adapter, status: str
) -> None:
    """a teardown whose request stopped after one side was
    removed left the tunnel provisioned; enable answered it was already enabled, or
    that its configuration was still on the gateways."""
    _removed_since_pushed(monkeypatch)
    tunnel = _tunnel(status=status, pushed=True)

    resp = await _act(monkeypatch, tunnel, "enable")

    assert adapter.pushes == 2
    assert resp.success is True
    assert resp.message == "Tunnel pushed to its gateways and enabled"


async def test_disable_after_a_teardown_that_stopped_says_part_may_be_there(
    monkeypatch: pytest.MonkeyPatch, adapter: _Adapter
) -> None:
    _removed_since_pushed(monkeypatch)
    tunnel = _tunnel(status="active", pushed=True)
    tunnel.config_a = {**tunnel.config_a, "pushed_to": ["omada|192.0.2.10|443"]}

    resp = await _act(monkeypatch, tunnel, "disable")

    assert adapter.pushes == 0
    assert "part of it may still be on the gateways" in resp.message


async def test_disable_of_a_tunnel_never_pushed_says_so(
    monkeypatch: pytest.MonkeyPatch, adapter: _Adapter
) -> None:
    resp = await _act(monkeypatch, _tunnel(status="error", pushed=False), "disable")

    assert resp.message == "Tunnel marked disabled. Nothing had been pushed to its gateways."


# ── the health check ─────────────────────────────────────────────


def _run_health_check(
    monkeypatch: pytest.MonkeyPatch,
    tunnel: Any,
    history: list[Any] | None = None,
    meanwhile: Any = None,
) -> dict[str, Any]:
    """``meanwhile``: run on the tunnel as the verdict re-reads it (a change another
    request committed since the check observed it)."""
    from app.core import redis_client
    from app.services import vpn_alerts
    from app.tasks import vpn as vpn_task

    async def _reread(_stmt: Any) -> Any:
        if meanwhile is not None:
            meanwhile(tunnel)
        return tunnel

    class _Session:
        execute = AsyncMock(return_value=_Result(None, [tunnel]))
        scalar = AsyncMock(side_effect=_reread)
        commit = AsyncMock()
        rollback = AsyncMock()

        async def __aenter__(self) -> _Session:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

    class _LogDB(_Session):
        def add(self, row: Any) -> None:
            if history is not None:
                history.append(row)

    class _Proc:
        returncode = 0

        async def communicate(self) -> tuple[bytes, bytes]:
            return b"", b""

    async def _ping(*args: Any, **kwargs: Any) -> _Proc:
        return _Proc()

    lock = SimpleNamespace(set=lambda *_a, **_k: True, delete=lambda *_a: None, close=lambda: None)
    alerts = SimpleNamespace(on_tunnel_status_change=AsyncMock())
    monkeypatch.setattr(vpn_task, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(vpn_task, "_get_logdb", lambda: _LogDB)
    monkeypatch.setattr(redis_client, "get_sync_redis", lambda: lock)
    monkeypatch.setattr(vpn_alerts, "VPNAlertService", lambda _session: alerts)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", _ping)
    return vpn_task.check_tunnel_health.run()


def test_a_reachable_gateway_does_not_activate_a_tunnel_never_pushed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tunnel = _tunnel(status="error", pushed=False)
    out = _run_health_check(monkeypatch, tunnel)
    assert out["checked"] == 1
    assert tunnel.status == "error"


def test_a_reachable_gateway_does_not_keep_a_tunnel_active_after_a_removal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """one side may be gone (a teardown that stopped); a
    reply from the far gateway says nothing about the tunnel."""
    _removed_since_pushed(monkeypatch)
    tunnel = _tunnel(status="active", pushed=True)
    history: list[Any] = []
    out = _run_health_check(monkeypatch, tunnel, history)
    assert out["checked"] == 1
    assert tunnel.status == "error"
    assert "removed or replaced on its gateway since it was pushed" in tunnel.error_message
    # the history row said healthy and active beside it.
    assert [(h.status, h.is_healthy) for h in history] == [("error", False)]


def test_a_removal_is_found_with_no_health_result_at_all(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """a teardown removed both sides and the request
    stopped before it recorded anything. The gateways list no peer (no handshake
    verdict) and the config names no address to ping, so the tunnel had no health
    result: the ledger was never read and the tunnel stayed active."""
    _removed_since_pushed(monkeypatch)
    tunnel = _tunnel(status="active", pushed=True)
    tunnel.config_a, tunnel.config_b = {"peer_endpoint": "vpn-b.example:51820"}, {}
    history: list[Any] = []
    out = _run_health_check(monkeypatch, tunnel, history)
    assert out["checked"] == 1
    assert tunnel.status == "error"
    assert [(h.status, h.is_healthy) for h in history] == [("error", False)]


def test_a_tunnel_without_a_health_result_keeps_its_status_otherwise(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The control: the ledger check does not invent a result for a tunnel the ledger
    has nothing against."""
    tunnel = _tunnel(status="active", pushed=True)
    tunnel.config_a, tunnel.config_b = {}, {}
    out = _run_health_check(monkeypatch, tunnel)
    assert out["checked"] == 0
    assert tunnel.status == "active"


def test_a_pushed_tunnel_still_recovers_on_a_passing_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The control: the guard must not freeze a real tunnel in error."""
    tunnel = _tunnel(status="error", pushed=True)
    out = _run_health_check(monkeypatch, tunnel)
    assert out["checked"] == 1
    assert tunnel.status == "active"


# ── OPNsense's empty WireGuard push ──────────────────────────────


async def test_opnsense_wireguard_push_with_nothing_to_send_fails() -> None:
    from app.adapters.opnsense.adapter import OPNsenseAdapter

    api = SimpleNamespace(
        add_wireguard_server=AsyncMock(),
        add_wireguard_peer=AsyncMock(),
        apply_wireguard_changes=AsyncMock(),
    )
    fake_self = SimpleNamespace(_api=api, _direct_write_force=False)
    result = await OPNsenseAdapter._push_wireguard(fake_self, {"endpoint": "192.0.2.10"})
    assert result.success is False
    assert result.error_code == "MISSING_CONFIG"
    api.add_wireguard_server.assert_not_awaited()
    api.apply_wireguard_changes.assert_not_awaited()


@pytest.mark.parametrize("failing", ["server", "peer"])
async def test_opnsense_wireguard_push_with_one_part_refused_fails(failing: str) -> None:
    """Fails on the old adapter: a server created without its peer (or the
    reverse) came back as success, and the tunnel was marked active."""
    from app.adapters.opnsense.adapter import OPNsenseAdapter

    created = AsyncMock(return_value={"uuid": "created-uuid"})
    refused = AsyncMock(side_effect=AdapterRefusedError("refused"))
    api = SimpleNamespace(
        add_wireguard_server=refused if failing == "server" else created,
        add_wireguard_peer=refused if failing == "peer" else created,
        apply_wireguard_changes=AsyncMock(),
    )
    fake_self = SimpleNamespace(_api=api, _direct_write_force=False)
    result = await OPNsenseAdapter._push_wireguard(
        fake_self, {"server": {"name": "wg0"}, "peer": {"name": "b"}}
    )
    assert result.success is False
    # A refused server stops the peer: nothing was made.
    if failing == "server":
        assert result.error_code == "WIREGUARD_PUSH_FAILED"
        assert result.data == {}
    else:
        assert result.error_code == "WIREGUARD_PUSH_PARTIAL"
        assert result.data == {"server": {"uuid": "created-uuid"}}
    api.apply_wireguard_changes.assert_not_awaited()


# ── a verdict on an earlier state of the tunnel ──────


def test_a_verdict_is_not_written_over_a_push_that_finished_meanwhile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The check saw a reprovision's ledger row in flight beside the earlier push time
    and judged the tunnel broken; the push committed, then the verdict was written
    over it."""
    _removed_since_pushed(monkeypatch)
    tunnel = _tunnel(status="active", pushed=True)

    def _pushed_again(t: Any) -> None:
        t.provisioned_at = datetime.now(UTC) + timedelta(seconds=1)

    out = _run_health_check(monkeypatch, tunnel, meanwhile=_pushed_again)

    assert out["checked"] == 0
    assert tunnel.status == "active"


def test_a_verdict_is_not_written_over_a_push_that_failed_meanwhile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The reverse: a passing check restored "active" after a reprovision that failed
    meanwhile had cleared the push time."""
    tunnel = _tunnel(status="error", pushed=True)

    def _push_failed(t: Any) -> None:
        t.provisioned_at = None

    out = _run_health_check(monkeypatch, tunnel, meanwhile=_push_failed)

    assert out["checked"] == 0
    assert tunnel.status == "error"


def test_a_reply_from_a_tunnel_it_keeps_in_error_is_recorded_as_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """the next passing ping after a removal kept the tunnel in error
    and recorded the check as healthy and active."""
    _removed_since_pushed(monkeypatch)
    tunnel = _tunnel(status="error", pushed=True)
    tunnel.error_message = "Side b was removed"
    history: list[Any] = []

    _run_health_check(monkeypatch, tunnel, history)

    assert tunnel.status == "error"
    assert [(h.status, h.is_healthy, h.error_message) for h in history] == [
        ("error", False, "Side b was removed")
    ]


# The verdict's re-read, on a real database with sessions of their own.


@pytest_asyncio.fixture
async def stored_tunnel():
    from sqlalchemy import delete

    from app.db.session import CelerySessionLocal
    from app.models.core import Organization, Site
    from app.models.vpn import SiteToSiteTunnel

    org, pushed = uuid4(), datetime.now(UTC)
    sites = [uuid4(), uuid4()]
    tunnel_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org, name="verdict lock", slug="vl-" + org.hex))
        await db.flush()
        for site in sites:
            db.add(Site(id=site, name=site.hex[:8], slug=site.hex, organization_id=org))
        await db.flush()
        db.add(
            SiteToSiteTunnel(
                id=tunnel_id,
                organization_id=org,
                site_a_id=sites[0],
                site_b_id=sites[1],
                status="active",
                config_a={},
                config_b={},
                provisioned_at=pushed,
            )
        )
        await db.commit()
    try:
        yield SimpleNamespace(id=tunnel_id, observed=("active", pushed))
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(SiteToSiteTunnel).where(SiteToSiteTunnel.id == tunnel_id))
            await db.execute(delete(Site).where(Site.id.in_(sites)))
            await db.execute(delete(Organization).where(Organization.id == org))
            await db.commit()


def _for_update(tunnel_id: Any, **kw: Any) -> Any:
    from sqlalchemy import select

    from app.models.vpn import SiteToSiteTunnel

    return select(SiteToSiteTunnel).where(SiteToSiteTunnel.id == tunnel_id).with_for_update(**kw)


async def test_a_tunnel_a_request_holds_is_left_to_the_next_check(stored_tunnel) -> None:
    """A push or a teardown holds the tunnel's row for its whole request: the check
    neither waits for it nor writes a verdict beside it."""
    from app.db.session import CelerySessionLocal
    from app.tasks.vpn import _held_as_observed

    async with CelerySessionLocal() as request, CelerySessionLocal() as check:
        await request.execute(_for_update(stored_tunnel.id))

        held = _held_as_observed(check, stored_tunnel.id, stored_tunnel.observed)
        assert await asyncio.wait_for(held, timeout=10) is False

        await request.rollback()
        assert await _held_as_observed(check, stored_tunnel.id, stored_tunnel.observed)
        await check.rollback()


async def test_a_tunnel_the_check_holds_waits_for_its_verdict(stored_tunnel) -> None:
    from sqlalchemy.exc import DBAPIError

    from app.db.session import CelerySessionLocal
    from app.tasks.vpn import _held_as_observed

    async with CelerySessionLocal() as check, CelerySessionLocal() as request:
        assert await _held_as_observed(check, stored_tunnel.id, stored_tunnel.observed)

        with pytest.raises(DBAPIError):
            await request.execute(_for_update(stored_tunnel.id, nowait=True))
        await request.rollback()
        await check.rollback()


@pytest.mark.parametrize("change", ["pushed again", "push failed", "status"])
async def test_a_tunnel_changed_since_it_was_observed_gets_no_verdict(
    stored_tunnel, change: str
) -> None:
    from sqlalchemy import update

    from app.db.session import CelerySessionLocal
    from app.models.vpn import SiteToSiteTunnel
    from app.tasks.vpn import _held_as_observed

    values: dict[str, Any] = {
        "pushed again": {"provisioned_at": datetime.now(UTC) + timedelta(seconds=5)},
        "push failed": {"provisioned_at": None, "status": "error"},
        "status": {"status": "error"},
    }[change]
    async with CelerySessionLocal() as request:
        await request.execute(
            update(SiteToSiteTunnel).where(SiteToSiteTunnel.id == stored_tunnel.id).values(**values)
        )
        await request.commit()

    async with CelerySessionLocal() as check:
        assert not await _held_as_observed(check, stored_tunnel.id, stored_tunnel.observed)
        await check.rollback()
