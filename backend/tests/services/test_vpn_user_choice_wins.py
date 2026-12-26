# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the user asked of a VPN connection stands, and auto-reconnect acts on real drops only.

``vpn.auto_reconnect`` (every minute) also took the connections their user had
disconnected (the Disconnect leaves ``connected_at`` set, which it read as "was up, now
dropped") and brought them up again (E303). A connection
that used up its attempts was never retried again, not even after it had been up in
between (E305). After ten failures it "failed over" to the site's other VPN, and marked the
dead connection connected when that one came up (E315). A Disconnect on the Tailscale page
or through a Fabric change left the saved record as it was, so the status sync raised a
down alert for it and auto-reconnect undid it (E303, E316).

Real PostgreSQL through the ``db_session`` savepoint fixture; the daemons are faked.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.api.v1.endpoints import vpn as vpn_ep
from app.models.core import Organization, Site
from app.models.vpn import SiteVPNConfiguration, VPNConnectionRecord, VPNReconnectState
from app.services import vpn_integration
from app.services.adapter_overlay_vpn import OverlayVPNApplierService
from app.services.vpn_integration import PersistentVPNService
from app.services.vpn_reconnect import VPNReconnectService


@pytest.fixture
async def org(db_session: Any) -> Organization:
    row = Organization(name="Reconnect", slug=f"reconnect-{uuid4().hex[:8]}")
    db_session.add(row)
    await db_session.flush()
    return row


async def _conn(db: Any, org: Organization, vpn_type: str, status: str, **kw: Any) -> Any:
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


async def _auto_connect_site(db: Any, org: Organization) -> None:
    """A site with a VPN config as the site page saves it: enabled, auto_connect on."""
    site = Site(organization_id=org.id, name="Site", slug=f"site-{uuid4().hex[:8]}")
    db.add(site)
    await db.flush()
    db.add(
        SiteVPNConfiguration(
            site_id=site.id, organization_id=org.id, vpn_type="tailscale", enabled=True,
            auto_connect=True, is_primary=True,
        )
    )  # fmt: skip
    await db.flush()


async def _two_cycles(db: Any) -> int:
    """Two runs of the task, and how many attempts they made. The first run that sees a
    drop only notes it: its retry is due from the next run on."""
    svc = VPNReconnectService(db)
    return sum([(await svc.check_and_reconnect())["attempted"] for _ in range(2)])


async def _state(db: Any, rec: Any) -> VPNReconnectState | None:
    return (
        await db.execute(
            select(VPNReconnectState)
            .where(VPNReconnectState.connection_id == rec.id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one_or_none()


@pytest.fixture
def commands(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, ...]]:
    """Every command auto-reconnect runs. Each one fails."""
    ran: list[tuple[str, ...]] = []

    async def _run(*args: str, timeout: float = 30.0) -> tuple[int, str]:
        ran.append(args)
        return 1, "no answer"

    monkeypatch.setattr(VPNReconnectService, "_run_cmd", staticmethod(_run))
    monkeypatch.setattr(
        VPNReconnectService,
        "_tailscale_preflight",
        staticmethod(AsyncMock(return_value=(None, False))),
    )
    return ran


@pytest.fixture
def alerts(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    a = SimpleNamespace(
        on_reconnect_started=AsyncMock(),
        on_reconnect_success=AsyncMock(),
        on_reconnect_exhausted=AsyncMock(),
        on_connection_down=AsyncMock(),
        on_connection_restored=AsyncMock(),
    )
    monkeypatch.setattr(VPNReconnectService, "_get_alert_service", AsyncMock(return_value=a))
    from app.services import vpn_alerts

    monkeypatch.setattr(vpn_alerts, "VPNAlertService", lambda _session: a)
    return a


@pytest.mark.parametrize("vpn_type", ["tailscale", "netbird", "wireguard", "openvpn"])
async def test_a_connection_its_user_disconnected_stays_down(
    db_session, org, commands, alerts, vpn_type
) -> None:
    """E303: the row as ``POST /vpn/connections/{id}/action`` leaves it."""
    rec = await _conn(db_session, org, vpn_type, "disconnected", connected_at=datetime.now(UTC))

    assert await _two_cycles(db_session) == 0

    assert commands == []
    assert rec.status == "disconnected"
    alerts.on_reconnect_started.assert_not_awaited()


async def test_only_a_dropped_tailscale_node_is_brought_back_here(
    db_session, org, commands, alerts
) -> None:
    """E303: the sidecar and the NetBird daemon retry the other tunnels themselves; a
    second retry here only failed, and alerted once more for one drop."""
    await _auto_connect_site(db_session, org)
    for vpn_type in ("netbird", "wireguard", "openvpn"):
        await _conn(db_session, org, vpn_type, "error")
    await _conn(db_session, org, "tailscale", "error")

    await _two_cycles(db_session)

    assert commands == [("tailscale", "up")]
    alerts.on_reconnect_started.assert_awaited_once()


async def test_a_disconnect_during_an_attempt_wins(
    db_session, org, commands, alerts, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E303: the attempt takes up to 30 seconds, and its success was then written over
    the user's Disconnect."""
    await _auto_connect_site(db_session, org)
    rec = await _conn(db_session, org, "tailscale", "error")

    async def _attempt(self: Any, connection: Any) -> tuple[bool, None]:
        from sqlalchemy import update

        # The user's own request, in another session.
        await db_session.execute(
            update(VPNConnectionRecord)
            .where(VPNConnectionRecord.id == rec.id)
            .values(status="disconnected")
            .execution_options(synchronize_session=False)
        )
        return True, None

    monkeypatch.setattr(VPNReconnectService, "_attempt_reconnect", _attempt)

    assert await _two_cycles(db_session) == 1

    assert rec.status == "disconnected"
    alerts.on_reconnect_success.assert_not_awaited()
    # The node came up after its user had taken it down (E1383).
    assert commands == [("tailscale", "down")]


async def test_a_disconnect_before_its_turn_needs_no_attempt(
    db_session, org, commands, alerts, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1383: the list is read once, and each attempt before this one takes up to 30 s."""
    await _auto_connect_site(db_session, org)
    first = await _conn(db_session, org, "tailscale", "error", name="first")
    second = await _conn(db_session, org, "tailscale", "error", name="second")
    tried: list[Any] = []

    async def _attempt(self: Any, connection: Any) -> tuple[bool, str]:
        from sqlalchemy import update

        tried.append(connection.id)
        other = second if connection.id == first.id else first
        await db_session.execute(
            update(VPNConnectionRecord)
            .where(VPNConnectionRecord.id == other.id)
            .values(status="disconnected")
            .execution_options(synchronize_session=False)
        )
        return False, "no answer"

    monkeypatch.setattr(VPNReconnectService, "_attempt_reconnect", _attempt)

    assert await _two_cycles(db_session) == 1
    assert len(tried) == 1 and commands == []


@pytest.mark.parametrize("status", ["connected", "disconnected"])
async def test_a_connection_that_was_up_again_is_retried_after_its_next_drop(
    db_session, org, commands, alerts, status
) -> None:
    """E305."""
    await _auto_connect_site(db_session, org)
    rec = await _conn(db_session, org, "tailscale", status)
    now = datetime.now(UTC)
    db_session.add(
        VPNReconnectState(
            connection_id=rec.id, attempt_count=10, max_attempts=10, backoff_seconds=3600,
            state="exhausted", last_error="no answer", created_at=now, updated_at=now,
        )
    )  # fmt: skip
    await db_session.flush()
    svc = VPNReconnectService(db_session)
    await svc.check_and_reconnect()
    assert commands == []

    rec.status = "error"  # the next drop
    await db_session.flush()
    await svc.check_and_reconnect()

    assert commands == [("tailscale", "up")]
    state = await _state(db_session, rec)
    assert (state.state, state.attempt_count, state.backoff_seconds) == ("retrying", 1, 60)


async def test_attempts_that_ran_out_stay_so_while_the_connection_is_down(
    db_session, org, commands, alerts
) -> None:
    """E305, the control: a connection that is still down is not started over."""
    rec = await _conn(db_session, org, "tailscale", "error")
    now = datetime.now(UTC)
    db_session.add(
        VPNReconnectState(
            connection_id=rec.id, attempt_count=10, max_attempts=10, backoff_seconds=3600,
            state="exhausted", created_at=now, updated_at=now,
        )
    )  # fmt: skip
    await db_session.flush()

    await VPNReconnectService(db_session).check_and_reconnect()

    assert commands == []
    assert (await _state(db_session, rec)).state == "exhausted"


@pytest.mark.parametrize("vpn_type", ["wireguard", "openvpn", "netbird"])
@pytest.mark.parametrize("state", ["exhausted", "retrying"])
async def test_a_tunnel_nothing_retries_here_shows_no_attempts(
    db_session, org, commands, alerts, vpn_type, state
) -> None:
    """E305: the attempts an earlier version made stayed on a tunnel that is down, so its
    page said "exhausted" or "retrying" for good."""
    rec = await _conn(db_session, org, vpn_type, "error")
    now = datetime.now(UTC)
    db_session.add(
        VPNReconnectState(
            connection_id=rec.id, attempt_count=10, max_attempts=10, backoff_seconds=3600,
            state=state, last_error="no answer", next_retry_at=now, created_at=now,
            updated_at=now,
        )
    )  # fmt: skip
    await db_session.flush()

    await VPNReconnectService(db_session).check_and_reconnect()

    left = await _state(db_session, rec)
    assert (left.state, left.attempt_count, left.last_error) == ("idle", 0, None)
    assert (rec.status, commands) == ("error", [])


async def test_another_providers_tunnel_never_makes_this_one_connected(
    db_session, org, alerts, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E315: the last failed attempt tried the site's next VPN config instead, and its
    success was written onto the connection that is down."""
    rec = await _conn(db_session, org, "tailscale", "error")
    site = Site(organization_id=org.id, name="Branch", slug=f"branch-{uuid4().hex[:8]}")
    db_session.add(site)
    await db_session.flush()
    for vpn_type, priority in (("tailscale", 0), ("netbird", 1)):
        db_session.add(
            SiteVPNConfiguration(
                site_id=site.id, organization_id=org.id, vpn_type=vpn_type, enabled=True,
                auto_connect=True, priority=priority, is_primary=priority == 0,
            )
        )  # fmt: skip
    now = datetime.now(UTC)
    db_session.add(
        VPNReconnectState(
            connection_id=rec.id, attempt_count=9, max_attempts=10, backoff_seconds=30,
            next_retry_at=now - timedelta(seconds=1), state="retrying",
            created_at=now, updated_at=now,
        )
    )  # fmt: skip
    await db_session.flush()
    ran: list[tuple[str, ...]] = []

    async def _run(*args: str, timeout: float = 30.0) -> tuple[int, str]:
        ran.append(args)
        return (0, "") if args[0] == "netbird" else (1, "no answer")

    monkeypatch.setattr(VPNReconnectService, "_run_cmd", staticmethod(_run))
    monkeypatch.setattr(
        VPNReconnectService,
        "_tailscale_preflight",
        staticmethod(AsyncMock(return_value=(None, False))),
    )

    await VPNReconnectService(db_session).check_and_reconnect()

    assert ran == [("tailscale", "up")]
    assert rec.status == "error"
    alerts.on_reconnect_exhausted.assert_awaited_once()


# ── the record says what the user did, whichever page it was done on ─────────


@pytest.fixture
def node(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """The one Tailscale daemon: its state, and the page's actions on it."""
    n = SimpleNamespace(state="Running")

    async def _down() -> dict[str, Any]:
        n.state = "Stopped"
        return {"success": True, "message": "down"}

    async def _up(**_kw: Any) -> dict[str, Any]:
        n.state = "Running"
        return {"success": True, "message": "up"}

    async def _logout() -> dict[str, Any]:
        n.state = "NeedsLogin"
        return {"success": True, "message": "out"}

    setup = SimpleNamespace(disconnect=_down, reconnect=_up, logout=_logout)

    async def _status(refresh: bool = False) -> Any:
        return SimpleNamespace(backend_state=n.state, is_connected=n.state == "Running", peers=[])

    manager = SimpleNamespace(
        tailscale=SimpleNamespace(get_status=_status),
        netbird=SimpleNamespace(
            get_status=AsyncMock(return_value={"connected": False}),
            disconnect=AsyncMock(return_value={"success": True, "message": "down"}),
        ),
    )
    monkeypatch.setattr(vpn_ep, "get_tailscale_setup", lambda: setup)
    monkeypatch.setattr(vpn_ep, "get_vpn_manager", lambda: manager)
    monkeypatch.setattr(vpn_integration, "get_vpn_manager", lambda: manager)
    monkeypatch.setattr(vpn_integration, "TailscaleSetupService", lambda: setup)
    return n


def _admin(org: Organization) -> Any:
    return SimpleNamespace(
        id=uuid4(), organization_id=org.id, is_superuser=True, role="super_admin",
        is_site_limited=False, accessible_site_ids=set(),
    )  # fmt: skip


async def _page(name: str, db: Any, user: Any) -> Any:
    import inspect

    route = getattr(vpn_ep, name)
    known = {"session": db, "user": user}
    return await route(
        **{k: v for k, v in known.items() if k in inspect.signature(route).parameters}
    )


@pytest.mark.parametrize("action", ["disconnect_tailscale", "logout_tailscale"])
async def test_a_disconnect_on_the_tailscale_page_is_no_drop(
    db_session, org, commands, alerts, node, action
) -> None:
    """E303."""
    rec = await _conn(db_session, org, "tailscale", "connected", connected_at=datetime.now(UTC))

    assert (await _page(action, db_session, _admin(org))).success
    await PersistentVPNService.sync_live_connections(db_session)
    await _two_cycles(db_session)

    assert (rec.status, rec.connected_at) == ("disconnected", None)
    alerts.on_connection_down.assert_not_awaited()
    assert commands == []


async def test_a_reconnect_on_the_tailscale_page_is_seen_on_the_record(
    db_session, org, alerts, node
) -> None:
    """E303, the other way: a record that stays "disconnected" is not synced again."""
    rec = await _conn(db_session, org, "tailscale", "disconnected")
    node.state = "Stopped"

    assert (await _page("reconnect_tailscale", db_session, _admin(org))).success

    assert rec.status == "connected"


@pytest.mark.parametrize("status", ["disconnected", "error"])
async def test_a_login_that_waits_for_the_browser_is_not_a_drop(
    db_session, org, commands, alerts, node, monkeypatch: pytest.MonkeyPatch, status
) -> None:
    """E303: showing the login URL made the record "connecting"; the sync found the node
    logged out, and ten failed reconnects later a critical alert followed, all while its
    user was in the browser."""
    from contextlib import asynccontextmanager

    from app.schemas.vpn import TailscaleInteractiveLoginRequest

    rec = await _conn(db_session, org, "tailscale", status)
    node.state = "NeedsLogin"
    finish: list[Any] = []

    async def _login(on_login: Any = None, **_kw: Any) -> dict[str, Any]:
        finish.append(on_login)
        return {"success": True, "login_url": "https://login.example", "state": "awaiting_auth"}

    @asynccontextmanager
    async def _own_session() -> Any:
        yield db_session

    vpn_ep.get_tailscale_setup().login_interactive = _login
    monkeypatch.setattr(vpn_ep, "async_session_factory", _own_session, raising=False)
    monkeypatch.setattr(db_session, "commit", db_session.flush)
    monkeypatch.setattr(vpn_ep, "_resolve_tailscale_netfilter_mode", AsyncMock(return_value=None))

    reply = await vpn_ep.tailscale_login_interactive(
        TailscaleInteractiveLoginRequest(), session=db_session, user=_admin(org)
    )
    assert (reply.success, rec.status) == (True, status)
    if status == "disconnected":
        await PersistentVPNService.sync_live_connections(db_session)
        assert await _two_cycles(db_session) == 0
    alerts.on_connection_down.assert_not_awaited()

    node.state = "Running"  # authorized in the browser
    await finish[0]()

    assert (rec.status, rec.connected_at is not None) == ("connected", True)


@pytest.mark.parametrize("was", ["disconnected", "not_configured"])
@pytest.mark.parametrize("state", ["Running", "Stopped", "Starting"])
async def test_a_login_nobody_wrote_down_is_found_by_the_sync(
    db_session, org, alerts, node, state, was
) -> None:
    """E303: the API process that waited for the browser login was replaced before it
    ended. The node was up, and its record said "disconnected" for good, or for the first
    login "not configured"."""
    before = datetime.now(UTC) - timedelta(days=3)
    rec = await _conn(db_session, org, "tailscale", was, connected_at=before)
    node.state = state

    await PersistentVPNService.sync_live_connections(db_session)

    assert rec.status == ("connected" if state == "Running" else was)
    assert (rec.connected_at > before) is (state == "Running")
    alerts.on_connection_down.assert_not_awaited()
    alerts.on_connection_restored.assert_not_awaited()


@pytest.mark.parametrize("vpn_type", ["tailscale", "netbird"])
async def test_an_applied_overlay_disconnect_is_on_the_record(
    db_session, org, commands, alerts, node, vpn_type
) -> None:
    """E316: the staged Fabric change took the daemon down and left the record as it
    was: a false down alert, and the reconnect brought it back."""
    rec = await _conn(db_session, org, vpn_type, "connected", connected_at=datetime.now(UTC))
    change = SimpleNamespace(
        feature=f"overlay.{vpn_type}.disconnect", target_id=None, organization_id=org.id
    )

    await OverlayVPNApplierService(db_session).build_applier(change)(change)
    await PersistentVPNService.sync_live_connections(db_session)

    assert (rec.status, rec.connected_at) == ("disconnected", None)
    alerts.on_connection_down.assert_not_awaited()


async def test_an_applied_overlay_connect_is_on_the_record(
    db_session, org, alerts, node, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E316: the record stayed "disconnected", which the status sync leaves alone, so the
    tunnel never showed as up."""
    rec = await _conn(db_session, org, "wireguard", "disconnected", wireguard_config_content="x")
    wireguard = SimpleNamespace(
        connect=AsyncMock(return_value={"success": True, "message": "starting"}),
        get_status=AsyncMock(return_value={"status": "connecting"}),
    )
    monkeypatch.setattr(vpn_integration.get_vpn_manager(), "wireguard", wireguard, raising=False)
    change = SimpleNamespace(
        feature="overlay.wireguard.connect", target_id=rec.id, organization_id=org.id
    )

    await OverlayVPNApplierService(db_session).build_applier(change)(change)

    assert rec.status == "connecting"
