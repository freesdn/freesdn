# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Ordinary WireGuard and OpenVPN writes wait for the tunnel hold (G10-20).

A site-to-site tunnel's write to a gateway that may have reached it and has no settled
outcome holds the gateway: applying the service there puts what that write left saved
in effect. The tunnel engine's own writes looked at the hold; a WireGuard or OpenVPN
change made outside it (the gateway routes, the staged OPNsense VPN changes) applied
the service anyway.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.base import AdapterResult
from app.models.staging import AdapterPendingChange
from app.modules.firewall.models import GatewayConnection
from app.services.vpn_orchestration import HELD_BY_ANOTHER_TUNNEL, side_identity
from tests.services.gateway._opnsense_left_behind import left_behind
from tests.services.test_change_groups import (  # noqa: F401
    _Gateway,
    _service,
    _tunnel,
    mode,
    world,
)


async def _tunnel_write(db, world, status: str, *, on: int = 0, destination: str = "") -> None:  # noqa: F811
    """A tunnel's push recorded against ``world.ctrls[on]``, in ``status``."""
    db.add(
        AdapterPendingChange(
            organization_id=world.org.id,
            controller_id=world.ctrls[on].id,
            site_id=world.sites[on].id,
            feature="direct.vpn.s2s.push",
            operation="create",
            target_id=str(uuid4()),
            payload={"destination": destination} if destination else {},
            status=status,
        )
    )
    await db.commit()


class _Client:
    """An OPNsense client that records each write it is asked for."""

    def __init__(self) -> None:
        self.called: list[str] = []

    async def close(self) -> None:
        return None

    # What is read before a write that reloads the rules: no alias waits there.
    async def config_history(self) -> list[Any]:
        return []

    async def get_aliases(self) -> dict[str, Any]:
        return {"rows": []}

    async def each_load_fills_the_tables(self) -> bool:
        return False

    def __getattr__(self, name: str) -> Any:
        async def call(*_a: Any, **_kw: Any) -> dict[str, str]:
            self.called.append(name)
            return {"result": "saved"}

        return call


async def _staged_vpn_write(
    db,
    world,  # noqa: F811
    feature: str,
    operation: str,
    client: _Client | None = None,
) -> list[str]:
    from app.services.adapter_opnsense_vpn import GatewayOpnsenseVpnService

    svc = GatewayOpnsenseVpnService(db)
    client = client or _Client()

    async def _resolve(*_a: Any) -> Any:
        return world.ctrls[0]

    async def _get_client(_ctrl: Any) -> _Client:
        return client

    svc._resolve_controller_or_gateway = _resolve  # type: ignore[method-assign]
    svc._get_client = _get_client  # type: ignore[method-assign]
    change = SimpleNamespace(
        controller_id=world.ctrls[0].id,
        organization_id=world.org.id,
        feature=feature,
        operation=operation,
        payload={},
        target_id="u1",
    )
    await svc.build_applier(change)(change)
    return client.called


STAGED = [
    pytest.param("opnsense.vpn.wireguard.apply", "create", id="WireGuard apply"),
    pytest.param("opnsense.vpn.openvpn.apply", "create", id="OpenVPN apply"),
    pytest.param("opnsense.vpn.wireguard.peer", "delete", id="WireGuard peer delete"),
    pytest.param("opnsense.vpn.openvpn.instance", "delete", id="OpenVPN instance delete"),
]


@pytest.mark.parametrize(("feature", "operation"), STAGED)
async def test_a_staged_vpn_write_waits_while_a_tunnel_write_is_unsettled(
    db_session,
    world,  # noqa: F811
    feature,
    operation,
) -> None:
    await _tunnel_write(db_session, world, "reconciliation_required")
    client = _Client()

    with pytest.raises(HTTPException) as raised:
        await _staged_vpn_write(db_session, world, feature, operation, client)

    assert raised.value.status_code == 409
    assert raised.value.detail == HELD_BY_ANOTHER_TUNNEL
    assert client.called == []


async def test_a_tunnel_write_through_another_record_of_the_box_holds_it(
    db_session,
    world,  # noqa: F811
) -> None:
    """A gateway is its hardware: a write recorded against another controller record
    that went to this box holds it too."""
    await _tunnel_write(
        db_session, world, "applying", on=1, destination=side_identity(world.ctrls[0])
    )

    client = _Client()

    with pytest.raises(HTTPException) as raised:
        await _staged_vpn_write(db_session, world, "opnsense.vpn.wireguard.apply", "create", client)

    assert raised.value.status_code == 409
    assert client.called == []


@pytest.mark.parametrize(
    ("status", "on"),
    [
        pytest.param("applied", 0, id="a settled write"),
        pytest.param("failed", 0, id="a refused write"),
        pytest.param("pending", 0, id="a write never sent"),
        pytest.param("reconciliation_required", 1, id="another box"),
    ],
)
async def test_a_staged_vpn_write_goes_on_when_nothing_holds_the_box(
    db_session,
    world,  # noqa: F811
    status,
    on,
) -> None:
    await _tunnel_write(db_session, world, status, on=on)

    called = await _staged_vpn_write(db_session, world, "opnsense.vpn.wireguard.apply", "create")

    assert called == ["apply_wireguard_changes"]


async def test_the_last_check_renews_the_writes_claim_only_when_nothing_holds(
    db_session,
    world,  # noqa: F811
    monkeypatch,
) -> None:
    """The hold's reads can wait on other transactions; the write's claim is renewed
    after them, as a tunnel side's last check renews its own."""
    from app.services import adapter_staging
    from app.services.vpn_orchestration import VPNOrchestrationService

    renewed: list[bool] = []

    async def _renewed() -> None:
        renewed.append(True)

    monkeypatch.setattr(adapter_staging, "claim_renewed", _renewed)
    svc = VPNOrchestrationService(db_session)
    ctrl = world.ctrls[0]

    assert await svc.held_for_a_vpn_write(ctrl.id, side_identity(ctrl)) is None
    assert renewed == [True]

    await _tunnel_write(db_session, world, "applying")
    assert await svc.held_for_a_vpn_write(ctrl.id, side_identity(ctrl)) is not None
    assert renewed == [True]


async def test_a_tunnel_is_not_written_while_staged_rules_wait(
    db_session,
    world,  # noqa: F811
    monkeypatch,
) -> None:
    """E503: OPNsense reloads its firewall rules when WireGuard is applied, so a tunnel's
    push (or its removal) loaded the staged rules that wait there, without the guard that
    puts them back when they cut FreeSDN off. E709: so it does with OpenVPN."""
    from datetime import UTC, datetime

    from app.services import adapter_staging
    from app.services.vpn_orchestration import VPNOrchestrationService

    async def _renewed() -> None:
        return None

    monkeypatch.setattr(adapter_staging, "claim_renewed", _renewed)
    ctrl = world.ctrls[0]
    svc = VPNOrchestrationService(db_session)

    async def held(vpn_type: str, on: Any = ctrl) -> str | None:
        tunnel = SimpleNamespace(id=uuid4(), config_a={"vpn_type": vpn_type})
        return await svc.held_when_written(tunnel, None, on, side_identity(on))

    assert await held("wireguard") is None
    assert await held("openvpn") is None
    db_session.add(
        AdapterPendingChange(
            organization_id=world.org.id,
            controller_id=ctrl.id,
            site_id=world.sites[0].id,
            feature="opnsense.firewall.rule",
            operation="create",
            payload={},
            status="applied",
            applied_at=datetime.now(UTC),
            applied_response={"restore_point": "config-1796474000.0001.xml"},
        )
    )
    await db_session.commit()

    assert "are waiting to be loaded" in (await held("wireguard") or "")
    assert "are waiting to be loaded" in (await held("openvpn") or "")
    assert await held("wireguard", world.ctrls[1]) is None


@pytest.mark.parametrize(
    ("resolved", "what"),
    [(True, "firewall_rule"), (False, "firewall_rule"), (True, "alias")],
    ids=["alert-resolved", "alert-open", "alias"],
)
@pytest.mark.parametrize("change", ["push", "removal"])
@pytest.mark.parametrize("vpn_type", ["wireguard", "openvpn"])
async def test_a_tunnel_is_not_changed_on_one_side_only(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
    vpn_type: str,
    change: str,
    resolved: bool,
    what: str,
) -> None:
    """E503, E705, E709: a gateway holds a rule (or an alias) that cuts FreeSDN off, and the
    tunnel's service would start it. With the alert about it resolved, the tunnel's write
    started it. While that was open the write was refused at that side's turn, when the other
    side had been written: a tunnel was gone from one gateway and left on the other."""
    log: list[str] = []
    a, b = world.gateways
    svc = _service(db_session, {a.id: _Gateway(log, "a"), b.id: _Gateway(log, "b")})
    tunnel = _tunnel(world)
    tunnel.config_a["vpn_type"] = tunnel.config_b["vpn_type"] = vpn_type
    if change == "removal":
        assert await svc._push_to_gateways(tunnel) is True
        log.clear()
    holds = world.ctrls[1]
    db_session.add(
        GatewayConnection(
            id=holds.id,
            org_id=world.org.id,
            site_id=world.sites[1].id,
            name="gw1",
            vendor="opnsense",
            host=holds.host,
            port=holds.port,
        )
    )
    await db_session.flush()
    feature = f"direct.gateway.{what}"
    db_session.add(left_behind(world.org.id, holds.id, resolved=resolved, feature=feature))
    await db_session.commit()

    done = await (
        svc._push_to_gateways(tunnel) if change == "push" else svc._remove_from_gateways(tunnel)
    )

    assert done is False and log == []
    assert "Side b" in tunnel.error_message
    if resolved:
        assert f"{feature} create of " in tunnel.error_message
        # Every way on is in what the tunnel keeps of it (E763).
        assert "on the firewall itself or with a staged delete; once corrected, load them" in (
            tunnel.error_message
        )
        assert "on the gateway's own page, where that can be confirmed" in tunnel.error_message
    else:
        assert "load the staged changes first" in tunnel.error_message


# ── the gateway routes ───────────────────────────────────────────────────────


def _gateway_service(db, world) -> tuple[Any, list[str]]:  # noqa: F811
    from app.modules.firewall.gateway_service import GatewayService

    svc = GatewayService(db)
    called: list[str] = []

    def _recorded(name: str):
        async def call(*_a: Any, **_kw: Any) -> AdapterResult:
            called.append(name)
            return AdapterResult.ok(data={"uuid": "v1"})

        return call

    adapter = SimpleNamespace(
        delete_wireguard_server=_recorded("delete_wireguard_server"),
        delete_wireguard_peer=_recorded("delete_wireguard_peer"),
        delete_openvpn_instance=_recorded("delete_openvpn_instance"),
    )
    # The gateway FreeSDN pairs with world.ctrls[0]: the paired controller has the
    # gateway's id, and both point at the same box.
    ctrl = world.ctrls[0]
    gateway = SimpleNamespace(
        id=ctrl.id,
        name="gw0",
        vendor="opnsense",
        org_id=world.org.id,
        site_id=world.sites[0].id,
        host=ctrl.host,
        port=ctrl.port,
    )

    async def _get_gw(*_a: Any, **_kw: Any) -> Any:
        return gateway

    @asynccontextmanager
    async def _connected(*_a: Any, **_kw: Any):
        yield adapter

    svc._get_gw = _get_gw  # type: ignore[method-assign]
    svc._connected = _connected  # type: ignore[method-assign]
    return svc, called


ROUTES = [
    pytest.param("delete_live_wireguard_server", id="WireGuard server"),
    pytest.param("delete_live_wireguard_peer", id="WireGuard peer"),
    pytest.param("delete_live_openvpn_instance", id="OpenVPN instance"),
]


@pytest.mark.parametrize("route", ROUTES)
async def test_a_gateway_vpn_write_waits_while_a_tunnel_write_is_unsettled(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
    route,
) -> None:
    await _tunnel_write(db_session, world, "reconciliation_required")
    svc, called = _gateway_service(db_session, world)

    with pytest.raises(HTTPException) as raised:
        await getattr(svc, route)(uuid4(), world.org.id, "v1")

    assert raised.value.status_code == 409
    assert raised.value.detail == HELD_BY_ANOTHER_TUNNEL
    assert called == []


@pytest.mark.parametrize("route", ROUTES)
async def test_a_gateway_vpn_write_goes_on_when_the_tunnel_write_is_settled(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
    route,
) -> None:
    await _tunnel_write(db_session, world, "applied")
    svc, called = _gateway_service(db_session, world)

    await getattr(svc, route)(uuid4(), world.org.id, "v1")

    assert len(called) == 1


# ── A5: refused before the claim, the change stays pending ───────────────────


@pytest.mark.parametrize("feature", ["opnsense.vpn.wireguard.apply", "opnsense.vpn.openvpn.apply"])
async def test_a_held_staged_vpn_change_stays_pending(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
    feature,
) -> None:
    """Refused by the hold before its claim: nothing is sent, the row is still pending,
    and it applies once the tunnel's write is settled, with no need to stage it again
    (A5)."""
    from sqlalchemy import update

    from app.services.adapter_staging import AdapterStagingService

    svc = AdapterStagingService(db_session)
    row = await svc.stage_change(
        organization_id=world.org.id,
        controller_id=world.ctrls[0].id,
        site_id=world.sites[0].id,
        feature=feature,
        operation="create",
        payload={},
    )
    await _tunnel_write(db_session, world, "reconciliation_required")
    sent: list[str] = []

    async def applier(change: Any) -> dict[str, str]:
        sent.append(change.feature)
        return {"result": "saved"}

    with pytest.raises(HTTPException) as raised:
        await svc.apply_change(row.id, force=True, applier=applier)

    assert raised.value.status_code == 409
    assert raised.value.detail.startswith(HELD_BY_ANOTHER_TUNNEL)
    assert "stays pending" in raised.value.detail
    await db_session.refresh(row)
    assert row.status == "pending"
    assert sent == []

    await db_session.execute(
        update(AdapterPendingChange)
        .where(AdapterPendingChange.feature == "direct.vpn.s2s.push")
        .values(status="applied")
    )
    await db_session.commit()
    done = await svc.apply_change(row.id, force=True, applier=applier)

    assert sent == [feature]
    assert done.status == "applied"


async def test_a_tunnel_write_through_another_record_holds_the_change_before_its_claim(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
) -> None:
    """A write recorded against another controller record that went to this box holds
    a staged change to it before its claim too: refused, still pending (A5)."""
    from app.services.adapter_staging import AdapterStagingService

    svc = AdapterStagingService(db_session)
    row = await svc.stage_change(
        organization_id=world.org.id,
        controller_id=world.ctrls[0].id,
        site_id=world.sites[0].id,
        feature="opnsense.vpn.wireguard.apply",
        operation="create",
        payload={},
    )
    await _tunnel_write(
        db_session, world, "applying", on=1, destination=side_identity(world.ctrls[0])
    )
    sent: list[str] = []

    async def applier(change: Any) -> dict[str, str]:
        sent.append(change.feature)
        return {"result": "saved"}

    with pytest.raises(HTTPException) as raised:
        await svc.apply_change(row.id, force=True, applier=applier)

    assert raised.value.status_code == 409
    assert raised.value.detail.startswith(HELD_BY_ANOTHER_TUNNEL)
    await db_session.refresh(row)
    assert row.status == "pending"
    assert sent == []


# ── A4: a start or restart of the VPN service waits for the hold too ─────────
# Starting or restarting OpenVPN or WireGuard applies its saved configuration, which
# puts what a tunnel's unsettled write left saved on the box in effect. The service
# routes (staged, the gateway's, the diagnostics restart) did not look at the hold.


@pytest.mark.parametrize(
    ("action", "service", "waits"),
    [
        ("restart", "openvpn", True),
        ("start", "wireguard", True),
        ("restart", "wireguard/0b1c", True),  # an OPNsense instance's row
        ("start", "wireguardd", True),  # pfSense's WireGuard package
        ("restart", "OpenVPN", True),
        ("stop", "openvpn", False),  # a stop applies nothing
        ("restart", "unbound", False),
        ("restart", "", False),
        ("restart", None, False),
    ],
)
def test_a_start_of_a_tunnel_service_is_told_apart(action, service, waits) -> None:
    from app.services.vpn_orchestration import starts_a_tunnel_service

    assert starts_a_tunnel_service(action, service) is waits


async def _staged_service_change(
    db,
    world,  # noqa: F811
    vendor: str,
    feature: str,
    service: str,
    client: _Client,
) -> list[str]:
    from app.services.adapter_opnsense_services import GatewayOpnsenseServicesService
    from app.services.adapter_pfsense_services import GatewayPfsenseServicesService

    kind = GatewayOpnsenseServicesService if vendor == "opnsense" else GatewayPfsenseServicesService
    svc = kind(db)

    async def _resolve(*_a: Any) -> Any:
        return world.ctrls[0]

    async def _get_client(_ctrl: Any) -> _Client:
        return client

    svc._resolve_controller_or_gateway = _resolve  # type: ignore[method-assign]
    svc._get_client = _get_client  # type: ignore[method-assign]
    change = SimpleNamespace(
        controller_id=world.ctrls[0].id,
        organization_id=world.org.id,
        feature=feature,
        operation="create",
        payload={},
        target_id=service,
    )
    await svc.build_applier(change)(change)
    return client.called


SERVICE_CHANGES = [
    pytest.param("opnsense", "opnsense.services.restart", "openvpn", id="OPNsense OpenVPN"),
    pytest.param("opnsense", "opnsense.services.start", "wireguard", id="OPNsense WireGuard"),
    pytest.param("pfsense", "pfsense.services.restart", "wireguardd", id="pfSense WireGuard"),
]


@pytest.mark.parametrize(("vendor", "feature", "service"), SERVICE_CHANGES)
async def test_a_staged_start_of_a_vpn_service_waits_while_a_tunnel_write_is_unsettled(
    db_session,
    world,  # noqa: F811
    vendor,
    feature,
    service,
) -> None:
    await _tunnel_write(db_session, world, "reconciliation_required")
    client = _Client()

    with pytest.raises(HTTPException) as raised:
        await _staged_service_change(db_session, world, vendor, feature, service, client)

    assert raised.value.status_code == 409
    assert raised.value.detail == HELD_BY_ANOTHER_TUNNEL
    assert client.called == []


@pytest.mark.parametrize(
    ("vendor", "feature", "service"),
    [
        *SERVICE_CHANGES[:1],
        pytest.param("opnsense", "opnsense.services.stop", "openvpn", id="a stop"),
        pytest.param("opnsense", "opnsense.services.restart", "unbound", id="another service"),
    ],
)
async def test_a_staged_service_change_goes_on_when_nothing_holds_it(
    db_session,
    world,  # noqa: F811
    vendor,
    feature,
    service,
) -> None:
    if service != "openvpn" or feature.endswith(".stop"):
        # Held, but this change starts no tunnel service.
        await _tunnel_write(db_session, world, "reconciliation_required")
    client = _Client()

    called = await _staged_service_change(db_session, world, vendor, feature, service, client)

    assert called == [f"{feature.rsplit('.', 1)[-1]}_service"]


async def test_a_held_staged_restart_of_a_vpn_service_stays_pending(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
) -> None:
    from app.services.adapter_staging import AdapterStagingService

    svc = AdapterStagingService(db_session)
    row = await svc.stage_change(
        organization_id=world.org.id,
        controller_id=world.ctrls[0].id,
        site_id=world.sites[0].id,
        feature="opnsense.services.restart",
        operation="create",
        payload={},
        target_id="openvpn",
    )
    await _tunnel_write(db_session, world, "reconciliation_required")
    sent: list[str] = []

    async def applier(change: Any) -> dict[str, str]:
        sent.append(change.feature)
        return {"result": "ok"}

    with pytest.raises(HTTPException) as raised:
        await svc.apply_change(row.id, force=True, applier=applier)

    assert raised.value.status_code == 409
    assert "stays pending" in raised.value.detail
    await db_session.refresh(row)
    assert row.status == "pending"
    assert sent == []


def _with_service_control(svc: Any, called: list[str]) -> None:
    """The gateway service's adapter also takes service control."""

    def _recorded(name: str):
        async def call(*_a: Any, **_kw: Any) -> AdapterResult:
            called.append(name)
            return AdapterResult.ok(data={})

        return call

    adapter = SimpleNamespace(
        start_service=_recorded("start_service"),
        stop_service=_recorded("stop_service"),
        restart_service=_recorded("restart_service"),
    )

    @asynccontextmanager
    async def _connected(*_a: Any, **_kw: Any):
        yield adapter

    svc._connected = _connected  # type: ignore[method-assign]


@pytest.mark.parametrize(
    ("service", "action", "held"),
    [
        ("openvpn", "restart", True),
        ("wireguard", "start", True),
        ("openvpn", "stop", False),
        ("unbound", "restart", False),
    ],
)
async def test_the_gateway_service_route_holds_a_start_of_a_vpn_service(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
    service,
    action,
    held,
) -> None:
    await _tunnel_write(db_session, world, "reconciliation_required")
    svc, called = _gateway_service(db_session, world)
    _with_service_control(svc, called)

    if held:
        with pytest.raises(HTTPException) as raised:
            await svc.control_live_service(uuid4(), world.org.id, service, action)
        assert raised.value.status_code == 409
        assert raised.value.detail == HELD_BY_ANOTHER_TUNNEL
        assert called == []
    else:
        await svc.control_live_service(uuid4(), world.org.id, service, action)
        assert called == [f"{action}_service"]


@pytest.mark.parametrize(("service", "held"), [("openvpn", True), ("unbound", False)])
async def test_the_diagnostics_restart_holds_a_restart_of_openvpn(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
    monkeypatch,
    service,
    held,
) -> None:
    from app.modules.gateway.api import passthrough_api

    await _tunnel_write(db_session, world, "reconciliation_required")
    ctrl = world.ctrls[0]
    gateway = SimpleNamespace(
        id=ctrl.id,
        name="gw",
        vendor="opnsense",
        org_id=world.org.id,
        site_id=world.sites[0].id,
        host=ctrl.host,
        port=ctrl.port,
    )
    called: list[str] = []

    class _Adapter:
        async def __aenter__(self) -> Any:
            return self

        async def __aexit__(self, *_exc: Any) -> bool:
            return False

        async def restart_service(self, name: str) -> AdapterResult:
            called.append(name)
            return AdapterResult.ok(data={})

    async def _gateway(*_a: Any, **_kw: Any) -> Any:
        return gateway

    monkeypatch.setattr(passthrough_api, "get_gateway", _gateway)
    monkeypatch.setattr(passthrough_api, "build_adapter", lambda _gw: _Adapter())
    body = passthrough_api.ServiceRestartRequest(gateway_id=ctrl.id, service_name=service)
    user = SimpleNamespace(id=uuid4(), organization_id=world.org.id)

    if held:
        with pytest.raises(HTTPException) as raised:
            await passthrough_api.restart_service(body, user, db_session)
        assert raised.value.status_code == 409
        assert raised.value.detail == HELD_BY_ANOTHER_TUNNEL
        assert called == []
    else:
        await passthrough_api.restart_service(body, user, db_session)
        assert called == [service]


#: A gateway pointed elsewhere while an action waited: another host, or another port on
#: the same host (the turn key holds the host only).
_MOVES = [
    pytest.param(lambda gw: setattr(gw, "host", "192.0.2.250"), id="another host"),
    pytest.param(lambda gw: setattr(gw, "port", int(gw.port or 443) + 1), id="another port"),
]


@pytest.mark.parametrize("move", _MOVES)
async def test_a_service_action_on_a_gateway_moved_meanwhile_is_refused(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
    move: Any,
) -> None:
    """the action took the turn of the address it read
    first; pointed at another box before its turn came, it went there holding the old
    box's turn, so a tunnel's write on the new box was not kept out. The
    read again refreshes the same row object, so the address it first read is kept
    apart."""
    svc, called = _gateway_service(db_session, world)
    _with_service_control(svc, called)
    gateway = await svc._get_gw(None, None)
    reads = 0

    async def _get_gw(*_a: Any, **_kw: Any) -> Any:
        nonlocal reads
        reads += 1
        if reads > 1:
            move(gateway)  # refreshed in place, as populate_existing does
        return gateway

    svc._get_gw = _get_gw  # type: ignore[method-assign]

    with pytest.raises(HTTPException) as raised:
        await svc.control_live_service(uuid4(), world.org.id, "openvpn", "restart")

    assert raised.value.status_code == 409
    assert "pointed at another address" in raised.value.detail
    assert called == []


@pytest.mark.parametrize("move", _MOVES)
async def test_the_diagnostics_restart_of_a_gateway_moved_meanwhile_is_refused(
    db_session,
    world,  # noqa: F811
    mode,  # noqa: F811
    monkeypatch,
    move: Any,
) -> None:
    """the diagnostics restart built its adapter for the address it
    read first and checked the tunnel hold of that box, then restarted the old box under
    a gateway now pointing elsewhere."""
    from app.modules.gateway.api import passthrough_api

    ctrl = world.ctrls[0]
    gateway = SimpleNamespace(
        id=ctrl.id,
        name="gw",
        vendor="opnsense",
        org_id=world.org.id,
        site_id=world.sites[0].id,
        host=ctrl.host,
        port=ctrl.port,
    )
    called: list[str] = []
    fresh: list[bool] = []

    class _Adapter:
        async def __aenter__(self) -> Any:
            return self

        async def __aexit__(self, *_exc: Any) -> bool:
            return False

        async def restart_service(self, name: str) -> AdapterResult:
            called.append(name)
            return AdapterResult.ok(data={})

    async def _gateway(*_a: Any, fresh: bool = False, **_kw: Any) -> Any:
        fresh_reads.append(fresh)
        if fresh:
            move(gateway)  # pointed elsewhere while it waited
        return gateway

    fresh_reads = fresh
    monkeypatch.setattr(passthrough_api, "get_gateway", _gateway)
    monkeypatch.setattr(passthrough_api, "build_adapter", lambda _gw: _Adapter())
    body = passthrough_api.ServiceRestartRequest(gateway_id=ctrl.id, service_name="openvpn")
    user = SimpleNamespace(id=uuid4(), organization_id=world.org.id)

    with pytest.raises(HTTPException) as raised:
        await passthrough_api.restart_service(body, user, db_session)

    assert raised.value.status_code == 409
    assert "pointed at another address" in raised.value.detail
    assert fresh_reads == [False, True]
    assert called == []
