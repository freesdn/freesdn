# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""The network routes answer for what they did, and count what was asked (E383, E385,
E392 to E395). Real rows in PostgreSQL; the controller is a fake that records its calls.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.api.v1.endpoints import network
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device, DeviceClient, DevicePort
from app.modules.network import api as module_api
from app.modules.network.models import Network, WifiNetwork
from app.modules.network.service import NetworkClientService


class _Controller:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def __aenter__(self) -> _Controller:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_") or name == "set_active_site":  # Omada's alone
            raise AttributeError(name)

        async def _call(*_args: Any, **_kwargs: Any) -> AdapterResult:
            self.calls.append(name)
            return AdapterResult.ok({})

        return _call


async def _device(db: Any, site: Site, ctrl: Controller, mac: str, **fields: Any) -> Device:
    device = Device(
        name=f"sw {mac}",
        site_id=site.id,
        controller_id=ctrl.id,
        device_type="switch",
        mac_address=mac,
        status="online",
        **fields,
    )
    db.add(device)
    await db.flush()
    db.add(DeviceClient(device_id=device.id, mac_address=mac.replace("AA", "02"), is_online=True))
    return device


@pytest_asyncio.fixture
async def world(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    org = Organization(name="network routes", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    sites = [Site(name=n, slug=uuid4().hex, organization_id=org.id) for n in ("a", "b")]
    db_session.add_all(sites)
    await db_session.flush()
    ctrl = Controller(
        name="c", site_id=sites[0].id, controller_type="unifi", host="192.0.2.50", port=443
    )
    db_session.add(ctrl)
    await db_session.flush()
    device = await _device(db_session, sites[0], ctrl, "AA:00:00:00:00:01")
    port = DevicePort(
        device_id=device.id, port_number=1, is_enabled=True, is_poe_enabled=True, vlan_id=1
    )
    vlan = Network(
        site_id=sites[0].id, controller_id=ctrl.id, name="lan", vlan_id=30, external_id="n30"
    )
    wifi = WifiNetwork(
        site_id=sites[0].id, controller_id=ctrl.id, ssid="office", external_id="w1", enabled=True
    )
    db_session.add_all([port, vlan, wifi])
    await db_session.commit()
    client = (
        await db_session.execute(select(DeviceClient).where(DeviceClient.device_id == device.id))
    ).scalar_one()
    box = _Controller()

    async def _adapter(_ctrl: Any) -> _Controller:
        return box

    monkeypatch.setattr(network, "_get_adapter_for_controller", _adapter)
    return SimpleNamespace(
        site=sites[0],
        other=sites[1],
        ctrl=ctrl,
        device=device,
        port=port,
        vlan=vlan,
        wifi=wifi,
        client=client,
        box=box,
        user=CurrentUser(
            user=User(id=uuid4(), organization_id=org.id, role="org_admin", email="a@example.test"),
            permissions=["*"],
            scoped=False,
        ),
    )


# ── E383 ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("purpose", ["wan", "wan2", "site-vpn", "remote-user-vpn"])
async def test_deleting_the_record_of_a_wan_or_vpn_sends_nothing(
    db_session: Any, world: Any, purpose: str
) -> None:
    """E383: an earlier sync stored the controller's WAN and VPN objects as VLANs, and
    deleting such a record deleted the uplink or the VPN on the controller."""
    world.vlan.purpose, world.vlan.vlan_id = purpose, 0
    await db_session.commit()

    out = await network.delete_vlan(
        str(world.vlan.id), local_only=False, session=db_session, _user=world.user
    )

    assert world.box.calls == []
    assert out["success"] is True and out["controller_synced"] is False
    assert "WAN or VPN" in str(out)
    await db_session.refresh(world.vlan)
    assert world.vlan.deleted_at is not None


async def test_deleting_a_lan_still_reaches_the_controller(db_session: Any, world: Any) -> None:
    """E383: only WAN and VPN rows are left alone."""
    world.vlan.purpose = "corporate"
    await db_session.commit()

    await network.delete_vlan(
        str(world.vlan.id), local_only=False, session=db_session, _user=world.user
    )

    assert world.box.calls == ["delete_vlan"]


# ── E385 ─────────────────────────────────────────────────────────────────────


async def test_the_summary_counts_the_clients_of_the_selected_site(
    db_session: Any, world: Any
) -> None:
    """E385: devices were the site's, clients all sites', those of deleted devices too."""
    await _device(db_session, world.other, world.ctrl, "AA:00:00:00:00:02")
    await _device(
        db_session, world.site, world.ctrl, "AA:00:00:00:00:03", deleted_at=datetime.now(UTC)
    )
    await db_session.commit()

    one = await network.get_network_summary(
        site_id=str(world.site.id), session=db_session, _user=world.user
    )
    every = await network.get_network_summary(site_id=None, session=db_session, _user=world.user)

    assert (one.devices.total, one.clients.total, one.clients.online) == (1, 1, 1)
    assert (every.devices.total, every.clients.total) == (2, 2)


# ── E392 ─────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(
    "ask",
    [
        lambda db, w: network.list_device_ports(str(w.device.id), session=db, _user=w.user),
        lambda db, w: network.update_device_port(
            str(w.device.id), 1, network.SwitchPortUpdate(enabled=False), session=db, _user=w.user
        ),
        lambda db, w: network.set_device_port_poe(
            str(w.device.id), 1, network.WifiToggleIn(enabled=False), session=db, _user=w.user
        ),
        lambda db, w: network.set_device_port_vlan(
            str(w.device.id), 1, network.PortVlanIn(native_vlan=20), session=db, _user=w.user
        ),
    ],
    ids=["list", "edit", "poe", "vlan"],
)
async def test_a_deleted_device_has_no_ports(
    db_session: Any, world: Any, ask: Callable[[Any, Any], Awaitable[Any]]
) -> None:
    """E1188: they were still listed and changed."""
    world.device.deleted_at = datetime.now(UTC)
    await db_session.commit()

    with pytest.raises(HTTPException) as refused:
        await ask(db_session, world)
    assert (refused.value.status_code, refused.value.detail) == (404, "Device not found")


_PORT_BODY = network.SwitchPortUpdate(enabled=False, native_vlan=20)
_RECORD_ONLY: dict[str, tuple[Callable[[Any, Any], Awaitable[Any]], str]] = {
    "PATCH port": (
        lambda db, w: network.update_device_port(
            str(w.device.id), 1, _PORT_BODY, session=db, _user=w.user
        ),
        "/switches/",
    ),
    "POST port poe": (
        lambda db, w: network.set_device_port_poe(
            str(w.device.id), 1, network.WifiToggleIn(enabled=False), session=db, _user=w.user
        ),
        "/switches/",
    ),
    "POST port vlan": (
        lambda db, w: network.set_device_port_vlan(
            str(w.device.id), 1, network.PortVlanIn(native_vlan=20), session=db, _user=w.user
        ),
        "/switches/",
    ),
    "PUT vlan": (
        lambda db, w: module_api.update_vlan(
            w.vlan.id, module_api.VlanUpdate(name="renamed"), db, w.user
        ),
        "PATCH /api/v1/network/vlans/",
    ),
    "PUT wifi": (
        lambda db, w: module_api.update_wifi_network(
            w.wifi.id, module_api.WifiNetworkUpdate(enabled=False), db, w.user
        ),
        "PATCH /api/v1/network/wifi/",
    ),
    "enable wifi": (
        lambda db, w: module_api.enable_wifi_network(w.wifi.id, db, w.user),
        "/toggle",
    ),
    "disable wifi": (
        lambda db, w: module_api.disable_wifi_network(w.wifi.id, db, w.user),
        "/toggle",
    ),
    "PUT port": (
        lambda db, w: module_api.update_switch_port(
            w.device.id, w.port.id, module_api.SwitchPortUpdate(is_enabled=False), db, w.user
        ),
        "/switches/",
    ),
    "poe enable": (
        lambda db, w: module_api.enable_poe(w.device.id, w.port.id, db, w.user),
        "/switches/",
    ),
    "poe disable": (
        lambda db, w: module_api.disable_poe(w.device.id, w.port.id, db, w.user),
        "/switches/",
    ),
    "port enable": (
        lambda db, w: module_api.enable_port(w.device.id, w.port.id, db, w.user),
        "/switches/",
    ),
    "port disable": (
        lambda db, w: module_api.disable_port(w.device.id, w.port.id, db, w.user),
        "/switches/",
    ),
    "block by PUT": (
        lambda db, w: module_api.update_network_client(
            w.client.id, module_api.NetworkClientUpdate(blocked=True), db, w.user
        ),
        "/block",
    ),
}


@pytest.mark.parametrize("route", _RECORD_ONLY)
async def test_a_route_that_reaches_no_device_says_so(
    db_session: Any, world: Any, route: str
) -> None:
    """E392: these changed FreeSDN's record alone and answered as done: a port, an SSID or
    a client that was "off" or "blocked" here and worked on."""
    call, use = _RECORD_ONLY[route]

    with pytest.raises(HTTPException) as refused:
        await call(db_session, world)

    assert refused.value.status_code == 501 and use in str(refused.value.detail)
    for row in (world.port, world.vlan, world.wifi, world.client):
        await db_session.refresh(row)
    assert (world.port.is_enabled, world.port.is_poe_enabled, world.port.vlan_id) == (True, True, 1)
    assert (world.vlan.name, world.wifi.enabled) == ("lan", True)
    assert not (world.client.client_metadata or {}).get("blocked")


# ── E393 ─────────────────────────────────────────────────────────────────────


async def test_a_clients_name_and_notes_are_saved_and_answered(db_session: Any, world: Any) -> None:
    """E393: ``last_seen`` is a time and was declared as text, and a client without byte
    counters has none stored: a 500 after the save."""
    world.client.last_seen = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)
    await db_session.commit()

    out = await module_api.update_network_client(
        world.client.id,
        module_api.NetworkClientUpdate(hostname="till", notes="x"),
        db_session,
        world.user,
    )

    assert (out.hostname, out.last_seen) == ("till", datetime(2026, 12, 1, 8, 0, tzinfo=UTC))
    assert (out.rx_bytes, out.tx_bytes) == (0, 0)


# ── E394 ─────────────────────────────────────────────────────────────────────


async def test_a_vlan_needs_a_site(db_session: Any, world: Any) -> None:
    """E394: without one it was saved, answered as done, and no route finds it."""
    with pytest.raises(HTTPException) as refused:
        await network.create_vlan(
            network.VlanCreate(vlan_id=55, name="nowhere"), session=db_session, _user=world.user
        )

    assert refused.value.status_code == 422 and "site_id" in str(refused.value.detail)
    found = await db_session.execute(select(Network).where(Network.vlan_id == 55))
    assert found.scalars().all() == []


async def test_a_null_for_a_field_that_is_never_empty_changes_nothing(
    db_session: Any, world: Any
) -> None:
    """E394: the save failed on the empty column, a 500."""
    vlan = await network.update_vlan(
        str(world.vlan.id),
        network.VlanUpdate(name=None, dhcp_enabled=None, description="floor 2"),
        session=db_session,
        _user=world.user,
    )
    wifi = await network.update_wifi(
        str(world.wifi.id),
        network.WifiNetworkUpdate(ssid=None, hidden=None, enabled=None),
        session=db_session,
        _user=world.user,
    )

    assert (vlan.name, vlan.dhcp_enabled, vlan.description) == ("lan", False, "floor 2")
    assert (wifi.ssid, wifi.hidden, wifi.enabled) == ("office", False, True)


# ── E395 ─────────────────────────────────────────────────────────────────────


async def test_a_removed_controller_is_not_written_to(db_session: Any, world: Any) -> None:
    """E395: the SSID switch and the client block still used its stored login."""
    world.ctrl.deleted_at = datetime.now(UTC)
    await db_session.commit()

    wifi = await network.toggle_wifi(
        str(world.wifi.id),
        network.WifiToggleIn(enabled=False),
        session=db_session,
        _user=world.user,
    )
    for route in (network.block_client, network.unblock_client):
        with pytest.raises(HTTPException) as refused:
            await route(str(world.client.id), session=db_session, _user=world.user)
        assert refused.value.status_code == 409 and "removed" in str(refused.value.detail)

    assert world.box.calls == []
    assert (wifi.enabled, wifi.controller_synced) == (True, False)
    assert "removed" in str(wifi.controller_warning)


async def _listed(db: Any, world: Any, **asked: Any) -> list[str]:
    nothing = dict.fromkeys(("site_id", "connection_type", "status", "blocked", "search"))
    page = await network.list_clients(
        session=db, _user=world.user, **{**nothing, "skip": 0, "limit": 100, **asked}
    )
    assert page.total == len(page.items)
    return [client.id for client in page.items]


async def test_a_blocked_client_of_a_deleted_device_can_be_unblocked(
    db_session: Any, world: Any
) -> None:
    """E1104: the controller goes on blocking the client when its access point is deleted in
    FreeSDN, and never reports it as active again. Left out with the clients of deleted
    devices, it was in no list and could not be unblocked any more."""
    args = {"session": db_session, "_user": world.user}
    client_id, org_id = str(world.client.id), world.user.organization_id
    await network.block_client(client_id, **args)
    world.device.deleted_at = datetime.now(UTC)
    world.client.is_online = False  # as the next sync says
    await db_session.commit()
    service = NetworkClientService(db_session)

    for asked in ({}, {"blocked": True}, {"status": "offline"}, {"site_id": str(world.site.id)}):
        assert await _listed(db_session, world, **asked) == [client_id], asked
    assert await _listed(db_session, world, blocked=False) == []
    assert (await network.get_client(client_id, **args)).blocked is True
    assert (await service.list(org_id, blocked=True))[1] == 1
    stats = await service.get_stats(org_id)
    assert (stats["total_clients"], stats["online_clients"]) == (1, 0)

    assert await network.unblock_client(client_id, **args) == {"success": True}

    assert world.box.calls == ["block_client", "unblock_client"]
    # Now it is a client of a deleted device like any other.
    assert await _listed(db_session, world) == []
    assert (await service.get_stats(org_id))["total_clients"] == 0


async def test_a_block_is_not_listed_without_its_controller(db_session: Any, world: Any) -> None:
    """E1104: there is nothing left to unblock it on."""
    await network.block_client(str(world.client.id), session=db_session, _user=world.user)
    world.device.deleted_at = world.ctrl.deleted_at = datetime.now(UTC)
    await db_session.commit()

    assert await _listed(db_session, world, blocked=True) == []


async def test_a_change_without_its_controller_is_not_synced(db_session: Any, world: Any) -> None:
    """E394: the record of a VLAN or SSID was changed or removed with nothing sent, and
    the answer was that the controller has it."""
    world.ctrl.deleted_at = datetime.now(UTC)
    await db_session.commit()
    args = {"session": db_session, "_user": world.user}

    vlan = await network.update_vlan(
        str(world.vlan.id), network.VlanUpdate(description="floor 2"), **args
    )
    wifi = await network.update_wifi(
        str(world.wifi.id), network.WifiNetworkUpdate(hidden=True), **args
    )
    no_vlan = await network.delete_vlan(str(world.vlan.id), local_only=False, **args)
    no_wifi = await network.delete_wifi(str(world.wifi.id), local_only=False, **args)

    assert world.box.calls == []
    assert (vlan.description, wifi.hidden) == ("floor 2", True)
    for answer in (vlan.model_dump(), wifi.model_dump(), no_vlan, no_wifi):
        assert answer["controller_synced"] is False
        assert "was removed from FreeSDN" in str(answer)
    for record in (world.vlan, world.wifi):
        await db_session.refresh(record)
        assert record.deleted_at is not None


@pytest.mark.parametrize("known", ["no id", ""])
async def test_a_wifi_the_controller_is_not_known_to_have(
    db_session: Any, world: Any, known: str
) -> None:
    """E1630: its create failed, or the answer was lost. Switched off it was "synchronized"
    with nothing sent, and it could not be deleted."""
    world.wifi.external_id = None if known == "no id" else ""
    await db_session.commit()
    args = {"session": db_session, "_user": world.user}

    off = await network.toggle_wifi(
        str(world.wifi.id), network.WifiToggleIn(enabled=False), **args
    )
    edited = await network.update_wifi(
        str(world.wifi.id), network.WifiNetworkUpdate(hidden=True), **args
    )
    assert (off.enabled, off.controller_synced, edited.controller_synced) == (True, False, False)
    for answer in (off, edited):
        assert "Synchronize the controller" in str(answer.controller_warning)

    gone = await network.delete_wifi(str(world.wifi.id), local_only=False, **args)
    assert (gone["success"], gone["controller_synced"]) == (True, False)
    assert "only FreeSDN's record was removed" in gone["controller_warning"]
    await db_session.refresh(world.wifi)
    assert world.wifi.deleted_at is not None and world.box.calls == []


async def test_a_change_the_controller_type_does_not_take_says_so(
    db_session: Any, world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1630: "UniFiAdapter does not support 'update_ssid'" stood on the page."""

    async def _none(*_args: Any, **_kwargs: Any) -> AdapterResult:
        return AdapterResult.fail("UniFiAdapter does not support this", error_code="NOT_SUPPORTED")

    for name in ("update_ssid", "toggle_ssid"):
        monkeypatch.setattr(world.box, name, _none, raising=False)
    args = {"session": db_session, "_user": world.user}

    edited = await network.update_wifi(
        str(world.wifi.id), network.WifiNetworkUpdate(hidden=True), **args
    )
    off = await network.toggle_wifi(
        str(world.wifi.id), network.WifiToggleIn(enabled=False), **args
    )

    for answer in (edited, off):
        assert answer.controller_synced is False
        said = str(answer.controller_warning)
        assert "on this type of controller" in said and "Adapter" not in said
    assert off.enabled is True


async def test_a_discovery_of_one_subnet_is_refused(world: Any, db_session: Any) -> None:
    """E395: the subnet was dropped and the whole site was discovered."""
    with pytest.raises(HTTPException) as refused:
        await module_api.start_discovery(
            db_session, world.user, site_id=world.site.id, subnet="192.0.2.0/28"
        )

    assert refused.value.status_code == 501
