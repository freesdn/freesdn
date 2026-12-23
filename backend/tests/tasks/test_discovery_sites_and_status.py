# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a controller discovery stores: every mapped site, one device per MAC, and a
"last seen" only for a device that answered.

E232: a recorder's channels were written over the recorder's own device row.
E233: the raw data of a known device was merged into the stored dict in place, which
SQLAlchemy does not see, so no change to it was ever saved.
E236: the deep sync read the controller's first site only.
E237: a device its controller reports offline showed "last seen just now".
E241: a MAC stored in lower case was not found, and a second device was made.
"""

from __future__ import annotations

import contextlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select, update

from app.adapters.base import AdapterResult, DiscoveredDevice
from app.models.core import Controller, Organization, Site
from app.models.devices import Device, DeviceClient
from app.modules.network.models import Network, WifiNetwork
from app.tasks import discovery, sync


def _mac() -> str:
    tail = uuid4().hex[:6].upper()
    return f"AA:BB:CC:{tail[:2]}:{tail[2:4]}:{tail[4:]}"


def _found(mac: str, **fields: Any) -> DiscoveredDevice:
    return DiscoveredDevice(
        **{
            "mac_address": mac,
            "ip_address": "192.0.2.11",
            "name": "ap",
            "vendor": "TP-Link",
            "model": "EAP670",
            "firmware_version": "1.0.0",
            "device_type": "access_point",
            "status": "online",
            **fields,
        }
    )


class _Omada:
    """A controller with sites: the SSIDs and clients are the active site's. ``down`` is
    a site whose SSIDs cannot be read."""

    def __init__(self, world: Any) -> None:
        self.world = world
        self.site: str = world.upstream[0]

    async def __aenter__(self) -> _Omada:
        return self

    async def __aexit__(self, *_exc: object) -> bool:
        return False

    async def discover_devices(self) -> list[DiscoveredDevice]:
        return list(self.world.found)

    async def get_sites(self) -> list[dict[str, Any]]:
        return [{"id": s, "name": s} for s in self.world.upstream]

    def set_active_site(self, site_id: str) -> None:
        self.site = site_id

    def get_active_site_id(self) -> str:
        return self.site

    async def get_ssids(self) -> Any:
        if self.world.ssids_answer is not None:
            raise self.world.ssids_answer
        return AdapterResult.ok([{"id": f"wlan-{self.site}", "name": f"wifi {self.site}"}])

    async def get_clients(self) -> list[dict[str, Any]]:
        return self.world.clients.get(self.site, [])


@pytest.fixture
async def world(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    org = Organization(name="Disc", slug="disc-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    sites = [Site(name=n, slug=uuid4().hex, organization_id=org.id) for n in ("A", "B")]
    db_session.add_all(sites)
    await db_session.flush()
    ctrl = Controller(
        name="omada",
        controller_type="omada",
        host="192.0.2.1",
        port=8043,
        site_id=sites[0].id,
        is_active=True,
        sync_enabled=True,
        config={},
    )
    db_session.add(ctrl)
    await db_session.commit()
    w = SimpleNamespace(
        db=db_session,
        org=org,
        a=sites[0],
        b=sites[1],
        ctrl=ctrl,
        found=[],
        upstream=["o1"],
        clients={},
        ssids_answer=None,
    )

    class _Session:
        async def __aenter__(self) -> Any:
            return db_session

        async def __aexit__(self, *_exc: object) -> bool:
            return False

    async def _nothing(*_a: Any, **_k: Any) -> None:
        return None

    from app.services.ztp import ZTPEngine

    monkeypatch.setattr(discovery, "AsyncSessionLocal", _Session)
    monkeypatch.setattr(discovery, "build_adapter_for_controller", lambda *_a, **_k: _Omada(w))
    monkeypatch.setattr(discovery, "publish_controller_event", _nothing)
    monkeypatch.setattr(discovery, "publish_device_event", _nothing)
    monkeypatch.setattr(ZTPEngine, "evaluate_device", _nothing)
    return w


async def _discover(w: Any) -> dict[str, Any]:
    result = await discovery._discover_devices_for_controller_impl(str(w.ctrl.id))
    assert result["success"] is True, result
    return result


async def _known(w: Any, **fields: Any) -> Device:
    device = Device(
        **{
            "name": "ap",
            "device_type": "access_point",
            "site_id": w.a.id,
            "controller_id": w.ctrl.id,
            "status": "online",
            **fields,
        }
    )
    w.db.add(device)
    await w.db.commit()
    return device


async def _rows(w: Any, *columns: Any) -> list[Any]:
    """The controller's devices as the database holds them."""
    result = await w.db.execute(
        select(*columns)
        .where(Device.controller_id == w.ctrl.id, Device.deleted_at.is_(None))
        .order_by(Device.name)
    )
    return list(result.all())


async def test_a_recorders_channels_do_not_overwrite_the_recorder(world: Any) -> None:
    """E232: the recorder's device took the last channel's name, type and status."""
    mac = _mac()
    world.found = [
        _found(mac, name="Lobby NVR", device_type="nvr"),
        _found(
            mac,
            name="Channel 1",
            device_type="camera",
            status="offline",
            raw_data={"channel_id": 1, "parent_nvr_id": "NVR-SERIAL"},
        ),
        _found(
            mac,
            name="Channel 2",
            device_type="camera",
            raw_data={"channel_id": 2, "parent_nvr_serial": "NVR-SERIAL"},
        ),
    ]

    await _discover(world)
    await _discover(world)

    [row] = await _rows(world, Device.name, Device.device_type, Device.status)
    assert tuple(row) == ("Lobby NVR", "nvr", "online")


async def test_a_known_devices_raw_data_is_saved(world: Any) -> None:
    """E233: what the controller reported later (the PoE budget, the uplink) stayed as at
    the first discovery."""
    mac = _mac()
    device = await _known(world, mac_address=mac, device_metadata={"kept": 1, "uplink": "old"})
    world.found = [_found(mac, raw_data={"uplink": "new"})]

    await _discover(world)

    stored = await world.db.scalar(select(Device.device_metadata).where(Device.id == device.id))
    assert (stored["kept"], stored["uplink"]) == (1, "new")


async def test_a_configuration_sync_keeps_what_else_is_stored(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E629: it replaced all that is stored with the device, its site on the controller
    too: the next write looked for the device in the controller's first site. And what a
    discovery stored while the controller was read is not put back."""
    device = await _known(
        world, mac_address=_mac(), device_metadata={"_omada_site_id": "o2", "uplink": "old"}
    )

    class _Reads:
        async def __aenter__(self) -> Any:
            return self

        async def __aexit__(self, *_exc: object) -> bool:
            return False

        async def get_device_config(self, _device: str) -> dict[str, Any]:
            await world.db.execute(
                update(Device)
                .where(Device.id == device.id)
                .values(device_metadata={"_omada_site_id": "o2", "uplink": "new"})
                .execution_options(synchronize_session=False)
            )
            return {"ledSetting": 1}

    monkeypatch.setattr(sync, "AsyncSessionLocal", lambda: contextlib.nullcontext(world.db))
    monkeypatch.setattr(sync, "build_adapter_for_controller", lambda *_a: _Reads())

    assert (await sync._sync_device_config(str(device.id)))["success"] is True

    stored = await world.db.scalar(select(Device.device_metadata).where(Device.id == device.id))
    assert stored == {"_omada_site_id": "o2", "uplink": "new", "ledSetting": 1}


async def test_a_device_reported_offline_keeps_its_last_seen(world: Any) -> None:
    """E237: the time it was last up is what the operator needs to know."""
    up, down, new = _mac(), _mac(), _mac()
    then = datetime.now(UTC) - timedelta(days=3)
    await _known(world, name="down", mac_address=down, last_seen=then)
    await _known(world, name="up", mac_address=up, last_seen=then)
    world.found = [
        _found(up, name="up"),
        _found(down, name="down", status="offline"),
        _found(new, name="new", status="offline"),
    ]

    await _discover(world)

    rows = {r.name: r for r in await _rows(world, Device.name, Device.status, Device.last_seen)}
    assert rows["up"].last_seen > then
    assert (rows["down"].status, rows["down"].last_seen) == ("offline", then)
    assert rows["new"].last_seen is None


async def test_a_mac_in_lower_case_is_the_same_device(world: Any) -> None:
    """E241: a phone the VoIP module had stored got a second device."""
    mac = _mac()
    device = await _known(world, mac_address=mac.lower())
    world.found = [_found(mac)]

    result = await _discover(world)

    assert (result["devices_created"], result["devices_updated"]) == (0, 1)
    [row] = await _rows(world, Device.id, Device.mac_address)
    assert tuple(row) == (device.id, mac)


async def test_two_rows_of_one_mac_do_not_stop_the_discovery(world: Any) -> None:
    """E241: where the second device was made already, the one spelled as devices are is
    updated, and rewriting the other's MAC does not break the batch."""
    mac = _mac()
    lower = await _known(world, name="1 lower", mac_address=mac.lower(), ip_address="192.0.2.90")
    upper = await _known(world, name="2 upper", mac_address=mac, ip_address="192.0.2.91")
    world.found = [_found(mac, ip_address="192.0.2.92")]

    await _discover(world)

    rows = {r.id: r for r in await _rows(world, Device.id, Device.ip_address, Device.mac_address)}
    assert tuple(rows[upper.id])[1:] == ("192.0.2.92", mac)
    assert tuple(rows[lower.id])[1:] == ("192.0.2.90", mac.lower())


async def _map_sites(w: Any) -> None:
    w.upstream = ["o1", "o2"]
    w.ctrl.site_mappings = {"o1": str(w.a.id), "o2": str(w.b.id)}
    await w.db.commit()


async def _wifi(w: Any) -> dict[str, Any]:
    result = await w.db.execute(
        select(WifiNetwork.ssid, WifiNetwork.site_id).where(
            WifiNetwork.controller_id == w.ctrl.id, WifiNetwork.deleted_at.is_(None)
        )
    )
    return dict(map(tuple, result.all()))


async def test_every_mapped_site_is_read_and_kept_apart(world: Any) -> None:
    """E236: the second site's SSIDs and clients were never imported. A second sync does
    not take one site's SSIDs for gone while it reads the other's."""
    await _map_sites(world)
    ap1, ap2, c1, c2 = _mac(), _mac(), _mac(), _mac()
    world.found = [
        _found(ap1, name="ap1", raw_data={"_omada_site_id": "o1"}),
        _found(ap2, name="ap2", raw_data={"_omada_site_id": "o2"}),
    ]
    world.clients = {"o1": [{"mac": c1, "ap_mac": ap1}], "o2": [{"mac": c2, "ap_mac": ap2}]}

    for _ in range(2):
        await _discover(world)

        assert await _wifi(world) == {"wifi o1": world.a.id, "wifi o2": world.b.id}
        clients = await world.db.execute(
            select(DeviceClient.mac_address, Device.name, DeviceClient.is_online)
            .join(Device, Device.id == DeviceClient.device_id)
            .where(Device.controller_id == world.ctrl.id)
        )
        assert set(map(tuple, clients.all())) == {(c1, "ap1", True), (c2, "ap2", True)}


async def test_a_site_that_fails_does_not_lose_the_others(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E236: each site is a sync of its own."""
    await _map_sites(world)
    real = discovery.deep_sync_controller

    async def _first_fails(session: Any, adapter: Any, ctrl: Any, **kwargs: Any) -> Any:
        if kwargs["site_id"] == world.a.id:
            raise RuntimeError("the first site's sync broke")
        return await real(session, adapter, ctrl, **kwargs)

    monkeypatch.setattr(discovery, "deep_sync_controller", _first_fails)
    b, ctrl_id = world.b.id, world.ctrl.id

    result = await _discover(world)

    assert result["controller_id"] == str(ctrl_id)
    assert await _wifi(world) == {"wifi o2": b}


async def test_a_controller_deleted_during_the_sync_gets_nothing_more(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E236: after a site that failed the controller is read again; one deleted meanwhile
    ends the run instead of getting the next site's rows."""
    await _map_sites(world)
    ctrl_id = world.ctrl.id
    synced: list[Any] = []

    async def _deleted_then_fails(session: Any, _adapter: Any, _ctrl: Any, **kwargs: Any) -> Any:
        synced.append(kwargs["site_id"])
        await session.execute(
            update(Controller)
            .where(Controller.id == ctrl_id)
            .values(deleted_at=datetime.now(UTC))
            .execution_options(synchronize_session=False)
        )
        await session.commit()
        raise RuntimeError("the site's sync broke")

    monkeypatch.setattr(discovery, "deep_sync_controller", _deleted_then_fails)

    result = await discovery._discover_devices_for_controller_impl(str(ctrl_id))

    assert result["success"] is False
    assert len(synced) == 1


async def test_a_controller_without_a_mapping_is_read_as_before(world: Any) -> None:
    """E236: one site, no mapping: one sync, into the controller's site."""
    await _discover(world)

    assert await _wifi(world) == {"wifi o1": world.a.id}


async def test_a_site_that_is_not_mapped_is_named_in_the_result(world: Any) -> None:
    """Review point 7: its devices are imported, its ports, SSIDs, clients and alerts are
    not, and nothing said so."""
    await _map_sites(world)
    world.upstream = ["o1", "o2", "o3"]

    result = await _discover(world)

    assert result["deep_sync"]["sites_not_read"] == ["o3"]


async def test_a_controller_with_one_site_names_none(world: Any) -> None:
    """Review point 7: the first site needs no mapping."""
    result = await _discover(world)

    assert "sites_not_read" not in result["deep_sync"]


async def test_a_sync_is_no_failure_because_the_left_out_sites_were_not_told(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The question came after the sync was saved, and its failure said the sync failed."""

    async def _not_told(_adapter: Any, *_a: Any, **_k: Any) -> Any:
        raise RuntimeError("the controller stopped answering")

    monkeypatch.setattr(_Omada, "get_sites", _not_told)

    result = await _discover(world)

    assert await _wifi(world) == {"wifi o1": world.a.id}
    assert result["deep_sync"]
    assert "sites_not_read" not in result["deep_sync"]


async def test_the_sites_after_the_first_are_named_without_any_mapping(world: Any) -> None:
    """Review point 7: without a mapping only the first site is read."""
    world.upstream = ["o1", "o2"]

    result = await _discover(world)

    assert result["deep_sync"]["sites_not_read"] == ["o2"]


async def test_the_site_the_records_are_of_is_the_one_that_was_read(world: Any) -> None:
    """Without a mapping the sync goes on with the site its records are of, when the
    controller lists its sites in another order. The result named that one as left out."""
    world.upstream = ["o2", "o1"]
    world.db.add(
        Network(
            name="lan",
            vlan_id=1,
            external_id="n1",
            controller_id=world.ctrl.id,
            site_id=world.a.id,
            network_metadata={"_omada_site_id": "o1"},
        )
    )
    await world.db.commit()

    result = await _discover(world)

    assert await _wifi(world) == {"wifi o1": world.a.id}
    assert result["deep_sync"]["sites_not_read"] == ["o2"]


async def test_a_group_whose_ssids_are_never_told_leaves_the_controller_well(
    world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A controller that serves one WLAN group's SSIDs on no path stays connected after
    each sync, without an error and without an event that an alert rule could match."""
    from app.adapters.omada.exceptions import OmadaPartialListError

    said: list[Any] = []

    async def _event(event_type: Any, **_kwargs: Any) -> None:
        said.append(str(event_type))

    monkeypatch.setattr(discovery, "publish_controller_event", _event)
    monkeypatch.setattr(discovery, "publish_device_event", _event)
    await _discover(world)
    ordinary = list(said)
    world.ssids_answer = OmadaPartialListError(
        "one group is not served", rows=[], not_served=["Guests"], read_failed=False
    )

    for _ in range(2):
        said.clear()
        result = await _discover(world)

        assert result["deep_sync"]["wifi"]["note"].count("Guests") == 1
        assert "error" not in result["deep_sync"]["wifi"]
        assert await _wifi(world) == {"wifi o1": world.a.id}
        assert said == ordinary
        state = await world.db.execute(
            select(Controller.status, Controller.last_error).where(Controller.id == world.ctrl.id)
        )
        assert tuple(state.one()) == ("connected", None)
