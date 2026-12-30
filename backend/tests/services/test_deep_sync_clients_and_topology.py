# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The deep sync's clients and topology follow what the controller said last.

E229: a client that left stayed "online" for good: nothing ever set it offline.
E230: UniFi names its fields differently, so its wired clients were not imported, its
wireless ones had no SSID and no band, and a signal of -61 dBm was stored as 35.
E239: a topology read that failed cleared the map.
E463: Omada's clients were stored as links from a switch to itself.
E469: a LAG's timeout read "long" though no controller had told it.
E470: a client's "first seen" was always empty.
E868: the upload and the download of a UniFi client were swapped.
E1181, E1182: a LAG or a port profile deleted on the controller stayed in FreeSDN.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.adapters.base import AdapterResult
from app.adapters.unifi.adapter import UniFiAdapter
from app.models.core import Controller, Organization, Site
from app.models.devices import Device, DeviceClient
from app.modules.network.models import (
    LinkAggregationGroup,
    Network,
    PortProfile,
    TopologyLink,
    WifiNetwork,
)
from app.services.controller_sync import deep_sync_controller


def _mac() -> str:
    tail = uuid4().hex[:6].upper()
    return f"AA:BB:DD:{tail[:2]}:{tail[2:4]}:{tail[4:]}"


class _Adapter:
    """Only the reads a test gives it."""

    def __init__(self, **answers: Any) -> None:
        # A read of each of the controller's sites: {site: answer}.
        self.site = ""
        for name, answer in answers.items():

            async def _read(*_args: Any, _answer: Any = answer) -> Any:
                if isinstance(_answer, _PerSite):
                    _answer = _answer[self.site]
                if isinstance(_answer, Exception):
                    raise _answer
                return _answer

            setattr(self, name, _read)

    def set_active_site(self, site_id: str) -> None:
        self.site = site_id


class _PerSite(dict[str, Any]):
    """What each of the controller's own sites answers."""


class _World:
    def __init__(self, db: Any, ctrl: Controller, switch: Device, ap: Device) -> None:
        self.db, self.ctrl, self.switch, self.ap = db, ctrl, switch, ap

    async def sync(self, sites: list[str] | None = None, **answers: Any) -> dict[str, Any]:
        summary = await deep_sync_controller(
            self.db, _Adapter(**answers), self.ctrl, self.ctrl.site_id, upstream_sites=sites
        )
        await self.db.commit()
        return summary

    async def clients(self) -> dict[str, Any]:
        rows = await self.db.execute(
            select(
                DeviceClient.mac_address,
                DeviceClient.device_id,
                DeviceClient.is_online,
                DeviceClient.ssid,
                DeviceClient.band,
                DeviceClient.signal_dbm,
            ).where(DeviceClient.device_id.in_([self.switch.id, self.ap.id]))
        )
        return {row.mac_address: row for row in rows.all()}

    async def links(self) -> list[Any]:
        rows = await self.db.execute(
            select(TopologyLink.source_device_id, TopologyLink.target_device_id).where(
                TopologyLink.source_device_id.in_([self.switch.id, self.ap.id])
            )
        )
        return [tuple(row) for row in rows.all()]


@pytest.fixture
async def world(db_session: Any) -> _World:
    org = Organization(name="Deep", slug="deep-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="Deep", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="c", controller_type="unifi", host="192.0.2.1", port=443, site_id=site.id, config={}
    )
    db_session.add(ctrl)
    await db_session.flush()
    switch, ap = (
        Device(
            name=name,
            device_type=kind,
            site_id=site.id,
            controller_id=ctrl.id,
            mac_address=_mac(),
            status="online",
        )
        for name, kind in (("sw", "switch"), ("ap", "access_point"))
    )
    db_session.add_all([switch, ap])
    await db_session.commit()
    return _World(db_session, ctrl, switch, ap)


async def test_a_client_that_left_is_offline(world: _World) -> None:
    """E229: every client ever seen was counted as online."""
    here, gone = _mac(), _mac()
    ap = world.ap.mac_address
    await world.sync(get_clients=[{"mac": here, "ap_mac": ap}, {"mac": gone, "ap_mac": ap}])

    await world.sync(get_clients=[{"mac": here, "ap_mac": ap}])

    clients = await world.clients()
    assert (clients[here].is_online, clients[gone].is_online) == (True, False)


@pytest.mark.parametrize("answer", [AdapterResult.fail("busy"), TimeoutError("no answer")], ids=str)
async def test_a_client_list_that_was_not_read_leaves_the_clients(
    world: _World, answer: Any
) -> None:
    """E229: nobody said who left."""
    mac = _mac()
    await world.sync(get_clients=[{"mac": mac, "ap_mac": world.ap.mac_address}])

    await world.sync(get_clients=answer)

    assert (await world.clients())[mac].is_online is True


@pytest.mark.parametrize("wired", [False, True], ids=["wireless", "wired"])
async def test_what_a_unifi_client_downloaded_is_its_download(world: _World, wired: bool) -> None:
    """E868: the counters are the access point's or the switch's, so what it sent (tx) is what
    the client received. UniFi's own page labels tx_bytes as the download."""
    macs = {"down": _mac(), "up": _mac()}
    at = {"is_wired": wired, "sw_mac" if wired else "ap_mac": world.switch.mac_address}
    rows = [
        {"mac": macs["down"], "tx_bytes": 9000, "rx_bytes": 70, **at},
        {"mac": macs["up"], "tx_bytes": 0, "rx_bytes": 500, **at},
    ]
    adapter = UniFiAdapter(host="192.0.2.1", username="u", password="p")

    async def _request(_method: str, path: str, **_kwargs: Any) -> dict[str, Any]:
        return {"data": rows if path.startswith("/stat/sta") else [{"name": "default"}]}

    adapter._api._request = _request  # type: ignore[method-assign]

    await world.sync(get_clients=await adapter.get_clients())

    stored = await world.db.execute(
        select(DeviceClient.mac_address, DeviceClient.rx_bytes, DeviceClient.tx_bytes).where(
            DeviceClient.device_id == world.switch.id
        )
    )
    # The pages show rx_bytes as the download, tx_bytes as the upload.
    assert {tuple(row) for row in stored.all()} == {
        (macs["down"], 9000, 70),
        (macs["up"], 0, 500),
    }


_UPLINK, _NAS = {"lagId": 1, "name": "uplink"}, {"lagId": 2, "name": "nas"}


async def _lags(world: _World) -> set[int]:
    rows = await world.db.scalars(
        select(LinkAggregationGroup.lag_id).where(LinkAggregationGroup.device_id == world.switch.id)
    )
    return set(rows.all())


async def test_a_lag_the_switch_has_no_more_is_removed(world: _World) -> None:
    """E1181: a LAG deleted on the controller stayed on the switch page for good."""
    await world.sync(get_switch_lag_groups=[_UPLINK, _NAS])
    assert await _lags(world) == {1, 2}

    await world.sync(get_switch_lag_groups=[_NAS])
    assert await _lags(world) == {2}

    await world.sync(get_switch_lag_groups=[])  # the switch answered that it has none
    assert await _lags(world) == set()


_NO_LIST = [
    AdapterResult.fail("busy"),
    TimeoutError("no answer"),
    NotImplementedError("not served"),
    None,
    [{"name": "a row without its id"}],
]


@pytest.mark.parametrize("answer", _NO_LIST, ids=str)
async def test_lags_that_were_not_read_stay(world: _World, answer: Any) -> None:
    """E1181, the other half: one bad poll does not empty the page."""
    await world.sync(get_switch_lag_groups=[_UPLINK, _NAS])

    await world.sync(get_switch_lag_groups=answer)

    assert await _lags(world) == {1, 2}


_CAMS, _DESK = {"id": "p1", "name": "cams"}, {"id": "p2", "name": "desk"}


async def _profiles(world: _World) -> set[str]:
    rows = await world.db.scalars(
        select(PortProfile.name).where(
            PortProfile.controller_id == world.ctrl.id, PortProfile.deleted_at.is_(None)
        )
    )
    return set(rows.all())


async def test_a_port_profile_the_controller_has_no_more_is_removed(world: _World) -> None:
    """E1182: one deleted on the controller stayed in the list and could be applied. A
    profile made in FreeSDN is not the controller's to remove."""
    world.db.add(PortProfile(name="own", site_id=world.ctrl.site_id, controller_id=world.ctrl.id))
    await world.db.commit()
    await world.sync(get_port_profiles=AdapterResult.ok([_CAMS, _DESK]))
    assert await _profiles(world) == {"own", "cams", "desk"}

    await world.sync(get_port_profiles=AdapterResult.ok([_DESK]))
    assert await _profiles(world) == {"own", "desk"}

    await world.sync(get_port_profiles=AdapterResult.ok([]))
    assert await _profiles(world) == {"own"}


@pytest.mark.parametrize("answer", _NO_LIST, ids=str)
async def test_port_profiles_that_were_not_read_stay(world: _World, answer: Any) -> None:
    """E1182, the other half."""
    await world.sync(get_port_profiles=[_CAMS, _DESK])

    await world.sync(get_port_profiles=answer)

    assert await _profiles(world) == {"cams", "desk"}


async def test_the_port_profiles_of_a_site_that_was_not_read_stay(both: _World) -> None:
    """E1182: two of the controller's sites are one site here. What is missing from one
    list alone is not gone; with both read, it is."""
    sites = ["o1", "o2"]
    await both.sync(sites, get_port_profiles=_PerSite(o1=[_CAMS], o2=[_DESK]))

    await both.sync(sites, get_port_profiles=_PerSite(o1=[_CAMS], o2=RuntimeError("no answer")))
    assert await _profiles(both) == {"cams", "desk"}

    # Its sites are mapped, and this sync does not say which one it read.
    both.ctrl.site_mappings = {"o1": str(both.ctrl.site_id)}
    await both.db.commit()
    await both.sync(get_port_profiles=[_CAMS])
    assert await _profiles(both) == {"cams", "desk"}

    await both.sync(sites, get_port_profiles=_PerSite(o1=[_CAMS], o2=[]))
    assert await _profiles(both) == {"cams"}


async def test_unifi_clients_are_read_by_unifis_names(world: _World) -> None:
    """E230: the rows as a UniFi controller sends them."""
    wired, wireless = _mac().lower(), _mac().lower()

    await world.sync(
        get_clients=[
            {"mac": wired, "is_wired": True, "sw_mac": world.switch.mac_address.lower()},
            {
                "mac": wireless,
                "ap_mac": world.ap.mac_address.lower(),
                "essid": "Office",
                "radio": "na",
                "rssi": 35,
                "signal": -61,
            },
        ]
    )

    clients = {mac.upper(): row for mac, row in (await world.clients()).items()}
    assert clients[wired.upper()].device_id == world.switch.id
    row = clients[wireless.upper()]
    assert (row.ssid, row.band, row.signal_dbm) == ("Office", "5GHz", -61)


async def test_omada_clients_keep_their_signal(world: _World) -> None:
    """E230: Omada has the dBm in ``rssi`` and a percentage in ``signal``."""
    mac = _mac()

    await world.sync(
        get_clients=[
            {"mac": mac, "ap_mac": world.ap.mac_address, "ssid": "x", "rssi": -52, "signal": 88}
        ]
    )

    assert (await world.clients())[mac].signal_dbm == -52


async def test_a_unifi_networks_dhcp_range_and_domain_are_stored(
    world: _World, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E230: the adapter named the end of the range and the domain differently from what
    the sync reads, so both stayed empty."""
    from app.adapters.unifi.adapter import UniFiAdapter

    unifi = UniFiAdapter("192.0.2.1", "reader", "x")

    async def _networks(_site: Any) -> list[dict[str, Any]]:
        return [
            {
                "_id": "n1",
                "name": "IoT",
                "vlan": 20,
                "ip_subnet": "10.0.20.1/24",
                "dhcpd_enabled": True,
                "dhcpd_start": "10.0.20.10",
                "dhcpd_stop": "10.0.20.99",
                "domain_name": "iot.example",
            }
        ]

    monkeypatch.setattr(unifi, "list_networks", _networks)

    await world.sync(get_vlans=await unifi.get_vlans())

    net = (
        await world.db.execute(
            select(Network.dhcp_start, Network.dhcp_end, Network.domain).where(
                Network.controller_id == world.ctrl.id
            )
        )
    ).one()
    assert tuple(net) == ("10.0.20.10", "10.0.20.99", "iot.example")


def _topology(world: _World) -> dict[str, Any]:
    ap, switch = world.ap.mac_address, world.switch.mac_address
    return {
        "devices": [{"mac": ap}, {"mac": switch}],
        "links": [{"source_mac": ap, "target_mac": switch}],
        "clients": [],
    }


@pytest.mark.parametrize(
    "answer",
    [
        {"devices": [], "links": [], "clients": []},
        AdapterResult.fail("the read failed"),
        TimeoutError("no answer"),
    ],
    ids=["omada's empty answer", "failed result", "raised"],
)
async def test_a_topology_that_was_not_read_keeps_the_map(world: _World, answer: Any) -> None:
    """E239: the links were deleted before the read was looked at."""
    await world.sync(get_topology_data=_topology(world))
    assert await world.links() == [(world.ap.id, world.switch.id)]

    await world.sync(get_topology_data=answer)

    assert await world.links() == [(world.ap.id, world.switch.id)]


async def test_links_that_are_gone_go(world: _World) -> None:
    """E239: a real answer without the link still removes it."""
    await world.sync(get_topology_data=_topology(world))

    await world.sync(get_topology_data={**_topology(world), "links": []})

    assert await world.links() == []


@pytest.mark.parametrize("told_by_the_switch", [False, True])
async def test_the_links_of_a_device_whose_detail_was_not_read_stay(
    world: _World, told_by_the_switch: bool
) -> None:
    """E894: Omada answered with the device list, one detail read failed, and its link went."""
    await world.sync(get_topology_data=_topology(world))
    ap, switch = world.ap.mac_address, world.switch.mac_address
    links = [{"source_mac": switch, "target_mac": ap}] if told_by_the_switch else []

    await world.sync(get_topology_data={**_topology(world), "links": links, "not_read": [ap]})

    assert await world.links() == [(world.ap.id, world.switch.id)]

    # Read again, without the link: now it is gone.
    await world.sync(get_topology_data={**_topology(world), "links": [], "not_read": []})
    assert await world.links() == []


async def test_an_adapter_without_a_topology_read_uses_the_devices_own_data(
    world: _World,
) -> None:
    """E239: "not supported" is no failed read; the links come from the uplinks."""
    world.ap.device_metadata = {"uplinkDeviceMac": world.switch.mac_address}
    await world.db.commit()

    await world.sync(
        get_topology_data=AdapterResult.fail("no such read", error_code="NOT_SUPPORTED")
    )

    assert await world.links() == [(world.ap.id, world.switch.id)]


async def test_the_topologys_clients_are_no_links(world: _World) -> None:
    """E463: with a client in the answer the switch became its own neighbour."""
    client = {"client_mac": _mac(), "target_device_mac": world.switch.mac_address}

    await world.sync(get_topology_data={**_topology(world), "clients": [client]})

    assert await world.links() == [(world.ap.id, world.switch.id)]


async def test_a_clients_first_seen_is_kept(world: _World) -> None:
    """E470: the page's "first seen" is ``connected_at``, which no sync filled. Omada tells
    it as text, UniFi in seconds; where neither does, it is when FreeSDN first saw it."""
    omada, unifi, silent = _mac(), _mac(), _mac()
    ap = world.ap.mac_address
    clients = [
        {"mac": omada, "ap_mac": ap, "first_seen": "2026-12-01T08:00:00+00:00"},
        {"mac": unifi, "ap_mac": ap, "first_seen": 1_764_576_000},
        {"mac": silent, "ap_mac": ap},
    ]
    started = datetime.now(UTC)

    for _ in range(2):
        await world.sync(get_clients=clients)

    rows = await world.db.execute(
        select(DeviceClient.mac_address, DeviceClient.connected_at).where(
            DeviceClient.device_id == world.ap.id
        )
    )
    seen = dict(map(tuple, rows.all()))
    assert seen[omada] == datetime(2026, 12, 1, 8, tzinfo=UTC)
    assert seen[unifi] == datetime.fromtimestamp(1_764_576_000, tz=UTC)
    assert seen[silent] >= started


async def test_a_lag_timeout_nobody_told_is_not_called_long(world: _World) -> None:
    """E469: Omada does not give it."""
    await world.sync(get_switch_lag_groups=[{"lag_id": 1, "member_ports": [1, 2]}])

    timeout = await world.db.scalar(
        select(LinkAggregationGroup.lacp_timeout).where(
            LinkAggregationGroup.device_id == world.switch.id
        )
    )
    assert timeout == "unknown"


# Two of the controller's sites are this one site here: the switch is in o1, the access
# point in o2. One of them answers.

_SILENT = [AdapterResult.fail("busy"), TimeoutError("no answer")]


@pytest.fixture
async def both(world: _World) -> _World:
    world.switch.device_metadata = {"_omada_site_id": "o1"}
    world.ap.device_metadata = {"_omada_site_id": "o2"}
    await world.db.commit()
    return world


@pytest.mark.parametrize("silent", _SILENT, ids=str)
async def test_the_ssids_of_a_site_that_was_not_read_stay(both: _World, silent: Any) -> None:
    """Review point 2: the other site's SSIDs were all there seemed to be, and this one's
    were deleted."""
    first, second = [{"id": "w1", "name": "one"}], [{"id": "w2", "name": "two"}]
    sites = ["o1", "o2"]
    await both.sync(sites, get_ssids=_PerSite(o1=first, o2=second))

    await both.sync(sites, get_ssids=_PerSite(o1=first, o2=silent))

    rows = await both.db.execute(
        select(WifiNetwork.ssid).where(
            WifiNetwork.controller_id == both.ctrl.id, WifiNetwork.deleted_at.is_(None)
        )
    )
    assert set(rows.scalars()) == {"one", "two"}


async def test_an_ssid_that_is_gone_from_a_site_that_was_read_goes(both: _World) -> None:
    """Review point 2: with both sites read, what is missing is gone."""
    sites, two = ["o1", "o2"], [{"id": "w2", "name": "two"}, {"id": "w3", "name": "three"}]
    await both.sync(sites, get_ssids=_PerSite(o1=[{"id": "w1", "name": "one"}], o2=two))

    await both.sync(sites, get_ssids=_PerSite(o1=[{"id": "w1", "name": "one"}], o2=two[:1]))

    rows = await both.db.execute(
        select(WifiNetwork.ssid).where(
            WifiNetwork.controller_id == both.ctrl.id, WifiNetwork.deleted_at.is_(None)
        )
    )
    assert set(rows.scalars()) == {"one", "two"}


@pytest.mark.parametrize("silent", _SILENT, ids=str)
async def test_the_clients_of_a_site_that_was_not_read_stay_online(
    both: _World, silent: Any
) -> None:
    """Review point 2: only the site that answered says who left."""
    wired, left, wireless = _mac(), _mac(), _mac()
    switch, ap = both.switch.mac_address, both.ap.mac_address
    first = [{"mac": wired, "switch_mac": switch}, {"mac": left, "switch_mac": switch}]
    sites = ["o1", "o2"]
    second = [{"mac": wireless, "ap_mac": ap}]
    await both.sync(sites, get_clients=_PerSite(o1=first, o2=second))

    await both.sync(sites, get_clients=_PerSite(o1=first[:1], o2=silent))

    online = {mac: row.is_online for mac, row in (await both.clients()).items()}
    assert online == {wired: True, left: False, wireless: True}


@pytest.mark.parametrize(
    "silent",
    [{"devices": [], "links": [], "clients": []}, AdapterResult.fail("busy"), TimeoutError("no")],
    ids=["empty", "failed", "raised"],
)
async def test_the_links_of_a_site_that_was_not_read_stay(both: _World, silent: Any) -> None:
    """Review point 2: the links of both sites were deleted for the one's answer."""
    more = Device(
        name="ap b",
        device_type="access_point",
        site_id=both.ctrl.site_id,
        controller_id=both.ctrl.id,
        mac_address=_mac(),
        status="online",
        device_metadata={"_omada_site_id": "o2"},
    )
    both.db.add(more)
    await both.db.commit()
    sites, ap = ["o1", "o2"], both.ap.mac_address
    first = {"devices": [{"mac": both.switch.mac_address}], "links": [], "clients": []}
    second = {
        "devices": [{"mac": ap}, {"mac": more.mac_address}],
        "links": [{"source_mac": ap, "target_mac": more.mac_address}],
        "clients": [],
    }
    await both.sync(sites, get_topology_data=_PerSite(o1=first, o2=second))
    assert await both.links() == [(both.ap.id, more.id)]

    await both.sync(sites, get_topology_data=_PerSite(o1=first, o2=silent))

    assert await both.links() == [(both.ap.id, more.id)]


async def _ssids(world: _World) -> set[str]:
    rows = await world.db.execute(
        select(WifiNetwork.ssid).where(
            WifiNetwork.controller_id == world.ctrl.id, WifiNetwork.deleted_at.is_(None)
        )
    )
    return set(rows.scalars())


async def test_a_site_without_ssids_is_read(both: _World) -> None:
    """Review of the second round, point 5: a mapped site that has no SSID counted as not
    read at every sync, so what was deleted at the other site stayed for good."""
    sites = ["o1", "o2"]
    one, two = {"id": "w1", "name": "one"}, {"id": "w2", "name": "two"}
    await both.sync(sites, get_ssids=_PerSite(o1=[one, two], o2=[]))

    await both.sync(sites, get_ssids=_PerSite(o1=[one], o2=[]))

    assert await _ssids(both) == {"one"}


async def test_the_last_ssid_of_a_controller_goes(world: _World) -> None:
    """Review of the second round, point 5: an answer without any SSID is an answer."""
    await world.sync(get_ssids=[{"id": "w1", "name": "one"}])

    await world.sync(get_ssids=[])

    assert await _ssids(world) == set()


async def test_the_clients_of_a_site_that_became_empty_are_offline(both: _World) -> None:
    """Review of the second round, point 5: the last client that left stayed online."""
    wired, wireless = _mac(), _mac()
    sites = ["o1", "o2"]
    first = [{"mac": wired, "switch_mac": both.switch.mac_address}]
    second = [{"mac": wireless, "ap_mac": both.ap.mac_address}]
    await both.sync(sites, get_clients=_PerSite(o1=first, o2=second))

    await both.sync(sites, get_clients=_PerSite(o1=first, o2=[]))

    online = {mac: row.is_online for mac, row in (await both.clients()).items()}
    assert online == {wired: True, wireless: False}


async def test_a_site_that_becomes_empty_altogether_has_no_client_online(world: _World) -> None:
    """Review of the second round, point 5: the same with one site only."""
    mac = _mac()
    await world.sync(get_clients=[{"mac": mac, "ap_mac": world.ap.mac_address}])

    await world.sync(get_clients=[])

    assert (await world.clients())[mac].is_online is False


@pytest.mark.parametrize("sites", [None, ["o1", "o2"]], ids=["one site", "two sites"])
async def test_the_ssids_of_a_group_that_was_not_read_stay(
    both: _World, sites: list[str] | None
) -> None:
    """Review of the second round, point 4: one WLAN group could not be read. Nothing is
    removed; what the others say is taken."""
    from app.adapters.omada.exceptions import OmadaPartialListError

    one, two = {"id": "w1", "name": "one"}, {"id": "w2", "name": "two"}

    def _answer(first: Any) -> Any:
        return _PerSite(o1=first, o2=[]) if sites else first

    await both.sync(sites, get_ssids=_answer([one, two]))
    partial = OmadaPartialListError("one group was not read", rows=[{**one, "name": "renamed"}])

    await both.sync(sites, get_ssids=_answer(partial))

    assert await _ssids(both) == {"renamed", "two"}


@pytest.mark.parametrize("sites", [None, ["o1", "o2"]], ids=["one site", "two sites"])
async def test_a_group_whose_ssids_are_not_served_is_a_note_and_no_failure(
    both: _World, sites: list[str] | None
) -> None:
    """Some controllers never tell the SSIDs of a WLAN group. Each sync of such a one was
    a failed one, or removed the group's SSIDs: they stay, the others are taken, and the
    result names the group once."""
    from app.adapters.omada.exceptions import OmadaPartialListError

    one, two = {"id": "w1", "name": "one"}, {"id": "w2", "name": "two"}

    def _answer(first: Any, second: Any) -> Any:
        return _PerSite(o1=first, o2=second) if sites else first

    await both.sync(sites, get_ssids=_answer([one, two], []))
    untold = OmadaPartialListError(
        "one group is not served",
        rows=[{**one, "name": "renamed"}],
        not_served=["Guests"],
        read_failed=False,
    )

    wifi = (await both.sync(sites, get_ssids=_answer(untold, untold)))["wifi"]

    assert await _ssids(both) == {"renamed", "two"}
    assert "error" not in wifi
    assert wifi["note"].count("Guests") == 1


async def test_a_group_that_could_not_be_read_is_a_failure_of_the_sync(world: _World) -> None:
    """The other half: a timeout, a 5xx or an ended session is told as one."""
    from app.adapters.omada.exceptions import OmadaPartialListError

    partial = OmadaPartialListError("one group was not read", rows=[{"id": "w1", "name": "one"}])

    wifi = (await world.sync(get_ssids=partial))["wifi"]

    assert wifi["error"] is True and "note" not in wifi


async def test_the_vlans_of_a_site_that_was_not_read_stay(both: _World) -> None:
    """Two of the controller's sites are one site here, and one of them did not answer. The
    other's list does not say that this one's VLANs are gone."""
    sites = ["o1", "o2"]
    first, second = {"id": "n1", "vlan_id": 1}, {"id": "n2", "vlan_id": 20}

    async def _vlans() -> set[str | None]:
        rows = await both.db.scalars(
            select(Network.external_id).where(
                Network.controller_id == both.ctrl.id, Network.deleted_at.is_(None)
            )
        )
        return set(rows.all())

    await both.sync(sites, get_vlans=_PerSite(o1=[first], o2=[second]))
    await both.sync(sites, get_vlans=_PerSite(o1=[first], o2=RuntimeError("no answer")))
    assert await _vlans() == {"n1", "n2"}

    await both.sync(sites, get_vlans=_PerSite(o1=[first], o2=[{"id": "n3", "vlan_id": 30}]))
    assert await _vlans() == {"n1", "n3"}
