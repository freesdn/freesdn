# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The records a controller sync and a switch refresh leave (SORT E242, E250, E252, E253)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import create_autospec
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.adapters.base import AdapterResult, BaseAdapter
from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.omada.client import OmadaApiClient
from app.adapters.omada.exceptions import OmadaApiError
from app.api.v1.endpoints import switches
from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.devices import Device, DeviceClient, DevicePort
from app.modules.network.models import Network, PortProfile, WifiNetwork
from app.services import controller_sync

SWITCH, AP = "AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"


@pytest_asyncio.fixture
async def lab(db_session) -> Any:
    org = Organization(name="sync", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="omada", site_id=site.id, controller_type="omada", host="192.0.2.80", port=443
    )
    db_session.add(ctrl)
    await db_session.flush()
    devices = {
        mac: Device(
            name=mac,
            site_id=site.id,
            controller_id=ctrl.id,
            device_type=kind,
            mac_address=mac,
            status="online",
        )
        for mac, kind in ((SWITCH, "switch"), (AP, "access_point"))
    }
    db_session.add_all(devices.values())
    await db_session.commit()
    return SimpleNamespace(db=db_session, org=org, site=site, ctrl=ctrl, devices=devices)


# ── E253: networks ───────────────────────────────────────────────────────────


def _omada_network(**fields: Any) -> dict[str, Any]:
    """A network as the Omada adapter hands it to the sync."""
    raw = {"id": "net-1", "name": "cams", "vlan": 30, "purpose": "interface", **fields}
    return OmadaAdapter._normalize_vlan(raw).model_dump()


async def _sync_network(lab, **fields: Any) -> Network:
    async def _vlans() -> list[dict[str, Any]]:
        return [_omada_network(**fields)]

    adapter = SimpleNamespace(get_vlans=_vlans)
    await controller_sync._sync_networks(lab.db, adapter, lab.ctrl, lab.site.id)
    await lab.db.commit()
    return (await lab.db.execute(select(Network))).scalar_one()


def _dhcp(*ranges: tuple[str, str]) -> dict[str, Any]:
    """``dhcpSettings`` with the keys every network of the 6.2 and 6.3 recordings has."""
    return {
        "dhcpns": "auto",
        "enable": True,
        "ipRangeEnd": 167779016,
        "ipRangePool": [{"ipaddrEnd": end, "ipaddrStart": start} for start, end in ranges],
        "ipRangeStart": 167778916,
        "ipaddrEnd": ranges[0][1],
        "ipaddrStart": ranges[0][0],
        "leasetime": 120,
    }


async def test_a_sync_takes_the_dhcp_range_the_adapter_names(lab) -> None:
    """E253: the adapter answers dhcp_pool_start and dhcp_pool_end; the sync read
    dhcp_start and dhcp_end, so every range on the VLAN page was empty. The adapter's own
    were empty too: it read startIp and endIp, which no recorded controller sends."""
    row = await _sync_network(
        lab,
        gatewaySubnet="10.0.30.1/24",
        dhcpSettings=_dhcp(("10.0.30.100", "10.0.30.200")),
    )

    assert row.dhcp_enabled is True
    assert (row.dhcp_start, row.dhcp_end) == ("10.0.30.100", "10.0.30.200")


async def test_a_network_with_more_than_one_dhcp_range_keeps_them_all(lab) -> None:
    """E253: the page's two fields hold the first range; the record says that there are
    more."""
    row = await _sync_network(
        lab, dhcpSettings=_dhcp(("10.0.30.10", "10.0.30.20"), ("10.0.30.50", "10.0.30.60"))
    )

    assert (row.dhcp_start, row.dhcp_end) == ("10.0.30.10", "10.0.30.20")
    assert row.network_metadata["dhcp_range"] == "10.0.30.10-10.0.30.20, 10.0.30.50-10.0.30.60"


async def test_a_subnet_changed_on_the_controller_changes_here(lab) -> None:
    """E253: the CIDR was written once and never again."""
    await _sync_network(lab, gatewaySubnet="10.0.30.1/24")
    row = await _sync_network(lab, gatewaySubnet="10.0.40.1/23")
    assert (row.gateway, row.cidr) == ("10.0.40.1", "10.0.40.1/23")

    row = await _sync_network(lab, purpose="vlan")
    assert (row.gateway, row.cidr) == (None, None)


async def test_an_operators_description_outlives_a_sync(lab) -> None:
    """E253: Omada keeps no description, and each sync put "interface" in its place."""
    row = await _sync_network(lab)
    assert row.description == "interface"
    row.description = "door cameras"
    await lab.db.commit()

    row = await _sync_network(lab)

    assert row.description == "door cameras"


async def test_a_description_the_controller_keeps_is_the_controllers(lab) -> None:
    """Kept as it was for an adapter that answers one."""
    row = await _sync_network(lab)

    async def _vlans() -> list[dict[str, Any]]:
        return [{**_omada_network(), "description": "from the router"}]

    adapter = SimpleNamespace(get_vlans=_vlans)
    await controller_sync._sync_networks(lab.db, adapter, lab.ctrl, lab.site.id)

    assert row.description == "from the router"


# ── E242: VLANs that are gone on the controller ──────────────────────────────


def _record(lab, name: str, external_id: str | None, **fields: Any) -> Network:
    """A VLAN record FreeSDN has already."""
    row = Network(
        controller_id=lab.ctrl.id,
        site_id=fields.pop("site_id", lab.site.id),
        name=name,
        vlan_id=fields.pop("vlan_id", 40),
        external_id=external_id,
        **fields,
    )
    lab.db.add(row)
    return row


async def _vlan_names(lab) -> set[str]:
    rows = await lab.db.execute(select(Network.name).where(Network.alive()))
    return set(rows.scalars())


async def test_a_vlan_removed_on_the_controller_is_removed_here(lab) -> None:
    """E242: it stayed on the VLAN page for ever. A record that was never sent to the
    controller, or that the controller refused, is no VLAN that is gone from it."""
    _record(lab, "gone", "net-9")
    _record(lab, "only here", None)
    _record(lab, "refused", "net-8", network_metadata={"freesdn_did_not_create": True})
    await lab.db.commit()

    await _sync_all(lab, _Reads(vlans=[_omada_network()]))

    assert await _vlan_names(lab) == {"cams", "only here", "refused"}


async def test_a_vlan_list_that_was_not_read_removes_nothing(lab) -> None:
    """E242: a failure, UniFi's failed result and an empty list are no list to go by."""
    _record(lab, "kept", "net-9")
    await lab.db.commit()

    for answer in (OmadaApiError("General error."), AdapterResult.fail("no answer"), []):
        await _sync_all(lab, _Reads(vlans=answer))
        assert await _vlan_names(lab) == {"kept"}


async def test_a_vlan_made_while_the_controller_was_read_stays(lab) -> None:
    """E242: it was not there yet when the list was read, and is not gone."""

    class _Slow(_Reads):
        async def get_vlans(self) -> Any:
            rows = await super().get_vlans()
            _record(lab, "new", "net-7")
            await lab.db.commit()
            return rows

    await _sync_all(lab, _Slow(vlans=[_omada_network()]))
    assert await _vlan_names(lab) == {"cams", "new"}

    await _sync_all(lab, _Reads(vlans=[_omada_network()]))
    assert await _vlan_names(lab) == {"cams"}


async def test_a_sync_of_one_site_leaves_the_vlans_of_the_others(lab) -> None:
    """E242: what was read is one site's. With the controller's sites mapped, a sync that
    does not say which one it read removes nothing."""
    other = Site(name="b", slug=uuid4().hex, organization_id=lab.org.id)
    lab.db.add(other)
    await lab.db.flush()
    _record(lab, "gone", "net-9")
    _record(lab, "of site b", "net-7", site_id=other.id)
    lab.ctrl.site_mappings = {"up-a": str(lab.site.id), "up-b": str(other.id)}
    await lab.db.commit()
    adapter = _Reads(vlans=[_omada_network()])

    await controller_sync._sync_networks(lab.db, adapter, lab.ctrl, lab.site.id)
    await lab.db.commit()
    assert await _vlan_names(lab) == {"cams", "gone", "of site b"}

    async def _one_site(**kwargs: Any) -> set[str]:
        await controller_sync._sync_networks(
            lab.db, adapter, lab.ctrl, lab.site.id, one_site=True, **kwargs
        )
        await lab.db.commit()
        return await _vlan_names(lab)

    assert await _one_site(partial=True) == {"cams", "gone", "of site b"}
    assert await _one_site() == {"cams", "of site b"}


async def test_vlan_records_stay_with_the_site_they_came_from(lab) -> None:
    """E571: without site mappings the first site the controller lists was read. When the
    order of its sites changed, every VLAN record was removed and those of the other site
    were made, and what an operator had written on them was lost."""

    class _TwoSites:
        def __init__(self) -> None:
            self.sites = ["up-a", "up-b"]
            self.active: str | None = None

        def set_active_site(self, site: str) -> None:
            self.active = site

        async def get_sites(self) -> list[dict[str, Any]]:
            return [{"id": site, "name": site} for site in self.sites]

        async def get_vlans(self) -> list[dict[str, Any]]:
            site = self.active or self.sites[0]
            row = _omada_network(id=f"net-{site}", name=f"cams {site}")
            return [{**row, "_omada_site_id": site}]

    async def ids() -> list[Any]:
        rows = await lab.db.execute(select(Network.id, Network.name).where(Network.alive()))
        return [tuple(row) for row in rows]

    await _sync_all(lab, _TwoSites())
    before = await ids()
    assert [name for _, name in before] == ["cams up-a"]

    turned = _TwoSites()
    turned.sites.reverse()
    await _sync_all(lab, turned)
    assert await ids() == before

    # The site is gone from the controller: the records are those of the one there is.
    turned = _TwoSites()
    turned.sites = ["up-b"]
    await _sync_all(lab, turned)
    assert [name for _, name in await ids()] == ["cams up-b"]


# ── E250: SSIDs ──────────────────────────────────────────────────────────────


class _Reads:
    """A controller that answers a VLAN and an SSID list, or fails to."""

    def __init__(self, *, vlans: Any = (), ssids: Any = ()) -> None:
        self.vlans = vlans
        self.ssids = ssids

    async def get_vlans(self) -> Any:
        if isinstance(self.vlans, Exception):
            raise self.vlans
        return self.vlans

    async def get_ssids(self) -> Any:
        if isinstance(self.ssids, Exception):
            raise self.ssids
        return self.ssids


async def _sync_all(lab, adapter: Any) -> dict[str, Any]:
    out = await controller_sync.deep_sync_controller(lab.db, adapter, lab.ctrl, lab.site.id)
    await lab.db.commit()
    return out


async def _ssid_names(lab) -> set[str]:
    rows = await lab.db.execute(select(WifiNetwork.ssid).where(WifiNetwork.alive()))
    return set(rows.scalars())


async def test_the_last_ssid_removed_on_the_controller_is_removed_here(lab) -> None:
    """E242: an empty list was taken for one that was not read, so the last SSID stayed."""
    await _sync_all(lab, _Reads(ssids=[{"id": "ssid-1", "name": "office"}]))
    assert await _ssid_names(lab) == {"office"}

    await _sync_all(lab, _Reads(ssids=[]))

    assert await _ssid_names(lab) == set()


async def test_a_band_without_a_name_is_kept_as_unknown(lab) -> None:
    """E1101: the WiFi list said 2.4 and 5 GHz for a number FreeSDN has no name for."""
    rows = [{"id": f"ssid-{band}", "name": f"band {band}", "band": band} for band in (3, 5)]
    read = OmadaAdapter.__new__(OmadaAdapter)._ssid_rows(rows)

    await _sync_all(lab, _Reads(ssids=read))

    bands = await lab.db.execute(select(WifiNetwork.ssid, WifiNetwork.band))
    assert dict(bands.tuples().all()) == {"band 3": "both", "band 5": "unknown"}


async def test_a_controller_type_without_an_ssid_list_loses_no_ssids(lab) -> None:
    """E242: every adapter answers "no SSIDs" until it lists some; only Omada's does."""
    await _sync_all(lab, _Reads(ssids=[{"id": "ssid-1", "name": "office"}]))

    class _NoList:
        get_ssids = BaseAdapter.get_ssids

    await _sync_all(lab, _NoList())

    assert await _ssid_names(lab) == {"office"}


async def test_ssids_of_a_group_that_was_not_read_stay(lab) -> None:
    """E250: one WLAN group failed to answer, and the sync removed its SSIDs."""
    failing: set[str] = set()
    new: list[dict[str, Any]] = []

    class _Groups(OmadaApiClient):
        def __init__(self) -> None:
            self.config = SimpleNamespace(cache_ttl_config=0)  # type: ignore[assignment]

        async def _paginated_request(self, _method: str, path: str, **_kwargs: Any) -> Any:
            if path.endswith("/wlans"):
                return [{"id": "g1", "name": "A"}, {"id": "g2", "name": "B"}]
            group = path.split("/")[-2]
            if group in failing:
                raise OmadaApiError("General error.")
            return [
                {"id": f"ssid-{group}", "name": f"wifi-{group}"},
                *(new if group == "g1" else []),
            ]

    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id="s1")
    adapter._client = _Groups()

    async def _ssids() -> dict[str, Any]:
        out = await controller_sync._sync_wifi_networks(lab.db, adapter, lab.ctrl, lab.site.id)
        await lab.db.commit()
        return out

    assert await _ssids() == {"synced": 2}
    assert await _ssid_names(lab) == {"wifi-g1", "wifi-g2"}
    failing.add("g2")
    new.append({"id": "ssid-new", "name": "new"})
    # The group that was read is synced, the other one's stay, and the sync says so.
    assert await _ssids() == {"synced": 2, "error": True}
    assert await _ssid_names(lab) == {"wifi-g1", "wifi-g2", "new"}
    failing.add("g1")
    assert (await _ssids())["error"] is True
    assert await _ssid_names(lab) == {"wifi-g1", "wifi-g2", "new"}


# ── E252: clients ────────────────────────────────────────────────────────────


class _Refresh:
    """The adapter a switch refresh reads: a client list and a MAC table."""

    def __init__(self, clients: list[dict[str, Any]], table: list[str]) -> None:
        self.clients = clients
        self.table = table

    async def __aenter__(self) -> _Refresh:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def get_switch_detail(self, _mac: str) -> dict[str, Any]:
        return {}

    async def get_clients(self) -> list[dict[str, Any]]:
        return self.clients

    async def get_switch_mac_table(self, _mac: str) -> list[dict[str, Any]]:
        return [{"mac_address": mac} for mac in self.table]


def _client(mac: str, **fields: Any) -> dict[str, Any]:
    """A client as the Omada adapter hands it on: the controller's dashes kept."""
    return {"mac_address": mac, "hostname": "desk", **fields}


WIRED = "02-00-00-00-00-09"
WIRED_STORED = "02:00:00:00:00:09"


async def _refresh(lab, adapter: _Refresh, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    async def _adapter(_device: Any) -> _Refresh:
        return adapter

    async def _switch(*_args: Any, **_kwargs: Any) -> Device:
        return lab.devices[SWITCH]

    monkeypatch.setattr(switches, "_get_adapter_for_device", _adapter)
    monkeypatch.setattr(switches, "_get_switch", _switch)
    user = SimpleNamespace(id=uuid4(), organization_id=lab.org.id)
    out = await switches.refresh_switch("sw", session=lab.db, _user=user)
    await lab.db.commit()
    return out


async def _sync(lab, *clients: dict[str, Any]) -> None:
    async def _clients() -> list[dict[str, Any]]:
        return list(clients)

    adapter = SimpleNamespace(get_clients=_clients)
    await controller_sync._sync_clients(lab.db, adapter, lab.ctrl, dict(lab.devices))
    await lab.db.commit()


async def _records(lab) -> list[tuple[str, str]]:
    """(client MAC, name of the device it is on) of every client record."""
    names = {device.id: mac for mac, device in lab.devices.items()}
    rows = (await lab.db.execute(select(DeviceClient))).scalars().all()
    return sorted((row.mac_address, names[row.device_id]) for row in rows)


async def test_a_refresh_makes_one_record_of_one_client(lab, monkeypatch) -> None:
    """E252: the client list writes the MAC with dashes and the MAC table with colons, so
    every wired client was counted and listed twice."""
    adapter = _Refresh([_client(WIRED, switch_mac="AA-BB-CC-00-00-01")], [WIRED_STORED])

    out = await _refresh(lab, adapter, monkeypatch)
    again = await _refresh(lab, adapter, monkeypatch)

    assert out["connected_clients"] == again["connected_clients"] == 1
    assert await _records(lab) == [(WIRED_STORED, SWITCH)]


async def test_a_sync_and_a_refresh_share_the_record(lab, monkeypatch) -> None:
    """E252: the sync wrote a third spelling of the same client on its next pass."""
    seen = _client(WIRED, switch_mac="AA-BB-CC-00-00-01")
    adapter = _Refresh([seen], [WIRED_STORED])

    await _refresh(lab, _Refresh([], [WIRED_STORED]), monkeypatch)
    await _sync(lab, seen)
    await _refresh(lab, adapter, monkeypatch)
    await _sync(lab, seen)

    assert await _records(lab) == [(WIRED_STORED, SWITCH)]


async def test_a_client_recorded_twice_before_is_one_after_a_sync(lab) -> None:
    """E252: what an earlier version left, a synced record with dashes and a MAC table
    record with colons, becomes one, and it is the synced one that stays."""
    kept = DeviceClient(
        device_id=lab.devices[SWITCH].id, mac_address=WIRED, client_metadata={"blocked": True}
    )
    double = DeviceClient(
        device_id=lab.devices[SWITCH].id, mac_address=WIRED_STORED, client_metadata={}
    )
    lab.db.add_all([kept, double])
    await lab.db.commit()

    await _sync(lab, _client(WIRED, switch_mac="AA-BB-CC-00-00-01"))

    [row] = (await lab.db.execute(select(DeviceClient))).scalars().all()
    assert (row.id, row.mac_address) == (kept.id, WIRED_STORED)
    assert row.client_metadata["blocked"] is True


async def test_a_wireless_client_moves_and_leaves_no_record_behind(lab, monkeypatch) -> None:
    """A switch also learns the clients of the access points behind it. Such a record is
    the switch's; the client's own one, on its access point, is what the sync updates, so
    refreshes and syncs in turn never add records."""
    seen = _client(WIRED, ap_mac="AA-BB-CC-00-00-02")
    adapter = _Refresh([seen], [WIRED_STORED])

    for _ in range(3):
        await _sync(lab, seen)
        await _refresh(lab, adapter, monkeypatch)

    assert await _records(lab) == [(WIRED_STORED, SWITCH), (WIRED_STORED, AP)]


async def test_a_client_only_the_mac_table_knows_is_online_when_it_is_seen(
    lab, monkeypatch
) -> None:
    """The controller's client list left it out, so a sync showed it as gone (E229). Seen on
    a port again, it stayed gone: a refresh passed over every record there was."""
    table = _Refresh([], [WIRED_STORED])

    async def _online() -> bool:
        return (await lab.db.execute(select(DeviceClient.is_online))).scalar_one()

    await _refresh(lab, table, monkeypatch)
    await _sync(lab)
    assert await _online() is False

    await _refresh(lab, table, monkeypatch)
    assert await _online() is True


# ── E571: ports and port profiles ────────────────────────────────────────────


async def test_what_a_port_does_not_say_stays_as_recorded(lab) -> None:
    """E571: a read without the setting recorded the port as off, and its PoE too."""
    port: dict[str, Any] = {"port_number": 7, "enabled": False, "poe_enabled": True}

    async def _ports(_mac: str) -> list[dict[str, Any]]:
        return [port, {"port_number": 8, "enabled": None, "poe_enabled": None}]

    async def _sync_ports() -> dict[int, tuple[bool, bool]]:
        macs = {SWITCH: lab.devices[SWITCH]}
        adapter = SimpleNamespace(get_ports=_ports)
        await controller_sync._sync_switch_ports(lab.db, adapter, lab.ctrl, macs)
        await lab.db.commit()
        rows = (await lab.db.execute(select(DevicePort))).scalars()
        return {row.port_number: (row.is_enabled, row.is_poe_enabled) for row in rows}

    assert await _sync_ports() == {7: (False, True), 8: (True, False)}
    port |= {"enabled": None, "poe_enabled": None}
    assert await _sync_ports() == {7: (False, True), 8: (True, False)}


async def test_errors_that_a_port_does_not_count_are_not_zero(lab) -> None:
    """E864: Omada's port read has no error counters, and each port had 0 errors."""

    async def _ports(_mac: str) -> list[dict[str, Any]]:
        return [
            {"port_number": 7, "tx_bytes": 5},
            {"port_number": 8, "tx_errors": 0, "rx_errors": 0},
            {"port_number": 9, "tx_errors": 2, "rx_errors": None},
        ]

    adapter = SimpleNamespace(get_ports=_ports)
    macs = {SWITCH: lab.devices[SWITCH]}
    await controller_sync._sync_switch_ports(lab.db, adapter, lab.ctrl, macs)
    await lab.db.commit()

    rows = (await lab.db.execute(select(DevicePort))).scalars()
    assert {row.port_number: row.errors for row in rows} == {7: None, 8: 0, 9: 2}


async def test_a_profile_for_all_networks_is_not_one_without_tagged_vlans(lab) -> None:
    """E571: it was stored with an empty list, and applying it to a port would have taken
    every tagged VLAN off. So would a list with a network FreeSDN does not know."""
    row: dict[str, Any] = {"id": "prof-1", "name": "uplink", "nativeNetworkId": "net-lan"}
    client = create_autospec(OmadaApiClient, instance=True)
    client.get_networks_fresh.return_value = [
        {"id": "net-lan", "name": "LAN", "vlan": 1},
        {"id": "net-b", "name": "b", "vlan": 20},
    ]
    client.get_port_profiles.return_value = [row]
    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id="s")
    adapter._client = client

    async def _stored(setting: int, *ids: str) -> list[int] | None:
        row.update(networkTagsSetting=setting, tagNetworkIds=list(ids))
        await controller_sync._sync_port_profiles(lab.db, adapter, lab.ctrl, lab.site.id)
        await lab.db.commit()
        return (await lab.db.execute(select(PortProfile))).scalar_one().tagged_vlans

    assert await _stored(1) == []
    assert await _stored(0) is None
    assert await _stored(2, "net-b") == [20]
    assert await _stored(2, "net-b", "net-gone") is None
