# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A UniFi controller's SSIDs, networks and port profiles become FreeSDN's records
(E382, E383, E384): the real adapter and the real sync against PostgreSQL, with the
controller's answers in the shape of the recorded lab console.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.adapters.unifi.adapter import UniFiAdapter
from app.models.core import Controller, Organization, Site
from app.modules.network.models import Network, PortProfile, WifiNetwork
from app.services import controller_sync

GUEST = "65a000000000000000000002"
_ROWS: dict[str, list[dict[str, Any]]] = {
    "/api/self/sites": [{"name": "default"}],
    "/rest/networkconf": [
        {
            "_id": GUEST,
            "name": "Guests",
            "purpose": "guest",
            "vlan": 30,
            "ip_subnet": "198.51.100.1/24",
            "dhcpd_enabled": True,
            "dhcpd_start": "198.51.100.10",
            "dhcpd_stop": "198.51.100.200",
            "domain_name": "guests.example.test",
        },
        {"_id": "65a000000000000000000003", "name": "Internet 1", "purpose": "wan"},
    ],
    "/rest/wlanconf": [
        {
            "_id": "65b000000000000000000001",
            "name": "guests",
            "security": "wpapsk",
            "wpa_mode": "wpa2",
            "enabled": True,
            "networkconf_id": GUEST,
            "x_passphrase": "not-for-the-database",
        }
    ],
    "/rest/portconf": [
        {"_id": "65c000000000000000000001", "name": "ap", "native_networkconf_id": GUEST}
    ],
}


async def _import(db: Any, answers: dict[str, Any], *ssids_made_here: str) -> Controller:
    org = Organization(name="unifi import", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db.add(site)
    await db.flush()
    ctrl = Controller(
        name="unifi", site_id=site.id, controller_type="unifi", host="192.0.2.70", port=8443
    )
    db.add(ctrl)
    await db.flush()
    for ssid in ssids_made_here:
        db.add(WifiNetwork(site_id=site.id, controller_id=ctrl.id, ssid=ssid))
    await db.flush()
    adapter = UniFiAdapter(host="192.0.2.70", username="u", password="p")

    async def _request(_method: str, path: str, **_kwargs: Any) -> dict[str, Any]:
        return {"meta": {"rc": "ok"}, "data": answers.get(path.split("?")[0], [])}

    adapter._api._request = _request  # type: ignore[method-assign]
    await controller_sync._sync_networks(db, adapter, ctrl, site.id)
    await controller_sync._sync_wifi_networks(db, adapter, ctrl, site.id)
    await controller_sync._sync_port_profiles(db, adapter, ctrl, site.id)
    await db.commit()
    return ctrl


async def _rows(db: Any, model: Any, ctrl: Controller) -> list[Any]:
    found = await db.execute(select(model).where(model.controller_id == ctrl.id))
    return list(found.scalars())


async def test_a_unifi_sync_imports_ssids_networks_and_port_profiles(db_session: Any) -> None:
    """E382: no SSID was ever imported. E383: the DHCP end and the domain stayed empty, and
    the WAN became "VLAN 0". E384: no port profile was imported."""
    ctrl = await _import(db_session, _ROWS)

    [wifi] = await _rows(db_session, WifiNetwork, ctrl)
    assert (wifi.ssid, wifi.security, wifi.band, wifi.vlan_id, wifi.enabled) == (
        "guests",
        "wpa2_personal",
        "both",
        30,
        True,
    )
    assert "not-for-the-database" not in str(wifi.wifi_metadata)
    [vlan] = await _rows(db_session, Network, ctrl)
    assert (vlan.name, vlan.vlan_id, vlan.dhcp_enabled) == ("Guests", 30, True)
    assert (vlan.dhcp_start, vlan.dhcp_end) == ("198.51.100.10", "198.51.100.200")
    assert vlan.domain == "guests.example.test"
    [profile] = await _rows(db_session, PortProfile, ctrl)
    assert (profile.name, profile.external_id) == ("ap", "65c000000000000000000001")
    assert (profile.native_vlan, profile.poe_enabled) == (30, None)


@pytest.mark.parametrize("kind", ["wpa3", "enterprise"])
async def test_an_ssids_security_is_one_the_wifi_page_knows(db_session: Any, kind: str) -> None:
    """E382: the controller's own word for it is not shown to the operator."""
    fields = {"wpa3": {"wpa3_support": True}, "enterprise": {"security": "wpaeap"}}[kind]
    answers = {**_ROWS, "/rest/wlanconf": [{**_ROWS["/rest/wlanconf"][0], **fields}]}

    ctrl = await _import(db_session, answers)

    [wifi] = await _rows(db_session, WifiNetwork, ctrl)
    assert wifi.security == {"wpa3": "wpa3_personal", "enterprise": "wpa2_enterprise"}[kind]


async def test_an_ssid_made_in_freesdn_is_not_imported_a_second_time(db_session: Any) -> None:
    """E382: UniFi does not say the id of a new SSID, so its record has none, and the
    import added a second SSID of the same name beside it."""
    ctrl = await _import(db_session, _ROWS, "guests", "not on the controller")

    rows = await _rows(db_session, WifiNetwork, ctrl)
    assert sorted((w.ssid, w.external_id) for w in rows if w.external_id) == [
        ("guests", "65b000000000000000000001")
    ]
    assert [w.ssid for w in rows if not w.external_id] == ["not on the controller"]
