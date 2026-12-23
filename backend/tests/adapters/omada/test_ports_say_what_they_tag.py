# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E571, the read side: which VLANs an Omada port and a port profile carry tagged, and what
a read does not say. The fields are those of the classes and web pages of 5.15.24.18 and
6.3.0.111 (read 2026-12-22): ``networkTagsSetting`` 0 allows all networks, 1 none, 2 those
of ``tagNetworkIds``. No switch hangs on the lab, so no port was recorded."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.omada.exceptions import OmadaApiError
from tests.adapters.omada.test_real_controller_semantics import SITE

NETWORKS = [
    {"id": "net-lan", "name": "LAN", "vlan": 1},
    {"id": "net-cams", "name": "cams", "vlan": 20},
    {"id": "net-voip", "name": "voip", "vlan": 30},
]
#: A port of 6.3 with VLANs of its own.
OWN = {
    "port": 7,
    "profileId": "prof-1",
    "profileName": "desk",
    "profileVlanOverrideEnable": True,
    "nativeNetworkId": "net-lan",
}
#: One that follows its profile, still showing the VLANs it had of its own.
FOLLOWS = {
    **OWN,
    "profileVlanOverrideEnable": False,
    "networkTagsSetting": 2,
    "tagNetworkIds": ["net-voip"],
}
#: One of 5.15, which has no VLANs on a port.
ON_5_15 = {"port": 7, "profileId": "prof-1", "profileName": "desk"}
VLANS = {"id": "prof-1", "name": "desk", "vlanConfigEnable": True, "nativeNetworkId": "net-cams"}


def _adapter(port: dict[str, Any], *profiles: dict[str, Any]) -> OmadaAdapter:
    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p", site_id=SITE)
    client: Any = adapter._client
    client.get_switch_ports = AsyncMock(return_value=[port])
    client.get_switch = AsyncMock(return_value={})
    client.get_networks = client.get_networks_fresh = AsyncMock(return_value=NETWORKS)
    client.get_port_profiles = AsyncMock(return_value=list(profiles))
    return adapter


async def _port(port: dict[str, Any], *profiles: dict[str, Any]) -> dict[str, Any]:
    [shown] = await _adapter(port, *profiles).get_ports("02-00-00-00-02-00")
    return shown


@pytest.mark.parametrize(
    ("fields", "tagged_mode", "vlan_mode", "tagged"),
    [
        ({"networkTagsSetting": 0, "tagNetworkIds": []}, "all", "trunk", []),
        ({"networkTagsSetting": 1, "profileName": "All"}, "none", "access", []),
        ({"networkTagsSetting": 2, "tagNetworkIds": ["net-cams"]}, "list", "trunk", [20]),
        ({"networkTagsSetting": 2, "tagNetworkIds": []}, "list", "access", []),
        ({"networkTagsSetting": None, "profileName": "All"}, None, None, []),
    ],
)
async def test_a_port_with_vlans_of_its_own(fields, tagged_mode, vlan_mode, tagged) -> None:
    """E571: a port that allows all networks was recorded as an access port without tagged
    VLANs, and one more VLAN for it took all the others off. The name of the profile
    decided, not the setting."""
    shown = await _port({**OWN, **fields}, {**VLANS, "networkTagsSetting": 0})

    assert (shown["tagged_mode"], shown["vlan_mode"]) == (tagged_mode, vlan_mode)
    assert shown["tagged_vlans"] == tagged and shown["native_vlan"] == 1


@pytest.mark.parametrize("port", [FOLLOWS, ON_5_15])
@pytest.mark.parametrize(
    ("fields", "tagged_mode", "vlan_mode", "tagged"),
    [
        ({"networkTagsSetting": 0, "tagNetworkIds": []}, "all", "trunk", []),
        ({"networkTagsSetting": 1}, "none", "access", []),
        ({"networkTagsSetting": 2, "tagNetworkIds": ["net-lan"]}, "list", "trunk", [1]),
    ],
)
async def test_a_port_that_follows_its_profile(port, fields, tagged_mode, vlan_mode, tagged):
    """E571: the profile's VLANs are in force then, as the controller's page shows them, and
    not the ones the port had of its own."""
    shown = await _port(port, {**VLANS, **fields})

    assert (shown["tagged_mode"], shown["vlan_mode"]) == (tagged_mode, vlan_mode)
    assert shown["tagged_vlans"] == tagged and shown["native_vlan"] == 20


async def test_a_port_whose_profile_has_no_vlans_has_its_own() -> None:
    """E571: 6.x has profiles without VLANs; the port's own are in force."""
    shown = await _port(FOLLOWS, {**VLANS, "vlanConfigEnable": False, "networkTagsSetting": 0})

    assert (shown["tagged_mode"], shown["tagged_vlans"]) == ("list", [30])
    assert shown["native_vlan"] == 1


@pytest.mark.parametrize("port", [FOLLOWS, ON_5_15])
async def test_a_port_whose_profile_was_not_read_is_not_known(port) -> None:
    """E571: not known is neither trunk nor access."""
    shown = await _port(port)

    assert shown["tagged_mode"] is None and shown["vlan_mode"] is None
    assert shown["tagged_vlans"] == []  # not those the port had of its own


SWITCHES = {
    "spanningTreeEnable": "stp_enabled",
    "loopbackDetectEnable": "loopback_detect_enabled",
    "flowControlEnable": "flow_control_enabled",
    "lldpMedEnable": "lldp_med_enabled",
    "portIsolationEnable": "port_isolation_enabled",
    "eeeEnable": "eee_enabled",
}


async def test_what_the_read_does_not_say_is_not_off() -> None:
    """E571: a key that was not there read as off, was recorded as off, and the page asked
    to confirm switching off what nobody knew."""
    shown = await _port(OWN)
    assert {shown[name] for name in (*SWITCHES.values(), "poe_enabled", "enabled")} == {None}

    for value in (True, False):
        port = {**OWN, **dict.fromkeys(SWITCHES, value), "poe": int(value), "disable": not value}
        shown = await _port(port)
        assert {shown[name] for name in (*SWITCHES.values(), "poe_enabled", "enabled")} == {value}


async def test_loopback_detection_by_vlan_is_on_too() -> None:
    """E571: a change to spanning tree is refused where it is on, and it was shown as off."""
    port = {**OWN, "loopbackDetectEnable": False, "loopbackDetectVlanBasedEnable": True}

    assert (await _port(port))["loopback_detect_enabled"] is True


@pytest.mark.parametrize(
    ("fields", "tagged_mode", "ids", "tagged"),
    [
        ({"name": "uplink", "networkTagsSetting": 0, "tagNetworkIds": []}, "all", None, []),
        ({"name": "All", "networkTagsSetting": 1, "tagNetworkIds": []}, "none", [], []),
        (
            {"networkTagsSetting": 2, "tagNetworkIds": ["net-voip", "net-gone"]},
            "list",
            ["net-voip", "net-gone"],
            [30],
        ),
        ({"vlanConfigEnable": False, "networkTagsSetting": 1}, None, None, []),
        ({"networkTagsSetting": None, "tagNetworkIds": []}, None, None, []),
    ],
)
async def test_a_profile_says_what_it_tags(fields, tagged_mode, ids, tagged) -> None:
    """E571: a profile that allows all networks reads with an empty list, and by any other
    name than "All" it came out as one without tagged VLANs."""
    [shown] = await _adapter({}, {**VLANS, **fields}).get_port_profiles()

    assert shown["tagged_mode"] == tagged_mode
    assert (shown["tagged_network_ids"], shown["tagged_vlans"]) == (ids, tagged)
    assert (shown["native_network_id"], shown["native_vlan"]) == ("net-cams", 20)


@pytest.mark.parametrize(
    ("fields", "tagged_mode"),
    [
        ({"type": 0, "tagNetworkIds": []}, "all"),
        ({"type": 1, "tagNetworkIds": []}, "none"),
        ({"type": 2, "tagNetworkIds": ["net-voip"]}, "list"),
        ({"type": 2}, None),
    ],
)
async def test_a_profile_of_5_15_has_no_setting(fields, tagged_mode) -> None:
    """E571: 5.15 has lists alone; its page knows the built-in profile "All" by type 0."""
    row = {"id": "prof-1", "name": "Alle", "nativeNetworkId": "net-lan", **fields}

    [shown] = await _adapter({}, row).get_port_profiles()

    assert shown["tagged_mode"] == tagged_mode


async def test_profiles_whose_networks_cannot_be_read_are_an_error() -> None:
    """E571: as an answer, each would have lost its VLANs in the sync's record."""
    adapter = _adapter({}, {**VLANS, "networkTagsSetting": 2, "tagNetworkIds": ["net-voip"]})
    adapter._client.get_networks_fresh.side_effect = OmadaApiError("no answer")  # type: ignore[attr-defined]

    with pytest.raises(OmadaApiError):
        await adapter.get_port_profiles()


async def test_a_profiles_poe_and_voice_network() -> None:
    """E571: PoE 2 is "as set on the device"; a voice network switched off is none."""
    voice = {"voiceNetworkId": "net-voip", "voiceNetworkEnable": True}
    rows = [{**VLANS, "poe": n, **voice, "voiceNetworkEnable": n != 0} for n in (0, 1, 2)]

    shown = await _adapter({}, *rows).get_port_profiles()

    assert [p["poe_enabled"] for p in shown] == [False, True, None]
    assert [p["voice_vlan"] for p in shown] == [None, 30, 30]
