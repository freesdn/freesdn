# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E571: writes to access points, gateways and devices, as an Omada controller takes them.

The addresses and fields are those of the request classes and web pages of 5.15.24.18 and
6.3.0.111 (read 2026-12-22; no device hangs on the lab, so no write was recorded). A key
the controller does not know is dropped and answered "Success"; an address it does not
have is answered -1600."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_real_controller_semantics import (
    SITE,
    _err,
    _forget_unsupported_endpoints,  # noqa: F401
    _ok,
    _page,
)
from tests.adapters.omada.test_snmp_syslog_on_6_3 import _install

MAC = "02-00-00-00-01-00"
AP = f"/sites/{SITE}/eaps/{MAC}"
CMD = f"/sites/{SITE}/cmd/devices"

RADIO_5G = {
    "radioEnable": True,
    "wirelessMode": 16,
    "channelRange": [],
    "channelWidth": "5",
    "channel": "3",
    "txPowerLevel": 2,
    "txPower": 28,
    "freq": 5220,
    "channelLimitEnable": False,
}
CHANNELS_5G = [
    {"value": 1, "channelValue": 36, "channelName": "36 / 5180MHz", "freq": 5180},
    {"value": 3, "channelValue": 44, "channelName": "44 / 5220MHz", "freq": 5220},
    {"value": 9, "channelValue": 149, "channelName": "149 / 5745MHz", "freq": 5745},
]
SSIDS = [{"id": "ssid-a", "idInt": 4, "name": "office"}, {"id": "ssid-b", "idInt": 7, "name": "tv"}]


def _override(index: int, name: str) -> dict[str, Any]:
    return {
        "index": index,
        "globalSsid": name,
        "ssid": name,
        "supportBands": [0, 1],
        "security": 3,
        "enable": False,
        "vlanEnable": False,
        "vlanId": 1,
        "ssidEnable": True,
    }


class FakeApController(FakeLanController):
    """One access point: what it is asked is kept as the real controller keeps it."""

    def __init__(self) -> None:
        super().__init__()
        self.ap: dict[str, Any] = {
            "mac": MAC,
            "type": "ap",
            "name": "ap-hall",
            "wlanId": "wg-fake-1",
            "radioSetting2g": {**RADIO_5G, "channelWidth": "2", "channel": "0", "freq": 0},
            "radioSetting5g": dict(RADIO_5G),
            "ssidOverrides": [_override(4, "office"), _override(7, "tv")],
            "lanPortSettings": [
                {
                    "lanPort": "ETH1",
                    "supportVlan": True,
                    "supportPoe": True,
                    "localVlanEnable": False,
                    "localVlanId": 1,
                    "poeOutEnable": False,
                }
            ],
        }
        self.sent: list[tuple[str, str, Any]] = []
        self.keeps = True
        self.ssids = SSIDS

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == AP:
            return _ok(copy.deepcopy(self.ap))
        if path == f"{AP}/channelInfo":
            return _ok({"data": [{"radioId": 0}, {"radioId": 1, "channelList": CHANNELS_5G}]})
        if path == "/sites":
            return _ok(_page([{"id": SITE, "name": "hall"}], params))
        if path == f"/sites/{SITE}/devices":
            return _ok([{"mac": MAC, "type": "ap", "name": "ap-hall"}])
        if path == f"/sites/{SITE}/setting/wlans/wg-fake-1/ssids":
            return _ok(_page(self.ssids, params))
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        self.sent.append((method, path, copy.deepcopy(body)))
        known = {
            ("PATCH", AP): {"name", "ledSetting", "location", "lanPortSettings"},
            ("PUT", f"{AP}/config/radios"): {"radioSetting2g", "radioSetting5g", "radioSetting5g1"},
            ("PUT", f"{AP}/config/wlans"): {"wlanId", "ssidOverrides"},
            ("POST", f"{CMD}/adopt"): set(),
            ("POST", f"{CMD}/{MAC}/reboot"): set(),
            ("POST", f"{CMD}/{MAC}/locate"): set(),
            ("POST", f"{CMD}/{MAC}/onlineUpgrade"): set(),
            ("POST", f"/sites/{SITE}/cmd/gateways/{MAC}/internetState"): set(),
            ("POST", f"/sites/{SITE}/cmd/gateways/{MAC}/ipv6State"): set(),
        }.get((method, path))
        if known is None:
            return _err(-1600, "Unsupported request path.")
        for key in known & set(body or {}) if self.keeps else ():
            self.ap[key.replace("5g1", "5g")] = copy.deepcopy(body[key])
        return _ok(None)


@pytest.fixture()
def ap(monkeypatch: pytest.MonkeyPatch) -> FakeApController:
    ctrl = FakeApController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def test_a_radio_gets_its_channel_and_its_power(ap) -> None:
    """E571: ``{"radioSetting": {"5g": {...}}}`` was dropped and shown as done. The radio
    goes whole, with the controller's own number for the channel and its frequency."""
    result = await (await _adapter()).update_ap_radio(
        MAC, "5 GHz", {"channel": 149, "txPower": 20, "channelWidth": 40}
    )

    assert result.success, result.message
    [(method, path, body)] = ap.sent
    assert (method, path) == ("PUT", f"{AP}/config/radios")
    radio = body["radioSetting5g"]
    assert (radio["channel"], radio["freq"], radio["channelWidth"]) == ("9", 5745, "3")
    assert (radio["txPower"], radio["txPowerLevel"]) == (20, 3)
    assert radio["radioEnable"] is True and radio["wirelessMode"] == 16
    assert "channelRange" not in radio


async def test_a_radio_on_an_automatic_channel(ap) -> None:
    """E571: 0 is automatic, for the channel and for the frequency."""
    result = await (await _adapter()).update_ap_radio(
        MAC, "5g", {"channel": 0, "txPowerMode": "auto"}
    )

    assert result.success, result.message
    radio = ap.sent[0][2]["radioSetting5g"]
    assert (radio["channel"], radio["freq"], radio["txPowerLevel"]) == ("0", 0, 4)


async def test_a_new_channel_leaves_the_power_as_it_was_chosen(ap) -> None:
    """E571: the page sends the channel and the power with every change, and any power
    made the level "custom": a new channel fixed the power of a radio that chose it."""
    adapter = await _adapter()
    ap.ap["radioSetting5g"]["txPowerLevel"] = 4

    assert (await adapter.update_ap_radio(MAC, "5g", {"channel": 149, "txPower": 28})).success
    radio = ap.sent[0][2]["radioSetting5g"]
    assert (radio["channel"], radio["txPower"], radio["txPowerLevel"]) == ("9", 28, 4)

    assert (await adapter.update_ap_radio(MAC, "5g", {"channel": 149, "txPower": 20})).success
    radio = ap.sent[1][2]["radioSetting5g"]
    assert (radio["channel"], radio["txPower"], radio["txPowerLevel"]) == ("9", 20, 3)

    ap.ap["radioSetting5g"]["txPowerLevel"] = 4
    fixed = {"txPower": 20, "txPowerMode": "custom"}
    assert (await adapter.update_ap_radio(MAC, "5g", fixed)).success
    assert ap.sent[2][2]["radioSetting5g"]["txPowerLevel"] == 3


async def test_a_new_power_keeps_a_channel_the_list_no_longer_has(ap) -> None:
    """E571: the page's unchanged channel was looked up again, and a radio on a channel
    that is not in the controller's list any more refused every new power."""
    ap.ap["radioSetting5g"] |= {"channel": "21", "freq": 5825}
    adapter = await _adapter()

    assert (await adapter.update_ap_radio(MAC, "5g", {"channel": 165, "txPower": 11})).success
    radio = ap.sent[0][2]["radioSetting5g"]
    assert (radio["channel"], radio["freq"], radio["txPower"]) == ("21", 5825, 11)
    # Saved with nothing changed: nothing to send, and no restart of the radio.
    assert (await adapter.update_ap_radio(MAC, "5g", {"channel": 165, "txPower": 11})).success
    assert len(ap.sent) == 1


async def test_the_first_of_two_5_ghz_radios_is_written_under_its_own_name(ap) -> None:
    """E571: with a second 5 GHz radio, the first is read as 5g and written as 5g1."""
    ap.ap["radioSetting5g2"] = dict(RADIO_5G)

    result = await (await _adapter()).update_ap_radio(MAC, "5g", {"txPower": 10})

    assert result.success, result.message
    assert "radioSetting5g1" in ap.sent[0][2] and "radioSetting5g" not in ap.sent[0][2]


@pytest.mark.parametrize(
    ("band", "config", "word"),
    [
        ("5g", {"channel": 52}, "The controller lists: 36, 44, 149"),
        ("5g", {"channelWidth": 5}, "MHz wide"),
        ("5g", {"txPowerMode": "high"}, "dBm"),
        ("5g", {"rrm": True}, "can name"),
        ("6g", {"channel": 37}, "no 6g radio"),
    ],
)
async def test_a_radio_change_that_cannot_be_made_is_refused(ap, band, config, word) -> None:
    """E571: refused with its reason, before anything is sent."""
    result = await (await _adapter()).update_ap_radio(MAC, band, config)

    assert not result.success and result.error_code == "CONFLICT"
    assert word in result.message and "Nothing was sent" in result.message
    assert ap.sent == []


async def test_a_radio_shows_the_channel_it_is_on(ap) -> None:
    """E571: the page showed the controller's list number (3) for channel 44 and sent it
    back as the channel with the next change."""
    adapter = await _adapter()

    for shown in (await adapter.get_ap_radios(MAC), (await adapter.get_ap_detail(MAC))["radios"]):
        radios = {r["band"]: r["channel"] for r in shown}
        assert radios == {"2g": "0", "5g": 44}


async def test_clients_nobody_counted_are_unknown(ap) -> None:
    """E643: an access point whose counts the controller left out had 0 clients, on each
    radio too, and that hid the count of the last sync."""
    detail = await (await _adapter()).get_ap_detail(MAC)
    assert [detail["clients"], *(r["clients"] for r in detail["radios"])] == [None] * 3

    ap.ap |= {"clientNum": 3, "clientNum2g": 0, "clientNum5g": 3}
    detail = await (await _adapter()).get_ap_detail(MAC)
    assert detail["clients"] == 3
    assert {r["band"]: r["clients"] for r in detail["radios"]} == {"2g": 0, "5g": 3}


async def test_an_ssid_is_switched_off_on_one_access_point(ap) -> None:
    """E571: ``{"ssidId", "enabled"}`` are no fields of the controller's: it takes the
    access point's whole list, each SSID by its number."""
    result = await (await _adapter()).update_ap_ssid_override(
        MAC, [{"ssidId": "ssid-b", "enabled": False}]
    )

    assert result.success, result.message
    [(method, path, body)] = ap.sent
    assert (method, path) == ("PUT", f"{AP}/config/wlans")
    assert body["wlanId"] == "wg-fake-1"
    assert {row["index"]: row["ssidEnable"] for row in body["ssidOverrides"]} == {4: True, 7: False}

    unknown = await (await _adapter()).update_ap_ssid_override(
        MAC, [{"ssidId": "ssid-x", "enabled": False}]
    )
    assert not unknown.success and "does not have" in unknown.message and len(ap.sent) == 1


async def test_one_of_two_ssids_of_the_same_name_is_switched_off(ap) -> None:
    """E571: a WLAN group can have two, say of two security modes. The rows were matched
    by name, and the other one went off with it."""
    ap.ssids = [*SSIDS, {"id": "ssid-c", "idInt": 9, "name": "office"}]
    ap.ap["ssidOverrides"].append(_override(9, "office"))

    result = await (await _adapter()).update_ap_ssid_override(
        MAC, [{"ssidId": "ssid-c", "enabled": False}]
    )

    assert result.success, result.message
    rows = ap.sent[0][2]["ssidOverrides"]
    assert {r["index"]: r["ssidEnable"] for r in rows} == {4: True, 7: True, 9: False}


async def test_the_lan_port_of_an_access_point(ap) -> None:
    """E571: the ports are a list, and PoE out is ``poeOutEnable`` there."""
    result = await (await _adapter()).configure_ap_lan_port(
        MAC, {"localVlanEnable": True, "localVlanId": 30, "poeEnable": True}
    )

    assert result.success, result.message
    [port] = ap.sent[0][2]["lanPortSettings"]
    assert port["lanPort"] == "ETH1" and port["localVlanId"] == 30
    assert port["localVlanEnable"] is True and port["poeOutEnable"] is True
    shown = await (await _adapter()).get_ap_detail(MAC)
    assert shown["lan_port_vlan_enabled"] is True and shown["lan_port_vlan_id"] == 30
    assert shown["lan_port_poe_enabled"] is True

    ap.ap["lanPortSettings"] = [port, {**port, "lanPort": "ETH2"}]
    two = await (await _adapter()).configure_ap_lan_port(MAC, {"poeEnable": False})
    assert not two.success and "this has 2" in two.message and len(ap.sent) == 1


@pytest.mark.parametrize(
    "call",
    [
        lambda a: a.update_ap_radio(MAC, "5g", {"txPower": 11}),
        lambda a: a.update_ap_ssid_override(MAC, [{"ssidId": "ssid-a", "enabled": False}]),
        lambda a: a.configure_ap_lan_port(MAC, {"poeEnable": True}),
    ],
)
async def test_a_change_the_controller_does_not_keep_is_a_failure(ap, call) -> None:
    """E571: "Success" is no proof: the access point is read again."""
    ap.keeps = False

    result = await call(await _adapter())

    assert len(ap.sent) == 1
    assert not result.success and "did not keep it" in result.error


async def test_commands_go_where_the_controller_has_them(ap) -> None:
    """E571: restart, locate, adopt and upgrade went to addresses that no version has."""
    adapter = await _adapter()

    assert (await adapter.reboot_device(MAC)).success
    assert (await adapter.locate_device(MAC)).success
    assert (await adapter.adopt_device(MAC)).success
    assert (await adapter.upgrade_firmware(MAC)).success

    assert ap.sent == [
        ("POST", f"{CMD}/{MAC}/reboot", None),
        ("POST", f"{CMD}/{MAC}/locate", {"locateEnable": True}),
        ("POST", f"{CMD}/adopt", {"mac": MAC}),
        ("POST", f"{CMD}/{MAC}/onlineUpgrade", None),
    ]


@pytest.mark.parametrize(("ipv6", "command"), [(False, "internetState"), (True, "ipv6State")])
async def test_a_wan_port_is_connected_by_its_own_words(ap, ipv6, command) -> None:
    """E571: ``port`` and ``enable`` are no fields of this command."""
    adapter = await _adapter()

    assert (await adapter.set_gateway_wan_connect(MAC, 4, False, ipv6=ipv6)).success
    assert (await adapter.set_gateway_wan_connect(MAC, 4, True, ipv6=ipv6)).success

    path = f"/sites/{SITE}/cmd/gateways/{MAC}/{command}"
    assert ap.sent == [
        ("POST", path, {"portId": 4, "operation": 0}),
        ("POST", path, {"portId": 4, "operation": 1}),
    ]


@pytest.mark.parametrize(
    "call",
    [
        lambda a: a.create_switch_lag(MAC, {"name": "uplink", "member_ports": [1, 2]}),
        lambda a: a.update_switch_lag(MAC, 1, {"name": "uplink"}),
        lambda a: a.update_switch_mirror_config(MAC, {"source": [1], "destination": 2}),
        lambda a: a.set_ap_mesh(MAC, True),
    ],
)
async def test_what_cannot_be_written_is_refused_with_the_reason(ap, call) -> None:
    """E571: a LAG and a mirror are modes of their ports, and mesh is a site's setting."""
    result = await call(await _adapter())

    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert "Nothing was sent" in result.error and "on the controller" in result.error
    assert ap.sent == []


async def test_what_was_right_stays(ap) -> None:
    """Checked with E571 and right as they were: the LED, the place on the map, the name."""
    adapter = await _adapter()

    assert (await adapter.set_device_led(MAC, 2)).success
    assert (await adapter.set_ap_location(MAC, 50.5, 4.25)).success
    await adapter._client.update_ap(SITE, MAC, {"name": "ap-desk"})

    assert ap.sent == [
        ("PATCH", AP, {"ledSetting": 2}),
        ("PATCH", AP, {"location": {"latitude": 50.5, "longitude": 4.25}}),
        ("PATCH", AP, {"name": "ap-desk"}),
    ]
