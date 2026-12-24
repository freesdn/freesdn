# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""What the controller sync gets from the UniFi adapter: SSIDs, networks, port profiles,
devices and clients (E382, E383, E384, E387, E395).

The controller is a ``UniFiClient`` whose requests are answered from a table, so the
paths, and with them the site that is asked, are the real ones. The rows have the fields
of the recorded lab controller (tests/adapters/test_unifi_write_cassette.py).
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from app.adapters.unifi.adapter import UniFiAdapter
from app.adapters.unifi.exceptions import UniFiAPIError

LAN = "65a000000000000000000001"
GUEST = "65a000000000000000000002"
WAN = "65a000000000000000000003"
VPN = "65a000000000000000000004"
TAGGED_WAN = "65a000000000000000000005"

NETWORKS = [
    {"_id": LAN, "name": "Default", "purpose": "corporate", "ip_subnet": "192.0.2.1/24"},
    {
        "_id": GUEST,
        "name": "Guests",
        "purpose": "guest",
        "vlan": 30,
        "vlan_enabled": True,
        "ip_subnet": "198.51.100.1/24",
        "dhcpd_enabled": True,
        "dhcpd_start": "198.51.100.10",
        "dhcpd_stop": "198.51.100.200",
        "domain_name": "guests.example.test",
    },
    {"_id": WAN, "name": "Internet 1", "purpose": "wan"},
    {"_id": VPN, "name": "Site to site", "purpose": "site-vpn"},
    {"_id": TAGGED_WAN, "name": "Internet 2", "purpose": "wan2", "vlan": 7},
]


class _Controller:
    """Answers the client's requests by path and keeps them."""

    def __init__(self, adapter: UniFiAdapter, rows: dict[str, Any]) -> None:
        self.rows = {"/api/self/sites": [{"name": "default"}, {"name": "branch"}], **rows}
        self.asked: list[tuple[str, str]] = []
        self.site: list[str] = []
        self.client = adapter._api

    async def request(self, method: str, path: str, **_kwargs: Any) -> dict[str, Any]:
        path = path.split("?")[0]
        self.asked.append((method, path))
        self.site.append(self.client.site)
        answer = self.rows.get(path, [])
        if isinstance(answer, Exception):
            raise answer
        return {"meta": {"rc": "ok"}, "data": answer}


def _adapter(
    rows: dict[str, Any] | None = None, site: str = "default"
) -> tuple[UniFiAdapter, _Controller]:
    adapter = UniFiAdapter(host="192.0.2.1", username="u", password="p", site=site)
    controller = _Controller(adapter, rows or {})
    adapter._api._request = controller.request  # type: ignore[method-assign]
    return adapter, controller


@pytest.fixture(autouse=True)
def _writes_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.adapters.unifi.adapter.in_apply_window", lambda: True)


# ── E382 ─────────────────────────────────────────────────────────────────────


def _wlan(**fields: Any) -> dict[str, Any]:
    return {
        "_id": "65b000000000000000000001",
        "name": "office",
        "security": "wpapsk",
        "wpa_mode": "wpa2",
        "wpa_enc": "ccmp",
        "enabled": True,
        "networkconf_id": LAN,
        "x_passphrase": "not-for-the-database",
        **fields,
    }


async def test_ssids_are_given_with_freesdns_names() -> None:
    """E382: the adapter had no ``get_ssids``, the base's empty list was synced, and the
    WiFi page never showed an SSID of a UniFi controller."""
    adapter, _ = _adapter(
        rows={
            "/rest/wlanconf": [
                _wlan(
                    networkconf_id=GUEST,
                    wlan_bands=["2g", "5g"],
                    hide_ssid=True,
                    is_guest=True,
                    l2_isolation=True,
                )
            ],
            "/rest/networkconf": NETWORKS,
        }
    )

    result = await adapter.get_ssids()

    assert result.success
    [ssid] = result.data
    assert "not-for-the-database" not in str(ssid)
    assert ssid == {
        "id": "65b000000000000000000001",
        "name": "office",
        "enabled": True,
        "security": "wpa2_personal",
        "band": "both",
        "vlan_id": 30,
        "hidden": True,
        "guest_network": True,
        "mac_filter_enabled": False,
        "client_isolation": True,
        "fast_roaming": False,
    }


@pytest.mark.parametrize(
    ("fields", "security", "band", "vlan"),
    [
        ({"security": "open"}, "open", "both", None),
        ({"security": "wpaeap", "wlan_band": "5g"}, "wpa2_enterprise", "5ghz", None),
        ({"wpa3_support": True, "wlan_bands": ["6g"]}, "wpa3_personal", "6ghz", None),
        (
            {"wpa3_support": True, "wpa3_transition": True, "wlan_bands": ["2g", "5g", "6g"]},
            "wpa2_wpa3_personal",
            "all",
            None,
        ),
        ({"wpa_mode": "auto", "wlan_band": "2g"}, "wpa_wpa2_personal", "2.4ghz", None),
        ({"vlan_enabled": True, "vlan": "44"}, "wpa2_personal", "both", 44),
    ],
)
async def test_an_ssids_security_band_and_vlan(
    fields: dict[str, Any], security: str, band: str, vlan: int | None
) -> None:
    """E382: each value is one the WiFi page knows."""
    adapter, _ = _adapter(rows={"/rest/wlanconf": [_wlan(**fields)], "/rest/networkconf": NETWORKS})

    [ssid] = (await adapter.get_ssids()).data

    assert (ssid["security"], ssid["band"], ssid["vlan_id"]) == (security, band, vlan)


@pytest.mark.parametrize("failing", ["/rest/wlanconf", "/rest/networkconf"])
async def test_ssids_that_could_not_be_read_are_a_failure(failing: str) -> None:
    """E382: never an empty list, nor SSIDs that all lost their VLAN."""
    adapter, _ = _adapter(
        rows={
            "/rest/wlanconf": [_wlan()],
            "/rest/networkconf": NETWORKS,
            failing: UniFiAPIError("no answer"),
        }
    )

    result = await adapter.get_ssids()

    assert not result.success and "no answer" in str(result.error)


async def test_the_wifi_page_deletes_an_ssid_by_its_id() -> None:
    """E382: the page calls ``delete_ssid(id, wlan_id=group)``; UniFi's took
    ``(site, id)``, so the delete of an imported SSID could only fail."""
    adapter, controller = _adapter()

    result = await adapter.delete_ssid("65b000000000000000000001", wlan_id=None)

    assert result.success
    assert controller.asked[-1] == ("DELETE", "/rest/wlanconf/65b000000000000000000001")


# ── E383 ─────────────────────────────────────────────────────────────────────


async def test_the_networks_are_the_lans_with_their_dhcp_end() -> None:
    """E383: the DHCP end and the domain came under names the sync does not read, and WAN
    and VPN objects were imported as "VLAN 0"."""
    adapter, _ = _adapter(rows={"/rest/networkconf": NETWORKS})

    rows = (await adapter.get_vlans()).data

    assert [r["name"] for r in rows] == ["Default", "Guests"]
    assert (rows[1]["dhcp_start"], rows[1]["dhcp_end"]) == ("198.51.100.10", "198.51.100.200")
    assert rows[1]["domain"] == "guests.example.test"


@pytest.mark.parametrize("ref", [WAN, VPN, TAGGED_WAN])
async def test_a_wan_or_vpn_network_is_never_deleted_as_a_vlan(ref: str) -> None:
    """E383: a record an earlier version imported still names it by its id."""
    adapter, controller = _adapter(rows={"/rest/networkconf": NETWORKS})

    result = await adapter.delete_vlan(ref)

    assert not result.success and "WAN or VPN" in str(result.error)
    assert not [path for method, path in controller.asked if method == "DELETE"]


async def test_a_vlans_tag_does_not_find_a_tagged_uplink() -> None:
    """E383: a delete by tag, as the distribution does it, took the WAN with that tag."""
    adapter, controller = _adapter(rows={"/rest/networkconf": NETWORKS})

    assert (await adapter.delete_vlan(7)).success  # no such VLAN: nothing to delete
    assert (await adapter.delete_vlan(30)).success

    deleted = [path for method, path in controller.asked if method == "DELETE"]
    assert deleted == [f"/rest/networkconf/{GUEST}"]


# ── E384 ─────────────────────────────────────────────────────────────────────


async def test_an_answer_without_port_profiles_is_a_failure() -> None:
    """E1182: it read as "none", and the sync removes what is not in the list. A site
    without a profile answers an empty list."""
    adapter, controller = _adapter(rows={"/rest/portconf": None})
    assert (await adapter.get_port_profiles()).success is False

    controller.rows["/rest/portconf"] = []
    result = await adapter.get_port_profiles()
    assert (result.success, result.data) == (True, [])


async def test_port_profiles_have_the_names_the_sync_reads() -> None:
    """E384: the rows carry ``_id`` and network ids; the sync reads ``id`` and VLANs, and
    imported none of them."""
    adapter, _ = _adapter(
        rows={
            "/rest/networkconf": NETWORKS,
            "/rest/portconf": [
                {
                    "_id": "65c000000000000000000001",
                    "name": "phones",
                    "native_networkconf_id": GUEST,
                    "voice_networkconf_id": GUEST,
                    "tagged_networkconf_ids": [GUEST, LAN],
                    "poe_mode": "off",
                    "stp_port_mode": True,
                },
                {"_id": "65c000000000000000000002", "name": "all", "forward": "all"},
            ],
        }
    )

    phones, everything = (await adapter.get_port_profiles()).data

    assert phones["id"] == phones["_id"] == "65c000000000000000000001"
    assert (phones["native_vlan"], phones["voice_vlan"], phones["tagged_vlans"]) == (30, 30, [30])
    assert (phones["poe_enabled"], phones["stp_enabled"]) == (False, True)
    assert everything["forward"] == "all"  # the switch page shows the controller's rows
    assert (everything["native_vlan"], everything["tagged_vlans"]) == (None, None)
    assert (everything["poe_enabled"], everything["stp_enabled"]) == (None, None)


# ── E387 ─────────────────────────────────────────────────────────────────────


async def test_each_controller_is_asked_for_its_own_site() -> None:
    """E387: "Discover all" reads one controller after the other in one task; the second
    was asked for the first one's site."""
    first, _ = _adapter(site="branch")
    second, controller = _adapter(
        site="default",
        rows={
            "/stat/device": [{"mac": "02:00:00:00:00:01", "type": "usw", "state": 1}],
            "/stat/device/02:00:00:00:00:01": [{"mac": "02:00:00:00:00:01", "state": 1}],
        },
    )

    for read in (
        lambda a: a.discover_devices(),
        lambda a: a.get_device_status("02:00:00:00:00:01"),
        lambda a: a.get_device_info("02:00:00:00:00:01"),
        lambda a: a.get_controller_info(),
    ):
        await first.get_port_profiles()  # as the sync of the first controller does
        controller.site.clear()
        assert await read(second)
        assert controller.site == ["default"]


@pytest.mark.parametrize(
    ("row", "may_wait"),
    [
        ({"adopted": False, "state": 2}, True),
        ({"adopted": False, "state": 0}, True),
        ({"adopted": False}, True),
        ({"adopted": False, "state": 7}, None),
        ({"adopted": False, "state": 5}, None),
        ({"adopted": False, "state": 4}, None),
        ({"adopted": True, "state": 0}, None),
        ({"adopted": True, "state": 1}, None),
    ],
)
async def test_the_status_says_that_a_device_may_wait_for_its_adoption(
    row: dict[str, Any], may_wait: bool | None
) -> None:
    """E833: it never did, so a job could not tell. Not of one that its state says is being
    worked on: those numbers are from memory, no recording has such a device (E798)."""
    mac = "02:00:00:00:00:01"
    adapter, _ = _adapter(rows={f"/stat/device/{mac}": [{"mac": mac, **row}]})

    assert (await adapter.get_device_status(mac)).get("may_wait_for_adoption") is may_wait


async def test_a_discovery_that_cannot_read_the_devices_fails() -> None:
    """E387: it answered an empty list, recorded as a good sync with no devices."""
    adapter, _ = _adapter(rows={"/stat/device": UniFiAPIError("no answer")})

    with pytest.raises(UniFiAPIError):
        await adapter.discover_devices()


# ── E395 ─────────────────────────────────────────────────────────────────────


async def test_the_sync_reads_all_clients_and_a_cut_list_is_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """E395: the list stopped at 1000 clients without a word; the rest were not imported."""
    adapter = UniFiAdapter(host="192.0.2.1", username="u", password="p")
    paths: list[str] = []

    async def _request(_method: str, path: str, **_kwargs: Any) -> dict[str, Any]:
        paths.append(path)
        if path == "/api/self/sites":
            return {"data": [{"name": "default"}]}
        limit = int(path.split("_limit=")[1])
        return {"data": [{"mac": f"client-{n}"} for n in range(min(limit, 6000))]}

    adapter._api._request = _request  # type: ignore[method-assign]

    with caplog.at_level(logging.WARNING, logger="app.adapters.unifi.client"):
        result = await adapter.get_clients()

    assert len(result.data) == 5000 and paths[-1] == "/stat/sta?_limit=5000"
    assert "5000 clients or more" in caplog.text
