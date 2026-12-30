# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense DHCP scopes on 26.x (lab 26.7, 2026-12-07).

The scope read asked ISC alone (``GET dhcpv4/settings/get``), which no OPNsense has
(ISC DHCP's MVC API is lease search and service control): the read failed, and the drift
checks built on it (a VLAN's scope missing on the brain, DHCP still on where a rule
suppresses it) saw no scope at all. It now also reads Dnsmasq's ranges (the lab box
has one, on ``lan``) and Kea's subnets, and names each scope's interface every way a
check may call it: ``opt1``, its device ``vlan01`` and the engine's ``vlan20``.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import OPNsenseAPIError, OPNsenseClient
from app.adapters.opnsense.dhcp_scope_reads import scopes
from app.adapters.opnsense.vlan_l3 import marked_name, scope_marker

# The interfaces export, cut to the fields read (TEST-NET and private addresses).
_EXPORT = [
    {"identifier": "lan", "device": "vtnet0", "vlan_tag": None, "addr4": "192.0.2.1/24"},
    {"identifier": "wan", "device": "vtnet1", "vlan_tag": None, "addr4": "198.51.100.2/24"},
    {"identifier": "opt1", "device": "vlan01", "vlan_tag": "20", "addr4": "10.0.20.1/24"},
    {"identifier": "opt2", "device": "vlan02", "vlan_tag": 30, "addr4": "10.0.30.1/24"},
    {"identifier": "", "device": "enc0", "vlan_tag": None},
]

# A Dnsmasq range as the lab box answered it (its fields; TEST-NET addresses).
_LAN_RANGE = {
    "uuid": "a1b2c3d4-0000-4000-8000-000000000001",
    "interface": "lan",
    "%interface": "LAN",
    "start_addr": "192.0.2.100",
    "end_addr": "192.0.2.199",
    "subnet_mask": "",
    "constructor": "",
    "prefix_len": "",
    "mode": "",
    "lease_time": "",
    "domain_type": "range",
    "domain": "",
    "set_tag": "",
    "nosync": "0",
    "ra_mode": "",
    "description": "",
}
_OURS = {
    **_LAN_RANGE,
    "uuid": "a1b2c3d4-0000-4000-8000-000000000020",
    "interface": "opt1",
    "start_addr": "10.0.20.100",
    "end_addr": "10.0.20.199",
    "lease_time": "86400",
    "description": scope_marker("vlan20"),
}
_V6 = {**_LAN_RANGE, "uuid": "v6", "start_addr": "2001:db8::100", "end_addr": "2001:db8::1ff"}


def _dnsmasq(enable: str = "1", listen: tuple[str, ...] = ()) -> dict[str, Any]:
    names = ("lan", "opt1", "opt2")
    return {
        "enable": enable,
        "interface": {n: {"value": n.upper(), "selected": int(n in listen)} for n in names},
    }


def _sources(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "dnsmasq": _dnsmasq(),
        "ranges": [_LAN_RANGE],
        "kea": {"enabled": "0", "interfaces": {}},
        "subnets": [],
        "interfaces": _EXPORT,
    }
    base.update(over)
    return base


# ── the rows ────────────────────────────────────────────────────────────────


def test_the_lab_box_range_is_a_scope_on_lan() -> None:
    [scope] = scopes(_sources())
    assert scope["interface"] == "lan"
    assert scope["enabled"] is True
    assert (scope["range_start"], scope["range_end"]) == ("192.0.2.100", "192.0.2.199")
    assert scope["backend"] == "dnsmasq"
    assert scope["uuid"] == _LAN_RANGE["uuid"]
    assert scope["managed"] is False
    assert scope["names"] == ["lan", "vtnet0"]


def test_a_vlan_scope_answers_to_the_engine_name() -> None:
    [_lan, ours] = scopes(_sources(ranges=[_LAN_RANGE, _OURS]))
    assert ours["interface"] == "opt1"
    assert ours["names"] == ["opt1", "vlan01", "vlan20"]
    assert ours["managed"] is True
    assert ours["default_lease_time"] == ours["max_lease_time"] == "86400"


def test_a_range_without_an_interface_belongs_to_the_network_holding_it() -> None:
    loose = {**_OURS, "interface": "", "description": "", "start_addr": "10.0.30.50"}
    [scope] = scopes(_sources(ranges=[loose]))
    assert scope["interface"] == "opt2"
    assert scope["names"] == ["opt2", "vlan02", "vlan30"]


def test_a_range_outside_every_network_is_not_served() -> None:
    stray = {**_LAN_RANGE, "interface": "", "start_addr": "203.0.113.10"}
    [scope] = scopes(_sources(ranges=[stray]))
    assert (scope["interface"], scope["enabled"], scope["names"]) == ("", False, [])


def test_a_range_in_static_mode_hands_out_no_address() -> None:
    """E1664: OPNsense takes only a start address for it, and Dnsmasq serves the static hosts
    alone. It read as a range that could not be read, at every drift check."""
    from app.adapters.opnsense.dhcp_scope_reads import handed_out

    static = {**_OURS, "mode": "static", "start_addr": "10.0.20.0", "end_addr": ""}
    [scope] = scopes(_sources(ranges=[static]))
    assert (scope["enabled"], scope["answers"]) == (False, True)
    assert (scope["range_start"], scope["range_end"]) == ("", "")
    assert handed_out(static) == []
    [off] = scopes(_sources(ranges=[static], dnsmasq=_dnsmasq(enable="0")))
    assert (off["enabled"], off["answers"]) == (False, False)


def test_an_ipv6_range_is_not_a_dhcpv4_scope() -> None:
    assert [s["range_start"] for s in scopes(_sources(ranges=[_V6, _LAN_RANGE]))] == ["192.0.2.100"]


def test_dnsmasq_switched_off_serves_nothing() -> None:
    [scope] = scopes(_sources(dnsmasq=_dnsmasq(enable="0")))
    assert scope["enabled"] is False


def test_dnsmasq_serves_only_where_it_listens() -> None:
    # None selected means every interface; once one is selected, only that one.
    every = scopes(_sources(ranges=[_LAN_RANGE, _OURS]))
    assert [s["enabled"] for s in every] == [True, True]
    lan_only = scopes(_sources(dnsmasq=_dnsmasq(listen=("lan",)), ranges=[_LAN_RANGE, _OURS]))
    assert [s["enabled"] for s in lan_only] == [True, False]


def test_a_kea_subnet_belongs_to_the_interface_whose_network_it_is() -> None:
    subnet = {
        "uuid": "k30",
        "subnet": "10.0.30.0/24",
        "pools": "10.0.30.100-10.0.30.200",
        "description": scope_marker("vlan30"),
    }
    kea = {"enabled": "1", "interfaces": {"opt2": {"value": "OPT2", "selected": 1}}}
    [scope] = scopes(_sources(dnsmasq=None, ranges=[], kea=kea, subnets=[subnet]))
    assert scope["interface"] == "opt2"
    assert scope["enabled"] is True
    assert (scope["range_start"], scope["range_end"]) == ("10.0.30.100", "10.0.30.200")
    assert (scope["backend"], scope["uuid"], scope["managed"]) == ("kea", "k30", True)
    assert scope["names"] == ["opt2", "vlan02", "vlan30"]
    assert "more_ranges" not in scope
    # A second pool is one more range that it hands out (review of 12-29, S4).
    two = {**subnet, "pools": "10.0.30.100-10.0.30.200\n10.0.30.240/28"}
    [scope] = scopes(_sources(dnsmasq=None, ranges=[], kea=kea, subnets=[two]))
    assert (scope["range_start"], scope["range_end"]) == ("10.0.30.100", "10.0.30.200")
    assert scope["more_ranges"] == [("10.0.30.240", "10.0.30.255")]
    # One that cannot be read is not left out: what it hands out is not known.
    odd = {**subnet, "pools": "10.0.30.100-10.0.30.200\nsomething"}
    [scope] = scopes(_sources(dnsmasq=None, ranges=[], kea=kea, subnets=[odd]))
    assert scope["more_ranges"] == [("", "")]


def test_kea_serves_nothing_off_or_where_it_does_not_listen() -> None:
    subnet = {"uuid": "k30", "subnet": "10.0.30.0/24", "pools": "10.0.30.0/26"}
    listening = {"opt2": {"selected": 1}}
    off = scopes(_sources(kea={"enabled": "0", "interfaces": listening}, subnets=[subnet]))
    assert [s["enabled"] for s in off if s["backend"] == "kea"] == [False]
    deaf = scopes(_sources(kea={"enabled": "1", "interfaces": {}}, subnets=[subnet]))
    [kea] = [s for s in deaf if s["backend"] == "kea"]
    assert kea["enabled"] is False
    assert (kea["range_start"], kea["range_end"]) == ("10.0.30.0", "10.0.30.63")


def test_a_kea_subnet_without_a_pool_serves_its_reservations_only() -> None:
    """Review of 12-29: it hands out no range, which was called a range that could not be
    read. A row that names no pools at all is not known."""
    kea = {"enabled": "1", "interfaces": {"opt1": {"value": "opt1", "selected": 1}}}
    subnet = {"uuid": "k1", "subnet": "10.0.20.0/24", "description": ""}

    def row(**extra: Any) -> dict[str, Any]:
        subnets = [{**subnet, **extra}]
        [one] = scopes(_sources(dnsmasq=None, ranges=[], kea=kea, subnets=subnets))
        return one

    none = row(pools="")
    assert (none["enabled"], none["answers"], none["range_start"]) == (False, True, "")
    assert row()["enabled"] is True and row()["range_start"] == ""
    assert row(pools="10.0.20.100-10.0.20.199")["enabled"] is True


def test_the_marker_names_what_freesdn_made_it_for() -> None:
    assert marked_name(scope_marker("vlan20")) == "vlan20"
    assert marked_name("  " + scope_marker("vlan20") + " ") == "vlan20"
    assert marked_name("vlan20") is None
    assert marked_name(scope_marker("")) is None
    assert marked_name(None) is None


# ── the box is asked ────────────────────────────────────────────────────────


def _response(status: int, body: Any) -> MagicMock:
    response = MagicMock(status_code=status, text="{}", headers={})
    response.json.return_value = body
    return response


def _client(answers: dict[str, tuple[int, Any]]) -> OPNsenseClient:
    client = OPNsenseClient(
        host="192.0.2.1", api_key="k", api_secret="s", port=443, verify_ssl=False
    )

    async def request(method: str, url: str, **_: Any) -> MagicMock:
        path = "/" + url.split("://", 1)[-1].split("/", 1)[-1] if "://" in url else url
        status, body = answers.get(path, (404, {"errorMessage": "Endpoint not found"}))
        return _response(status, body)

    client._client = AsyncMock()
    client._client.is_closed = False
    client._client.request = AsyncMock(side_effect=request)
    return client


def _paths(client: OPNsenseClient) -> list[tuple[str, str]]:
    out = []
    for call in client._client.request.await_args_list:
        method, url = call.args[0], call.args[1]
        path = "/" + url.split("://", 1)[-1].split("/", 1)[-1] if "://" in url else url
        out.append((method, path))
    return out


_STOCK_26 = {
    "/api/dnsmasq/settings/get": (200, {"dnsmasq": _dnsmasq()}),
    "/api/dnsmasq/settings/searchRange": (200, {"rows": [_LAN_RANGE, _OURS], "total": 2}),
    "/api/kea/dhcpv4/get": (200, {"dhcpv4": {"general": {"enabled": "0", "interfaces": {}}}}),
    "/api/kea/dhcpv4/searchSubnet": (200, {"rows": [], "total": 0}),
    "/api/interfaces/overview/export": (200, _EXPORT),
}


def _adapter(client: OPNsenseClient) -> OPNsenseAdapter:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    adapter._api = client
    return adapter


@patch("app.adapters.opnsense.client._is_adapter_read_only", lambda: True)
async def test_a_stock_26_box_lists_its_scopes_in_read_only_mode() -> None:
    client = _client(_STOCK_26)
    result = await _adapter(client).get_dhcp_scopes()
    assert result.success, result.error
    assert result.data["count"] == 2
    assert [(s["interface"], s["backend"]) for s in result.data["scopes"]] == [
        ("lan", "dnsmasq"),
        ("opt1", "dnsmasq"),
    ]
    assert _paths(client) == [
        ("GET", "/api/dnsmasq/settings/get"),
        ("GET", "/api/kea/dhcpv4/get"),
        ("POST", "/api/dnsmasq/settings/searchRange"),
        ("POST", "/api/kea/dhcpv4/searchSubnet"),
        ("GET", "/api/interfaces/overview/export"),
    ]


async def test_a_box_without_any_dhcp_api_says_so() -> None:
    client = _client({})
    result = await _adapter(client).get_dhcp_scopes()
    assert not result.success
    assert result.error_code == "NOT_SUPPORTED"
    assert ("GET", "/api/interfaces/overview/export") not in _paths(client)


async def test_a_failing_box_is_a_failed_read_not_an_empty_one() -> None:
    client = _client({**_STOCK_26, "/api/dnsmasq/settings/get": (500, {})})
    client.max_retries = 1
    result = await _adapter(client).get_dhcp_scopes()
    assert not result.success


async def test_a_server_whose_api_fails_otherwise_is_not_skipped() -> None:
    # Only a 404 means "no such server"; a refusal of the search is a failed read.
    class _Api:
        async def dhcp_scope_sources(self) -> dict[str, Any]:
            raise OPNsenseAPIError("forbidden", status_code=403)

    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    adapter._api = _Api()  # type: ignore[assignment]
    result = await adapter.get_dhcp_scopes()
    assert not result.success
