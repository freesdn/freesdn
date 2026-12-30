# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The OpenWrt adapter's ubus calls, against the objects OpenWrt 25.12 really has.

Checked on a lab OpenWrt 25.12 box: there is no ``rc exec`` (``rc`` offers
``list`` and ``init {name, action}``), no ``luci2.*`` object, no ``system halt``,
and ``luci-rpc`` has no ``getARPTable``. Service control, disk usage, the process
list, the ARP/NDP tables, conntrack and the diagnostics therefore called methods
that do not exist: a restart after every UCI write never happened, and the reads
came back empty. The replies below have the shapes that box returned (values are
synthetic); every call is one LuCI itself makes and its ACLs grant.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.adapters.exceptions import AdapterAuthenticationError
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.openwrt.client import OpenWRTAPIError, parse_ip_neigh
from app.modules.firewall.gateway_tables import arp_rows, ndp_rows

NEIGH_V4 = (
    "192.0.2.1 dev eth1 lladdr 02:00:00:00:00:01 ref 1 used 0/0/0 probes 1 REACHABLE\n"
    "192.0.2.7 dev br-lan lladdr 02:00:00:00:00:07 PERMANENT\n"
    "192.0.2.9 dev br-lan  FAILED\n"
)
NEIGH_V6 = "fe80::1 dev eth1 lladdr 02:00:00:00:00:01 router STALE\n"


class FakeUbus:
    """Answers ``_raw_call`` like the 25.12 box; records every call."""

    def __init__(self, **overrides: Any) -> None:
        self.calls: list[tuple[str, str, dict[str, Any] | None]] = []
        self.overrides = overrides

    async def __call__(self, path: str, method: str, params: dict[str, Any] | None = None):
        self.calls.append((path, method, params))
        key = f"{path}.{method}"
        if key in self.overrides:
            reply = self.overrides[key]
            if isinstance(reply, Exception):
                raise reply
            return reply
        if key == "luci.getMountPoints":
            return {
                "result": [
                    {"device": "/dev/root", "mount": "/", "size": 104857600, "avail": 0, "free": 0},
                    {
                        "device": "overlayfs:/overlay",
                        "mount": "/overlay",
                        "size": 1073741824,
                        "avail": 805306368,
                        "free": 858993459,
                    },
                ]
            }
        if key == "log.read":
            return {
                "log": [
                    {
                        "msg": "dnsmasq started",
                        "id": 1,
                        "priority": 30,
                        "source": 1,
                        "time": 1764835200123,
                    },
                ]
            }
        if key == "file.exec":
            command = params["command"]
            args = params.get("params", [])
            if command == "/sbin/ip":
                return {"code": 0, "stdout": NEIGH_V4 if args[0] == "-4" else NEIGH_V6}
            if command == "/bin/ping":
                return {"code": 1, "stdout": "PING 192.0.2.9: 56 data bytes\n"}
            return {"code": 0, "stdout": f"{command} output\n"}
        if key == "file.read":
            return {"data": "17\n" if params["path"].endswith("_count") else "15360\n"}
        if key == "network.interface.dump":
            return {"interface": [{"interface": "lan", "up": True}, {"interface": "wan"}]}
        return {}


def _adapter(fake: FakeUbus) -> OpenWRTAdapter:
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    adapter._api._ensure_session = AsyncMock()  # type: ignore[method-assign]
    adapter._api._raw_call = fake  # type: ignore[method-assign]
    return adapter


@pytest.fixture(autouse=True)
def _read_only(monkeypatch):
    # Reads must work with the shipped default (read-only on).
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: True)


async def test_services_are_controlled_through_rc_init(monkeypatch) -> None:
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    fake = FakeUbus()
    adapter = _adapter(fake)
    assert (await adapter.restart_service("dnsmasq")).success
    assert (await adapter.start_service("firewall")).success
    assert (await adapter.stop_service("sqm")).success
    assert fake.calls == [
        ("rc", "init", {"name": "dnsmasq", "action": "restart"}),
        ("rc", "init", {"name": "firewall", "action": "start"}),
        ("rc", "init", {"name": "sqm", "action": "stop"}),
    ]


async def test_rc_init_is_a_write_the_read_only_gate_refuses() -> None:
    fake = FakeUbus()
    adapter = _adapter(fake)
    result = await adapter.restart_service("dnsmasq")
    assert not result.success and result.error_code == "SERVICE_RESTART_REFUSED"
    assert "ADAPTER_READ_ONLY" in str(result.error)
    assert fake.calls == []


async def test_an_empty_list_deletes_the_option_instead_of_setting_it(monkeypatch) -> None:
    """rpcd refuses ``uci set`` with an empty list (INVALID_ARGUMENT on the lab 25.12
    box): deleting the last DNS domain override failed and left it on the router. An
    empty list now deletes the option; the other values are still set."""
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    fake = FakeUbus()
    adapter = _adapter(fake)
    await adapter._api.uci_set("dhcp", "cfg01411c", {"server": [], "domain": "lan"})
    assert fake.calls == [
        ("uci", "set", {"config": "dhcp", "section": "cfg01411c", "values": {"domain": "lan"}}),
        ("uci", "delete", {"config": "dhcp", "section": "cfg01411c", "option": "server"}),
    ]


async def test_the_last_domain_override_is_deleted_with_its_option(monkeypatch) -> None:
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    entry = "/fsdn.example.com/192.0.2.50"
    dhcp = {"values": {"cfg01411c": {".type": "dnsmasq", ".anonymous": True, "server": [entry]}}}
    fake = FakeUbus(**{"uci.get": dhcp})
    adapter = _adapter(fake)
    listed = await adapter.get_dns_domain_overrides()
    [row] = listed.data["domain_overrides"]

    commit = adapter._api.uci_commit

    async def _committed(config: str) -> Any:
        fake.overrides["uci.get"] = {
            "values": {"cfg01411c": {".type": "dnsmasq", ".anonymous": True}}
        }
        return await commit(config)

    monkeypatch.setattr(adapter._api, "uci_commit", _committed)
    deleted = await adapter.delete_dns_domain_override(row["id"])
    assert deleted.success, deleted.error
    writes = [c for c in fake.calls if c[0] == "uci" and c[1] in ("set", "delete")]
    assert writes == [
        ("uci", "delete", {"config": "dhcp", "section": "cfg01411c", "option": "server"})
    ]


async def test_an_option_already_absent_is_not_an_error(monkeypatch) -> None:
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    fake = FakeUbus(**{"uci.delete": OpenWRTAPIError("NOT_FOUND", code=4)})
    adapter = _adapter(fake)
    assert await adapter._api.uci_set("dhcp", "cfg01411c", {"server": []}) == {}
    assert [c[1] for c in fake.calls] == ["delete"]  # nothing left to set

    fake = FakeUbus(**{"uci.delete": OpenWRTAPIError("PERMISSION_DENIED", code=6)})
    adapter = _adapter(fake)
    with pytest.raises(OpenWRTAPIError):
        await adapter._api.uci_set("dhcp", "cfg01411c", {"server": []})


async def test_a_route_change_reloads_the_network_instead_of_restarting_it(monkeypatch) -> None:
    """``network restart`` took every interface down and up (lab 25.12: lan, wan and
    wan6 at uptime 0 after one static route); ``network reload`` applies the change."""
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    fake = FakeUbus(
        **{
            "uci.add": {"section": "cfg07c8b4"},
            # the named interface exists (an unknown one is refused before any write)
            "uci.get": {"values": {"wan": {".type": "interface", ".name": "wan"}}},
        }
    )
    adapter = _adapter(fake)
    route = {"network": "198.51.100.0/24", "gateway": "192.0.2.1", "interface": "wan"}
    created = await adapter.create_static_route(route)
    assert created.success, created.error
    assert ("network", "reload", None) in fake.calls
    assert not [c for c in fake.calls if c[:2] == ("network", "restart")]


@pytest.mark.parametrize(
    "ruleset",
    [AdapterAuthenticationError("permission denied: file.exec"), {"code": 0, "stdout": ""}],
    ids=["no-nft-grant", "not-json"],
)
async def test_a_firewall_write_claims_nothing_when_the_ruleset_cannot_be_read(
    monkeypatch, ruleset
) -> None:
    """An account set up from the docs before 27.01 has no ``nft`` grant: the
    write reports what it did before (success), never a refusal it cannot see."""
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    fake = FakeUbus(**{"uci.add": {"section": "cfg09c8b4"}, "file.exec": ruleset})
    adapter = _adapter(fake)
    created = await adapter.create_firewall_rule({"name": "r", "src": "wan", "target": "DROP"})
    assert created.success, created.error
    assert ("rc", "init", {"name": "firewall", "action": "restart"}) in fake.calls


async def test_an_acl_without_reload_falls_back_to_restart(monkeypatch) -> None:
    """An rpcd ACL file from the docs before 27.01 grants ``network restart`` only."""
    from app.adapters.exceptions import AdapterAuthenticationError

    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    fake = FakeUbus(**{"network.reload": AdapterAuthenticationError("permission denied")})
    adapter = _adapter(fake)
    assert await adapter._api.reload_network() == {}
    assert fake.calls == [("network", "reload", None), ("network", "restart", None)]


# network.interface dump and network.device status as the lab 25.12 box answers them
# (addresses synthetic): routes and addresses per interface; MAC, MTU and counters
# only in the device status.
_DUMP = {
    "interface": [
        {
            "interface": "lan",
            "up": True,
            "device": "br-lan",
            "l3_device": "br-lan",
            "ipv4-address": [{"address": "192.0.2.1", "mask": 24}],
            "route": [],
        },
        {
            "interface": "wan",
            "up": True,
            "device": "eth1",
            "l3_device": "eth1",
            "ipv4-address": [{"address": "198.51.100.13", "mask": 24}],
            "route": [
                {"target": "203.0.113.0", "mask": 24, "nexthop": "198.51.100.1", "metric": 7},
                {"target": "0.0.0.0", "mask": 0, "nexthop": "198.51.100.1"},
            ],
        },
        {
            "interface": "wan6",
            "up": True,
            "device": "eth1",
            "l3_device": "eth1",
            "ipv6-address": [{"address": "2001:db8::13", "mask": 64}],
            "route": [{"target": "::", "mask": 0, "nexthop": "fe80::1"}],
        },
        {"interface": "guest", "up": False, "device": "br-guest", "route": []},
    ]
}
_DEVICES = {
    "br-lan": {
        "macaddr": "02:00:00:00:00:0a",
        "mtu": 1500,
        "statistics": {"rx_bytes": 1000, "tx_bytes": 2000, "rx_packets": 10, "tx_packets": 20},
    },
    "eth1": {"macaddr": "02:00:00:00:00:0b", "mtu": 1492, "statistics": {"rx_bytes": 5}},
}


async def test_the_routing_table_reaches_the_gateway_page_with_prefixes() -> None:
    """The page reads ``routing_table`` (it got ``entries`` and stayed empty); a
    destination carries its prefix length; each up interface's subnet is listed."""
    from app.modules.firewall.gateway_tables import table_rows

    adapter = _adapter(FakeUbus(**{"network.interface.dump": _DUMP}))
    result = await adapter.get_routing_table()
    rows = table_rows(result.data, "routing_table")
    assert {(r["destination"], r["gateway"], r["flags"], r["interface"]) for r in rows} == {
        ("192.0.2.0/24", "", "U", "lan"),
        ("198.51.100.0/24", "", "U", "wan"),
        ("203.0.113.0/24", "198.51.100.1", "UG", "wan"),
        ("0.0.0.0/0", "198.51.100.1", "UG", "wan"),
        ("2001:db8::/64", "", "U", "wan6"),
        ("::/0", "fe80::1", "UG", "wan6"),
    }
    assert result.data["count"] == len(rows) == 6
    assert [r["metric"] for r in rows if r["destination"] == "203.0.113.0/24"] == [7]


async def test_interfaces_carry_their_device_mac_mtu_and_counters() -> None:
    fake = FakeUbus(**{"network.interface.dump": _DUMP, "network.device.status": _DEVICES})
    adapter = _adapter(fake)
    rows = {i["name"]: i for i in (await adapter.get_interfaces()).data}
    assert (rows["lan"]["mac_address"], rows["lan"]["mtu"]) == ("02:00:00:00:00:0a", 1500)
    assert (rows["lan"]["rx_bytes"], rows["lan"]["tx_packets"]) == (1000, 20)
    assert (rows["wan"]["mac_address"], rows["wan"]["mtu"]) == ("02:00:00:00:00:0b", 1492)
    assert rows["guest"]["mac_address"] is None  # no such device: nothing made up
    assert ("network.device", "status", None) in fake.calls


async def test_interfaces_still_answer_when_the_acl_has_no_device_status() -> None:
    from app.adapters.exceptions import AdapterAuthenticationError

    denied = AdapterAuthenticationError("permission denied: network.device.status")
    adapter = _adapter(
        FakeUbus(**{"network.interface.dump": _DUMP, "network.device.status": denied})
    )
    result = await adapter.get_interfaces()
    assert result.success and len(result.data) == 4
    assert all(i["mac_address"] is None for i in result.data)


async def test_an_ipv6_wan_finds_its_gateway_and_an_empty_wan_is_offline() -> None:
    dump = {
        "interface": [
            *_DUMP["interface"][1:3],
            {"interface": "wan6", "up": True, "device": "eth2", "route": []},
        ]
    }
    adapter = _adapter(FakeUbus(**{"network.interface.dump": dump}))
    gateways = [
        (g["name"], g["address"], g["status"], g["default_gateway"])
        for g in (await adapter.get_gateway_status()).data["gateways"]
    ]
    assert gateways == [
        ("wan", "198.51.100.1", "online", True),
        ("wan6", "fe80::1", "online", True),
        ("wan6", "", "offline", False),  # up, but no address and no route
    ]


async def test_the_openwrt_tab_lists_the_arp_entries_it_counts() -> None:
    """The adapter answers ``arp_entries``; the OpenWrt tab read ``entries`` and
    showed an empty list under the right count."""
    from app.adapters.base import AdapterResult
    from app.services.adapter_openwrt import GatewayOpenWrtService

    row = {"ip": "192.0.2.7", "mac": "02:00:00:00:00:07", "interface": "br-lan"}
    client = AsyncMock()
    client.get_arp_table.return_value = AdapterResult.ok(data={"arp_entries": [row], "count": 1})
    service = GatewayOpenWrtService(AsyncMock())
    service._resolve_controller_or_gateway = AsyncMock(return_value=object())  # type: ignore[method-assign]
    service._get_adapter = AsyncMock(return_value=client)  # type: ignore[method-assign]
    listed = await service.list_arp_table(uuid4(), uuid4())
    assert listed["count"] == 1 and listed["items"] == [row]


async def test_halt_is_not_supported_and_sends_nothing() -> None:
    fake = FakeUbus()
    result = await _adapter(fake).halt_device()
    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert fake.calls == []


async def test_disk_usage_reports_the_writable_overlay() -> None:
    fake = FakeUbus()
    result = await _adapter(fake).get_disk_usage()
    assert result.success, result.error
    data = result.data
    assert fake.calls == [("luci", "getMountPoints", None)]
    assert data["mount"] == "/overlay"
    assert data["used_percent"] == 20.0
    assert data["total"] == "1.0 GiB"
    assert data["total_bytes"] == 1073741824
    assert data["count"] == 2
    root = next(fs for fs in data["filesystems"] if fs["mount"] == "/")
    assert root["used_percent"] == 100.0  # squashfs root: read-only, always full


async def test_system_log_reads_logd_without_streaming() -> None:
    fake = FakeUbus()
    result = await _adapter(fake).get_system_log(limit=5)
    assert fake.calls == [("log", "read", {"lines": 5, "stream": False})]
    assert result.data["logs"] == [
        {
            "timestamp": "2025-12-04T08:00:00+00:00",
            "priority": "info",
            "facility": "daemon",
            "message": "dnsmasq started",
        }
    ]


async def test_system_log_falls_back_to_the_syslog_wrapper() -> None:
    fake = FakeUbus(**{"log.read": OpenWRTAPIError("Access denied", code=6)})
    result = await _adapter(fake).get_system_log(limit=5)
    assert fake.calls[-1] == ("file", "exec", {"command": "/usr/libexec/syslog-wrapper"})
    assert result.data["logs"][0]["message"] == "/usr/libexec/syslog-wrapper output"


async def test_a_log_nobody_may_read_is_an_error_not_an_empty_log() -> None:
    denied = OpenWRTAPIError("Access denied", code=6)
    fake = FakeUbus(**{"log.read": denied, "file.exec": denied})
    result = await _adapter(fake).get_system_log()
    assert not result.success


async def test_arp_table_comes_from_ip_neigh() -> None:
    fake = FakeUbus()
    result = await _adapter(fake).get_arp_table()
    assert fake.calls == [
        ("file", "exec", {"command": "/sbin/ip", "params": ["-4", "neigh", "show"]})
    ]
    assert result.data["count"] == 2  # the FAILED lookup is not a neighbour
    first, static = result.data["arp_entries"]
    assert first == {
        "ip_address": "192.0.2.1",
        "mac_address": "02:00:00:00:00:01",
        "hostname": "",
        "interface": "eth1",
        "state": "REACHABLE",
        "permanent": False,
    }
    assert static["permanent"] is True


async def test_ndp_table_comes_from_ip_neigh() -> None:
    fake = FakeUbus()
    result = await _adapter(fake).get_ndp_table()
    assert result.data["ndp_entries"] == [
        {"ipv6": "fe80::1", "mac": "02:00:00:00:00:01", "interface": "eth1", "state": "STALE"}
    ]


async def test_connections_read_conntrack_from_proc() -> None:
    fake = FakeUbus()
    result = await _adapter(fake).get_connections()
    # The router's own list came with no rows here: its count is then all there is (E1604).
    assert result.data == {"connections": [], "count": 17, "truncated": True, "max": 15360}
    assert [c[2]["path"] for c in fake.calls if c[1] == "read"] == [
        "/proc/sys/net/netfilter/nf_conntrack_count",
        "/proc/sys/net/netfilter/nf_conntrack_max",
    ]


async def test_ping_runs_on_the_device_and_reports_its_exit_code() -> None:
    fake = FakeUbus()
    result = await _adapter(fake).run_ping("192.0.2.9", count=50)
    assert fake.calls == [
        ("file", "exec", {"command": "/bin/ping", "params": ["-c", "10", "-W", "1", "192.0.2.9"]})
    ]
    assert result.success
    assert result.data["exit_code"] == 1  # no reply is an answer, not a failure
    assert result.data["output"].startswith("PING 192.0.2.9")


@pytest.mark.parametrize(
    ("method", "command"),
    [("run_traceroute", "/bin/traceroute"), ("run_dns_lookup", "/usr/bin/nslookup")],
)
async def test_traceroute_and_lookup_run_on_the_device(method: str, command: str) -> None:
    fake = FakeUbus()
    result = await getattr(_adapter(fake), method)("openwrt.org")
    assert result.success and result.data["target"] == "openwrt.org"
    assert fake.calls[0][2]["command"] == command
    assert fake.calls[0][2]["params"][-1] == "openwrt.org"


@pytest.mark.parametrize("target", ["-f", "--help", "a b", "a;b", "", "x" * 254, "a.b\n"])
async def test_diagnostics_refuse_option_like_or_odd_targets(target: str) -> None:
    fake = FakeUbus()
    adapter = _adapter(fake)
    for result in (
        await adapter.run_ping(target),
        await adapter.run_traceroute(target),
        await adapter.run_dns_lookup(target),
    ):
        assert not result.success
    assert fake.calls == []


async def test_interface_status_is_read_from_the_dump() -> None:
    fake = FakeUbus()
    client = _adapter(fake)._api
    assert (await client.get_interface_status("lan"))["up"] is True
    with pytest.raises(OpenWRTAPIError):
        await client.get_interface_status("guest")
    assert {c[:2] for c in fake.calls} == {("network.interface", "dump")}


async def test_process_list_uses_luci_get_process_list() -> None:
    fake = FakeUbus(**{"luci.getProcessList": {"result": [{"PID": 1, "COMMAND": "/sbin/procd"}]}})
    assert await _adapter(fake)._api.get_process_list() == {
        "processes": [{"PID": 1, "COMMAND": "/sbin/procd"}]
    }


def test_parse_ip_neigh_skips_lines_without_a_link_layer_address() -> None:
    assert parse_ip_neigh("192.0.2.9 dev br-lan  INCOMPLETE\n\nnonsense\n") == []


# ---- the gateway pages read one row shape from every vendor -------------------


def test_arp_rows_accept_every_vendor_shape() -> None:
    pfsense = [
        {
            "ip_address": "192.0.2.1",
            "mac_address": "02:00:00:00:00:01",
            "interface": "vtnet1",
            "hostname": "",
            "expires": "Expires in 1190 seconds",
            "type": "ethernet",
        },
    ]
    mikrotik = [
        {
            ".id": "*1",
            "address": "192.0.2.2",
            "mac-address": "02:00:00:00:00:02",
            "interface": "bridge",
            "dynamic": "false",
        },
    ]
    opnsense = {
        "arp_entries": [
            {
                "ip_address": "192.0.2.3",
                "mac_address": "02:00:00:00:00:03",
                "interface": "igc1",
                "interface_name": "LAN",
                "permanent": False,
            }
        ],
        "count": 1,
    }
    assert [
        (r["ip_address"], r["mac_address"], r["interface"], r["permanent"])
        for r in arp_rows(pfsense) + arp_rows(mikrotik) + arp_rows(opnsense)
    ] == [
        ("192.0.2.1", "02:00:00:00:00:01", "vtnet1", False),
        ("192.0.2.2", "02:00:00:00:00:02", "bridge", True),
        ("192.0.2.3", "02:00:00:00:00:03", "igc1", False),
    ]
    assert arp_rows(opnsense)[0]["interface_name"] == "LAN"  # other fields kept
    assert arp_rows(None) == arp_rows({"arp_entries": "x"}) == []


def test_ndp_rows_accept_the_opnsense_get_ndp_list() -> None:
    opnsense = [
        {
            "mac": "02:00:00:00:00:01",
            "ip": "fe80::1",
            "intf": "igc1",
            "intf_description": "LAN",
            "manufacturer": "",
        }
    ]
    (row,) = ndp_rows(opnsense)
    assert (row["ipv6"], row["mac"], row["interface"]) == ("fe80::1", "02:00:00:00:00:01", "LAN")


async def test_a_delete_method_that_is_missing_is_not_an_absent_vlan(monkeypatch) -> None:
    """METHOD_NOT_FOUND (3) holds "NOT_FOUND" in its name and says nothing of the
    section: only ubus's NOT_FOUND status (4) is "already gone"."""
    monkeypatch.setattr("app.adapters.openwrt.client._is_adapter_read_only", lambda: False)
    fake = FakeUbus(**{"uci.delete": OpenWRTAPIError("ubus error: METHOD_NOT_FOUND", code=3)})
    adapter = _adapter(fake)

    result = await adapter.delete_vlan_interface(30)

    assert not result.success
    assert not (result.data or {}).get("already_absent")


async def test_the_load_is_the_one_uptime_shows() -> None:
    """ubus sends the load averages times 65536 (E868). Measured together on the 25.12 box:
    these three numbers, and "0.28 0.07 0.02" in /proc/loadavg."""
    adapter = OpenWRTAdapter(host="192.0.2.1", username="u", password="p")
    adapter._api.get_board_info = AsyncMock(return_value={})
    adapter._api.get_system_info = AsyncMock(return_value={"load": [18624, 4288, 1408]})
    info = (await adapter.get_system_info()).data
    assert [info["load_1m"], info["load_5m"], info["load_15m"]] == [0.28, 0.07, 0.02]
    assert (await adapter.get_system_resources()).data["load_average"] == [0.28, 0.07, 0.02]

    adapter._api.get_system_info = AsyncMock(return_value={})
    assert (await adapter.get_system_info()).data["load_1m"] == 0
    assert (await adapter.get_system_resources()).data["load_average"] == []
