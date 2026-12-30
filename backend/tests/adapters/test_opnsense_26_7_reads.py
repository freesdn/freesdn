# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense 26.7 reads, from the first 27.01 lab sweep (a stock 26.7 VM).

The shapes are the lab box's answers with made-up values; the paths are the
ones opnsense/core 26.1 and 26.7 route. A path a box does not route answers
404 "Endpoint not found": the older path is tried next, and a read with no
path left is NOT_SUPPORTED (a 501 on the page), not a 502.
"""

import logging

import httpx
import pytest

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.opnsense.adapter import _CUT_SHORT, _NO_SUCH_API, _failed
from app.adapters.opnsense.client import OPNsenseAPIError
from tests.adapters.test_opnsense_remaining_inventory_contracts import read, recordset


def options(*chosen: str, others: tuple[str, ...] = ()) -> dict:
    return {
        **{k: {"value": k, "selected": 1} for k in chosen},
        **{k: {"value": k, "selected": 0} for k in others},
    }


HASYNC = "/api/core/hasync/get"
OLD_HASYNC = "/api/hasync/settings/get"
SECRET = "sync-password-never-shown"


def hasync_26(**changes) -> dict:
    settings = {
        "disablepreempt": "0",
        "disconnectppps": "0",
        "pfsyncinterface": options("lan", others=("", "wan")),
        "pfsyncpeerip": "192.0.2.2",
        "pfsyncversion": options("1400", others=("1301",)),
        "pfsyncdefer": "1",
        "synchronizetoip": "192.0.2.2",
        "verifypeer": "1",
        "username": "sync",
        "password": SECRET,
        "syncitems": options("aliases", "certs", others=("cron",)),
    }
    settings.update(changes)
    return {"hasync": settings}


async def test_ha_settings_come_from_the_26_x_model_without_the_password() -> None:
    result, requests = await read("get_ha_status", {HASYNC: hasync_26()})
    assert result.success, result.error
    settings = result.data["ha_settings"]
    assert settings["pfsync_enabled"] is True and settings["pfsync_interface"] == "lan"
    assert settings["pfsync_version"] == "1400" and settings["pfsync_defer"] is True
    assert settings["sync_config_to_ip"] == "192.0.2.2" and settings["remote_user"] == "sync"
    assert settings["sync_items"] == "aliases, certs" and settings["verify_peer"] is True
    assert SECRET not in repr(result.data)
    assert requests == [("GET", HASYNC)]


async def test_a_box_without_ha_shows_pfsync_off() -> None:
    # The lab box: the interface option "" (none) is the selected one.
    unset = hasync_26(pfsyncinterface=options("", others=("lan", "wan")), password="")
    result, _ = await read("get_ha_status", {HASYNC: unset})
    settings = result.data["ha_settings"]
    assert settings["pfsync_enabled"] is False and settings["pfsync_interface"] == ""


async def test_ha_settings_fall_back_to_the_older_module() -> None:
    old = {
        "hasync": {
            "pfsyncenabled": "1",
            "pfsyncinterface": "lan",
            "synchronizetoip": "192.0.2.2",
            "synchronizealiases": "1",
            "synchronizenat": "0",
            "password": SECRET,
        }
    }
    result, requests = await read("get_ha_status", {OLD_HASYNC: old})
    assert requests == [("GET", HASYNC), ("GET", OLD_HASYNC)]
    settings = result.data["ha_settings"]
    assert settings["pfsync_enabled"] is True and settings["pfsync_interface"] == "lan"
    assert settings["sync_aliases"] is True and settings["sync_nat"] is False
    assert SECRET not in repr(result.data)


async def test_a_read_with_no_routed_path_is_not_supported() -> None:
    result, requests = await read("get_ha_status", {})
    assert not result.success
    assert result.error_code == "NOT_SUPPORTED" and result.error == _NO_SUCH_API
    assert len(requests) == 2


PF_INFO = "/api/diagnostics/firewall/pf_statistics/info"
PF_MEMORY = "/api/diagnostics/firewall/pf_statistics/memory"


def pf_wire() -> dict:
    counter = {"total": 9, "rate": 0.5}
    return {
        PF_INFO: {
            "info": {
                "state-table": {
                    "current-entries": {"total": 42},
                    "searches": {"total": 1000, "rate": 3.2},
                    "inserts": {"total": 70, "rate": 0.1},
                    "removals": {"total": 28, "rate": 0.1},
                },
                "counters": {"match": counter},
            }
        },
        PF_MEMORY: {"memory": {"states": 100000, "src-nodes": 100000, "frags": 5000}},
    }


async def test_pf_info_reads_the_state_table_and_its_limit() -> None:
    result, requests = await read("get_pf_info", pf_wire())
    assert result.success, result.error
    assert result.data == {
        "states": 42,
        "limit": 100000,
        "searches": 1000,
        "inserts": 70,
        "removals": 28,
    }
    assert {path for _, path in requests} == {PF_INFO, PF_MEMORY}


async def test_pf_info_without_counters_fails_instead_of_showing_zero() -> None:
    wire = pf_wire()
    wire[PF_INFO] = []  # what pf_statistics answers without a section
    result, _ = await read("get_pf_info", wire)
    assert not result.success


async def test_pf_statistics_is_the_info_section() -> None:
    result, requests = await read("get_pf_statistics", pf_wire())
    assert result.success and result.data["state-table"]["current-entries"]["total"] == 42
    assert requests == [("GET", PF_INFO)]


TEMPERATURE = "/api/diagnostics/system/system_temperature"


async def test_a_box_without_a_sensor_has_no_temperature_read() -> None:
    result, _ = await read("get_temperature", {TEMPERATURE: []})
    assert not result.success and result.error_code == "NOT_SUPPORTED"


async def test_temperature_is_the_hottest_sensor() -> None:
    sensors = [
        {"device": "dev.cpu.0.temperature", "temperature": "41.0"},
        {"device": "dev.cpu.1.temperature", "temperature": "47.5"},
        {"device": "hw.acpi.thermal.tz0.temperature", "temperature": "n/a"},
    ]
    result, _ = await read("get_temperature", {TEMPERATURE: sensors})
    assert result.success
    assert result.data["current"] == 47.5 and result.data["unit"] == "C"
    assert len(result.data["sensors"]) == 2


WG_SHOW = "/api/wireguard/service/show"
WG_OLD = "/api/wireguard/service/showhandshake"


def wg_rows() -> list[dict]:
    # wg_show.py (26.7) skips private and preshared keys; the controller adds
    # name, latest-handshake-age and peer-status.
    return [
        {
            "if": "wg0",
            "type": "interface",
            "public-key": "SERVERPUB=",
            "listen-port": "51820",
            "endpoint": "51820",
            "status": "up",
            "name": "office",
        },
        {
            "if": "wg0",
            "type": "peer",
            "public-key": "PEERPUB=",
            "endpoint": "198.51.100.7:40000",
            "allowed-ips": "10.9.0.2/32",
            "latest-handshake": 1764900000,
            "transfer-rx": 1234,
            "transfer-tx": 5678,
            "name": "laptop",
            "peer-status": "online",
        },
        {
            "if": "wg0",
            "type": "peer",
            "public-key": "IDLEPUB=",
            "latest-handshake": 0,
            "transfer-rx": 0,
            "transfer-tx": 0,
            "name": "",
            "peer-status": "offline",
        },
    ]


async def test_wireguard_handshakes_are_the_peers_of_service_show() -> None:
    result, requests = await read("get_wireguard_handshakes", {WG_SHOW: recordset(wg_rows())})
    assert result.success, result.error
    assert requests == [("GET", WG_SHOW)]
    rows = result.data["handshakes"]
    assert result.data["count"] == 2 and [r["peer"] for r in rows] == ["laptop", "IDLEPUB="]
    assert rows[0] == {
        "peer": "laptop",
        "public_key": "PEERPUB=",
        "interface": "wg0",
        "endpoint": "198.51.100.7:40000",
        "latest_handshake": 1764900000,
        "transfer_rx": 1234,
        "transfer_tx": 5678,
        "status": "online",
    }
    assert rows[1]["latest_handshake"] is None  # 0 means never


async def test_wireguard_handshakes_fall_back_to_the_older_path() -> None:
    older = {"handshakes": [{"peer": "PEERPUB=", "latest_handshake": 1764900000}]}
    result, requests = await read("get_wireguard_handshakes", {WG_OLD: older})
    assert result.success and result.data == older
    assert requests == [("GET", WG_SHOW), ("GET", WG_OLD)]


BRIDGES = "/api/interfaces/bridge_settings/searchItem"
OLD_BRIDGES = "/api/interfaces/bridge_settings/searchBridge"


async def test_bridges_use_search_item_then_the_older_name() -> None:
    row = {"uuid": "b1", "deviceif": "bridge0", "members": "lan,opt1", "descr": "lab bridge"}
    result, requests = await read("get_bridges", {BRIDGES: recordset([row])})
    assert result.success and requests == [("POST", BRIDGES)]
    result, requests = await read("get_bridges", {OLD_BRIDGES: recordset([row])})
    assert result.success and requests == [("POST", BRIDGES), ("POST", OLD_BRIDGES)]


async def test_kea_v6_subnets_use_search_subnet() -> None:
    row = {"uuid": "s6", "subnet": "2001:db8::/64", "description": "lab v6"}
    path = "/api/kea/dhcpv6/searchSubnet"
    result, requests = await read("get_kea_dhcpv6_subnets", {path: recordset([row])})
    assert result.success and result.data and requests == [("POST", path)]


async def test_an_answer_the_box_cut_short_says_so() -> None:
    cut = httpx.RemoteProtocolError(
        "peer closed connection without sending complete message body: incomplete chunked read"
    )
    result, _ = await read("get_pf_statistics", {PF_INFO: cut})
    assert not result.success and result.error == _CUT_SHORT


def test_other_failures_keep_their_type_name() -> None:
    assert _failed(OPNsenseAPIError("denied", status_code=403)).error == "OPNsenseAPIError"
    assert _failed(OPNsenseAPIError("gone", status_code=404)).error_code == "NOT_SUPPORTED"
    refused = AdapterConnectionError("refused", adapter_id="opnsense")
    refused.__cause__ = httpx.ConnectError("refused")
    assert _failed(refused).error == "AdapterConnectionError"
    assert _failed(ValueError("bad")).error == "ValueError"
    # a connection that closed before any answer was not cut short
    dropped = AdapterConnectionError("dropped", adapter_id="opnsense")
    dropped.__cause__ = httpx.RemoteProtocolError("Server disconnected without sending a response.")
    assert _failed(dropped).error == "AdapterConnectionError"


# ---- DHCP on a box without ISC DHCP (a stock 26.x) --------------------------------

ISC_LEASES = "/api/dhcpv4/leases/searchLease"
DNSMASQ_LEASES = "/api/dnsmasq/leases/search"
KEA_LEASES = "/api/kea/leases4/search"
DNSMASQ_HOSTS = "/api/dnsmasq/settings/searchHost"
KEA_RESERVATIONS = "/api/kea/dhcpv4/searchReservation"


def dnsmasq_lease() -> dict:
    # get_dnsmasq_leases.py (26.7) plus the controller's interface and vendor names.
    return {
        "expire": 1764950000,
        "address": "10.20.0.50",
        "hostname": "*",
        "client_id": "01:52:54:00:aa:bb:cc",
        "hwaddr": "52:54:00:aa:bb:cc",
        "if": "vtnet1",
        "if_descr": "LAN",
        "if_name": "lan",
        "mac_info": "QEMU virtual NIC",
        "is_reserved": [],
    }


def kea_lease(state: int = 0) -> dict:
    # get_kea_leases.py (26.7).
    return {
        "address": "10.30.0.9",
        "hwaddr": "52:54:00:11:22:33",
        "valid_lifetime": 4000,
        "expire": 1764960000,
        "hostname": "printer",
        "state": state,
        "if": "vtnet2",
        "if_descr": "",
        "is_reserved": [],
    }


async def test_leases_come_from_dnsmasq_and_kea_without_isc() -> None:
    wire = {DNSMASQ_LEASES: recordset([dnsmasq_lease()]), KEA_LEASES: recordset([kea_lease(2)])}
    result, requests = await read("get_dhcp_leases", wire)
    assert result.success, result.error
    assert requests[0] == ("GET", ISC_LEASES)
    assert {path for _, path in requests[1:]} == {DNSMASQ_LEASES, KEA_LEASES}
    first, second = result.data["leases"]
    assert result.data["count"] == 2
    assert first["ip_address"] == "10.20.0.50" and first["mac_address"] == "52:54:00:aa:bb:cc"
    assert first["hostname"] == "" and first["interface"] == "lan"
    assert first["interface_name"] == "LAN" and first["manufacturer"] == "QEMU virtual NIC"
    assert first["status"] == "active" and first["ends"].startswith("2025-12-05")
    assert second["hostname"] == "printer" and second["status"] == "expired"


async def test_a_box_without_a_lease_read_says_not_supported() -> None:
    result, requests = await read("get_dhcp_leases", {})
    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert len(requests) == 3


async def test_a_failed_lease_part_is_a_failure_not_none() -> None:
    wire = {
        DNSMASQ_LEASES: httpx.ConnectError("refused"),
        KEA_LEASES: recordset([]),
    }
    result, _ = await read("get_dhcp_leases", wire)
    assert not result.success and result.error_code != "NOT_SUPPORTED"


async def test_static_maps_come_from_dnsmasq_hosts_and_kea_reservations() -> None:
    hosts = [
        {
            "uuid": "h1",
            "host": "nas",
            "domain": "lab",
            "ip": "10.20.0.5",
            "hwaddr": "aa:bb:cc:00:00:01",
            "descr": "NAS",
        },
        {
            "uuid": "h2",
            "host": "dns-only",
            "domain": "lab",
            "ip": "10.20.0.6",
            "hwaddr": "",
            "client_id": "",
        },
    ]
    reservations = [
        {
            "uuid": "r1",
            "subnet": "10.30.0.0/24",
            "ip_address": "10.30.0.9",
            "hw_address": "52:54:00:11:22:33",
            "hostname": "printer",
            "description": "Printer",
        },
    ]
    wire = {DNSMASQ_HOSTS: recordset(hosts), KEA_RESERVATIONS: recordset(reservations)}
    result, requests = await read("get_dhcp_static_mappings", wire)
    assert result.success, result.error
    assert {path for _, path in requests} == {DNSMASQ_HOSTS, KEA_RESERVATIONS}
    rows = result.data["static_mappings"]
    assert [r["uuid"] for r in rows] == ["h1", "r1"] and result.data["count"] == 2
    assert rows[0]["hostname"] == "nas" and rows[0]["domain"] == "lab"
    assert rows[1]["mac_address"] == "52:54:00:11:22:33" and rows[1]["ip_address"] == "10.30.0.9"


# OPNsense has no ISC DHCP static-map or settings API: ISC's MVC API is lease search
# and service control (OPNsense's source, 23.7 to 26.1, read 2026-12-10).
async def test_static_maps_never_ask_isc() -> None:
    wire = {ISC_LEASES: recordset([]), DNSMASQ_HOSTS: recordset([])}
    result, requests = await read("get_dhcp_static_mappings", wire)
    assert result.success and result.data["count"] == 0
    assert not [path for _, path in requests if path.startswith("/api/dhcpv4/")]


# ---- a plugin that is not installed -----------------------------------------------


async def test_a_plugin_aggregate_with_nothing_routed_is_not_supported() -> None:
    result, _ = await read("get_tailscale_status", {})
    assert not result.success and result.error_code == "NOT_SUPPORTED"


async def test_a_plugin_aggregate_with_one_part_missing_is_a_broken_read() -> None:
    result, _ = await read(
        "get_tailscale_status", {"/api/tailscale/settings/get": {"settings": {}}}
    )
    assert not result.success and result.error_code != "NOT_SUPPORTED"


async def test_acme_without_the_plugin_is_not_supported() -> None:
    result, _ = await read("get_acme_overview", {})
    assert not result.success and result.error_code == "NOT_SUPPORTED"
    result, _ = await read("get_acme_certificates", {})
    assert not result.success and result.error_code == "NOT_SUPPORTED"


async def test_a_trust_failure_that_is_not_a_404_stays_generic() -> None:
    result, _ = await read(
        "get_acme_certificates", {"/api/acmeclient/certificates/search": {"rows": "x"}}
    )
    assert not result.success and result.error_code == "TRUST_INVENTORY_FAILED"


DISK = "/api/diagnostics/system/system_disk"


async def test_disk_usage_is_the_root_file_system() -> None:
    devices = [
        {
            "device": "/dev/gpt/rootfs",
            "type": "ufs",
            "blocks": "18G",
            "used": "2.1G",
            "available": "15G",
            "used_pct": 12,
            "mountpoint": "/",
        },
        {
            "device": "devfs",
            "type": "devfs",
            "blocks": "1.0K",
            "used": "1.0K",
            "available": "0B",
            "used_pct": 100,
            "mountpoint": "/dev",
        },
        {
            "device": "tmpfs",
            "type": "tmpfs",
            "blocks": "1G",
            "used": "4K",
            "available": "1G",
            "used_pct": "n/a",
            "mountpoint": "/tmp",
        },
    ]
    result, _ = await read("get_disk_usage", {DISK: {"devices": devices}})
    assert result.success, result.error
    assert result.data["used_percent"] == 12 and result.data["total"] == "18G"
    assert [d["mountpoint"] for d in result.data["devices"]] == ["/", "/dev"]


async def test_disk_usage_without_a_root_file_system_fails() -> None:
    result, _ = await read("get_disk_usage", {DISK: {"devices": []}})
    assert not result.success


NETFLOW_CONFIG = "/api/diagnostics/netflow/getconfig"
NETFLOW_STATUS = "/api/diagnostics/netflow/status"


def netflow_26(*, interfaces: tuple[str, ...] = (), targets: tuple[str, ...] = ()) -> dict:
    # The lab box: targets is an option list ("" selected when none is set).
    return {
        "netflow": {
            "capture": {
                "interfaces": options(*interfaces, others=tuple({"lan", "wan"} - set(interfaces))),
                "egress_only": options(others=("lan", "wan")),
                "version": options("v9", others=("v5",)),
                "targets": options(*targets) if targets else options(""),
            },
            "collect": {"enable": "0"},
            "activeTimeout": "1800",
            "inactiveTimeout": "15",
        }
    }


async def test_netflow_reads_the_26_x_collector_list() -> None:
    wire = {NETFLOW_CONFIG: netflow_26(), NETFLOW_STATUS: {"status": "inactive"}}
    result, _ = await read("get_netflow_status", wire)
    assert result.success, result.error
    assert result.data["netflow"]["enabled"] is False
    assert result.data["netflow"]["running"] is False and result.data["netflow"]["version"] == "9"


async def test_netflow_with_a_collector_is_enabled() -> None:
    wire = {
        NETFLOW_CONFIG: netflow_26(interfaces=("lan",), targets=("192.0.2.9:2055",)),
        NETFLOW_STATUS: {"status": "active", "collectors": "1"},
    }
    result, _ = await read("get_netflow_status", wire)
    assert result.success, result.error
    assert result.data["netflow"]["enabled"] is True and result.data["netflow"]["running"] is True
    assert result.data["netflow"]["interfaces"] == "lan"


EXPORT = "/api/interfaces/overview/export"
NETSTAT = "/api/diagnostics/interface/get_interface_statistics"
COUNTERS = {
    "bytes received": "4200",
    "bytes transmitted": "900",
    "packets received": "42",
    "packets transmitted": "9",
    "input errors": "3",
    "output errors": "0",
    "collisions": "0",
}


def interface(device: str, **more: object) -> dict:
    return {"identifier": device, "description": device, "device": device, "status": "up", **more}


def netstat() -> dict:
    """The device's own row, then one for each of its addresses."""
    link = {
        "name": "vtnet0",
        "network": "<Link#1>",
        "address": "00:00:5e:00:53:01",
        "received-packets": 42,
        "received-errors": 3,
        "dropped-packets": 0,
        "received-bytes": 4200,
        "sent-packets": 9,
        "send-errors": 0,
        "sent-bytes": 900,
        "collisions": 0,
    }
    of_an_address = {
        "name": "vtnet0",
        "network": "192.0.2.0/24",
        "address": "192.0.2.1",
        "received-packets": 40,
        "received-bytes": 4000,
        "sent-packets": 8,
        "sent-bytes": 800,
    }
    return {
        "statistics": {
            "[LAN] (vtnet0) / 00:00:5e:00:53:01": link,
            "[LAN] (vtnet0) / 192.0.2.1": of_an_address,
        }
    }


def counted(row: dict) -> tuple:
    of = ("bytes_received", "bytes_sent", "packets_received", "packets_sent")
    return tuple(row[name] for name in (*of, "errors_in", "errors_out", "collisions"))


async def test_interface_counters_are_the_overviews() -> None:
    """E1048: they were looked for by device name in the other read, which names its rows
    otherwise, and each came out as 0."""
    rows = [interface("vtnet0", statistics=COUNTERS), interface("vtnet1")]
    result, requests = await read("get_interfaces", {EXPORT: rows, NETSTAT: netstat()})

    assert result.success, result.error
    lan, other = result.data["interfaces"]
    assert counted(lan) == (4200, 900, 42, 9, 3, 0, 0)
    assert counted(other) == (None,) * 7
    assert requests == [("GET", EXPORT)]


async def test_interface_counters_of_an_older_overview_are_the_devices_own_row() -> None:
    """E1048: without them in the overview. The rows of its addresses count the same traffic."""
    wire = {EXPORT: [interface("vtnet0"), interface("vtnet1")], NETSTAT: netstat()}
    result, _ = await read("get_interfaces", wire)

    lan, other = result.data["interfaces"]
    assert counted(lan) == (4200, 900, 42, 9, 3, 0, 0)
    assert counted(other) == (None,) * 7


async def test_interfaces_are_listed_without_their_counters() -> None:
    """E1048: a counter FreeSDN could not read is unknown, not 0, and no reason to show no
    interfaces."""
    result, _ = await read("get_interfaces", {EXPORT: [interface("vtnet0")]})

    assert result.success, result.error
    (lan,) = result.data["interfaces"]
    assert lan["status"] == "up" and counted(lan) == (None,) * 7


@pytest.mark.parametrize(
    "method",
    [
        "get_dyndns_accounts",
        "get_proxy_blacklists",
        "get_dhcp_relay_status",
        "get_haproxy_servers",
        "get_haproxy_status",
        "get_tailscale_status",
        "get_netbird_status",
        "get_crowdsec_status",
        "get_telegraf_status",
        "get_proxy_settings",
    ],
)
async def test_a_plugin_that_is_not_installed_is_no_error_in_the_log(method: str, caplog) -> None:
    """E1053: each visit of the DNS tab logged an error with a traceback, as the Dynamic DNS
    plugin was not installed. The page says that it is not supported."""
    caplog.set_level(logging.INFO, "app.adapters.opnsense")

    result, _ = await read(method, {})

    assert result.error_code == "NOT_SUPPORTED"
    logged = [line for line in caplog.records if line.name.startswith("app.adapters.opnsense")]
    assert any("has no such API" in line.getMessage() for line in logged)
    assert all(line.levelno <= logging.INFO and line.exc_info is None for line in logged)


async def test_a_dynamic_dns_read_that_fails_is_a_warning(caplog) -> None:
    """E1053: any other failure stays one."""
    broken = {"/api/dyndns/accounts/searchAccount": httpx.ReadError("closed")}
    result, _ = await read("get_dyndns_accounts", broken)

    assert not result.success and result.error_code != "NOT_SUPPORTED"
    assert any(
        line.levelno == logging.WARNING and "Dynamic DNS" in line.getMessage()
        for line in caplog.records
    )
