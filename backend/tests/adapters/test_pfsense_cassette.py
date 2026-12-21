# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""pfSense adapter reads, replayed from a real pfSense.

Every read the adapter offers, each recorded from the project's lab pfSense CE
2.8.1 with the REST API package v2.11.1 (``lab-pfsense``, 10.250.0.12) and replayed
here without a device. Cassettes live off-repo (``FREESDN_CASSETTE_DIR``); absent,
these tests skip. The checks are the lab box's own facts as recorded (its name,
interfaces, gateway, services, cron jobs): a recording from another box needs them
adjusted. Reads of features the bare box does not run (aliases, NAT, VPN, LAGG ...)
are recorded empty here; the write lifecycles in ``test_pfsense_write_cassette.py``
read the populated ones through the same methods.

Record on the lab box (credentials exported in the shell, never on a command line):

    FREESDN_RECORD_FIXTURES=1 FREESDN_CASSETTE_DIR=<off-repo dir>
    FREESDN_RECORD_HOST=10.250.0.12 FREESDN_RECORD_USERNAME FREESDN_RECORD_PASSWORD
    pytest tests/adapters/test_pfsense_cassette.py
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import pytest

from app.adapters.base import AdapterResult, DiscoveredDevice
from tests.adapters._cassette_adapter import cassette_adapter
from tests.fixtures_harness import use_cassette

SERVICES = {"unbound", "ntpd", "syslogd", "dhcpd", "dpinger"}
# The VPN packages installed on the lab box (WireGuard 2026-12-06 for the populated
# reads, Tailscale 0.1.8 for 27.x; PLAN-27.01.md, the package rows). Their services are
# listed and stopped: WireGuard is off, Tailscale is on but never logged in.
PACKAGES = {"WireGuard": "pfSense-pkg-WireGuard", "Tailscale": "pfSense-pkg-Tailscale"}
PACKAGE_SERVICES = {"wireguard", "tailscale"}


async def _adapter():
    # Gateways hand pfSense credentials over as username/password; both present
    # = a local pfSense user over HTTP Basic (a key alone = X-API-Key).
    return await cassette_adapter(
        "pfsense",
        host="pfsense.invalid",
        username="replay",
        password="replay",
        port=443,
        use_ssl=True,
        verify_ssl=False,
    )


async def _read(cassette: str, method: str, *args: Any) -> Any:
    with use_cassette(f"pfsense/{cassette}", verify_ssl=False):
        async with await _adapter() as adapter:
            return await getattr(adapter, method)(*args)


def _ok(result: Any) -> Any:
    assert isinstance(result, AdapterResult), result
    assert result.success, (result.error_code, result.error)
    return result.data


async def test_discover_devices_finds_the_firewall() -> None:
    devices = await _read("discover_devices", "discover_devices")
    [device] = devices
    assert isinstance(device, DiscoveredDevice)
    assert device.device_type == "firewall" and device.name == "lab-pfsense"
    assert device.firmware_version.startswith("2.8.1")


async def test_connection_and_system_info() -> None:
    connection = _ok(await _read("test_connection", "test_connection"))
    assert connection["hostname"] == "lab-pfsense"
    assert connection["version"].startswith("2.8.1")
    info = _ok(await _read("get_system_info", "get_system_info"))
    assert info["hostname"] == "lab-pfsense"
    assert info["version"]["base"] == "2.8.1"
    assert {"uptime", "cpu_count", "mem_usage", "disk_usage"} <= set(info["system_status"])


async def test_interfaces_are_the_box_s_wan_and_lan() -> None:
    data = _ok(await _read("get_interfaces", "get_interfaces"))
    found = {i["id"]: (i["if"], i["ipaddr"], i["subnet"]) for i in data["interfaces"]}
    assert found == {"wan": ("vtnet0", "10.250.0.12", 24), "lan": ("vtnet1", "10.251.2.1", 24)}
    assert {s["name"] for s in data["statistics"]} >= {"wan", "lan"}
    assert all(isinstance(s["inbytes"], int) for s in data["statistics"])


async def test_gateway_status_is_monitored_and_default() -> None:
    data = _ok(await _read("get_gateway_status", "get_gateway_status"))
    [gateway] = data["gateways"]
    assert data["count"] == 1
    assert gateway["name"] == "WANGW" and gateway["interface"] == "wan"
    assert gateway["address"] == "10.250.0.1" and gateway["monitor_ip"] == "10.250.0.1"
    assert gateway["status"] == "online" and gateway["default_gateway"] is True
    assert gateway["loss_pct"] is not None and gateway["delay_ms"] is not None


async def test_firewall_rules_keep_their_trackers() -> None:
    rules = _ok(await _read("get_firewall_rules", "get_firewall_rules"))
    trackers = [r["tracker"] for r in rules]
    assert {100000101, 100000102} <= set(trackers)  # the default LAN rules
    shared = [r for r in rules if trackers.count(r["tracker"]) > 1]
    # The two EasyRule rules made in the same second, told apart by port.
    assert sorted(r["destination_port"] for r in shared) == ["22", "443"]


async def test_services_are_the_box_s_five_and_its_packages() -> None:
    services = {s["name"]: s for s in _ok(await _read("get_services", "get_services"))}
    assert set(services) == SERVICES | PACKAGE_SERVICES
    assert all(services[name]["status"] is True for name in SERVICES)
    assert not any(services[name]["status"] for name in PACKAGE_SERVICES)


async def test_installed_packages_are_the_two_vpn_packages() -> None:
    rows = _ok(await _read("get_installed_packages", "get_installed_packages"))["packages"]
    assert {r["name"]: r["package"] for r in rows} == PACKAGES
    assert all(r["version"] for r in rows)


async def test_arp_table_and_connections() -> None:
    arp = _ok(await _read("get_arp_table", "get_arp_table"))
    assert {"10.250.0.1", "10.251.2.1"} <= {r["ip_address"] for r in arp}
    assert all(r["mac_address"] for r in arp)
    conns = _ok(await _read("get_connections", "get_connections"))
    assert conns["count"] == len(conns["connections"]) > 0 and conns["truncated"] is False
    pf = _ok(await _read("get_pf_info", "get_pf_info"))
    assert pf["limit"] > 0 and 0 < pf["states"] <= pf["limit"]


async def test_logs_hold_lines() -> None:
    """The box's newest lines, newest first (pfREST lists them oldest first)."""
    for cassette, method in (
        ("get_system_log", "get_system_log"),
        ("get_firewall_log", "get_firewall_log"),
    ):
        lines = _ok(await _read(cassette, method, 5))
        assert len(lines) == 5 and all(line["text"] for line in lines)
        stamps = [time.strptime(line["text"][:15], "%b %d %H:%M:%S") for line in lines]
        assert stamps == sorted(stamps, reverse=True)


async def test_cron_jobs_certificates_and_disk() -> None:
    cron = _ok(await _read("get_cron_jobs", "get_cron_jobs"))
    assert cron["count"] == len(cron["cron_jobs"]) == 12
    assert all(job["command"] for job in cron["cron_jobs"])
    certs = _ok(await _read("get_certificates", "get_certificates"))
    [cert] = certs["certificates"]
    assert cert["days_remaining"] > 0
    assert not {"crt", "prv", "csr"} & set(cert)  # never the bodies or the key
    trust = _ok(await _read("get_trust_overview", "get_trust_overview"))["trust"]
    assert (trust["cert_count"], trust["ca_count"], trust["crl_count"]) == (1, 0, 0)
    disk = _ok(await _read("get_disk_usage", "get_disk_usage"))
    assert 0 < disk["used_percent"] < 100


# Reads of what the bare lab box has none of: they answer, with nothing in them.
_EMPTY: list[tuple[str, Callable[[Any], Any]]] = [
    ("get_aliases", lambda d: d),
    ("get_nat_rules", lambda d: d),
    ("get_port_forwards", lambda d: d),
    ("get_dhcp_static_mappings", lambda d: d),
    ("get_dns_overrides", lambda d: d),
    ("get_dns_domain_overrides", lambda d: d),
    ("get_vlan_devices", lambda d: d),
    ("get_static_routes", lambda d: d),
    ("get_lagg_devices", lambda d: d["laggs"]),
    ("get_virtual_ips", lambda d: d["virtual_ips"]),
    ("get_bridges", lambda d: d["bridges"]),
    ("get_syslog_destinations", lambda d: d["syslog_destinations"]),
    ("get_certificate_authorities", lambda d: d["certificate_authorities"]),
    ("get_certificate_revocation_lists", lambda d: d["crls"]),
    ("get_openvpn_sessions", lambda d: d["sessions"]),
    ("get_onetoone_nat_rules", lambda d: d["onetoone_nat_rules"]),
    ("get_openvpn_status", lambda d: d["instances"] + d["sessions"]),
    ("get_ipsec_tunnels", lambda d: d["phase1"] + d["phase2"]),
    ("get_ipsec_status", lambda d: d["sad"] + d["spd"]),
    ("get_dhcp_relay_status", lambda d: d["dhcp_relay"]["destinations"]),
]


@pytest.mark.parametrize(("method", "rows"), _EMPTY, ids=[m for m, _ in _EMPTY])
async def test_reads_of_what_the_box_has_none_of(method: str, rows: Callable[[Any], Any]) -> None:
    assert rows(_ok(await _read(method, method))) == []


async def test_dhcp_leases_name_the_lab_client() -> None:
    """The lab client container on pfSense's LAN (CT 1062, lab-client-pfs). pfREST
    leaves the lease's interface empty; the adapter finds it from the LAN's subnet."""
    data = _ok(await _read("get_dhcp_leases", "get_dhcp_leases"))
    assert data["count"] == len(data["leases"]) >= 1
    lease = next(row for row in data["leases"] if row["hostname"] == "lab-client-pfs")
    assert lease["ip_address"].startswith("10.251.2.")
    assert (lease["interface"], lease["interface_name"], lease["status"]) == (
        "lan",
        "LAN",
        "active",
    )
    assert lease["mac_address"] and lease["ends"]


async def test_vpn_status_names_each_kind() -> None:
    vpn = _ok(await _read("get_vpn_status", "get_vpn_status"))
    assert vpn["openvpn"] == [] and vpn["ipsec"] == []
    assert vpn["wireguard"] == {"tunnels": [], "peers": []}


@pytest.mark.parametrize(
    ("method", "reason"),
    [
        ("get_temperature", "no temperature sensor"),  # a VM has none
        ("get_firmware_info", "no firmware or update-status endpoint"),
    ],
)
async def test_what_the_box_cannot_answer_is_said(method: str, reason: str) -> None:
    result = await _read(method, method)
    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert reason in (result.error or "")


async def test_ping_from_the_box() -> None:
    """Ping from the lab box (pfREST's ``/diagnostics/ping``, a probe that changes nothing;
    recorded 2026-12-06): the lab edge answers, a TEST-NET address never does (a result,
    100% loss), a name the box cannot resolve is a failure in its own words, and a count
    above the 10 pfREST accepts is sent as 10 (the box refuses 11)."""
    with use_cassette("pfsense/diagnostics_ping", verify_ssl=False):
        async with await _adapter() as adapter:
            up = _ok(await adapter.run_ping("10.250.0.1", count=2))
            silent = _ok(await adapter.run_ping("192.0.2.77", count=1))
            unknown = await adapter.run_ping("nosuchhost.invalid", count=1)
            most = _ok(await adapter.run_ping("10.250.0.1", count=50))
    assert (up["packets_sent"], up["packets_received"], up["loss_pct"]) == (2, 2, 0.0)
    assert 0 < up["min_ms"] <= up["avg_ms"] <= up["max_ms"] and up["error"] is None
    assert up["output"].startswith("PING 10.250.0.1")
    assert (silent["packets_sent"], silent["packets_received"], silent["loss_pct"]) == (1, 0, 100.0)
    assert silent["avg_ms"] is None
    assert not unknown.success
    assert unknown.error == (
        "Ping to nosuchhost.invalid failed: cannot resolve nosuchhost.invalid: Name does not resolve"
    )
    assert (most["packets_sent"], most["packets_received"]) == (10, 10)
