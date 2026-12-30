# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OpenWrt adapter — replay against REAL recorded ubus payloads (or x86 VM).

Record (lab/VM): FREESDN_RECORD_FIXTURES=1 FREESDN_CASSETTE_DIR=<off-repo> plus a
connected OpenWrt gateway, or FREESDN_RECORD_HOST/USERNAME/PASSWORD (ideal for a
free OpenWrt x86 VM with luci/uhttpd-mod-ubus installed). Absent → SKIP.
Recorded 2026-12-07 on the lab OpenWrt 25.12 (VM 1053); the checks use its values.
"""

from __future__ import annotations

import pytest

from app.adapters.base import AdapterResult, DiscoveredDevice
from tests.adapters._cassette_adapter import cassette_adapter
from tests.fixtures_harness import use_cassette


async def _adapter():
    # OpenWrt ubus over uhttpd; port→scheme (80=http, 443=https) inside the client.
    return await cassette_adapter(
        "openwrt",
        host="openwrt.invalid",
        username="replay",
        password="replay",
        port=80,
        verify_ssl=False,
    )


@pytest.mark.asyncio
async def test_discover_devices_parses_real_payload() -> None:
    with use_cassette("openwrt/discover_devices", verify_ssl=False):
        async with await _adapter() as adapter:
            devices = await adapter.discover_devices()
    (device,) = devices  # the router itself
    assert isinstance(device, DiscoveredDevice)
    assert device.device_type and device.name and "25.12" in device.firmware_version


async def _read(cassette: str, method: str) -> dict:
    with use_cassette(f"openwrt/{cassette}", verify_ssl=False):
        async with await _adapter() as adapter:
            result = await getattr(adapter, method)()
    assert isinstance(result, AdapterResult)
    assert result.success, result.error
    return result.data


@pytest.mark.asyncio
async def test_device_summary_names_the_router_and_its_packages() -> None:
    data = await _read("get_device_summary", "get_device_summary")
    assert data["hostname"] and data["version"].startswith("25.12")
    assert data["interfaces_total"] >= data["interfaces_up"] > 0
    assert data["memory_total"] > data["memory_free"] > 0
    # Read from the router's package list (27.01: a fresh adapter used to say {}).
    assert data["capabilities"]["luci"] is True
    assert set(data["capabilities"]) >= {"wireguard", "openvpn", "sqm"}


# Every other read the gateway pages and the OpenWrt tab make, recorded on the same box.
READS = [
    "get_device_info",
    "get_interfaces",
    "get_vlan_devices",
    "get_bridges",
    "get_firewall_rules",
    "get_port_forwards",
    "get_source_nat_rules",
    "get_nat_rules",
    "get_aliases",
    "get_dhcp_static_mappings",
    "get_dns_overrides",
    "get_dns_domain_overrides",
    "get_static_routes",
    "get_routing_table",
    "get_ndp_table",
    "get_connections",
    "get_services",
    "get_system_info",
    "get_system_resources",
    "get_system_log",
    "get_firewall_log",
    "get_firmware_info",
    "get_installed_packages",
    "get_cron_jobs",
    "get_gateway_status",
    "get_vpn_status",
    "get_wireguard_servers",
    "get_wireguard_peers",
    "get_openvpn_status",
    "get_openvpn_sessions",
    "get_shaper_pipes",
    "get_shaper_queues",
    "get_shaper_rules",
]


@pytest.mark.asyncio
@pytest.mark.parametrize("method", READS)
async def test_every_read_answers(method: str) -> None:
    await _read(method, method)


@pytest.mark.asyncio
async def test_the_wireguard_handshakes_are_read_or_refused_with_the_reason() -> None:
    """E1604: the peers of the running tunnels, or, on a router whose rpcd ACL file does not
    allow ``wg``, that it does not. Never an empty list for "not read"."""
    with use_cassette("openwrt/get_wireguard_handshakes", verify_ssl=False):
        async with await _adapter() as adapter:
            result = await adapter.get_wireguard_handshakes()
    if result.success:
        assert result.data["count"] == len(result.data["handshakes"])
        assert all(row["public_key"] and row["interface"] for row in result.data["handshakes"])
    else:
        assert result.error_code == "NOT_SUPPORTED" and "ACL" in str(result.error)


@pytest.mark.asyncio
async def test_routes_interfaces_and_gateways_carry_the_box_values() -> None:
    routes = (await _read("get_routing_table", "get_routing_table"))["routing_table"]
    destinations = {r["destination"] for r in routes}
    # The WAN default route and the lab LAN and WAN subnets (connected).
    assert {"0.0.0.0/0", "10.251.3.0/24", "10.250.0.0/24"} <= destinations, destinations
    interfaces = {i["name"]: i for i in await _read("get_interfaces", "get_interfaces")}
    for name in ("lan", "wan"):
        assert interfaces[name]["mac_address"] and interfaces[name]["mtu"], name
        # The device's own counters (the lab LAN may have received nothing yet).
        assert interfaces[name]["tx_bytes"] > 0 and interfaces[name]["tx_packets"] > 0, name
    assert interfaces["wan"]["rx_bytes"] > 0
    gateways = {
        g["name"]: g for g in (await _read("get_gateway_status", "get_gateway_status"))["gateways"]
    }
    assert gateways["wan"]["status"] == "online" and gateways["wan"]["default_gateway"]
    assert gateways["wan"]["address"] == "10.250.0.1"
    # The lab has no IPv6 upstream: wan6 is up with no address and no route.
    assert gateways["wan6"]["status"] == "offline"
    services = {s["name"]: s for s in (await _read("get_services", "get_services"))["services"]}
    assert all(services[n]["running"] for n in ("dnsmasq", "dropbear", "rpcd", "uhttpd"))


@pytest.mark.asyncio
async def test_dhcp_leases_arp_and_disk_usage_are_real() -> None:
    leases = await _read("get_dhcp_leases", "get_dhcp_leases")
    assert leases["count"] == len(leases["leases"]) >= 1
    # The box sends seconds left (within its 12 h lease time), not an epoch time.
    assert all(0 < lease["expires_in"] <= 12 * 3600 for lease in leases["leases"])
    assert all(lease["status"] == "active" and lease["expires_at"] for lease in leases["leases"])
    arp = await _read("get_arp_table", "get_arp_table")
    assert arp["count"] == len(arp["arp_entries"]) >= 1
    disk = await _read("get_disk_usage", "get_disk_usage")
    assert disk["filesystems"] and disk["count"] == len(disk["filesystems"])
    assert disk["total_bytes"] > 0 and 0 <= disk["used_percent"] <= 100
