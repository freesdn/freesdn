# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""UniFi network and WLAN writes, replayed from recordings of a REAL lab console.

Each lifecycle is the one the staged writes run (``GatewayUniFiNetworksService``,
``GatewayUniFiWlansService``): create, read back, change with the one-field body the
route sends, read back, delete, read back. Replay checks every request body against
the one the console accepted (tests/fixtures_harness), so a payload change fails here,
and the read-backs assert what the console did with it.

RECORD ONLY AGAINST A DISPOSABLE LAB CONSOLE. Recording writes to the console, so on
top of FREESDN_RECORD_FIXTURES=1, FREESDN_CASSETTE_DIR (off-repo) and
FREESDN_RECORD_HOST/PORT/USERNAME/PASSWORD it needs FREESDN_RECORD_WRITES set to the
same host. The controller-DB fallback of the read cassettes is never used here, so a
connected production console cannot become the target. Every object is named
``fsdn-cassette*`` (the network uses VLAN 3999, the SSID is created off) and is removed
again; a leftover from an interrupted recording is removed first.

Absent cassettes skip (public CI).
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.apply_context import apply_window
from app.services.adapter_unifi_common import GatewayUniFiServiceBase
from app.services.adapter_unifi_dns import GatewayUniFiDnsService
from app.services.adapter_unifi_firewall import GatewayUniFiFirewallService
from app.services.adapter_unifi_hotspot import GatewayUniFiHotspotService
from app.services.adapter_unifi_port_profiles import GatewayUniFiPortProfilesService
from app.services.adapter_unifi_radius import GatewayUniFiRadiusService
from app.services.adapter_unifi_routing import GatewayUniFiRoutingService
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import use_cassette

SITE = "default"
VLAN_TAG = 3999
VLAN_NAME = "fsdn-cassette-vlan"
VLAN_RENAMED = "fsdn-cassette-vlan-2"
WLAN_NAME = "fsdn-cassette-wlan"
# Test keys for a disposable SSID that never broadcasts (no AP on the lab console).
WLAN_PSK = "fsdn-cassette-psk-1"
WLAN_PSK_2 = "fsdn-cassette-psk-2"


async def _adapter() -> Any:
    return await cassette_adapter(
        "unifi",
        host="192.0.2.1",
        username="replay",
        password="replay",
        port=443,
        use_ssl=True,
        verify_ssl=False,
        is_unifi_os=True,
        site=SITE,
    )


async def _tagged(adapter: Any) -> list[dict[str, Any]]:
    """The cassette's own networks; the tag held by any other network stops the recording."""
    rows = [n for n in await adapter.list_networks(SITE) if n.get("vlan") == VLAN_TAG]
    others = [n for n in rows if not str(n.get("name", "")).startswith("fsdn-cassette")]
    assert not others, f"VLAN {VLAN_TAG} belongs to another network on this console"
    return rows


async def test_network_lifecycle_on_a_real_console() -> None:
    """Create as the staged create does, rename with a one-field body, delete."""
    require_lab_write_target()
    with use_cassette("unifi/write_network_lifecycle", verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            for leftover in await _tagged(adapter):
                await adapter.delete_network(SITE, str(leftover["_id"]), force=True)
            assert await _tagged(adapter) == []

            created = await adapter.create_vlan(VLAN_TAG, VLAN_NAME, force=True)
            assert created.success, created.error
            rows = await _tagged(adapter)
            assert len(rows) == 1
            network = rows[0]
            assert network["name"] == VLAN_NAME
            assert network["purpose"] == "vlan-only"
            assert network.get("vlan_enabled") is True
            network_id = str(network["_id"])

            # The update route sends only the fields that change; the console keeps
            # the rest of the network.
            await adapter.update_network(SITE, network_id, {"name": VLAN_RENAMED}, force=True)
            renamed = await adapter.get_network(SITE, network_id)
            assert renamed is not None
            assert renamed["name"] == VLAN_RENAMED
            assert renamed["vlan"] == VLAN_TAG
            assert renamed["purpose"] == "vlan-only"
            assert renamed.get("vlan_enabled") is True

            await adapter.delete_network(SITE, network_id, force=True)
            assert await adapter.get_network(SITE, network_id) is None
            assert await _tagged(adapter) == []


async def _named_wlans(adapter: Any) -> list[dict[str, Any]]:
    return [w for w in await adapter.list_wlans(SITE) if w.get("name") == WLAN_NAME]


async def test_wlan_lifecycle_on_a_real_console() -> None:
    """Create an SSID, then the WLAN tab's two writes: the on/off switch and a new PSK.

    Network 11 refuses a create without ``ap_group_ids`` (api.err.ApGroupMissing, lab
    2026-12-15); the staged create sends the caller's body, so the caller names them
    (``list_ap_groups``). Both tab writes send one field; the console keeps the rest.
    """
    require_lab_write_target()
    with use_cassette("unifi/write_wlan_lifecycle", verify_ssl=False), apply_window():
        async with await _adapter() as adapter:
            for leftover in await _named_wlans(adapter):
                await adapter.delete_ssid_on_site(SITE, str(leftover["_id"]), force=True)
            assert await _named_wlans(adapter) == []

            groups = await adapter.list_ap_groups(SITE)
            lan = [n for n in await adapter.list_networks(SITE) if n.get("purpose") == "corporate"]
            assert groups and lan
            created = await adapter.create_wlan(
                SITE,
                {
                    "name": WLAN_NAME,
                    "security": "wpapsk",
                    "x_passphrase": WLAN_PSK,
                    "wpa_mode": "wpa2",
                    "wpa_enc": "ccmp",
                    "enabled": False,
                    "networkconf_id": str(lan[0]["_id"]),
                    "ap_group_ids": [str(g["_id"]) for g in groups],
                },
                force=True,
            )
            [row] = created["data"]
            wlan_id = str(row["_id"])
            wlan = await adapter.get_wlan(SITE, wlan_id)
            assert wlan is not None
            assert (wlan["name"], wlan["security"], wlan["enabled"]) == (WLAN_NAME, "wpapsk", False)

            await adapter.enable_wlan(SITE, wlan_id, True, force=True)
            wlan = await adapter.get_wlan(SITE, wlan_id)
            assert wlan is not None
            assert (wlan["name"], wlan["security"], wlan["enabled"]) == (WLAN_NAME, "wpapsk", True)

            await adapter.update_wlan_password(SITE, wlan_id, WLAN_PSK_2, force=True)
            wlan = await adapter.get_wlan(SITE, wlan_id)
            assert wlan is not None
            assert (wlan["name"], wlan["security"], wlan["enabled"]) == (WLAN_NAME, "wpapsk", True)
            assert WLAN_PSK_2 not in str(wlan)  # a read never shows the key

            await adapter.delete_ssid_on_site(SITE, wlan_id, force=True)
            assert await adapter.get_wlan(SITE, wlan_id) is None
            assert await _named_wlans(adapter) == []


# Each tab's create, as the tab stages it (frontend/src/pages/firewall/unifi-tabs), through
# the stage check and the shared applier's body, then the tab's delete.
# (service, feature, staged payload, adapter create, list, delete, name key, name)
TAB_CREATES = [
    (
        GatewayUniFiRoutingService,
        "unifi.routing.create",
        {"name": "fsdn-cassette-route", "network": "198.51.100.0/24", "nexthop": "192.0.2.1"},
        "create_route",
        "list_routing",
        "delete_route",
        "name",
        "fsdn-cassette-route",
    ),
    (
        GatewayUniFiFirewallService,
        "unifi.firewall.create_zone",
        {"name": "fsdn-cassette-zone"},
        "create_firewall_zone",
        "list_firewall_zones",
        "delete_firewall_zone",
        "name",
        "fsdn-cassette-zone",
    ),
    (
        GatewayUniFiPortProfilesService,
        "unifi.portprofiles.create",
        {"name": "fsdn-cassette-profile"},
        "create_port_profile",
        "list_port_profiles",
        "delete_port_profile",
        "name",
        "fsdn-cassette-profile",
    ),
    (
        GatewayUniFiDnsService,
        "unifi.dns.create_static",
        {
            "enabled": True,
            "key": "fsdn-cassette.lab.invalid",
            "record_type": "A",
            "value": "192.0.2.10",
        },
        "create_static_dns",
        "list_static_dns",
        "delete_static_dns",
        "key",
        "fsdn-cassette.lab.invalid",
    ),
    (
        GatewayUniFiRadiusService,
        "unifi.radius.create_user",
        {
            "name": "fsdn-cassette-user",
            "x_password": "fsdn-cassette-pw-1",
            "tunnel_type": 13,
            "tunnel_medium_type": 6,
        },
        "create_radius_user",
        "list_radius_users",
        "delete_radius_user",
        "name",
        "fsdn-cassette-user",
    ),
    (
        GatewayUniFiHotspotService,
        "unifi.hotspot.create_operator",
        {"name": "fsdn-cassette-op", "x_password": "fsdn-cassette-pw-1"},
        "create_hotspot_operator",
        "list_hotspot_operators",
        "delete_hotspot_operator",
        "name",
        "fsdn-cassette-op",
    ),
]


def _rows(answer: Any) -> list[dict[str, Any]]:
    if isinstance(answer, dict):
        answer = answer.get("data", [answer] if "_id" in answer else [])
    return [r for r in answer or [] if isinstance(r, dict)]


@pytest.mark.parametrize(
    ("svc", "feature", "staged", "create", "listing", "delete", "key", "name"),
    TAB_CREATES,
    ids=[row[1] for row in TAB_CREATES],
)
async def test_a_tab_create_reaches_the_console_as_staged(
    svc: type,
    feature: str,
    staged: dict[str, Any],
    create: str,
    listing: str,
    delete: str,
    key: str,
    name: str,
) -> None:
    """Routes and zones are staged as the objects Network 11 takes (lab 2026-12-15)."""
    require_lab_write_target()
    payload, _ = svc.__new__(svc).prepare_staged_change(
        feature=feature, operation="create", payload={"site": SITE, **staged}, target_id=None
    )
    body = GatewayUniFiServiceBase._body(payload)
    cassette = "unifi/write_tab_" + feature.removeprefix("unifi.").replace(".", "_")
    with use_cassette(cassette, verify_ssl=False), apply_window():
        async with await _adapter() as adapter:

            async def named() -> list[dict[str, Any]]:
                return [
                    r for r in _rows(await getattr(adapter, listing)(SITE)) if r.get(key) == name
                ]

            for leftover in await named():
                await getattr(adapter, delete)(SITE, str(leftover["_id"]), force=True)
            assert await named() == []

            await getattr(adapter, create)(SITE, body, force=True)
            [row] = await named()
            for field, value in body.items():
                # Network 11 keeps a port profile's forward as "all"; a password reads
                # masked; RADIUS tunnel numbers are stored as text.
                if field not in ("forward", "x_password"):
                    assert str(row.get(field)) == str(value), field

            await getattr(adapter, delete)(SITE, str(row["_id"]), force=True)
            assert await named() == []


# The v2 objects a one-field PUT cannot change (lab Network 11.1.61): the adapter sends
# the stored object with the change applied. (create, list, update, delete, name key,
# name, the change)
V2_UPDATES = [
    (
        "create_static_dns",
        "list_static_dns",
        "update_static_dns",
        "delete_static_dns",
        "key",
        "fsdn-cassette-v2.lab.invalid",
        {"value": "192.0.2.11"},
    ),
    (
        "create_firewall_zone",
        "list_firewall_zones",
        "update_firewall_zone",
        "delete_firewall_zone",
        "name",
        "fsdn-cassette-v2-zone",
        {"name": "fsdn-cassette-v2-zone-2"},
    ),
    (
        "create_firewall_policy",
        "list_firewall_policies",
        "update_firewall_policy",
        "delete_firewall_policy",
        "name",
        "fsdn-cassette-v2-policy",
        {"enabled": True},
    ),
    (
        "create_nat_rule",
        "list_nat_rules",
        "update_nat_rule",
        "delete_nat_rule",
        "description",
        "fsdn-cassette-v2-nat",
        {"description": "fsdn-cassette-v2-nat-2"},
    ),
]


def _holds(stored: Any, sent: Any) -> bool:
    """The stored value has what was sent; the console adds its own keys to an object."""
    if isinstance(sent, dict):
        return isinstance(stored, dict) and all(_holds(stored.get(k), v) for k, v in sent.items())
    return bool(stored == sent)


def _v2_body(create: str, key: str, name: str, zones: list[dict[str, Any]]) -> dict[str, Any]:
    if create == "create_static_dns":
        return {key: name, "record_type": "A", "value": "192.0.2.10", "enabled": True}
    if create == "create_firewall_zone":
        return {"name": name, "network_ids": []}
    if create == "create_nat_rule":
        return {  # a port forward that is off; the lab console has no WAN to bind it to
            key: name,
            "enabled": False,
            "type": "DNAT",
            "ip_version": "IPV4",
            "protocol": "tcp_udp",
            "ip_address": "192.0.2.50",
            "port": "8080",
            "logging": False,
            "exclude": False,
            "source_filter": {"filter_type": "NONE"},
            "destination_filter": {
                "filter_type": "ADDRESS_AND_PORT",
                "address": "198.51.100.1",
                "port": "8080",
                "invert_address": False,
                "invert_port": False,
            },
        }
    by_key = {z.get("zone_key"): str(z["_id"]) for z in zones}
    return {  # the body the console took (lab 2026-12-15); off, so it never matches
        "name": name,
        "enabled": False,
        "action": "BLOCK",
        "ip_version": "BOTH",
        "protocol": "all",
        "logging": False,
        "index": 10000,
        "schedule": {"mode": "ALWAYS"},
        "create_allow_respond": False,
        "source": {"zone_id": by_key["internal"], "matching_target": "ANY"},
        "destination": {"zone_id": by_key["external"], "matching_target": "ANY"},
    }


@pytest.mark.parametrize(
    ("create", "listing", "update", "delete", "key", "name", "change"),
    V2_UPDATES,
    ids=[row[2] for row in V2_UPDATES],
)
async def test_a_v2_update_changes_one_field_and_keeps_the_rest(
    create: str,
    listing: str,
    update: str,
    delete: str,
    key: str,
    name: str,
    change: dict[str, Any],
) -> None:
    require_lab_write_target()
    with use_cassette(f"unifi/write_v2_{update}", verify_ssl=False), apply_window():
        async with await _adapter() as adapter:

            async def rows() -> list[dict[str, Any]]:
                return _rows(await getattr(adapter, listing)(SITE))

            for leftover in [r for r in await rows() if str(r.get(key, "")).startswith(name)]:
                await getattr(adapter, delete)(SITE, str(leftover["_id"]), force=True)

            zones = _rows(await adapter.list_firewall_zones(SITE))
            body = _v2_body(create, key, name, zones)
            await getattr(adapter, create)(SITE, body, force=True)
            [row] = [r for r in await rows() if r.get(key) == name]
            object_id = str(row["_id"])

            await getattr(adapter, update)(SITE, object_id, change, force=True)
            [after] = [r for r in await rows() if r.get("_id") == object_id]
            for field, value in {**body, **change}.items():
                assert _holds(after.get(field), value), field

            await getattr(adapter, delete)(SITE, object_id, force=True)
            assert [r for r in await rows() if r.get("_id") == object_id] == []


async def test_a_voucher_is_created_and_revoked_on_a_real_console() -> None:
    """The hotspot tab's voucher: a cmd/hotspot command, found again by its note."""
    require_lab_write_target()
    with use_cassette("unifi/write_tab_hotspot_voucher", verify_ssl=False), apply_window():
        async with await _adapter() as adapter:

            async def mine() -> list[dict[str, Any]]:
                vouchers = _rows(await adapter.list_vouchers(SITE))
                return [v for v in vouchers if v.get("note") == "fsdn-cassette"]

            for leftover in await mine():
                await adapter.revoke_voucher(SITE, str(leftover["_id"]), force=True)
            await adapter.create_voucher(
                SITE, count=1, expire_minutes=480, quota=1, note="fsdn-cassette", force=True
            )
            [voucher] = await mine()
            assert (voucher["quota"], voucher["duration"]) == (1, 480)
            await adapter.revoke_voucher(SITE, str(voucher["_id"]), force=True)
            assert await mine() == []
