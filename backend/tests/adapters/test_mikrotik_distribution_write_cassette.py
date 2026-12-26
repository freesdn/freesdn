# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The VLAN distribution's MikroTik steps, from the REAL lab CHR.

Each scenario calls the adapter as ``DistributionService`` does (the same methods and
parameters) and reads every step back from the router's own tables:

``brain``: the brain's VLAN interface (named after the VLAN, with its gateway address),
its DHCP scope on ``vlan<id>`` (the engine's name for the brain's VLAN interface; the
router's interface carries the VLAN's own name) and its subnet address list, then the
retraction in the engine's order. An address someone added to that interface goes with
it: RouterOS keeps an address whose interface was deleted, as an invalid entry.
``limb``: a limb's bridge VLAN entry, created, created again (reported as there before,
so the undo leaves it), deleted by its tag as the VLAN page sends it (text), and deleted
again (already absent). ``suppress``: a limb's own DHCP server on the VLAN switched off,
not deleted. ``router``: a limb's VLAN on the CHR without a bridge, on its LAN port.
``removed``: the brain's VLAN interface removed by hand, made again and undone (E1539).

The CHR has no bridge of its own; the other scenarios add an empty one (``fsdn-cassette-br``),
as a MikroTik router has its ``bridge``, so the VLAN goes there and not on ether1, the
port FreeSDN reaches the router through. VLAN 3999, TEST-NET addresses, no traffic.

Everything carries the name or comment ``fsdn-cassette`` (or the distribution's own
``FreeSdn_*`` names for VLAN 3999); a leftover from an interrupted recording is removed
first, and every scenario removes what it made, also when it fails.

RECORD ONLY AGAINST THE DISPOSABLE LAB CHR (VM 1054, 10.250.0.14; recordings do not roll
it back). Besides FREESDN_RECORD_FIXTURES=1 and FREESDN_CASSETTE_DIR (off-repo) it needs
FREESDN_RECORD_HOST, FREESDN_RECORD_USERNAME / _PASSWORD (a RouterOS login) and
FREESDN_RECORD_WRITES set to the same host. Absent cassettes skip (public CI).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import pytest

from app.adapters.apply_context import apply_window
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import use_cassette

TAG = "fsdn-cassette"
BRIDGE = f"{TAG}-br"
VLAN_ID = 3999
ENGINE_IFACE = f"vlan{VLAN_ID}"  # what DistributionService calls the brain's VLAN interface
ALIAS = f"FreeSdn_VLAN{VLAN_ID}_net"
POOL, SERVER = f"FreeSdn_{ENGINE_IFACE}_pool", f"FreeSdn_{ENGINE_IFACE}"
OTHER_ADDRESS = "198.51.100.1/24"  # TEST-NET-2, added by "someone else"


async def _clear(client: Any) -> None:
    """Remove what a recording left: only rows carrying the mark or the VLAN 3999 names."""
    for row in await client.get_dhcp_servers():
        if row.get("name") in (SERVER, f"{TAG}-dhcp"):
            await client.delete_dhcp_server(row[".id"])
    for row in await client.get_dhcp_networks():
        comment = str(row.get("comment", ""))
        if TAG in comment or (comment.startswith("FreeSdn") and ENGINE_IFACE in comment):
            await client.delete_dhcp_network(row[".id"])
    for row in await client.get_ip_pools():
        if row.get("name") in (POOL, f"{TAG}-pool"):
            await client.delete_ip_pool(row[".id"])
    for row in await client.get_firewall_address_lists():
        if row.get("list") == ALIAS:
            await client.delete_firewall_address_list(row[".id"])
    ours = [
        v
        for v in await client.get_vlan_interfaces()
        if str(v.get("name", "")).startswith(TAG) or TAG in str(v.get("comment", ""))
    ]
    names = {v.get("name") for v in ours}
    for row in await client.get_ip_addresses():
        # On an interface that is gone the row names its old id (``*A``).
        lost = row.get("address") == "192.0.2.1/24" and str(row.get("interface")).startswith("*")
        if row.get("interface") in names or TAG in str(row.get("comment", "")) or lost:
            await client.delete_ip_address(row[".id"])
    for v in ours:
        await client.delete_vlan_interface(v[".id"])
    for row in await client.get_bridge_vlans():
        if row.get("bridge") == BRIDGE:
            await client.delete_bridge_vlan(row[".id"])
    for row in await client.get_bridge_interfaces():
        if row.get("name") == BRIDGE:
            await client.delete_bridge_interface(row[".id"])


async def _with_bridge(client: Any, body: Callable[[], Awaitable[None]]) -> None:
    await _clear(client)
    assert await client.get_bridge_interfaces() == [], "the lab CHR has a bridge of its own"
    await client.add_bridge_interface({"name": BRIDGE, "comment": TAG})
    try:
        await body()
    finally:
        await _clear(client)
    assert await client.get_bridge_interfaces() == []


async def brain_scenario(adapter: Any) -> None:
    client = adapter._api

    async def vlan_rows() -> list[dict[str, Any]]:
        return [v for v in await client.get_vlan_interfaces() if v.get("vlan-id") == "3999"]

    async def addresses_on(name: str) -> list[str]:
        rows = await client.get_ip_addresses()
        return sorted(str(r["address"]) for r in rows if r.get("interface") == name)

    async def scope_rows() -> list[dict[str, Any]]:
        result = await adapter.get_dhcp_scopes()
        assert result.success, result.error
        return [s for s in result.data["scopes"] if s["name"] == SERVER]

    async def body() -> None:
        made = await adapter.create_vlan_interface(
            vlan_id=VLAN_ID,
            name=TAG,
            subnet="192.0.2.0/24",
            gateway_ip="192.0.2.1",
            description=f"[FreeSdn:managed] {TAG}",
        )
        assert made.success, made.error
        assert (made.data["interface_name"], made.data["parent"]) == (TAG, BRIDGE)
        [vlan] = await vlan_rows()
        assert (vlan["name"], vlan["interface"]) == (TAG, BRIDGE)
        assert await addresses_on(TAG) == ["192.0.2.1/24"]

        scope = await adapter.create_dhcp_scope(
            interface=ENGINE_IFACE,
            range_start="192.0.2.100",
            range_end="192.0.2.150",
            gateway="192.0.2.1",
            subnet="192.0.2.0/24",
        )
        assert scope.success, scope.error
        [server] = [s for s in await client.get_dhcp_servers() if s.get("name") == SERVER]
        assert (server["interface"], server["address-pool"]) == (TAG, POOL)
        [pool] = [p for p in await client.get_ip_pools() if p.get("name") == POOL]
        assert pool["ranges"] == "192.0.2.100-192.0.2.150"
        [network] = [
            n for n in await client.get_dhcp_networks() if n.get("address") == "192.0.2.0/24"
        ]
        assert network["gateway"] == "192.0.2.1"
        # The drift checks know the scope by the engine's name for the interface.
        [row] = await scope_rows()
        assert (row["interface"], row["names"], row["enabled"]) == (
            TAG,
            [SERVER, TAG, ENGINE_IFACE],
            True,
        )
        assert (row["range_start"], row["range_end"]) == ("192.0.2.100", "192.0.2.150")

        # Someone removes only the server on the router (Winbox "remove"): the scope
        # is missing to the drift check, and the scope made again takes up the pool
        # and network left behind. RouterOS refused a second pool of the name.
        await client.delete_dhcp_server(server[".id"])
        assert await scope_rows() == []
        again = await adapter.create_dhcp_scope(
            interface=ENGINE_IFACE,
            range_start="192.0.2.100",
            range_end="192.0.2.150",
            gateway="192.0.2.1",
            subnet="192.0.2.0/24",
        )
        assert again.success, again.error
        assert again.data["reused"] == ["pool", "network"]
        [row] = await scope_rows()
        assert (row["interface"], row["enabled"]) == (TAG, True)
        assert len([p for p in await client.get_ip_pools() if p.get("name") == POOL]) == 1
        networks = await client.get_dhcp_networks()
        assert len([n for n in networks if n.get("address") == "192.0.2.0/24"]) == 1

        subnet = await adapter.create_alias(
            name=ALIAS,
            type="network",
            members=["192.0.2.0/24"],
            description=f"[FreeSdn:managed] {TAG} subnet",
        )
        assert subnet.success, subnet.error
        entries = [e for e in await client.get_firewall_address_lists() if e.get("list") == ALIAS]
        assert [e["address"] for e in entries] == ["192.0.2.0/24"]

        await client.add_ip_address(OTHER_ADDRESS, TAG, comment=TAG)
        assert await addresses_on(TAG) == ["192.0.2.1/24", OTHER_ADDRESS]

        # The engine's retraction, in its order.
        alias_gone = await adapter.delete_alias(name=ALIAS)
        assert alias_gone.success and alias_gone.data["entries_deleted"] == 1, alias_gone
        scope_gone = await adapter.delete_dhcp_scope(ENGINE_IFACE)
        assert scope_gone.success, scope_gone.error
        assert sorted(d["kind"] for d in scope_gone.data["deleted"]) == [
            "network",
            "pool",
            "server",
        ], scope_gone.data
        assert scope_gone.data["failure_count"] == 0
        vlan_gone = await adapter.delete_vlan_interface(vlan_id=VLAN_ID)
        assert vlan_gone.success, vlan_gone.error
        assert vlan_gone.data["addresses_deleted"] == 2

        assert await vlan_rows() == []
        left = [
            r
            for r in await client.get_ip_addresses()
            if str(r["address"]).startswith(("192.0.2.", "198.51.100."))
        ]
        assert left == [], "an address outlived its interface"
        assert [s for s in await client.get_dhcp_servers() if s.get("name") == SERVER] == []
        assert await scope_rows() == []
        assert [p for p in await client.get_ip_pools() if p.get("name") == POOL] == []
        assert [
            n for n in await client.get_dhcp_networks() if n.get("address") == "192.0.2.0/24"
        ] == []
        assert [
            e for e in await client.get_firewall_address_lists() if e.get("list") == ALIAS
        ] == []

        again = await adapter.delete_vlan_interface(vlan_id=VLAN_ID)
        assert again.success and again.data["already_absent"], again

    await _with_bridge(client, body)


async def limb_scenario(adapter: Any) -> None:
    client = adapter._api

    async def entries() -> list[dict[str, Any]]:
        return [b for b in await client.get_bridge_vlans() if b.get("bridge") == BRIDGE]

    async def body() -> None:
        made = await adapter.create_vlan(vlan_id=VLAN_ID, name=TAG)
        assert made.success, made.error
        assert (made.data["bridge"], made.data.get("already_existed")) == (BRIDGE, None)
        [entry] = await entries()
        assert (entry["vlan-ids"], entry["comment"]) == ("3999", TAG)

        again = await adapter.create_vlan(vlan_id=VLAN_ID, name=TAG)
        assert again.success and again.data["already_existed"], again
        assert len(await entries()) == 1

        gone = await adapter.delete_vlan("3999")  # the VLAN page sends the tag as text
        assert gone.success, gone.error
        assert gone.data["matched_spec"] == "3999"
        assert await entries() == []

        absent = await adapter.delete_vlan(VLAN_ID)
        assert absent.success and absent.data["already_absent"], absent

    await _with_bridge(client, body)


async def suppress_scenario(adapter: Any) -> None:
    """A limb that serves DHCP on the VLAN itself: the distribution switches it off."""
    client = adapter._api

    async def server() -> dict[str, Any]:
        [row] = [s for s in await client.get_dhcp_servers() if s.get("name") == f"{TAG}-dhcp"]
        return row

    async def body() -> None:
        await client.add_vlan_interface(TAG, VLAN_ID, BRIDGE, comment=TAG)
        await client.add_ip_address("192.0.2.1/24", TAG, comment=TAG)
        await client.add_ip_pool(f"{TAG}-pool", "192.0.2.100-192.0.2.150")
        await client.add_dhcp_server(
            {"name": f"{TAG}-dhcp", "interface": TAG, "address-pool": f"{TAG}-pool"}
        )
        assert (await server())["disabled"] == "false"

        suppressed = await adapter.suppress_dhcp(vlan_id=VLAN_ID)
        assert suppressed.success, suppressed.error
        assert suppressed.data["interface"] == TAG
        assert (await server())["disabled"] == "true"  # switched off, still there

    await _with_bridge(client, body)


async def removed_scenario(adapter: Any) -> None:
    """Someone removes the brain's VLAN interface on the router. RouterOS keeps its address
    and DHCP server, on an interface that is gone; a distribution puts both onto the
    interface it makes again, and an undo takes them when the interface is gone again."""
    client = adapter._api

    async def make() -> Any:
        made = await adapter.create_vlan_interface(
            vlan_id=VLAN_ID, name=TAG, subnet="192.0.2.0/24", gateway_ip="192.0.2.1"
        )
        assert made.success, made.error
        scope = await adapter.create_dhcp_scope(
            interface=ENGINE_IFACE,
            range_start="192.0.2.100",
            range_end="192.0.2.150",
            gateway="192.0.2.1",
            subnet="192.0.2.0/24",
        )
        assert scope.success, scope.error
        return scope.data

    async def remove_by_hand() -> str:
        [vlan] = [v for v in await client.get_vlan_interfaces() if v.get("vlan-id") == "3999"]
        await client.delete_vlan_interface(vlan[".id"])
        return str(vlan[".id"])

    async def where() -> tuple[list[str], list[str], list[bool]]:
        """The interfaces of the VLAN's address and DHCP server; whether the scope runs."""
        addresses = [r for r in await client.get_ip_addresses() if r["address"] == "192.0.2.1/24"]
        servers = [s for s in await client.get_dhcp_servers() if s.get("name") == SERVER]
        scopes = (await adapter.get_dhcp_scopes()).data["scopes"]
        return (
            [str(r["interface"]) for r in addresses],
            [str(s["interface"]) for s in servers],
            [s["enabled"] for s in scopes if s["name"] == SERVER],
        )

    async def body() -> None:
        await make()
        assert await where() == ([TAG], [TAG], [True])
        old = await remove_by_hand()
        assert await where() == ([old], [old], [False])

        assert (await make())["reused"] == ["pool", "network", "server"]
        assert await where() == ([TAG], [TAG], [True])

        old = await remove_by_hand()
        scope_gone = await adapter.delete_dhcp_scope(ENGINE_IFACE)
        assert scope_gone.success, scope_gone.error
        kinds = sorted(d["kind"] for d in scope_gone.data["deleted"])
        assert kinds == ["network", "pool", "server"], scope_gone.data
        vlan_gone = await adapter.delete_vlan_interface(VLAN_ID, iface_id=old, parent=BRIDGE)
        assert vlan_gone.success, vlan_gone.error
        assert vlan_gone.data["addresses_deleted"] == 1
        assert await where() == ([], [], [])
        assert [p for p in await client.get_ip_pools() if p.get("name") == POOL] == []

    await _with_bridge(client, body)


async def router_scenario(adapter: Any) -> None:
    """A router with no bridge, as the lab CHR is: a limb's VLAN goes on its LAN port,
    ether2, and not on ether1, the port with the default route that FreeSDN reaches it
    through (the first running port before fed316ce1)."""
    client = adapter._api

    async def ours() -> list[dict[str, Any]]:
        return [v for v in await client.get_vlan_interfaces() if v.get("vlan-id") == "3999"]

    async def body() -> None:
        assert await client.get_bridge_interfaces() == [], "the lab CHR has a bridge of its own"
        [default] = [
            r
            for r in await client.get_routes()
            if r.get("dst-address") == "0.0.0.0/0" and r.get("active") == "true"
        ]
        assert str(default["immediate-gw"]).endswith("%ether1")

        made = await adapter.create_vlan(vlan_id=VLAN_ID, name=TAG)
        assert made.success, made.error
        [vlan] = await ours()
        assert (vlan["name"], vlan["interface"]) == (TAG, "ether2")

        gone = await adapter.delete_vlan(VLAN_ID)
        assert gone.success, gone.error
        assert await ours() == []

    await _clear(client)
    try:
        await body()
    finally:
        await _clear(client)


Scenario = Callable[[Any], Awaitable[None]]
SCENARIOS: list[tuple[str, Scenario]] = [
    ("brain", brain_scenario),
    ("limb", limb_scenario),
    ("suppress", suppress_scenario),
    ("router", router_scenario),
    ("removed", removed_scenario),
]


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_distribution_steps_replay(name: str, scenario: Scenario) -> None:
    require_lab_write_target()
    with use_cassette(f"mikrotik/write_distribution_{name}", verify_ssl=False):
        async with await cassette_adapter(
            "mikrotik",
            host="mikrotik.invalid",
            username="replay",
            password="replay",
            port=443,
            use_ssl=True,
            verify_ssl=False,
        ) as adapter:
            with apply_window():
                await scenario(adapter)
