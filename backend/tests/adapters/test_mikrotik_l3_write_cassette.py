# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik IP, DNS and DHCP writes through the staged appliers, replayed from the REAL lab CHR.

Each scenario drives the service's ``build_applier`` (what
``AdapterStagingService.apply_change`` runs, inside its apply window) against a RouterOS
7.25.2 router, with the payloads the MikroTik tabs send, and reads every step back from
the router's own tables:

``ip_address``: an address added to the loopback and removed (an edit is not offered and is
refused; removing it again is refused by the router). ``ip_pool``: a pool created, its
range changed with the whole form the tab sends, deleted. ``dns_static``: an A, a CNAME and
a TXT record created, the A and the CNAME edited, all three deleted (a CNAME without its
target is refused before the router is contacted; an edit of a record that is not there is
refused by the router). Until 27.01 a CNAME or TXT record could never be created: every
create needed an address. ``dns_settings``: the resolver's cache TTL changed and put back.
``dhcp``: a disabled DHCP server, a static lease on it and a DHCP network created, each
edited, all deleted (a lease without a MAC address is refused first); the lab LAN's own
server and network are untouched.

Everything uses TEST-NET addresses (192.0.2.0/24), the documentation MAC range
(00:00:5E:00:53:xx), names under ``fsdn-cassette.invalid`` and the comment
``fsdn-cassette``; a leftover from an interrupted recording is removed first, and only if
it carries that mark.

RECORD ONLY AGAINST THE DISPOSABLE LAB CHR (VM 1054, 10.250.0.14; recordings do not roll
it back, so every scenario removes what it made). Besides FREESDN_RECORD_FIXTURES=1 and
FREESDN_CASSETTE_DIR (off-repo) it needs FREESDN_RECORD_HOST, FREESDN_RECORD_USERNAME /
_PASSWORD (a RouterOS login) and FREESDN_RECORD_WRITES set to the same host.

Absent cassettes skip (public CI).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.apply_context import apply_window
from app.adapters.mikrotik.client import MikroTikAPIError
from app.services.adapter_mikrotik_dhcp import GatewayMikrotikDHCPService
from app.services.adapter_mikrotik_dns import GatewayMikrotikDNSService
from app.services.adapter_mikrotik_ip import GatewayMikrotikIPService
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import use_cassette

TAG = "fsdn-cassette"
ZONE = "fsdn-cassette.invalid"
MAC = "00:00:5E:00:53:01"  # RFC 7042 documentation range

Apply = Callable[..., Awaitable[Any]]

SERVICES: dict[str, Any] = {
    "ip": GatewayMikrotikIPService,
    "dns": GatewayMikrotikDNSService,
    "dhcp": GatewayMikrotikDHCPService,
}


def _ours(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if str(r.get("comment", "")).startswith(TAG)]


async def _refused(apply: Apply, *args: Any, **kwargs: Any) -> Exception:
    """The applier's refusal: FreeSDN's own (HTTPException) or the router's."""
    with pytest.raises((HTTPException, MikroTikAPIError)) as refused:
        await apply(*args, **kwargs)
    return refused.value


async def ip_address_scenario(client: Any, apply: Apply) -> None:
    for row in _ours(await client.get_ip_addresses()):
        await apply("ip.address", "delete", target=row[".id"])
    await apply(
        "ip.address", "create", {"address": "192.0.2.1/32", "interface": "lo", "comment": TAG}
    )
    [row] = _ours(await client.get_ip_addresses())
    assert (row["address"], row["interface"], row["disabled"]) == ("192.0.2.1/32", "lo", "false")

    refused = await _refused(
        apply, "ip.address", "update", {"address": "192.0.2.2/32"}, target=row[".id"]
    )
    assert isinstance(refused, HTTPException) and refused.status_code == 400

    await apply("ip.address", "delete", target=row[".id"])
    assert _ours(await client.get_ip_addresses()) == []
    refused = await _refused(apply, "ip.address", "delete", target=row[".id"])
    assert isinstance(refused, MikroTikAPIError) and refused.status_code == 404


async def ip_pool_scenario(client: Any, apply: Apply) -> None:
    for row in _ours(await client.get_ip_pools()):
        await apply("ip.pool", "delete", target=row[".id"])
    await apply(
        "ip.pool", "create", {"name": TAG, "ranges": "192.0.2.100-192.0.2.120", "comment": TAG}
    )
    [pool] = _ours(await client.get_ip_pools())
    assert (pool["name"], pool["ranges"]) == (TAG, "192.0.2.100-192.0.2.120")

    # The IP tab's pool edit sends the whole form.
    form = {"name": TAG, "ranges": "192.0.2.100-192.0.2.150", "comment": TAG}
    await apply("ip.pool", "update", form, target=pool[".id"])
    [pool] = _ours(await client.get_ip_pools())
    assert pool["ranges"] == "192.0.2.100-192.0.2.150"

    await apply("ip.pool", "delete", target=pool[".id"])
    assert _ours(await client.get_ip_pools()) == []


async def dns_static_scenario(client: Any, apply: Apply) -> None:
    for row in _ours(await client.get_dns_static_entries()):
        await apply("dns.static", "delete", target=row[".id"])

    # A CNAME without its target is refused before the router is contacted.
    refused = await _refused(
        apply, "dns.static", "create", {"name": f"x.{ZONE}", "type": "CNAME", "comment": TAG}
    )
    assert isinstance(refused, HTTPException) and refused.status_code == 400

    # What the DNS tab sends for each type: name and type, the type's value, ttl, comment.
    records = {
        "A": {"name": f"a.{ZONE}", "type": "A", "address": "192.0.2.5", "ttl": "1h"},
        "CNAME": {"name": f"c.{ZONE}", "type": "CNAME", "cname": f"a.{ZONE}"},
        "TXT": {"name": f"t.{ZONE}", "type": "TXT", "text": "fsdn cassette"},
    }
    for payload in records.values():
        await apply("dns.static", "create", {**payload, "comment": TAG})

    async def by_name() -> dict[str, dict[str, Any]]:
        return {r["name"]: r for r in _ours(await client.get_dns_static_entries())}

    rows = await by_name()
    assert sorted(rows) == [f"a.{ZONE}", f"c.{ZONE}", f"t.{ZONE}"]
    a, c, t = rows[f"a.{ZONE}"], rows[f"c.{ZONE}"], rows[f"t.{ZONE}"]
    assert (a.get("type", "A"), a["address"], a["ttl"]) == ("A", "192.0.2.5", "1h")
    assert (c["type"], c["cname"]) == ("CNAME", f"a.{ZONE}")
    assert "address" not in c
    assert (t["type"], t["text"]) == ("TXT", "fsdn cassette")

    await apply(
        "dns.static",
        "update",
        {**records["A"], "address": "192.0.2.6", "comment": TAG},
        target=a[".id"],
    )
    await apply(
        "dns.static",
        "update",
        {**records["CNAME"], "cname": f"t.{ZONE}", "comment": TAG},
        target=c[".id"],
    )
    rows = await by_name()
    assert rows[f"a.{ZONE}"]["address"] == "192.0.2.6"
    assert rows[f"c.{ZONE}"]["cname"] == f"t.{ZONE}"

    # No ownership check on this path: an edit of a record that is not there is
    # refused by the router, and FreeSDN reports it.
    refused = await _refused(apply, "dns.static", "update", {"ttl": "2h"}, target="*FFFFF")
    assert isinstance(refused, MikroTikAPIError) and refused.status_code == 404

    for row in (await by_name()).values():
        await apply("dns.static", "delete", target=row[".id"])
    assert await by_name() == {}


async def dns_settings_scenario(client: Any, apply: Apply) -> None:
    before = (await client.get_dns_settings())["cache-max-ttl"]
    changed = "5d" if before == "6d" else "6d"
    await apply("dns.settings", "update", {"cache-max-ttl": changed})
    assert (await client.get_dns_settings())["cache-max-ttl"] == changed
    await apply("dns.settings", "update", {"cache-max-ttl": before})
    assert (await client.get_dns_settings())["cache-max-ttl"] == before


async def dhcp_scenario(client: Any, apply: Apply) -> None:
    for row in _ours(await client.get_dhcp_leases()):
        await apply("dhcp.lease_static", "delete", target=row[".id"])
    for row in _ours(await client.get_dhcp_networks()):
        await apply("dhcp.network", "delete", target=row[".id"])
    for row in _ours(await client.get_dhcp_servers()):
        await apply("dhcp.server", "delete", target=row[".id"])
    servers_before = await client.get_dhcp_servers()
    networks_before = await client.get_dhcp_networks()

    # A server that never serves: disabled, on the lab WAN, with no pool of its own.
    await apply(
        "dhcp.server",
        "create",
        {
            "name": TAG,
            "interface": "ether1",
            "address-pool": "static-only",
            "lease-time": "10m",
            "comment": TAG,
            "disabled": "true",
        },
    )
    [server] = _ours(await client.get_dhcp_servers())
    assert (server["name"], server["interface"], server["disabled"]) == (TAG, "ether1", "true")
    assert server["lease-time"] == "10m"

    refused = await _refused(
        apply, "dhcp.lease_static", "create", {"address": "192.0.2.50", "server": TAG}
    )
    assert isinstance(refused, HTTPException) and refused.status_code == 400
    lease_form = {"address": "192.0.2.50", "mac-address": MAC, "server": TAG, "comment": TAG}
    await apply("dhcp.lease_static", "create", lease_form)
    [lease] = _ours(await client.get_dhcp_leases())
    assert (lease["address"], lease["mac-address"].upper(), lease["server"]) == (
        "192.0.2.50",
        MAC,
        TAG,
    )
    assert lease["dynamic"] == "false"

    await apply(
        "dhcp.network",
        "create",
        {
            "address": "192.0.2.0/24",
            "gateway": "192.0.2.1",
            "dns-server": "192.0.2.53",
            "comment": TAG,
        },
    )
    [network] = _ours(await client.get_dhcp_networks())
    assert (network["address"], network["gateway"], network["dns-server"]) == (
        "192.0.2.0/24",
        "192.0.2.1",
        "192.0.2.53",
    )

    # The DHCP tab's edits send the whole form (the network has no form: API only).
    await apply(
        "dhcp.server",
        "update",
        {"name": TAG, "interface": "ether1", "lease-time": "20m", "comment": TAG},
        target=server[".id"],
    )
    await apply(
        "dhcp.lease_static", "update", {**lease_form, "address": "192.0.2.51"}, target=lease[".id"]
    )
    await apply("dhcp.network", "update", {"dns-server": "192.0.2.54"}, target=network[".id"])
    [server] = _ours(await client.get_dhcp_servers())
    assert (server["lease-time"], server["disabled"]) == ("20m", "true")
    [lease] = _ours(await client.get_dhcp_leases())
    assert lease["address"] == "192.0.2.51"
    [network] = _ours(await client.get_dhcp_networks())
    assert (network["dns-server"], network["gateway"]) == ("192.0.2.54", "192.0.2.1")

    await apply("dhcp.lease_static", "delete", target=lease[".id"])
    await apply("dhcp.network", "delete", target=network[".id"])
    await apply("dhcp.server", "delete", target=server[".id"])
    assert _ours(await client.get_dhcp_leases()) == []
    assert await client.get_dhcp_networks() == networks_before
    assert await client.get_dhcp_servers() == servers_before


SCENARIOS: list[tuple[str, Callable[[Any, Apply], Awaitable[None]]]] = [
    ("ip_address", ip_address_scenario),
    ("ip_pool", ip_pool_scenario),
    ("dns_static", dns_static_scenario),
    ("dns_settings", dns_settings_scenario),
    ("dhcp", dhcp_scenario),
]


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_l3_staged_writes_replay(name: str, scenario: Any) -> None:
    require_lab_write_target()
    with use_cassette(f"mikrotik/write_{name}_staged", verify_ssl=False):
        async with await cassette_adapter(
            "mikrotik",
            host="mikrotik.invalid",
            username="replay",
            password="replay",
            port=443,
            use_ssl=True,
            verify_ssl=False,
        ) as adapter:
            client = adapter._api
            services: dict[str, Any] = {}
            for group, cls in SERVICES.items():
                svc = cls.__new__(cls)
                svc._resolve_controller_or_gateway = AsyncMock(return_value=SimpleNamespace())
                svc._get_client = AsyncMock(return_value=client)
                services[group] = svc

            async def apply(
                feature: str, operation: str, payload: Any = None, target: str | None = None
            ) -> Any:
                change = SimpleNamespace(
                    controller_id=uuid4(),
                    organization_id=uuid4(),
                    feature=f"mikrotik.{feature}",
                    operation=operation,
                    payload=payload,
                    target_id=target,
                )
                svc = services[feature.split(".", 1)[0]]
                return await svc.build_applier(change)(change)

            with apply_window():
                await scenario(client, apply)
