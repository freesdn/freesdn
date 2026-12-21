# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik PPP and routing writes through the staged appliers, replayed from the REAL lab CHR.

Each scenario drives the service's ``build_applier`` (what
``AdapterStagingService.apply_change`` runs, inside its apply window) against a RouterOS
7.25.2 router and reads every step back from the router's own tables:

``ppp``: a PPP profile, a PPPoE account using it, a disabled PPPoE server and a disabled
PPPoE client on the empty lab LAN port, each created, changed and deleted; FreeSDN's own
reads never show the account's or the client's password; an edit without a target is
refused before the router, a delete of a missing account by the router. ``static_route``:
a route created with the IP tab's form, edited with the whole form, a second one through an
interface gateway, both deleted; the router's own routes are untouched. ``ospf``: a disabled
OSPF instance, an area, an area range and an interface template, each created, the editable
ones changed (an area range has no edit: refused before the router), all deleted. Until
27.01 area ranges were read and written at a menu RouterOS does not have, so none ever
showed and none could be made. ``bgp``: a BGP template, a BGP instance and a disabled
connection using both, each created, changed and deleted; the router's ``default`` template
is untouched. This RouterOS refuses a connection without an instance, and until 27.01
FreeSDN could neither list nor make one, so no BGP peer could be set up through it.

Everything uses documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24),
private AS numbers and names or comments starting ``fsdn-cassette``; a leftover from an
interrupted recording is removed first, and only if it carries that mark. The PPP password is
a throwaway the recording stores as REDACTED; the account is deleted by the test.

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
from app.services.adapter_mikrotik_ppp import GatewayMikrotikPppService
from app.services.adapter_mikrotik_routing import GatewayMikrotikRoutingService
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import use_cassette

TAG = "fsdn-cassette"
LAN = "ether2"  # the lab LAN port: no clients
THROWAWAY = "fsdn-cassette-throwaway"  # stored REDACTED; the account is deleted by the test

Apply = Callable[..., Awaitable[Any]]

SERVICES: dict[str, Any] = {
    "ppp": GatewayMikrotikPppService,
    "routing": GatewayMikrotikRoutingService,
}


def _ours(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        r
        for r in rows
        if any(str(r.get(k, "")).startswith(TAG) for k in ("comment", "name", "service-name"))
    ]


def _ids(rows: list[dict[str, Any]]) -> list[str]:
    return sorted(str(r[".id"]) for r in rows)


def _service(cls: Any, client: Any) -> Any:
    svc = cls.__new__(cls)
    svc._resolve_controller_or_gateway = AsyncMock(return_value=SimpleNamespace())
    svc._get_client = AsyncMock(return_value=client)
    return svc


async def _refused(apply: Apply, *args: Any, **kwargs: Any) -> int:
    """The applier's refusal, FreeSDN's own (HTTPException) or the router's: its status."""
    with pytest.raises((HTTPException, MikroTikAPIError)) as refused:
        await apply(*args, **kwargs)
    return int(refused.value.status_code or 0)


async def ppp_scenario(client: Any, apply: Apply) -> None:
    for feature, rows in (
        ("ppp.pppoe_client", await client.get_pppoe_clients()),
        ("ppp.pppoe_server", await client.get_pppoe_servers()),
        ("ppp.secret", await client.get_ppp_secrets()),
        ("ppp.profile", await client.get_ppp_profiles()),
    ):
        for row in _ours(rows):
            await apply(feature, "delete", target=row[".id"])
    profiles_before = _ids(await client.get_ppp_profiles())
    profile_name, user = f"{TAG}-profile", f"{TAG}-user"

    await apply("ppp.profile", "create", {"name": profile_name, "rate-limit": "1M/2M"})
    [profile] = _ours(await client.get_ppp_profiles())
    assert (profile["name"], profile["rate-limit"]) == (profile_name, "1M/2M")
    await apply("ppp.profile", "update", {"rate-limit": "2M/4M"}, target=profile[".id"])
    [profile] = _ours(await client.get_ppp_profiles())
    assert profile["rate-limit"] == "2M/4M"

    await apply(
        "ppp.secret",
        "create",
        {
            "name": user,
            "password": THROWAWAY,
            "service": "pppoe",
            "profile": profile_name,
            "remote-address": "192.0.2.10",
            "comment": TAG,
        },
    )
    [secret] = _ours(await client.get_ppp_secrets())
    assert (secret["service"], secret["profile"], secret["remote-address"]) == (
        "pppoe",
        profile_name,
        "192.0.2.10",
    )
    await apply("ppp.secret", "update", {"remote-address": "192.0.2.11"}, target=secret[".id"])
    [secret] = _ours(await client.get_ppp_secrets())
    assert secret["remote-address"] == "192.0.2.11"
    assert await _refused(apply, "ppp.secret", "update", {"remote-address": "192.0.2.12"}) == 400

    await apply(
        "ppp.pppoe_server",
        "create",
        {
            "service-name": TAG,
            "interface": LAN,
            "default-profile": profile_name,
            "one-session-per-host": "yes",
            "disabled": "yes",
        },
    )
    [server] = _ours(await client.get_pppoe_servers())
    assert (server["interface"], server["default-profile"], server["disabled"]) == (
        LAN,
        profile_name,
        "true",
    )
    await apply("ppp.pppoe_server", "update", {"default-profile": "default"}, target=server[".id"])
    [server] = _ours(await client.get_pppoe_servers())
    assert server["default-profile"] == "default"

    await apply(
        "ppp.pppoe_client",
        "create",
        {
            "name": f"{TAG}-out",
            "interface": LAN,
            "user": user,
            "password": THROWAWAY,
            "add-default-route": "no",
            "use-peer-dns": "no",
            "disabled": "yes",
            "comment": TAG,
        },
    )
    [pppoe] = _ours(await client.get_pppoe_clients())
    assert (pppoe["interface"], pppoe["user"], pppoe["disabled"]) == (LAN, user, "true")
    await apply("ppp.pppoe_client", "update", {"max-mtu": "1400"}, target=pppoe[".id"])
    [pppoe] = _ours(await client.get_pppoe_clients())
    assert pppoe["max-mtu"] == "1400"

    # What FreeSDN shows of them carries no password.
    svc = _service(GatewayMikrotikPppService, client)
    shown = [
        (await svc.list_secrets(uuid4(), uuid4()))["items"],
        (await svc.list_pppoe_clients(uuid4(), uuid4()))["items"],
    ]
    assert THROWAWAY not in repr(shown)

    await apply("ppp.pppoe_client", "delete", target=pppoe[".id"])
    await apply("ppp.pppoe_server", "delete", target=server[".id"])
    await apply("ppp.secret", "delete", target=secret[".id"])
    assert await _refused(apply, "ppp.secret", "delete", target=secret[".id"]) == 404
    await apply("ppp.profile", "delete", target=profile[".id"])
    assert _ours(await client.get_pppoe_clients()) == []
    assert _ours(await client.get_pppoe_servers()) == []
    assert _ours(await client.get_ppp_secrets()) == []
    assert _ids(await client.get_ppp_profiles()) == profiles_before


async def static_route_scenario(client: Any, apply: Apply) -> None:
    for row in _ours(await client.get_routes()):
        await apply("routing.static_route", "delete", target=row[".id"])
    before = _ids(await client.get_routes())

    # The IP tab's form: destination, gateway, distance, comment.
    form = {"dst-address": "198.51.100.0/24", "gateway": "10.251.4.2", "distance": "1"}
    await apply("routing.static_route", "create", {**form, "comment": TAG})
    [route] = _ours(await client.get_routes())
    assert (route["dst-address"], route["gateway"], route["distance"]) == (
        "198.51.100.0/24",
        "10.251.4.2",
        "1",
    )
    # Its edit sends the whole form.
    await apply(
        "routing.static_route",
        "update",
        {**form, "gateway": "10.251.4.3", "distance": "5", "comment": TAG},
        target=route[".id"],
    )
    [route] = _ours(await client.get_routes())
    assert (route["gateway"], route["distance"]) == ("10.251.4.3", "5")

    # A gateway may be an interface (the tab says so).
    await apply(
        "routing.static_route",
        "create",
        {"dst-address": "203.0.113.0/24", "gateway": LAN, "comment": TAG},
    )
    rows = _ours(await client.get_routes())
    assert {r["dst-address"]: r["gateway"] for r in rows} == {
        "198.51.100.0/24": "10.251.4.3",
        "203.0.113.0/24": LAN,
    }

    for row in rows:
        await apply("routing.static_route", "delete", target=row[".id"])
    assert await _refused(apply, "routing.static_route", "delete", target=route[".id"]) == 404
    assert _ids(await client.get_routes()) == before


async def ospf_scenario(client: Any, apply: Apply) -> None:
    for feature, rows in (
        ("routing.ospf_interface_template", await client.get_ospf_interface_templates()),
        ("routing.ospf_area_range", await client.get_ospf_area_ranges()),
        ("routing.ospf_area", await client.get_ospf_areas()),
        ("routing.ospf_instance", await client.get_ospf_instances()),
    ):
        for row in _ours(rows):
            await apply(feature, "delete", target=row[".id"])
    instance_name, area_name = f"{TAG}-ospf", f"{TAG}-area"

    await apply(
        "routing.ospf_instance",
        "create",
        {"name": instance_name, "version": "2", "disabled": "yes", "comment": TAG},
    )
    [instance] = _ours(await client.get_ospf_instances())
    assert (instance["name"], instance["version"], instance["disabled"]) == (
        instance_name,
        "2",
        "true",
    )
    await apply(
        "routing.ospf_instance", "update", {"redistribute": "connected"}, target=instance[".id"]
    )
    [instance] = _ours(await client.get_ospf_instances())
    assert instance["redistribute"] == "connected"

    await apply(
        "routing.ospf_area",
        "create",
        {"name": area_name, "instance": instance_name, "area-id": "0.0.0.1", "comment": TAG},
    )
    [area] = _ours(await client.get_ospf_areas())
    assert (area["instance"], area["area-id"], area["type"]) == (
        instance_name,
        "0.0.0.1",
        "default",
    )
    await apply("routing.ospf_area", "update", {"type": "stub"}, target=area[".id"])
    [area] = _ours(await client.get_ospf_areas())
    assert area["type"] == "stub"

    await apply(
        "routing.ospf_area_range",
        "create",
        {"area": area_name, "prefix": "198.51.100.0/24", "advertise": "yes", "comment": TAG},
    )
    [area_range] = _ours(await client.get_ospf_area_ranges())
    assert (area_range["area"], area_range["prefix"]) == (area_name, "198.51.100.0/24")
    assert (
        await _refused(
            apply, "routing.ospf_area_range", "update", {"cost": "5"}, target=area_range[".id"]
        )
        == 400
    )

    await apply(
        "routing.ospf_interface_template",
        "create",
        {"area": area_name, "interfaces": LAN, "cost": "10", "comment": TAG},
    )
    [template] = _ours(await client.get_ospf_interface_templates())
    assert (template["area"], template["interfaces"], template["cost"]) == (area_name, LAN, "10")
    await apply("routing.ospf_interface_template", "update", {"cost": "20"}, target=template[".id"])
    [template] = _ours(await client.get_ospf_interface_templates())
    assert template["cost"] == "20"

    await apply("routing.ospf_interface_template", "delete", target=template[".id"])
    await apply("routing.ospf_area_range", "delete", target=area_range[".id"])
    await apply("routing.ospf_area", "delete", target=area[".id"])
    await apply("routing.ospf_instance", "delete", target=instance[".id"])
    assert await client.get_ospf_interface_templates() == []
    assert await client.get_ospf_area_ranges() == []
    assert await client.get_ospf_areas() == []
    assert await client.get_ospf_instances() == []


async def bgp_scenario(client: Any, apply: Apply) -> None:
    for feature, rows in (
        ("routing.bgp_connection", await client.get_bgp_connections()),
        ("routing.bgp_instance", await client.get_bgp_instances()),
        ("routing.bgp_template", await client.get_bgp_templates()),
    ):
        for row in _ours(rows):
            await apply(feature, "delete", target=row[".id"])
    templates_before = await client.get_bgp_templates()
    instances_before = await client.get_bgp_instances()
    template_name, instance_name = f"{TAG}-tmpl", f"{TAG}-bgp"

    await apply(
        "routing.bgp_template",
        "create",
        {"name": template_name, "as": "64512", "hold-time": "1m", "comment": TAG},
    )
    [template] = _ours(await client.get_bgp_templates())
    assert (template["as"], template["hold-time"]) == ("64512", "1m")
    await apply("routing.bgp_template", "update", {"hold-time": "2m"}, target=template[".id"])
    [template] = _ours(await client.get_bgp_templates())
    assert template["hold-time"] == "2m"

    # This RouterOS refuses a connection without an instance ("missing =instance="), and
    # before 27.01 FreeSDN could neither list nor make one.
    await apply(
        "routing.bgp_instance",
        "create",
        {"name": instance_name, "as": "64512", "router-id": "192.0.2.1", "comment": TAG},
    )
    [instance] = _ours(await client.get_bgp_instances())
    assert (instance["as"], instance["router-id"]) == ("64512", "192.0.2.1")
    await apply(
        "routing.bgp_instance", "update", {"router-id": "192.0.2.3"}, target=instance[".id"]
    )
    [instance] = _ours(await client.get_bgp_instances())
    assert instance["router-id"] == "192.0.2.3"

    await apply(
        "routing.bgp_connection",
        "create",
        {
            "name": f"{TAG}-peer",
            "instance": instance_name,
            "templates": template_name,
            "local.role": "ebgp",
            "remote.address": "192.0.2.2",
            "remote.as": "64513",
            "disabled": "yes",
            "comment": TAG,
        },
    )
    [peer] = _ours(await client.get_bgp_connections())
    assert (peer["templates"], peer["remote.as"], peer["disabled"]) == (
        template_name,
        "64513",
        "true",
    )
    assert str(peer["remote.address"]).split("/")[0] == "192.0.2.2"
    await apply("routing.bgp_connection", "update", {"remote.as": "64514"}, target=peer[".id"])
    [peer] = _ours(await client.get_bgp_connections())
    assert peer["remote.as"] == "64514"

    await apply("routing.bgp_connection", "delete", target=peer[".id"])
    await apply("routing.bgp_instance", "delete", target=instance[".id"])
    await apply("routing.bgp_template", "delete", target=template[".id"])
    assert await client.get_bgp_connections() == []
    assert await client.get_bgp_instances() == instances_before
    assert await client.get_bgp_templates() == templates_before


SCENARIOS: list[tuple[str, Callable[[Any, Apply], Awaitable[None]]]] = [
    ("ppp", ppp_scenario),
    ("static_route", static_route_scenario),
    ("ospf", ospf_scenario),
    ("bgp", bgp_scenario),
]


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_routing_staged_writes_replay(name: str, scenario: Any) -> None:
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
            services = {group: _service(cls, client) for group, cls in SERVICES.items()}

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
