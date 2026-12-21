# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik interface and queue writes through the staged appliers, from the REAL lab CHR.

Each scenario drives the service's ``build_applier`` (what
``AdapterStagingService.apply_change`` runs, inside its apply window) against a RouterOS
7.25.2 router and reads every step back from the router's own tables:

``vlan_toggle``: a VLAN on the lab LAN port created and its MTU changed; switched off
with the string "false" (it used to switch an interface ON) and on again; a toggle without
``enabled`` refused (it used to switch the interface OFF); switching off the port FreeSDN
reaches the router through refused, the port still on; the VLAN deleted.
``bridge``: a bridge created with the Interfaces tab's form, its MTU changed with the
whole form, a bridge without a name refused before the router; on it a bridge VLAN entry
created and deleted (an edit, not offered, refused); the bridge deleted. Until 27.01 the
tab's bridge writes were all refused at apply: FreeSDN had no applier for them. ``queues``: a PCQ queue type, a simple queue for a TEST-NET host and a queue tree
using the type created, each changed and deleted.

Everything carries the name or comment ``fsdn-cassette``; a leftover from an interrupted
recording is removed first, and only if it carries that mark. The lab LAN port (ether2)
has no clients; the VLAN, bridge and queues touch no traffic.

RECORD ONLY AGAINST THE DISPOSABLE LAB CHR (VM 1054, 10.250.0.14; recordings do not roll
it back, so every scenario removes what it made). Besides FREESDN_RECORD_FIXTURES=1 and
FREESDN_CASSETTE_DIR (off-repo) it needs FREESDN_RECORD_HOST, FREESDN_RECORD_USERNAME /
_PASSWORD (a RouterOS login) and FREESDN_RECORD_WRITES set to the same host. FreeSDN
reaches the lab CHR through ether1: the lockout check is told the address on ether1, as
the router's own table gives it, so a replay (host ``mikrotik.invalid``) judges the same.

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
from app.services.adapter_mikrotik_interfaces import GatewayMikrotikInterfacesService
from app.services.adapter_mikrotik_queues import GatewayMikrotikQueuesService
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import use_cassette

TAG = "fsdn-cassette"
VLAN, BRIDGE = f"{TAG}-vlan", f"{TAG}-br"
LAN, WAN = "ether2", "ether1"  # WAN: the port FreeSDN reaches the lab CHR through

Apply = Callable[..., Awaitable[Any]]
SERVICES: dict[str, Any] = {
    "interfaces": GatewayMikrotikInterfacesService,
    "queues": GatewayMikrotikQueuesService,
}


def _ours(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        r
        for r in rows
        if str(r.get("comment", "")).startswith(TAG) or str(r.get("name", "")).startswith(TAG)
    ]


def _bps(value: str) -> list[int]:
    """RouterOS rates per direction ("1M/2M", "1000000/2000000") as bits per second."""
    scale = {"k": 1_000, "M": 1_000_000, "G": 1_000_000_000}
    out = []
    for part in str(value).split("/"):
        unit = part[-1:]
        out.append(int(part[:-1]) * scale[unit] if unit in scale else int(part))
    return out


async def _refused(apply: Apply, *args: Any, **kwargs: Any) -> int:
    with pytest.raises(HTTPException) as refused:
        await apply(*args, **kwargs)
    return refused.value.status_code


async def _by_name(client: Any, name: str) -> dict[str, Any]:
    [row] = [i for i in await client.get_interfaces() if i.get("name") == name]
    return row


async def vlan_toggle_scenario(client: Any, apply: Apply) -> None:
    for row in _ours(await client.get_vlan_interfaces()):
        await apply("interfaces.vlan", "delete", target=row[".id"])
    await apply(
        "interfaces.vlan",
        "create",
        {"name": VLAN, "vlan-id": 3999, "interface": LAN, "comment": TAG},
    )
    [vlan] = _ours(await client.get_vlan_interfaces())
    assert (vlan["name"], vlan["vlan-id"], vlan["interface"]) == (VLAN, "3999", LAN)
    await apply("interfaces.vlan", "update", {"mtu": "1400"}, target=vlan[".id"])
    [vlan] = _ours(await client.get_vlan_interfaces())
    assert (vlan["mtu"], vlan["vlan-id"]) == ("1400", "3999")

    vid = (await _by_name(client, VLAN))[".id"]
    assert await _refused(apply, "interfaces.toggle", "create", {}, target=vid) == 400
    assert (await _by_name(client, VLAN))["disabled"] == "false"
    await apply("interfaces.toggle", "create", {"enabled": "false"}, target=vid)
    assert (await _by_name(client, VLAN))["disabled"] == "true"
    await apply("interfaces.toggle", "create", {"enabled": True}, target=vid)
    assert (await _by_name(client, VLAN))["disabled"] == "false"

    wan = await _by_name(client, WAN)
    assert (
        await _refused(apply, "interfaces.toggle", "create", {"enabled": False}, target=wan[".id"])
        == 409
    )
    assert (await _by_name(client, WAN))["disabled"] == "false"

    await apply("interfaces.vlan", "delete", target=vlan[".id"])
    assert _ours(await client.get_vlan_interfaces()) == []


async def bridge_scenario(client: Any, apply: Apply) -> None:
    for row in _ours(await client.get_bridge_vlans()):
        await apply("interfaces.bridge_vlan", "delete", target=row[".id"])
    for row in _ours(await client.get_bridge_interfaces()):
        await apply("interfaces.bridge", "delete", target=row[".id"])
    bridges_before = await client.get_bridge_interfaces()

    # The Interfaces tab's bridge form: name, comment, MTU; its edit sends the whole form.
    form = {"name": BRIDGE, "comment": TAG, "mtu": "1500"}
    await apply("interfaces.bridge", "create", form)
    [bridge] = _ours(await client.get_bridge_interfaces())
    assert (bridge["name"], bridge["mtu"]) == (BRIDGE, "1500")
    await apply("interfaces.bridge", "update", {**form, "mtu": "1400"}, target=bridge[".id"])
    [bridge] = _ours(await client.get_bridge_interfaces())
    assert bridge["mtu"] == "1400"
    assert await _refused(apply, "interfaces.bridge", "create", {"comment": TAG}) == 400

    await apply(
        "interfaces.bridge_vlan", "create", {"bridge": BRIDGE, "vlan-ids": "3999", "comment": TAG}
    )
    [entry] = _ours(await client.get_bridge_vlans())
    assert (entry["bridge"], entry["vlan-ids"]) == (BRIDGE, "3999")
    assert (
        await _refused(
            apply, "interfaces.bridge_vlan", "update", {"vlan-ids": "3998"}, target=entry[".id"]
        )
        == 400
    )
    await apply("interfaces.bridge_vlan", "delete", target=entry[".id"])
    assert _ours(await client.get_bridge_vlans()) == []

    await apply("interfaces.bridge", "delete", target=bridge[".id"])
    assert await client.get_bridge_interfaces() == bridges_before


async def queues_scenario(client: Any, apply: Apply) -> None:
    for row in _ours(await client.get_queue_tree()):
        await apply("queues.tree", "delete", target=row[".id"])
    for row in _ours(await client.get_simple_queues()):
        await apply("queues.simple", "delete", target=row[".id"])
    for row in _ours(await client.get_queue_types()):
        await apply("queues.type", "delete", target=row[".id"])

    pcq = f"{TAG}-pcq"
    await apply(
        "queues.type",
        "create",
        {"name": pcq, "kind": "pcq", "pcq-rate": "1M", "pcq-classifier": "dst-address"},
    )
    await apply(
        "queues.simple",
        "create",
        {"name": TAG, "target": "192.0.2.10/32", "max-limit": "1M/1M", "comment": TAG},
    )
    await apply(
        "queues.tree",
        "create",
        {
            "name": f"{TAG}-tree",
            "parent": "global",
            "packet-mark": TAG,
            "queue": pcq,
            "max-limit": "1M",
            "comment": TAG,
        },
    )
    [qtype] = _ours(await client.get_queue_types())
    [simple] = _ours(await client.get_simple_queues())
    [tree] = _ours(await client.get_queue_tree())
    assert (qtype["kind"], _bps(qtype["pcq-rate"])) == ("pcq", [1_000_000])
    assert (simple["target"], _bps(simple["max-limit"])) == ("192.0.2.10/32", [1_000_000] * 2)
    assert (tree["parent"], tree["queue"], _bps(tree["max-limit"])) == ("global", pcq, [1_000_000])

    await apply("queues.type", "update", {"pcq-rate": "2M"}, target=qtype[".id"])
    await apply("queues.simple", "update", {"max-limit": "2M/2M"}, target=simple[".id"])
    await apply("queues.tree", "update", {"max-limit": "3M"}, target=tree[".id"])
    [qtype] = _ours(await client.get_queue_types())
    [simple] = _ours(await client.get_simple_queues())
    [tree] = _ours(await client.get_queue_tree())
    assert _bps(qtype["pcq-rate"]) == [2_000_000]
    assert _bps(simple["max-limit"]) == [2_000_000] * 2
    assert _bps(tree["max-limit"]) == [3_000_000]

    await apply("queues.tree", "delete", target=tree[".id"])
    await apply("queues.simple", "delete", target=simple[".id"])
    await apply("queues.type", "delete", target=qtype[".id"])
    assert _ours(await client.get_queue_tree()) == []
    assert _ours(await client.get_simple_queues()) == []
    assert _ours(await client.get_queue_types()) == []


SCENARIOS: list[tuple[str, Callable[[Any, Apply], Awaitable[None]]]] = [
    ("vlan_toggle", vlan_toggle_scenario),
    ("bridge", bridge_scenario),
    ("queues", queues_scenario),
]


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_l2_staged_writes_replay(name: str, scenario: Any) -> None:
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

            async def wan_address(_client: Any) -> str:
                rows = await client.get_ip_addresses()
                [row] = [r for r in rows if r.get("interface") == WAN]
                return str(row["address"]).split("/")[0]

            services["interfaces"]._management_address = wan_address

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
