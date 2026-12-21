# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik firewall writes through the staged applier, replayed from the REAL lab CHR.

Each scenario drives ``GatewayMikrotikFirewallService.build_applier`` (what
``AdapterStagingService.apply_change`` runs, inside its apply window) against a RouterOS
7.25.2 router and reads every step back from the router's own tables:

``filter``: two disabled filter rules created; one edited as the page sends an edit (only
the changed fields, marked as such), while an unmarked edit and an edit that empties the
chain are refused before the router is contacted; emptied matches unset on the router
(ports before the protocol; any protocol while a port stays is refused, nothing
written); the rule switched on and off; the two swapped by a reorder (an order that
leaves a rule out is refused, nothing moved); a rule that is not on the router refused;
both deleted. ``nat``: a disabled destination NAT rule created, edited, its ``to-ports``
cleared (emptying ``to-addresses`` too is refused: a dst-nat needs a target) and
deleted (the router's own masquerade rule is never touched). ``gateway_clears``: the
gateway API's rule edit (``GatewayService.update_live_firewall_rule``) clearing a port
and the protocol of a disabled rule, and refusing any protocol while a port stays.
``mangle``: a disabled connection-mark rule created, edited and deleted. ``address_list``:
an entry added and deleted; deleting it again is refused by the ownership check.

Every rule matches only TEST-NET addresses (192.0.2.0/24, 198.51.100.0/24) and carries the
comment ``fsdn-cassette``; a leftover from an interrupted recording is removed first, and
only if it carries that comment.

RECORD ONLY AGAINST THE DISPOSABLE LAB CHR (VM 1054, 10.250.0.14; recordings do not roll
it back, so every scenario removes what it made). Besides FREESDN_RECORD_FIXTURES=1 and
FREESDN_CASSETTE_DIR (off-repo) it needs FREESDN_RECORD_HOST, FREESDN_RECORD_USERNAME /
_PASSWORD (a RouterOS login) and FREESDN_RECORD_WRITES set to the same host. The filter
scenario needs a router whose filter table holds no other rule (a reorder must name every
rule): the lab CHR has none.

Absent cassettes skip (public CI).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.apply_context import apply_window
from app.modules.firewall.gateway_service import GatewayService
from app.services.adapter_mikrotik_firewall import (
    CHANGED_FIELDS,
    EDIT_FORMAT_FIELD,
    GatewayMikrotikFirewallService,
)
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import use_cassette

TAG = "fsdn-cassette"
NET, OTHER = "192.0.2.0/24", "198.51.100.0/24"  # TEST-NET: nothing on the lab matches

Apply = Callable[..., Awaitable[Any]]


def _edit(**fields: str) -> dict[str, str]:
    """A rule edit as the page stages it: only the changed fields, marked as such."""
    return {EDIT_FORMAT_FIELD: CHANGED_FIELDS, **fields}


def _ours(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if str(r.get("comment", "")).startswith(TAG)]


async def _refused(apply: Apply, *args: Any, **kwargs: Any) -> int:
    with pytest.raises(HTTPException) as refused:
        await apply(*args, **kwargs)
    return refused.value.status_code


async def filter_scenario(client: Any, apply: Apply) -> None:
    for row in _ours(await client.get_firewall_filter_rules()):  # an interrupted run's
        await apply("filter_rule", "delete", target=row[".id"])
    others = await client.get_firewall_filter_rules()
    assert others == [], "the filter table must hold no other rule (a reorder names all)"

    for name, action in (("a", "accept"), ("b", "drop")):
        await apply(
            "filter_rule",
            "create",
            {
                "chain": "forward",
                "action": action,
                "src-address": NET,
                "disabled": "true",
                "comment": f"{TAG} {name}",
            },
        )

    async def rules() -> list[dict[str, Any]]:
        return _ours(await client.get_firewall_filter_rules())

    first, second = await rules()
    assert (first["comment"], first["action"], first["disabled"]) == (f"{TAG} a", "accept", "true")
    assert (second["comment"], second["action"]) == (f"{TAG} b", "drop")
    a, b = first[".id"], second[".id"]

    await apply("filter_rule", "update", _edit(**{"dst-address": OTHER}), target=a)
    row = await client.get_firewall_filter_rule(a)
    assert (row["dst-address"], row["src-address"], row["action"]) == (OTHER, NET, "accept")
    assert row["disabled"] == "true"
    # An edit without the mark (an old page's whole form) and an edit that empties the
    # chain (RouterOS requires it) are refused before the router is contacted.
    assert await _refused(apply, "filter_rule", "update", {"action": "drop"}, target=a) == 409
    assert await _refused(apply, "filter_rule", "update", _edit(chain=""), target=a) == 400
    # Emptied matches are unset on the router (a PATCH cannot empty one). A rule RouterOS
    # would refuse (any protocol while a port stays) writes nothing.
    await apply("filter_rule", "update", _edit(protocol="tcp", **{"dst-port": "9"}), target=a)
    row = await client.get_firewall_filter_rule(a)
    assert (row["protocol"], row["dst-port"]) == ("tcp", "9")
    assert await _refused(apply, "filter_rule", "update", _edit(protocol=""), target=a) == 400
    assert (await client.get_firewall_filter_rule(a))["protocol"] == "tcp"
    # The port goes before the move to a protocol without ports.
    await apply("filter_rule", "update", _edit(protocol="icmp", **{"dst-port": ""}), target=a)
    row = await client.get_firewall_filter_rule(a)
    assert (row["protocol"], "dst-port" in row) == ("icmp", False)
    await apply("filter_rule", "update", _edit(protocol="", **{"src-address": ""}), target=a)
    row = await client.get_firewall_filter_rule(a)
    assert "protocol" not in row and "src-address" not in row
    assert (row["dst-address"], row["action"], row["disabled"]) == (OTHER, "accept", "true")
    await apply("filter_rule", "update", _edit(**{"src-address": NET}), target=a)
    assert (await client.get_firewall_filter_rule(a))["src-address"] == NET

    await apply("filter_toggle", "create", {"enabled": True}, target=a)
    assert (await client.get_firewall_filter_rule(a))["disabled"] == "false"
    await apply("filter_toggle", "create", {"enabled": False}, target=a)
    assert (await client.get_firewall_filter_rule(a))["disabled"] == "true"

    assert await _refused(apply, "filter_reorder", "update", {"order": [b]}) == 409
    assert [r[".id"] for r in await rules()] == [a, b]  # nothing moved
    await apply("filter_reorder", "update", {"order": [b, a]})
    assert [r[".id"] for r in await rules()] == [b, a]

    assert await _refused(apply, "filter_rule", "delete", target="*FFFFF") == 404
    for rid in (a, b):
        await apply("filter_rule", "delete", target=rid)
    assert await client.get_firewall_filter_rules() == []


async def nat_scenario(client: Any, apply: Apply) -> None:
    for row in _ours(await client.get_firewall_nat_rules()):
        await apply("nat_rule", "delete", target=row[".id"])
    before = await client.get_firewall_nat_rules()
    await apply(
        "nat_rule",
        "create",
        {
            "chain": "dstnat",
            "action": "dst-nat",
            "protocol": "tcp",
            "dst-address": "192.0.2.1",
            "dst-port": "18080",
            "to-addresses": "192.0.2.10",
            "to-ports": "80",
            "disabled": "true",
            "comment": TAG,
        },
    )
    [rule] = _ours(await client.get_firewall_nat_rules())
    assert (rule["action"], rule["to-addresses"], rule["to-ports"]) == (
        "dst-nat",
        "192.0.2.10",
        "80",
    )
    await apply("nat_rule", "update", _edit(**{"to-ports": "8080"}), target=rule[".id"])
    [rule] = _ours(await client.get_firewall_nat_rules())
    assert (rule["to-ports"], rule["dst-port"], rule["disabled"]) == ("8080", "18080", "true")
    await apply("nat_rule", "update", _edit(**{"to-ports": ""}), target=rule[".id"])
    [rule] = _ours(await client.get_firewall_nat_rules())
    assert ("to-ports" in rule, rule["to-addresses"]) == (False, "192.0.2.10")
    # A dst-nat rule needs a target: emptying the last one writes nothing.
    assert (
        await _refused(
            apply, "nat_rule", "update", _edit(**{"to-addresses": ""}), target=rule[".id"]
        )
        == 400
    )
    [rule] = _ours(await client.get_firewall_nat_rules())
    assert rule["to-addresses"] == "192.0.2.10"
    await apply("nat_rule", "delete", target=rule[".id"])
    assert await client.get_firewall_nat_rules() == before  # the router's own rule untouched


async def mangle_scenario(client: Any, apply: Apply) -> None:
    for row in _ours(await client.get_firewall_mangle_rules()):
        await apply("mangle_rule", "delete", target=row[".id"])
    await apply(
        "mangle_rule",
        "create",
        {
            "chain": "prerouting",
            "action": "mark-connection",
            "new-connection-mark": TAG,
            "passthrough": "yes",
            "src-address": NET,
            "disabled": "true",
            "comment": TAG,
        },
    )
    [rule] = _ours(await client.get_firewall_mangle_rules())
    assert (rule["action"], rule["new-connection-mark"]) == ("mark-connection", TAG)
    await apply(
        "mangle_rule", "update", _edit(**{"new-connection-mark": f"{TAG}-2"}), target=rule[".id"]
    )
    [rule] = _ours(await client.get_firewall_mangle_rules())
    assert (rule["new-connection-mark"], rule["src-address"]) == (f"{TAG}-2", NET)
    await apply("mangle_rule", "delete", target=rule[".id"])
    assert _ours(await client.get_firewall_mangle_rules()) == []


async def address_list_scenario(client: Any, apply: Apply) -> None:
    for row in _ours(await client.get_firewall_address_lists()):
        await apply("address_list", "delete", target=row[".id"])
    await apply("address_list", "create", {"list": TAG, "address": "192.0.2.1", "comment": TAG})
    [entry] = _ours(await client.get_firewall_address_lists())
    assert (entry["list"], entry["address"]) == (TAG, "192.0.2.1")
    await apply("address_list", "delete", target=entry[".id"])
    assert _ours(await client.get_firewall_address_lists()) == []
    assert await _refused(apply, "address_list", "delete", target=entry[".id"]) == 404


async def gateway_clears_scenario(adapter: Any) -> None:
    """The gateway API's rule edit, as the gateway page sends it, against the router."""
    client = adapter._api
    for row in _ours(await client.get_firewall_filter_rules()):
        await client.delete_firewall_filter_rule(row[".id"], force=True)
    await client.add_firewall_filter_rule(
        {
            "chain": "forward",
            "action": "drop",
            "src-address": NET,
            "protocol": "tcp",
            "dst-port": "9",
            "disabled": "true",
            "comment": f"{TAG} gw",
        },
        force=True,
    )
    [rule] = _ours(await client.get_firewall_filter_rules())
    rid = rule[".id"]

    svc = GatewayService(MagicMock())
    svc._refuse_unsupported_rule = AsyncMock()  # type: ignore[method-assign]
    gw = SimpleNamespace(vendor="mikrotik")

    async def gateway_write(*_a: Any, perform: Any, **_kw: Any) -> Any:
        return await perform(gw, adapter)

    svc._gateway_write = gateway_write  # type: ignore[method-assign]

    async def edit(payload: dict[str, Any]) -> Any:
        return await svc.update_live_firewall_rule(uuid4(), uuid4(), rid, payload)

    # Any protocol while the port stays: RouterOS would refuse it, nothing is written.
    with pytest.raises(HTTPException):
        await edit({"protocol": "any"})
    row = await client.get_firewall_filter_rule(rid)
    assert (row["protocol"], row["dst-port"]) == ("tcp", "9")
    # The port and the protocol cleared, the description set, the rest kept.
    out = await edit({"dest_port": None, "protocol": "any", "description": f"{TAG} gw2"})
    assert out["success"] is True
    row = await client.get_firewall_filter_rule(rid)
    assert "dst-port" not in row and "protocol" not in row
    assert (row["comment"], row["src-address"], row["action"], row["disabled"]) == (
        f"{TAG} gw2",
        NET,
        "drop",
        "true",
    )
    await client.delete_firewall_filter_rule(rid, force=True)
    assert _ours(await client.get_firewall_filter_rules()) == []


async def test_gateway_rule_clears_replay() -> None:
    require_lab_write_target()
    with use_cassette("mikrotik/write_firewall_gateway_clears", verify_ssl=False):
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
                await gateway_clears_scenario(adapter)


SCENARIOS: list[tuple[str, Callable[[Any, Apply], Awaitable[None]]]] = [
    ("filter", filter_scenario),
    ("nat", nat_scenario),
    ("mangle", mangle_scenario),
    ("address_list", address_list_scenario),
]


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_firewall_staged_writes_replay(name: str, scenario: Any) -> None:
    require_lab_write_target()
    with use_cassette(f"mikrotik/write_firewall_{name}_staged", verify_ssl=False):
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
            svc = GatewayMikrotikFirewallService.__new__(GatewayMikrotikFirewallService)
            svc._resolve_controller_or_gateway = AsyncMock(  # type: ignore[method-assign]
                return_value=SimpleNamespace()
            )
            svc._get_client = AsyncMock(return_value=client)  # type: ignore[method-assign]

            async def apply(
                feature: str, operation: str, payload: Any = None, target: str | None = None
            ) -> Any:
                change = SimpleNamespace(
                    controller_id=uuid4(),
                    organization_id=uuid4(),
                    feature=f"mikrotik.firewall.{feature}",
                    operation=operation,
                    payload=payload,
                    target_id=target,
                )
                return await svc.build_applier(change)(change)

            with apply_window():
                await scenario(client, apply)
