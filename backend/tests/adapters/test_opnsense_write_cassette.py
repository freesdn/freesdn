# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense writes, replayed from recordings of a REAL lab firewall.

Each scenario is a whole write lifecycle on the device: create, load it the way
FreeSDN does, read it back, delete it, load again, read again. The firewall and
alias scenarios call the client exactly as the staged appliers do
(``services/adapter_opnsense_firewall.py``: ``force=True`` inside the apply window
that ``AdapterStagingService.apply_change`` opens, and the staged
``opnsense.firewall.apply`` = alias reconfigure, then the filter load with the
configuration from before the write to put back: the savepoint timer up to
OPNsense 26.1, FreeSDN's own guard on 26.7);
the VLAN scenario uses the adapter entry points the distribution engine and the
network module call. Replay checks every request body against the one the device
accepted (tests/fixtures_harness), so a payload change fails here, and the reads
assert what the device did with it.

RECORD ONLY AGAINST A DISPOSABLE LAB FIREWALL (a VM; take a snapshot first).
Recording writes to the device, so on top
of FREESDN_RECORD_FIXTURES=1, FREESDN_CASSETTE_DIR (off-repo) and
FREESDN_RECORD_HOST/USERNAME/PASSWORD (API key and secret) it needs
FREESDN_RECORD_WRITES set to the same host: an explicit "this box may be changed".
The controller-DB fallback of the read cassettes is never used here, so a
connected production firewall cannot become the target. Every object is named
``fsdn_cassette*`` / "FreeSDN cassette", uses TEST-NET addresses and is removed
again; a leftover from an interrupted recording is removed first.

Absent cassettes skip (public CI). The fake-firewall test at the bottom records
and replays every scenario against an in-memory OPNsense, so the scenarios
themselves are exercised in CI even without a lab.
"""

from __future__ import annotations

import copy
import json
import re
import uuid as uuid_mod
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest

from app.adapters.apply_context import apply_window
from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
from tests.fixtures_harness import use_cassette

ALIAS_NAME = "fsdn_cassette_alias"
ALIAS = {
    "enabled": "1",
    "name": ALIAS_NAME,
    "type": "host",
    "content": "192.0.2.10",
    "description": "FreeSDN cassette (safe to delete)",
}
RULE_DESCRIPTION = "FreeSDN cassette rule (safe to delete)"
VLAN_TAG = 3999
NO_SUCH_VLAN = "00000000-0000-4000-8000-000000000000"
# The DHCP scope lifecycle: VLAN 3998, which the operator made a routed interface (opt1)
# with this gateway before recording (OPNsense's API cannot address an interface).
DHCP_TAG = 3998
DHCP_GATEWAY = "198.18.98.1"
DHCP_SUBNET = "198.18.98.0/24"
DHCP_RANGE = ("198.18.98.100", "198.18.98.200")
OPERATOR_VLAN_UUID = "5ee37d75-2e00-4da0-8b6a-4c45d22bbc6f"
# As the gateway API takes them (vendor_body translates them like the UI's routes).
HOST = {
    "hostname": "fsdn-cassette",
    "domain": "lab.invalid",
    "server": "192.0.2.30",
    "description": "FreeSDN cassette (safe to delete)",
    "enabled": True,
}
DOMAIN = {
    "domain": "fsdn-cassette.invalid",
    "server": "192.0.2.53",
    "description": "FreeSDN cassette forward (safe to delete)",
    "enabled": True,
}
# A server only for a benchmarking tunnel network on a port no rule lets in.
OVPN = {
    "description": "FreeSDN cassette OpenVPN (safe to delete)",
    "role": "server",
    "protocol": "udp",
    "port": 11941,
    "dev_type": "tun",
    "enabled": False,
    "tunnel_network": "198.18.10.0/24",
}
CA_NAME = "FreeSDN cassette CA (safe to delete)"
CERT_NAME = "FreeSDN cassette server (safe to delete)"
ROUTE = {
    "network": "198.51.100.0/24",
    "gateway": "WAN_GW",
    "description": "FreeSDN cassette route (safe to delete)",
    "enabled": False,
}
# A forward and a source NAT rule only for TEST-NET hosts, which never exist.
FORWARD = {
    "interface": "wan",
    "protocol": "tcp",
    "source_net": "192.0.2.20",
    "destination_port": "8443",
    "target_ip": "192.0.2.50",
    "target_port": "443",
    "description": "FreeSDN cassette forward (safe to delete)",
    "enabled": True,
    "log": False,
}
SOURCE_NAT = {
    "interface": "wan",
    "protocol": "any",
    "source_net": "192.0.2.40/32",
    "target": "198.51.100.10",
    "description": "FreeSDN cassette source NAT (safe to delete)",
    "enabled": True,
}


def _rule() -> dict[str, Any]:
    """The rule as the gateway UI's create route translates it (disabled, TEST-NET)."""
    from app.modules.firewall.gateway_service import GatewayService
    from app.modules.firewall.models import GatewayVendor

    return GatewayService._translate_rule_to_vendor(
        GatewayVendor.OPNSENSE,
        {
            "action": "allow",
            "protocol": "tcp",
            "interface": "lan",
            "source_address": "192.0.2.10",
            "dest_address": "192.0.2.20",
            "dest_port": "443",
            "description": RULE_DESCRIPTION,
            "enabled": False,
        },
    )


def _rows(reply: Any) -> list[dict[str, Any]]:
    rows = reply.get("rows") if isinstance(reply, dict) else None
    return [r for r in rows or [] if isinstance(r, dict)]


def _is_enabled(rule: dict[str, Any]) -> bool:
    """OPNsense's MVC filter rules carry ``enabled``; older shapes ``disabled``."""
    if "enabled" in rule:
        return str(rule["enabled"]) == "1"
    return str(rule.get("disabled", "0")) != "1"


async def _load_aliases_and_rules(client: Any, restore_to: Any) -> None:
    """What the staged ``opnsense.firewall.apply`` does. ``restore_to`` is the
    configuration history entry the first write since the last load recorded
    (``config_restore_point`` just before it), as the staged writes do."""
    await client.apply_firewall_changes(force=True, restore_to=restore_to, aliases=True)


async def alias_lifecycle(adapter: Any) -> None:
    client = adapter._api

    async def ours() -> list[dict[str, Any]]:
        return [
            r for r in _rows(await client.get_aliases(ALIAS_NAME)) if r.get("name") == ALIAS_NAME
        ]

    before = await client.config_restore_point()
    for leftover in await ours():
        await client.delete_alias(leftover["uuid"], force=True)
    added = await client.add_alias(ALIAS, force=True)
    assert added.get("result") == "saved", added
    await _load_aliases_and_rules(client, before)
    found = await ours()
    assert [r.get("uuid") for r in found] == [added["uuid"]]
    assert "192.0.2.10" in json.dumps(found[0])

    # An edit, as the gateway page's alias edit sends it (the whole alias).
    before = await client.config_restore_point()
    edited = await client.update_alias(
        added["uuid"], {**ALIAS, "content": "192.0.2.11"}, force=True
    )
    assert edited.get("result") == "saved", edited
    await _load_aliases_and_rules(client, before)
    [seen] = await ours()
    assert "192.0.2.11" in json.dumps(seen) and "192.0.2.10" not in json.dumps(seen), seen

    before = await client.config_restore_point()
    deleted = await client.delete_alias(added["uuid"], force=True)
    assert deleted.get("result") == "deleted", deleted
    await _load_aliases_and_rules(client, before)
    assert await ours() == []


async def rule_lifecycle(adapter: Any) -> None:
    client = adapter._api

    async def ours() -> list[dict[str, Any]]:
        rows = _rows(await client.get_firewall_rules(RULE_DESCRIPTION))
        return [r for r in rows if r.get("description") == RULE_DESCRIPTION]

    async def read(rule_id: str) -> dict[str, Any]:
        reply = await client.get_firewall_rule(rule_id)
        rule = reply.get("rule") if isinstance(reply, dict) else None
        assert isinstance(rule, dict), reply
        return rule

    before = await client.config_restore_point()
    for leftover in await ours():
        await client.delete_firewall_rule(leftover["uuid"], force=True)
    added = await client.add_firewall_rule(_rule(), force=True)
    assert added.get("result") == "saved", added
    rule_id = added["uuid"]
    await _load_aliases_and_rules(client, before)
    created = await read(rule_id)
    assert created.get("description") == RULE_DESCRIPTION
    # The UI created it disabled: the device must hold it disabled.
    assert _is_enabled(created) is False, created

    before = await client.config_restore_point()
    await client.toggle_firewall_rule(rule_id, True, force=True)
    await _load_aliases_and_rules(client, before)
    assert _is_enabled(await read(rule_id)) is True

    # An edit as the gateway page's dialog sends it (only what changed; an emptied
    # address as null, which clears the match), through the adapter's guarded load.
    from app.modules.firewall.gateway_service import GatewayService
    from app.modules.firewall.models import GatewayVendor
    from app.modules.firewall.schemas import GatewayRuleUpdateRequest

    edit = GatewayRuleUpdateRequest(dest_port="8443", source_address=None)
    body = GatewayService._translate_rule_to_vendor(
        GatewayVendor.OPNSENSE, edit.model_dump(exclude_unset=True), update=True
    )
    assert body == {"source_net": "any", "destination_port": "8443"}, body
    edited = await adapter.update_firewall_rule(rule_id, body)
    assert edited.success, edited.error
    rule = await read(rule_id)
    assert (rule.get("destination_port"), _selected(rule.get("source_net"))) == (
        "8443",
        ["any"],
    ), rule
    # What the edit did not name stays as it was: on, pass, its destination and name.
    assert _is_enabled(rule) is True and _selected(rule.get("action")) == ["pass"], rule
    assert _selected(rule.get("destination_net")) == ["192.0.2.20"], rule
    assert rule.get("description") == RULE_DESCRIPTION, rule

    before = await client.config_restore_point()
    deleted = await client.delete_firewall_rule(rule_id, force=True)
    assert deleted.get("result") == "deleted", deleted
    await _load_aliases_and_rules(client, before)
    assert await ours() == []


async def vlan_lifecycle(adapter: Any) -> None:
    async def ours() -> list[dict[str, Any]]:
        listed = await adapter.get_vlan_devices()
        assert listed.success, listed.error
        return [v for v in listed.data["vlans"] if v.get("tag") == VLAN_TAG]

    if await ours():
        cleared = await adapter.delete_vlan(str(VLAN_TAG))
        assert cleared.success, cleared.error
    created = await adapter.create_vlan(VLAN_TAG, name="fsdn-cassette")
    assert created.success, created.error
    assert not created.data.get("already_existed")
    found = await ours()
    assert [v.get("uuid") for v in found] == [created.data["uuid"]]
    assert found[0].get("parent") == created.data["parent"]
    # OPNsense names the device (lab 26.7: "vlan01"); FreeSDN reports that name,
    # not "vlan<tag>".
    assert created.data["device"] and created.data["device"] == found[0].get("device")

    # The network page renames with the uuid FreeSDN stored; OPNsense keeps the name in
    # the VLAN's description, its only text.
    renamed = await adapter.update_vlan(created.data["uuid"], {"name": "fsdn-cassette-2"})
    assert renamed.success, renamed.error
    assert renamed.data["description"] == "[FreeSdn:limb] fsdn-cassette-2"
    after = await ours()
    assert [v.get("description") for v in after] == ["[FreeSdn:limb] fsdn-cassette-2"]
    assert after[0].get("tag") == VLAN_TAG and after[0].get("parent") == found[0].get("parent")
    again = await adapter.update_vlan(str(VLAN_TAG), {"name": "fsdn-cassette-2"})
    assert again.success and again.data.get("unchanged"), again
    # A uuid OPNsense does not have is not sent (its setItem would take it as new).
    missing = await adapter.update_vlan(NO_SUCH_VLAN, {"name": "fsdn-cassette-3"})
    assert not missing.success and missing.error_code == "NOT_FOUND"

    # The network module deletes with the tag as text.
    deleted = await adapter.delete_vlan(str(VLAN_TAG))
    assert deleted.success, deleted.error
    assert not deleted.data.get("already_absent")
    assert await ours() == []


async def host_override_lifecycle(adapter: Any) -> None:
    """An Unbound host override, created and deleted through the adapter the
    way the gateway page's routes do (each call reconfigures Unbound)."""
    from app.modules.firewall.gateway_bodies import vendor_body

    async def ours() -> list[dict[str, Any]]:
        # 26.7 has no description on a host override: match host and domain.
        return [
            r
            for r in _rows(await adapter._api.get_dns_overrides())
            if r.get("hostname") == HOST["hostname"] and r.get("domain") == HOST["domain"]
        ]

    for leftover in await ours():
        cleared = await adapter.delete_dns_override(leftover["uuid"])
        assert cleared.success, cleared.error
    created = await adapter.create_dns_override(vendor_body("opnsense", "dns_override", HOST))
    assert created.success, created.error
    found = await ours()
    assert [r.get("uuid") for r in found] == [created.data["uuid"]]
    assert "192.0.2.30" in json.dumps(found[0]), found[0]

    edited = await adapter.update_dns_override(
        created.data["uuid"],
        vendor_body("opnsense", "dns_override", {**HOST, "server": "192.0.2.31"}),
    )
    assert edited.success, edited.error
    [seen] = await ours()
    assert "192.0.2.31" in json.dumps(seen) and "192.0.2.30" not in json.dumps(seen), seen

    deleted = await adapter.delete_dns_override(created.data["uuid"])
    assert deleted.success, deleted.error
    assert await ours() == []


async def static_route_lifecycle(adapter: Any) -> None:
    """A route created disabled must be disabled ON THE DEVICE (26.7 renamed
    ``disabled`` to ``enabled``, default on), then enabled, then deleted."""
    from app.modules.firewall.gateway_bodies import vendor_body

    async def ours() -> list[dict[str, Any]]:
        listed = await adapter.get_static_routes()
        assert listed.success, listed.error
        return [
            r
            for r in listed.data["routes"]
            if r.get("network") == ROUTE["network"] and r.get("description") == ROUTE["description"]
        ]

    for leftover in await ours():
        cleared = await adapter.delete_static_route(leftover["uuid"])
        assert cleared.success, cleared.error
    created = await adapter.create_static_route(vendor_body("opnsense", "static_route", ROUTE))
    assert created.success, created.error
    route_id = created.data["uuid"]
    found = await ours()
    assert [r.get("uuid") for r in found] == [route_id]
    assert found[0]["enabled"] is False, found[0]

    edited = await adapter.update_static_route(
        route_id, vendor_body("opnsense", "static_route", {**ROUTE, "enabled": True})
    )
    assert edited.success, edited.error
    assert [r["enabled"] for r in await ours()] == [True]

    deleted = await adapter.delete_static_route(route_id)
    assert deleted.success, deleted.error
    assert await ours() == []


async def port_forward_lifecycle(adapter: Any) -> None:
    """A port forward through the adapter the way the gateway page's routes
    call it: created on, read back in d_nat's names, switched off with another
    port, deleted. Each write loads behind FreeSDN's own guard."""
    from app.modules.firewall.gateway_bodies import vendor_body

    def body(**fields: Any) -> dict[str, Any]:
        return vendor_body("opnsense", "port_forward", {**FORWARD, **fields})

    async def ours() -> list[dict[str, Any]]:
        listed = await adapter.get_port_forwards()
        assert listed.success, listed.error
        assert "note" not in listed.data, listed.data  # the d_nat controller answered
        return [
            f
            for f in listed.data["port_forwards"]
            if f.get("description") == FORWARD["description"]
        ]

    for leftover in await ours():
        cleared = await adapter.delete_port_forward(leftover["uuid"])
        assert cleared.success, cleared.error
    created = await adapter.create_port_forward(body())
    assert created.success, created.error
    forward_id = created.data["uuid"]
    found = await ours()
    assert [f.get("uuid") for f in found] == [forward_id]
    seen = found[0]
    assert seen["enabled"] is True
    assert (seen["interface"], seen["protocol"]) == ("wan", "tcp")
    assert (seen["source_net"], seen["destination_port"]) == ("192.0.2.20", "8443")
    assert (seen["target_ip"], seen["target_port"]) == ("192.0.2.50", "443")

    edited = await adapter.update_port_forward(
        forward_id, body(enabled=False, destination_port="8080")
    )
    assert edited.success, edited.error
    [seen] = await ours()
    assert (seen["enabled"], seen["destination_port"]) == (False, "8080")

    deleted = await adapter.delete_port_forward(forward_id)
    assert deleted.success, deleted.error
    assert await ours() == []


async def _set_source_nat_mode(client: Any, mode: str) -> None:
    before = await client.config_restore_point()
    saved = await client.post(
        "/api/firewall/source_nat/set", {"filter": {"general": {"snat_mode": mode}}}, force=True
    )
    assert saved.get("result") == "saved", saved
    await client.apply_firewall_changes(force=True, restore_to=before)
    assert await client.source_nat_mode() == mode


async def source_nat_lifecycle(adapter: Any) -> None:
    """A manual source NAT rule. In automatic (OPNsense's default) or disabled
    mode the adapter refuses it, since OPNsense would save it and never use it;
    the scenario then switches to hybrid for the lifecycle and back at the end
    (an interrupted recording leaves the lab box in hybrid)."""
    from app.modules.firewall.gateway_bodies import vendor_body
    from app.modules.firewall.schemas import SourceNATRuleRequest

    client = adapter._api

    def body(**fields: Any) -> dict[str, Any]:
        request = SourceNATRuleRequest(**{**SOURCE_NAT, **fields})
        return vendor_body("opnsense", "source_nat", request.model_dump())

    async def ours() -> list[dict[str, Any]]:
        listed = await adapter.get_nat_rules()
        assert listed.success, listed.error
        return [r for r in _rows(listed.data) if r.get("description") == SOURCE_NAT["description"]]

    mode = await client.source_nat_mode()
    unused = mode not in ("hybrid", "advanced")
    if unused:
        refused = await adapter.create_source_nat_rule(body())
        assert not refused.success and refused.error_code == "CONFLICT", refused
        await _set_source_nat_mode(client, "hybrid")

    for leftover in await ours():
        cleared = await adapter.delete_source_nat_rule(leftover["uuid"])
        assert cleared.success, cleared.error
    created = await adapter.create_source_nat_rule(body())
    assert created.success, created.error
    rule_id = created.data["uuid"]
    found = await ours()
    assert [r.get("uuid") for r in found] == [rule_id]
    assert (found[0].get("enabled"), found[0].get("target")) == ("1", "198.51.100.10")

    edited = await adapter.update_source_nat_rule(rule_id, body(destination_net="198.51.100.0/24"))
    assert edited.success, edited.error
    [seen] = await ours()
    assert seen.get("destination_net") == "198.51.100.0/24"
    edited = await adapter.update_source_nat_rule(
        rule_id, body(destination_net="198.51.100.0/24", enabled=False)
    )
    assert edited.success, edited.error
    [seen] = await ours()
    assert seen.get("enabled") == "0"

    deleted = await adapter.delete_source_nat_rule(rule_id)
    assert deleted.success, deleted.error
    assert await ours() == []
    if unused:
        await _set_source_nat_mode(client, mode or "automatic")


SHAPER = "FreeSDN cassette shaper"


async def shaper_lifecycle(adapter: Any) -> None:
    """A traffic shaper pipe, a queue on it and a rule sending a TEST-NET
    source's WAN traffic to the queue, made the way the gateway page's routes
    make them (each call reconfigures the shaper), then changed and deleted
    rule first."""
    from app.modules.firewall.gateway_bodies import vendor_body
    from app.modules.firewall.schemas import (
        ShaperPipeRequest,
        ShaperQueueRequest,
        ShaperRuleRequest,
    )

    def pipe(**fields: Any) -> dict[str, Any]:
        base = {"bandwidth": 10, "bandwidth_metric": "Mbit", "description": f"{SHAPER} pipe"}
        request = ShaperPipeRequest(**{**base, **fields})
        return vendor_body("opnsense", "shaper_pipe", request.model_dump())

    def queue(pipe_id: str, weight: int = 50) -> dict[str, Any]:
        request = ShaperQueueRequest(description=f"{SHAPER} queue", pipe=pipe_id, weight=weight)
        return vendor_body("opnsense", "shaper_queue", request.model_dump())

    def rule(queue_id: str, **fields: Any) -> dict[str, Any]:
        base = {
            "description": f"{SHAPER} rule",
            "interface": "wan",
            "protocol": "any",
            "source": "192.0.2.60",
            "target_queue": queue_id,
            "direction": "both",
            "sequence": 10,
        }
        request = ShaperRuleRequest(**{**base, **fields})
        return vendor_body("opnsense", "shaper_rule", request.model_dump())

    async def ours(kind: str) -> list[dict[str, Any]]:
        listed = await getattr(adapter, f"get_shaper_{kind}s")()
        assert listed.success, listed.error
        return [
            r for r in listed.data[f"{kind}s"] if str(r.get("description", "")).startswith(SHAPER)
        ]

    for kind in ("rule", "queue", "pipe"):
        for leftover in await ours(kind):
            cleared = await getattr(adapter, f"delete_shaper_{kind}")(leftover["uuid"])
            assert cleared.success, cleared.error

    made = await adapter.create_shaper_pipe(pipe())
    assert made.success, made.error
    pipe_id = made.data["uuid"]
    made = await adapter.create_shaper_queue(queue(pipe_id))
    assert made.success, made.error
    queue_id = made.data["uuid"]
    made = await adapter.create_shaper_rule(rule(queue_id))
    assert made.success, made.error
    rule_id = made.data["uuid"]

    [seen_pipe] = await ours("pipe")
    assert (seen_pipe["bandwidth"], seen_pipe["bandwidth_metric"]) == (10, "Mbit")
    [seen_queue] = await ours("queue")
    assert (seen_queue["pipe"], seen_queue["weight"]) == (pipe_id, 50)
    [seen_rule] = await ours("rule")
    assert (seen_rule["uuid"], seen_rule["target_queue"]) == (rule_id, queue_id)
    assert (seen_rule["source"], seen_rule["protocol"], seen_rule["enabled"]) == (
        "192.0.2.60",
        "ip",
        True,
    )

    edited = await adapter.update_shaper_pipe(pipe_id, pipe(bandwidth=20))
    assert edited.success, edited.error
    edited = await adapter.update_shaper_queue(queue_id, queue(pipe_id, weight=70))
    assert edited.success, edited.error
    edited = await adapter.update_shaper_rule(rule_id, rule(queue_id, enabled=False))
    assert edited.success, edited.error
    assert [p["bandwidth"] for p in await ours("pipe")] == [20]
    assert [q["weight"] for q in await ours("queue")] == [70]
    assert [r["enabled"] for r in await ours("rule")] == [False]

    for kind, item in (("rule", rule_id), ("queue", queue_id), ("pipe", pipe_id)):
        deleted = await getattr(adapter, f"delete_shaper_{kind}")(item)
        assert deleted.success, deleted.error
        assert await ours(kind) == []


async def shaper_edits(adapter: Any) -> None:
    """The gateway page's edit dialogs send only what changed: the service
    passes ``model_dump(exclude_unset=True)`` through ``vendor_body(...,
    partial=True)``. A pipe edit carries its bandwidth and unit plus the change,
    a queue or rule edit only the changed fields, a new rule target both target
    fields with one empty. OPNsense keeps every field an edit leaves out, and the
    rule's direction reads back as set."""
    from app.modules.firewall.gateway_bodies import vendor_body
    from app.modules.firewall.schemas import (
        ShaperPipeRequest,
        ShaperQueueRequest,
        ShaperRuleRequest,
    )

    requests = {"pipe": ShaperPipeRequest, "queue": ShaperQueueRequest, "rule": ShaperRuleRequest}

    def whole(kind: str, **fields: Any) -> dict[str, Any]:
        return vendor_body("opnsense", f"shaper_{kind}", requests[kind](**fields).model_dump())

    def edit(kind: str, **fields: Any) -> dict[str, Any]:
        sent = requests[kind](**fields).model_dump(exclude_unset=True)
        return vendor_body("opnsense", f"shaper_{kind}", sent, partial=True)

    async def ours(kind: str) -> list[dict[str, Any]]:
        listed = await getattr(adapter, f"get_shaper_{kind}s")()
        assert listed.success, listed.error
        return [
            r for r in listed.data[f"{kind}s"] if str(r.get("description", "")).startswith(SHAPER)
        ]

    async def one(kind: str) -> dict[str, Any]:
        [row] = await ours(kind)
        return row

    for kind in ("rule", "queue", "pipe"):
        for leftover in await ours(kind):
            cleared = await getattr(adapter, f"delete_shaper_{kind}")(leftover["uuid"])
            assert cleared.success, cleared.error

    made = await adapter.create_shaper_pipe(
        whole(
            "pipe",
            bandwidth=10,
            bandwidth_metric="Mbit",
            delay_ms=5,
            description=f"{SHAPER} pipe",
        )
    )
    assert made.success, made.error
    pipe_id = made.data["uuid"]
    made = await adapter.create_shaper_queue(
        whole("queue", description=f"{SHAPER} queue", pipe=pipe_id, weight=50)
    )
    assert made.success, made.error
    queue_id = made.data["uuid"]
    made = await adapter.create_shaper_rule(
        whole(
            "rule",
            description=f"{SHAPER} rule",
            interface="wan",
            protocol="any",
            source="192.0.2.61",
            target_queue=queue_id,
            direction="both",
            sequence=11,
        )
    )
    assert made.success, made.error
    rule_id = made.data["uuid"]
    assert (await one("rule"))["direction"] == "both"

    # pipe: bandwidth and unit always, plus the change; the delay stays
    edited = await adapter.update_shaper_pipe(
        pipe_id,
        edit("pipe", bandwidth=20, bandwidth_metric="Mbit", description=f"{SHAPER} pipe 2"),
    )
    assert edited.success, edited.error
    seen = await one("pipe")
    assert (seen["bandwidth"], seen["bandwidth_metric"], seen["delay_ms"]) == (20, "Mbit", 5)
    assert seen["description"] == f"{SHAPER} pipe 2"

    # queue: the weight alone; its pipe and description stay
    edited = await adapter.update_shaper_queue(queue_id, edit("queue", weight=70))
    assert edited.success, edited.error
    seen = await one("queue")
    assert (seen["weight"], seen["pipe"], seen["description"]) == (70, pipe_id, f"{SHAPER} queue")

    # rule: the direction alone; the target, source and sequence stay
    edited = await adapter.update_shaper_rule(rule_id, edit("rule", direction="download"))
    assert edited.success, edited.error
    seen = await one("rule")
    assert (seen["direction"], seen["target_queue"], seen["target_pipe"]) == (
        "download",
        queue_id,
        "",
    )
    assert (seen["source"], seen["sequence"], seen["enabled"]) == ("192.0.2.61", 11, True)

    # rule: a new target (the pipe) sends both target fields, one empty
    edited = await adapter.update_shaper_rule(
        rule_id, edit("rule", target_pipe=pipe_id, target_queue="")
    )
    assert edited.success, edited.error
    seen = await one("rule")
    assert (seen["target_pipe"], seen["target_queue"], seen["direction"]) == (
        pipe_id,
        "",
        "download",
    )

    # rule: upload and off together
    edited = await adapter.update_shaper_rule(
        rule_id, edit("rule", direction="upload", enabled=False)
    )
    assert edited.success, edited.error
    seen = await one("rule")
    assert (seen["direction"], seen["enabled"], seen["target_pipe"]) == ("upload", False, pipe_id)

    for kind, item in (("rule", rule_id), ("queue", queue_id), ("pipe", pipe_id)):
        deleted = await getattr(adapter, f"delete_shaper_{kind}")(item)
        assert deleted.success, deleted.error
        assert await ours(kind) == []


WIREGUARD = "fsdn_cassette_wg"
# The peer's public key: 32 bytes of 0x01. Public by nature, the same on every run.
WG_PEER_KEY = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="


async def _set_wireguard(client: Any, enabled: bool) -> None:
    saved = await client.post(
        "/api/wireguard/general/set",
        {"general": {"enabled": "1" if enabled else "0"}},
        force=True,
    )
    assert saved.get("result") == "saved", saved
    await client.apply_wireguard_changes(force=True)
    assert await client.wireguard_enabled() is enabled


async def wireguard_lifecycle(adapter: Any) -> None:
    """A WireGuard instance and a peer tied to it, made the way the gateway
    page makes them (the adapter makes the instance's key pair; each call
    reconfigures WireGuard), then changed, the peer switched off, and both
    deleted, peer first. TEST-NET-2 tunnel, a listen port no WAN rule lets in.
    With Enable WireGuard off (the lab box's default) the adapter refuses,
    since nothing would come up; the scenario then switches WireGuard on for
    the lifecycle and back off at the end (an interrupted recording leaves it
    on). The instance's generated public key differs on every run, so replay
    leaves ``pubkey`` out of the comparison (the private key is redacted)."""
    from app.modules.firewall.gateway_bodies import vendor_body
    from app.modules.firewall.schemas import WireGuardPeerRequest, WireGuardServerRequest

    client = adapter._api

    def server(**fields: Any) -> dict[str, Any]:
        base = {"name": WIREGUARD, "listen_port": 51899, "tunnel_address": "198.51.100.1/24"}
        request = WireGuardServerRequest(**{**base, **fields})
        return vendor_body("opnsense", "wireguard_server", request.model_dump())

    def peer(server_id: str, **fields: Any) -> dict[str, Any]:
        base = {
            "name": f"{WIREGUARD}_peer",
            "public_key": WG_PEER_KEY,
            "tunnel_address": "198.51.100.2/32",
            "server": server_id,
            "keepalive": 25,
        }
        request = WireGuardPeerRequest(**{**base, **fields})
        return vendor_body("opnsense", "wireguard_peer", request.model_dump())

    async def ours(kind: str) -> list[dict[str, Any]]:
        listed = await getattr(adapter, f"get_wireguard_{kind}s")()
        assert listed.success, listed.error
        return [r for r in listed.data[f"{kind}s"] if str(r.get("name", "")).startswith(WIREGUARD)]

    was_on = await client.wireguard_enabled()
    if was_on is False:
        refused = await adapter.create_wireguard_server(server())
        assert not refused.success and refused.error_code == "CONFLICT", refused
        await _set_wireguard(client, True)

    for kind in ("peer", "server"):
        for leftover in await ours(kind):
            cleared = await getattr(adapter, f"delete_wireguard_{kind}")(leftover["uuid"])
            assert cleared.success, cleared.error

    made = await adapter.create_wireguard_server(server())
    assert made.success, made.error
    assert "privkey" not in made.data
    server_id = made.data["uuid"]
    made = await adapter.create_wireguard_peer(peer(server_id))
    assert made.success, made.error
    peer_id = made.data["uuid"]

    [seen_server] = await ours("server")
    assert (seen_server["uuid"], seen_server["listen_port"], seen_server["tunnel_address"]) == (
        server_id,
        51899,
        "198.51.100.1/24",
    )
    assert seen_server["peers"] == [peer_id]  # the peer's ``servers`` tied them
    assert seen_server["public_key"]  # the key pair FreeSDN made
    [seen_peer] = await ours("peer")
    assert (seen_peer["uuid"], seen_peer["public_key"], seen_peer["tunnel_address"]) == (
        peer_id,
        WG_PEER_KEY,
        "198.51.100.2/32",
    )
    assert (seen_peer["keepalive"], seen_peer["enabled"]) == (25, True)

    edited = await adapter.update_wireguard_server(server_id, server(listen_port=51898))
    assert edited.success, edited.error
    edited = await adapter.update_wireguard_peer(
        peer_id, peer(server_id, keepalive=30, enabled=False)
    )
    assert edited.success, edited.error
    assert [s["listen_port"] for s in await ours("server")] == [51898]
    assert [(p["keepalive"], p["enabled"]) for p in await ours("peer")] == [(30, False)]

    for kind, item in (("peer", peer_id), ("server", server_id)):
        deleted = await getattr(adapter, f"delete_wireguard_{kind}")(item)
        assert deleted.success, deleted.error
        assert await ours(kind) == []
    if was_on is False:
        await _set_wireguard(client, False)


# A site-to-site tunnel's id (its mark, fsdn5d2c0c55e7e0, names what is pushed).
S2S_TUNNEL = "5d2c0c55-e7e0-4c5a-9b1d-2a7e0c55e7e0"
S2S_NAME = "s2s-fsdn5d2c0c55e7e0"


def _wg_private_key() -> str:
    import base64

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    raw = X25519PrivateKey.generate().private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    return base64.b64encode(raw).decode()


async def s2s_tunnel_push(adapter: Any) -> None:
    """One side of a site-to-site WireGuard tunnel as ``generate-keys`` stores it
    (the private key decrypted), pushed the way the tunnel routes and
    ``push-config`` push it, read back on the box (the instance with its peer, the
    peer live in WireGuard's status), pushed again with new keys (the same instance and
    peer, changed in place) and removed again by the tunnel's mark. TEST-NET-2
    networks and endpoint, a listen port no WAN rule lets in. The key pairs are new on
    every run: replay leaves ``pubkey`` out (``privkey`` is redacted). Enable
    WireGuard is switched on for it and back off, as in ``wireguard_lifecycle``."""
    from tests.fixtures_harness import recording_enabled

    client = adapter._api
    side = {
        "vpn_type": "wireguard",
        "tunnel_id": S2S_TUNNEL,
        "private_key": _wg_private_key(),
        "listen_port": 51897,
        "peer_public_key": WG_PEER_KEY,
        "peer_endpoint": "198.51.100.7:51821",
        "allowed_ips": ["198.51.100.0/24"],
        "persistent_keepalive": 25,
    }
    await adapter.remove_vpn_config("lab", S2S_TUNNEL)  # an interrupted recording's
    was_on = await client.wireguard_enabled()
    if was_on is False:
        refused = await adapter.push_vpn_config("lab", side)
        assert not refused.success and "switched off" in refused.error, refused
        await _set_wireguard(client, True)

    pushed = await adapter.push_vpn_config("lab", side)
    assert pushed.success, pushed.error
    assert pushed.data["name"] == S2S_NAME

    servers = await adapter.get_wireguard_servers()
    [server] = [s for s in servers.data["servers"] if s["name"] == S2S_NAME]
    assert (server["uuid"], server["listen_port"], server["peers"]) == (
        pushed.data["server"],
        51897,
        [pushed.data["peer"]],
    )
    if recording_enabled():
        assert server["public_key"] == pushed.data["public_key"]  # this run's key pair
    peers = await adapter.get_wireguard_peers()
    [peer] = [p for p in peers.data["peers"] if p["name"] == S2S_NAME]
    assert (peer["public_key"], peer["tunnel_address"], peer["keepalive"]) == (
        WG_PEER_KEY,
        "198.51.100.0/24",
        25,
    )
    assert (peer["server_address"], peer["server_port"]) == ("198.51.100.7", 51821)
    # Up on the box: WireGuard's status lists the peer (TEST-NET never answers).
    shown = await adapter.get_wireguard_handshakes()
    assert shown.success, shown.error
    [live] = [h for h in shown.data["handshakes"] if h["public_key"] == WG_PEER_KEY]
    assert live["latest_handshake"] in (0, None)

    again = await adapter.push_vpn_config("lab", {**side, "private_key": _wg_private_key()})
    assert again.success, again.error
    assert again.data["replaced"] == []
    assert again.data["server"] == pushed.data["server"]
    assert again.data["peer"] == pushed.data["peer"]
    servers = await adapter.get_wireguard_servers()
    [server] = [s for s in servers.data["servers"] if s["name"] == S2S_NAME]
    assert server["uuid"] == pushed.data["server"] and server["peers"] == [pushed.data["peer"]]
    if recording_enabled():  # the keys are new on every run
        assert server["public_key"] == again.data["public_key"]

    removed = await adapter.remove_vpn_config("lab", S2S_TUNNEL)
    assert removed.success, removed.error
    assert removed.data["removed"] == [
        f"wg_server:{again.data['server']}",
        f"wg_peer:{again.data['peer']}",
    ]
    for kind in ("server", "peer"):
        listed = await getattr(adapter, f"get_wireguard_{kind}s")()
        assert not [r for r in listed.data[f"{kind}s"] if r["name"] == S2S_NAME]
    if was_on is False:
        await _set_wireguard(client, False)


STATIC_MAP_MAC = "02:00:5e:10:00:01"  # locally administered, no real device


async def dhcp_static_map_lifecycle(adapter: Any) -> None:
    """A static DHCP map made the way the gateway page makes it, on an OPNsense
    without ISC DHCP (the lab's 26.7: Dnsmasq serves LAN 10.251.1.0/24 from a
    range, Kea is off), so it is a Dnsmasq host with a hardware address. An
    address no DHCP server hands out is refused first; the map is then moved to
    another address and renamed, and deleted (each write reloads Dnsmasq)."""
    from app.modules.firewall.gateway_bodies import vendor_body
    from app.modules.firewall.schemas import DHCPStaticMappingRequest

    def body(**fields: Any) -> dict[str, Any]:
        base = {
            "mac_address": STATIC_MAP_MAC,
            "ip_address": "10.251.1.50",
            "hostname": "fsdn-cassette",
            "description": "FreeSDN cassette static map",
            "interface": "lan",
        }
        request = DHCPStaticMappingRequest(**{**base, **fields})
        return vendor_body("opnsense", "dhcp_static_mapping", request.model_dump())

    async def ours() -> list[dict[str, Any]]:
        listed = await adapter.get_dhcp_static_mappings()
        assert listed.success, listed.error
        return [
            m for m in listed.data["static_mappings"] if m["mac_address"].lower() == STATIC_MAP_MAC
        ]

    for leftover in await ours():
        cleared = await adapter.delete_dhcp_static_mapping(leftover["uuid"])
        assert cleared.success, cleared.error

    refused = await adapter.create_dhcp_static_mapping(body(ip_address="192.0.2.50"))
    assert not refused.success and refused.error_code == "CONFLICT", refused
    assert await ours() == []

    made = await adapter.create_dhcp_static_mapping(body())
    assert made.success, made.error
    map_id = made.data["uuid"]
    [seen] = await ours()
    assert (seen["uuid"], seen["ip_address"], seen["hostname"]) == (
        map_id,
        "10.251.1.50",
        "fsdn-cassette",
    )

    edited = await adapter.update_dhcp_static_mapping(
        map_id, body(ip_address="10.251.1.51", hostname="fsdn-cassette2")
    )
    assert edited.success, edited.error
    [seen] = await ours()
    assert (seen["ip_address"], seen["hostname"]) == ("10.251.1.51", "fsdn-cassette2")

    deleted = await adapter.delete_dhcp_static_mapping(map_id)
    assert deleted.success, deleted.error
    assert await ours() == []


async def domain_override_lifecycle(adapter: Any) -> None:
    """An Unbound domain override (a Query Forwarding entry in current OPNsense, the ``dot``
    model with ``type`` "forward"), created, moved to another server and port and
    switched off, then deleted, through the adapter the way the gateway page's
    routes do (each call reconfigures Unbound). The old ``*DomainOverride`` actions
    answered 26.7 with an empty body, which FreeSDN took as done."""
    from app.modules.firewall.gateway_bodies import vendor_body

    async def ours() -> list[dict[str, Any]]:
        listed = await adapter.get_dns_domain_overrides()
        assert listed.success, listed.error
        return [r for r in listed.data["domain_overrides"] if r["domain"] == DOMAIN["domain"]]

    for leftover in await ours():
        cleared = await adapter.delete_dns_domain_override(leftover["uuid"])
        assert cleared.success, cleared.error
    created = await adapter.create_dns_domain_override(
        vendor_body("opnsense", "dns_domain_override", DOMAIN)
    )
    assert created.success, created.error
    (row,) = await ours()
    assert row["uuid"] == created.data["uuid"]
    assert (row["server"], row["enabled"], row["description"]) == (
        "192.0.2.53",
        True,
        DOMAIN["description"],
    )

    moved = {**DOMAIN, "server": "192.0.2.54@5353", "enabled": False}
    updated = await adapter.update_dns_domain_override(
        row["uuid"], vendor_body("opnsense", "dns_domain_override", moved)
    )
    assert updated.success, updated.error
    (row,) = await ours()
    assert (row["server"], row["enabled"]) == ("192.0.2.54@5353", False)

    deleted = await adapter.delete_dns_domain_override(row["uuid"])
    assert deleted.success, deleted.error
    assert await ours() == []
    gone = await adapter.delete_dns_domain_override(row["uuid"])
    assert not gone.success and gone.error_code == "NOT_FOUND"


async def _cassette_trust(adapter: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The scenario's certificate and CA, through FreeSDN's own trust reads (which
    keep no key; the recorder redacts the box's ``prv`` / ``prv_payload``)."""
    certs = await adapter.get_certificates()
    cas = await adapter.get_certificate_authorities()
    assert certs.success and cas.success, (certs.error, cas.error)
    return (
        [c for c in certs.data["certificates"] if c["descr"] == CERT_NAME],
        [c for c in cas.data["certificate_authorities"] if c["descr"] == CA_NAME],
    )


async def _clear_cassette_trust(adapter: Any) -> None:
    certs, cas = await _cassette_trust(adapter)
    for cert in certs:
        await adapter._api.post(f"/api/trust/cert/del/{cert['uuid']}", force=True)
    for ca in cas:
        await adapter._api.post(f"/api/trust/ca/del/{ca['uuid']}", force=True)


async def openvpn_instance_lifecycle(adapter: Any) -> None:
    """An OpenVPN server instance, created switched off, switched on as TCP 11942,
    then deleted, through the adapter with the gateway API's body. OPNsense refused
    every body FreeSDN sent before (``protocol`` for ``proto``, no tunnel network, no
    certificate, no ``vpnid``). A server needs a certificate signed by a CA in the
    trust store, which FreeSDN does not manage: the scenario makes a throwaway pair on
    the box first and removes it at the end."""
    from app.modules.firewall.gateway_bodies import vendor_body

    async def ours() -> list[dict[str, Any]]:
        status = await adapter.get_openvpn_status()
        assert status.success, status.error
        return [r for r in status.data["instances"] if r.get("description") == OVPN["description"]]

    async def running() -> list[dict[str, Any]]:
        sessions = await adapter.get_openvpn_sessions()
        assert sessions.success, sessions.error
        return [r for r in _rows(sessions.data) if r.get("description") == OVPN["description"]]

    for leftover in await ours():
        cleared = await adapter.delete_openvpn_instance(leftover["uuid"])
        assert cleared.success, cleared.error
    await _clear_cassette_trust(adapter)
    ca = {
        "action": "internal",
        "descr": CA_NAME,
        "key_type": "2048",
        "digest": "sha256",
        "lifetime": "30",
        "commonname": "fsdn-cassette-ca",
        "country": "NL",
    }
    await adapter._api.post("/api/trust/ca/add", {"ca": ca}, force=True)
    _, (ca_row,) = await _cassette_trust(adapter)
    cert = {
        "action": "internal",
        "descr": CERT_NAME,
        "caref": ca_row["refid"],
        "cert_type": "server_cert",
        "key_type": "2048",
        "digest": "sha256",
        "lifetime": "30",
        "commonname": "fsdn-cassette-server",
    }
    await adapter._api.post("/api/trust/cert/add", {"cert": cert}, force=True)
    (cert_row,), _ = await _cassette_trust(adapter)

    created = await adapter.create_openvpn_instance(
        vendor_body("opnsense", "openvpn_instance", {**OVPN, "certificate": cert_row["refid"]})
    )
    assert created.success, created.error
    (row,) = await ours()
    assert row["uuid"] == created.data["uuid"]
    assert str(row["vpnid"]).isdigit()  # OPNsense picked a free one
    assert (row["role"], row["proto"], row["port"], row["server"], row["cert"]) == (
        "server",
        "udp",
        "11941",
        "198.18.10.0/24",
        cert_row["refid"],
    )
    assert row["enabled"] == "0" and await running() == []

    updated = await adapter.update_openvpn_instance(
        row["uuid"],
        vendor_body(
            "opnsense",
            "openvpn_instance",
            {"protocol": "tcp", "port": 11942, "enabled": True},
            partial=True,
        ),
    )
    assert updated.success, updated.error
    (row,) = await ours()
    assert (row["proto"], row["port"], row["enabled"], row["server"]) == (
        "tcp",
        "11942",
        "1",
        "198.18.10.0/24",
    )
    (server,) = await running()  # started by the reconfigure
    assert (server["type"], server["id"]) == ("server", row["uuid"])

    deleted = await adapter.delete_openvpn_instance(row["uuid"])
    assert deleted.success, deleted.error
    assert await ours() == [] and await running() == []
    gone = await adapter.delete_openvpn_instance(row["uuid"])
    assert not gone.success and gone.error_code == "NOT_FOUND"
    await _clear_cassette_trust(adapter)
    assert await _cassette_trust(adapter) == ([], [])


async def dhcp_scope_lifecycle(adapter: Any) -> None:
    """The distribution engine's brain steps for VLAN 3998 on an OPNsense whose DHCP
    is Dnsmasq's (the lab's 26.7). The operator made the VLAN a routed interface first
    (``opt1``, 198.18.98.1/24: OPNsense's API cannot address an interface), so the brain
    step finds it and reports it as already there; the VLAN's DHCP scope is a Dnsmasq
    range on ``opt1`` marked as FreeSDN's, with Dnsmasq listening there; a second create
    finds it, one with a domain and another lease time changes it (E527), a range outside
    the network is refused, the delete removes only that range and a second delete finds
    nothing to do."""
    name = f"vlan{DHCP_TAG}"
    marker = f"[FreeSdn:managed] {name}"

    async def ours() -> list[dict[str, Any]]:
        # As a removal reads it: the lab's listing is one that says it is whole (E765).
        listed = await adapter._api.search_dnsmasq_ranges()
        return [
            r for r in adapter._all_rows(listed, "Dnsmasq range") if r.get("description") == marker
        ]

    if await ours():
        cleared = await adapter.delete_dhcp_scope(name)
        assert cleared.success, cleared.error

    brain = await adapter.create_vlan_interface(
        vlan_id=DHCP_TAG,
        name="fsdn-cassette",
        subnet=DHCP_SUBNET,
        gateway_ip=DHCP_GATEWAY,
        description="[FreeSdn:managed] fsdn-cassette",
    )
    assert brain.success, brain.error
    assert brain.data["already_existed"] is True and brain.data["interface"] == "opt1"

    scope = {
        "interface": name,
        "range_start": DHCP_RANGE[0],
        "range_end": DHCP_RANGE[1],
        "gateway": DHCP_GATEWAY,
        "subnet": DHCP_SUBNET,
    }
    made = await adapter.create_dhcp_scope(**scope)
    assert made.success, made.error
    assert (made.data["backend"], made.data["interface"]) == ("dnsmasq", "opt1")
    [seen] = await ours()
    assert (seen["interface"], seen["start_addr"], seen["end_addr"]) == ("opt1", *DHCP_RANGE)
    assert "opt1" in await adapter._api.get_dnsmasq_listen_interfaces()

    again = await adapter.create_dhcp_scope(**scope)
    assert again.success and again.data["already_existed"] is True, again
    assert again.data["uuid"] == made.data["uuid"]

    changed = await adapter.create_dhcp_scope(**scope, domain_name=DHCP_DOMAIN, lease_time=7200)
    assert changed.success and changed.data["already_existed"] is True, changed
    assert f"domain now {DHCP_DOMAIN}" in changed.data["left_in_place"], changed.data
    [seen] = await ours()
    assert (seen["domain"], str(seen["lease_time"])) == (DHCP_DOMAIN, "7200"), seen
    assert (seen["interface"], seen["start_addr"], seen["end_addr"]) == ("opt1", *DHCP_RANGE)

    outside = await adapter.create_dhcp_scope(
        **{**scope, "range_start": "192.0.2.100", "range_end": "192.0.2.200"}
    )
    assert not outside.success and outside.error_code == "INVALID_CONFIG", outside
    assert len(await ours()) == 1

    deleted = await adapter.delete_dhcp_scope(name)
    assert deleted.success and not deleted.data.get("already_absent"), deleted
    assert await ours() == []
    gone = await adapter.delete_dhcp_scope(name)
    assert gone.success and gone.data["already_absent"] is True, gone


DHCP_DOMAIN = "fsdn-cassette.example"
KEA_POOLS = (f"{DHCP_RANGE[0]}-{DHCP_RANGE[1]}", "198.18.98.110-198.18.98.190")


def _selected(field: Any) -> list[str]:
    """The chosen values of a 26.x option-list field (a dict of options)."""
    if not isinstance(field, dict):
        return [str(field)] if field else []
    return [k for k, v in field.items() if isinstance(v, dict) and str(v.get("selected")) == "1"]


async def _set_kea(client: Any, enabled: bool, interfaces: list[str]) -> None:
    general = {"enabled": "1" if enabled else "0", "interfaces": ",".join(interfaces)}
    await client.post("/api/kea/dhcpv4/set", {"dhcpv4": {"general": general}}, force=True)
    await client.post("/api/kea/service/reconfigure", force=True)


async def kea_scope_lifecycle(adapter: Any) -> None:
    """The DHCP scope for VLAN 3998 on an OPNsense whose DHCP is Kea's: the lab's 26.7
    with Kea switched on for the run (listening on LAN only) and put back after. The
    scope is a Kea subnet on opt1's network (198.18.98.0/24, from the interface, not
    the caller) with FreeSDN's marker, its routers and DNS option set and Kea told to
    listen on opt1; a second create finds it, one with other DNS servers, a domain and
    another lease time changes it (E527), a range outside the network is refused, an edit
    of the pool lands, the delete removes only that subnet and a second delete finds
    nothing to do (it used to fall through to the ISC API, which 26.x lacks)."""
    name = f"vlan{DHCP_TAG}"
    marker = f"[FreeSdn:managed] {name}"
    client = adapter._api

    async def ours() -> list[dict[str, Any]]:
        return [
            r
            for r in _rows(await client.get_kea_dhcpv4_subnets())
            if r.get("description") == marker
        ]

    async def stored(uuid: str) -> dict[str, Any]:
        reply = await client.get(f"/api/kea/dhcpv4/getSubnet/{uuid}")
        return dict(reply["subnet4"])

    before = await client.get_kea_listen_interfaces()
    await _set_kea(client, True, ["lan"])
    try:
        if await ours():
            cleared = await adapter.delete_dhcp_scope(name)
            assert cleared.success, cleared.error
        assert await adapter._detect_dhcp_backend() == "kea"

        scope = {
            "interface": name,
            "range_start": DHCP_RANGE[0],
            "range_end": DHCP_RANGE[1],
            "gateway": DHCP_GATEWAY,
            "subnet": DHCP_SUBNET,
            "dns_servers": [DHCP_GATEWAY],
            "lease_time": 7200,
        }
        made = await adapter.create_dhcp_scope(**scope)
        assert made.success, made.error
        assert (made.data["backend"], made.data["interface"]) == ("kea", "opt1")
        assert made.data["subnet"] == DHCP_SUBNET and made.data["listen_added"] is True
        [seen] = await ours()
        row = await stored(seen["uuid"])
        assert (row["subnet"], row["pools"], row["valid_lifetime"]) == (
            DHCP_SUBNET,
            KEA_POOLS[0],
            "7200",
        )
        assert _selected(row["option_data"]["routers"]) == [DHCP_GATEWAY]
        assert _selected(row["option_data"]["domain_name_servers"]) == [DHCP_GATEWAY]
        assert sorted(await client.get_kea_listen_interfaces()) == ["lan", "opt1"]

        again = await adapter.create_dhcp_scope(**scope)
        assert again.success and again.data["already_existed"] is True, again
        assert again.data["uuid"] == made.data["uuid"]

        servers = [DHCP_GATEWAY, "192.0.2.53"]
        other = {"dns_servers": servers, "domain_name": DHCP_DOMAIN, "lease_time": 3600}
        changed = await adapter.create_dhcp_scope(**{**scope, **other})
        assert changed.success and changed.data["already_existed"] is True, changed
        assert f"domain now {DHCP_DOMAIN}" in changed.data["left_in_place"], changed.data
        row = await stored(made.data["uuid"])
        assert (row["pools"], row["valid_lifetime"]) == (KEA_POOLS[0], "3600"), row
        # One option per server, or all in one comma list: both name the same servers.
        held = ",".join(_selected(row["option_data"]["domain_name_servers"])).split(",")
        assert sorted(held) == sorted(servers), row
        assert _selected(row["option_data"]["domain_name"]) == [DHCP_DOMAIN], row

        outside = await adapter.create_dhcp_scope(
            **{**scope, "range_start": "192.0.2.100", "range_end": "192.0.2.200"}
        )
        assert not outside.success and outside.error_code == "INVALID_CONFIG", outside
        assert len(await ours()) == 1

        edited = await client.set_kea_dhcpv4_subnet(
            made.data["uuid"], {"pools": KEA_POOLS[1]}, force=True
        )
        assert edited.get("result") == "saved", edited
        await client.apply_kea_changes(force=True)
        assert (await stored(made.data["uuid"]))["pools"] == KEA_POOLS[1]

        deleted = await adapter.delete_dhcp_scope(name)
        assert deleted.success and not deleted.data.get("already_absent"), deleted
        assert await ours() == []
        gone = await adapter.delete_dhcp_scope(name)
        assert gone.success and gone.data["already_absent"] is True, gone
    finally:
        await _set_kea(client, False, before)
    assert await adapter._detect_dhcp_backend() == "dnsmasq"


# The lab's WAN gateway (lab-edge), which answers ping, and a name that never resolves.
PROBE_TARGET = "10.250.0.1"
NO_SUCH_HOST = "no-such-host.invalid"


async def diagnostics_probes(adapter: Any) -> None:
    """Ping and traceroute from the firewall, as the gateway page's Diagnostics tab
    runs them: to the lab's gateway, and to a name that does not resolve. On 26.x a
    ping is a job (made, run, read, stopped and removed: none is left) and a
    traceroute answers at once; the old ``diagnostics/interface`` paths are gone."""
    ping = await adapter.run_ping(PROBE_TARGET, 2)
    assert ping.success, ping.error
    assert ping.data["packets_sent"] >= 2 and ping.data["packets_received"] >= 1, ping.data
    assert ping.data["avg_ms"] is not None and ping.data["error"] is None, ping.data

    trace = await adapter.run_traceroute(PROBE_TARGET)
    assert trace.success, trace.error
    assert trace.data["hops"][0]["address"] == PROBE_TARGET, trace.data

    lost = await adapter.run_ping(NO_SUCH_HOST, 2)
    assert not lost.success and "Unknown host" in (lost.error or ""), lost
    nowhere = await adapter.run_traceroute(NO_SUCH_HOST)
    assert not nowhere.success and "unknown host" in (nowhere.error or ""), nowhere

    assert _rows(await adapter._api.get("/api/diagnostics/ping/searchJobs")) == []


async def system_reads_and_actions(adapter: Any) -> None:
    """The gateway page's System and Diagnostics reads and runtime actions on the lab
    box: the system and firewall logs (5 lines each), the installed packages (only
    the installed ones out of firmware/info's whole catalogue), IDS alerts (Suricata
    is off: none), an ARP flush, and cron stopped, started and restarted, each read
    back from the service list. Nothing is left changed: cron runs at the end."""
    system = await adapter.get_system_log(5)
    assert system.success, system.error
    lines = _rows(system.data)
    assert 0 < len(lines) <= 5 and all("line" in r for r in lines), system.data
    firewall = await adapter.get_firewall_log(5)
    assert firewall.success and len(_rows(firewall.data)) <= 5, firewall

    packages = await adapter.get_installed_packages()
    assert packages.success, packages.error
    listed = packages.data["packages"]
    assert "opnsense" in {p["name"] for p in listed}, [p["name"] for p in listed][:20]
    assert all(p["installed"] for p in listed) and packages.data["count"] == len(listed)

    alerts = await adapter.get_ids_alerts(5)
    assert alerts.success and alerts.data["count"] == 0, alerts

    flushed = await adapter.flush_arp()
    assert flushed.success and isinstance(flushed.data["deleted"], list), flushed

    async def cron_running() -> bool:
        rows = _rows(await adapter._api.get_services())
        [cron] = [r for r in rows if r.get("id") == "cron"]
        return str(cron.get("running")) == "1"

    try:
        stopped = await adapter.stop_service("cron")
        assert stopped.success, stopped.error
        assert await cron_running() is False
        started = await adapter.start_service("cron")
        assert started.success, started.error
        assert await cron_running() is True
        restarted = await adapter.restart_service("cron")
        assert restarted.success, restarted.error
        assert await cron_running() is True
    finally:
        if not await cron_running():
            await adapter.start_service("cron")


HISTORY_ALIAS = {
    **ALIAS,
    "name": "fsdn_cassette_history",
    "content": "192.0.2.11",
    "description": "FreeSDN cassette history (safe to delete)",
}
NO_SUCH_ENTRY = "config-1000000000.0001.xml"


async def config_history_lifecycle(adapter: Any) -> None:
    """OPNsense's configuration history through the gateway page's entry points.

    An alias added after history entry A is gone from the configuration once A is
    restored, and the answer says OPNsense reloads no service on a revert (on the lab's
    26.7 the alias's table stayed in pf); the entry that held the alias is deleted; a
    second delete and a revert of an entry OPNsense never had are not found."""
    client = adapter._api
    name = HISTORY_ALIAS["name"]

    async def ours() -> list[dict[str, Any]]:
        return [r for r in _rows(await client.get_aliases(name)) if r.get("name") == name]

    async def history() -> list[str]:
        listed = await adapter.get_backup_list()
        assert listed.success, listed.error
        return [b["filename"] for b in listed.data["backups"]]

    for leftover in await ours():
        await client.delete_alias(leftover["uuid"], force=True)
        await client.apply_alias_changes(force=True)

    [before, *_] = await history()
    added = await client.add_alias(HISTORY_ALIAS, force=True)
    assert added.get("result") == "saved", added
    await client.apply_alias_changes(force=True)
    [holding, *_] = await history()
    assert holding != before and len(await ours()) == 1

    reverted = await adapter.revert_backup(before)
    assert reverted.success and reverted.data["services_reloaded"] is False, reverted
    assert "does not reload its services" in reverted.message
    assert await ours() == []
    assert holding in await history()  # the revert saved a new entry; the old ones stay

    deleted = await adapter.delete_backup(holding)
    assert deleted.success and deleted.data["status"] == "deleted", deleted
    assert holding not in await history()
    again = await adapter.delete_backup(holding)
    assert not again.success and again.error_code == "NOT_FOUND", again
    missing = await adapter.revert_backup(NO_SUCH_ENTRY)
    assert not missing.success and missing.error_code == "NOT_FOUND", missing


IDS_LAB_SID = "9000001"
IDS_UNKNOWN_SID = "2999999"
# ET SCAN NMAP -sO, in ET Open's emerging-scan.rules, off by default.
IDS_ET_SID = "2000536"
IDS_ET_RULESET = "emerging-scan.rules"


async def ids_lifecycle(adapter: Any) -> None:
    """IDS from turned off to on and back, through the gateway page's entry points.

    The lab box carries one local rule, SID 9000001 (``freesdn-lab.rules`` in
    Suricata's rule source folder, put there over SSH: no ruleset is downloaded).
    A start while IDS is turned off is refused (OPNsense would answer "OK" and stay
    stopped); turning it on in detection mode on LAN starts Suricata; the rule is
    turned off and on again and read back; an unknown SID is not found; the empty
    alert log is cleared; stop, a second stop, start and restart report the state
    OPNsense then shows; turning IDS off stops it and the interfaces are put back.
    OPNsense adds its own daily rule-update cron job the first time IDS is applied
    (as its GUI does); no ruleset is enabled, so it downloads nothing."""
    from app.modules.firewall.gateway_bodies import vendor_body

    def body(**fields: Any) -> dict[str, Any]:
        return vendor_body("opnsense", "ids_settings", fields, partial=True)

    async def state() -> str:
        return str((await adapter._api.get_ids_status())["status"])

    async def lab_rule_on() -> bool:
        rows = _rows(await adapter._api.get_ids_rules())
        [row] = [r for r in rows if str(r.get("sid")) == IDS_LAB_SID]
        return str(row["enabled"]) == "1"

    before = (await adapter.get_ids_settings()).data
    if await state() != "disabled":  # left on by an interrupted recording
        off = await adapter.update_ids_settings(body(enabled=False))
        assert off.success, off.error

    refused = await adapter.start_ids()
    assert not refused.success and refused.error_code == "CONFLICT", refused
    assert await state() == "disabled"

    on = await adapter.update_ids_settings(body(enabled=True, ips_mode=False, interfaces=["lan"]))
    assert on.success and on.data["status"] == "running", on
    now = (await adapter.get_ids_settings()).data
    assert (now["enabled"], now["ips_mode"], now["interfaces"]) == (True, False, ["lan"])

    rule_off = await adapter.toggle_ids_rule(IDS_LAB_SID, False)
    assert rule_off.success, rule_off.error
    assert await lab_rule_on() is False
    rule_on = await adapter.toggle_ids_rule(IDS_LAB_SID, True)
    assert rule_on.success, rule_on.error
    assert await lab_rule_on() is True
    unknown = await adapter.toggle_ids_rule(IDS_UNKNOWN_SID, True)
    assert not unknown.success and unknown.error_code == "NOT_FOUND", unknown

    cleared = await adapter.drop_ids_alert_log()
    assert cleared.success and cleared.data["dropped"] is True, cleared

    stopped = await adapter.stop_ids()
    assert stopped.success and stopped.data == {"status": "stopped"}, stopped
    again = await adapter.stop_ids()
    assert again.success and again.data["already_stopped"] is True, again
    started = await adapter.start_ids()
    assert started.success and started.data == {"status": "running"}, started
    restarted = await adapter.restart_ids()
    assert restarted.success and restarted.data == {"status": "running"}, restarted

    off = await adapter.update_ids_settings(body(enabled=False, interfaces=before["interfaces"]))
    assert off.success and off.data["status"] == "disabled", off
    idle = await adapter.stop_ids()
    assert idle.success and idle.data["already_stopped"] is True, idle
    assert (await adapter.get_ids_settings()).data["interfaces"] == before["interfaces"]


async def ids_rules_update(adapter: Any) -> None:
    """ET Open rules downloaded and one rule switched, with IDS turned off (the default).

    Before recording, one ET Open ruleset (emerging-scan.rules) was enabled on the lab
    box in OPNsense's GUI (FreeSDN has no ruleset switch; owner approval 2026-12-06 for
    the download). The update downloads it and reports its date. Rule 2000536, off by
    default, is turned on and off again and read back each time: OPNsense's reload
    installs the rules and then fails to signal a Suricata that is not running, so the
    change is reported as saved, taking effect when IDS is next applied."""

    async def et_rule() -> str:
        info = await adapter._api.get(f"/api/ids/settings/getRuleInfo/{IDS_ET_SID}")
        # What an alert's severity is read from (``_rule_severities``).
        assert info["classtype"] == "attempted-recon", info
        return str(info["enabled"])

    assert str((await adapter._api.get_ids_status())["status"]) == "disabled"
    updated = await adapter.update_ids_rules()
    assert updated.success, updated.error
    assert IDS_ET_RULESET in [r["filename"] for r in updated.data["rulesets"]]
    assert all(r["downloaded"] for r in updated.data["rulesets"]), updated.data

    on = await adapter.toggle_ids_rule(IDS_ET_SID, True)
    assert on.success and on.data["reloaded"] is False, on
    assert on.data["status"] == "disabled" and "IDS is turned off" in on.message
    assert await et_rule() == "1"
    off = await adapter.toggle_ids_rule(IDS_ET_SID, False)
    assert off.success and off.data["reloaded"] is False, off
    assert await et_rule() == "0"


CRON_DESCRIPTION = "FreeSDN cassette cron (safe to delete)"
# Off, and a harmless configd action (the cron page's "Rotate log files").
CRON_JOB = {
    "enabled": "0",
    "minutes": "17",
    "hours": "3",
    "days": "1",
    "months": "*",
    "weekdays": "*",
    "who": "root",
    "command": "syslog archive",
    "parameters": "",
    "description": CRON_DESCRIPTION,
}


async def cron_lifecycle(adapter: Any) -> None:
    """A scheduled job made, changed and deleted the way the staged cron applier
    does it (``services/adapter_opnsense_cron.py``: the client with ``force=True``),
    each step committed by the staged ``opnsense.cron.apply`` (cron reconfigure)."""
    client = adapter._api

    async def ours() -> list[dict[str, Any]]:
        rows = _rows(await client.get_cron_jobs())
        return [r for r in rows if r.get("description") == CRON_DESCRIPTION]

    async def commit() -> None:
        applied = await client.apply_cron_changes(force=True)
        assert applied.get("status") == "ok", applied

    leftovers = await ours()
    for leftover in leftovers:
        await client.delete_cron_job(leftover["uuid"], force=True)
    if leftovers:
        await commit()

    added = await client.add_cron_job(CRON_JOB, force=True)
    assert added.get("result") == "saved", added
    await commit()
    [seen] = await ours()
    assert (seen["uuid"], seen["hours"], seen["command"], seen["enabled"]) == (
        added["uuid"],
        "3",
        "syslog archive",
        "0",
    )

    # An edit names only what it changes; the rest of the job stays.
    edited = await client.update_cron_job(added["uuid"], {"hours": "4"}, force=True)
    assert edited.get("result") == "saved", edited
    await commit()
    [seen] = await ours()
    assert (seen["hours"], seen["minutes"], seen["command"]) == ("4", "17", "syslog archive")

    deleted = await client.delete_cron_job(added["uuid"], force=True)
    assert deleted.get("result") == "deleted", deleted
    await commit()
    assert await ours() == []


async def reboot_call(adapter: Any) -> None:
    """The System tab's Reboot: OPNsense answers before the box goes down. A
    recording holds only the call and that answer; the lab box was seen going
    away and coming back with every service running (PLAN-27.01, section 1)."""
    done = await adapter.reboot_device()
    assert done.success, done.error
    assert done.message == "Reboot initiated"


async def halt_call(adapter: Any) -> None:
    """The System tab's Halt: OPNsense answers before the OS powers off. The lab
    VM is stopped after a halt and is started again from Proxmox."""
    done = await adapter.halt_device()
    assert done.success, done.error
    assert done.message == "Halt initiated"


Scenario = Callable[[Any], Awaitable[None]]
SCENARIOS: list[tuple[str, Scenario]] = [
    ("alias_lifecycle", alias_lifecycle),
    ("rule_lifecycle", rule_lifecycle),
    ("vlan_lifecycle", vlan_lifecycle),
    ("ids_rules_update", ids_rules_update),
    ("host_override_lifecycle", host_override_lifecycle),
    ("static_route_lifecycle", static_route_lifecycle),
    ("port_forward_lifecycle", port_forward_lifecycle),
    ("source_nat_lifecycle", source_nat_lifecycle),
    ("shaper_lifecycle", shaper_lifecycle),
    ("shaper_edits", shaper_edits),
    ("wireguard_lifecycle", wireguard_lifecycle),
    ("s2s_tunnel_push", s2s_tunnel_push),
    ("dhcp_static_map_lifecycle", dhcp_static_map_lifecycle),
    ("domain_override_lifecycle", domain_override_lifecycle),
    ("openvpn_instance_lifecycle", openvpn_instance_lifecycle),
    ("dhcp_scope_lifecycle", dhcp_scope_lifecycle),
    ("kea_scope_lifecycle", kea_scope_lifecycle),
    ("ids_lifecycle", ids_lifecycle),
    ("config_history_lifecycle", config_history_lifecycle),
    ("cron_lifecycle", cron_lifecycle),
    ("diagnostics_probes", diagnostics_probes),
    ("system_reads_and_actions", system_reads_and_actions),
    ("reboot_call", reboot_call),
    ("halt_call", halt_call),
]
# Request fields that differ on every run of a scenario, left out of the replay check.
IGNORED_BODY_KEYS: dict[str, tuple[str, ...]] = {
    # The instance's key pair is made at apply time; the private key is redacted.
    "wireguard_lifecycle": ("pubkey",),
    "s2s_tunnel_push": ("pubkey",),
}


async def _adapter() -> Any:
    return await cassette_adapter(
        "opnsense",
        host="opnsense.invalid",
        username="replay",
        password="replay",
        port=443,
        use_ssl=True,
        verify_ssl=False,
    )


async def _run(name: str, scenario: Scenario) -> None:
    with use_cassette(
        f"opnsense/write_{name}",
        verify_ssl=False,
        ignore_body_keys=IGNORED_BODY_KEYS.get(name, ()),
    ):
        async with await _adapter() as adapter:
            with apply_window():
                await scenario(adapter)


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_write_lifecycle_replays(name: str, scenario: Scenario) -> None:
    require_lab_write_target()
    await _run(name, scenario)


# ---- the scenarios against an in-memory OPNsense (runs in CI) -----------------


class _FakeOpnsense:
    """Just enough of OPNsense 26.x's API for the scenarios above."""

    def __init__(self) -> None:
        self.aliases: dict[str, dict[str, Any]] = {}
        self.rules: dict[str, dict[str, Any]] = {}
        self.vlans: dict[str, dict[str, Any]] = {}
        self.hosts: dict[str, dict[str, Any]] = {}
        self.routes: dict[str, dict[str, Any]] = {}
        self.forwards: dict[str, dict[str, Any]] = {}
        self.snats: dict[str, dict[str, Any]] = {}
        self.snat_mode = "automatic"
        self.shaper: dict[str, dict[str, dict[str, Any]]] = {"pipe": {}, "queue": {}, "rule": {}}
        self.wg_enabled = "0"
        self.dnsmasq_hosts: dict[str, dict[str, Any]] = {}
        self.dots: dict[str, dict[str, Any]] = {}
        self.ovpn: dict[str, dict[str, Any]] = {}
        self.trust: dict[str, dict[str, dict[str, Any]]] = {"ca": {}, "cert": {}}
        self.wg: dict[str, dict[str, dict[str, Any]]] = {"server": {}, "client": {}}
        # The operator's routed VLAN 3998 (assigned as opt1 with its gateway address):
        # theirs, not FreeSDN's, so it is not among the things a scenario cleans up.
        self.operator_vlans = {
            OPERATOR_VLAN_UUID: {
                "if": "vtnet1",
                "tag": str(DHCP_TAG),
                "proto": "802.1q",
                "descr": "operator VLAN",
                # 26.7 shows an assigned VLAN's device with the interface's label.
                "vlanif": "vlan02 [GUESTS]",
            }
        }
        self.ranges: dict[str, dict[str, Any]] = {}
        self.listen = ["lan"]
        # Kea: off and listening nowhere, as on the lab box.
        self.kea = {"enabled": "0", "interfaces": []}
        self.kea_subnets: dict[str, dict[str, Any]] = {}
        # IDS: turned off, on WAN, one local rule; Suricata runs only while on.
        self.ids = {"enabled": "0", "mode": "pcap", "interfaces": "wan"}
        self.suricata = False
        self.ids_rules = {IDS_LAB_SID: "1", IDS_ET_SID: "0"}
        self.cron: dict[str, dict[str, Any]] = {}
        self.ping_jobs: dict[str, dict[str, Any]] = {}
        self.cron_running = "1"
        # Enabled rulesets and when each was last downloaded (None: never).
        self.ids_rulesets: dict[str, str | None] = {IDS_ET_RULESET: None}
        self.alert_logs = 0
        self.savepoints = 0
        self.history = 0
        # Configuration history: each listing stands for a save since the last one (a
        # new newest entry), holding the aliases as they were, which a revert puts back.
        self.saved: dict[str, dict[str, dict[str, Any]]] = {}

    @staticmethod
    def _search(items: dict[str, dict[str, Any]], body: dict[str, Any], field: str) -> dict:
        phrase = str(body.get("searchPhrase") or "")
        rows = [{"uuid": u, **v} for u, v in items.items() if phrase in str(v.get(field, ""))]
        return {"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content) if request.content else {}
        new_id = str(uuid_mod.uuid4())

        def ok(payload: Any) -> httpx.Response:
            return httpx.Response(200, json=payload)

        # The MVC getters the client reads before each set* (lab 26.7): the item
        # under its key, or [] for an id the box does not hold; the alias getter
        # still lists the aliases under ``content``.
        getters = {
            "firewall/alias/getItem": ("alias", self.aliases),
            "firewall/source_nat/getRule": ("rule", self.snats),
            "firewall/d_nat/getRule": ("rule", self.forwards),
            "unbound/settings/getHostOverride": ("host", self.hosts),
            "unbound/settings/getForward": ("dot", self.dots),
            "routes/routes/getroute": ("route", self.routes),
            "openvpn/instances/get": ("instance", self.ovpn),
            "trafficshaper/settings/getPipe": ("pipe", self.shaper["pipe"]),
            "trafficshaper/settings/getQueue": ("queue", self.shaper["queue"]),
            "trafficshaper/settings/getRule": ("rule", self.shaper["rule"]),
            "cron/settings/getJob": ("job", self.cron),
            "dnsmasq/settings/getRange": ("range", self.ranges),
            "kea/dhcpv4/getSubnet": ("subnet4", self.kea_subnets),
            "wireguard/server/getServer": ("server", self.wg["server"]),
            "wireguard/client/getClient": ("client", self.wg["client"]),
        }
        got = re.fullmatch(r"/api/(.+)/([^/]+)", path) if request.method == "GET" else None
        if got and got[1] in getters:
            key, held = getters[got[1]]
            if got[1].startswith("wireguard/") and got[2] in held:
                return ok({key: self._wireguard_item(key, got[2])})
            if key == "job" and got[2] in held:  # its command is a choice from a list
                job = held[got[2]]
                command = {str(job["command"]): {"value": "", "selected": 1}}
                return ok({"job": {**job, "command": command}})
            if got[2] in held:
                return ok({key: held[got[2]]})
            if key == "alias":
                listed = {a["name"]: {"selected": 0, "value": a["name"]} for a in held.values()}
                return ok({"alias": {"content": listed}})
            return ok([])

        if path == "/api/core/system/status":
            return ok({"status": "ok"})
        if path == "/api/core/backup/backups/this":
            # Newest first, as OPNsense lists its configuration history.
            self.history += 1
            self.saved[f"config-17648351{self.history:02d}.5306.xml"] = copy.deepcopy(self.aliases)
            entry = {"time_iso": "2026-12-06T05:00:00+00:00", "filesize": 61000, "description": ""}
            return ok({"items": [{"id": i, **entry} for i in reversed(self.saved)]})
        if m := re.fullmatch(r"/api/core/backup/deleteBackup/(.+)", path):
            return ok(
                {"status": "deleted" if self.saved.pop(m[1], None) is not None else "not_found"}
            )
        if m := re.fullmatch(r"/api/core/backup/revertBackup/(.+)", path):
            if m[1] not in self.saved:
                return ok({"status": "not_found"})
            self.aliases = copy.deepcopy(self.saved[m[1]])
            return ok({"status": "reverted"})
        # aliases
        if path == "/api/firewall/alias/searchItem":
            return ok(self._search(self.aliases, body, "name"))
        if path == "/api/firewall/alias/addItem":
            self.aliases[new_id] = dict(body["alias"])
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/firewall/alias/setItem/(.+)", path):
            if m[1] not in self.aliases:
                return ok({"result": "failed"})
            self.aliases[m[1]] = dict(body["alias"])
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/firewall/alias/delItem/(.+)", path):
            return ok({"result": "deleted" if self.aliases.pop(m[1], None) else "not found"})
        if path in ("/api/firewall/alias/reconfigure", "/api/interfaces/vlan_settings/reconfigure"):
            return ok({"status": "ok"})
        # filter rules + savepoint
        if path == "/api/firewall/filter/searchRule":
            return ok(self._search(self.rules, body, "description"))
        if path == "/api/firewall/filter/addRule":
            rule = dict(body["rule"])
            # OPNsense's filter model has ``enabled`` (default on) and no
            # ``disabled``: like the real API, an unknown field is dropped.
            rule.pop("disabled", None)
            rule.setdefault("enabled", "1")
            self.rules[new_id] = rule
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/firewall/filter/getRule/(.+)", path):
            return ok({"rule": self.rules[m[1]]} if m[1] in self.rules else [])
        if m := re.fullmatch(r"/api/firewall/filter/setRule/(.+)", path):
            if m[1] not in self.rules:
                return ok({"result": "failed"})
            self.rules[m[1]].update(body["rule"])
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/firewall/filter/toggleRule/(.+)/([01])", path):
            self.rules[m[1]]["enabled"] = m[2]
            return ok({"result": "Enabled" if m[2] == "1" else "Disabled", "changed": True})
        if m := re.fullmatch(r"/api/firewall/filter/delRule/(.+)", path):
            return ok({"result": "deleted" if self.rules.pop(m[1], None) else "not found"})
        if path == "/api/firewall/filter/savepoint":
            self.savepoints += 1
            return ok(
                {"status": "ok", "retention": "60", "revision": f"1764835200.{self.savepoints:04d}"}
            )
        if re.fullmatch(r"/api/firewall/filter/(apply|(apply|cancelRollback)/[\d.]+)", path):
            return ok({"status": "OK\n\n"})
        # interfaces + VLANs
        if path == "/api/interfaces/overview/export":
            return ok(
                [
                    {
                        "identifier": "wan",
                        "description": "WAN",
                        "device": "vtnet0",
                        "status": "up",
                        "link_type": "ethernet",
                        "is_physical": True,
                        "addr4": "10.250.0.11/24",
                    },
                    {
                        "identifier": "lan",
                        "description": "LAN",
                        "device": "vtnet1",
                        "status": "up",
                        "link_type": "ethernet",
                        "is_physical": True,
                        "addr4": "10.251.1.1/24",
                    },
                    {
                        "identifier": "opt1",
                        "description": "GUESTS",
                        "device": "vlan02",
                        "status": "up",
                        "link_type": "vlan",
                        "is_physical": False,
                        "addr4": f"{DHCP_GATEWAY}/24",
                        "ipv4": [{"ipaddr": f"{DHCP_GATEWAY}/24"}],
                    },
                ]
            )
        if path == "/api/diagnostics/interface/get_interface_statistics":
            return ok({"statistics": {}})
        if path == "/api/interfaces/vlan_settings/searchItem":
            return ok(self._search({**self.operator_vlans, **self.vlans}, body, "descr"))
        if path == "/api/interfaces/vlan_settings/addItem":
            vlan = dict(body["vlan"])
            vlan["vlanif"] = f"vlan0.{vlan['tag']}"
            self.vlans[new_id] = vlan
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/interfaces/vlan_settings/delItem/(.+)", path):
            return ok({"result": "deleted" if self.vlans.pop(m[1], None) else "not found"})
        if m := re.fullmatch(r"/api/interfaces/vlan_settings/setItem/(.+)", path):
            if m[1] not in self.vlans:
                # Lab 26.7: an unknown uuid is validated as a new, empty VLAN.
                return ok({"result": "failed", "validations": {"vlan.tag": "A value is required."}})
            self.vlans[m[1]].update(body["vlan"])
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/interfaces/vlan_settings/getItem/(.+)", path):
            vlan = self.vlans.get(m[1])
            if vlan is None:
                return ok([])
            return ok(
                {
                    "vlan": {
                        "if": {vlan["if"]: {"value": vlan["if"], "selected": 1}},
                        "tag": str(vlan["tag"]),
                        "pcp": {str(vlan.get("pcp", "0")): {"value": "Best Effort", "selected": 1}},
                        "proto": {"": {"value": "802.1Q", "selected": 1}},
                        "descr": vlan.get("descr", ""),
                        "vlanif": vlan["vlanif"],
                    }
                }
            )
        # cron jobs (an edit merges what it names, like OPNsense's setJob)
        if path == "/api/cron/settings/searchJobs":
            return ok(self._search(self.cron, body, "description"))
        if path == "/api/cron/settings/addJob":
            self.cron[new_id] = {"origin": "cron", **body["job"]}
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/cron/settings/setJob/(.+)", path):
            if m[1] not in self.cron:
                return ok({"result": "failed"})
            self.cron[m[1]].update(body["job"])
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/cron/settings/delJob/(.+)", path):
            return ok({"result": "deleted" if self.cron.pop(m[1], None) else "not found"})
        if path == "/api/cron/service/reconfigure":
            return ok({"status": "ok"})
        # Unbound host overrides (26.7: no description field, dropped like the API does)
        if path == "/api/unbound/settings/searchHostOverride":
            return ok(self._search(self.hosts, body, "hostname"))
        if path == "/api/unbound/settings/addHostOverride":
            host = dict(body["host"])
            host.pop("description", None)
            self.hosts[new_id] = host
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/unbound/settings/setHostOverride/(.+)", path):
            if m[1] not in self.hosts:
                return ok({"result": "failed"})
            host = dict(body["host"])
            host.pop("description", None)
            self.hosts[m[1]].update(host)
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/unbound/settings/delHostOverride/(.+)", path):
            return ok({"result": "deleted" if self.hosts.pop(m[1], None) else "not found"})
        # Unbound Query Forwarding (where domain overrides live now); the old
        # *DomainOverride actions answer an empty body, like 26.7 does.
        if "DomainOverride" in path:
            return httpx.Response(200, content=b"")
        if path == "/api/unbound/settings/searchForward":
            rows = {u: d for u, d in self.dots.items() if d.get("type") == "forward"}
            return ok(self._search(rows, body, "domain"))
        if path == "/api/unbound/settings/addForward":
            self.dots[new_id] = dict(body["dot"])
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/unbound/settings/setForward/(.+)", path):
            if m[1] not in self.dots:
                return ok({"result": "failed"})
            self.dots[m[1]].update(body["dot"])
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/unbound/settings/delForward/(.+)", path):
            return ok({"result": "deleted" if self.dots.pop(m[1], None) else "not found"})
        # static routes (26.7: ``enabled``, default on; ``disabled`` is dropped)
        if path == "/api/routes/routes/searchroute":
            return ok(self._search(self.routes, body, "descr"))
        if path == "/api/routes/routes/addroute":
            route = dict(body["route"])
            route.pop("disabled", None)
            route.setdefault("enabled", "1")
            self.routes[new_id] = route
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/routes/routes/setroute/(.+)", path):
            route = dict(body["route"])
            route.pop("disabled", None)
            self.routes[m[1]].update(route)
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/routes/routes/delroute/(.+)", path):
            return ok({"result": "deleted" if self.routes.pop(m[1], None) else "not found"})
        # trust store (the scenario's throwaway CA and certificate)
        if m := re.fullmatch(r"/api/trust/(ca|cert)/add", path):
            node = dict(body[m[1]])
            node["refid"] = new_id.replace("-", "")[:13]
            node["prv"] = "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t"  # what the box sends back
            self.trust[m[1]][new_id] = node
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/trust/(ca|cert)/search", path):
            return ok(self._search(self.trust[m[1]], body, "descr"))
        if m := re.fullmatch(r"/api/trust/(ca|cert)/del/(.+)", path):
            gone = self.trust[m[1]].pop(m[2], None)
            return ok({"result": "deleted" if gone else "not found"})
        # OpenVPN instances: ``vpnid`` is required, and an empty one is filled in.
        if path == "/api/openvpn/instances/search":
            return ok(self._search(self.ovpn, body, "description"))
        if path == "/api/openvpn/instances/add":
            node = dict(body["instance"])
            if "vpnid" not in node:
                return ok({"result": "failed", "validations": {"instance.vpnid": "required"}})
            used = {int(v["vpnid"]) for v in self.ovpn.values()}
            node["vpnid"] = node["vpnid"] or str(min(set(range(1, len(used) + 2)) - used))
            self.ovpn[new_id] = node
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/openvpn/instances/set/(.+)", path):
            self.ovpn[m[1]].update(body["instance"])
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/openvpn/instances/del/(.+)", path):
            return ok({"result": "deleted" if self.ovpn.pop(m[1], None) else "not found"})
        if path == "/api/openvpn/service/searchSessions":
            rows = [
                {"type": "server", "id": u, "description": v.get("description"), "status": "ok"}
                for u, v in self.ovpn.items()
                if v.get("enabled") == "1"
            ]
            return ok({"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})
        if path == "/api/openvpn/export/providers":
            return ok({})
        if path == "/api/openvpn/service/reconfigure":
            return ok({"result": "ok"})  # what 26.7 answers (the lab's cassettes)
        if path in ("/api/unbound/service/reconfigure", "/api/routes/routes/reconfigure"):
            return ok({"status": "ok"})
        # port forwards: 26.7's DNat model, nested source / destination,
        # flattened with dots in the search rows
        if path == "/api/firewall/d_nat/searchRule":
            rows = []
            for u, rule in self.forwards.items():
                row: dict[str, Any] = {"uuid": u}
                for key, value in rule.items():
                    if isinstance(value, dict):
                        row.update({f"{key}.{k}": v for k, v in value.items()})
                    else:
                        row[key] = value
                rows.append(row)
            return ok({"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})
        if path == "/api/firewall/d_nat/addRule":
            self.forwards[new_id] = dict(body["rule"])
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/firewall/d_nat/setRule/(.+)", path):
            self.forwards[m[1]].update(body["rule"])
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/firewall/d_nat/delRule/(.+)", path):
            return ok({"result": "deleted" if self.forwards.pop(m[1], None) else "not found"})
        if path == "/api/firewall/d_nat/apply":
            return ok({"status": "OK\n\n"})
        # source NAT: manual rules are listed only in hybrid / advanced mode
        if path == "/api/firewall/source_nat/get":
            modes = ("automatic", "hybrid", "advanced", "disabled")
            return ok(
                {
                    "filter": {
                        "general": {
                            "snat_mode": {
                                m: {"value": m, "selected": int(m == self.snat_mode)} for m in modes
                            }
                        }
                    }
                }
            )
        if path == "/api/firewall/source_nat/set":
            self.snat_mode = body["filter"]["general"]["snat_mode"]
            return ok({"result": "saved"})
        if path == "/api/firewall/source_nat/searchRule":
            if self.snat_mode not in ("hybrid", "advanced"):
                return ok({"rows": [], "rowCount": 0, "total": 0, "current": 1})
            return ok(self._search(self.snats, body, "description"))
        if path == "/api/firewall/source_nat/addRule":
            self.snats[new_id] = dict(body["rule"])
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/firewall/source_nat/setRule/(.+)", path):
            self.snats[m[1]].update(body["rule"])
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/firewall/source_nat/delRule/(.+)", path):
            return ok({"result": "deleted" if self.snats.pop(m[1], None) else "not found"})
        # traffic shaper (pipes, queues, rules; one reconfigure for all)
        kinds = {"Pipes": "pipe", "Queues": "queue", "Rules": "rule"}
        if m := re.fullmatch(r"/api/trafficshaper/settings/search(Pipes|Queues|Rules)", path):
            return ok(self._search(self.shaper[kinds[m[1]]], body, "description"))
        if m := re.fullmatch(r"/api/trafficshaper/settings/add(Pipe|Queue|Rule)", path):
            kind = m[1].lower()
            self.shaper[kind][new_id] = dict(body[kind])
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/trafficshaper/settings/set(Pipe|Queue|Rule)/(.+)", path):
            kind = m[1].lower()
            self.shaper[kind][m[2]].update(body[kind])
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/trafficshaper/settings/del(Pipe|Queue|Rule)/(.+)", path):
            gone = self.shaper[m[1].lower()].pop(m[2], None)
            return ok({"result": "deleted" if gone else "not found"})
        if path == "/api/trafficshaper/service/reconfigure":
            return ok({"status": "ok"})
        # WireGuard: a peer's ``servers`` ties it to instances, which list it in ``peers``
        if path == "/api/wireguard/general/get":
            return ok({"general": {"enabled": self.wg_enabled}})
        if path == "/api/wireguard/general/set":
            self.wg_enabled = body["general"]["enabled"]
            return ok({"result": "saved"})
        if path == "/api/wireguard/service/reconfigure":
            return ok({"result": "ok"})
        if path == "/api/wireguard/server/searchServer":
            found = self._search(self.wg["server"], body, "name")
            for row in found["rows"]:
                row["peers"] = ",".join(
                    u
                    for u, c in self.wg["client"].items()
                    if row["uuid"] in str(c.get("servers", "")).split(",")
                )
            return ok(found)
        if path == "/api/wireguard/client/searchClient":
            return ok(self._search(self.wg["client"], body, "name"))
        if path == "/api/wireguard/service/show":
            # WireGuard's status while it is on, as the lab's 26.7 lists it: an
            # interface row per instance (``ifname`` is the instance's name), then
            # its tied peers; a peer that never shook hands is offline, at 0.
            rows: list[dict[str, Any]] = []
            for i, (s, server) in enumerate(self.wg["server"].items()):
                if self.wg_enabled != "1":
                    break
                where = {"if": f"wg{i}", "ifname": server.get("name", "")}
                rows.append({"type": "interface", **where, "status": "up"})
                rows += [
                    {
                        "type": "peer",
                        **where,
                        "name": c.get("name", ""),
                        "public-key": c.get("pubkey", ""),
                        "endpoint": f"{c.get('serveraddress')}:{c.get('serverport')}",
                        "latest-handshake": 0,
                        "transfer-rx": 0,
                        "transfer-tx": 0,
                        "peer-status": "offline",
                    }
                    for c in self.wg["client"].values()
                    if s in str(c.get("servers", "")).split(",")
                ]
            return ok({"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})
        if m := re.fullmatch(r"/api/wireguard/(server|client)/add(Server|Client)", path):
            self.wg[m[1]][new_id] = dict(body[m[1]])
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/wireguard/(server|client)/set(Server|Client)/(.+)", path):
            self.wg[m[1]][m[3]].update(body[m[1]])
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/wireguard/(server|client)/del(Server|Client)/(.+)", path):
            gone = self.wg[m[1]].pop(m[3], None)
            return ok({"result": "deleted" if gone else "not found"})
        # DHCP on 26.x: no ISC (every /api/dhcpv4/ path falls through to the 404
        # below), Dnsmasq on with a LAN range, Kea off
        if path == "/api/dnsmasq/settings/get":
            listen = {
                n: {"value": n.upper(), "selected": 1 if n in self.listen else 0}
                for n in ("lan", "opt1", "wan")
            }
            return ok({"dnsmasq": {"enable": "1", "interface": listen}})
        if path == "/api/dnsmasq/settings/set":
            self.listen = [n for n in body["dnsmasq"]["interface"].split(",") if n]
            return ok({"result": "saved"})
        if path == "/api/dnsmasq/settings/searchRange":
            lan = {"interface": "lan", "start_addr": "10.251.1.100", "end_addr": "10.251.1.199"}
            rows = [{"uuid": "range-lan", **lan}] + [
                {"uuid": u, **r} for u, r in self.ranges.items()
            ]
            return ok({"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})
        if path == "/api/dnsmasq/settings/addRange":
            self.ranges[new_id] = {"domain": "", "lease_time": "", **body["range"]}
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/dnsmasq/settings/setRange/(.+)", path):
            self.ranges[m[1]].update(body["range"])
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/dnsmasq/settings/delRange/(.+)", path):
            return ok({"result": "deleted" if self.ranges.pop(m[1], None) else "not found"})
        if path in ("/api/diagnostics/log/core/system", "/api/diagnostics/log/core/filter"):
            rows = [
                {"timestamp": "2026-12-06T21:00:00", "process_name": "cron", "line": f"line {n}"}
                for n in range(int(body.get("rowCount") or 5))
            ]
            return ok({"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})
        if path == "/api/core/firmware/info":
            catalogue = [
                {"name": "opnsense", "version": "26.7", "installed": "1", "automatic": "N/A"},
                {"name": "nginx", "version": "1.30", "installed": "0", "automatic": "N/A"},
            ]
            return ok({"package": catalogue, "plugin": [], "changelog": [], "product": {}})
        if path == "/api/ids/service/queryAlerts":
            return ok({"rows": [], "rowCount": 0, "total": 0, "current": 1})
        if path == "/api/diagnostics/interface/flushArp":
            return httpx.Response(200, text="10.250.0.1 (10.250.0.1) deleted\n")
        if path in ("/api/core/system/reboot", "/api/core/system/halt"):
            return ok({"status": "ok"})
        if path == "/api/core/service/search":
            rows = [
                {"id": "cron", "name": "cron", "locked": 0, "running": int(self.cron_running)},
                {"id": "configd", "name": "configd", "locked": 1, "running": 1},
            ]
            return ok({"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})
        if m := re.fullmatch(r"/api/core/service/(start|stop|restart)/cron", path):
            self.cron_running = "0" if m[1] == "stop" else "1"
            return ok({"result": "ok"})
        # diagnostics on 26.x: a ping is a job held in memory, a traceroute answers at once
        if path == "/api/diagnostics/ping/set":
            settings = body["ping"]["settings"]
            self.ping_jobs[new_id] = {"id": new_id, "hostname": settings["hostname"], "send": None}
            return ok({"result": "ok", "uuid": new_id})
        if m := re.fullmatch(r"/api/diagnostics/ping/(start|stop|remove)/(.+)", path):
            if m[1] == "remove":
                self.ping_jobs.pop(m[2], None)
            elif m[1] == "start":
                self.ping_jobs[m[2]]["status"] = "running"
            return ok({"status": "ok"})
        if path == "/api/diagnostics/ping/searchJobs":
            for job in self.ping_jobs.values():
                if job.get("status") != "running":
                    continue
                if job["hostname"] == NO_SUCH_HOST:
                    job.update(status="stopped", last_error="cannot resolve: Unknown host")
                else:
                    sent = (job["send"] or 0) + 1
                    job.update(send=sent, received=sent, loss="0.0%", min=0.04, avg=0.1)
                    job.update({"max": 0.2, "std-dev": 0.05, "last_error": None})
            rows = list(self.ping_jobs.values())
            return ok({"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})
        if path == "/api/diagnostics/traceroute/set":
            host = body["traceroute"]["settings"]["hostname"]
            if host == NO_SUCH_HOST:
                response = {"rows": [], "notice": f"traceroute: unknown host {host}"}
            else:
                hop = {"address": host, "ttl": "1", "AS": "AS0", "host": host, "probes": "0.1 ms"}
                response = {"rows": [hop], "notice": f"traceroute to {host} ({host})"}
            return ok({"result": "ok", "response": response})
        if path == "/api/kea/dhcpv4/get":
            listen = {
                n: {"value": n.upper(), "selected": 1 if n in self.kea["interfaces"] else 0}
                for n in ("lan", "opt1", "wan")
            }
            return ok(
                {"dhcpv4": {"general": {"enabled": self.kea["enabled"], "interfaces": listen}}}
            )
        if path == "/api/kea/dhcpv4/set":
            general = body["dhcpv4"]["general"]
            if "enabled" in general:
                self.kea["enabled"] = general["enabled"]
            if "interfaces" in general:
                self.kea["interfaces"] = [n for n in general["interfaces"].split(",") if n]
            return ok({"result": "saved"})
        if path == "/api/kea/service/reconfigure":
            return ok({"status": "ok"})
        if path == "/api/kea/dhcpv4/searchSubnet":
            rows = [
                {
                    "uuid": u,
                    **{k: v for k, v in r.items() if k != "option_data"},
                    # 26.7 lists a subnet's options flat, each under its full name.
                    **{
                        f"option_data.{k}": r.get("option_data", {}).get(k, "")
                        for k in ("routers", "domain_name_servers", "domain_name")
                    },
                }
                for u, r in self.kea_subnets.items()
            ]
            return ok({"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})
        if path == "/api/kea/dhcpv4/addSubnet":
            if "subnet4" not in body:  # 26.x: failed, and no validations to say why
                return ok({"result": "failed"})
            self.kea_subnets[new_id] = dict(body["subnet4"])
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/kea/dhcpv4/setSubnet/(.+)", path):
            if "subnet4" not in body or m[1] not in self.kea_subnets:
                return ok({"result": "failed"})
            self.kea_subnets[m[1]].update(body["subnet4"])
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/kea/dhcpv4/getSubnet/(.+)", path):
            subnet = dict(self.kea_subnets[m[1]])
            options = subnet.pop("option_data", {})
            subnet["option_data"] = {
                key: {
                    v: {"value": v, "selected": 1}
                    for v in str(options.get(key, "")).split(",")
                    if v
                }
                for key in ("routers", "domain_name_servers", "domain_name")
            }
            return ok({"subnet4": {"valid_lifetime": "", **subnet}})
        if m := re.fullmatch(r"/api/kea/dhcpv4/delSubnet/(.+)", path):
            return ok({"result": "deleted" if self.kea_subnets.pop(m[1], None) else "not found"})
        if path == "/api/dnsmasq/settings/searchHost":
            return ok(self._search(self.dnsmasq_hosts, body, "host"))
        if path == "/api/dnsmasq/settings/addHost":
            self.dnsmasq_hosts[new_id] = dict(body["host"])
            return ok({"result": "saved", "uuid": new_id})
        if m := re.fullmatch(r"/api/dnsmasq/settings/getHost/(.+)", path):
            host = self.dnsmasq_hosts.get(m[1])
            return ok({"host": host} if host else [])
        if m := re.fullmatch(r"/api/dnsmasq/settings/setHost/(.+)", path):
            self.dnsmasq_hosts[m[1]].update(body["host"])
            return ok({"result": "saved"})
        if m := re.fullmatch(r"/api/dnsmasq/settings/delHost/(.+)", path):
            gone = self.dnsmasq_hosts.pop(m[1], None)
            return ok({"result": "deleted" if gone else "not found"})
        if path == "/api/dnsmasq/service/reconfigure":
            return ok({"status": "ok"})
        if path.startswith("/api/ids/"):
            return self._ids(path, body, ok)
        return httpx.Response(404, json={"errorMessage": "Endpoint not found"})

    def _wireguard_item(self, kind: str, uuid: str) -> dict[str, Any]:
        """``getServer`` and ``getClient`` as 26.7 answers them: its lists as options."""

        def options(values: list[str]) -> dict[str, Any]:
            return {v: {"value": v, "selected": 1} for v in values or [""]}

        item = dict(self.wg[kind][uuid])
        for field in ("tunneladdress", "servers") if kind == "client" else ("tunneladdress",):
            item[field] = options([v for v in str(item.get(field) or "").split(",") if v])
        if kind == "server":
            peers = self.wg["client"].items()
            item["peers"] = options(
                [u for u, c in peers if uuid in str(c.get("servers", "")).split(",")]
            )
        return item

    def _ids(self, path: str, body: dict[str, Any], ok: Callable[[Any], httpx.Response]) -> Any:
        """OPNsense 26.7's IDS: start, stop and restart answer "OK" whatever they did."""
        ids = self.ids
        if path == "/api/ids/settings/get":
            chosen = ids["interfaces"].split(",")
            return ok(
                {
                    "ids": {
                        "general": {
                            "enabled": ids["enabled"],
                            "mode": {
                                m: {"value": m, "selected": int(m == ids["mode"])}
                                for m in ("pcap", "netmap", "divert")
                            },
                            "interfaces": {
                                n: {"value": n.upper(), "selected": int(n in chosen)}
                                for n in ("lan", "wan")
                            },
                        }
                    }
                }
            )
        if path == "/api/ids/settings/set":
            ids.update(body["ids"]["general"])
            return ok({"result": "saved"})
        if path == "/api/ids/service/status":
            on = "running" if self.suricata else "stopped"
            return ok({"status": on if ids["enabled"] == "1" else "disabled"})
        if path == "/api/ids/service/reconfigure":
            self.suricata = ids["enabled"] == "1"
            self.alert_logs = max(self.alert_logs, int(self.suricata))
            return ok({"status": "OK"})
        if path in ("/api/ids/service/start", "/api/ids/service/restart"):
            self.suricata = self.suricata or ids["enabled"] == "1"
            return ok({"response": "OK"})
        if path == "/api/ids/service/stop":
            self.suricata = False
            return ok({"response": "OK"})
        if path == "/api/ids/settings/searchInstalledRules":
            rows = [{"sid": int(s), "enabled": e} for s, e in self.ids_rules.items()]
            return ok({"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})
        if m := re.fullmatch(r"/api/ids/settings/toggleRule/(\d+)/([01])", path):
            if m[1] not in self.ids_rules:
                return ok([])
            self.ids_rules[m[1]] = m[2]
            return ok({"result": "saved"})
        if path == "/api/ids/service/reloadRules":
            # `installRules.py && pkill -USR2 suricata`: the signal fails with no Suricata.
            return ok({"status": "OK\n\n" if self.suricata else "Error (1)"})
        if path == "/api/ids/service/updateRules":
            for name in self.ids_rulesets:
                self.ids_rulesets[name] = "2026/12/06 7:28"
            return ok({"status": "OK\n\n"})
        if path == "/api/ids/settings/listRulesets":
            rows = [
                {"filename": n, "description": f"ET open/{n[:-6]}", "enabled": "1"}
                | {"modified_local": d}
                for n, d in self.ids_rulesets.items()
            ]
            return ok({"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1})
        if m := re.fullmatch(r"/api/ids/settings/getRuleInfo/(\d+)", path):
            rule = {"sid": m[1], "classtype": "attempted-recon"}
            return ok({**rule, "enabled": self.ids_rules.get(m[1], "")})
        if path == "/api/ids/service/getAlertLogs":
            logs = [{"filename": "eve.json", "size": 0, "sequence": None}]
            return ok(logs if self.alert_logs else [])
        if path == "/api/ids/service/dropAlertLog":
            return ok({"status": "ok" if body.get("filename") else "failed"})
        return httpx.Response(404, json={"errorMessage": "Endpoint not found"})


@pytest.mark.parametrize(("name", "scenario"), SCENARIOS, ids=[n for n, _ in SCENARIOS])
async def test_scenarios_record_and_replay_against_a_fake_firewall(
    name: str, scenario: Scenario, tmp_path, monkeypatch
) -> None:
    device = _FakeOpnsense()
    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    monkeypatch.setenv("FREESDN_RECORD_HOST", "opnsense.lab.invalid")
    monkeypatch.setenv("FREESDN_RECORD_USERNAME", "lab-key")
    monkeypatch.setenv("FREESDN_RECORD_PASSWORD", "lab-secret")
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(device))

    # Without the explicit write target, recording refuses (skips) before any call.
    monkeypatch.delenv("FREESDN_RECORD_WRITES", raising=False)
    with pytest.raises(pytest.skip.Exception, match="never production"):
        require_lab_write_target()

    monkeypatch.setenv("FREESDN_RECORD_WRITES", "opnsense.lab.invalid")
    require_lab_write_target()
    await _run(name, scenario)
    # the lifecycle cleaned up
    assert device.aliases == device.rules == device.vlans == device.hosts == device.routes == {}
    assert device.forwards == device.snats == {}
    assert device.shaper == {"pipe": {}, "queue": {}, "rule": {}}
    assert device.wg == {"server": {}, "client": {}}
    assert device.dnsmasq_hosts == device.dots == device.ovpn == device.ranges == {}
    assert device.kea_subnets == {} and device.kea == {"enabled": "0", "interfaces": []}
    assert device.ping_jobs == {} and device.cron_running == "1"
    assert device.trust == {"ca": {}, "cert": {}}
    assert device.wg_enabled == "0"  # put back as it was
    assert device.snat_mode == "automatic"  # put back as it was
    assert device.ids == {"enabled": "0", "mode": "pcap", "interfaces": "wan"}
    assert device.suricata is False and device.ids_rules == {IDS_LAB_SID: "1", IDS_ET_SID: "0"}
    if name in ("alias_lifecycle", "rule_lifecycle"):
        assert device.savepoints >= 2  # every load went through the savepoint flow
    saved = (tmp_path / "opnsense" / f"write_{name}.json").read_text(encoding="utf-8")
    assert "lab-secret" not in saved and "lab-key" not in saved

    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")
    await _run(name, scenario)  # replay: same calls, same bodies, no device
