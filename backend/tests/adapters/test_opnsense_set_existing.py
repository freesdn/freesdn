# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An OPNsense update never creates what the box no longer holds.

OPNsense's ``set*`` endpoints are an upsert (``ApiMutableModelControllerBase::
setBase``, read on the lab's 26.7): for a UUID the box does not hold they create a
new item from the posted fields over the defaults and answer "saved". An update
of a rule, alias, route... deleted on the box since FreeSDN read it (an open
gateway page, a change staged earlier and applied later) put it back as a new one
and was reported as an update. The client now reads the item through the matching
``get*`` first and sends nothing when the box does not hold it. Every getter
answers ``[]`` for such an id, except the alias getter, which still lists the
box's aliases under ``content`` (all 18 checked on the lab box, read-only).
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import httpx
import pytest

from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import OPNsenseClient, OPNsenseNotFoundError, _holds_item

GONE = "6c1f0a52-9d3e-4b7a-8e21-5f4d3c2b1a09"
HELD = "0e9d8c7b-6a5f-4e3d-9c2b-1a0f9e8d7c6b"
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)


@dataclass(frozen=True)
class Spec:
    api: str
    item: str
    key: str
    call: Callable[[OPNsenseClient, str], Awaitable[Any]]
    fields: dict[str, Any]

    def path(self, verb: str, uuid: str) -> str:
        return f"{self.api}/{verb}{self.item}/{uuid}"


def _spec(api: str, item: str, key: str, method: str, **fields: Any) -> Spec:
    async def call(client: OPNsenseClient, uuid: str) -> Any:
        return await getattr(client, method)(uuid, dict(fields), force=True)

    return Spec(api, item, key, call, fields)


SPECS = [
    _spec("/api/firewall/filter", "Rule", "rule", "update_firewall_rule", description="x"),
    _spec("/api/firewall/alias", "Item", "alias", "update_alias", content="192.0.2.10"),
    _spec("/api/firewall/source_nat", "Rule", "rule", "update_source_nat_rule", descr="x"),
    _spec("/api/firewall/d_nat", "Rule", "rule", "update_port_forward_rule", descr="x"),
    _spec(
        "/api/unbound/settings", "HostOverride", "host", "update_dns_override", server="192.0.2.5"
    ),
    _spec(
        "/api/unbound/settings", "Forward", "dot", "update_dns_domain_override", server="192.0.2.53"
    ),
    _spec("/api/wireguard/server", "Server", "server", "update_wireguard_server", port="51898"),
    _spec("/api/wireguard/client", "Client", "client", "update_wireguard_peer", keepalive="30"),
    _spec("/api/openvpn/instances", "", "instance", "update_openvpn_instance", description="x"),
    _spec("/api/routes/routes", "route", "route", "update_static_route", descr="x"),
    _spec("/api/trafficshaper/settings", "Pipe", "pipe", "update_shaper_pipe", bandwidth="20"),
    _spec("/api/trafficshaper/settings", "Queue", "queue", "update_shaper_queue", weight="40"),
    _spec("/api/trafficshaper/settings", "Rule", "rule", "update_shaper_rule", description="x"),
    _spec("/api/cron/settings", "Job", "job", "update_cron_job", description="x"),
    _spec("/api/interfaces/vlan_settings", "Item", "vlan", "update_vlan_item", descr="x"),
    _spec("/api/kea/dhcpv4", "Subnet", "subnet4", "set_kea_dhcpv4_subnet", description="x"),
]
IDS = [f"{s.api.rsplit('/', 1)[-1]}-{s.key}" for s in SPECS]


class _Box:
    """OPNsense 26.7 as far as these calls go: ``set*`` upserts a UUID it does not
    hold (``setBase``), ``get*`` answers ``[]`` for one (the alias getter: the other
    aliases under ``content``); source NAT in hybrid mode, WireGuard on."""

    def __init__(self, spec: Spec) -> None:
        self.spec = spec
        self.items: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, str]] = []
        self.sent: list[dict[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append((request.method, path))
        if path == "/api/firewall/source_nat/get":
            mode = {"hybrid": {"value": "Hybrid", "selected": 1}}
            return httpx.Response(200, json={"filter": {"general": {"snat_mode": mode}}})
        if path == "/api/wireguard/general/get":
            return httpx.Response(200, json={"general": {"enabled": "1"}})
        if path == "/api/core/backup/backups/this":  # an alias change asks for a way back
            return httpx.Response(200, json={"items": []})
        spec = self.spec
        got = re.fullmatch(
            re.escape(spec.api) + r"/(get|set)" + re.escape(spec.item) + "/(.+)", path
        )
        assert got, path
        verb, uuid = got[1], got[2]
        if verb == "get":
            if uuid in self.items:
                return httpx.Response(200, json={spec.key: self.items[uuid]})
            if spec.key == "alias":
                listed = {a.get("name", "x"): {"selected": 0} for a in self.items.values()}
                return httpx.Response(200, json={"alias": {"content": listed}})
            return httpx.Response(200, json=[])
        if uuid not in self.items and not UUID_RE.match(uuid):
            return httpx.Response(200, json={"result": "failed"})
        posted = json.loads(request.content)[spec.key]
        self.sent.append(posted)
        self.items.setdefault(uuid, {}).update(posted)  # the upsert
        return httpx.Response(200, json={"result": "saved"})

    def client(self) -> OPNsenseClient:
        client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
        client._client = httpx.AsyncClient(
            base_url="https://192.0.2.1", transport=httpx.MockTransport(self)
        )
        return client

    def posts(self) -> list[str]:
        return [path for method, path in self.calls if method == "POST"]


@pytest.mark.parametrize("spec", SPECS, ids=IDS)
async def test_an_update_of_an_id_the_box_does_not_hold_creates_nothing(spec: Spec) -> None:
    box = _Box(spec)
    with pytest.raises(OPNsenseNotFoundError, match=f"holds no {spec.key} with the id {GONE}"):
        await spec.call(box.client(), GONE)
    assert box.items == {}
    assert box.posts() == []
    assert ("GET", spec.path("get", GONE)) in box.calls


@pytest.mark.parametrize("spec", SPECS, ids=IDS)
async def test_an_update_of_an_id_the_box_holds_reads_it_then_sets_it(spec: Spec) -> None:
    box = _Box(spec)
    box.items[HELD] = {"name": "held", "kept": "1"}
    await spec.call(box.client(), HELD)
    assert box.calls[-2:] == [("GET", spec.path("get", HELD)), ("POST", spec.path("set", HELD))]
    assert list(box.items) == [HELD]
    assert box.items[HELD]["kept"] == "1"


def _choice(chosen: str, *others: str) -> dict[str, Any]:
    """A field with a list to choose from, as OPNsense's getters answer it."""
    return {key: {"value": key, "selected": int(key == chosen)} for key in (*others, chosen)}


def _spec_of(key: str) -> Spec:
    return next(spec for spec in SPECS if spec.key == key)


@pytest.mark.parametrize(
    ("change", "sent"),
    [
        ({"descr": "x"}, {"descr": "x", "if": "vlan01", "tag": "20"}),
        ({"tag": "30"}, {"tag": "30", "if": "vlan01"}),
        ({"if": "vtnet1", "tag": "30"}, {"if": "vtnet1", "tag": "30"}),
    ],
)
async def test_a_vlan_edit_names_its_interface_and_tag(
    change: dict[str, str], sent: dict[str, str]
) -> None:
    """E1056: OPNsense makes the device's name from the interface and the tag in the
    request. A rename sent neither, so a VLAN called ``vtnet0_vlan20``, or one on another
    VLAN, got a new device, or was refused while it was assigned."""
    box = _Box(_spec_of("vlan"))
    box.items[HELD] = {"if": _choice("vlan01", "vtnet0", "vtnet1"), "tag": "20", "descr": "old"}
    given = dict(change)
    await box.client().update_vlan_item(HELD, change, force=True)
    assert box.sent == [sent]
    assert change == given  # a staged change's own payload stays as it was


@pytest.mark.parametrize(
    ("change", "sent"),
    [
        (
            {"hours": "4"},
            {"hours": "4", "command": "acmeclient cron-auto-renew", "parameters": "a b"},
        ),
        ({"parameters": ""}, {"parameters": "", "command": "acmeclient cron-auto-renew"}),
        (
            {"command": "firmware poll", "parameters": ""},
            {"command": "firmware poll", "parameters": ""},
        ),
    ],
)
async def test_a_cron_edit_names_its_command_and_parameters(
    change: dict[str, str], sent: dict[str, str]
) -> None:
    """E1057: OPNsense compares both with those of a job a plugin made, and refused a new
    time for it with "command and parameter may not be changed"."""
    box = _Box(_spec_of("job"))
    command = _choice("acmeclient cron-auto-renew", "firmware poll")
    box.items[HELD] = {"origin": "AcmeClient", "command": command, "parameters": "a b"}
    await box.client().update_cron_job(HELD, change, force=True)
    assert box.sent == [sent]


async def test_a_command_the_box_no_longer_offers_is_not_sent_empty() -> None:
    """E1057: with nothing selected, an empty command would be a change to none."""
    box = _Box(_spec_of("job"))
    box.items[HELD] = {"command": {"firmware poll": {"value": "x", "selected": 0}}}
    await box.client().update_cron_job(HELD, {"hours": "4"}, force=True)
    assert box.sent == [{"hours": "4"}]


async def test_the_alias_getter_lists_the_other_aliases_for_an_unknown_id() -> None:
    """26.7's alias getter is never empty: an unknown id is still not held."""
    spec = SPECS[1]
    box = _Box(spec)
    box.items[HELD] = {"name": "fsdn_other", "type": "host"}
    with pytest.raises(OPNsenseNotFoundError):
        await spec.call(box.client(), GONE)
    assert list(box.items) == [HELD]
    assert box.posts() == []


@pytest.mark.parametrize(
    ("reply", "held"),
    [
        ([], False),  # every getter, for an id the box does not hold
        ({"alias": {"content": {"bogons": {"selected": 0, "value": "bogons"}}}}, False),
        ({"alias": {"content": {}}}, False),
        ({"status": "ok"}, False),
        (None, False),
        ({"rule": {"action": {"pass": {"selected": 1}}, "description": "x"}}, True),
        ({"alias": {"name": "fsdn_a", "content": {}}}, True),
    ],
)
def test_what_counts_as_held(reply: Any, held: bool) -> None:
    key = next(iter(reply)) if isinstance(reply, dict) and reply else "rule"
    assert _holds_item(reply, key) is held


async def test_the_gateway_page_says_not_found_in_plain_words() -> None:
    box = _Box(SPECS[1])
    adapter = OPNsenseAdapter(
        host="192.0.2.1",
        username="owned",
        password="synthetic",
        verify_ssl=True,
        direct_write_force=True,
    )
    adapter._api = box.client()
    result = await adapter.update_alias(GONE, {"content": "192.0.2.10"})
    assert not result.success
    assert result.error_code == "NOT_FOUND"
    assert f"holds no alias with the id {GONE}" in (result.error or "")
    assert box.items == {} and box.posts() == []
