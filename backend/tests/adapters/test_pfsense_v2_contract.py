# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The pfSense REST API v2 contract the pfSense client and adapter follow.

Pins, per method: HTTP method, path, query parameters and JSON body; plural
paths for lists and singular paths for one object; ``id`` resolved from a
stable key right before every PATCH / DELETE (including after the config
array shifted); the apply calls; the auth header per credential type; the
endpoints v2 does not have; and the read-only gate refusing a write before
anything (even the resolving GET) reaches the firewall.

The fake firewall below answers in the v2 envelope ``{code, status,
response_id, message, data, _links}`` with object shapes derived from the
pfSense REST API package v2.11.1 OpenAPI spec (schemas FirewallRule,
FirewallAlias, PortForward, DHCPServer, DHCPServerStaticMapping,
DNSResolverHostOverride, InterfaceVLAN, NetworkInterface, Service, ...).
They were NOT recorded from a device: no pfSense box is contacted. A live
cassette from the lab replaces them once one exists (maturity.py keeps
pfSense EXPERIMENTAL until then).
"""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterError,
    CapabilityNotSupportedError,
)
from app.adapters.pfsense import client as client_mod
from app.adapters.pfsense import models
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.adapters.pfsense.client import PfSenseAPIError, PfSenseClient

API = "/api/v2"
HOST = "192.0.2.1"

# ── spec-derived fixtures ────────────────────────────────────────────────


def _rule(tracker: int, descr: str, **kw: Any) -> dict[str, Any]:
    return {
        "type": "pass",
        "interface": ["lan"],
        "ipprotocol": "inet",
        "protocol": "tcp",
        "source": "lan",
        "source_port": None,
        "destination": "any",
        "destination_port": "443",
        "descr": descr,
        "disabled": False,
        "log": False,
        "statetype": "keep state",
        "floating": False,
        "quick": False,
        "direction": "any",
        "tracker": tracker,
        "associated_rule_id": None,
        "created_time": 1764800000,
        "updated_time": 1764800000,
        **kw,
    }


def _alias(name: str) -> dict[str, Any]:
    return {
        "name": name,
        "type": "host",
        "descr": "",
        "address": ["192.0.2.10"],
        "detail": [""],
    }


def _port_forward(dport: str, target: str) -> dict[str, Any]:
    return {
        "interface": "wan",
        "ipprotocol": "inet",
        "protocol": "tcp",
        "source": "any",
        "source_port": None,
        "destination": "wan:ip",
        "destination_port": dport,
        "target": target,
        "local_port": dport,
        "disabled": False,
        "nordr": False,
        "nosync": False,
        "descr": "",
        "natreflection": None,
        "associated_rule_id": "",
    }


def _static_mapping(mac: str, ip: str) -> dict[str, Any]:
    return {
        "mac": mac,
        "ipaddr": ip,
        "cid": None,
        "hostname": "host",
        "domain": "",
        "gateway": "",
        "dnsserver": [],
        "arp_table_static_entry": False,
        "descr": "",
    }


def _override(host: str, domain: str) -> dict[str, Any]:
    return {"host": host, "domain": domain, "ip": ["192.0.2.20"], "descr": "", "aliases": []}


def _vlan(parent: str, tag: int) -> dict[str, Any]:
    return {"if": parent, "tag": tag, "vlanif": f"{parent}.{tag}", "pcp": None, "descr": ""}


def _iface(real_if: str, descr: str, **kw: Any) -> dict[str, Any]:
    return {
        "if": real_if,
        "enable": True,
        "descr": descr,
        "typev4": "static",
        "ipaddr": "192.0.2.1",
        "subnet": 24,
        "typev6": "none",
        **kw,
    }


def _service(name: str, running: bool = True) -> dict[str, Any]:
    return {"name": name, "description": name, "enabled": True, "status": running}


# ── a fake pfSense REST API v2 ───────────────────────────────────────────


@dataclass
class Call:
    method: str
    path: str  # without the /api/v2 prefix
    params: dict[str, str]
    body: Any
    headers: httpx.Headers


# Singular path -> plural path, for collections whose ids are array positions.
_INDEXED = {
    "/firewall/rule": "/firewall/rules",
    "/firewall/alias": "/firewall/aliases",
    "/firewall/nat/port_forward": "/firewall/nat/port_forwards",
    "/services/dns_resolver/host_override": "/services/dns_resolver/host_overrides",
    "/services/dns_resolver/domain_override": "/services/dns_resolver/domain_overrides",
    "/routing/static_route": "/routing/static_routes",
    "/interface/vlan": "/interface/vlans",
}
# Collections whose ids are config keys (lan, opt1).
_KEYED = {"/interface": "/interfaces", "/services/dhcp_server": "/services/dhcp_servers"}
_ACTIONS = {
    "/firewall/apply",
    "/interface/apply",
    "/services/dhcp_server/apply",
    "/services/dns_resolver/apply",
    "/routing/apply",
    "/diagnostics/reboot",
    "/diagnostics/halt_system",
}


def envelope(data: Any, code: int = 200, message: str = "", response_id: str = "SUCCESS"):
    return {
        "code": code,
        "status": "ok" if code < 400 else "error",
        "response_id": response_id,
        "message": message,
        "data": data,
        "_links": [],
    }


@dataclass
class FakePfSense:
    """In-memory REST API v2: list positions shift exactly like pfSense's."""

    indexed: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    keyed: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    static_mappings: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    services: list[dict[str, Any]] = field(default_factory=list)
    reads: dict[str, Any] = field(default_factory=dict)  # fixed GET answers
    errors: dict[tuple[str, str], tuple[int, str]] = field(default_factory=dict)
    #: Runs once before the first write: simulates another admin's change
    #: landing between FreeSDN's lookup and its write.
    on_first_write: Callable[[FakePfSense], None] | None = None
    calls: list[Call] = field(default_factory=list)
    #: GET /interface/apply answers "not applied yet" this many times (pfREST
    #: applies interface changes in the background).
    interface_apply_polls: int = 0
    #: Interfaces whose saved changes wait for an apply.
    waiting: list[str] = field(default_factory=list)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        assert path.startswith(API + "/"), path
        path = path[len(API) :]
        body = json.loads(request.content) if request.content else None
        params = dict(request.url.params)
        if "json" in request.headers.get("content-type", "") and request.method in (
            "GET",
            "DELETE",
        ):
            # Real pfREST (2.11.1, lab 2026-12-04): a JSON content type makes the
            # JSON body the parameter source and the query string is ignored.
            params = {k: str(v) for k, v in body.items()} if isinstance(body, dict) else {}
        self.calls.append(Call(request.method, path, params, body, request.headers))
        if (request.method, path) in self.errors:
            code, msg = self.errors[(request.method, path)]
            return httpx.Response(code, json=envelope([], code, msg, "FAKE_ERROR"))
        if request.method != "GET" and self.on_first_write is not None:
            hook, self.on_first_write = self.on_first_write, None
            hook(self)
        try:
            code, data = self._route(request.method, path, params, copy.deepcopy(body))
        except LookupError:
            code, data = 404, []
        return httpx.Response(code, json=envelope(data, code))

    def _route(self, method: str, path: str, params: dict[str, str], body: Any):
        if method == "GET" and path in self.reads:
            return 200, self.reads[path]
        if method == "GET" and path == "/interface/apply":
            if self.interface_apply_polls > 0:
                self.interface_apply_polls -= 1
                return 200, {"applied": False, "pending_interfaces": ["opt1"]}
            return 200, {"applied": not self.waiting, "pending_interfaces": self.waiting}
        if method == "POST" and path == "/interface/apply":
            self.waiting = []
        for single, plural in _INDEXED.items():
            items = self.indexed.setdefault(plural, [])
            if method == "GET" and path == plural:
                return 200, [{**o, "id": i} for i, o in enumerate(items)]
            if path == single and method == "POST":
                items.append(dict(body))
                return 200, {**body, "id": len(items) - 1}
            if path == single and method == "PATCH":
                i = int(body.pop("id"))
                items[i] = {**items[i], **body}
                return 200, {**items[i], "id": i}
            if path == single and method == "DELETE":
                i = int(params["id"])
                return 200, {**items.pop(i), "id": i}
        for single, plural in _KEYED.items():
            objs = self.keyed.setdefault(plural, {})
            if method == "GET" and path == plural:
                return 200, [{**o, "id": k} for k, o in objs.items()]
            if path == single and method == "POST":
                key = body.get("interface") or f"opt{len(objs)}"
                objs[key] = dict(body)
                return 200, {**body, "id": key}
            if path == single and method == "PATCH":
                key = str(body.pop("id"))
                objs[key] = {**objs[key], **body}
                return 200, {**objs[key], "id": key}
            if path == single and method == "DELETE":
                key = params["id"]
                return 200, {**objs.pop(key), "id": key}
        if path == "/services/dhcp_server/static_mappings" and method == "GET":
            return 200, [
                {**o, "parent_id": parent, "id": i}
                for parent, items in self.static_mappings.items()
                for i, o in enumerate(items)
            ]
        if path == "/services/dhcp_server/static_mapping":
            if method == "POST":
                parent = body.pop("parent_id")
                items = self.static_mappings.setdefault(parent, [])
                items.append(body)
                return 200, {**body, "parent_id": parent, "id": len(items) - 1}
            if method == "PATCH":
                parent, i = body.pop("parent_id"), int(body.pop("id"))
                items = self.static_mappings[parent]
                items[i] = {**items[i], **body}
                return 200, {**items[i], "parent_id": parent, "id": i}
            if method == "DELETE":
                parent, i = params["parent_id"], int(params["id"])
                return 200, {**self.static_mappings[parent].pop(i), "parent_id": parent, "id": i}
        if path == "/status/services" and method == "GET":
            return 200, [{**s, "id": i} for i, s in enumerate(self.services)]
        if path == "/status/service" and method == "POST":
            i = int(body["id"])
            return 200, {**self.services[i], "id": i}
        if path == "/diagnostics/ping" and method == "POST":
            return 200, _ping_reply(body["host"], int(body.get("count", 3)))
        if path in _ACTIONS and method == "POST":
            return 200, {"applied": True}
        if method == "GET":
            return 200, []
        raise LookupError(path)

    # helpers for assertions
    def writes(self) -> list[tuple[str, str]]:
        return [(c.method, c.path) for c in self.calls if c.method != "GET"]

    def last(self, method: str, path: str) -> Call:
        return [c for c in self.calls if (c.method, c.path) == (method, path)][-1]


def wire(box: FakePfSense, client: PfSenseClient) -> PfSenseClient:
    # The client's own default headers: the fake reads parameters the way
    # pfREST does, which depends on them (Content-Type).
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(box),
        headers=client_mod.DEFAULT_HEADERS,
    )
    return client


def _ping_reply(host: str, count: int) -> dict[str, Any]:
    """What pfSense 2.8.1's ``/diagnostics/ping`` answered on the lab box (2026-12-06): a
    name it cannot resolve exits 68 without sending, 192.0.2.77 never replies (exit 2)."""
    if host.endswith(".invalid"):
        return {"output": f"ping: cannot resolve {host}: Name does not resolve", "result_code": 68}
    head = f"PING {host} ({host}): 56 data bytes\n"
    if host == "192.0.2.77":
        tail = f"{count} packets transmitted, 0 packets received, 100.0% packet loss"
        return {"output": f"{head}\n--- {host} ping statistics ---\n{tail}", "result_code": 2}
    lines = "".join(
        f"64 bytes from {host}: icmp_seq={i} ttl=64 time=0.110 ms\n" for i in range(count)
    )
    tail = (
        f"{count} packets transmitted, {count} packets received, 0.0% packet loss\n"
        "round-trip min/avg/max/stddev = 0.109/0.112/0.114/0.002 ms"
    )
    return {"output": f"{head}{lines}\n--- {host} ping statistics ---\n{tail}", "result_code": 0}


def make_client(box: FakePfSense, **kw: Any) -> PfSenseClient:
    kw.setdefault("api_key", "fixture-key")
    return wire(box, PfSenseClient(HOST, **kw))


def make_adapter(box: FakePfSense, **kw: Any) -> PfSenseAdapter:
    kw.setdefault("username", "fixture-user")
    kw.setdefault("password", "fixture-pass")
    adapter = PfSenseAdapter(host=HOST, **kw)
    wire(box, adapter._api)
    return adapter


@pytest.fixture
def writes_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: False)


@pytest.fixture
def read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: True)


# ═══════════════════════════════════════════════════════════════════════
# Auth
# ═══════════════════════════════════════════════════════════════════════


async def test_api_key_is_sent_as_x_api_key_and_the_secret_never() -> None:
    box = FakePfSense()
    c = make_client(box, api_key="fixture-key", api_secret="fixture-secret")
    await c.get_system_version()
    headers = box.calls[0].headers
    assert c.auth_mode == "api_key"
    assert headers["x-api-key"] == "fixture-key"
    assert "authorization" not in headers
    assert all("fixture-secret" not in v for v in headers.values())


async def test_username_and_password_are_sent_as_http_basic() -> None:
    box = FakePfSense()
    c = make_client(box, api_key="", username="fixture-user", password="fixture-pass")
    await c.get_system_version()
    headers = box.calls[0].headers
    assert c.auth_mode == "basic"
    assert headers["authorization"] == "Basic " + base64.b64encode(
        b"fixture-user:fixture-pass"
    ).decode("ascii")
    assert "x-api-key" not in headers


async def test_only_a_request_with_a_body_says_json(writes_on) -> None:
    # pfREST reads a JSON-typed request's parameters from its body: a GET or
    # DELETE that said JSON lost its query (lab pfSense, 2026-12-04).
    box = FakePfSense()
    box.indexed["/firewall/aliases"] = [{"name": "a1", "type": "host", "address": ["192.0.2.1"]}]
    c = make_client(box)
    await c.get("/status/logs/firewall", params={"limit": 3})
    await c.post("/firewall/apply", force=True)
    await c.delete("/firewall/alias", params={"id": 0}, force=True)
    get, post, delete = box.calls
    assert "content-type" not in get.headers and get.params == {"limit": "3"}
    assert post.headers["content-type"] == "application/json"
    assert "content-type" not in delete.headers and delete.params == {"id": "0"}
    assert box.indexed["/firewall/aliases"] == []


async def test_the_real_client_sends_the_same_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    box = FakePfSense()
    built: dict[str, Any] = {}

    def build(**kw: Any) -> httpx.AsyncClient:
        built.update(kw)
        return httpx.AsyncClient(
            base_url=kw["base_url"], headers=kw["headers"], transport=httpx.MockTransport(box)
        )

    monkeypatch.setattr(client_mod, "build_async_client", build)
    c = PfSenseClient(HOST, api_key="fixture-key")
    await c.connect()
    await c.get("/status/logs/firewall", params={"limit": 3})
    await c.close()
    assert built["headers"] is client_mod.DEFAULT_HEADERS
    assert "content-type" not in {k.lower() for k in client_mod.DEFAULT_HEADERS}
    assert box.calls[0].params == {"limit": "3"}


async def test_no_credentials_are_refused_before_any_request() -> None:
    box = FakePfSense()
    c = make_client(box, api_key="")
    with pytest.raises(AdapterAuthenticationError):
        await c.get_system_version()
    assert box.calls == []


async def test_a_401_is_an_authentication_error() -> None:
    box = FakePfSense(errors={("GET", "/system/version"): (401, "Authentication failed")})
    with pytest.raises(AdapterAuthenticationError):
        await make_client(box).get_system_version()


@pytest.mark.parametrize(
    ("kwargs", "mode", "header"),
    [
        # A gateway hands api_key/api_secret over as username/password: both
        # present = a local user (HTTP Basic, pfrest's default method).
        ({"username": "fixture-user", "password": "fixture-pass"}, "basic", "authorization"),
        # The key alone (no secret: v2 keys have none) = X-API-Key.
        ({"username": "fixture-key", "password": ""}, "api_key", "x-api-key"),
        ({"username": "", "password": "", "api_key": "fixture-key"}, "api_key", "x-api-key"),
        (
            {
                "username": "fixture-user",
                "password": "fixture-pass",
                "api_key": "fixture-key",
                "auth_method": "api_key",
            },
            "api_key",
            "x-api-key",
        ),
        (
            {"username": "fixture-user", "password": "fixture-pass", "auth_method": "basic"},
            "basic",
            "authorization",
        ),
    ],
)
async def test_adapter_credentials_pick_the_auth_mode(kwargs, mode, header) -> None:
    box = FakePfSense(reads={"/system/version": {"version": "2.8.1-RELEASE"}})
    adapter = make_adapter(box, api_secret="fixture-secret", **kwargs)
    assert adapter._api.auth_mode == mode
    for key in ("api_key", "api_secret", "auth_method"):
        assert key not in adapter.config
    assert (await adapter.test_connection()).success
    assert header in box.calls[0].headers


def test_adapter_rejects_an_unknown_auth_method() -> None:
    with pytest.raises(ValueError):
        PfSenseAdapter(host=HOST, username="u", password="p", auth_method="jwt")


# ═══════════════════════════════════════════════════════════════════════
# Envelope, version, transport refusals
# ═══════════════════════════════════════════════════════════════════════


async def test_only_rest_api_v2_is_spoken() -> None:
    box = FakePfSense()
    c = make_client(box, api_version="v1")
    with pytest.raises(CapabilityNotSupportedError):
        await c.get_system_version()
    assert box.calls == []


async def test_error_envelope_carries_status_and_response_id() -> None:
    box = FakePfSense(errors={("GET", "/firewall/rules"): (400, "Field `x` is invalid")})
    with pytest.raises(PfSenseAPIError) as exc:
        await make_client(box).get_firewall_rules()
    assert exc.value.status_code == 400
    assert exc.value.response_id == "FAKE_ERROR"
    assert "FAKE_ERROR" in str(exc.value)


async def test_error_messages_are_sanitized() -> None:
    box = FakePfSense(errors={("GET", "/system/version"): (400, "bad password=fixture-pass value")})
    with pytest.raises(PfSenseAPIError) as exc:
        await make_client(box).get_system_version()
    assert "fixture-pass" not in str(exc.value)


async def test_an_error_envelope_on_a_2xx_is_still_an_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=envelope([], 500, "server error", "SERVER_ERROR"))

    c = PfSenseClient(HOST, api_key="fixture-key")
    c._client = httpx.AsyncClient(base_url=c.base_url, transport=httpx.MockTransport(handler))
    with pytest.raises(PfSenseAPIError) as exc:
        await c.get_system_version()
    assert exc.value.status_code == 500


# pfREST 2.11.1 on the lab pfSense 2.8.1, GET /status/ipsec/sas while strongSwan
# restarted: PHP's warning ahead of the JSON, served as text/html.
_VICI_WARNING = (
    "VICI connection failed: Connection refused\n"
    '{"code":200,"status":"ok","response_id":"SUCCESS","message":"","data":[]}\n'
)


def _answering(text: str) -> PfSenseClient:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=text, headers={"content-type": "text/html; charset=UTF-8"})

    c = PfSenseClient(HOST, api_key="fixture-key")
    c._client = httpx.AsyncClient(base_url=c.base_url, transport=httpx.MockTransport(handler))
    return c


async def test_a_warning_ahead_of_the_json_is_an_error_not_an_empty_list() -> None:
    with pytest.raises(PfSenseAPIError) as exc:
        await _answering(_VICI_WARNING).get_ipsec_status()
    assert "VICI connection failed: Connection refused" in str(exc.value)
    assert exc.value.status_code == 200 and "may have been made" not in str(exc.value)


async def test_a_write_answered_without_json_says_it_may_have_landed(writes_on) -> None:
    from app.adapters.exceptions import AdapterOutcomeUnknownError
    from app.services.adapter_staging import outcome_is_unknown

    with pytest.raises(PfSenseAPIError, match="the change may have been made") as exc:
        await _answering("<html>Warning: apply</html>")._request(
            "POST", "/firewall/apply", data={}, force=True
        )
    # The staging chokepoint keeps it for reconciliation, never as refused.
    assert isinstance(exc.value, AdapterOutcomeUnknownError)
    assert outcome_is_unknown(exc.value)


async def test_the_page_gets_a_failed_read_not_a_crash() -> None:
    adapter = PfSenseAdapter(host=HOST, username="fixture-user", password="fixture-pass")
    adapter._api = _answering(_VICI_WARNING)
    result = await adapter.get_ipsec_status()
    assert not result.success and result.error_code is None


async def test_put_is_refused_even_with_writes_allowed(writes_on) -> None:
    box = FakePfSense()
    with pytest.raises(AdapterError, match="replaces every"):
        await make_client(box)._request("PUT", "/firewall/rules", data={}, force=True)
    assert box.calls == []


@pytest.mark.parametrize("params", [None, {}, {"id": ""}, {"interface": "lan"}])
async def test_a_delete_without_one_id_is_refused(writes_on, params) -> None:
    box = FakePfSense()
    with pytest.raises(AdapterError, match="must name one object"):
        await make_client(box)._request("DELETE", "/firewall/rule", params=params, force=True)
    assert box.calls == []


# ═══════════════════════════════════════════════════════════════════════
# Reads: GET, plural paths for lists
# ═══════════════════════════════════════════════════════════════════════


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        (lambda c: c.get_system_status(), [("/status/system", {})]),
        (lambda c: c.get_system_info(), [("/system/hostname", {})]),
        (lambda c: c.get_system_version(), [("/system/version", {})]),
        (lambda c: c.get_interfaces(), [("/interfaces", {})]),
        (lambda c: c.get_interface("lan"), [("/interface", {"id": "lan"})]),
        (lambda c: c.get_interface_stats(), [("/status/interfaces", {})]),
        (lambda c: c.get_arp_table(), [("/diagnostics/arp_table", {})]),
        (lambda c: c.get_firewall_rules(), [("/firewall/rules", {})]),
        (lambda c: c.get_aliases(), [("/firewall/aliases", {})]),
        (lambda c: c.get_nat_rules(), [("/firewall/nat/outbound/mappings", {})]),
        (lambda c: c.get_port_forwards(), [("/firewall/nat/port_forwards", {})]),
        (lambda c: c.get_nat_1to1(), [("/firewall/nat/one_to_one/mappings", {})]),
        (lambda c: c.get_dhcp_servers(), [("/services/dhcp_servers", {})]),
        (lambda c: c.get_dhcp_leases(), [("/status/dhcp_server/leases", {})]),
        (
            lambda c: c.get_dhcp_static_mappings("lan"),
            [("/services/dhcp_server/static_mappings", {})],
        ),
        (
            lambda c: c.get_dns_host_overrides(),
            [("/services/dns_resolver/host_overrides", {})],
        ),
        (lambda c: c.get_openvpn_servers(), [("/vpn/openvpn/servers", {})]),
        (lambda c: c.get_openvpn_clients(), [("/vpn/openvpn/clients", {})]),
        (
            lambda c: c.get_openvpn_status(),
            [("/status/openvpn/servers", {}), ("/status/openvpn/clients", {})],
        ),
        (lambda c: c.get_wireguard_tunnels(), [("/vpn/wireguard/tunnels", {})]),
        (lambda c: c.get_wireguard_peers(), [("/vpn/wireguard/peers", {})]),
        (lambda c: c.get_ipsec_tunnels(), [("/vpn/ipsec/phase1s", {})]),
        (lambda c: c.get_ipsec_status(), [("/status/ipsec/sas", {})]),
        (lambda c: c.get_gateways(), [("/routing/gateways", {})]),
        (lambda c: c.get_gateway_status(), [("/status/gateways", {})]),
        (lambda c: c.get_static_routes(), [("/routing/static_routes", {})]),
        (lambda c: c.get_services(), [("/status/services", {})]),
        (lambda c: c.get_system_log(50), [("/status/logs/system", {"limit": "50"})]),
        (lambda c: c.get_firewall_log(20), [("/status/logs/firewall", {"limit": "20"})]),
        (lambda c: c.get_vlans(), [("/interface/vlans", {})]),
    ],
)
async def test_read_method_and_path(call, expected) -> None:
    box = FakePfSense()
    await call(make_client(box))
    assert [(c.method, c.path, c.params) for c in box.calls] == [
        ("GET", path, params) for path, params in expected
    ]


async def test_logs_come_newest_first_and_capped() -> None:
    """pfREST answers ``limit`` with the log's last lines, oldest first; the page wants
    them newest first, as OPNsense gives them, and never more than 5,000."""
    box = FakePfSense(
        reads={"/status/logs/system": [{"text": f"Dec  6 22:19:3{i} line {i}"} for i in range(3)]}
    )
    c = make_client(box)
    lines = await c.get_system_log(3)
    assert [line["text"][-6:] for line in lines] == ["line 2", "line 1", "line 0"]
    await c.get_firewall_log(100_000)
    assert box.calls[-1].params == {"limit": "5000"}


async def test_list_reads_unwrap_data_and_filter_client_side() -> None:
    box = FakePfSense(
        indexed={
            "/firewall/rules": [
                _rule(1, "a", interface=["lan"]),
                _rule(2, "b", interface=["wan", "LAN"]),
                _rule(3, "c", interface=["opt1"]),
            ]
        },
        static_mappings={
            "lan": [_static_mapping("aa:bb:cc:00:00:01", "192.0.2.50")],
            "opt1": [_static_mapping("aa:bb:cc:00:00:02", "198.51.100.50")],
        },
    )
    c = make_client(box)
    assert [r["tracker"] for r in await c.get_firewall_rules("lan")] == [1, 2]
    mappings = await c.get_dhcp_static_mappings("opt1")
    assert [(m["parent_id"], m["mac"]) for m in mappings] == [("opt1", "aa:bb:cc:00:00:02")]
    # Without an interface: every server's mappings (the gateway page). The
    # default was "lan", so a mapping on any other interface never showed.
    every = await c.get_dhcp_static_mappings()
    assert sorted((m["parent_id"], m["mac"]) for m in every) == [
        ("lan", "aa:bb:cc:00:00:01"),
        ("opt1", "aa:bb:cc:00:00:02"),
    ]


async def test_a_list_endpoint_answering_an_object_is_an_error() -> None:
    box = FakePfSense(reads={"/firewall/rules": {"not": "a list"}})
    with pytest.raises(PfSenseAPIError):
        await make_client(box).get_firewall_rules()


@pytest.mark.parametrize("code", [404, 424])
async def test_wireguard_without_its_package_is_empty(code: int) -> None:
    box = FakePfSense(errors={("GET", "/vpn/wireguard/tunnels"): (code, "missing package")})
    assert await make_client(box).get_wireguard_tunnels() == []


async def test_wireguard_server_errors_surface() -> None:
    box = FakePfSense(errors={("GET", "/vpn/wireguard/peers"): (500, "boom")})
    with pytest.raises(PfSenseAPIError):
        await make_client(box).get_wireguard_peers()


# ═══════════════════════════════════════════════════════════════════════
# Firewall rules: addressed by tracker
# ═══════════════════════════════════════════════════════════════════════


def _rules_box(**kw: Any) -> FakePfSense:
    return FakePfSense(
        indexed={"/firewall/rules": [_rule(100, "a"), _rule(200, "b"), _rule(300, "c")]}, **kw
    )


async def test_add_firewall_rule_posts_a_v2_body_and_leaves_apply_to_the_caller(
    writes_on,
) -> None:
    box = FakePfSense()
    await make_client(box).add_firewall_rule(
        {
            "type": "pass",
            "interface": "lan",
            "ipprotocol": "inet",
            "protocol": "any",
            "src": "lan",
            "dst": "any",
            "dstport": "443",
            "descr": "web",
            "id": 7,
        }
    )
    assert box.writes() == [("POST", "/firewall/rule")]
    body = box.last("POST", "/firewall/rule").body
    assert body == {
        "type": "pass",
        "interface": ["lan"],
        "ipprotocol": "inet",
        "protocol": None,
        "source": "lan",
        "destination": "any",
        "destination_port": "443",
        "descr": "web",
    }


async def test_add_firewall_rule_can_apply(writes_on) -> None:
    box = FakePfSense()
    await make_client(box).add_firewall_rule({"type": "pass"}, apply=True)
    assert box.writes() == [("POST", "/firewall/rule"), ("POST", "/firewall/apply")]
    assert box.last("POST", "/firewall/apply").body == {}


async def test_update_firewall_rule_resolves_the_tracker_then_patches(writes_on) -> None:
    box = _rules_box()
    result = await make_client(box).update_firewall_rule(300, {"descr": "new", "id": 0})
    assert [(c.method, c.path) for c in box.calls] == [
        ("GET", "/firewall/rules"),
        ("PATCH", "/firewall/rule"),
    ]
    assert box.last("PATCH", "/firewall/rule").body == {"descr": "new", "id": 2}
    assert result["tracker"] == 300 and result["descr"] == "new"


async def test_delete_firewall_rule_resolves_the_tracker_then_deletes(writes_on) -> None:
    box = _rules_box()
    await make_client(box).delete_firewall_rule(200)
    call = box.last("DELETE", "/firewall/rule")
    assert call.params == {"id": "1"} and call.body is None
    assert [r["tracker"] for r in box.indexed["/firewall/rules"]] == [100, 300]
    assert box.writes() == [("DELETE", "/firewall/rule")]  # caller applies


async def test_shifted_ids_are_resolved_again_before_each_write(writes_on) -> None:
    """Deleting tracker 100 moves tracker 300 from id 2 to id 1: the next
    update must address id 1, never the stale 2."""
    box = _rules_box()
    c = make_client(box)
    await c.delete_firewall_rule(100)
    await c.update_firewall_rule(300, {"descr": "still c"})
    assert box.last("PATCH", "/firewall/rule").body == {"descr": "still c", "id": 1}
    assert [(r["tracker"], r["descr"]) for r in box.indexed["/firewall/rules"]] == [
        (200, "b"),
        (300, "still c"),
    ]


async def test_a_shift_between_lookup_and_write_is_reported_not_hidden(writes_on) -> None:
    """Another admin deletes rule 100 after FreeSDN's lookup: the PATCH for
    id 2 now lands past the end or on another rule; either way it fails."""

    def concurrent_delete(fake: FakePfSense) -> None:
        fake.indexed["/firewall/rules"].pop(0)

    box = _rules_box(on_first_write=concurrent_delete)
    box.indexed["/firewall/rules"].append(_rule(400, "d"))
    with pytest.raises(PfSenseAPIError) as exc:
        await make_client(box).update_firewall_rule(300, {"descr": "x"})
    assert exc.value.status_code == 409


async def test_an_unknown_tracker_writes_nothing(writes_on) -> None:
    box = _rules_box()
    with pytest.raises(PfSenseAPIError) as exc:
        await make_client(box).delete_firewall_rule(999)
    assert exc.value.status_code == 404
    assert box.writes() == []


async def test_a_duplicate_tracker_writes_nothing(writes_on) -> None:
    box = FakePfSense(indexed={"/firewall/rules": [_rule(5, "a"), _rule(5, "b")]})
    with pytest.raises(PfSenseAPIError) as exc:
        await make_client(box).update_firewall_rule(5, {"descr": "x"})
    assert exc.value.status_code == 409
    assert box.writes() == []


@pytest.mark.parametrize("ref", [-1, "abc", 1.5, True])
async def test_a_rule_is_never_addressed_by_anything_but_a_tracker(writes_on, ref) -> None:
    box = _rules_box()
    with pytest.raises(AdapterError):
        await make_client(box).delete_firewall_rule(ref)
    assert box.calls == []


async def test_changing_a_tracker_is_refused(writes_on) -> None:
    box = _rules_box()
    with pytest.raises(AdapterError, match="tracker"):
        await make_client(box).update_firewall_rule(100, {"tracker": 101})
    assert box.calls == []


# ═══════════════════════════════════════════════════════════════════════
# Aliases: addressed by name
# ═══════════════════════════════════════════════════════════════════════


async def test_alias_create_update_delete(writes_on) -> None:
    box = FakePfSense(indexed={"/firewall/aliases": [_alias("lan_hosts"), _alias("web")]})
    c = make_client(box)
    await c.add_alias({"name": "dns", "type": "host", "address": ["192.0.2.53"]})
    await c.update_alias("web", {"address": ["192.0.2.80"], "name": "web"})
    assert box.last("PATCH", "/firewall/alias").body == {"address": ["192.0.2.80"], "id": 1}
    await c.delete_alias("lan_hosts")
    assert box.last("DELETE", "/firewall/alias").params == {"id": "0"}
    assert box.writes() == [
        ("POST", "/firewall/alias"),
        ("PATCH", "/firewall/alias"),
        ("DELETE", "/firewall/alias"),
    ]
    assert [a["name"] for a in box.indexed["/firewall/aliases"]] == ["web", "dns"]


async def test_alias_rename_is_refused(writes_on) -> None:
    box = FakePfSense(indexed={"/firewall/aliases": [_alias("web")]})
    with pytest.raises(AdapterError, match="renaming"):
        await make_client(box).update_alias("web", {"name": "www"})
    assert box.calls == []


async def test_alias_name_is_validated_before_any_request(writes_on) -> None:
    box = FakePfSense()
    with pytest.raises(HTTPException):
        await make_client(box).delete_alias("web&id=0")
    assert box.calls == []


# ═══════════════════════════════════════════════════════════════════════
# Port forwards: addressed by their fields; applied by the client
# ═══════════════════════════════════════════════════════════════════════


async def test_port_forward_add_maps_v1_names_and_applies(writes_on) -> None:
    box = FakePfSense()
    await make_client(box).add_port_forward(
        {
            "interface": "wan",
            "protocol": "tcp",
            "dstport": "443",
            "target": "192.0.2.80",
            "local-port": "8443",
        }
    )
    assert box.writes() == [("POST", "/firewall/nat/port_forward"), ("POST", "/firewall/apply")]
    body = box.last("POST", "/firewall/nat/port_forward").body
    assert body["destination_port"] == "443" and body["local_port"] == "8443"
    assert "dstport" not in body and "local-port" not in body


async def test_port_forward_delete_by_fields(writes_on) -> None:
    box = FakePfSense(
        indexed={
            "/firewall/nat/port_forwards": [
                _port_forward("80", "192.0.2.80"),
                _port_forward("443", "192.0.2.80"),
            ]
        }
    )
    await make_client(box).delete_port_forward({"interface": "wan", "destination_port": "443"})
    assert box.last("DELETE", "/firewall/nat/port_forward").params == {"id": "1"}
    assert box.writes()[-1] == ("POST", "/firewall/apply")


@pytest.mark.parametrize("ref", [1, "1", {}, {"id": 1}])
async def test_port_forward_delete_needs_identifying_fields(writes_on, ref) -> None:
    box = FakePfSense()
    with pytest.raises(AdapterError):
        await make_client(box).delete_port_forward(ref)
    assert box.calls == []


# ═══════════════════════════════════════════════════════════════════════
# DHCP: static mappings are children of a server (parent_id)
# ═══════════════════════════════════════════════════════════════════════


async def test_static_mapping_add_names_its_server_and_applies(writes_on) -> None:
    box = FakePfSense()
    await make_client(box).add_dhcp_static_mapping(
        {"mac": "aa:bb:cc:00:00:09", "ipaddr": "192.0.2.90"}, interface="lan"
    )
    body = box.last("POST", "/services/dhcp_server/static_mapping").body
    assert body == {"mac": "aa:bb:cc:00:00:09", "ipaddr": "192.0.2.90", "parent_id": "lan"}
    assert box.writes()[-1] == ("POST", "/services/dhcp_server/apply")


async def test_static_mapping_add_without_a_server_is_refused(writes_on) -> None:
    box = FakePfSense()
    with pytest.raises(AdapterError, match="parent_id"):
        await make_client(box).add_dhcp_static_mapping({"mac": "aa:bb:cc:00:00:09"})
    assert box.calls == []


async def test_static_mapping_delete_by_mac(writes_on) -> None:
    box = FakePfSense(
        static_mappings={
            "lan": [
                _static_mapping("aa:bb:cc:00:00:01", "192.0.2.51"),
                _static_mapping("aa:bb:cc:00:00:02", "192.0.2.52"),
            ]
        }
    )
    await make_client(box).delete_dhcp_static_mapping("AA-BB-CC-00-00-02")
    call = box.last("DELETE", "/services/dhcp_server/static_mapping")
    assert call.params == {"parent_id": "lan", "id": "1"}
    assert box.writes()[-1] == ("POST", "/services/dhcp_server/apply")


async def test_static_mapping_mac_on_two_servers_needs_the_server(writes_on) -> None:
    mac = "aa:bb:cc:00:00:07"
    box = FakePfSense(
        static_mappings={
            "lan": [_static_mapping(mac, "192.0.2.70")],
            "opt1": [
                _static_mapping("aa:bb:cc:00:00:08", "198.51.100.80"),
                _static_mapping(mac, "198.51.100.70"),
            ],
        }
    )
    c = make_client(box)
    with pytest.raises(PfSenseAPIError) as exc:
        await c.delete_dhcp_static_mapping(mac)
    assert exc.value.status_code == 409 and box.writes() == []
    await c.delete_dhcp_static_mapping({"mac": mac, "parent_id": "opt1"})
    assert box.last("DELETE", "/services/dhcp_server/static_mapping").params == {
        "parent_id": "opt1",
        "id": "1",
    }


@pytest.mark.parametrize("ref", [3, "3", "not-a-mac", {"parent_id": "lan"}])
async def test_static_mapping_is_never_addressed_by_position(writes_on, ref) -> None:
    box = FakePfSense()
    with pytest.raises(AdapterError):
        await make_client(box).delete_dhcp_static_mapping(ref)
    assert box.calls == []


async def test_dhcp_server_update_uses_the_interface_id_and_applies(writes_on) -> None:
    box = FakePfSense(keyed={"/services/dhcp_servers": {"lan": {"enable": False}}})
    await make_client(box).update_dhcp_server("lan", {"enable": True, "interface": "lan"})
    assert box.writes() == [
        ("PATCH", "/services/dhcp_server"),
        ("POST", "/services/dhcp_server/apply"),
    ]
    # ``interface`` would re-key the server in v2: never sent.
    assert box.last("PATCH", "/services/dhcp_server").body == {"enable": True, "id": "lan"}


async def test_dhcp_server_move_is_refused(writes_on) -> None:
    box = FakePfSense()
    with pytest.raises(AdapterError, match="moving"):
        await make_client(box).update_dhcp_server("lan", {"interface": "opt1"})
    assert box.calls == []


async def test_dhcp_server_create(writes_on) -> None:
    box = FakePfSense()
    await make_client(box).add_dhcp_server("opt1", {"enable": True, "interface": "x"})
    assert box.last("POST", "/services/dhcp_server").body == {"enable": True, "interface": "opt1"}
    assert box.writes()[-1] == ("POST", "/services/dhcp_server/apply")


# ═══════════════════════════════════════════════════════════════════════
# DNS resolver host overrides: addressed by host + domain
# ═══════════════════════════════════════════════════════════════════════


async def test_host_override_add_sends_an_ip_list_and_applies_only_on_request(
    writes_on,
) -> None:
    box = FakePfSense()
    c = make_client(box)
    await c.add_dns_host_override({"host": "www", "domain": "example.com", "ip": "192.0.2.20"})
    body = box.last("POST", "/services/dns_resolver/host_override").body
    assert body["ip"] == ["192.0.2.20"]
    assert box.writes() == [("POST", "/services/dns_resolver/host_override")]
    await c.add_dns_host_override(
        {"host": "ftp", "domain": "example.com", "ip": ["192.0.2.21"], "apply_immediately": True}
    )
    assert "apply_immediately" not in box.last("POST", "/services/dns_resolver/host_override").body
    assert box.writes()[-1] == ("POST", "/services/dns_resolver/apply")


async def test_host_override_delete_by_host_and_domain(writes_on) -> None:
    box = FakePfSense(
        indexed={
            "/services/dns_resolver/host_overrides": [
                _override("www", "example.org"),
                _override("www", "example.com"),
            ]
        }
    )
    await make_client(box).delete_dns_host_override({"host": "WWW", "domain": "Example.com"})
    assert box.last("DELETE", "/services/dns_resolver/host_override").params == {"id": "1"}
    assert box.writes() == [("DELETE", "/services/dns_resolver/host_override")]


@pytest.mark.parametrize("ref", [2, "2", {"host": "www"}])
async def test_host_override_is_never_addressed_by_position(writes_on, ref) -> None:
    box = FakePfSense()
    with pytest.raises(AdapterError):
        await make_client(box).delete_dns_host_override(ref)
    assert box.calls == []


# ═══════════════════════════════════════════════════════════════════════
# VLANs (parent if + tag; apply immediately) and interface assignments
# ═══════════════════════════════════════════════════════════════════════


async def test_vlan_add_update_delete(writes_on) -> None:
    box = FakePfSense(indexed={"/interface/vlans": [_vlan("igb1", 10), _vlan("igb1", 20)]})
    c = make_client(box)
    await c.add_vlan({"if": "igb1", "tag": 30})
    await c.update_vlan(20, {"descr": "guests"})
    assert box.last("PATCH", "/interface/vlan").body == {"descr": "guests", "id": 1}
    await c.delete_vlan("igb1.10")
    assert box.last("DELETE", "/interface/vlan").params == {"id": "0"}
    assert box.writes() == [
        ("POST", "/interface/vlan"),
        ("PATCH", "/interface/vlan"),
        ("DELETE", "/interface/vlan"),
    ]


async def test_a_tag_on_two_parents_needs_the_parent(writes_on) -> None:
    box = FakePfSense(indexed={"/interface/vlans": [_vlan("igb1", 100), _vlan("igb2", 100)]})
    c = make_client(box)
    with pytest.raises(PfSenseAPIError) as exc:
        await c.delete_vlan(100)
    assert exc.value.status_code == 409 and box.writes() == []
    await c.delete_vlan({"if": "igb2", "tag": 100})
    assert box.last("DELETE", "/interface/vlan").params == {"id": "1"}


@pytest.mark.parametrize("ref", [0, 4095, "abc", {"if": "igb1"}])
async def test_a_vlan_needs_a_valid_tag(writes_on, ref) -> None:
    box = FakePfSense()
    with pytest.raises(AdapterError):
        await make_client(box).delete_vlan(ref)
    assert box.calls == []


async def test_interface_assignment_calls(writes_on) -> None:
    box = FakePfSense(keyed={"/interfaces": {"wan": _iface("igb0", "WAN")}})
    c = make_client(box)
    await c.assign_interface({"if": "igb1.30", "descr": "GUESTS", "typev4": "none"})
    await c.update_interface("opt1", {"enable": False})
    assert box.last("PATCH", "/interface").body == {"enable": False, "id": "opt1"}
    await c.delete_interface("opt1")
    assert box.last("DELETE", "/interface").params == {"id": "opt1"}
    await c.apply_interface_changes()
    assert box.writes() == [
        ("POST", "/interface"),
        ("PATCH", "/interface"),
        ("DELETE", "/interface"),
        ("POST", "/interface/apply"),
    ]


async def test_interface_apply_waits_until_pfsense_has_applied(
    writes_on, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Lab pfSense: an interface deleted while its assignment was still being
    # applied made the next apply fail (pending_interfaces FIELD_INVALID_CHOICE).
    monkeypatch.setattr(client_mod, "INTERFACE_APPLY_POLL_SECONDS", 0)
    box = FakePfSense(interface_apply_polls=2)
    c = make_client(box)
    await c.apply_interface_changes()
    assert [(x.method, x.path) for x in box.calls] == [
        ("POST", "/interface/apply"),
        ("GET", "/interface/apply"),
        ("GET", "/interface/apply"),
        ("GET", "/interface/apply"),
    ]


async def test_an_interface_apply_that_never_finishes_is_an_error(
    writes_on, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(client_mod, "INTERFACE_APPLY_POLL_SECONDS", 0)
    monkeypatch.setattr(client_mod, "INTERFACE_APPLY_WAIT_SECONDS", 0)
    c = make_client(FakePfSense(interface_apply_polls=10**6))
    with pytest.raises(client_mod.PfSenseAPIError, match="still applying"):
        await c.apply_interface_changes()


# ═══════════════════════════════════════════════════════════════════════
# Services, system actions, diagnostics
# ═══════════════════════════════════════════════════════════════════════


@pytest.mark.parametrize("action", ["start", "stop", "restart"])
async def test_service_action_resolves_the_name(writes_on, action) -> None:
    box = FakePfSense(services=[_service("dpinger"), _service("unbound"), _service("ntpd")])
    await getattr(make_client(box), f"{action}_service")("unbound")
    assert box.last("POST", "/status/service").body == {"id": 1, "action": action}


async def test_an_unknown_service_writes_nothing(writes_on) -> None:
    box = FakePfSense(services=[_service("unbound")])
    with pytest.raises(PfSenseAPIError):
        await make_client(box).restart_service("dhcpd")
    assert box.writes() == []


def _openvpn(description: str) -> dict[str, Any]:
    return {**_service("openvpn"), "description": description}


async def test_openvpn_instances_are_told_apart_by_their_description(writes_on) -> None:
    """E543: pfSense names every OpenVPN instance ``openvpn``, so with two of them none
    could be started, stopped or restarted. Each is listed under a name of its own, and
    an action on it finds the instance wherever it is in the list by then."""
    office, homes = _openvpn("OpenVPN server: Office"), _openvpn("OpenVPN server: Homes")
    box = FakePfSense(services=[_service("unbound"), office, homes])
    adapter = make_adapter(box)
    listed = (await adapter.get_services()).data
    assert [s["description"] for s in listed][1:] == [office["description"], homes["description"]]
    assert listed[0]["name"] == "unbound"
    names = [s["name"] for s in listed[1:]]
    assert len(set(names)) == 2 and all(n.startswith("openvpn.") for n in names)

    box.services.insert(0, _service("dpinger"))
    done = await adapter.restart_service(names[1])

    assert done.success, done.error
    assert box.last("POST", "/status/service").body == {"id": 3, "action": "restart"}
    # By the name they share it is refused, with the names to use instead.
    shared = await adapter.restart_service("openvpn")
    assert not shared.success and shared.error_code == "CONFLICT", shared
    assert f"{names[0]} (OpenVPN server: Office)" in (shared.error or "")


async def test_one_openvpn_instance_keeps_its_name(writes_on) -> None:
    box = FakePfSense(services=[_service("unbound"), _openvpn("OpenVPN server: Office")])
    adapter = make_adapter(box)
    assert [s["name"] for s in (await adapter.get_services()).data] == ["unbound", "openvpn"]
    assert (await adapter.restart_service("openvpn")).success


async def test_openvpn_instances_described_alike_say_what_to_do(writes_on) -> None:
    """E543: nothing in pfSense's list tells these apart (its ``id`` is a place in the
    list, which another instance can have a moment later)."""
    box = FakePfSense(services=[_openvpn("OpenVPN server: "), _openvpn("OpenVPN server: ")])
    adapter = make_adapter(box)
    assert [s["name"] for s in (await adapter.get_services()).data] == ["openvpn", "openvpn"]
    result = await adapter.restart_service("openvpn")
    assert not result.success and "nothing tells them apart" in (result.error or "")
    assert "its own description" in (result.error or "") and box.writes() == []


async def test_reboot_and_halt(writes_on) -> None:
    box = FakePfSense()
    c = make_client(box)
    await c.reboot()
    await c.halt()
    assert [(c.method, c.path, c.body) for c in box.calls] == [
        ("POST", "/diagnostics/reboot", {}),
        ("POST", "/diagnostics/halt_system", {}),
    ]


async def test_ping_is_a_read_and_clamps_count(read_only) -> None:
    box = FakePfSense()
    result = await make_client(box).run_ping("192.0.2.9", count=50)
    assert box.last("POST", "/diagnostics/ping").body == {"host": "192.0.2.9", "count": 10}
    assert result["result_code"] == 0


async def test_the_page_ping_reads_as_figures(read_only) -> None:
    """The gateway page shows a pfSense ping as it shows OPNsense's: sent, received,
    loss and times, with pfSense's own output kept."""
    result = await make_adapter(FakePfSense()).run_ping("192.0.2.9", count=2)
    assert result.success, result.error
    assert {k: v for k, v in result.data.items() if k != "output"} == {
        "target": "192.0.2.9",
        "packets_sent": 2,
        "packets_received": 2,
        "loss_pct": 0.0,
        "min_ms": 0.109,
        "avg_ms": 0.112,
        "max_ms": 0.114,
        "stddev_ms": 0.002,
        "error": None,
    }
    assert result.data["output"].startswith("PING 192.0.2.9")


async def test_no_reply_is_a_result_and_an_unknown_name_a_failure(read_only) -> None:
    silent = await make_adapter(FakePfSense()).run_ping("192.0.2.77", count=2)
    assert silent.success, silent.error
    assert (silent.data["packets_sent"], silent.data["packets_received"]) == (2, 0)
    assert silent.data["loss_pct"] == 100.0 and silent.data["avg_ms"] is None
    unknown = await make_adapter(FakePfSense()).run_ping("nosuchhost.invalid", count=1)
    assert not unknown.success
    assert unknown.error == (
        "Ping to nosuchhost.invalid failed: cannot resolve nosuchhost.invalid: Name does not resolve"
    )


async def test_ping_errors_are_raised_not_swallowed(read_only) -> None:
    box = FakePfSense(errors={("POST", "/diagnostics/ping"): (400, "invalid host")})
    with pytest.raises(PfSenseAPIError):
        await make_client(box).run_ping("bad host")


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.get_firmware_info(),
        lambda c: c.run_traceroute("192.0.2.9", force=True),
        lambda c: c.run_dns_lookup("example.com", force=True),
        lambda c: c.create_backup(),
    ],
)
async def test_endpoints_v2_lacks_raise_before_any_request(call) -> None:
    box = FakePfSense()
    with pytest.raises(CapabilityNotSupportedError):
        await call(make_client(box))
    assert box.calls == []


# ═══════════════════════════════════════════════════════════════════════
# Read-only gate: refused before anything, the resolving GET included
# ═══════════════════════════════════════════════════════════════════════


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.add_firewall_rule({"type": "pass"}, force=True),
        lambda c: c.update_firewall_rule(100, {"descr": "x"}, force=True),
        lambda c: c.delete_firewall_rule(100, force=True),
        lambda c: c.apply_firewall_changes(force=True),
        lambda c: c.add_alias({"name": "a"}, force=True),
        lambda c: c.update_alias("web", {"descr": "x"}, force=True),
        lambda c: c.delete_alias("web", force=True),
        lambda c: c.add_port_forward({"interface": "wan"}, force=True),
        lambda c: c.delete_port_forward({"interface": "wan"}, force=True),
        lambda c: c.add_dhcp_static_mapping({"mac": "aa:bb:cc:00:00:01"}, interface="lan"),
        lambda c: c.delete_dhcp_static_mapping("aa:bb:cc:00:00:01", force=True),
        lambda c: c.add_dhcp_server("opt1", {"enable": True}, force=True),
        lambda c: c.update_dhcp_server("lan", {"enable": True}, force=True),
        lambda c: c.apply_dhcp_changes(force=True),
        lambda c: c.add_dns_host_override({"host": "a", "domain": "b.c"}, force=True),
        lambda c: c.delete_dns_host_override({"host": "a", "domain": "b.c"}, force=True),
        lambda c: c.apply_dns_changes(force=True),
        lambda c: c.add_vlan({"if": "igb1", "tag": 5}, force=True),
        lambda c: c.update_vlan(5, {"descr": "x"}, force=True),
        lambda c: c.delete_vlan(5, force=True),
        lambda c: c.assign_interface({"if": "igb1.5"}, force=True),
        lambda c: c.update_interface("opt1", {"enable": True}, force=True),
        lambda c: c.delete_interface("opt1", force=True),
        lambda c: c.apply_interface_changes(force=True),
        lambda c: c.restart_service("unbound", force=True),
        lambda c: c.reboot(force=True),
        lambda c: c.halt(force=True),
    ],
)
async def test_read_only_refuses_every_write_before_any_request(read_only, call) -> None:
    box = FakePfSense()
    with pytest.raises(AdapterError, match="ADAPTER_READ_ONLY"):
        await call(make_client(box))
    assert box.calls == []


# ═══════════════════════════════════════════════════════════════════════
# Adapter: v2 shapes into FreeSDN's expectations
# ═══════════════════════════════════════════════════════════════════════


async def test_adapter_test_connection_reports_the_version_string() -> None:
    box = FakePfSense(
        reads={"/system/version": {"version": "2.8.1-RELEASE", "base": "15.0", "patch": "0"}}
    )
    result = await make_adapter(box).test_connection()
    assert result.success and result.data["version"] == "2.8.1-RELEASE"
    assert result.data["version_info"]["base"] == "15.0"


async def test_adapter_vpn_status_flattens_openvpn_with_roles() -> None:
    box = FakePfSense(
        reads={
            "/status/openvpn/servers": [{"name": "srv", "port": "1194", "vpnid": 1}],
            "/status/openvpn/clients": [{"name": "cli", "status": "up", "vpnid": 2}],
            "/status/ipsec/sas": [],
        }
    )
    result = await make_adapter(box).get_vpn_status()
    assert result.success
    assert [(t["name"], t["role"]) for t in result.data["openvpn"]] == [
        ("srv", "server"),
        ("cli", "client"),
    ]


@pytest.mark.parametrize(
    "method", ["get_firmware_info", "run_traceroute", "run_dns_lookup", "create_backup"]
)
async def test_adapter_reports_missing_endpoints_as_not_supported(method: str) -> None:
    box = FakePfSense()
    fn = getattr(make_adapter(box), method)
    result = await (fn() if method in ("get_firmware_info", "create_backup") else fn("x"))
    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert box.calls == []


async def test_adapter_toggle_rule_patches_disabled_and_applies(writes_on) -> None:
    box = _rules_box()
    result = await make_adapter(box).toggle_firewall_rule("200", enabled=False)
    assert result.success
    assert box.last("PATCH", "/firewall/rule").body == {"disabled": True, "id": 1}
    assert box.writes()[-1] == ("POST", "/firewall/apply")


def _lab_box() -> FakePfSense:
    return FakePfSense(
        keyed={"/interfaces": {"wan": _iface("igb0", "WAN"), "lan": _iface("igb1", "LAN")}}
    )


async def test_adapter_creates_a_vlan_interface(writes_on) -> None:
    box = _lab_box()
    result = await make_adapter(box).create_vlan_interface(
        100, name="Guest WiFi", subnet="10.100.0.0/24", gateway_ip="10.100.0.1"
    )
    assert result.success, result.message
    assert box.writes() == [
        ("POST", "/interface/vlan"),
        ("POST", "/interface"),
        ("POST", "/interface/apply"),
    ]
    assert box.last("POST", "/interface/vlan").body == {
        "if": "igb1",
        "tag": 100,
        "descr": "Guest WiFi",
    }
    assert box.last("POST", "/interface").body == {
        "if": "igb1.100",
        "descr": "Guest_WiFi",
        "enable": True,
        "typev6": "none",
        "typev4": "static",
        "ipaddr": "10.100.0.1",
        "subnet": 24,
    }
    # Idempotent: the same VLAN again writes nothing.
    before = len(box.writes())
    again = await make_adapter(box).create_vlan_interface(100, name="Guest WiFi")
    assert again.success and len(box.writes()) == before


@pytest.mark.parametrize(
    ("interface", "has"),
    [
        (None, "is not assigned to an interface"),
        ({"ipaddr": "192.0.2.1", "subnet": 24}, "is interface opt1 with 192.0.2.1/24"),
        ({"ipaddr": "10.100.0.1", "subnet": 25}, "is interface opt1 with 10.100.0.1/25"),
        ({"ipaddr": None, "subnet": None}, "is interface opt1 with no address"),
    ],
    ids=["unassigned", "another-address", "another-size", "no-address"],
)
async def test_a_vlan_without_the_gateway_address_is_not_already_there(
    writes_on, interface: dict[str, Any] | None, has: str
) -> None:
    """E214: any VLAN with the tag on the parent was "already there", so a distribution
    reported a gateway that no interface had, and the VLAN's clients had none."""
    box = _lab_box()
    box.indexed["/interface/vlans"] = [_vlan("igb1", 100)]
    if interface is not None:
        box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest_WiFi", **interface)
    result = await make_adapter(box).create_vlan_interface(
        100, name="Guest WiFi", subnet="10.100.0.0/24", gateway_ip="10.100.0.1"
    )
    assert not result.success and result.error_code == "VLAN_EXISTS", result
    assert has in (result.error or "") and "10.100.0.1/24" in (result.error or "")
    assert "nothing was changed" in (result.error or "") and box.writes() == []


async def test_a_vlan_with_the_gateway_address_is_already_there(writes_on) -> None:
    """E214: the operator's routed VLAN is used, and the undo leaves it. Nothing of it
    waits to be applied, so nothing is: a change the operator saved on another interface
    and did not apply yet went live with it."""
    box = _lab_box()
    box.indexed["/interface/vlans"] = [_vlan("igb1", 100)]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest", ipaddr="10.100.0.1")
    box.waiting = ["opt3"]
    result = await make_adapter(box).create_vlan_interface(
        100, name="Guest WiFi", subnet="10.100.0.0/24", gateway_ip="10.100.0.1"
    )
    assert result.success and result.data["already_existed"] is True, result
    assert box.writes() == [] and box.waiting == ["opt3"]


async def test_a_vlan_saved_beside_others_changes_is_not_applied(writes_on) -> None:
    """E214: pfSense applies every waiting interface at once, an operator's too."""
    box = _lab_box()
    box.indexed["/interface/vlans"] = [_vlan("igb1", 100)]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest", ipaddr="10.100.0.1")
    box.waiting = ["opt1", "opt3"]
    result = await make_adapter(box).create_vlan_interface(
        100, name="Guest WiFi", subnet="10.100.0.0/24", gateway_ip="10.100.0.1"
    )
    assert not result.success and result.error_code == "CONFLICT", result
    assert "changes to opt3" in (result.error or "") and "Nothing was applied" in result.error
    assert box.writes() == [] and box.waiting == ["opt1", "opt3"]


async def test_a_new_vlan_does_not_apply_somebody_elses_changes(writes_on) -> None:
    """E642: pfSense applies every waiting interface at once. A VLAN made while an operator
    had saved changes to another interface put those into effect, half made or not."""
    box = _lab_box()
    box.waiting = ["opt3"]
    ask = {"name": "Guest WiFi", "subnet": "10.100.0.0/24", "gateway_ip": "10.100.0.1"}

    refused = await make_adapter(box).create_vlan_interface(100, **ask)

    assert not refused.success and refused.error_code == "CONFLICT", refused
    assert "Changes to opt3" in (refused.error or "")
    assert box.writes() == [] and box.waiting == ["opt3"]
    box.waiting = []  # applied by the operator
    assert (await make_adapter(box).create_vlan_interface(100, **ask)).success


@pytest.mark.parametrize("undo", [False, True], ids=["delete", "undo"])
async def test_a_removed_vlan_does_not_apply_somebody_elses_changes(writes_on, undo: bool) -> None:
    """E642: the same for a VLAN's removal, and a distribution's undo. Its own interface
    waiting (an apply that failed before) is no reason to refuse."""
    box = _lab_box()
    box.indexed["/interface/vlans"] = [_vlan("igb1", 100)]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest", ipaddr="10.100.0.1")
    box.waiting = ["opt1", "opt3"]
    made = {"parent_if": "igb1", "assigned_as": "opt1"} if undo else {}

    refused = await make_adapter(box).delete_vlan_interface(100, **made)

    assert not refused.success and refused.error_code == "CONFLICT", refused
    assert "Changes to opt3" in (refused.error or "")
    assert box.writes() == [] and box.waiting == ["opt1", "opt3"]
    box.waiting = ["opt1"]
    done = await make_adapter(box).delete_vlan_interface(100, **made)
    assert done.success, done.error
    assert box.writes()[-1] == ("DELETE", "/interface/vlan")


async def test_a_renamed_vlan_does_not_apply_somebody_elses_changes(writes_on) -> None:
    """E1485: the rename applies its interface's new name, and with it whatever waited for
    another interface. Refused before the VLAN's own name is written; a rename that leaves
    the interface's name alone applies nothing and is made."""
    box = _lab_box()
    box.indexed["/interface/vlans"] = [{**_vlan("igb1", 100), "descr": "Guest WiFi"}]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest_WiFi")
    box.waiting = ["opt1", "opt3"]

    refused = await make_adapter(box).update_vlan(100, {"name": "Visitors"})

    assert not refused.success and refused.error_code == "CONFLICT", refused
    assert "Changes to opt3" in (refused.error or "")
    assert box.writes() == [] and box.waiting == ["opt1", "opt3"]
    box.waiting = ["opt1"]
    assert (await make_adapter(box).update_vlan(100, {"name": "Visitors"})).success
    assert box.writes()[-1] == ("POST", "/interface/apply")

    box.waiting = ["opt3"]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "GUESTS_DMZ")
    done = len(box.writes())
    assert (await make_adapter(box).update_vlan(100, {"name": "Guests"})).success
    assert box.writes()[done:] == [("PATCH", "/interface/vlan")]


async def test_an_interface_removed_by_its_id_does_not_apply_others_changes(writes_on) -> None:
    """E642."""
    box = _lab_box()
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest")
    box.waiting = ["opt3"]

    refused = await make_adapter(box).delete_vlan_interface(iface_id="opt1")

    assert not refused.success and refused.error_code == "CONFLICT", refused
    assert box.writes() == []


async def test_a_retry_applies_the_address_the_first_run_only_saved(writes_on) -> None:
    """E214: pfSense saved the interface and its apply failed. The retry found the address
    in the configuration and answered "already there"; no interface ever had it."""
    box = _lab_box()
    box.errors[("POST", "/interface/apply")] = (500, "apply failed")
    ask = {"name": "Guest WiFi", "subnet": "10.100.0.0/24", "gateway_ip": "10.100.0.1"}
    first = await make_adapter(box).create_vlan_interface(100, **ask)
    assert not first.success
    box.waiting = ["opt2"]
    before = len(box.writes())

    refused = await make_adapter(box).create_vlan_interface(100, **ask)
    assert not refused.success, "an apply that fails again is a failure again"
    box.errors.clear()
    again = await make_adapter(box).create_vlan_interface(100, **ask)

    assert again.success, again.error
    assert box.writes()[before:] == [("POST", "/interface/apply")] * 2


async def test_freesdns_vlan_without_its_interface_is_finished(writes_on) -> None:
    """E214: a create whose assignment pfSense refused left the VLAN; making it again said
    "already there" and it never got its interface."""
    from app.modules.gateway.services.distribution_service import _made_item

    box = _lab_box()
    box.errors[("POST", "/interface")] = (500, "assignment failed")
    adapter = make_adapter(box)
    ask = {
        "name": "Guest WiFi",
        "subnet": "10.100.0.0/24",
        "gateway_ip": "10.100.0.1",
        "description": "[FreeSdn:managed] Guest WiFi",
    }
    first = await adapter.create_vlan_interface(100, **ask)
    assert not first.success
    left = box.indexed["/interface/vlans"][0]["descr"]
    box.errors.clear()
    before = len(box.writes())

    again = await adapter.create_vlan_interface(100, **ask)

    assert again.success and not again.data.get("already_existed"), again
    assert box.writes()[before:] == [("POST", "/interface"), ("POST", "/interface/apply")]
    assigned = box.last("POST", "/interface").body
    assert (assigned["if"], assigned["ipaddr"], assigned["subnet"]) == (
        "igb1.100",
        "10.100.0.1",
        24,
    )
    # The undo finds the VLAN by the description it carries.
    assert _made_item(again)["descr"] == left


async def test_adapter_dhcp_scope_for_a_vlan_creates_then_updates(writes_on) -> None:
    box = _lab_box()
    box.indexed["/interface/vlans"] = [_vlan("igb1", 100)]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest_WiFi")
    adapter = make_adapter(box)
    first = await adapter.create_dhcp_scope("vlan100", "10.100.0.10", "10.100.0.200")
    assert first.success, first.message
    assert box.last("POST", "/services/dhcp_server").body["interface"] == "opt1"
    assert box.writes()[-1] == ("POST", "/services/dhcp_server/apply")
    assert ("POST", "/status/service") not in box.writes()  # no dhcpd restart: apply
    writes = len(box.writes())
    # A server that hands out addresses is not replaced: the same range is "already
    # there", another range is refused; neither writes.
    again = await adapter.create_dhcp_scope("vlan100", "10.100.0.10", "10.100.0.200")
    assert again.success and again.data["already_existed"] is True
    other = await adapter.create_dhcp_scope("vlan100", "10.100.0.20", "10.100.0.200")
    assert not other.success and other.error_code == "DHCP_EXISTS"
    assert len(box.writes()) == writes
    suppressed = await adapter.suppress_dhcp(100)
    assert suppressed.success
    assert box.last("PATCH", "/services/dhcp_server").body == {"enable": False, "id": "opt1"}
    # Switched off, it is FreeSDN's to switch on again, with the new range.
    on = await adapter.create_dhcp_scope("vlan100", "10.100.0.20", "10.100.0.200")
    assert on.success and not on.data.get("already_existed")
    patch = box.last("PATCH", "/services/dhcp_server").body
    assert (patch["id"], patch["enable"], patch["range_from"]) == ("opt1", True, "10.100.0.20")
    assert box.writes()[-1] == ("POST", "/services/dhcp_server/apply")


async def test_a_scope_with_other_options_says_what_it_keeps(writes_on) -> None:
    """E527: the same range with other DNS servers, domain or lease time was answered
    "already hands out" and nothing more. pfSense does not say who made its server, so it
    is left as it is, and the step says what differs."""
    box = _lab_box()
    box.indexed["/interface/vlans"] = [_vlan("igb1", 100)]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest_WiFi")
    held = {
        "enable": True,
        "range_from": "10.100.0.10",
        "range_to": "10.100.0.200",
        "dnsserver": ["192.0.2.99"],
        "domain": "",
        "defaultleasetime": 7200,
    }
    box.keyed["/services/dhcp_servers"] = {"opt1": dict(held)}
    ask: dict[str, Any] = {
        "gateway": "10.100.0.1",
        "dns_servers": ["192.0.2.53"],
        "domain_name": "lab.example",
        "lease_time": 3600,
    }
    span = ("vlan100", "10.100.0.10", "10.100.0.200")

    other = await make_adapter(box).create_dhcp_scope(*span, **ask)

    assert other.success and other.data["already_existed"] is True, other
    for said in (
        "was left as it is",
        "lease time 7200 s (asked for: 3600 s)",
        "DNS servers 192.0.2.99 (asked for: 192.0.2.53)",
        "domain the router's own (asked for: lab.example)",
    ):
        assert said in other.data["left_in_place"] and said in (other.message or "")
    asked_alike = {**ask, "dns_servers": ["192.0.2.99"], "domain_name": "", "lease_time": 7200}
    same = await make_adapter(box).create_dhcp_scope(*span, **asked_alike)
    assert "left_in_place" not in same.data and "nothing changed" in (same.message or "")
    assert box.writes() == []

    # Not given is not asked for: what was set by hand is no difference.
    unset: dict[str, Any] = {"dns_servers": None, "domain_name": None, "lease_time": None}
    same = await make_adapter(box).create_dhcp_scope(*span, gateway="10.100.0.1", **unset)
    assert "left_in_place" not in same.data and box.writes() == []


@pytest.mark.parametrize("domain", [None, "", "lab.example"], ids=["not-set", "cleared", "set"])
@pytest.mark.parametrize("dns", [None, [], ["192.0.2.53"]], ids=["not-set", "cleared", "set"])
async def test_pfsense_is_sent_what_was_set_or_cleared(
    writes_on, dns: list[str] | None, domain: str | None
) -> None:
    """E527: None is not set and is not sent; empty is cleared, and was dropped; each by
    itself. A lease of a day replaced the one there."""
    box = _lab_box()
    box.indexed["/interface/vlans"] = [_vlan("igb1", 100)]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest_WiFi")
    span = ("vlan100", "10.100.0.10", "10.100.0.200")
    ask: dict[str, Any] = {
        "gateway": "10.100.0.1",
        "dns_servers": dns,
        "domain_name": domain,
        "lease_time": None,
    }
    sent = {key: v for key, v in (("dnsserver", dns), ("domain", domain)) if v is not None}
    options = ("dnsserver", "domain", "defaultleasetime", "maxleasetime")
    a_day = {"defaultleasetime": 86400, "maxleasetime": 172800}  # for a new one only
    held = {
        "range_from": "10.100.0.10",
        "range_to": "10.100.0.200",
        "dnsserver": ["192.0.2.99"],
        "domain": "by.hand",
        "defaultleasetime": 7200,
    }
    # None there; one that is switched off, FreeSDN's to switch on.
    for method, there in (("POST", None), ("PATCH", {**held, "enable": False})):
        box.keyed["/services/dhcp_servers"] = {"opt1": there} if there else {}
        result = await make_adapter(box).create_dhcp_scope(*span, **ask)
        assert result.success and "left_in_place" not in result.data, result
        body = box.last(method, "/services/dhcp_server").body
        expected = sent if there else {**sent, **a_day}
        assert {key: body[key] for key in options if key in body} == expected

    # The firewall's own scope is left, and the step says what that did not set or clear.
    writes = len(box.writes())
    box.keyed["/services/dhcp_servers"] = {"opt1": {**held, "enable": True}}
    result = await make_adapter(box).create_dhcp_scope(*span, **ask)
    assert result.success and len(box.writes()) == writes, result
    said = result.data.get("left_in_place", "")
    asked_dns = "192.0.2.53" if dns else "the router itself"
    assert (f"DNS servers 192.0.2.99 (asked for: {asked_dns})" in said) is (dns is not None)
    asked_domain = domain or "the router's own"
    assert (f"domain by.hand (asked for: {asked_domain})" in said) is (domain is not None)
    assert "lease time" not in said


async def test_pfsense_names_what_its_server_no_longer_has(writes_on) -> None:
    """E527: a distribution sends a cleared value again until the gateway says that it is
    gone, and no answer said so. A server that was left as it is keeps what it has. A lease
    time is gone when it is a day, or pfSense's own."""
    box = _lab_box()
    box.indexed["/interface/vlans"] = [_vlan("igb1", 100)]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest_WiFi")
    span = {"range_from": "10.100.0.10", "range_to": "10.100.0.200"}
    none = {"dnsserver": None, "domain": "", "defaultleasetime": 86400}
    by_hand = {"dnsserver": ["192.0.2.99"], "domain": "", "defaultleasetime": 7200}
    clears: dict[str, Any] = {"dns_servers": [], "domain_name": "", "lease_time": 86400}
    names = ["dns_servers", "domain_name", "lease_time"]
    for there, cleared in (
        (None, names),
        ({**span, **by_hand, "enable": False}, names),
        ({**span, **none, "enable": True}, names),
        ({**span, **none, "defaultleasetime": None, "enable": True}, names),
        ({**span, **by_hand, "enable": True}, ["domain_name"]),
    ):
        servers = {"opt1": there} if there else {}
        box.keyed["/services/dhcp_servers"] = copy.deepcopy(servers)
        create = make_adapter(box).create_dhcp_scope
        ask = ("vlan100", span["range_from"], span["range_to"])
        result = await create(*ask, gateway="10.100.0.1", **clears)
        assert result.success and result.data["cleared"] == cleared, (there, result)
        box.keyed["/services/dhcp_servers"] = copy.deepcopy(servers)
        result = await create(*ask, gateway="10.100.0.1", lease_time=3600)
        assert result.success and "cleared" not in result.data


async def test_the_dhcp_servers_are_listed_for_the_drift_checks() -> None:
    """E527: the adapter had no scope read, so drift checks and the import scan saw no
    DHCP on a pfSense: a VLAN's scope switched off there went unseen."""
    box = _lab_box()
    box.indexed["/interface/vlans"] = [_vlan("igb1", 100)]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest_WiFi")
    span = {"range_from": "10.100.0.10", "range_to": "10.100.0.200"}
    box.keyed["/services/dhcp_servers"] = {
        "lan": {"enable": False, "range_from": "", "range_to": ""},
        "opt1": {"enable": True, **span},
    }

    result = await make_adapter(box).get_dhcp_scopes()

    assert result.success and result.data["count"] == 2, result
    lan, guests = result.data["scopes"]
    assert (lan["interface"], lan["names"], lan["enabled"]) == ("lan", ["lan", "igb1"], False)
    assert (guests["names"], guests["enabled"]) == (["opt1", "igb1.100", "vlan100"], True)
    assert (guests["range_start"], guests["range_end"]) == ("10.100.0.10", "10.100.0.200")
    assert "more_ranges" not in guests
    # An additional pool is one more range that it hands out (review of 12-29, S4).
    pool = {"range_from": "10.100.0.210", "range_to": "10.100.0.220"}
    box.keyed["/services/dhcp_servers"]["opt1"]["pool"] = [pool]
    [_, guests] = (await make_adapter(box).get_dhcp_scopes()).data["scopes"]
    assert guests["more_ranges"] == [("10.100.0.210", "10.100.0.220")]
    box.errors[("GET", "/services/dhcp_servers")] = (500, "no answer")
    assert not (await make_adapter(box).get_dhcp_scopes()).success


async def test_a_distribution_undo_removes_the_vlan_and_dhcp_it_made(writes_on) -> None:
    """the undo checked the VLAN by its interface's
    description ("Guest_WiFi"), not its own ("Guest WiFi"), and refused its own VLAN."""
    from app.modules.gateway.services.distribution_service import _made_item, _made_scope

    box = _lab_box()
    adapter = make_adapter(box)
    vlan = await adapter.create_vlan_interface(
        100, name="Guest WiFi", subnet="10.100.0.0/24", gateway_ip="10.100.0.1"
    )
    scope = await adapter.create_dhcp_scope("vlan100", "10.100.0.10", "10.100.0.200")
    assert vlan.success and scope.success, (vlan.error, scope.error)
    made, set_ = _made_item(vlan), _made_scope(scope)
    assert made == {"parent": "igb1", "descr": "Guest WiFi", "interface_id": "opt2"}
    assert set_ == {
        "server": "opt2",
        "range": "10.100.0.10-10.100.0.200",
        "real_if": "igb1.100",
        "vlan_descr": "Guest WiFi",
    }

    off = await adapter.delete_dhcp_scope("vlan100", **set_)
    assert off.success, off.error
    gone = await adapter.delete_vlan(
        100, parent_if=made["parent"], descr=made["descr"], assigned_as=made["interface_id"]
    )
    assert gone.success, gone.error
    assert box.writes()[-3:] == [
        ("DELETE", "/interface"),
        ("POST", "/interface/apply"),
        ("DELETE", "/interface/vlan"),
    ]


async def test_a_distributed_vlan_made_again_is_not_taken_by_the_first_undo(
    writes_on, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Gate 10 piece 8, tracked High: a distributed VLAN removed by hand and made again
    the same way (same parent, tag, description and assignment) passed every check of
    the first distribution's undo, which removed it. Each distribution's VLAN carries a
    mark of its own; a VLAN made without the managed tag carries none."""
    from app.adapters.pfsense import adapter as pf
    from app.modules.gateway.services.distribution_service import _made_item

    marks = iter(["a1a1a1", "b2b2b2"])
    monkeypatch.setattr(pf, "_made_mark", lambda: next(marks))
    box = _lab_box()
    adapter = make_adapter(box)
    managed = "[FreeSdn:managed] Guest WiFi"
    first = await adapter.create_vlan_interface(100, name="Guest WiFi", description=managed)
    made = _made_item(first)
    assert made["descr"] == f"{managed} #a1a1a1"
    assert box.last("POST", "/interface/vlan").body["descr"] == f"{managed} #a1a1a1"

    removed = await adapter.delete_vlan_interface(vlan_id=100)  # by hand, outside the undo
    assert removed.success, removed.error
    again = await adapter.create_vlan_interface(100, name="Guest WiFi", description=managed)
    assert again.success and _made_item(again)["descr"] == f"{managed} #b2b2b2"
    assert _made_item(again)["interface_id"] == made["interface_id"]

    undo = await adapter.delete_vlan(
        100, parent_if=made["parent"], descr=made["descr"], assigned_as=made["interface_id"]
    )
    assert not undo.success and undo.error_code == "CONFLICT", undo.error
    assert "description changed" in (undo.error or "")
    assert [v["descr"] for v in box.indexed["/interface/vlans"] if v["tag"] == 100] == [
        f"{managed} #b2b2b2"
    ]

    plain = await adapter.create_vlan_interface(200, name="Lab")
    assert plain.data["vlan_descr"] == "Lab"


async def test_adapter_deletes_a_vlan_interface(writes_on) -> None:
    box = _lab_box()
    box.indexed["/interface/vlans"] = [_vlan("igb1", 50), _vlan("igb1", 100)]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest_WiFi")
    result = await make_adapter(box).delete_vlan_interface(vlan_id=100)
    assert result.success, result.message
    assert box.writes() == [
        ("DELETE", "/interface"),
        ("POST", "/interface/apply"),
        ("DELETE", "/interface/vlan"),
    ]
    assert box.last("DELETE", "/interface").params == {"id": "opt1"}
    assert box.last("DELETE", "/interface/vlan").params == {"id": "1"}


async def test_adapter_renames_a_vlan_and_its_interface(writes_on) -> None:
    """The VLAN page's edit (lab 2.8.1: it answered "does not support
    'update_vlan'"): both descriptions ``create_vlan`` wrote take the new name,
    and the interface change is applied."""
    box = _lab_box()
    box.indexed["/interface/vlans"] = [
        _vlan("igb1", 50),
        {**_vlan("igb1", 100), "descr": "Guest WiFi"},
    ]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest_WiFi")
    result = await make_adapter(box).update_vlan("100", {"name": "Visitors 2", "description": "x"})
    assert result.success, result.message
    assert result.message == "Renamed VLAN 100 to Visitors 2"
    assert box.writes() == [
        ("PATCH", "/interface/vlan"),
        ("PATCH", "/interface"),
        ("POST", "/interface/apply"),
    ]
    assert box.last("PATCH", "/interface/vlan").body == {"descr": "Visitors 2", "id": 1}
    assert box.last("PATCH", "/interface").body == {"descr": "Visitors_2", "id": "opt1"}


async def test_a_vlan_rename_keeps_an_interface_name_set_on_the_box(writes_on) -> None:
    box = _lab_box()
    box.indexed["/interface/vlans"] = [{**_vlan("igb1", 100), "descr": "Guest WiFi"}]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "GUESTS_DMZ")
    result = await make_adapter(box).update_vlan(100, {"name": "Visitors"})
    assert result.success, result.message
    assert box.writes() == [("PATCH", "/interface/vlan")]


async def test_a_vlan_rename_to_its_own_name_writes_nothing(writes_on) -> None:
    box = _lab_box()
    box.indexed["/interface/vlans"] = [{**_vlan("igb1", 100), "descr": "Guest WiFi"}]
    box.keyed["/interfaces"]["opt1"] = _iface("igb1.100", "Guest_WiFi")
    result = await make_adapter(box).update_vlan(100, {"name": "Guest WiFi"})
    assert result.success and result.data["unchanged"] is True
    assert box.writes() == []


@pytest.mark.parametrize(
    ("ref", "config", "vlans", "code"),
    [
        ("igb1.100", {"name": "x"}, [], "INVALID_IDENTIFIER"),
        (100, {"name": " "}, [], "INVALID_CONFIG"),
        (100, {"name": "x"}, [_vlan("igb1", 50)], "NOT_FOUND"),
        (100, {"name": "x"}, [_vlan("igb1", 100), _vlan("igb2", 100)], "AMBIGUOUS_VLAN"),
    ],
)
async def test_a_vlan_rename_that_cannot_be_made_writes_nothing(
    writes_on, ref: Any, config: dict[str, Any], vlans: list[dict[str, Any]], code: str
) -> None:
    box = _lab_box()
    box.indexed["/interface/vlans"] = vlans
    result = await make_adapter(box).update_vlan(ref, config)
    assert not result.success and result.error_code == code, result
    assert box.writes() == []


async def test_adapter_refuses_to_guess_a_parent_interface(writes_on) -> None:
    box = FakePfSense(keyed={"/interfaces": {"wan": _iface("igb0", "WAN")}})
    result = await make_adapter(box).create_vlan_interface(100)
    assert not result.success and box.writes() == []


# ═══════════════════════════════════════════════════════════════════════
# Models parse the spec shapes
# ═══════════════════════════════════════════════════════════════════════


def test_models_parse_spec_shaped_objects() -> None:
    rule = models.FirewallRule.model_validate({**_rule(1700000000, "web"), "id": 3})
    assert rule.tracker == 1700000000 and rule.interface == ["lan"] and rule.id == 3
    iface = models.NetworkInterface.model_validate({**_iface("igb1.100", "GUESTS"), "id": "opt1"})
    assert iface.if_ == "igb1.100" and iface.id == "opt1" and iface.subnet == 24
    vlan = models.InterfaceVLAN.model_validate(_vlan("igb1", 100))
    assert vlan.if_ == "igb1" and vlan.vlanif == "igb1.100"
    lease = models.DHCPServerLease.model_validate(
        {"ip": "192.0.2.5", "mac": "aa:bb:cc:00:00:05", "if": "lan", "active_status": "active"}
    )
    assert lease.if_ == "lan"
    mapping = models.DHCPServerStaticMapping.model_validate(
        {**_static_mapping("aa:bb:cc:00:00:01", "192.0.2.51"), "parent_id": "lan", "id": 0}
    )
    assert mapping.parent_id == "lan"
    assert models.DNSResolverHostOverride.model_validate(_override("www", "a.b")).ip == [
        "192.0.2.20"
    ]
    assert models.PortForward.model_validate(_port_forward("443", "x")).local_port == "443"
    assert models.Service.model_validate(_service("unbound")).status is True
    status = models.SystemStatus.model_validate(
        {"platform": "pfSense", "cpu_load_avg": [0.1, 0.2, 0.3], "mem_usage": 12.5}
    )
    assert status.cpu_load_avg == [0.1, 0.2, 0.3]
    tunnel = models.WireGuardTunnel.model_validate(
        {"name": "tun_wg0", "enabled": True, "listenport": "51820", "privatekey": "x"}
    )
    assert "privatekey" not in tunnel.model_dump()


@pytest.mark.parametrize("status", [500, 504])
async def test_a_server_error_to_a_write_may_have_landed(writes_on, status) -> None:
    from app.services.adapter_staging import outcome_is_unknown

    client = PfSenseClient(HOST, api_key="fixture-key")
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(status, json={"message": "gateway timeout"})
        ),
        headers=client_mod.DEFAULT_HEADERS,
    )

    with pytest.raises(PfSenseAPIError) as wrote:
        await client._request("POST", "/firewall/alias", data={"name": "x"}, force=True)
    with pytest.raises(PfSenseAPIError) as read:
        await client._request("GET", "/firewall/aliases")

    assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)
    assert not outcome_is_unknown(read.value)


async def test_an_error_envelope_reporting_a_server_error_to_a_write(writes_on) -> None:
    """A 2xx transport carrying ``code: 500``: the write may have been made."""
    from app.services.adapter_staging import outcome_is_unknown

    envelope = {"code": 500, "status": "server error", "response_id": "X", "message": "boom"}
    client = PfSenseClient(HOST, api_key="fixture-key")
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=envelope)),
        headers=client_mod.DEFAULT_HEADERS,
    )

    with pytest.raises(PfSenseAPIError) as wrote:
        await client._request("POST", "/firewall/alias", data={"name": "x"}, force=True)
    with pytest.raises(PfSenseAPIError) as read:
        await client._request("GET", "/firewall/aliases")

    assert outcome_is_unknown(wrote.value) and "may have been made" in str(wrote.value)
    assert not outcome_is_unknown(read.value)


async def test_the_parent_the_gateway_settings_name_takes_the_vlan(writes_on) -> None:
    """12-17 evening logic review (Medium): the gateway's parent_interface setting was
    dropped for pfSense, and the VLAN went on the port the adapter guessed."""
    box = _lab_box()
    adapter = make_adapter(box, parent_interface="igb2")

    result = await adapter.create_vlan_interface(100, name="Guest WiFi")

    assert result.success, result.message
    assert box.last("POST", "/interface/vlan").body["if"] == "igb2"
