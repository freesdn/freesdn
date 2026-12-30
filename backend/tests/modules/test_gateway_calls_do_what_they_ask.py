# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1715, E1716, E1717, E1718, E1724, E1726: a call to a gateway route does what it asks, or
is refused in words. Found on the lab's OPNsense and MikroTik, 2026-12-29: a switch asked off
in the body went on, a port alias became the addresses 80 and 443, an empty body made a NAT
rule for everything, and what a gateway cannot take was left out or answered as a fault.

The routes, the service and the adapters are the real ones.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI

from app.adapters.base import AdapterResult
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikClient
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import OPNsenseClient
from app.core.dependencies import CurrentUser, get_current_active_user, get_current_user
from app.core.middleware import setup_exception_handlers
from app.db import get_session
from app.models.core import User, UserRole
from app.modules.cameras import api as cameras_api
from app.modules.firewall import gateway_api
from app.modules.voip import api as voip_api
from tests.modules.test_gateway_writes_staged import gw, mode  # noqa: F401

Answer = Callable[[httpx.Request], httpx.Response]
RULE = "3f1c2b1a-0000-4000-8000-000000000001"


@pytest.fixture(autouse=True)
def _writes_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
    monkeypatch.setattr("app.adapters.opnsense.client._is_adapter_read_only", lambda: False)


def _admin(org_id: Any) -> CurrentUser:
    user = User(
        id=uuid4(),
        organization_id=org_id,
        email=f"{uuid4().hex}@example.invalid",
        username=uuid4().hex,
        hashed_password="not-a-login",
        role=UserRole.ORG_ADMIN,
        is_active=True,
    )
    return CurrentUser(user, ["*"])


def _app(user: CurrentUser, session: Any, *routers: Any) -> FastAPI:
    app = FastAPI()
    setup_exception_handlers(app)
    for router in routers:
        app.include_router(router)
    app.dependency_overrides[get_session] = lambda: session
    for who in (get_current_user, get_current_active_user):
        app.dependency_overrides[who] = lambda: user
    return app


def _client(app: FastAPI) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    return httpx.AsyncClient(transport=transport, base_url="http://test")


@pytest_asyncio.fixture
async def edge(gw: Any, mode: Any, db_session: Any) -> AsyncIterator[SimpleNamespace]:  # noqa: F811
    """The gateway's own routes, for an OPNsense that notes each call (``box.calls``)."""
    app = _app(_admin(gw.org.id), db_session, gateway_api.router)
    async with _client(app) as client:
        yield SimpleNamespace(client=client, at=f"/gateways/{gw.row.id}", row=gw.row, box=gw.box)


def _calls(edge: SimpleNamespace, name: str) -> list[tuple[Any, ...]]:
    """What the adapter was asked for under this name, positional and by name alike."""
    return [(*args, *kwargs.values()) for called, args, kwargs in edge.box.calls if called == name]


#: What a call says about the state it wants, and what it has to get: no word is "on" for the
#: switches that always read so.
ASKED = [
    pytest.param({}, None, True, id="nothing said"),
    pytest.param({"enabled": "false"}, None, False, id="off in the address, as the pages do"),
    pytest.param({"enabled": "true"}, None, True, id="on in the address"),
    pytest.param({}, {"enabled": False}, False, id="off in the body"),
    pytest.param({}, {"enabled": True}, True, id="on in the body"),
    pytest.param({}, {}, True, id="an empty body"),
    pytest.param({"enabled": "false"}, {"enabled": False}, False, id="off in both"),
]


@pytest.mark.parametrize(("address", "body", "wanted"), ASKED)
async def test_a_rule_is_switched_as_asked(
    edge: SimpleNamespace, address: dict[str, str], body: Any, wanted: bool
) -> None:
    """E1715: with ``{"enabled": false}`` in the body the rule was switched on."""
    reply = await edge.client.post(
        f"{edge.at}/firewall-rules/{RULE}/toggle", params=address, json=body
    )

    assert reply.status_code == 200, reply.text
    assert _calls(edge, "toggle_firewall_rule") == [(RULE, wanted)]


@pytest.mark.parametrize(("address", "body", "wanted"), ASKED)
async def test_an_ids_rule_is_switched_as_asked(
    edge: SimpleNamespace, address: dict[str, str], body: Any, wanted: bool
) -> None:
    """E1715: the same for a rule of the intrusion detection; nothing said flips that one."""
    reply = await edge.client.post(
        f"{edge.at}/ids/rules/2100498/toggle", params=address, json=body
    )

    assert reply.status_code == 200, reply.text
    flips = not address and not body
    assert _calls(edge, "toggle_ids_rule") == [("2100498", None if flips else wanted)]


@pytest.mark.parametrize("route", [f"firewall-rules/{RULE}/toggle", "ids/rules/2100498/toggle"])
async def test_a_switch_told_two_things_is_refused(edge: SimpleNamespace, route: str) -> None:
    reply = await edge.client.post(
        f"{edge.at}/{route}", params={"enabled": "true"}, json={"enabled": False}
    )

    assert reply.status_code == 422, reply.text
    assert "true in the address and false in the body; nothing was changed" in reply.text
    assert edge.box.calls == []


@pytest.mark.parametrize(("address", "body", "wanted"), ASKED)
async def test_a_phones_maintenance_is_switched_as_asked(
    monkeypatch: pytest.MonkeyPatch, address: dict[str, str], body: Any, wanted: bool
) -> None:
    """E1715: the maintenance of a phone read its flag from the address alone too."""
    asked: list[bool] = []

    async def set_mode(_phone: Any, enabled: bool) -> dict[str, Any]:
        asked.append(enabled)
        return {}

    monkeypatch.setattr(voip_api, "_sanitize_phone_response", lambda phone, _user: phone)
    app = _app(_admin(uuid4()), None, voip_api.phones_router)
    service = SimpleNamespace(set_maintenance_mode=set_mode)
    app.dependency_overrides[voip_api.get_voip_service] = lambda: service
    prefix = voip_api.phones_router.prefix
    async with _client(app) as client:
        reply = await client.post(
            f"{prefix}/{uuid4()}/maintenance", params=address, json=body
        )

    assert (reply.status_code, asked) == (200, [wanted]), reply.text


@pytest.mark.parametrize(("address", "body", "wanted"), ASKED)
async def test_a_recording_is_locked_as_asked(
    monkeypatch: pytest.MonkeyPatch, address: dict[str, str], body: Any, wanted: bool
) -> None:
    """E1715: and the lock that keeps a recording, by its own name."""
    asked: list[bool] = []

    async def lock(_recording: Any, locked: bool, **_scope: Any) -> None:
        asked.append(locked)

    async def allowed(*_args: Any, **_kwargs: Any) -> None: ...

    monkeypatch.setattr(cameras_api, "_enforce_recording_access", allowed)
    monkeypatch.setattr(cameras_api, "AuditService", lambda **_: SimpleNamespace(log=allowed))
    app = _app(_admin(uuid4()), None, cameras_api.router)
    service = SimpleNamespace(lock_recording=lock, db=None)
    app.dependency_overrides[cameras_api.get_recording_service] = lambda: service

    def named(said: Any) -> Any:
        return {"locked": said["enabled"]} if said else said

    [path] = [r.path for r in cameras_api.router.routes if r.name == "lock_recording"]
    async with _client(app) as client:
        reply = await client.post(
            path.replace("{recording_id}", str(uuid4())), params=named(address), json=named(body)
        )

    assert (reply.status_code, asked) == (200, [wanted]), reply.text


# ── E1717, E1718, E1726: what a gateway route takes ────────────────────────────────────────


@pytest.mark.parametrize("body", [{}, {"interface": " "}, {"target": "wanip"}])
async def test_a_source_nat_rule_needs_its_interface(edge: SimpleNamespace, body: Any) -> None:
    """E1717: an empty body made a rule that was on, on WAN, from any to any."""
    reply = await edge.client.post(f"{edge.at}/source-nat", json=body)

    assert reply.status_code == 422, reply.text
    assert "Name the interface of the source NAT rule. Nothing was written" in reply.text
    assert edge.box.calls == []


async def test_a_source_nat_rule_as_the_page_sends_it_is_made(edge: SimpleNamespace) -> None:
    reply = await edge.client.post(
        f"{edge.at}/source-nat", json={"interface": "wan", "description": "out"}
    )

    assert reply.status_code == 200, reply.text
    assert len(_calls(edge, "create_source_nat_rule")) == 1


@pytest.mark.parametrize(
    ("feature", "operation", "words"),
    [
        ("mikrotik.firewall.filter_rule", "create", "its changes start with opnsense."),
        ("nonsense", "create", "its changes start with opnsense."),
        ("opnsense.firewall.nonsense", "create", "opnsense.firewall.nonsense"),
        ("opnsense.firewall.rule", "explode", "explode"),
    ],
)
async def test_a_change_this_gateway_has_not_is_not_called_safe(
    edge: SimpleNamespace, feature: str, operation: str, words: str
) -> None:
    """E1718: any feature and any operation was "safe", also another vendor's."""
    reply = await edge.client.post(
        f"{edge.at}/preflight", json={"feature": feature, "operation": operation, "payload": {}}
    )

    assert reply.status_code == 400, reply.text
    assert words in reply.json()["error"]["message"]


async def test_a_change_this_gateway_has_is_judged_as_before(edge: SimpleNamespace) -> None:
    reply = await edge.client.post(
        f"{edge.at}/preflight",
        json={"feature": "opnsense.firewall.rule", "operation": "delete", "payload": {}},
    )

    assert (reply.status_code, reply.json()["risk"]) == (200, "catastrophic"), reply.text


async def test_a_shaper_rule_has_one_target(edge: SimpleNamespace) -> None:
    """E1726: with a pipe and a queue the queue won, without a word."""
    both = {"interface": "wan", "target_pipe": RULE, "target_queue": RULE}
    refused = await edge.client.post(f"{edge.at}/shaper/rules", json=both)
    edited = await edge.client.put(f"{edge.at}/shaper/rules/{RULE}", json=both)

    assert (refused.status_code, edited.status_code) == (422, 422), refused.text
    assert "name one" in refused.text
    assert edge.box.calls == []

    # As the page sends it: the other of the two is empty.
    made = await edge.client.post(
        f"{edge.at}/shaper/rules", json={**both, "target_pipe": "", "interface": "wan"}
    )
    assert made.status_code == 200, made.text
    [(sent,)] = _calls(edge, "create_shaper_rule")
    assert sent["target"] == RULE


@pytest.mark.parametrize("method", ["POST", "PUT"])
async def test_a_chain_for_an_opnsense_rule_is_refused(edge: SimpleNamespace, method: str) -> None:
    """E1726: ``chain`` is a MikroTik's; elsewhere it was left out without a word."""
    at = f"{edge.at}/firewall-rules" + (f"/{RULE}" if method == "PUT" else "")
    reply = await edge.client.request(method, at, json={"action": "block", "chain": "input"})

    assert reply.status_code == 422, reply.text
    assert "Only a MikroTik has chains" in reply.text
    assert edge.box.calls == []


async def test_the_vendor_of_a_gateway_is_not_changed(edge: SimpleNamespace) -> None:
    """E1726: ``vendor`` in an edit was left out without a word. The gateway sent back whole
    is no change of it."""
    refused = await edge.client.patch(edge.at, json={"vendor": "pfsense", "name": "other"})
    assert refused.status_code == 422, refused.text
    assert "The vendor of a gateway cannot be changed (this one is opnsense)" in refused.text

    whole = await edge.client.patch(edge.at, json={"vendor": "opnsense", "name": "other"})
    assert (whole.status_code, whole.json()["name"]) == (200, "other"), whole.text


async def test_a_gateway_keeps_a_name(edge: SimpleNamespace, db_session: Any) -> None:
    """E1725: a blank name was stored; one from before can go along with another change."""
    blank = await edge.client.patch(edge.at, json={"name": "  "})
    assert blank.status_code == 422, blank.text
    assert "name cannot be blank" in blank.text
    new = {"name": " ", "vendor": "opnsense", "host": "192.0.2.7", "api_key": "k"}
    refused = await edge.client.post("/gateways", json=new)
    assert refused.status_code == 422, refused.text

    edge.row.name = " "
    await db_session.commit()
    kept = await edge.client.patch(edge.at, json={"name": " ", "description": "the edge"})
    assert (kept.status_code, kept.json()["description"]) == (200, "the edge"), kept.text


# ── E1716: a MikroTik's address list ───────────────────────────────────────────────────────


class _Router:
    """RouterOS as its REST API answers for address lists; ``rows`` is what it holds."""

    def __init__(self, *rows: dict[str, Any]) -> None:
        self.rows, self.added = list(rows), []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json=self.rows)
        body = json.loads(request.content)
        self.added.append(body)
        return httpx.Response(201, json={**body, ".id": f"*{len(self.added)}"})


def _mikrotik(answer: Answer) -> MikroTikAdapter:
    client = MikroTikClient("192.0.2.1", "freesdn", "router-login-1", verify_ssl=False)
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.1", transport=httpx.MockTransport(answer)
    )
    adapter = MikroTikAdapter(host="192.0.2.1", username="freesdn", password="router-login-1")
    adapter._api = client
    return adapter


async def test_an_address_list_asked_for_switched_off_is_off() -> None:
    """E1716: ``enabled: false`` was left out, and the list was active on the router."""
    router = _Router()
    made = await _mikrotik(router).create_alias(
        {"name": "guests", "type": "host", "content": ["192.0.2.8", "192.0.2.9"], "enabled": False}
    )

    assert made.success, made.error
    assert [row["disabled"] for row in router.added] == ["true", "true"]


async def test_ports_are_no_address_list() -> None:
    """E1716: a port alias became an address list with the entries 80 and 443."""
    router = _Router()
    made = await _mikrotik(router).create_alias(
        {"name": "web", "type": "port", "content": ["80", "443"], "enabled": True}
    )

    assert (made.success, made.error_code, router.added) == (False, "INVALID_ALIAS_TYPE", [])
    assert "'port' is not supported. Nothing was changed" in str(made.error)


async def test_the_answer_names_the_entries() -> None:
    """E1716: the answer had no id, and the list is deleted by the ids of its entries."""
    one = await _mikrotik(_Router()).create_alias({"name": "a", "content": ["192.0.2.8"]})
    two = await _mikrotik(_Router()).create_alias(
        {"name": "b", "content": ["192.0.2.8", "192.0.2.9"]}
    )

    assert (one.data["id"], one.data["entry_ids"]) == ("*1", ["*1"])
    assert ("id" in two.data, two.data["entry_ids"]) == (False, ["*1", "*2"])


async def test_a_list_that_is_off_is_not_the_one_asked_for() -> None:
    """E1716: the same addresses switched off were answered as made."""
    held = {".id": "*7", "list": "a", "address": "192.0.2.8", "disabled": "true"}
    asked = {"name": "a", "content": ["192.0.2.8"], "enabled": True}
    refused = await _mikrotik(_Router(held)).create_alias(asked)
    there = await _mikrotik(_Router(held)).create_alias({**asked, "enabled": False})
    distributed = await _mikrotik(_Router(held)).create_alias(name="a", members=["192.0.2.8"])

    assert (refused.success, refused.error_code) == (False, "ALIAS_EXISTS")
    assert "not switched on or off as asked; nothing was changed" in str(refused.error)
    assert there.data["already_existed"] and there.data["id"] == "*7"
    assert distributed.success, distributed.error


# ── E1724: an id the gateway does not have ─────────────────────────────────────────────────


def _no_such_item(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(
        404, json={"error": 404, "message": "Not Found", "detail": "no such item"}
    )


@pytest.mark.parametrize(
    "write",
    [
        lambda a: a.update_firewall_rule("*99", {"comment": "x"}),
        lambda a: a.delete_firewall_rule("*99"),
        lambda a: a.toggle_firewall_rule("*99", enabled=False),
        lambda a: a.update_nat_rule("*99", {"comment": "x"}),
        lambda a: a.delete_nat_rule("*99"),
    ],
    ids=["edit a rule", "delete a rule", "switch a rule", "edit a NAT rule", "delete a NAT rule"],
)
async def test_an_id_the_router_does_not_have_is_a_404(write: Callable[[Any], Any]) -> None:
    """E1724: it was a 502, as if the router were broken."""
    result = await write(_mikrotik(_no_such_item))

    assert (result.success, result.error_code) == (False, "NOT_FOUND")
    assert "no such item" in str(result.error) and "nothing was changed" in str(result.error)


async def test_a_router_that_fails_is_still_a_502() -> None:
    def broken(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": 500, "message": "Internal Server Error"})

    result = await _mikrotik(broken).delete_firewall_rule("*4")

    assert (result.success, result.error_code) == (False, None)


def _opnsense(answer: Answer) -> OPNsenseAdapter:
    client = OPNsenseClient("192.0.2.2", "key", "secret-of-the-key", verify_ssl=False)
    client._client = httpx.AsyncClient(
        base_url="https://192.0.2.2", transport=httpx.MockTransport(answer)
    )
    adapter = OPNsenseAdapter(host="192.0.2.2", username="key", password="secret-of-the-key")
    adapter._api = client
    return adapter


async def test_an_id_that_is_no_uuid_is_a_400_in_words() -> None:
    """E1724: OPNsense's ids are UUIDs, and any other was a 502 "ValueError"."""

    def never(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"sent {request.method} {request.url.path}")

    result = await _opnsense(never).toggle_firewall_rule("not-an-id", enabled=False)

    assert (result.success, result.error_code) == (False, "INVALID_IDENTIFIER")
    assert "no id OPNsense gives (a UUID)" in str(result.error)


@pytest.mark.parametrize("said", ["NOT_FOUND", "INVALID_IDENTIFIER", None])
async def test_what_the_adapter_says_of_the_id_is_the_answer(
    edge: SimpleNamespace, said: str | None
) -> None:
    edge.box.answer = AdapterResult.fail("nothing with that id", error_code=said)
    reply = await edge.client.post(f"{edge.at}/firewall-rules/{RULE}/toggle")

    status = {"NOT_FOUND": 404, "INVALID_IDENTIFIER": 400, None: 502}[said]
    assert reply.status_code == status, reply.text


async def test_a_connection_test_with_a_wrong_login_says_so() -> None:
    """E1724: it said only "Connection test failed"."""

    def refused(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": 401, "message": "Unauthorized"})

    result = await _mikrotik(refused).test_connection()

    assert (result.success, result.error_code) == (False, "AUTH_FAILED")
    assert "router-login-1" not in str(result.error)
