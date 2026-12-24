# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""No login goes to a public address before somebody said yes (E789 to E791, E828 to E831).

Only saving a controller asked. A test before saving had sent the typed login by then, and a
gateway and a PBX were tested, added and moved without a question. A recorder or a camera at
a public address is refused by its guard at the first read: now where it is typed as well.

Real PostgreSQL and the real routes; the adapters are doubles that keep where they were built
for. 8.8.8.8 is never contacted.
"""

from __future__ import annotations

import asyncio
import socket
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import aiohttp
import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event, func, select

from app.adapters.base import AdapterResult, validate_host
from app.adapters.freepbx.ami_client import AMIClient
from app.adapters.freepbx.ari_client import ARIClient
from app.adapters.freepbx.exceptions import ARIConnectionError
from app.adapters.freepbx.rest_client import FreePBXRestClient
from app.adapters.registry import adapter_registry
from app.api.v1.endpoints import discovery as discovery_api
from app.core.crypto import decrypt_dict, encrypt_credential, encrypt_dict
from app.core.dependencies import CurrentUser, get_current_active_user
from app.core.middleware import setup_exception_handlers
from app.db import get_session
from app.models.core import Site
from app.modules.cameras import api as cameras_api
from app.modules.cameras.models import NVR, Camera
from app.modules.cameras.service import NVRDiscoveryService
from app.modules.firewall import gateway_api
from app.modules.firewall.models import GatewayConnection
from app.modules.voip import api as voip_api
from app.modules.voip.models import PBX, Phone
from app.modules.voip.service import VoIPService
from tests.account_helpers import account, organization

PUBLIC, PRIVATE = "8.8.8.8", "10.77.0.5"
#: Another address of a name, at which nothing is reached.
SILENT = "10.77.0.4"
YES = {"confirm_public_host": "true"}
SECRET = "typed-secret"

GATEWAYS, PBXES = "/firewall/gateways", "/voip/pbx/"
RECORDERS, CAMERAS = "/cameras/nvrs/", "/cameras/"
PHONES, BULK = "/voip/phones", "/voip/fleet/bulk/connect"
#: What each kind is called in the question, where it is tested, and its table.
KINDS = {
    "gateway": (GATEWAYS, f"{GATEWAYS}/test", GatewayConnection),
    "PBX": (PBXES, f"{PBXES}test-connection", PBX),
}


_real_pbx_adapter = VoIPService._create_adapter


class _Adapter:
    """A device that answers its test."""

    async def connect(self) -> bool:
        return True

    async def disconnect(self) -> None:
        return None

    async def test_connection(self) -> AdapterResult:
        return AdapterResult.ok(data={})


@pytest.fixture
async def pages(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    org = await organization(db_session)
    site = Site(id=uuid4(), organization_id=org.id, name="Lab", slug=uuid4().hex)
    db_session.add(site)
    user = await account(db_session, org, "org_admin")
    await db_session.commit()

    built: list[str] = []

    def build(*args: Any, **kwargs: Any) -> _Adapter:
        built.append(kwargs["host"] if "host" in kwargs else args[0])
        return _Adapter()

    monkeypatch.setattr(adapter_registry, "create_adapter", build)
    monkeypatch.setattr(VoIPService, "_create_adapter", staticmethod(build))
    monkeypatch.setattr(NVRDiscoveryService, "_create_adapter", staticmethod(build))
    monkeypatch.setattr("app.services.device_sync.trigger_device_registry_sync", lambda _m: None)

    app = FastAPI()
    setup_exception_handlers(app)
    app.include_router(gateway_api.router, prefix="/firewall")
    for router in (voip_api.pbx_router, voip_api.phones_router, voip_api.fleet_router):
        app.include_router(router, prefix="/voip")
    app.include_router(discovery_api.router, prefix="/discovery")
    app.include_router(cameras_api.nvr_router, prefix="/cameras")
    app.include_router(cameras_api.router, prefix="/cameras")

    async def session() -> Any:
        yield db_session

    app.dependency_overrides[get_session] = session
    app.dependency_overrides[get_current_active_user] = lambda: CurrentUser(user, ["*"])

    locked: list[str] = []

    def seen(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        if " FOR " in statement and "SELECT" in statement:
            locked.append(statement)

    connection = (await db_session.connection()).sync_connection
    event.listen(connection, "before_cursor_execute", seen)
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield SimpleNamespace(
            db=db_session, org=org, site=site, client=client, built=built, locked=locked
        )
    event.remove(connection, "before_cursor_execute", seen)


def _names(monkeypatch: pytest.MonkeyPatch, *answers: list[str]) -> list[str]:
    """What the DNS answers, one lookup after the other; the last answer stays. Returns
    where each was made: a lookup in the event loop holds every other request up."""
    left = list(answers)
    made: list[str] = []

    def look(_name: str) -> list[str]:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            made.append("thread")
        else:
            made.append("event loop")
        return left.pop(0) if len(left) > 1 else left[0]

    async def lookup(_name: str) -> list[str]:
        made.append("one more, for the same box")
        return answers[-1]

    monkeypatch.setattr("app.core.security_utils._resolve_hostname", look)
    monkeypatch.setattr("app.services.same_box._lookup", lookup)
    return made


def _resolver(monkeypatch: pytest.MonkeyPatch, address: str) -> set[str]:
    """Every name of example.com is at ``address``. Returns where the resolver itself was
    asked: ``_names`` stands in for one way to it, and the request's own check of a host went
    another (E830). An adapter looks its host up as well, so the doubles do here."""
    asked: set[str] = set()
    resolve = socket.getaddrinfo

    def lookup(name: Any, *args: Any, **kwargs: Any) -> Any:
        if not str(name).endswith("example.com"):
            return resolve(name, *args, **kwargs)
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            asked.add("thread")
        else:
            asked.add("event loop")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 0))]

    def build(*args: Any, **kwargs: Any) -> _Adapter:
        validate_host(kwargs["host"] if "host" in kwargs else args[0])
        return _Adapter()

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    monkeypatch.setattr(adapter_registry, "create_adapter", build)
    monkeypatch.setattr(VoIPService, "_create_adapter", staticmethod(build))
    monkeypatch.setattr(NVRDiscoveryService, "_create_adapter", staticmethod(build))
    return asked


def _tested(kind: str, host: str, **fields: Any) -> dict[str, Any]:
    if kind == "gateway":
        login = {"api_key": "typed-key", "api_secret": SECRET}
        return {"vendor": "opnsense", "host": host, "verify_ssl": False, **login, **fields}
    login = {"api_username": "ops", "api_password": SECRET}
    return {"ip_address": host, "verify_ssl": False, **login, **fields}


def _new(pages: Any, kind: str, host: str) -> dict[str, Any]:
    return {"name": "HQ", "site_id": str(pages.site.id), **_tested(kind, host)}


async def _stored(pages: Any, kind: str, host: str, *, login: bool = True) -> Any:
    if kind == "gateway":
        key, secret = ("key", "stored-secret") if login else ("", "")
        row: Any = GatewayConnection(
            org_id=pages.org.id,
            site_id=pages.site.id,
            name="HQ",
            vendor="opnsense",
            host=host,
            credentials=encrypt_dict({"api_key": key, "api_secret": secret}),
            settings={},
        )
    else:
        secrets = {"api_password": encrypt_credential("stored-secret")} if login else {}
        row = PBX(
            site_id=pages.site.id,
            name="HQ",
            pbx_type="freepbx",
            ip_address=host,
            settings={"api_username": "ops", **secrets},
        )
    pages.db.add(row)
    await pages.db.commit()
    return row


def _host(row: Any) -> str:
    return row.host if isinstance(row, GatewayConnection) else row.ip_address


def _is_the_question(answer: Any, kind: str) -> None:
    assert answer.status_code == 409, answer.text
    error = answer.json()["error"]
    assert error["type"] == "confirmation_required", answer.text
    assert error["message"] == (
        f"This {kind}'s host resolves to a PUBLIC address; its credentials would be sent there. "
        "Nothing was sent or stored. Resubmit with confirm_public_host=true to allow a "
        f"public-internet {kind}."
    )


def _is_blocked(answer: Any, field: str, reason: str) -> None:
    """The answer of a request whose body is not valid."""
    assert answer.status_code == 422, answer.text
    error = answer.json()["error"]
    assert (error["code"], error["message"]) == (422, "Validation error")
    assert error["details"] == [
        {"field": f"body.{field}", "message": f"Value error, {reason}", "type": "value_error"}
    ]


async def _count(pages: Any, model: Any) -> int:
    return await pages.db.scalar(select(func.count()).select_from(model))


# --- gateways and phone systems: asked ---


@pytest.mark.parametrize(
    ("kind", "host"),
    [
        ("gateway", PUBLIC),
        ("gateway", "2606:4700:4700::1111"),
        ("PBX", PUBLIC),
        # Not refused as a gateway's: looked up as names they have no address, while the
        # login goes to the one in them.
        ("PBX", f"{PUBLIC}/"),
        ("PBX", f"https://{PUBLIC}"),
        ("PBX", "[2606:4700:4700::1111]"),
    ],
)
async def test_adding_one_at_a_public_address_asks(pages, caplog, kind: str, host: str) -> None:
    """E790, E791: nothing asked, and every later sync sent the login there."""
    path, _test, model = KINDS[kind]
    asked = await pages.client.post(path, json=_new(pages, kind, host))
    _is_the_question(asked, kind)
    assert pages.locked == [] and await _count(pages, model) == 0

    caplog.clear()
    added = await pages.client.post(path, json=_new(pages, kind, host), params=YES)
    assert added.status_code == 201, added.text
    assert await _count(pages, model) == 1
    (said,) = [r.getMessage() for r in caplog.records if "AUDIT: credentials" in r.getMessage()]
    assert f"credentials of a {kind} go to PUBLIC host" in said and SECRET not in said
    assert "@example.com" in said, "who said yes is not in the record"


@pytest.mark.parametrize("answer", [[PRIVATE, PUBLIC], [PUBLIC, PRIVATE]])
@pytest.mark.parametrize("kind", list(KINDS))
async def test_adding_a_name_with_one_public_address_asks(
    pages, monkeypatch: pytest.MonkeyPatch, kind: str, answer: list[str]
) -> None:
    """E781 for these: every sync looks the stored name up again."""
    _names(monkeypatch, answer)
    path, _test, model = KINDS[kind]
    _is_the_question(await pages.client.post(path, json=_new(pages, kind, "hq.example.com")), kind)
    assert await _count(pages, model) == 0


@pytest.mark.parametrize("kind", list(KINDS))
async def test_a_private_one_is_added_tested_and_moved_without_a_question(pages, kind: str) -> None:
    path, test, _model = KINDS[kind]
    tested = await pages.client.post(test, json=_tested(kind, PRIVATE))
    assert tested.status_code == 200 and pages.built == [PRIVATE], tested.text
    added = await pages.client.post(path, json=_new(pages, kind, PRIVATE))
    assert added.status_code == 201, added.text
    moved = await pages.client.patch(
        f"{path.rstrip('/')}/{added.json()['id']}", json=_tested(kind, "10.77.0.9")
    )
    assert moved.status_code == 200, moved.text


@pytest.mark.parametrize("verify_ssl", [True, False])
@pytest.mark.parametrize("kind", list(KINDS))
async def test_the_test_before_saving_asks_first(pages, kind: str, verify_ssl: bool) -> None:
    """E790, E791: the typed login was at the public address before the page could ask."""
    _path, test, _model = KINDS[kind]
    body = _tested(kind, PUBLIC, verify_ssl=verify_ssl)
    asked = await pages.client.post(test, json=body)
    assert pages.built == []
    _is_the_question(asked, kind)
    confirmed = await pages.client.post(test, json=body, params=YES)
    assert confirmed.status_code == 200, confirmed.text
    assert pages.built == [PUBLIC]


@pytest.mark.parametrize("kind", list(KINDS))
async def test_a_tested_name_goes_to_the_address_that_was_judged(
    pages, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """Verified TLS needs the name, so each address of it counts; without it the login goes
    to the one address judged, which a later lookup cannot change."""
    _path, test, _model = KINDS[kind]
    _names(monkeypatch, [PRIVATE, PUBLIC])
    body = _tested(kind, "hq.example.com", verify_ssl=True)
    _is_the_question(await pages.client.post(test, json=body), kind)
    assert pages.built == []

    _names(monkeypatch, [PRIVATE], [PUBLIC])
    body = _tested(kind, "hq.example.com", verify_ssl=False)
    answer = await pages.client.post(test, json=body)
    assert answer.status_code == 200, answer.text
    assert pages.built == [PRIVATE]


@pytest.mark.parametrize("kind", list(KINDS))
async def test_a_tested_name_without_an_address_is_sent_no_login(
    pages, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """The next lookup may name any address. The reply is that of a host out of reach."""
    _names(monkeypatch, [])
    _path, test, _model = KINDS[kind]
    answer = await pages.client.post(test, json=_tested(kind, "hq.example.com"))
    assert answer.status_code == 200 and pages.built == [], answer.text
    failed = answer.json()
    assert failed.get("success") is False or failed.get("status") == "failed", failed
    assert "Connection failed" in failed["message"]


@pytest.mark.parametrize("kind", list(KINDS))
async def test_a_request_looks_a_name_up_once_and_holds_up_nobody(
    pages, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """E830: each check looked the name up again, in the event loop: no other request was
    answered until the name server was."""
    made = _names(monkeypatch, [PRIVATE])
    path, test, _model = KINDS[kind]
    tested = await pages.client.post(test, json=_tested(kind, "hq.example.com", verify_ssl=True))
    assert tested.status_code == 200 and pages.built == ["hq.example.com"], tested.text
    added = await pages.client.post(path, json=_new(pages, kind, "hq.example.com"))
    assert added.status_code == 201, added.text
    url = f"{path.rstrip('/')}/{added.json()['id']}"
    moved = await pages.client.patch(url, json=_tested(kind, "hq2.example.com"))
    assert moved.status_code == 200, moved.text
    assert made == ["thread"] * 3


@pytest.mark.parametrize("kind", list(KINDS))
async def test_a_dead_name_server_holds_up_nobody_else(
    pages, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    """E830: the check of a gateway's host in its request, and the adapter that a verified
    test makes, asked the resolver in the event loop."""
    asked = _resolver(monkeypatch, PRIVATE)
    path, test, _model = KINDS[kind]
    tested = await pages.client.post(test, json=_tested(kind, "hq.example.com", verify_ssl=True))
    assert tested.status_code == 200, tested.text
    added = await pages.client.post(path, json=_new(pages, kind, "hq.example.com"))
    assert added.status_code == 201, added.text
    url = f"{path.rstrip('/')}/{added.json()['id']}"
    moved = await pages.client.patch(url, json=_tested(kind, "hq2.example.com"))
    assert moved.status_code == 200, moved.text
    assert asked == {"thread"}


@pytest.mark.parametrize(
    ("method", "path", "field"),
    [
        ("POST", "", "host"),
        ("POST", "/test", "host"),
        ("PATCH", "/{id}", "host"),
        ("POST", "/{id}/diagnostics/ping", "host"),
        ("POST", "/{id}/diagnostics/traceroute", "host"),
        ("POST", "/{id}/diagnostics/dns-lookup", "hostname"),
    ],
)
async def test_a_gateway_name_with_a_blocked_address_is_refused_as_before(
    pages, monkeypatch: pytest.MonkeyPatch, method: str, path: str, field: str
) -> None:
    """E830: looked up in a thread now, with the answer it always had."""
    row = await _stored(pages, "gateway", PRIVATE)
    asked = _resolver(monkeypatch, "127.0.0.1")
    name = "hq.example.com"
    body = {**_new(pages, "gateway", name), field: name}
    refused = await pages.client.request(
        method, GATEWAYS + path.format(id=row.id), json=body, params=YES
    )
    _is_blocked(refused, field, f"host '{name}' resolves to a blocked network range (127.0.0.1)")
    assert asked == {"thread"}
    await pages.db.refresh(row)
    assert row.host == PRIVATE and await _count(pages, GatewayConnection) == 1


@pytest.mark.parametrize("verify_ssl", [True, False])
@pytest.mark.parametrize("kind", list(KINDS))
async def test_a_name_of_the_overlay_is_tested_without_a_question(
    pages, monkeypatch: pytest.MonkeyPatch, kind: str, verify_ssl: bool
) -> None:
    """E829: with VPN_MODE=userspace the overlay's proxy looks a MagicDNS name up. It has no
    address here, so the test said it had none and tried nothing."""
    _names(monkeypatch, [])
    _path, test, _model = KINDS[kind]
    name = "hq.tailnet-example.ts.net"
    body = _tested(kind, name, verify_ssl=verify_ssl)
    await pages.client.post(test, json=body)
    assert pages.built == [], "nothing looks it up without the proxy"

    monkeypatch.setattr("app.core.http_client.overlay_socks_proxy", lambda: "socks5://proxy:1055")
    tested = await pages.client.post(test, json=body)
    assert tested.status_code == 200 and pages.built == [name], tested.text
    await pages.client.post(test, json=_tested(kind, "hq.example.com", verify_ssl=verify_ssl))
    assert pages.built == [name], "no other name is the overlay's"

    # One that has an address here is judged like any other: the proxy is asked for that.
    _names(monkeypatch, [PUBLIC])
    _is_the_question(await pages.client.post(test, json=body), kind)


@pytest.mark.parametrize(
    ("host", "web", "voice"),
    [
        ("pbx.example.com", "pbx.example.com", PRIVATE),
        # Saved so, nothing reaches it: its test may not find a way that the PBX has not.
        ("pbx.example.com:8443", "pbx.example.com:8443", "pbx.example.com:8443"),
    ],
)
async def test_the_plain_channels_of_a_tested_pbx_go_to_the_address_that_was_judged(
    pages, monkeypatch: pytest.MonkeyPatch, host: str, web: str, voice: str
) -> None:
    """E831: verified TLS keeps the name for the web API. AMI and ARI are plain and looked
    it up once more, and the answer could be another by then. The test makes its own
    clients, and gave them the name again (E1149)."""
    reached: dict[str, str] = {}

    async def no_answer(client: Any) -> None:
        reached[type(client).__name__] = client.host
        raise ConnectionError("no answer")

    monkeypatch.setattr(VoIPService, "_create_adapter", _real_pbx_adapter)
    for client in (AMIClient, ARIClient, FreePBXRestClient):
        monkeypatch.setattr(client, "connect", no_answer)
    _names(monkeypatch, [PRIVATE], [PUBLIC])
    tested = await pages.client.post(
        f"{PBXES}test-connection", json=_tested("PBX", host, verify_ssl=True)
    )
    assert tested.status_code == 200, tested.text
    assert reached == {"AMIClient": voice, "ARIClient": voice, "FreePBXRestClient": web}


@pytest.mark.parametrize(
    ("verify_ssl", "first", "ami", "ari"),
    [
        (True, "refuses", [SILENT, PRIVATE], [SILENT, PRIVATE]),
        # A saved PBX has one timeout for AMI at all its addresses, and does not go on.
        (True, "says nothing", [SILENT], [SILENT, PRIVATE]),
        # Without a certificate to check, the login goes to the one address asked about.
        (False, "refuses", [SILENT], [SILENT]),
    ],
)
async def test_a_tested_pbx_is_looked_for_at_each_address_that_was_judged(
    pages, monkeypatch: pytest.MonkeyPatch, verify_ssl: bool, first: str, ami: Any, ari: Any
) -> None:
    """Rest of E1149: a saved PBX is found at the second address of its name when nothing
    answers at the first. Its test tried the first alone, and failed."""
    tried: dict[str, list[str]] = {"AMI": [], "ARI": []}

    async def opens(host: str, _port: int) -> Any:
        tried["AMI"].append(host)
        if host == SILENT:
            raise TimeoutError if first == "says nothing" else ConnectionRefusedError("refused")
        reader = asyncio.StreamReader()
        reader.feed_data(b"Asterisk Call Manager/9.0.0\r\n")
        return reader, MagicMock()

    async def ari_connects(client: ARIClient) -> None:
        tried["ARI"].append(client.host)
        if client.host == SILENT:
            says_nothing = aiohttp.ConnectionTimeoutError("no answer")
            why = says_nothing if first == "says nothing" else ConnectionRefusedError("refused")
            raise ARIConnectionError("not reached") from why

    async def answers(*_args: Any, **_kwargs: Any) -> Any:
        return None

    async def no_web(_client: Any) -> None:
        raise ConnectionError("no web")

    monkeypatch.setattr(VoIPService, "_create_adapter", _real_pbx_adapter)
    monkeypatch.setattr("app.adapters.freepbx.ami_client.open_checked_connection", opens)
    for name in ("_login", "ping", "get_version"):
        monkeypatch.setattr(AMIClient, name, answers)
    monkeypatch.setattr(ARIClient, "connect", ari_connects)
    monkeypatch.setattr(ARIClient, "get_asterisk_info", answers)
    monkeypatch.setattr(FreePBXRestClient, "connect", no_web)
    _names(monkeypatch, [SILENT, PRIVATE], [PUBLIC])

    tested = await pages.client.post(
        f"{PBXES}test-connection", json=_tested("PBX", "pbx.example.com", verify_ssl=verify_ssl)
    )

    assert tested.status_code == 200, tested.text
    assert (tried["AMI"], tried["ARI"]) == (ami, ari)
    found = PRIVATE in ami
    assert tested.json()["status"] == ("success" if found else "failed"), tested.text
    if found:
        assert tested.json()["message"].endswith("AMI: ✓, ARI: ✓, REST: ✗")


async def test_a_pbx_with_a_port_typed_to_its_address_is_tested_as_it_is_saved(pages) -> None:
    """It is never reached so: a test of the address alone would have passed."""
    host = f"{PRIVATE}:8443"
    await pages.client.post(f"{PBXES}test-connection", json=_tested("PBX", host))
    assert pages.built == [host]


@pytest.mark.parametrize("kind", list(KINDS))
async def test_moving_one_to_a_public_address_asks(pages, kind: str) -> None:
    path, _test, _model = KINDS[kind]
    row = await _stored(pages, kind, PRIVATE)
    url = f"{path.rstrip('/')}/{row.id}"
    pages.locked.clear()
    asked = await pages.client.patch(url, json=_tested(kind, PUBLIC) | {"name": "Moved"})
    _is_the_question(asked, kind)
    assert pages.locked == []
    await pages.db.refresh(row)
    assert (_host(row), row.name) == (PRIVATE, "HQ")

    moved = await pages.client.patch(
        url, json=_tested(kind, PUBLIC) | {"name": "Moved"}, params=YES
    )
    assert moved.status_code == 200, moved.text
    await pages.db.refresh(row)
    assert (_host(row), row.name) == (PUBLIC, "Moved")


@pytest.mark.parametrize("kind", list(KINDS))
async def test_one_saved_at_a_public_address_is_edited_without_a_question(pages, kind: str) -> None:
    """The form sends the unchanged host with every save; a new login goes where the last
    one did."""
    path, _test, _model = KINDS[kind]
    row = await _stored(pages, kind, PUBLIC)
    host = {"host" if kind == "gateway" else "ip_address": PUBLIC}
    for change in ({"name": "Renamed", **host}, _tested(kind, PUBLIC)):
        change.pop("vendor", None)
        saved = await pages.client.patch(f"{path.rstrip('/')}/{row.id}", json=change)
        assert saved.status_code == 200, saved.text
    await pages.db.refresh(row)
    assert row.name == "Renamed"


@pytest.mark.parametrize("verify_ssl", [True, False])
async def test_one_saved_at_a_public_address_is_tested_without_a_question(
    pages, verify_ssl: bool
) -> None:
    """E790: its login goes there at every sync, and its test answered with the question,
    which nobody could answer: that request has no place for the yes."""
    row = await _stored(pages, "gateway", PUBLIC)
    row.verify_ssl = verify_ssl
    await pages.db.commit()

    tested = await pages.client.post(f"{GATEWAYS}/{row.id}/test")

    assert tested.status_code == 200, tested.text
    assert tested.json()["success"] is True and pages.built == [PUBLIC]
    await pages.db.refresh(row)
    assert row.is_online is True


async def test_one_whose_name_moved_to_a_blocked_address_is_offline(
    pages, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E830: its test answered 422 about a host the request does not have, and the gateway
    was still shown as online."""
    row = await _stored(pages, "gateway", "gw.example.com")
    row.is_online = True
    await pages.db.commit()
    asked = _resolver(monkeypatch, "127.0.0.1")

    tested = await pages.client.post(f"{GATEWAYS}/{row.id}/test")

    assert tested.status_code == 200, tested.text
    assert tested.json()["success"] is False and asked == {"thread"}
    await pages.db.refresh(row)
    assert row.is_online is False


@pytest.mark.parametrize("kind", list(KINDS))
async def test_the_first_login_of_one_saved_at_a_public_address_asks(pages, kind: str) -> None:
    """One saved without a login had nothing to send there until now."""
    path, _test, _model = KINDS[kind]
    login = _tested(kind, PUBLIC)
    for field in ("vendor", "host", "ip_address", "verify_ssl"):
        login.pop(field, None)
    row = await _stored(pages, kind, PUBLIC, login=False)
    url = f"{path.rstrip('/')}/{row.id}"
    _is_the_question(await pages.client.patch(url, json=login), kind)
    assert (await pages.client.patch(url, json={"name": "Renamed"})).status_code == 200
    assert (await pages.client.patch(url, json=login, params=YES)).status_code == 200
    # Now it has one: the next is a change of it.
    assert (await pages.client.patch(url, json=login)).status_code == 200
    if kind == "gateway":
        await pages.db.refresh(row)
        assert decrypt_dict(row.credentials)["api_secret"] == SECRET

    inside = await _stored(pages, kind, PRIVATE, login=False)
    saved = await pages.client.patch(f"{path.rstrip('/')}/{inside.id}", json=login)
    assert saved.status_code == 200, saved.text


# --- phones: asked ---


@pytest.fixture
def tried(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The phone addresses a login was sent to."""
    addresses: list[str] = []

    async def probe(*, ip: str, **_kwargs: Any) -> dict[str, Any]:
        addresses.append(ip)
        return {"success": False, "status": "unreachable", "ip_address": ip}

    monkeypatch.setattr("app.modules.voip.discovery.test_phone_connection", probe)
    return addresses


async def _phone(pages: Any, address: str | None, **fields: Any) -> Phone:
    row = Phone(
        site_id=pages.site.id, name="Desk", vendor="grandstream", ip_address=address, **fields
    )
    pages.db.add(row)
    await pages.db.commit()
    return row


PHONE_LOGIN = {"username": "admin", "password": SECRET}


@pytest.mark.parametrize("saved", [True, False])
@pytest.mark.parametrize("address", [PUBLIC, "[2606:4700:4700::1111]", f" {PUBLIC} "])
async def test_a_phone_at_a_public_address_is_asked_about(
    pages, tried: list[str], caplog, saved: bool, address: str
) -> None:
    """E828: the typed login went to a mistyped address, over HTTPS and then plain HTTP."""
    phone = await _phone(pages, PRIVATE)
    path = f"{PHONES}/{phone.id}/test-connection" if saved else f"{PHONES}/test-connection"
    body = {**PHONE_LOGIN, "ip_address": address}
    asked = await pages.client.post(path, json=body)
    assert tried == []
    _is_the_question(asked, "phone")

    caplog.clear()
    confirmed = await pages.client.post(path, json=body, params=YES)
    assert confirmed.status_code == 200 and tried == [address], confirmed.text
    (said,) = [r.getMessage() for r in caplog.records if "AUDIT: credentials" in r.getMessage()]
    assert "credentials of a phone go to PUBLIC host" in said and SECRET not in said

    inside = await pages.client.post(path, json={**PHONE_LOGIN, "ip_address": PRIVATE})
    assert inside.status_code == 200 and tried == [address, PRIVATE], inside.text


async def test_the_stored_address_of_a_phone_is_asked_about_too(pages, tried: list[str]) -> None:
    """E828: the test of a saved phone sends the typed login to the address it is saved with."""
    phone = await _phone(pages, PUBLIC)
    path = f"{PHONES}/{phone.id}/test-connection"
    _is_the_question(await pages.client.post(path, json=PHONE_LOGIN), "phone")
    assert tried == []


async def test_a_bulk_connect_asks_once_for_all_public_phones(
    pages, tried: list[str], caplog
) -> None:
    """E828: before the login goes to the first of them, private ones included."""
    inside = await _phone(pages, PRIVATE)
    nowhere = await _phone(pages, None)
    outside = [await _phone(pages, address) for address in (PUBLIC, "8.8.4.4", PUBLIC)]
    chosen = [inside.id, nowhere.id, uuid4(), *(phone.id for phone in outside)]
    body = {**PHONE_LOGIN, "phone_ids": [str(one) for one in chosen]}

    asked = await pages.client.post(BULK, json=body)
    assert tried == []
    assert asked.status_code == 409, asked.text
    error = asked.json()["error"]
    assert error["type"] == "confirmation_required"
    assert error["message"] == (
        "Some of these phones are at a PUBLIC address (8.8.4.4, 8.8.8.8); the login would be "
        "sent there. Nothing was sent or stored. Resubmit with confirm_public_host=true to "
        "allow public-internet phones."
    )

    # One that moves between the question and the yes goes along: the record names every
    # address the yes was for.
    outside[2].ip_address = "8.8.4.5"
    await pages.db.commit()
    caplog.clear()
    confirmed = await pages.client.post(BULK, json=body, params=YES)
    assert confirmed.status_code == 200, confirmed.text
    assert tried == [PRIVATE, PUBLIC, "8.8.4.4", "8.8.4.5"]
    assert (confirmed.json()["failed"], confirmed.json()["skipped"]) == (4, 2)
    (said,) = [r.getMessage() for r in caplog.records if "AUDIT: credentials" in r.getMessage()]
    assert "PUBLIC host 8.8.4.4, 8.8.4.5, 8.8.8.8 (bulk connect; confirmed by" in said
    assert SECRET not in said

    tried.clear()
    private = {**body, "phone_ids": [str(inside.id), str(nowhere.id)]}
    assert (await pages.client.post(BULK, json=private)).status_code == 200
    assert tried == [PRIVATE]


async def test_the_question_about_many_phones_stays_short(pages, tried: list[str]) -> None:
    phones = [await _phone(pages, f"8.8.8.{last}") for last in range(1, 8)]
    body = {**PHONE_LOGIN, "phone_ids": [str(phone.id) for phone in phones]}
    message = (await pages.client.post(BULK, json=body)).json()["error"]["message"]
    assert "(8.8.8.1, 8.8.8.2, 8.8.8.3, 8.8.8.4, 8.8.8.5 and 2 more)" in message
    assert tried == []


# --- the credential test of discovery: asked ---


@pytest.fixture
def requested(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, Any]]:
    """The addresses a credential test asked, each with the login it sent."""
    sent: list[tuple[str, Any]] = []

    async def request(_method: str, url: str, *, auth: Any, **_kwargs: Any) -> Any:
        sent.append((url, auth))
        raise ValueError("no answer")

    monkeypatch.setattr("app.core.security_utils.safe_http_request", request)
    return sent


CREDENTIAL_TEST = "/discovery/test-credentials"
TYPED = ("admin", SECRET)


@pytest.mark.parametrize("verify_ssl", [True, False])
async def test_a_typed_login_is_not_tried_at_a_public_address_unasked(
    pages, requested: list[Any], verify_ssl: bool
) -> None:
    """E828: it went there over HTTPS and then over plain HTTP."""
    body = {"ip_address": PUBLIC, "verify_ssl": verify_ssl, "username": "admin"}
    asked = await pages.client.post(CREDENTIAL_TEST, json={**body, "password": SECRET})
    assert requested == []
    _is_the_question(asked, "device")
    confirmed = await pages.client.post(
        CREDENTIAL_TEST, json={**body, "password": SECRET}, params=YES
    )
    assert confirmed.status_code == 200, confirmed.text
    both = [(f"https://{PUBLIC}:443/", TYPED), (f"http://{PUBLIC}:443/", TYPED)]
    assert requested == both

    requested.clear()
    without = await pages.client.post(CREDENTIAL_TEST, json=body)
    assert without.status_code == 200 and [auth for _url, auth in requested] == [None, None]

    requested.clear()
    inside = {**body, "ip_address": PRIVATE, "password": SECRET}
    assert (await pages.client.post(CREDENTIAL_TEST, json=inside)).status_code == 200
    assert requested == [(f"https://{PRIVATE}:443/", TYPED), (f"http://{PRIVATE}:443/", TYPED)]


async def test_a_typed_login_goes_to_the_address_that_was_judged(
    pages, monkeypatch: pytest.MonkeyPatch, requested: list[Any]
) -> None:
    """E828: only verified HTTPS keeps the name, for its certificate; plain HTTP has none."""
    body = {"ip_address": "nas.example.com", "username": "admin", "password": SECRET}
    _names(monkeypatch, [PRIVATE, PUBLIC])
    _is_the_question(await pages.client.post(CREDENTIAL_TEST, json=body), "device")
    assert requested == []

    made = _names(monkeypatch, [PRIVATE], [PUBLIC])
    assert (await pages.client.post(CREDENTIAL_TEST, json=body)).status_code == 200
    assert [url for url, _auth in requested] == [
        "https://nas.example.com:443/",
        f"http://{PRIVATE}:443/",
    ]
    assert made == ["thread"]

    requested.clear()
    _names(monkeypatch, ["fd00::5"], [PUBLIC])
    unverified = {**body, "verify_ssl": False}
    assert (await pages.client.post(CREDENTIAL_TEST, json=unverified)).status_code == 200
    assert [url for url, _auth in requested] == ["https://[fd00::5]:443/", "http://[fd00::5]:443/"]

    requested.clear()
    _names(monkeypatch, [])
    nowhere = await pages.client.post(CREDENTIAL_TEST, json=body)
    assert nowhere.status_code == 200 and requested == [], nowhere.text
    assert nowhere.json()["message"] == "Could not connect to target device"


# --- cameras and recorders: refused ---


def _is_refused(answer: Any, host: str = PUBLIC) -> None:
    """The guard's own reason, as at the first read of one that is stored."""
    assert answer.status_code == 400, answer.text
    message = answer.json()["error"]["message"]
    assert message.startswith(f"Camera host '{host}' resolves to a PUBLIC address."), message
    assert "on-prem (RFC1918) address" in message and SECRET not in answer.text


@pytest.mark.parametrize("route", ["test-connection", "discover", "import", "import-camera"])
async def test_no_recorder_or_camera_at_a_public_address_is_tried(
    pages, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    """E791: the typed login was sent there, and the import stored a recorder that the guard
    then refused to read."""
    body = {"port": 80, "username": "admin", "password": SECRET, "site_id": str(pages.site.id)}
    _is_refused(await pages.client.post(RECORDERS + route, json={"host": PUBLIC, **body}))
    _names(monkeypatch, [PRIVATE, PUBLIC])
    name = "cam.example.com"
    _is_refused(await pages.client.post(RECORDERS + route, json={"host": name, **body}), name)
    assert pages.built == []
    assert (await _count(pages, NVR), await _count(pages, Camera)) == (0, 0)


def _device(pages: Any, host: str, **fields: Any) -> dict[str, Any]:
    login = {"username": "admin", "password": SECRET}
    return {"name": "HQ", "site_id": str(pages.site.id), "ip_address": host, **login, **fields}


@pytest.mark.parametrize(("path", "model"), [(RECORDERS, NVR), (CAMERAS, Camera)])
async def test_a_recorder_or_camera_is_not_added_at_a_public_address(
    pages, path: str, model: Any
) -> None:
    """E791. A yes does not help: the guard would not send the login there later."""
    for params in ({}, YES):
        _is_refused(await pages.client.post(path, json=_device(pages, PUBLIC), params=params))
    assert await _count(pages, model) == 0
    added = await pages.client.post(path, json=_device(pages, PRIVATE))
    assert added.status_code == 201, added.text


async def _device_row(pages: Any, model: Any, host: str, **fields: Any) -> Any:
    row = model(
        organization_id=pages.org.id,
        site_id=pages.site.id,
        name="HQ",
        ip_address=host,
        port=80,
        username="admin",
        password_encrypted=encrypt_credential("stored-secret"),
        **fields,
    )
    pages.db.add(row)
    await pages.db.commit()
    return row


@pytest.mark.parametrize(("path", "model"), [(RECORDERS, NVR), (CAMERAS, Camera)])
async def test_only_a_move_to_a_public_address_is_refused(pages, path: str, model: Any) -> None:
    """E791: one that was saved with a public address before stays editable."""
    row = await _device_row(pages, model, PUBLIC)
    for change in ({"name": "Renamed"}, {"name": "Again", "ip_address": PUBLIC}):
        saved = await pages.client.patch(f"{path}{row.id}", json=change)
        assert saved.status_code == 200, saved.text
    login = {"password": SECRET} if model is NVR else {}
    away = await pages.client.patch(f"{path}{row.id}", json={"ip_address": "8.8.4.4", **login})
    _is_refused(away, "8.8.4.4")
    home = await pages.client.patch(f"{path}{row.id}", json={"ip_address": PRIVATE, **login})
    assert home.status_code == 200, home.text
    _is_refused(await pages.client.patch(f"{path}{row.id}", json={"ip_address": PUBLIC, **login}))
    await pages.db.refresh(row)
    assert (row.name, row.ip_address) == ("Again", PRIVATE)


@pytest.mark.parametrize("path", [RECORDERS, CAMERAS])
async def test_a_dead_name_server_holds_up_nobody_else_for_a_camera(
    pages, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    """E830: the request's own check, the test's, the save's and the adapter's."""
    asked = _resolver(monkeypatch, PRIVATE)
    login = {"username": "admin", "password": SECRET}
    await pages.client.post(
        f"{RECORDERS}test-connection", json={"host": "cam.example.com", "port": 80, **login}
    )
    assert asked == {"thread"}
    stream = {} if path == RECORDERS else {"rtsp_main_stream": "rtsp://cam.example.com/live"}
    added = await pages.client.post(path, json=_device(pages, "cam.example.com", **stream))
    assert added.status_code == 201, added.text
    secret = {"password": SECRET} if path == RECORDERS else {}
    moved = await pages.client.patch(
        f"{path}{added.json()['id']}", json={"ip_address": "cam2.example.com", **secret}
    )
    assert moved.status_code == 200, moved.text
    assert asked == {"thread"}


@pytest.mark.parametrize(
    ("method", "path", "field"),
    [
        ("POST", f"{RECORDERS}test-connection", "host"),
        ("POST", f"{RECORDERS}discover", "host"),
        ("POST", f"{RECORDERS}import", "host"),
        ("POST", f"{RECORDERS}import-camera", "host"),
        ("POST", RECORDERS, "ip_address"),
        ("PATCH", f"{RECORDERS}{{recorder}}", "ip_address"),
        ("POST", CAMERAS, "ip_address"),
        ("PATCH", f"{CAMERAS}{{camera}}", "ip_address"),
        ("PATCH", f"{CAMERAS}{{camera}}", "rtsp_main_stream"),
        ("POST", CAMERAS, "rtsp_sub_stream"),
        ("PUT", f"{CAMERAS}{{camera}}/lpr/config", "api_url"),
    ],
)
async def test_a_camera_name_with_a_blocked_address_is_refused_as_before(
    pages, monkeypatch: pytest.MonkeyPatch, method: str, path: str, field: str
) -> None:
    """E830: looked up in a thread now, with the answer it always had."""
    rows = {
        "recorder": (await _device_row(pages, NVR, PRIVATE)).id,
        "camera": (await _device_row(pages, Camera, PRIVATE)).id,
    }
    asked = _resolver(monkeypatch, "127.0.0.1")
    name = "cam.example.com"
    typed = {"rtsp_main_stream": f"rtsp://{name}/live", "api_url": f"http://{name}/read"}
    typed["rtsp_sub_stream"] = typed["rtsp_main_stream"]
    body = {**_device(pages, PRIVATE), field: typed.get(field, name)}
    refused = await pages.client.request(method, path.format(**rows), json=body)
    _is_blocked(refused, field, f"Host '{name}' resolves to blocked address 127.0.0.1")
    assert asked == {"thread"}
    assert (await _count(pages, NVR), await _count(pages, Camera)) == (1, 1)


@pytest.mark.parametrize("field", ["rtsp_main_stream", "rtsp_sub_stream"])
async def test_a_login_typed_into_a_stream_address_is_not_saved_for_a_public_one(
    pages, field: str
) -> None:
    """E791: live video opens such an address as it is, past the guard."""
    stream = {field: f"rtsp://viewer:{SECRET}@{PUBLIC}:554/live"}
    _is_refused(await pages.client.post(CAMERAS, json=_device(pages, PRIVATE, **stream)))
    row = await _device_row(pages, Camera, PRIVATE)
    _is_refused(await pages.client.patch(f"{CAMERAS}{row.id}", json=stream))
    for fine in (f"rtsp://{PUBLIC}:554/live", f"rtsp://viewer:{SECRET}@10.77.0.9:554/live"):
        saved = await pages.client.patch(f"{CAMERAS}{row.id}", json={field: fine})
        assert saved.status_code == 200, saved.text


async def test_another_path_on_the_public_host_of_a_stream_is_saved(pages) -> None:
    """E831: a camera that works at such an address could not be given another channel or
    port; its host is compared, as the camera's own is."""
    stored = f"rtsp://viewer:{SECRET}@{PUBLIC}:554/live"
    row = await _device_row(pages, Camera, PRIVATE, rtsp_main_stream=stored)
    url = f"{CAMERAS}{row.id}"
    change = f"rtsp://viewer:new@{PUBLIC}:8554/channel/2"
    saved = await pages.client.patch(url, json={"rtsp_main_stream": change})
    assert saved.status_code == 200, saved.text
    await pages.db.refresh(row)
    assert row.rtsp_main_stream == change
    away = f"rtsp://viewer:{SECRET}@8.8.4.4:554/live"
    _is_refused(await pages.client.patch(url, json={"rtsp_main_stream": away}), "8.8.4.4")


async def test_a_camera_with_such_a_stream_stays_editable(pages) -> None:
    """A client may send back the address it was shown, with the login hidden."""
    stored = f"rtsp://viewer:{SECRET}@{PUBLIC}:554/live"
    row = await _device_row(pages, Camera, PRIVATE, rtsp_main_stream=stored)
    shown = stored.replace(f"viewer:{SECRET}", "***:***")
    saved = await pages.client.patch(
        f"{CAMERAS}{row.id}", json={"name": "Renamed", "rtsp_main_stream": shown}
    )
    assert saved.status_code == 200, saved.text
