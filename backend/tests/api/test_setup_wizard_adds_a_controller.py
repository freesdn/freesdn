# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The setup wizard's own requests add a controller, through the real application (E652).

For two months no controller could be added in the wizard: the page sent ``site_id: ""``, the
server answered 422, and page and server each tested their own idea of the request. Both now
use one file. The page's test (ControllersStep.requests.test.tsx) clicks through the wizard and
compares every request with it; here the same bodies go to the real routes, unchanged.

Real here: the application with its middleware, the setup code, the administrator the wizard
makes and its cookie sign-in, the database, the address checks, the adapters, FreeSDN's HTTP
client and its certificate check. The controllers are stand-ins on 127.0.0.1. No address check
is changed for them: a connection that passed the checks is led to the stand-in when it is
dialled, and one to any other address fails. The cloud's name is looked up here as well.
"""

from __future__ import annotations

import base64
import ipaddress
import json
import socket
import ssl
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import httpcore
import httpx
import pytest
from aiohttp import web
from cryptography import x509
from sqlalchemy import delete, select, update

from app.adapters.omada.constants import OMADA_ERROR_CLOUD_TOKEN_INVALID, OMADA_ERROR_LOGIN_FAILED
from app.core.crypto import decrypt_credential, is_encrypted
from app.models.core import Controller, Site, User, UserRole
from app.setup import setup_code
from tests.account_helpers import PASSWORD, client_from, fresh_address, use_session
from tests.adapters.omada.test_real_controller_semantics import (
    API,
    CID,
    SITE,
    FakeOmadaController,
    _err,
    _ok,
    _page,
)
from tests.adapters.test_opnsense_identity_reads import ANSWERS
from tests.core.test_tls_errors import _pem

pytestmark = pytest.mark.real_setup_code

REQUESTS = (
    Path(__file__).resolve().parents[3]
    / "frontend/src/pages/setup/steps/__tests__/controllers-step.requests.json"
)
CLOUD = "euw1-omada-northbound.tplinkcloud.com"
CLOUD_ADDRESS = "198.51.100.20"
#: Where each of the page's cases has to end up: the site (its name in the file), the host
#: and the port. The cloud account names its host, and OPNsense, sent without a port, its own.
STORED = {
    "omada_local": ("second_site_id", "192.0.2.10", 8043),
    "omada_local_no_binding": ("wizard_site_id", "192.0.2.10", 29443),
    "omada_cloud": ("wizard_site_id", CLOUD, 443),
    "opnsense": ("wizard_site_id", "192.0.2.1", 443),
}


# ── the stand-in controllers ────────────────────────────────────────────────


class LocalOmada(FakeOmadaController):
    """The OC300 (6.3) as recorded, with two sites; the first has the recorded device."""

    async def handler(self, request: httpx.Request) -> httpx.Response:
        login = {"username": "wizard", "password": "made-up"}
        if request.url.path == f"{API}/login" and json.loads(request.content) != login:
            return _err(OMADA_ERROR_LOGIN_FAILED, "Login failed.")
        return await super().handler(request)

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == "/sites":
            rows = [{"id": "remote-a", "name": "Remote A"}, {"id": "remote-b", "name": "Remote B"}]
            return _ok(_page(rows, params))
        if path == "/sites/remote-b/devices":
            return _ok([])
        return super().route(path.replace("/remote-a/", f"/{SITE}/"), params)


class CloudOmada:
    """The cloud's Open API: a token for the account, then the same two sites."""

    async def handler(self, request: httpx.Request) -> httpx.Response:
        path, params = request.url.path, request.url.params
        if path == "/openapi/authorize/token":
            account = {
                "omadacId": CID,
                "client_id": "made-up-id",
                "client_secret": "made-up-secret",
            }
            if json.loads(request.content) != account:
                return httpx.Response(401)
            return _ok({"accessToken": "at-1", "refreshToken": "rt-1", "expiresIn": 7200})
        if request.headers.get("Authorization") != "AccessToken=at-1":
            return _err(OMADA_ERROR_CLOUD_TOKEN_INVALID, "The access token is invalid.")
        rows = {
            "/sites": [
                {"siteId": "remote-a", "name": "Remote A"},
                {"siteId": "remote-b", "name": "Remote B"},
            ],
            "/sites/remote-a/devices": [
                {"mac": "02-00-00-00-02-00", "type": "switch", "name": "sw-fake"}
            ],
            "/sites/remote-b/devices": [],
        }.get(path.removeprefix(f"/openapi/v1/{CID}"))
        if rows is None or not {"page", "pageSize"} <= set(params):
            return httpx.Response(404)
        return _ok({"totalRows": len(rows), "currentPage": 1, "data": rows})


class OPNsense:
    """The 26.7 answers as recorded, for the wizard's API key and secret only."""

    async def handler(self, request: httpx.Request) -> httpx.Response:
        login = "Basic " + base64.b64encode(b"wizard:made-up").decode()
        if request.headers.get("Authorization") != login:
            return httpx.Response(401)
        body = ANSWERS.get(request.url.path)
        return httpx.Response(404 if body is None else 200, json=body or {})


async def _serve(device: Any, certificate: Path) -> web.AppRunner:
    async def answer(request: web.Request) -> web.Response:
        reply = await device.handler(
            httpx.Request(
                request.method,
                str(request.url),
                headers=list(request.headers.items()),
                content=await request.read(),
            )
        )
        kept = ("content-type", "set-cookie", "location")
        headers = {name: reply.headers[name] for name in kept if name in reply.headers}
        return web.Response(status=reply.status_code, body=reply.content, headers=headers)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", answer)
    runner = web.AppRunner(app)
    await runner.setup()
    await web.TCPSite(runner, "127.0.0.1", 0, ssl_context=context).start()
    return runner


@pytest.fixture
async def dialled(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> AsyncIterator[set[tuple[str, int]]]:
    """The stand-ins, each at its address; the value says which ones FreeSDN connected to.

    The certificate of the Omada at port 29443 is trusted by nobody: that case is the page's
    switch for the certificate check, turned off."""

    def address(text: str) -> x509.GeneralName:
        return x509.IPAddress(ipaddress.ip_address(text))

    devices: list[tuple[tuple[str, int], Any, x509.GeneralName]] = [
        (("192.0.2.10", 8043), LocalOmada(), address("192.0.2.10")),
        (("192.0.2.10", 29443), LocalOmada(), address("192.0.2.10")),
        (("192.0.2.1", 443), OPNsense(), address("192.0.2.1")),
        ((CLOUD_ADDRESS, 443), CloudOmada(), x509.DNSName(CLOUD)),
    ]
    runners: dict[tuple[str, int], web.AppRunner] = {}
    trusted = tmp_path / "trusted.pem"
    with trusted.open("a", encoding="ascii") as bundle:
        for (host, port), device, name in devices:
            certificate = _pem(tmp_path, f"{host}-{port}", days=(-1, 30), san=name)
            if port != 29443:
                bundle.write(certificate.read_text(encoding="ascii"))
            runners[host, port] = await _serve(device, certificate)
    monkeypatch.setenv("SSL_CERT_FILE", str(trusted))

    look_up = socket.getaddrinfo
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, *args, **kwargs: look_up(
            CLOUD_ADDRESS if host == CLOUD else host, *args, **kwargs
        ),
    )
    seen: set[tuple[str, int]] = set()
    connect = httpcore.AnyIOBackend.connect_tcp

    async def connect_tcp(self: Any, host: str, port: int, *args: Any, **kwargs: Any) -> Any:
        seen.add((host, port))
        if (host, port) not in runners:
            raise httpcore.ConnectError(f"there is no stand-in at {host}:{port}")
        there = runners[host, port].addresses[0][1]
        return await connect(self, "127.0.0.1", there, *args, **kwargs)

    monkeypatch.setattr(httpcore.AnyIOBackend, "connect_tcp", connect_tcp)
    try:
        yield seen
    finally:
        for runner in runners.values():
            await runner.cleanup()


# ── the wizard ──────────────────────────────────────────────────────────────


@pytest.fixture
async def wizard(db_session, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Any]:
    """The browser after the administrator step of a fresh install, made with the setup code
    and signed in as the page does it: with cookies and the CSRF header."""
    use_session(db_session, monkeypatch)
    await db_session.execute(delete(User).where(User.role == UserRole.SUPER_ADMIN))
    await setup_code.clear_setup_code()
    try:
        async with client_from(fresh_address()) as client:
            made = await client.post(
                "/api/v1/setup/admin",
                json={
                    "email": "first@example.com",
                    "username": "firstadmin",
                    "password": PASSWORD,
                    "organization_name": "Wizard Test",
                    "organization_slug": f"wizard-{uuid4().hex}",
                },
                headers={setup_code.SETUP_CODE_HEADER: await setup_code.ensure_setup_code()},
            )
            assert made.status_code == 200, made.text
            signed_in = await client.post(
                "/api/v1/auth/login", json={"login": "first@example.com", "password": PASSWORD}
            )
            assert signed_in.status_code == 200, signed_in.text
            client.headers["X-CSRF-Token"] = client.cookies["freesdn_csrf"]
            yield SimpleNamespace(client=client, db=db_session, made=made.json())
    finally:
        await setup_code.clear_setup_code()


async def _sites(wizard: Any, first: UUID, second: UUID) -> None:
    """Give the wizard's site the id ``first`` and its organization another site."""
    await wizard.db.execute(
        update(Site)
        .where(Site.id == UUID(wizard.made["default_site_id"]))
        .values(id=first)
        .execution_options(synchronize_session=False)
    )
    wizard.db.expunge_all()
    organization = UUID(wizard.made["organization_id"])
    wizard.db.add(Site(id=second, organization_id=organization, name="Branch", slug="branch"))
    await wizard.db.flush()


async def _send(wizard: Any, request: dict[str, Any]) -> httpx.Response:
    return await wizard.client.post("/api/v1" + request["path"], json=request["body"])


async def _controllers(wizard: Any) -> list[Controller]:
    """The organization's controllers, as the database has them."""
    rows = await wizard.db.scalars(
        select(Controller)
        .join(Site, Site.id == Controller.site_id)
        .where(Site.organization_id == UUID(wizard.made["organization_id"]))
        .execution_options(populate_existing=True)
    )
    return list(rows)


async def _add(
    wizard: Any, steps: dict[str, Any], *, site: UUID, host: str, port: int
) -> dict[str, Any]:
    """Send the page's requests in its order and check what is stored; the replies."""
    replies: dict[str, httpx.Response] = {}
    for step in ("test", "probe", "add"):
        if step in steps:
            reply = replies[step] = await _send(wizard, steps[step])
            assert reply.status_code == 200, f"{step}: {reply.status_code} {reply.text}"
            assert reply.json().get("success", step == "probe") is True, f"{step}: {reply.text}"

    [row] = await _controllers(wizard)
    sent = steps["add"]["body"]
    assert str(row.id) == replies["add"].json()["controller_id"]
    assert (row.site_id, row.host, row.port, row.use_ssl) == (site, host, port, True)
    assert (row.name, row.controller_type) == (sent["name"], sent["adapter_id"])
    assert row.verify_ssl is sent["verify_ssl"]
    assert row.connection_mode == sent["connection_mode"]
    assert row.site_mappings == sent["site_mappings"]
    for name in ("username", "client_id", "omada_id", "cloud_region"):
        assert row.config.get(name, "") == sent[name], name

    replies["read"] = await wizard.client.get(f"/api/v1/controllers/{row.id}")
    assert replies["read"].status_code == 200, replies["read"].text
    for name in ("password", "client_secret"):
        stored = row.config.get(name, "")
        if not sent[name]:
            assert stored == ""
            continue
        assert is_encrypted(stored) and decrypt_credential(stored) == sent[name], name
        for step, reply in replies.items():
            assert sent[name] not in reply.text and stored not in reply.text, step
    return {step: reply.json() for step, reply in replies.items()}


# ── what the page sends today ───────────────────────────────────────────────


@pytest.fixture
def page() -> dict[str, Any]:
    """The requests the page's own test compares with."""
    if not REQUESTS.is_file():
        pytest.fail(
            f"{REQUESTS} is missing. The setup wizard's page test and this one share it; "
            "without it nothing checks that the server takes what the page sends."
        )
    return json.loads(REQUESTS.read_text(encoding="utf-8"))


def test_every_case_of_the_page_is_sent(page) -> None:
    """A case added for the page has to be added here."""
    assert set(page["cases"]) == set(STORED)


@pytest.mark.parametrize("case", STORED)
async def test_the_pages_requests_add_the_controller(page, wizard, dialled, case: str) -> None:
    """E652: the bodies go out as the page sends them, and the controller is there."""
    first, second = UUID(page["wizard_site_id"]), UUID(page["second_site_id"])
    await _sites(wizard, first, second)
    steps = page["cases"][case]
    site, host, port = STORED[case]

    replies = await _add(wizard, steps, site=UUID(page[site]), host=host, port=port)

    assert replies["test"]["devices_found"] == 1
    assert dialled == {(CLOUD_ADDRESS if host == CLOUD else host, port)}
    if "probe" in steps:
        remote = {row["id"] for row in replies["probe"]["remote_sites"]}
        assert remote == {"remote-a", "remote-b"} >= set(steps["add"]["body"]["site_mappings"])
        listed = {row["id"] for row in replies["probe"]["freesdn_sites"]}
        assert listed == {str(first), str(second)}


# ── what it sent until 27.01.0-beta.2 ───────────────────────────────────────

#: The page's form as it opened, sent whole with what the operator filled in.
OLD_FORM = {
    "adapter_id": "",
    "name": "Main office",
    "host": "",
    "username": "",
    "password": "",
    "verify_ssl": True,
    "site_id": "",
    "connection_mode": "local",
    "client_id": "",
    "client_secret": "",
    "omada_id": "",
    "cloud_region": "",
    "site_mappings": {},
}
LOGIN = {"username": "wizard", "password": "made-up"}
OLD_OMADA = {**OLD_FORM, **LOGIN, "adapter_id": "omada", "host": "192.0.2.10"}
OLD_OPNSENSE = {**OLD_FORM, **LOGIN, "adapter_id": "opnsense", "host": "192.0.2.1"}
OLD_CLOUD = {
    **OLD_FORM,
    "adapter_id": "omada",
    "host": "cloud",
    "connection_mode": "cloud",
    "client_id": "made-up-id",
    "client_secret": "made-up-secret",
    "omada_id": CID,
    "cloud_region": "euw1",
}


@pytest.mark.parametrize(
    ("body", "host", "port"),
    [
        pytest.param(OLD_OMADA, "192.0.2.10", 8043, id="omada"),
        pytest.param(OLD_CLOUD, CLOUD, 443, id="cloud"),
        pytest.param(OLD_OPNSENSE, "192.0.2.1", 443, id="opnsense"),
    ],
)
async def test_a_page_opened_before_the_upgrade_adds_one_too(
    wizard, dialled, body: dict[str, Any], host: str, port: int
) -> None:
    """E652: it tests with an empty site and fills in the wizard's site when it adds."""
    site = uuid4()
    await _sites(wizard, site, uuid4())
    steps = {
        "test": {"path": "/setup/controllers/test", "body": body},
        "add": {"path": "/setup/controllers", "body": {**body, "site_id": str(site)}},
    }
    replies = await _add(wizard, steps, site=site, host=host, port=port)
    assert replies["test"]["devices_found"] == 1
    assert dialled == {(CLOUD_ADDRESS if host == CLOUD else host, port)}


async def test_adding_with_an_empty_site_names_what_is_missing(wizard, dialled) -> None:
    """E652: a controller needs a site, and the operator is told so in words. Anything else
    that is no site id is still an error of the request."""
    request = {"path": "/setup/controllers", "body": OLD_OMADA}
    for blank in ("", "  "):
        answer = await _send(wizard, {**request, "body": {**OLD_OMADA, "site_id": blank}})
        assert answer.status_code == 400, answer.text
        assert "site_id is required when adding a controller" in answer.text
    answer = await _send(wizard, {**request, "body": {**OLD_OMADA, "site_id": "main"}})
    assert answer.status_code == 422, answer.text
    assert await _controllers(wizard) == [] and dialled == set()
