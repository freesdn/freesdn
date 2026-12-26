# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A controller's host typed as an address, ``https://10.0.0.5:8443`` (E553).

TrueNAS, MikroTik, OPNsense, pfSense, OpenWrt, Proxmox and UniFi put a scheme in front of
the host themselves, so the saved controller was reached at ``https://https://...``: never.
Omada and Hikvision take an address as it is, and that keeps working.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest

from app.adapters.base import validate_host
from app.adapters.registry import adapter_registry
from app.core.crypto import encrypt_credential
from app.models.core import Controller, Site
from app.services.adapter_factory import build_adapter_for_controller
from tests.account_helpers import account, organization, signed_in, use_session

BASE = "/api/v1/controllers/"


@pytest.fixture
async def page(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    site = Site(id=uuid4(), organization_id=org.id, name="Lab", slug=uuid4().hex)
    db_session.add(site)
    admin = await account(db_session, org, "org_admin")
    return SimpleNamespace(db=db_session, site=site, admin=admin)


def _form(page: Any, controller_type: str, host: str, port: int, **fields: Any) -> dict[str, Any]:
    return {
        "site_id": str(page.site.id),
        "name": "Lab",
        "controller_type": controller_type,
        "host": host,
        "port": port,
        "username": "admin",
        "password": "owned-password",
        "verify_ssl": False,
        **fields,
    }


async def _stored(page: Any, controller_type: str, host: str, port: int) -> Controller:
    """A row as it was saved before the host was taken apart."""
    row = Controller(
        id=uuid4(),
        site_id=page.site.id,
        name="Before",
        controller_type=controller_type,
        host=host,
        port=port,
        use_ssl=True,
        verify_ssl=False,
        config={"username": "admin", "password": encrypt_credential("owned-password")},
    )
    page.db.add(row)
    await page.db.flush()
    return row


@pytest.mark.parametrize("controller_type", ["truenas", "opnsense", "pfsense", "mikrotik"])
async def test_a_new_controller_keeps_the_host_and_the_port(page, controller_type: str) -> None:
    async with signed_in(page.admin) as client:
        made = await client.post(
            BASE, json=_form(page, controller_type, "https://10.77.0.5:8443/", 8443)
        )
    assert made.status_code == 201, made.text
    assert (made.json()["host"], made.json()["port"]) == ("10.77.0.5", 8443)


@pytest.mark.parametrize(
    ("host", "fields", "reason"),
    [
        ("https://10.77.0.5:8443", {}, "the host names port 8443 but the port field says 443"),
        ("http://10.77.0.5", {"use_ssl": True}, "the host starts with http:// but SSL is on"),
        ("https://10.77.0.5/ui", {}, "without a path"),
        ("https://admin:pw@10.77.0.5", {}, "enter the host without a login"),
        # Without a scheme it was stored, and shown with the controller.
        ("admin:pw@10.77.0.5", {}, "enter the host without a login"),
        ("  ", {}, "the address names no host"),
        ("ftp://10.77.0.5", {}, "only http:// or https://"),
    ],
)
async def test_an_address_that_says_something_else_is_refused_with_the_reason(
    page, host: str, fields: dict[str, Any], reason: str
) -> None:
    async with signed_in(page.admin) as client:
        made = await client.post(BASE, json=_form(page, "opnsense", host, 443, **fields))
    assert made.status_code == 400, made.text
    assert reason in made.text and "pw@" not in made.text


@pytest.mark.parametrize(
    ("host", "port", "fields", "stored", "reached"),
    [
        ("https://10.77.0.5", 8043, {}, ("10.77.0.5", 8043), "https://10.77.0.5:8043"),
        ("https://10.77.0.5:8043", 8043, {}, ("10.77.0.5", 8043), "https://10.77.0.5:8043"),
        (
            "https://10.77.0.5:8043",
            443,
            {},
            ("10.77.0.5", 8043),
            "https://10.77.0.5:8043",
        ),
        # The form's untouched port beside http:// is no port of that address.
        ("http://10.77.0.5", 443, {}, ("10.77.0.5", 80), "http://10.77.0.5:80"),
        # Kept whole for its path, with the port in it.
        (
            "https://10.77.0.5/sdn",
            8043,
            {},
            ("https://10.77.0.5:8043/sdn", 8043),
            "https://10.77.0.5:8043/sdn",
        ),
    ],
)
async def test_omada_still_takes_a_full_address(
    page, host: str, port: int, fields: dict[str, Any], stored: tuple[str, int], reached: str
) -> None:
    """With the form's port beside it, which counts when the address names none."""
    async with signed_in(page.admin) as client:
        made = await client.post(BASE, json=_form(page, "omada", host, port, **fields))
    assert made.status_code == 201, made.text
    assert (made.json()["host"], made.json()["port"]) == stored
    row = await page.db.get(Controller, UUID(made.json()["id"]))
    assert _base_url(build_adapter_for_controller(row)) == reached


@pytest.mark.parametrize("controller_type", ["omada", "hikvision", "opnsense"])
async def test_a_login_in_the_host_is_not_stored_nor_spaces_around_it(
    page, controller_type: str
) -> None:
    """In a new host, a changed one and a test (review of 7f1e26290)."""
    login = "admin:pw@10.77.0.6"
    async with signed_in(page.admin) as client:
        made = await client.post(BASE, json=_form(page, controller_type, " 10.77.0.5 ", 443))
        assert made.status_code == 201, made.text
        row = f"{BASE}{made.json()['id']}"
        spaced = await client.patch(row, json={"host": " 10.77.0.5 "})
        answers = [
            await client.post(BASE, json=_form(page, controller_type, login, 443)),
            await client.patch(row, json={"host": login, "password": "again"}),
            await client.post(
                BASE + "test-connection",
                json={"controller_type": controller_type, "host": login, "password": "x"},
            ),
        ]
    assert made.json()["host"] == spaced.json()["host"] == "10.77.0.5"
    for answer in answers:
        assert answer.status_code == 400, answer.text
        assert "enter the host without a login" in answer.text and "pw@" not in answer.text


async def test_http_beside_ssl_on_is_refused_for_omada_too(page) -> None:
    """It was stored as HTTP, and the login went out in clear while the request said SSL
    (review of 7f1e26290). A stored one stays as it is until a save names the switch."""
    typed = {"host": "http://10.77.0.6:8088", "use_ssl": True}
    row = await _stored(page, "omada", "http://10.77.0.5", 8043)
    form = {"name": "After", "host": "http://10.77.0.5", "port": 8043}
    async with signed_in(page.admin) as client:
        answers = [
            await client.post(BASE, json=_form(page, "omada", port=8088, **typed)),
            await client.post(
                BASE + "test-connection",
                json={"controller_type": "omada", "password": "x", **typed},
            ),
            await client.patch(f"{BASE}{row.id}", json={**typed, "password": "again"}),
            await client.patch(f"{BASE}{row.id}", json={**form, "use_ssl": True}),
        ]
        renamed = await client.patch(f"{BASE}{row.id}", json=form)
    for answer in answers:
        assert answer.status_code == 400, answer.text
        assert "the host starts with http:// but SSL is on" in answer.text
    assert renamed.status_code == 200, renamed.text
    after = renamed.json()
    assert (after["name"], after["host"]) == ("After", "http://10.77.0.5")
    assert (after["port"], after["use_ssl"]) == (8043, True)


@pytest.mark.parametrize("route", ["test-connection", "probe-remote-sites"])
async def test_a_test_before_the_save_reaches_what_is_saved(
    page, monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    built: list[dict[str, Any]] = []

    def create(**kwargs: Any) -> Any:
        built.append(kwargs)
        raise RuntimeError("no device in a test")

    monkeypatch.setattr(adapter_registry, "create_adapter", create)
    body = {
        "controller_type": "opnsense",
        "host": "https://10.77.0.5:8443",
        "username": "key",
        "password": "secret",
    }
    async with signed_in(page.admin) as client:
        await client.post(BASE + route, json=body)
        refused = await client.post(BASE + route, json={**body, "port": 443})
    assert [(b["host"], b["port"]) for b in built] == [("10.77.0.5", 8443)]
    assert refused.status_code == 400 and "port field says 443" in refused.text


async def test_a_rename_of_a_controller_saved_before_repairs_its_host(page) -> None:
    """The edit form sends the stored host back. It is the same box, so its password is
    not asked for again."""
    row = await _stored(page, "opnsense", "https://10.77.0.5", 443)
    async with signed_in(page.admin) as client:
        saved = await client.patch(
            f"{BASE}{row.id}",
            json={"name": "After", "host": "https://10.77.0.5", "port": 443, "use_ssl": True},
        )
    assert saved.status_code == 200, saved.text
    assert (saved.json()["name"], saved.json()["host"]) == ("After", "10.77.0.5")
    assert row.password == "owned-password"


async def test_a_port_in_the_new_host_is_a_move(page) -> None:
    """The stored password goes to the address it was given for, and no other."""
    row = await _stored(page, "opnsense", "10.77.0.5", 443)
    async with signed_in(page.admin) as client:
        moved = await client.patch(f"{BASE}{row.id}", json={"host": "https://10.77.0.5:8443"})
        again = await client.patch(
            f"{BASE}{row.id}", json={"host": "https://10.77.0.5:8443", "password": "again"}
        )
    assert moved.status_code == 409 and "password" in moved.text
    assert (again.json()["host"], again.json()["port"]) == ("10.77.0.5", 8443), again.text


async def test_an_omada_address_put_right_is_a_move_when_the_port_changes(page) -> None:
    """``https://10.77.0.5`` stored with port 8043 beside it is polled on 443."""
    row = await _stored(page, "omada", "https://10.77.0.5", 8043)
    async with signed_in(page.admin) as client:
        moved = await client.patch(f"{BASE}{row.id}", json={"host": "10.77.0.5"})
        same = await client.patch(f"{BASE}{row.id}", json={"host": "10.77.0.5", "port": 443})
    assert moved.status_code == 409, moved.text
    assert same.status_code == 200, same.text


async def test_an_edit_of_other_fields_leaves_an_omada_address_alone(page) -> None:
    """The form sends host and port back with a new name, and the poll goes on reaching
    the stored address, on 443 (review of 381594cea)."""
    row = await _stored(page, "omada", "https://10.77.0.5", 8043)
    form = {"name": "After", "host": "https://10.77.0.5", "port": 8043, "use_ssl": True}
    async with signed_in(page.admin) as client:
        saved = await client.patch(f"{BASE}{row.id}", json=form)
    assert saved.status_code == 200, saved.text
    assert (saved.json()["name"], saved.json()["host"]) == ("After", "https://10.77.0.5")
    assert _base_url(build_adapter_for_controller(row)) == "https://10.77.0.5"


@pytest.mark.parametrize(
    ("before", "edit", "stored"),
    [
        ("https://10.77.0.5", {"port": 8143}, ("10.77.0.5", 8143)),
        ("https://10.77.0.5", {"host": "https://10.77.0.6"}, ("10.77.0.6", 8043)),
        ("https://10.77.0.5", {"host": "https://10.77.0.6:8143"}, ("10.77.0.6", 8143)),
        # The number that was edited, not the one the address had.
        ("https://10.77.0.5:8043/sdn", {"port": 8143}, ("https://10.77.0.5:8143/sdn", 8143)),
    ],
)
async def test_an_edit_of_an_omada_address_or_port_counts_and_is_a_move(
    page, before: str, edit: dict[str, Any], stored: tuple[str, int]
) -> None:
    """The port field counts when a person saves it, and the password is asked for again
    (review of 381594cea)."""
    row = await _stored(page, "omada", before, 8043)
    async with signed_in(page.admin) as client:
        moved = await client.patch(f"{BASE}{row.id}", json=edit)
        again = await client.patch(f"{BASE}{row.id}", json={**edit, "password": "again"})
    assert moved.status_code == 409 and "password" in moved.text
    assert again.status_code == 200, again.text
    assert (again.json()["host"], again.json()["port"]) == stored


async def _live_url(page: Any, monkeypatch: pytest.MonkeyPatch, row: Controller) -> str:
    """Where the live pages and the staged changes send a controller's requests."""
    from app.adapters.pool import adapter_pool
    from app.services.adapter_base import GatewayServiceBase

    asked: list[dict[str, Any]] = []

    async def shared(**kwargs: Any) -> Any:
        asked.append(kwargs)
        return SimpleNamespace(_connected=True, client=None, _client=None, _api=None)

    monkeypatch.setattr(adapter_pool, "get_or_create_shared", shared)
    service = GatewayServiceBase(page.db)
    await service._get_client(row)
    await service._get_adapter(row)
    names = ("adapter_id", "host", "username", "password", "port", "use_ssl", "verify_ssl")
    read, written = (
        _base_url(adapter_registry.create_adapter(**{name: kwargs[name] for name in names}))
        for kwargs in asked
    )
    assert read == written
    return read


@pytest.mark.parametrize(
    ("host", "port", "verify_ssl", "reached"),
    [
        ("https://10.77.0.5", 8043, False, "https://10.77.0.5:8043"),
        # SSL is on: never in clear on port 80.
        ("http://10.77.0.5", 443, False, "https://10.77.0.5:443"),
        ("http://10.77.0.5:8088", 443, False, "https://10.77.0.5:443"),
        # Verified SSL keeps the name for the certificate, and so the whole address.
        ("https://10.77.0.5", 8043, True, "https://10.77.0.5"),
    ],
)
async def test_the_live_pages_of_an_omada_controller_saved_before_stay_reachable(
    page,
    monkeypatch: pytest.MonkeyPatch,
    host: str,
    port: int,
    verify_ssl: bool,
    reached: str,
) -> None:
    """They always used the port field and the SSL switch beside an address without a port,
    also where the poll uses the address (review of a6b115aa0). The addresses are those of
    6e6e7212d."""
    row = await _stored(page, "omada", host, port)
    row.verify_ssl = verify_ssl
    assert await _live_url(page, monkeypatch, row) == reached


@pytest.mark.parametrize(
    ("host", "port", "edit", "reached"),
    [
        ("https://10.77.0.5", 8043, {"port": 8143}, "https://10.77.0.5:8143"),
        ("https://10.77.0.5", 8043, {"host": "https://10.77.0.6"}, "https://10.77.0.6:8043"),
        ("https://10.77.0.5", 8043, {"use_ssl": False}, "http://10.77.0.5:8043"),
        # The live pages used SSL, so the poll does from here on as well.
        ("http://10.77.0.5", 443, {"port": 8043}, "https://10.77.0.5:8043"),
        ("http://10.77.0.5", 443, {"use_ssl": False}, "http://10.77.0.5:80"),
    ],
)
async def test_a_changed_save_makes_one_address_of_an_omada_controllers_two(
    page,
    monkeypatch: pytest.MonkeyPatch,
    host: str,
    port: int,
    edit: dict[str, Any],
    reached: str,
) -> None:
    """The first save with another host, port or SSL switch (review of a6b115aa0)."""
    row = await _stored(page, "omada", host, port)
    form = {"password": "again"}
    if host.startswith("https"):  # http:// and SSL on are refused together
        form |= {"host": host, "port": port, "use_ssl": True}
    async with signed_in(page.admin) as client:
        saved = await client.patch(f"{BASE}{row.id}", json={**form, **edit})
    assert saved.status_code == 200, saved.text
    assert _base_url(build_adapter_for_controller(row)) == reached
    assert await _live_url(page, monkeypatch, row) == reached


@pytest.mark.parametrize("host", ["http://10.77.0.5:8088", "http://10.77.0.5"])
async def test_a_corrected_port_keeps_the_scheme_both_ways_used(
    page, monkeypatch: pytest.MonkeyPatch, host: str
) -> None:
    """With verified SSL the live pages use the whole address like the poll, so both were
    sent as HTTP; correcting the port beside it switched them to HTTPS (review of
    dcb91e0ef)."""
    row = await _stored(page, "omada", host, 443)
    row.verify_ssl = True
    assert await _live_url(page, monkeypatch, row) == host
    form = {"host": host, "port": 8088, "verify_ssl": True, "password": "again"}
    async with signed_in(page.admin) as client:
        saved = await client.patch(f"{BASE}{row.id}", json=form)
    assert saved.status_code == 200, saved.text
    assert saved.json()["use_ssl"] is False
    assert _base_url(build_adapter_for_controller(row)) == "http://10.77.0.5:8088"
    assert await _live_url(page, monkeypatch, row) == "http://10.77.0.5:8088"


async def test_switching_ssl_on_ends_an_omada_poll_in_clear(
    page, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The switch alone, as an API client sends it: it was ignored beside ``http://``."""
    row = await _stored(page, "omada", "http://10.77.0.5", 8043)
    row.use_ssl = False
    async with signed_in(page.admin) as client:
        saved = await client.patch(f"{BASE}{row.id}", json={"use_ssl": True, "password": "again"})
    assert saved.status_code == 200, saved.text
    assert _base_url(build_adapter_for_controller(row)) == "https://10.77.0.5:8043"
    assert await _live_url(page, monkeypatch, row) == "https://10.77.0.5:8043"


def _base_url(adapter: Any) -> str:
    from app.adapters.proxmox.client import ProxmoxClient
    from app.adapters.truenas.client import TrueNASClient

    name = type(adapter).__name__
    if name == "TrueNASAdapter":
        return TrueNASClient(**adapter._conn_params).base_url
    if name == "ProxmoxAdapter":
        return ProxmoxClient(adapter._config).base_url.removesuffix("/api2/json")
    if name == "OmadaAdapter":
        return adapter._client.base_url
    return adapter._api.base_url if hasattr(adapter, "_api") else adapter.base_url


@pytest.mark.parametrize(
    ("controller_type", "host", "port", "reached"),
    [
        ("truenas", "https://10.77.0.5", 443, "https://10.77.0.5:443"),
        ("mikrotik", "https://10.77.0.5", 443, "https://10.77.0.5:443"),
        ("opnsense", "https://10.77.0.5/", 443, "https://10.77.0.5:443"),
        ("pfsense", "https://10.77.0.5:8443", 443, "https://10.77.0.5:8443"),
        ("openwrt", "https://10.77.0.5", 443, "https://10.77.0.5:443"),
        ("proxmox", "https://[fd00::5]:8006", 8006, "https://[fd00::5]:8006"),
        ("unifi", "https://10.77.0.5", 8443, "https://10.77.0.5:8443"),
        ("omada", "https://10.77.0.5", 8043, "https://10.77.0.5"),
        ("omada", "https://10.77.0.5:8143", 8043, "https://10.77.0.5:8143"),
        ("omada", "https://[fd00::5]/sdn", 8043, "https://[fd00::5]/sdn"),
        ("omada", "10.77.0.5", 8043, "https://10.77.0.5:8043"),
        ("hikvision", "https://10.77.0.5", 80, "https://10.77.0.5"),
    ],
)
async def test_a_controller_saved_before_is_reached(
    page, controller_type: str, host: str, port: int, reached: str
) -> None:
    row = await _stored(page, controller_type, host, port)
    for adapter in (
        build_adapter_for_controller(row),
        adapter_registry.create_adapter(
            controller_type, row.host, "admin", "owned-password", port=port, use_ssl=True
        ),
    ):
        assert str(_base_url(adapter)).rstrip("/") == reached


async def test_a_pooled_connection_uses_the_port_in_the_host(
    page, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pool gets the resolved address, which has lost the port."""
    from app.adapters.pool import adapter_pool
    from app.services.adapter_base import GatewayServiceBase

    asked: dict[str, Any] = {}

    async def shared(**kwargs: Any) -> Any:
        asked.update(kwargs)
        return SimpleNamespace(_connected=True, client=None, _client=None, _api=None)

    monkeypatch.setattr(adapter_pool, "get_or_create_shared", shared)
    row = await _stored(page, "pfsense", "https://10.77.0.5:8443", 443)
    await GatewayServiceBase(page.db)._get_client(row)
    assert (asked["host"], asked["port"]) == ("10.77.0.5", 8443)


@pytest.mark.parametrize("controller_type", ["proxmox", "truenas", "unifi"])
async def test_the_pages_reach_a_controller_saved_before(
    page, monkeypatch: pytest.MonkeyPatch, controller_type: str
) -> None:
    """The virtual machine, storage and UniFi pages build their adapter themselves."""
    from app.adapters.proxmox.adapter import ProxmoxAdapter
    from app.adapters.truenas.adapter import TrueNASAdapter
    from app.api.v1.endpoints import unifi_deps
    from app.services.adapter_proxmox_vm import build_proxmox_adapter
    from app.services.adapter_truenas_storage import build_truenas_adapter

    async def connected(_self: Any) -> bool:
        return True

    monkeypatch.setattr(ProxmoxAdapter, "connect", connected)
    monkeypatch.setattr(TrueNASAdapter, "connect", connected)
    row = await _stored(page, controller_type, "https://10.77.0.5:9443", 443)
    if controller_type == "proxmox":
        adapter: Any = await build_proxmox_adapter(row)
    elif controller_type == "truenas":
        adapter = await build_truenas_adapter(row)
    else:
        adapter = unifi_deps._build_adapter(row)
    assert str(_base_url(adapter)).rstrip("/") == "https://10.77.0.5:9443"


async def test_the_question_about_a_public_address_says_what_it_is(page) -> None:
    """E724: the page knew this 409 from others by its words alone. The words stay."""
    row = await _stored(page, "opnsense", "10.77.0.5", 443)
    async with signed_in(page.admin) as client:
        new = await client.post(BASE, json=_form(page, "opnsense", "8.8.8.8", 443))
        login = {"username": "admin", "password": "owned-password"}
        moved = await client.patch(f"{BASE}{row.id}", json={"host": "8.8.8.8", **login})
    for asked in (new, moved):
        assert asked.status_code == 409, asked.text
        error = asked.json()["error"]
        assert "confirm_public_host=true" in error["message"]
        assert error.get("type") == "confirmation_required", asked.text


@pytest.fixture
def probed(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The hosts a probe or a test signed in at."""
    hosts: list[str] = []

    class Adapter:
        async def __aenter__(self) -> Adapter:
            return self

        async def __aexit__(self, *_exc: object) -> bool:
            return False

        async def get_sites(self) -> list[dict[str, str]]:
            return [{"id": "s-1", "name": "Default"}]

        async def test_connection(self) -> SimpleNamespace:
            return SimpleNamespace(success=True, data={}, error=None)

    def create(**kwargs: Any) -> Adapter:
        hosts.append(kwargs["host"])
        return Adapter()

    monkeypatch.setattr(adapter_registry, "create_adapter", create)
    return hosts


def _probe(host: str, **fields: Any) -> dict[str, Any]:
    login = {"username": "admin", "password": "typed-password"}
    return {"controller_type": "omada", "host": host, "port": 8043, **login, **fields}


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

    monkeypatch.setattr("app.core.security_utils._resolve_hostname", look)
    return made


def _is_the_question(answer: Any) -> None:
    assert answer.status_code == 409, answer.text
    error = answer.json()["error"]
    assert error["type"] == "confirmation_required", answer.text
    assert "confirm_public_host=true" in error["message"]
    # E1001: the parameter that answers this question, not only in the text.
    assert error["confirm_with"] == "confirm_public_host", answer.text


YES = {"confirm_public_host": "true"}


@pytest.mark.parametrize("verify_ssl", [True, False])
@pytest.mark.parametrize("host", ["8.8.8.8", "https://8.8.8.8:8043/sdn", "[2606:4700:4700::1111]"])
async def test_the_site_probe_asks_before_the_login_goes_to_a_public_address(
    page, probed: list[str], host: str, verify_ssl: bool
) -> None:
    """E778: the wizard and the add form read an Omada controller's sites before anything
    else, so the typed login was at a public address before either asked about it."""
    body = _probe(host, verify_ssl=verify_ssl)
    async with signed_in(page.admin) as client:
        asked = await client.post(BASE + "probe-remote-sites", json=body)
        assert probed == []
        _is_the_question(asked)
        confirmed = await client.post(BASE + "probe-remote-sites", json=body, params=YES)
    assert confirmed.status_code == 200, confirmed.text
    assert [sites["name"] for sites in confirmed.json()["remote_sites"]] == ["Default"]
    assert [sent.strip("[]") for sent in probed] == [host.strip("[]")]


async def test_the_site_probe_signs_in_at_the_address_it_asked_about(
    page, probed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E778: the name is handed to no second lookup, which could answer otherwise. The path
    of an address stays. E830: that one lookup is made in a thread."""
    body = _probe("https://omada.example.com/sdn", verify_ssl=False)
    async with signed_in(page.admin) as client:
        _names(monkeypatch, ["8.8.8.8"], ["10.77.0.5"])
        _is_the_question(await client.post(BASE + "probe-remote-sites", json=body))
        assert probed == []
        made = _names(monkeypatch, ["10.77.0.5"], ["8.8.8.8"])
        answer = await client.post(BASE + "probe-remote-sites", json=body)
    assert answer.status_code == 200, answer.text
    assert probed == ["https://10.77.0.5:8043/sdn"]
    assert made == ["thread"]


async def test_a_verified_name_is_asked_about_when_any_address_of_it_is_public(
    page, probed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E778: verified TLS needs the name, so the login may go to either address."""
    _names(monkeypatch, ["10.77.0.5", "8.8.8.8"])
    body = _probe("omada.example.com", verify_ssl=True)
    async with signed_in(page.admin) as client:
        _is_the_question(await client.post(BASE + "probe-remote-sites", json=body))
        assert probed == []
        confirmed = await client.post(BASE + "probe-remote-sites", json=body, params=YES)
    assert confirmed.status_code == 200, confirmed.text
    assert probed == ["omada.example.com"]


@pytest.mark.parametrize("verify_ssl", [True, False])
async def test_a_name_without_an_address_is_sent_no_login(
    page, probed: list[str], monkeypatch: pytest.MonkeyPatch, verify_ssl: bool
) -> None:
    """E778: there is nothing to ask about yet, and a later lookup may name any address."""
    _names(monkeypatch, [])
    body = _probe("omada.example.com", verify_ssl=verify_ssl)
    async with signed_in(page.admin) as client:
        answer = await client.post(BASE + "probe-remote-sites", json=body)
    assert answer.status_code == 502 and probed == []
    assert "Cannot reach the controller" in answer.json()["error"]["message"]


async def test_the_site_probe_of_a_cloud_account_asks_nothing(page, probed: list[str]) -> None:
    """E778: the cloud is reached at its own address, and is public by its nature."""
    cloud = {"client_id": "cid", "client_secret": "cs", "omada_id": "oid", "cloud_region": "euw1"}
    body = _probe("cloud", connection_mode="cloud", **cloud)
    async with signed_in(page.admin) as client:
        answer = await client.post(BASE + "probe-remote-sites", json=body)
    assert answer.status_code == 200, answer.text
    assert probed == ["euw1-omada-northbound.tplinkcloud.com"]


async def test_a_public_ipv6_address_in_brackets_is_asked_about_on_a_save(page) -> None:
    """E778: the brackets made it a name that no DNS knows, so no save asked about it."""
    host = "[2606:4700:4700::1111]"
    row = await _stored(page, "opnsense", "10.77.0.5", 443)
    async with signed_in(page.admin) as client:
        login = {"username": "admin", "password": "owned-password"}
        _is_the_question(await client.patch(f"{BASE}{row.id}", json={"host": host, **login}))
        _is_the_question(await client.post(BASE, json=_form(page, "opnsense", host, 443)))


@pytest.mark.parametrize("answer", [["10.77.0.5", "8.8.8.8"], ["8.8.8.8", "10.77.0.5"]])
async def test_a_saved_name_is_asked_about_when_any_address_of_it_is_public(
    page, monkeypatch: pytest.MonkeyPatch, answer: list[str]
) -> None:
    """E781: every sync looks the stored name up again, so the login may go to either one,
    and only the address that happened to come first was judged."""
    _names(monkeypatch, answer)
    monkeypatch.setattr("app.services.same_box._lookup", AsyncMock(return_value=answer))
    row = await _stored(page, "opnsense", "10.77.0.9", 443)
    host = "firewall.example.com"
    async with signed_in(page.admin) as client:
        login = {"username": "admin", "password": "owned-password"}
        _is_the_question(await client.patch(f"{BASE}{row.id}", json={"host": host, **login}))
        _is_the_question(await client.post(BASE, json=_form(page, "opnsense", host, 443)))


@pytest.mark.parametrize("verify_ssl", [True, False])
@pytest.mark.parametrize("controller_type", ["omada", "proxmox", "truenas"])
async def test_the_connection_test_asks_before_the_login_goes_to_a_public_address(
    page, probed: list[str], controller_type: str, verify_ssl: bool
) -> None:
    """E789: "Test connection" comes before "Save" in the dialogs for a controller, a
    hypervisor and a TrueNAS, so the login was gone before the save asked."""
    body = _probe("8.8.8.8", controller_type=controller_type, verify_ssl=verify_ssl)
    async with signed_in(page.admin) as client:
        asked = await client.post(BASE + "test-connection", json=body)
        assert probed == []
        _is_the_question(asked)
        confirmed = await client.post(BASE + "test-connection", json=body, params=YES)
    assert confirmed.status_code == 200 and confirmed.json()["success"], confirmed.text
    assert probed == ["8.8.8.8"]


async def test_the_connection_test_signs_in_at_the_address_it_asked_about(
    page, probed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E789: with verified TLS the name is used, so each address of it counts."""
    async with signed_in(page.admin) as client:
        _names(monkeypatch, ["10.77.0.5", "8.8.8.8"])
        body = _probe("nas.example.com", controller_type="truenas", verify_ssl=True)
        _is_the_question(await client.post(BASE + "test-connection", json=body))
        assert probed == []
        made = _names(monkeypatch, ["10.77.0.5"], ["8.8.8.8"])
        body = _probe("nas.example.com", controller_type="truenas", verify_ssl=False)
        answer = await client.post(BASE + "test-connection", json=body)
    assert answer.status_code == 200, answer.text
    assert probed == ["10.77.0.5"] and made == ["thread"]


@pytest.mark.parametrize("route", ["probe-remote-sites", "test-connection"])
async def test_the_adapter_of_a_test_looks_its_name_up_in_a_thread_too(
    page, probed: list[str], monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    """E830: verified TLS keeps the name, and the adapter made for it asked the name server
    again, in the event loop."""
    made = _names(monkeypatch, ["10.77.0.5"])
    double = adapter_registry.create_adapter

    def create(**kwargs: Any) -> Any:
        validate_host(kwargs["host"])  # as every adapter does
        return double(**kwargs)

    monkeypatch.setattr(adapter_registry, "create_adapter", create)
    async with signed_in(page.admin) as client:
        answer = await client.post(BASE + route, json=_probe("omada.example.com", verify_ssl=True))
    assert answer.status_code == 200 and probed == ["omada.example.com"], answer.text
    assert made == ["thread"] * 2


async def test_a_save_looks_the_name_up_once_and_holds_up_nobody(
    page, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E830: every check of a save looked the name up again, in the event loop."""
    again = AsyncMock(return_value=["10.77.0.5"])
    monkeypatch.setattr("app.services.same_box._lookup", again)
    made = _names(monkeypatch, ["10.77.0.5"])
    async with signed_in(page.admin) as client:
        added = await client.post(BASE, json=_form(page, "opnsense", "fw.example.com", 443))
        assert added.status_code == 201 and made == ["thread"], added.text
        login = {"username": "admin", "password": "owned-password"}
        url = f"{BASE}{added.json()['id']}"
        moved = await client.patch(url, json={"host": "fw2.example.com", **login})
        assert moved.status_code == 200 and made == ["thread"] * 2, moved.text
        renamed = await client.patch(url, json={"name": "Edge"})
    assert renamed.status_code == 200 and made == ["thread"] * 2, renamed.text
    again.assert_not_awaited()


@pytest.mark.parametrize("route", ["probe-remote-sites", "test-connection"])
async def test_a_name_of_the_overlay_is_tried_without_a_question(
    page, probed: list[str], monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    """E829: with VPN_MODE=userspace the overlay's proxy looks a MagicDNS name up, inside the
    overlay. It has no address here, and was refused for that before anything was tried."""
    _names(monkeypatch, [])
    name = "nas.tailnet-example.ts.net"
    async with signed_in(page.admin) as client:
        await client.post(BASE + route, json=_probe(name))
        assert probed == [], "nothing looks it up without the proxy"
        monkeypatch.setattr("app.core.http_client.overlay_socks_proxy", lambda: "socks5://p:1055")
        answer = await client.post(BASE + route, json=_probe(name, verify_ssl=False))
    assert answer.status_code == 200 and probed == [name], answer.text


async def test_a_controller_is_saved_by_a_name_of_the_overlay(
    page, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1129: it could be tried and not saved. Any other name without an address stays
    refused."""
    _names(monkeypatch, [])
    monkeypatch.setattr("app.core.http_client.overlay_socks_proxy", lambda: "socks5://p:1055")
    name = "pve.tailnet-example.ts.net"
    async with signed_in(page.admin) as client:
        saved = await client.post(BASE, json=_form(page, "proxmox", name, 8006))
        other = await client.post(BASE, json=_form(page, "proxmox", "pve.box.test", 8006))
    assert saved.status_code == 201 and saved.json()["host"] == name, saved.text
    assert other.status_code in (400, 422), other.text


async def test_the_live_pages_reach_a_name_of_the_overlay(monkeypatch: pytest.MonkeyPatch) -> None:
    """E829: they refused it as a forbidden destination, and the UniFi client as one that
    points somewhere else. A name with a forbidden address stays refused, by the UniFi
    client at its connect (E908)."""
    from fastapi import HTTPException

    from app.adapters.unifi.client import UniFiClient
    from app.services.adapter_base import GatewayServiceBase

    name = "gw.tailnet-example.ts.net"

    async def pinned() -> str:
        row = SimpleNamespace(host=name, connection_mode="local", use_ssl=True, verify_ssl=False)
        return await GatewayServiceBase._pin_controller_host(row)

    def unifi() -> str:
        return UniFiClient(host=name, username="admin", password="pw", verify_ssl=False).base_url

    _names(monkeypatch, [])
    with pytest.raises(HTTPException):
        await pinned()
    monkeypatch.setattr("app.core.http_client.overlay_socks_proxy", lambda: "socks5://p:1055")
    assert await pinned() == name
    assert unifi().startswith(f"https://{name}:")
    _names(monkeypatch, ["127.0.0.1"])
    with pytest.raises(HTTPException):
        await pinned()


@pytest.mark.parametrize("route", ["probe-remote-sites", "test-connection", ""])
async def test_only_omada_has_a_cloud_that_needs_no_question(
    page, probed: list[str], route: str
) -> None:
    """E831: "cloud" sent with another type took the login to its public host unasked. A mode
    that is neither was stored, and compared with "cloud" in more than one way."""
    cloud = {"client_id": "cid", "client_secret": "cs", "omada_id": "oid", "cloud_region": "euw1"}
    body = _form(page, "proxmox", "8.8.8.8", 8006, **cloud)
    async with signed_in(page.admin) as client:
        asked = await client.post(BASE + route, json={**body, "connection_mode": "cloud"})
        _is_the_question(asked)
        odd = await client.post(BASE + route, json={**body, "connection_mode": "Cloud"})
    assert odd.status_code == 422 and probed == [], odd.text


async def test_a_controller_without_a_cloud_is_not_moved_to_a_public_host_by_that_mode(
    page,
) -> None:
    """E831: the save that changes the mode, as the new controller."""
    row = await _stored(page, "opnsense", "10.77.0.5", 443)
    change = {"host": "8.8.8.8", "connection_mode": "cloud", "password": "owned-password"}
    async with signed_in(page.admin) as client:
        _is_the_question(await client.patch(f"{BASE}{row.id}", json=change))
    assert row.host == "10.77.0.5"


async def test_the_addresses_of_a_name_come_in_one_order(monkeypatch: pytest.MonkeyPatch) -> None:
    """E831: a set gave each process an order of its own. One asked about the public address
    of a name, the next signed in at its private one. IPv4 comes first."""
    from app.core import security_utils

    ordered = ["10.77.0.5", "10.77.0.6", "192.168.1.9", "8.8.4.4", "8.8.8.8", "fd00::5"]
    for answer in (ordered, ordered[::-1], ordered[3:] + ordered[:3]):
        infos = [(None, None, None, "", (address, 0)) for address in answer]
        monkeypatch.setattr("socket.getaddrinfo", lambda *_a, _infos=infos, **_k: _infos)
        assert security_utils._resolve_hostname("hq.example.com") == ordered


async def test_the_connection_test_of_a_name_without_an_address_fails_as_before(
    page, probed: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E789: its reply says so in the shape the dialogs read, and no login is sent."""
    _names(monkeypatch, [])
    body = _probe("nas.example.com", controller_type="truenas")
    async with signed_in(page.admin) as client:
        answer = await client.post(BASE + "test-connection", json=body)
    assert answer.status_code == 200 and probed == [], answer.text
    failed = answer.json()
    assert (failed["success"], failed["message"]) == (False, "Connection test failed")
    assert "Cannot reach the controller" in failed["error"] and failed["details"]


async def test_the_connection_test_of_a_cloud_account_asks_nothing(page, probed: list[str]) -> None:
    """E789: as for the site probe."""
    cloud = {"client_id": "cid", "client_secret": "cs", "omada_id": "oid", "cloud_region": "euw1"}
    body = _probe("cloud", connection_mode="cloud", **cloud)
    async with signed_in(page.admin) as client:
        answer = await client.post(BASE + "test-connection", json=body)
    assert answer.status_code == 200, answer.text
    assert probed == ["euw1-omada-northbound.tplinkcloud.com"]


async def test_the_first_login_of_a_controller_saved_at_a_public_address_asks(page) -> None:
    """E789: a file import saves a controller without its login and without a question; the
    login typed later went to the public address unasked."""
    login = {"username": "admin", "password": "owned-password"}
    row = await _stored(page, "opnsense", "8.8.8.8", 443)
    row.config = {"username": "admin"}
    inside = await _stored(page, "opnsense", "10.77.0.5", 443)
    inside.config = {}
    await page.db.flush()
    async with signed_in(page.admin) as client:
        renamed = await client.patch(f"{BASE}{row.id}", json={"name": "Remote"})
        assert renamed.status_code == 200, renamed.text
        _is_the_question(await client.patch(f"{BASE}{row.id}", json=login))
        assert not row.config.get("password")
        saved = await client.patch(f"{BASE}{row.id}", json=login, params=YES)
        assert saved.status_code == 200 and row.config["password"], saved.text
        # Now it has one: the next is a change of it, on the same host.
        changed = await client.patch(f"{BASE}{row.id}", json={**login, "host": "8.8.8.8"})
        assert changed.status_code == 200, changed.text
        private = await client.patch(f"{BASE}{inside.id}", json=login)
        assert private.status_code == 200, private.text


async def test_an_address_with_a_path_behind_it_is_asked_about(page) -> None:
    """E789: "8.8.8.8/ui" was taken for a name without an address, and the login went to
    8.8.8.8."""
    async with signed_in(page.admin) as client:
        for host in ("8.8.8.8/", "8.8.8.8/ui"):
            _is_the_question(await client.post(BASE, json=_form(page, "opnsense", host, 443)))
