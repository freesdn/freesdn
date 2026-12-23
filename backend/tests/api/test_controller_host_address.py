# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A controller's host typed as an address, ``https://10.0.0.5:8443`` (E553).

TrueNAS, MikroTik, OPNsense, pfSense, OpenWrt, Proxmox and UniFi put a scheme in front of
the host themselves, so the saved controller was reached at ``https://https://...``: never.
Omada and Hikvision take an address as it is, and that keeps working.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest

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
