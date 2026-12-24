# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The setup wizard's module and controller steps store what the operator chose.

E484: a module left unticked got no row, and a module without one runs.
E485: a preview was offered and any id accepted, while Storage, which runs, was not listed.
E483: the controller step tested another port, mode and login than it saved.
E553: a host typed as an address gave ``https://https://...``.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.adapters.registry import adapter_registry
from app.models.core import Controller, Site
from app.modules.loader import ModuleLoader
from app.modules.models import OrganizationModule
from app.modules.registry import module_registry
from tests.account_helpers import account, organization, signed_in, use_session


@pytest.fixture
async def wizard(db_session, monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Any]:
    """The wizard after its organization step, signed in as the administrator it made."""
    use_session(db_session, monkeypatch)
    # The modules as the application's start registers them.
    monkeypatch.setattr(module_registry, "_modules", {})
    loader = ModuleLoader()
    loader.discover_modules()
    await loader.load_all_modules()
    org = await organization(db_session)
    site = Site(id=uuid4(), organization_id=org.id, name="Main site", slug="main")
    db_session.add(site)
    admin = await account(db_session, org, "super_admin")
    async with signed_in(admin) as client:
        yield SimpleNamespace(client=client, db=db_session, org=org, site=site)


async def _choose(wizard: Any, *modules: str) -> Any:
    return await wizard.client.post(
        "/api/v1/setup/modules",
        json={"enabled_modules": list(modules), "organization_id": str(wizard.org.id)},
    )


async def _listed(wizard: Any, **params: Any) -> dict[str, bool]:
    answer = await wizard.client.get(f"/api/v1/modules/org/{wizard.org.id}", params=params)
    assert answer.status_code == 200, answer.text
    return {row["module_id"]: row["is_enabled"] for row in answer.json()["modules"]}


async def test_an_unticked_module_is_switched_off(wizard) -> None:
    """E484: its API and its polling stayed on."""
    from app.modules.enablement import is_module_explicitly_disabled

    assert (await _choose(wizard, "network", "backup")).status_code == 200
    rows = {
        row.module_id: row.is_enabled
        for row in await wizard.db.scalars(
            select(OrganizationModule).where(OrganizationModule.organization_id == wizard.org.id)
        )
    }
    offered = {row["id"] for row in (await wizard.client.get("/api/v1/setup/modules")).json()}
    assert rows == {module: module in {"network", "backup"} for module in offered}
    assert await is_module_explicitly_disabled(wizard.db, wizard.org.id, "voip")
    assert not await is_module_explicitly_disabled(wizard.db, wizard.org.id, "network")


async def test_going_back_and_unticking_a_module_switches_it_off(wizard) -> None:
    """E484."""
    await _choose(wizard, "network", "cameras")
    await _choose(wizard, "network")
    listed = await _listed(wizard, include_disabled=True)
    assert (listed["network"], listed["cameras"]) == (True, False)
    await _choose(wizard, "network", "cameras")
    assert (await _listed(wizard, include_disabled=True))["cameras"] is True


async def test_a_ticked_module_brings_the_one_it_needs(wizard) -> None:
    """E484: with a row for every module, Firewall alone would switch Network off."""
    await _choose(wizard, "firewall")
    listed = await _listed(wizard, include_disabled=True)
    assert (listed["firewall"], listed["network"], listed["voip"]) == (True, True, False)


async def test_the_module_step_ends_with_the_wizard(wizard) -> None:
    """Sent after setup was finished it switched off every module it did not name, for any
    organization and without a record."""
    from app.models.core import Organization

    await _choose(wizard, "network", "cameras")
    # The mark is on the first organization, whatever others were made since.
    first = Organization(
        id=uuid4(), name="First", slug=uuid4().hex, settings={"setup_completed": True}
    )
    wizard.db.add(first)
    await wizard.db.flush()
    answer = await _choose(wizard, "network")
    assert answer.status_code == 409, answer.text
    assert "Settings > Modules" in answer.text
    assert (await _listed(wizard, include_disabled=True))["cameras"] is True


async def test_a_module_nobody_switched_is_listed_as_it_runs(wizard) -> None:
    """E484: an organization without rows showed every module as disabled while all of
    them answered. A preview never runs, whatever is stored for it."""
    wizard.db.add(
        OrganizationModule(
            organization_id=wizard.org.id, module_id="access_control", is_enabled=True, settings={}
        )
    )
    await wizard.db.flush()
    everything = await _listed(wizard, include_disabled=True)
    running = await _listed(wizard)

    assert everything == {
        module.id: not module.manifest.coming_soon for module in module_registry.modules.values()
    }
    assert running == {module: True for module, on in everything.items() if on}


async def test_a_module_nobody_switched_can_be_switched_off(wizard) -> None:
    """E484: the switch now shows on, so it has to work."""
    base = f"/api/v1/modules/org/{wizard.org.id}"
    answer = await wizard.client.post(base + "/disable", json={"module_id": "voip"})
    shown = await wizard.client.get(base + "/navigation")
    assert answer.status_code == 200 and answer.json()["is_enabled"] is False
    assert (await _listed(wizard, include_disabled=True))["voip"] is False
    # The sidebar of an organization without rows was empty.
    assert shown.json()["items"]


async def test_setup_offers_exactly_the_modules_that_run(wizard) -> None:
    """E485."""
    offered = {row["id"] for row in (await wizard.client.get("/api/v1/setup/modules")).json()}
    assert offered == {
        module.id for module in module_registry.modules.values() if not module.manifest.coming_soon
    }
    assert "storage" in offered and "access_control" not in offered


@pytest.mark.parametrize("module", ["access_control", "no-such-module"])
async def test_setup_refuses_a_module_it_does_not_offer(wizard, module: str) -> None:
    """E485: any text was stored as an enabled module."""
    answer = await _choose(wizard, "network", module)
    assert answer.status_code == 422, answer.text
    assert module in answer.text
    stored = await wizard.db.scalars(
        select(OrganizationModule).where(OrganizationModule.organization_id == wizard.org.id)
    )
    assert list(stored) == []


# ── the controller step ─────────────────────────────────────────────────────


@pytest.fixture
def tested(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """What the adapters of a connection test were built with."""
    built: list[dict[str, Any]] = []

    class Adapter:
        async def __aenter__(self) -> Adapter:
            return self

        async def __aexit__(self, *_exc: object) -> bool:
            return False

        async def test_connection(self) -> Any:
            return SimpleNamespace(success=True, error=None)

        async def discover_devices(self) -> list[Any]:
            return []

    def create(**kwargs: Any) -> Adapter:
        built.append(kwargs)
        return Adapter()

    monkeypatch.setattr(adapter_registry, "create_adapter", create)
    return built


def _body(wizard: Any, adapter_id: str, host: str, **fields: Any) -> dict[str, Any]:
    return {
        "adapter_id": adapter_id,
        "name": "Lab",
        "host": host,
        "username": "admin",
        "password": "wizard-password",
        "site_id": str(wizard.site.id),
        **fields,
    }


async def _test_and_save(wizard: Any, body: dict[str, Any]) -> Controller:
    checked = await wizard.client.post("/api/v1/setup/controllers/test", json=body)
    assert checked.json()["success"] is True, checked.text
    saved = await wizard.client.post("/api/v1/setup/controllers", json=body)
    assert saved.status_code == 200, saved.text
    row = await wizard.db.scalar(
        select(Controller).where(Controller.id == saved.json()["controller_id"])
    )
    assert row is not None
    return row


@pytest.mark.parametrize(
    ("adapter_id", "port", "use_ssl"),
    [
        ("omada", 8043, True),
        ("unifi", 8443, True),
        ("proxmox", 8006, True),
        ("opnsense", 443, True),
        ("hikvision", 80, False),
    ],
)
async def test_each_type_is_saved_with_its_own_port(
    wizard, tested, adapter_id: str, port: int, use_ssl: bool
) -> None:
    """E483: the step has no port field, and stored 443 for all of them."""
    row = await _test_and_save(wizard, _body(wizard, adapter_id, "10.77.0.5"))
    assert (row.host, row.port, row.use_ssl) == ("10.77.0.5", port, use_ssl)
    assert (tested[0]["host"], tested[0]["port"]) == ("10.77.0.5", port)


def test_every_adapter_has_its_port_listed() -> None:
    """E483: a new adapter would silently be saved with 443."""
    from app.services.adapter_factory import DEFAULT_PORT

    assert set(DEFAULT_PORT) == set(adapter_registry.list_adapters())


async def test_a_truenas_secret_is_tested_as_it_is_saved(wizard, tested) -> None:
    """E483: the test signed in with a password, and the saved controller with a key. Both
    now hand on what was typed, and the adapter tells a key from a password (E625)."""
    await _test_and_save(wizard, _body(wizard, "truenas", "10.77.0.6"))
    assert tested[0]["password"] == "wizard-password"
    assert not tested[0].get("api_key")


CLOUD = {
    "connection_mode": "cloud",
    "client_id": "cid",
    "client_secret": "csecret",
    "omada_id": "oid",
    "cloud_region": "euw1",
}


async def test_an_omada_cloud_account_is_tested_and_saved(wizard, tested) -> None:
    """E483: its fields were left out of the test, and "cloud", which the wizard sends for
    the host, was looked up as a name, so neither step ever worked."""
    row = await _test_and_save(
        wizard, _body(wizard, "omada", "cloud", **{**CLOUD, "username": "", "password": ""})
    )
    assert {name: tested[0][name] for name in ("mode", *CLOUD) if name != "connection_mode"} == {
        "mode": "cloud",
        "client_id": "cid",
        "client_secret": "csecret",
        "omada_id": "oid",
        "cloud_region": "euw1",
    }
    assert row.host == "euw1-omada-northbound.tplinkcloud.com"
    assert (row.connection_mode, row.client_secret) == ("cloud", "csecret")
    assert "csecret" not in str(row.config)


@pytest.mark.parametrize(
    ("adapter_id", "left_out", "reason"),
    [
        ("omada", "omada_id", "Cloud mode requires: omada_id"),
        # Its address would go unchecked: the cloud's is fixed.
        ("opnsense", None, "Only Omada controllers can be added through the cloud"),
    ],
)
async def test_a_cloud_account_that_cannot_work_is_refused(
    wizard, tested, adapter_id: str, left_out: str | None, reason: str
) -> None:
    """E483."""
    fields = {name: value for name, value in CLOUD.items() if name != left_out}
    body = _body(wizard, adapter_id, "127.0.0.1", **fields)
    checked = await wizard.client.post("/api/v1/setup/controllers/test", json=body)
    saved = await wizard.client.post("/api/v1/setup/controllers", json=body)
    assert checked.json()["error"] == reason
    assert saved.status_code == 400 and reason in saved.text
    assert tested == []


@pytest.mark.parametrize(
    ("adapter_id", "typed", "stored"),
    [
        ("proxmox", "https://10.77.0.5:8006/", ("10.77.0.5", 8006, True)),
        ("opnsense", "https://10.77.0.5", ("10.77.0.5", 443, True)),
        ("mikrotik", "http://10.77.0.5", ("10.77.0.5", 80, False)),
        ("omada", "https://10.77.0.5:8043", ("10.77.0.5", 8043, True)),
        # Its adapter speaks HTTPS to a whole address only.
        ("hikvision", "https://10.77.0.5", ("https://10.77.0.5", 80, False)),
    ],
)
async def test_an_address_in_the_host_field_is_taken_apart(
    wizard, tested, adapter_id: str, typed: str, stored: tuple[str, int, bool]
) -> None:
    """E553: the wizard's own example is an address."""
    row = await _test_and_save(wizard, _body(wizard, adapter_id, typed))
    assert (row.host, row.port, row.use_ssl) == stored
    assert (tested[0]["host"], tested[0]["port"]) == stored[:2]


@pytest.mark.parametrize(
    ("target", "reason"),
    [
        ("deleted", "FreeSdn site(s) not found"),
        ("another organization's", "FreeSdn site(s) not found"),
        ("unknown", "FreeSdn site(s) not found"),
        ("Main site", "Invalid FreeSdn site id(s): Main site"),
    ],
)
async def test_the_wizard_maps_only_to_sites_of_its_organization(
    wizard, tested, target: str, reason: str
) -> None:
    """As a controller added later: whatever was sent was stored, and the devices of that
    remote site had nowhere to go (review of dcb91e0ef)."""
    other = await organization(wizard.db)
    deleted = Site(id=uuid4(), organization_id=wizard.org.id, name="Old", slug="old")
    deleted.deleted_at = datetime.now(UTC)
    foreign = Site(id=uuid4(), organization_id=other.id, name="Theirs", slug="theirs")
    wizard.db.add_all([deleted, foreign])
    await wizard.db.flush()
    sites = {"deleted": deleted.id, "another organization's": foreign.id, "unknown": uuid4()}
    mappings = {"remote-1": str(wizard.site.id), "remote-2": str(sites.get(target, target))}
    body = _body(wizard, "omada", "10.77.0.5", site_mappings=mappings)
    saved = await wizard.client.post("/api/v1/setup/controllers", json=body)
    assert saved.status_code == 400 and reason in saved.text, saved.text
    assert await wizard.db.scalar(select(Controller).where(Controller.host == "10.77.0.5")) is None

    del mappings["remote-2"]
    row = await _test_and_save(wizard, {**body, "site_mappings": mappings})
    assert row.site_mappings == mappings


async def test_the_wizard_adds_nothing_to_a_deleted_site(wizard, tested) -> None:
    """The same look at the sites covers the controller's own (review of dcb91e0ef)."""
    wizard.site.deleted_at = datetime.now(UTC)
    await wizard.db.flush()
    body = _body(wizard, "omada", "10.77.0.5")
    saved = await wizard.client.post("/api/v1/setup/controllers", json=body)
    assert saved.status_code == 400 and "Site not found" in saved.text, saved.text


async def test_the_wizard_says_why_it_refuses_an_address(wizard, tested) -> None:
    """E553."""
    body = _body(wizard, "opnsense", "https://10.77.0.5/ui/core")
    answer = await wizard.client.post("/api/v1/setup/controllers/test", json=body)
    assert answer.json()["error"] == (
        "Invalid controller host: enter the host name or IP address alone, without a path"
    )
    assert tested == []


async def test_a_loopback_address_is_still_refused(wizard, tested) -> None:
    """E553: taken apart, the host is checked as before."""
    body = _body(wizard, "opnsense", "https://127.0.0.1:8443")
    checked = await wizard.client.post("/api/v1/setup/controllers/test", json=body)
    saved = await wizard.client.post("/api/v1/setup/controllers", json=body)
    assert "not permitted" in checked.json()["error"]
    assert saved.status_code == 400 and tested == []


def _is_the_question(answer: Any) -> None:
    """What the page recognises, and asks the operator about."""
    assert answer.status_code == 409, answer.text
    error = answer.json()["error"]
    assert error["type"] == "confirmation_required", answer.text
    assert "confirm_public_host=true" in error["message"]


async def test_a_public_address_is_asked_about_before_the_login_goes_there(wizard, tested) -> None:
    """E723: a mistyped address sent the typed login to a stranger's host, and stored it for
    every later sync. The controllers page asks; so does the wizard now, before either."""
    body = _body(wizard, "opnsense", "8.8.8.8")
    checked = await wizard.client.post("/api/v1/setup/controllers/test", json=body)
    saved = await wizard.client.post("/api/v1/setup/controllers", json=body)
    assert tested == []
    _is_the_question(checked)
    _is_the_question(saved)
    of_the_site = select(Controller).where(Controller.site_id == wizard.site.id)
    assert await wizard.db.scalar(of_the_site) is None

    yes = {"confirm_public_host": "true"}
    checked = await wizard.client.post("/api/v1/setup/controllers/test", json=body, params=yes)
    assert checked.status_code == 200 and checked.json()["success"] is True, checked.text
    assert [sent["host"] for sent in tested] == ["8.8.8.8"]
    saved = await wizard.client.post("/api/v1/setup/controllers", json=body, params=yes)
    assert saved.status_code == 200, saved.text
    row = await wizard.db.scalar(of_the_site)
    assert row is not None and row.host == "8.8.8.8"


async def test_the_address_asked_about_is_the_one_the_login_goes_to(
    wizard, tested, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E723: a name is looked up once. A second look, for the question alone, could answer
    with a private address while the login goes to the public one."""
    answers = iter(["8.8.8.8"])
    monkeypatch.setattr(
        "app.core.security_utils._resolve_hostname",
        lambda _name: [next(answers, "10.77.0.5")],
    )
    body = _body(wizard, "opnsense", "firewall.example.com")
    checked = await wizard.client.post("/api/v1/setup/controllers/test", json=body)
    assert tested == []
    _is_the_question(checked)


@pytest.mark.parametrize("answer", [["10.77.0.5", "8.8.8.8"], ["8.8.8.8", "10.77.0.5"]])
async def test_a_stored_name_is_asked_about_when_any_address_of_it_is_public(
    wizard, tested, monkeypatch: pytest.MonkeyPatch, answer: list[str]
) -> None:
    """E781: the name is what is stored, and every sync looks it up again. Only the address
    that happened to come first was judged, so the login could go to the public one later."""
    monkeypatch.setattr("app.core.security_utils._resolve_hostname", lambda _name: answer)
    monkeypatch.setattr("app.services.same_box._lookup", AsyncMock(return_value=answer))
    body = _body(wizard, "opnsense", "firewall.example.com")
    _is_the_question(await wizard.client.post("/api/v1/setup/controllers", json=body))
    of_the_site = select(Controller).where(Controller.site_id == wizard.site.id)
    assert await wizard.db.scalar(of_the_site) is None and tested == []


async def test_a_test_asks_only_about_the_address_it_connects_to(
    wizard, tested, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E781: the test stores nothing and sends the login to the one address it judged."""
    answer = ["10.77.0.5", "8.8.8.8"]
    monkeypatch.setattr("app.core.security_utils._resolve_hostname", lambda _name: answer)
    body = _body(wizard, "opnsense", "firewall.example.com")
    checked = await wizard.client.post("/api/v1/setup/controllers/test", json=body)
    assert checked.status_code == 200 and checked.json()["success"] is True, checked.text
    assert [sent["host"] for sent in tested] == ["10.77.0.5"]


async def test_the_wizard_looks_a_name_up_once_and_holds_up_nobody(
    wizard, tested, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E830: each check of the address looked it up again, in the event loop."""
    made: list[bool] = []

    def look(_name: str) -> list[str]:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            made.append(True)
        else:
            made.append(False)
        return ["10.77.0.5"]

    again = AsyncMock(return_value=["10.77.0.5"])
    monkeypatch.setattr("app.core.security_utils._resolve_hostname", look)
    monkeypatch.setattr("app.services.same_box._lookup", again)
    body = _body(wizard, "opnsense", "firewall.example.com")
    for path in ("/api/v1/setup/controllers/test", "/api/v1/setup/controllers"):
        made.clear()
        answer = await wizard.client.post(path, json=body)
        assert answer.status_code == 200 and made == [True], answer.text
    again.assert_not_awaited()


async def test_the_wizard_tests_a_name_of_the_overlay(
    wizard, tested, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E829: with VPN_MODE=userspace the overlay's proxy looks a MagicDNS name up; the test
    called it a loopback, link-local or metadata address."""
    monkeypatch.setattr("app.core.security_utils._resolve_hostname", lambda _name: [])
    monkeypatch.setattr("app.core.http_client.overlay_socks_proxy", lambda: "socks5://p:1055")
    body = _body(wizard, "opnsense", "fw.tailnet-example.ts.net")
    checked = await wizard.client.post("/api/v1/setup/controllers/test", json=body)
    assert checked.status_code == 200 and checked.json()["success"] is True, checked.text
    assert [sent["host"] for sent in tested] == ["fw.tailnet-example.ts.net"]
