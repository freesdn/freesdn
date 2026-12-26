# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The device and network pages share the UniFi console's one session (E1535).

A console takes only a few logins per minute. The controller's own pages use its shared
session; the VLAN, Wi-Fi, switch, access point and device pages built an adapter per
request, and each logged in: a few changes in a row ran into the limit, and every page of
that console was refused after it. A console that answers as the real one does counts
the logins here.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

import app.core.runtime_flags as rf
from app.adapters.pool import adapter_pool
from app.adapters.unifi import client as unifi_client
from app.api.v1.endpoints import access_points, devices, network, poe, switches
from app.core.crypto import encrypt_credential
from app.core.dependencies import CurrentUser, get_current_active_user
from app.db import get_session
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device, DevicePort

AP_MAC, SWITCH_MAC = "aa:bb:cc:15:35:01", "aa:bb:cc:15:35:02"


class Consoles:
    """The UniFi consoles of the test, by address."""

    def __init__(self) -> None:
        self.logins: list[str] = []
        self.writes: list[str] = []
        self.login_status = 200
        self.networks: dict[str, list[dict[str, Any]]] = {}

    def answer(self, request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path
        if path.endswith("/login"):
            self.logins.append(host)
            if self.login_status != 200:
                return httpx.Response(self.login_status, json={})
            return httpx.Response(200, json={"unique_id": "u1"})
        if path.endswith("/logout"):
            return httpx.Response(200, json={})
        rows: list[dict[str, Any]] = []
        if path.endswith("/rest/networkconf"):
            rows = self.networks.setdefault(host, [])
            if request.method == "POST":
                rows.append({"_id": f"net-{len(rows)}", **json.loads(request.content)})
        elif path.endswith("/self/sites"):
            rows = [{"name": "default", "desc": "Default"}]
        if request.method != "GET":
            self.writes.append(f"{host} {path.rsplit('/', 1)[-1]}")
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": rows})


@pytest.fixture
def consoles(monkeypatch: pytest.MonkeyPatch) -> Consoles:
    made = Consoles()
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)

    def build(*, base_url: str, **_kwargs: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url=base_url, transport=httpx.MockTransport(made.answer))

    monkeypatch.setattr(unifi_client, "build_async_client", build)
    return made


@pytest_asyncio.fixture
async def world(db_session: Any) -> AsyncIterator[SimpleNamespace]:
    org = Organization(name="one session", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    user = User(
        id=uuid4(),
        organization_id=org.id,
        email=f"one-session-{uuid4().hex[:8]}@example.test",
        username=f"one-session-{uuid4().hex[:8]}",
        hashed_password="synthetic",
        role="super_admin",
        is_active=True,
    )
    db_session.add(user)
    sites, controllers = [], []
    for number in (81, 82):
        site = Site(name=f"site {number}", slug=uuid4().hex, organization_id=org.id)
        db_session.add(site)
        await db_session.flush()
        ctrl = Controller(
            name=f"console {number}",
            site_id=site.id,
            controller_type="unifi",
            host=f"192.0.2.{number}",
            port=11443,
            config={
                "username": "admin",
                "password": encrypt_credential("synthetic"),
                "is_unifi_os": True,
            },
        )
        db_session.add(ctrl)
        await db_session.flush()
        sites.append(site)
        controllers.append(ctrl)
    rows = {}
    for kind, mac in (("access_point", AP_MAC), ("switch", SWITCH_MAC)):
        rows[kind] = Device(
            name=kind,
            site_id=sites[0].id,
            controller_id=controllers[0].id,
            device_type=kind,
            mac_address=mac,
            status="online",
        )
        db_session.add(rows[kind])
    await db_session.flush()
    port = DevicePort(
        device_id=rows["switch"].id,
        port_number=1,
        name="desk 1",
        is_poe_enabled=True,
        port_metadata={"poe_capable": True},
    )
    db_session.add(port)
    await db_session.commit()
    try:
        yield SimpleNamespace(
            user=user,
            sites=sites,
            controllers=controllers,
            port=port,
            ap=rows["access_point"],
            switch=rows["switch"],
        )
    finally:
        for ctrl in controllers:
            await adapter_pool.close_controller_connections(str(ctrl.id))


def _pages(db_session: Any, user: User) -> AsyncClient:
    from app.api.v1.deps import get_db

    app = FastAPI()
    for router, prefix in (
        (network.router, "/network"),
        (switches.router, "/switches"),
        (access_points.router, "/access-points"),
        (devices.router, "/devices"),
        (poe.router, "/poe"),
    ):
        app.include_router(router, prefix=prefix)

    async def session() -> AsyncIterator[Any]:
        yield db_session

    app.dependency_overrides[get_current_active_user] = lambda: CurrentUser(user, ["*"])
    app.dependency_overrides[get_session] = session
    app.dependency_overrides[get_db] = session
    return AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://ui.test"
    )


def _vlan(site: Site, tag: int) -> dict[str, Any]:
    return {"vlan_id": tag, "name": f"vlan {tag}", "site_id": str(site.id)}


async def test_two_vlans_made_in_a_row_log_in_once(db_session, world, consoles) -> None:
    async with _pages(db_session, world.user) as pages:
        for tag in (1530, 1531):
            made = await pages.post("/network/vlans", json=_vlan(world.sites[0], tag))
            assert made.status_code == 201, made.text
            assert made.json()["controller_synced"] is True, made.text

    assert consoles.writes == ["192.0.2.81 networkconf"] * 2
    assert consoles.logins == ["192.0.2.81"]


async def test_two_requests_of_a_device_page_log_in_once(db_session, world, consoles) -> None:
    async with _pages(db_session, world.user) as pages:
        for _ in range(2):
            answer = await pages.get(f"/switches/{world.switch.id}/port-profiles")
            assert answer.status_code == 200, answer.text
            # FreeSDN does not read a UniFi access point's radios here; it answers so once
            # it has the session.
            answer = await pages.get(f"/access-points/{world.ap.id}/radios")
            assert answer.status_code == 501, answer.text

    assert consoles.logins == ["192.0.2.81"]


async def test_two_consoles_never_share_a_session(db_session, world, consoles) -> None:
    async with _pages(db_session, world.user) as pages:
        for tag, site in ((1530, 0), (1531, 1), (1532, 0), (1533, 1)):
            made = await pages.post("/network/vlans", json=_vlan(world.sites[site], tag))
            assert made.json()["controller_synced"] is True, made.text

    assert consoles.writes == ["192.0.2.81 networkconf", "192.0.2.82 networkconf"] * 2
    assert consoles.logins == ["192.0.2.81", "192.0.2.82"]
    tags = {host: [row["vlan"] for row in rows] for host, rows in consoles.networks.items()}
    assert tags == {"192.0.2.81": [1530, 1532], "192.0.2.82": [1531, 1533]}


async def test_a_vlan_for_several_consoles_logs_in_once_on_each(
    db_session, world, consoles
) -> None:
    """Distribute enters each console twice, for its check and for its write. That the
    console can take a VLAN at all is asked before the first login."""
    world.controllers[1].site_id = world.sites[0].id
    source = network.Network(name="cameras", vlan_id=1540, site_id=world.sites[0].id)
    db_session.add(source)
    await db_session.commit()

    async with _pages(db_session, world.user) as pages:
        answer = await pages.post(
            "/network/vlans/distribute",
            json={
                "source_network_id": str(source.id),
                "target_controller_ids": [str(ctrl.id) for ctrl in world.controllers],
            },
        )

    assert answer.status_code == 200, answer.text
    assert [row["success"] for row in answer.json()["results"]] == [True, True], answer.text
    assert sorted(consoles.logins) == ["192.0.2.81", "192.0.2.82"]


async def test_what_the_console_does_not_take_is_refused_without_a_login(
    db_session, world, consoles
) -> None:
    """The refusal is made of the vendor's adapter class, before any session is taken; the
    devices' batch then shares the session, and a login that fails closes nothing and warns
    of nothing."""
    body = {"device_ids": [str(world.ap.id), str(world.switch.id)]}
    async with _pages(db_session, world.user) as pages:
        refused = await pages.patch(f"/poe/ports/{world.port.id}", json={"poe_enabled": False})
        assert refused.status_code == 501 and "Nothing was sent" in refused.text, refused.text
        assert consoles.logins == []

        for _ in range(2):
            answer = await pages.post("/devices/batch/reboot?confirm=true", json=body)
            assert not any(
                row["outcome"] == "not_attempted" for row in answer.json()["results"]
            ), answer.text
        assert consoles.logins == ["192.0.2.81"]

        await adapter_pool.close_controller_connections(str(world.controllers[0].id))
        consoles.login_status = 503
        answer = await pages.post("/devices/batch/reboot?confirm=true", json=body)
    done = answer.json()["results"]
    assert [row["outcome"] for row in done] == ["not_attempted"] * 2, answer.text
    assert not any("warning" in row for row in done)


async def test_a_page_says_that_the_console_takes_no_more_logins(
    db_session, world, consoles
) -> None:
    """The VLAN is saved, and the reply names the console's limit; the next one sends no
    login at all."""
    consoles.login_status = 429
    async with _pages(db_session, world.user) as pages:
        first = await pages.post("/network/vlans", json=_vlan(world.sites[0], 1530))
        second = await pages.post("/network/vlans", json=_vlan(world.sites[0], 1531))

    for made in (first, second):
        assert made.status_code == 201 and made.json()["controller_synced"] is False, made.text
        warning = made.json()["controller_warning"]
        assert "allows only a few logins per minute" in warning
        assert "The credentials are not the cause" in warning
        assert "nothing that needed this login was sent" in warning
        assert "tried in 60 s" in warning
    assert consoles.logins == ["192.0.2.81"] and consoles.writes == []
