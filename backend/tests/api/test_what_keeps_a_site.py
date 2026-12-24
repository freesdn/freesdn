# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A site that is still in use says what is in it, by name, and can be emptied (E488).

Only controllers and devices were counted. A gateway, recorder, camera, PBX or phone has
a row of its own: deleting its device row did not remove it, and the next registry sync
made that row again. A gateway's or PBX's hidden controller row was counted as a
controller, and deleting it broke every later change of its parent.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from app.core.dependencies import CurrentUser, get_current_active_user
from app.db import get_session
from app.models.core import Controller, ControllerStatus, Site, UserSiteAccess
from app.models.devices import Device, DeviceStatus
from app.modules.cameras.models import NVR, Camera
from app.modules.firewall.gateway_api import router as gateway_router
from app.modules.firewall.models import GatewayConnection
from app.modules.hypervisor.models import ProxmoxNode
from app.modules.hypervisor.module import HypervisorModule
from app.modules.models import OrganizationModule
from app.modules.voip.api import pbx_router, phones_router
from app.modules.voip.models import PBX, Phone
from app.services.site_contents import what_keeps_a_site
from tests.account_helpers import account, organization, signed_in, use_session

NOW = datetime.now(UTC)


@pytest.fixture
async def lab(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    monkeypatch.setattr(
        "app.services.device_sync.trigger_device_registry_sync", lambda _module: None
    )
    org = await organization(db_session)
    site = Site(id=uuid4(), organization_id=org.id, name="Branch", slug=uuid4().hex)
    main = Site(id=uuid4(), organization_id=org.id, name="Main", slug=uuid4().hex)
    db_session.add_all([site, main])
    admin = await account(db_session, org, "super_admin")

    async def add(*rows: Any) -> Any:
        for row in rows:
            db_session.add(row)
            await db_session.flush()
        return rows[0]

    async def delete(user: Any = None) -> tuple[int, str]:
        async with signed_in(user or admin) as client:
            answer = await client.delete(f"/api/v1/sites/{site.id}")
        return answer.status_code, answer.json()["error"]["message"] if answer.content else ""

    def modules(*granted: Site, limited: bool = False) -> httpx.AsyncClient:
        """The routes of the modules, which the app gets at its start."""
        app = FastAPI()
        for router in (gateway_router, pbx_router, phones_router):
            app.include_router(router)

        async def session() -> Any:
            yield db_session

        principal = CurrentUser(
            admin if not limited else limited_user,
            [
                "firewall.view",
                "firewall.manage_rules",
                "voip.view",
                "voip.manage_phones",
            ],
            accessible_site_ids={s.id for s in granted} if limited else None,
        )
        app.dependency_overrides[get_session] = session
        app.dependency_overrides[get_current_active_user] = lambda: principal
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        return httpx.AsyncClient(transport=transport, base_url="http://test")

    limited_user = await account(db_session, org, "operator")
    return SimpleNamespace(
        db=db_session,
        org=org,
        site=site,
        main=main,
        admin=admin,
        add=add,
        delete=delete,
        modules=modules,
    )


def _controller(site: Site, name: str, vendor: str = "omada", **fields: Any) -> Controller:
    values = {"id": uuid4(), "config": {}, "sync_enabled": True, **fields}
    return Controller(
        site_id=site.id,
        name=name,
        controller_type=vendor,
        host="10.77.0.5",
        port=443,
        status=ControllerStatus.CONNECTED,
        is_active=True,
        **values,
    )


def _device(site: Site, name: str, **fields: Any) -> Device:
    return Device(
        id=uuid4(),
        site_id=site.id,
        name=name,
        device_type="switch",
        status=DeviceStatus.ONLINE,
        **fields,
    )


def _gateway(org: Any, site: Site | None, name: str = "Edge") -> GatewayConnection:
    return GatewayConnection(
        id=uuid4(),
        org_id=org.id,
        site_id=site.id if site else None,
        name=name,
        vendor="opnsense",
        host="10.77.0.5",
        port=443,
        credentials={},
        settings={},
    )


def _pbx(site: Site) -> PBX:
    return PBX(
        id=uuid4(), site_id=site.id, name="Office", pbx_type="freepbx", ip_address="10.77.0.9"
    )


async def test_everything_with_a_row_of_its_own_is_named_once(lab) -> None:
    """Neither the device row made from it nor its hidden controller row counts again."""
    org, site = lab.org, lab.site
    gateway, pbx = _gateway(org, site), _pbx(site)
    nvr = NVR(
        id=uuid4(), site_id=site.id, organization_id=org.id, name="Rack", ip_address="10.77.0.6"
    )
    camera = Camera(
        id=uuid4(), site_id=site.id, organization_id=org.id, name="Yard", ip_address="10.77.0.7"
    )
    phones = [Phone(id=uuid4(), site_id=site.id, name=f"Phone {n}") for n in range(1, 6)]
    cluster = _controller(site, "Cluster", "proxmox")
    node = ProxmoxNode(id=uuid4(), controller_id=cluster.id, site_id=site.id, node_name="pve1")
    await lab.add(gateway, pbx, nvr, camera, *phones, cluster, node)
    await lab.add(
        _controller(site, "Edge", "opnsense", id=gateway.id),
        _controller(site, "Office", "freepbx", id=pbx.id),
        _device(site, "Edge", external_id=f"gateway:{gateway.id}"),
        _device(site, "Rack", external_id=f"nvr:{nvr.id}"),
        *(_device(site, p.name, external_id=f"voip_phone:{p.id}") for p in phones),
        _device(site, "pve1", external_id=f"pve:{node.id}", controller_id=cluster.id),
        _device(site, "Switch"),
        _device(site, "Old phone", external_id=f"voip_phone:{uuid4()}"),
    )

    assert await lab.delete() == (
        409,
        "This site still has 1 controller (Cluster), 1 gateway (Edge), 1 NVR (Rack), "
        "1 camera (Yard), 1 PBX (Office), 5 phones (Phone 1, Phone 2, Phone 3 and 2 more), "
        "1 hypervisor node (pve1) and 2 devices (Old phone, Switch). "
        "Delete them first, or move the gateway and the phones to another site.",
    )
    assert lab.site.deleted_at is None


async def test_a_device_another_sites_controller_finds_here_names_that_controller(lab) -> None:
    """Deleted, it came back with the controller's next discovery."""
    finder = await lab.add(
        _controller(lab.main, "Omada", config={"site_mappings": {"omada-1": str(lab.site.id)}})
    )
    await lab.add(_device(lab.site, "AP hall", controller_id=finder.id))
    said = (
        "1 device (AP hall) found by controller Omada of site Main: "
        "change that controller's site mapping."
    )
    assert await lab.delete() == (409, said)

    switch = await lab.add(_device(lab.site, "Switch"))
    status, both = await lab.delete()
    assert status == 409
    assert both == f"This site still has 1 device (Switch). Delete them first. {said}"

    # Mapped elsewhere, what is left here is an ordinary device.
    switch.deleted_at = NOW
    finder.site_mappings = {"omada-1": str(lab.main.id)}
    await lab.db.flush()
    assert (await lab.delete())[1].startswith("This site still has 1 device (AP hall).")


@pytest.mark.parametrize("ends", ["mapped elsewhere", "deleted", "its own site deleted"])
async def test_a_site_another_controller_maps_to_is_not_deleted(lab, ends: str) -> None:
    """E646: with no device found yet the site went, and every discovery of that
    controller failed from then on."""
    finder = await lab.add(
        _controller(lab.main, "Omada", config={"site_mappings": {"om-1": str(lab.site.id).upper()}})
    )
    assert await lab.delete() == (
        409,
        "Controller Omada of site Main maps a site to it: change that controller's site mapping.",
    )

    if ends == "mapped elsewhere":
        finder.site_mappings = {"om-1": str(lab.main.id)}
    elif ends == "deleted":
        finder.deleted_at = NOW
    else:
        lab.main.deleted_at = NOW
    await lab.db.flush()
    assert (await lab.delete())[0] == 204


async def test_a_gateway_without_a_site_says_so(lab) -> None:
    """Its device row needs some site and stays in this one; deleted, it came back."""
    gateway = await lab.add(_gateway(lab.org, None))
    shadow = await lab.add(_device(lab.site, "Edge", external_id=f"gateway:{gateway.id}"))
    said = "Listed here without a site of its own: 1 gateway (Edge). Give it a site."
    assert await lab.delete() == (409, said)
    shadow.deleted_at = NOW
    await lab.db.flush()
    assert await lab.delete() == (409, said)

    gateway.site_id = lab.main.id
    await lab.db.flush()
    assert (await lab.delete())[0] == 204


async def test_a_site_limited_account_is_not_told_the_names_of_other_sites(lab) -> None:
    """Review of 381594cea: the refusal named a controller of a site this account cannot
    open, and a gateway it cannot see."""
    finder = await lab.add(
        _controller(lab.main, "Omada", config={"site_mappings": {"om-1": str(lab.site.id)}})
    )
    await lab.add(_gateway(lab.org, None))
    gateway = await lab.db.scalar(select(GatewayConnection))
    await lab.add(_device(lab.site, "Edge", external_id=f"gateway:{gateway.id}"))
    limited = await account(lab.db, lab.org, "site_admin")
    await lab.add(UserSiteAccess(user_id=limited.id, site_id=lab.site.id, access_level="admin"))

    async def told() -> str | None:
        return await what_keeps_a_site(lab.db, lab.site, site_limited=True)

    mapping = "an administrator of the organization can remove this site from its mapping."
    loose = (
        "A gateway without a site is listed here: an administrator of the organization can "
        "remove it or give it a site."
    )
    assert await told() == f"A controller of another site maps a site to it: {mapping} {loose}"
    await lab.add(_device(lab.site, "AP hall", controller_id=finder.id))
    assert await told() == (
        f"1 device (AP hall) found by a controller of another site: {mapping} {loose}"
    )
    # Such an account deletes no site (E661), and its refusal names nothing.
    status, refusal = await lab.delete(limited)
    assert status == 403 and "Omada" not in refusal
    assert "Omada of site Main" in (await lab.delete())[1]


async def test_things_of_a_switched_off_module_say_where_to_switch_it_on(lab) -> None:
    """Review of 381594cea: their pages are closed, so nobody could delete them."""
    fields = {"site_id": lab.site.id, "organization_id": lab.org.id}
    await lab.add(
        NVR(id=uuid4(), name="Rack", ip_address="10.77.0.6", **fields),
        Camera(id=uuid4(), name="Yard", ip_address="10.77.0.7", **fields),
        Phone(id=uuid4(), site_id=lab.site.id, name="Desk"),
    )
    switch = OrganizationModule(
        id=uuid4(), organization_id=lab.org.id, module_id="cameras", is_enabled=False
    )
    await lab.add(switch)
    left = "This site still has 1 NVR (Rack), 1 camera (Yard)"
    off = "(the Video surveillance module is switched off; switch it on to delete them)"
    after = "Delete them first, or move the phone to another site."
    assert await lab.delete() == (409, f"{left} {off} and 1 phone (Desk). {after}")

    # With VoIP off the phone cannot be moved either.
    switch.module_id = "voip"
    await lab.db.flush()
    off = off.replace("Video surveillance", "VoIP and telephony")
    assert await lab.delete() == (409, f"{left} and 1 phone (Desk) {off}. Delete them first.")


async def test_the_nodes_of_a_deleted_controller_go_with_it(
    lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nothing deleted a node's row, so its device came back and kept the site in use."""
    cluster = await lab.add(_controller(lab.site, "Cluster", "proxmox", sync_enabled=False))
    node = await lab.add(
        ProxmoxNode(id=uuid4(), controller_id=cluster.id, site_id=lab.site.id, node_name="pve1")
    )
    async with signed_in(lab.admin) as client:
        gone = await client.delete(f"/api/v1/controllers/{cluster.id}")
    assert gone.status_code == 204, gone.text

    async def no_sync(*_args: Any, **_kwargs: Any) -> int:
        return 0

    monkeypatch.setattr("app.modules.hypervisor.service.HypervisorService.sync_nodes", no_sync)
    await HypervisorModule().pre_device_sync(lab.db)
    await lab.db.refresh(node)
    assert node.deleted_at is not None
    assert (await lab.delete())[0] == 204


@pytest.mark.parametrize("kind", ["gateway", "PBX"])
async def test_a_hidden_controller_row_goes_with_its_parent_only(lab, kind: str) -> None:
    """Deleting it alone made every staged change of the gateway or PBX fail for good."""
    parent = await lab.add(_gateway(lab.org, lab.site) if kind == "gateway" else _pbx(lab.site))
    pair = await lab.add(_controller(lab.site, parent.name, "freepbx", id=parent.id))
    place, url = {
        "gateway": ("under Firewall", "/gateways/"),
        "PBX": ("under VoIP", "/pbx/"),
    }[kind]
    async with signed_in(lab.admin) as client:
        refused = await client.delete(f"/api/v1/controllers/{pair.id}")
        assert refused.status_code == 409, refused.text
        assert refused.json()["error"]["message"] == (
            f"This controller entry belongs to {kind} {parent.name} and goes with it: "
            f"delete the {kind} {place} instead."
        )
        assert pair.deleted_at is None
    async with lab.modules() as client:
        done = await client.delete(f"{url}{parent.id}")
    assert done.status_code == 204, done.text
    await lab.db.refresh(pair)
    assert pair.deleted_at is not None
    assert (await lab.delete())[0] == 204


async def test_a_hidden_row_left_by_its_parent_can_be_deleted(lab) -> None:
    pbx = await lab.add(_pbx(lab.site))
    pair = await lab.add(_controller(lab.site, "Office", "freepbx", id=pbx.id))
    pbx.deleted_at = NOW
    await lab.db.flush()
    assert (await lab.delete())[1].startswith("This site still has 1 controller (Office).")
    async with signed_in(lab.admin) as client:
        assert (await client.delete(f"/api/v1/controllers/{pair.id}")).status_code == 204
    assert (await lab.delete())[0] == 204


async def _gateways(client: Any) -> set[UUID]:
    listed = await client.get("/gateways")
    assert listed.status_code == 200, listed.text
    assert listed.json()["total"] == len(listed.json()["items"])
    return {UUID(row["id"]) for row in listed.json()["items"]}


@pytest.mark.parametrize("state", ["deleted", "deactivated"])
async def test_a_gateway_on_a_site_not_in_use_can_be_seen_moved_and_deleted(
    lab, state: str
) -> None:
    """It was on no page and every route answered 404, so its login stayed for good, and
    a deactivated site could never be deleted."""
    moved, removed = await lab.add(_gateway(lab.org, lab.site)), _gateway(lab.org, lab.site, "Old")
    await lab.add(removed)
    if state == "deleted":
        lab.site.deleted_at = NOW
    else:
        lab.site.is_active = False
    await lab.db.flush()
    base = "/gateways"
    async with lab.modules() as client:
        assert await _gateways(client) == {moved.id, removed.id}
        assert (await client.get(f"{base}/summary")).json()["total_gateways"] == 2
        assert (await client.get(f"{base}/{moved.id}")).status_code == 200

        stays = await client.patch(f"{base}/{moved.id}", json={"name": "Renamed"})
        assert stays.status_code == 409
        assert "site was deleted or is deactivated. Choose another site" in stays.text
        done = await client.patch(f"{base}/{moved.id}", json={"site_id": str(lab.main.id)})
        assert done.status_code == 200, done.text
        assert done.json()["site_id"] == str(lab.main.id)

        # The record only: the gateway itself is not signed in to.
        tested = await client.post(f"{base}/{removed.id}/test", json={})
        assert tested.status_code == 404, tested.text
        assert (await client.delete(f"{base}/{removed.id}")).status_code == 204
        assert await _gateways(client) == {moved.id}
    if state == "deactivated":
        assert (await lab.delete())[0] == 204


async def test_a_site_limited_account_does_not_see_that_gateway(lab) -> None:
    gateway = await lab.add(_gateway(lab.org, lab.site))
    async with lab.modules(lab.site, limited=True) as client:
        assert await _gateways(client) == {gateway.id}
        lab.site.deleted_at = NOW
        await lab.db.flush()
        assert await _gateways(client) == set()
        gone = await client.delete(f"/gateways/{gateway.id}")
    assert gone.status_code == 404, gone.text


def _left(kind: str, site: Site) -> tuple[Any, str]:
    """A row of this kind, and the address of its list."""
    if kind == "PBX":
        return _pbx(site), "/pbx/"
    return Phone(id=uuid4(), site_id=site.id, name="Desk", ip_address="10.77.0.8"), "/phones/"


async def _listed(client: Any, url: str) -> list[str]:
    answer = await client.get(url)
    assert answer.status_code == 200, answer.text
    assert answer.json()["total"] == len(answer.json()["items"])
    return [row["id"] for row in answer.json()["items"]]


@pytest.mark.parametrize("kind", ["PBX", "phone"])
async def test_what_is_left_on_a_deleted_site_can_be_seen_and_deleted(lab, kind: str) -> None:
    """E645: as a gateway. It was on no page and every route answered 404."""
    row, url = _left(kind, lab.site)
    await lab.add(row)
    lab.site.deleted_at = NOW
    await lab.db.flush()
    one = f"{url.rstrip('/')}/{row.id}"
    async with lab.modules() as client:
        assert await _listed(client, url) == [str(row.id)]
        assert (await client.get(one)).status_code == 200

        # The record only: the box itself is not signed in to.
        if kind == "PBX":
            assert (await client.get(f"{one}/trunks")).status_code == 404
        else:
            assert (await client.get("/phones/stats")).json()["total"] == 1
            assert (await client.post(f"{one}/reboot")).status_code == 404

        gone = await client.delete(one)
        assert gone.status_code == 204, gone.text
        assert await _listed(client, url) == []


@pytest.mark.parametrize("kind", ["PBX", "phone"])
async def test_a_site_limited_account_does_not_see_what_is_left(lab, kind: str) -> None:
    row, url = _left(kind, lab.site)
    await lab.add(row)
    one = f"{url.rstrip('/')}/{row.id}"
    async with lab.modules(lab.site, limited=True) as client:
        assert await _listed(client, url) == [str(row.id)]
        lab.site.deleted_at = NOW
        await lab.db.flush()
        assert await _listed(client, url) == []
        assert (await client.get(one)).status_code == 404
        assert (await client.delete(one)).status_code == 404


async def test_a_phone_on_a_deleted_site_can_be_moved(lab) -> None:
    """E645."""
    phone, url = _left("phone", lab.site)
    await lab.add(phone)
    lab.site.deleted_at = NOW
    await lab.db.flush()
    async with lab.modules() as client:
        body = {"target_site_id": str(lab.site.id)}
        assert (await client.post(f"{url}{phone.id}/migrate", json=body)).status_code == 400
        body = {"target_site_id": str(lab.main.id)}
        moved = await client.post(f"{url}{phone.id}/migrate", json=body)
        assert moved.status_code == 200, moved.text
    await lab.db.refresh(phone)
    assert phone.site_id == lab.main.id
