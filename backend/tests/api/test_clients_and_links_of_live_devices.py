# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The network pages show what belongs to a device that is still there.

E1104: a deleted device keeps its client rows, and no sync marks them offline again. The
Clients page listed them as online for good, next to the summary that left them out.
E1106: the map answered with the links of a device to one it did not show, so the page
counted lines that it could not draw.
E1108: devices of one name had no order of their own, so a page could show one twice and
leave another out.

Real PostgreSQL and the real routes; no device is contacted.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import devices as device_routes
from app.api.v1.endpoints import network as net
from app.core.dependencies import CurrentUser
from app.models.core import Site
from app.models.devices import Device, DeviceClient
from app.modules.network.models import TopologyLink
from app.modules.network.service import NetworkClientService
from tests.account_helpers import account, organization


@pytest.fixture
async def world(db_session: Any) -> Any:
    org = await organization(db_session)
    here, there = [Site(id=uuid4(), organization_id=org.id, name=n, slug=uuid4().hex) for n in "ab"]
    db_session.add_all([here, there])
    await db_session.flush()
    admin = CurrentUser(await account(db_session, org, "org_admin"), permissions=["*"])
    limited = CurrentUser(
        await account(db_session, org, "site_admin"),
        permissions=["*"],
        accessible_site_ids={here.id},
    )

    async def device(name: str, site: Site = here, **fields: Any) -> Device:
        row = Device(name=name, site_id=site.id, device_type="switch", status="online", **fields)
        db_session.add(row)
        await db_session.flush()
        return row

    return SimpleNamespace(
        db=db_session, org=org, here=here, there=there, admin=admin, limited=limited, device=device
    )


async def _clients(w: Any, **asked: Any) -> Any:
    nothing = dict.fromkeys(("site_id", "connection_type", "status", "blocked", "search"))
    asked = {**nothing, "skip": 0, "limit": 100, **asked}
    return await net.list_clients(session=w.db, _user=w.admin, **asked)


async def test_the_clients_of_a_deleted_device_are_gone_with_it(world: Any) -> None:
    """E1104: the laptop below was listed twice, once at the switch that was deleted."""
    live = await world.device("sw")
    gone = await world.device("sw", deleted_at=datetime.now(UTC))
    kept, left = [
        DeviceClient(
            id=uuid4(),
            device_id=device.id,
            mac_address="02:00:00:00:00:09",
            is_online=True,
            last_seen=datetime.now(UTC),
        )
        for device in (live, gone)
    ]
    world.db.add_all([kept, left])
    await world.db.flush()

    for asked in ({}, {"status": "online"}, {"search": "02:00"}, {"site_id": str(world.here.id)}):
        page = await _clients(world, **asked)
        assert ([c.id for c in page.items], page.total) == ([str(kept.id)], 1), asked

    one = await net.get_client(str(kept.id), session=world.db, _user=world.admin)
    assert one.connected_device_id == str(live.id)
    with pytest.raises(HTTPException) as refused:
        await net.get_client(str(left.id), session=world.db, _user=world.admin)
    assert refused.value.status_code == 404

    # What an automation reads.
    service = NetworkClientService(world.db)
    rows, total = await service.list(world.org.id)
    assert ([row.id for row in rows], total) == ([kept.id], 1)
    assert (await service.get_stats(world.org.id))["online_clients"] == 1


async def test_a_link_is_between_two_devices_of_the_map(world: Any) -> None:
    """E1106: the links to the deleted switch and to the other site came along."""
    a, b = await world.device("a"), await world.device("b")
    elsewhere = await world.device("c", world.there)
    gone = await world.device("d", deleted_at=datetime.now(UTC))
    world.db.add_all(
        TopologyLink(source_device_id=source.id, target_device_id=target.id)
        for source, target in ((a, b), (a, gone), (gone, b), (elsewhere, a))
    )
    await world.db.flush()

    async def drawn(user: CurrentUser, site: Site | None = None) -> set[tuple[str, str]]:
        answer = await net.get_topology(
            site_id=str(site.id) if site else None, session=world.db, _user=user
        )
        names = {node.id: node.name for node in answer.nodes}
        return {(names.get(l.source, "?"), names.get(l.target, "?")) for l in answer.links}

    assert await drawn(world.admin) == {("a", "b"), ("c", "a")}
    assert await drawn(world.admin, world.here) == {("a", "b")}
    assert await drawn(world.limited) == {("a", "b")}


@pytest.mark.parametrize("route", ["devices", "network"])
async def test_devices_of_one_name_are_each_on_one_page(world: Any, route: str) -> None:
    """E1108: with the name alone, the database's own order decided at every page."""
    ids = sorted((uuid4() for _ in range(9)), reverse=True)
    for device_id in ids:
        await world.device("switch", id=device_id)

    async def page(number: int) -> list[UUID]:
        if route == "devices":
            answer = await device_routes.list_devices(
                current_user=world.admin, session=world.db, search=None, page=number, per_page=4
            )
        else:
            answer = await net.list_network_devices(
                site_id=None,
                device_type=None,
                status=None,
                skip=(number - 1) * 4,
                limit=4,
                session=world.db,
                _user=world.admin,
            )
        return [UUID(str(item.id)) for item in answer.items]

    assert [device_id for number in (1, 2, 3) for device_id in await page(number)] == sorted(ids)
