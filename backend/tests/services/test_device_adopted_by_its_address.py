# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A device that was adopted by its address alone, from the adoption on, over many scans.

An agent up to 1.0.4 finds no MAC address on a Debian server, so its hosts are adopted
without one. A later scan names a MAC at that address. If it is the device's own, refusing
it loses the device: its row is refused on every scan, and so is a new adoption. If it is
another machine's, that one would get the device's name and history.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import devices, discovery
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device, DeviceStatus, DiscoveredHost
from app.models.security_audit import AuditLogRecord
from app.schemas.devices import DeviceUpdate
from app.services.discovered_hosts import free_hosts_of, upsert_batch

HERE, THERE = "192.0.2.10", "192.0.2.77"
CAMERA, LAPTOP = "02:00:00:00:00:C1", "02:00:00:00:00:99"
WEEK, DAY, HOUR = timedelta(days=7), timedelta(days=1), timedelta(hours=1)


def ping(mac: str, ip: str = HERE) -> dict[str, Any]:
    """A scanner that knows the MAC address."""
    return {"ip_address": ip, "mac_address": mac, "discovered_via": "ping"}


def asks(mac: str, ip: str = HERE) -> dict[str, Any]:
    """The DHCP watcher: a client asks for an address, and may not get it."""
    return {"ip_address": ip, "mac_address": mac, "discovered_via": "dhcp"}


def ports(ip: str = HERE) -> dict[str, Any]:
    """A scanner that does not, as every one of agent 1.0.4 on Debian."""
    return {"ip_address": ip, "discovered_via": "tcp_port", "open_ports": [80]}


class _Network:
    """A site, and the scans and the days that go by."""

    def __init__(self, session: AsyncSession, site: Site, user: CurrentUser) -> None:
        self.session, self.site, self.user = session, site, user

    async def scan(self, *hosts: dict[str, Any], held_for: timedelta | None = None) -> None:
        """``held_for``: how long ago it was, when its agent could not send it at once."""
        held = {"seen_at": datetime.now(UTC) - held_for} if held_for else {}
        summary = await upsert_batch(
            self.session,
            site_id=self.site.id,
            organization_id=self.site.organization_id,
            discovered_by_agent_id=None,
            hosts=list(hosts),
            **held,
        )
        await self.session.commit()
        assert summary["skipped"] == 0

    async def _all(self, model: type) -> list[Any]:
        query = select(model).where(model.site_id == self.site.id, model.alive())
        return list(await self.session.scalars(query))

    async def goes_on(self, time: timedelta) -> None:
        """Nothing is seen for so long: a device goes offline after half an hour."""
        for row in await self._all(DiscoveredHost):
            row.first_seen -= time
            row.last_seen -= time
        for device in await self._all(Device):
            device.status = DeviceStatus.OFFLINE
        await self.session.commit()

    def _host(self, ip: str = HERE, mac: str | None = None, **more: Any) -> dict[str, Any]:
        host = {"ip_address": ip, "mac_address": mac, "name": "Front door"}
        return {**host, "site_id": self.site.id, **more}

    async def adopt(self, *host: str, **more: Any) -> Any:
        request = discovery.AdoptDeviceRequest(**self._host(*host, **more))
        return await discovery.adopt_device(request, self.user, self.session)

    async def adopt_in_bulk(self, *host: str, **more: Any) -> Any:
        """One host, by the request that takes many. The answer has the number that failed."""
        request = discovery.BulkAdoptRequest(devices=[self._host(*host, **more)])
        return await discovery.bulk_adopt_devices(request, self.user, self.session)

    async def device(self) -> Device:
        """The user's only device."""
        (device,) = await self._all(Device)
        await self.session.refresh(device)
        assert device.name == "Front door"
        return device

    async def is_online(self) -> bool:
        return (await self.device()).status == DeviceStatus.ONLINE

    async def online(self) -> list[str]:
        """The names of the devices that are, where the user has more than one."""
        devices = await self._all(Device)
        return sorted(device.name for device in devices if device.status == DeviceStatus.ONLINE)

    async def mac(self) -> str | None:
        """The MAC the device is known by."""
        device = await self.device()
        (row,) = [
            row for row in await self._all(DiscoveredHost) if row.adopted_device_id == device.id
        ]
        return row.mac_address

    async def to_adopt(self) -> list[tuple[str, str | None]]:
        """The hosts the user can adopt, by address and MAC."""
        hosts = await self._all(DiscoveredHost)
        listed = [(h.ip_address, h.mac_address) for h in hosts if not h.is_adopted]
        return sorted(listed, key=lambda host: (host[0], host[1] or ""))


@pytest_asyncio.fixture
async def net(db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch) -> _Network:
    monkeypatch.setattr("app.services.organization.OrganizationService._check_quota", AsyncMock())
    name = uuid4().hex[:8]
    org = Organization(name=f"net-{name}", slug=f"net-{name}")
    db_session.add(org)
    await db_session.flush()
    site = Site(organization_id=org.id, name="Lab", slug=f"lab-{name}")
    user = User(
        email=f"{name}@example.invalid",
        username=name,
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add_all([site, user])
    await db_session.flush()
    return _Network(db_session, site, CurrentUser(user=user, permissions=["*"]))


# ── The MAC is the device's own ─────────────────────────────────


@pytest.mark.parametrize("scan", [[ping(CAMERA), ports()], [ports(), ping(CAMERA)]])
async def test_a_weekly_scan_gives_its_first_mac_to_the_device(
    net: _Network, scan: list[dict[str, Any]]
) -> None:
    """The agent goes from 1.0.4 to 1.0.5 between two scans that are a week apart."""
    await net.scan(ports())
    await net.adopt()
    for _week in range(2):
        await net.goes_on(WEEK)
        await net.scan(ports())
        assert await net.is_online()

    for _week in range(3):
        await net.goes_on(WEEK)
        await net.scan(*scan)
        assert await net.is_online()
        assert (await net.mac(), await net.to_adopt()) == (CAMERA, [])


async def test_a_device_that_was_off_over_a_weekend_comes_back(net: _Network) -> None:
    await net.scan(ports(), ports(THERE))
    await net.adopt()
    await net.goes_on(DAY)
    await net.scan(ports(), ports(THERE))

    for _day in range(3):
        await net.goes_on(DAY)
        await net.scan(ping(LAPTOP, THERE), ports(THERE))
        assert not await net.is_online()

    for _day in range(2):
        await net.goes_on(DAY)
        await net.scan(ping(CAMERA), ping(LAPTOP, THERE), ports())
        assert await net.is_online()
        assert (await net.mac(), await net.to_adopt()) == (CAMERA, [(THERE, LAPTOP)])


async def test_a_lease_that_moved_before_the_adoption_is_the_same_device(net: _Network) -> None:
    """Its MAC was seen at the old address, and only its new address is known when it is
    adopted."""
    await net.scan(ping(CAMERA, THERE))
    await net.goes_on(DAY)
    await net.scan(ports())
    await net.adopt()

    for _day in range(2):
        await net.goes_on(DAY)
        await net.scan(ping(CAMERA), ports())
        assert await net.is_online()
        assert (await net.mac(), await net.to_adopt()) == (CAMERA, [])


async def test_a_lease_that_moves_away_and_back_is_the_same_device(net: _Network) -> None:
    """The first scan that names its MAC finds it elsewhere, and never at both addresses."""
    await net.scan(ports())
    await net.adopt()
    for _day in range(2):
        await net.goes_on(DAY)
        await net.scan(ping(CAMERA, THERE))
    await net.goes_on(DAY)

    await net.scan(ping(CAMERA), ports())

    assert await net.is_online()
    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [])


async def test_a_device_that_asked_for_another_address_first_is_the_device(net: _Network) -> None:
    """A client asks for the address it had in its last network, and gets this one."""
    await net.scan(ports())
    await net.adopt()
    await net.scan(asks(CAMERA, THERE), ports())
    await net.scan(asks(CAMERA))

    await net.scan(ping(CAMERA))

    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [])


@pytest.mark.parametrize("bulk", [False, True])
async def test_a_host_that_was_at_the_address_long_ago_does_not_block_it(
    net: _Network, bulk: bool
) -> None:
    await net.scan(ping(LAPTOP))
    await net.goes_on(4 * WEEK)
    await net.scan(ports())
    await (net.adopt_in_bulk() if bulk else net.adopt())
    assert await net.to_adopt() == [(HERE, LAPTOP)], "the device got the old host's row"

    await net.goes_on(HOUR)
    await net.scan(ping(CAMERA), ports())

    assert await net.is_online()
    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [(HERE, LAPTOP)])


@pytest.mark.parametrize("bulk", [False, True])
@pytest.mark.parametrize(("time", "left"), [(HOUR, []), (26 * HOUR, [(HERE, LAPTOP)])])
async def test_an_address_alone_does_not_take_the_row_of_an_old_host(
    net: _Network, bulk: bool, time: timedelta, left: list[tuple[str, str]]
) -> None:
    """No other host has the address, and its MAC was last seen there yesterday or before."""
    await net.scan(ping(LAPTOP))
    await net.goes_on(time)

    await (net.adopt_in_bulk() if bulk else net.adopt())

    assert await net.to_adopt() == left


@pytest.mark.parametrize("bulk", [False, True])
@pytest.mark.parametrize("before", [[ping(LAPTOP)], []])
async def test_a_device_nobody_saw_lately_is_found_by_the_next_scan(
    net: _Network, bulk: bool, before: list[dict[str, Any]]
) -> None:
    """The one host with the address was last seen there the day before, or there is none. The
    device had no row: it was offline half an hour later, for good."""
    await net.scan(*before)
    await net.goes_on(26 * HOUR)
    old = [(HERE, LAPTOP)] if before else []

    await (net.adopt_in_bulk() if bulk else net.adopt())

    assert (await net.mac(), await net.to_adopt()) == (None, old)
    await net.goes_on(HOUR)  # Such a device is online from the start (E550)
    for _day in range(2):
        assert not await net.is_online()
        await net.scan(ports())
        assert await net.is_online()
        await net.goes_on(DAY)
    await net.scan(ping(CAMERA), ports())
    assert await net.is_online()
    assert (await net.mac(), await net.to_adopt()) == (CAMERA, old)


async def test_a_host_known_elsewhere_that_asks_for_the_address_stays_there(net: _Network) -> None:
    """The laptop asks for the address it has at home. Its host went to that address, and it
    was noted as the machine that has it: the device was offline from then on."""
    await net.scan(ports(), ping(LAPTOP, THERE))
    await net.adopt()
    await net.goes_on(HOUR)

    await net.scan(asks(LAPTOP))

    assert (await net.mac(), await net.to_adopt()) == (None, [(THERE, LAPTOP)])
    assert "other_macs" not in (await net.device()).discovery_data
    await net.scan(ports())
    assert await net.is_online()


async def test_a_device_that_asks_for_its_new_address_was_not_seen_at_the_old_one(
    net: _Network,
) -> None:
    """Its MAC was seen at the old address the day before the adoption. Were the request a
    sighting there, the device would be another machine once it answers here."""
    await net.scan(ping(CAMERA, THERE))
    await net.goes_on(DAY)
    await net.scan(ports())
    await net.adopt()

    await net.scan(asks(CAMERA))
    await net.scan(ping(CAMERA))

    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [])


async def test_who_only_asks_for_the_address_does_not_block_it(net: _Network) -> None:
    """A laptop asks for it whenever it comes, for it has that address at home."""
    await net.scan(ports())
    await net.adopt()
    await net.scan(asks(LAPTOP))

    await net.scan(ping(CAMERA))

    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [(HERE, LAPTOP)])


# ── The MAC is another machine's ────────────────────────────────


@pytest.mark.parametrize("seen_again", [True, False])
async def test_a_laptop_takes_the_address_and_gives_it_back(
    net: _Network, seen_again: bool
) -> None:
    """The camera is switched off for days, and a laptop of the same network has its address
    in the meantime. Then the camera is back, and the laptop at its own address or away."""
    await net.scan(ports(), ping(LAPTOP, THERE))
    await net.adopt()
    await net.goes_on(DAY)
    await net.scan(ports(), ping(LAPTOP, THERE))

    for _day in range(3):
        await net.goes_on(DAY)
        await net.scan(ping(LAPTOP), ports())
        assert not await net.is_online(), "the laptop brought the camera back"
        assert (await net.mac(), await net.to_adopt()) == (None, [(HERE, LAPTOP)])

    await net.goes_on(HOUR)
    back = [ping(CAMERA), ports(), *([ping(LAPTOP, THERE)] if seen_again else [])]
    for _day in range(2):
        await net.scan(*back)
        assert await net.is_online()
        assert await net.mac() == CAMERA
        assert await net.to_adopt() == [(THERE if seen_again else HERE, LAPTOP)]
        await net.goes_on(DAY)


async def test_what_was_noted_of_another_machine_ends_with_its_stay(net: _Network) -> None:
    """The laptop left, and a scan that knows no MAC finds the camera at its address."""
    await net.scan(ports(), ping(LAPTOP, THERE))
    await net.adopt()
    await net.scan(ping(LAPTOP))
    assert (await net.device()).discovery_data["other_macs"] == [LAPTOP]
    await net.goes_on(HOUR)
    await net.scan(ping(LAPTOP, THERE))

    await net.goes_on(HOUR)
    await net.scan(ports())
    assert await net.is_online()
    assert "other_macs" not in (await net.device()).discovery_data

    await net.goes_on(HOUR)
    await net.scan(ping(CAMERA))
    assert await net.mac() == CAMERA


async def test_a_noted_machine_stays_noted_while_no_scan_names_a_mac(net: _Network) -> None:
    """After a day of port scans the laptop brought the camera back online."""
    await net.scan(ports(), ping(LAPTOP, THERE))
    await net.adopt()
    await net.goes_on(HOUR)
    await net.scan(ping(LAPTOP))

    for _day in range(3):
        await net.goes_on(DAY)
        await net.scan(ports())
        assert not await net.is_online()

    await net.scan(ping(CAMERA))
    assert await net.is_online()
    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [(HERE, LAPTOP)])


async def test_another_device_of_the_user_at_the_address_is_another_machine(
    net: _Network,
) -> None:
    """The camera is dead, and weeks later its address goes to a printer the user has too."""
    await net.scan(ports())
    await net.adopt()
    await net.goes_on(WEEK)
    await net.scan(ping(LAPTOP, THERE))
    await net.adopt(THERE, LAPTOP, name="Printer")

    for _day in range(3):
        await net.goes_on(DAY)
        await net.scan(ping(LAPTOP), ports())
        assert await net.online() == ["Printer"], "the printer brought the camera back"
    await net.goes_on(2 * DAY)
    await net.scan(ports())
    assert await net.online() == []


async def test_a_report_of_yesterday_moves_no_device(net: _Network) -> None:
    """Review of the fifth round, point 3: the camera had another address when the agent
    lost its connection. Its host went back there, among those that can be adopted."""
    await net.scan(ping(CAMERA))
    await net.adopt(HERE, CAMERA)

    await net.scan(ping(CAMERA, THERE), held_for=DAY)

    (host,) = await net._all(DiscoveredHost)
    assert (host.ip_address, await net.to_adopt()) == (HERE, [])


async def test_the_note_leaves_what_another_writer_put_beside_it(net: _Network) -> None:
    """Review of the fifth round, point 8: the note is in one JSON value with other marks,
    and was written with what the session had read before."""
    await net.scan(ports(), ping(LAPTOP, THERE))
    await net.adopt()
    device = await net.device()
    marked = {**(device.discovery_data or {}), "site_assigned": True}
    await net.session.execute(
        update(Device)
        .where(Device.id == device.id)
        .values(discovery_data=marked)
        .execution_options(synchronize_session=False)
    )

    await net.scan(ping(LAPTOP))

    data = (await net.device()).discovery_data
    assert (data["other_macs"], data["site_assigned"]) == ([LAPTOP], True)


# ── The user says which one it is ───────────────────────────────


async def test_the_user_gives_the_device_back_what_an_unknown_laptop_took(net: _Network) -> None:
    """Nothing tells a laptop that was never seen before from the camera that was off, so it
    gets the device. The camera is a new host then, and its address is taken."""
    await net.scan(ports())
    device_id = (await net.adopt()).device_id
    await net.goes_on(3 * DAY)
    await net.scan(ping(LAPTOP), ports())
    assert await net.mac() == LAPTOP
    await net.goes_on(DAY)
    await net.scan(ping(LAPTOP, THERE), ping(CAMERA), ports())
    assert await net.to_adopt() == [(HERE, CAMERA), (THERE, LAPTOP)]

    with pytest.raises(HTTPException) as refused:
        await net.adopt(HERE, CAMERA)
    assert refused.value.status_code == 409
    assert "Front door" in refused.value.detail and CAMERA in refused.value.detail
    assert await net.mac() == LAPTOP, "changed before the user confirmed"

    answer = await net.adopt(HERE, CAMERA, same_device=True)

    assert (answer.device_id, answer.name) == (device_id, "Front door")
    assert (await net.device()).mac_address == CAMERA
    for _day in range(2):
        await net.goes_on(DAY)
        await net.scan(ping(LAPTOP, THERE), ports(THERE))
        assert not await net.is_online(), "the laptop is still the device"
        await net.scan(ping(CAMERA), ports())
        assert await net.is_online()
        assert (await net.mac(), await net.to_adopt()) == (CAMERA, [(THERE, LAPTOP)])


async def test_the_user_ends_what_was_noted_wrongly(net: _Network) -> None:
    """A server with two addresses has one MAC: each scan sees it at the other one too."""
    await net.scan(ports(), ping(CAMERA, THERE))
    await net.adopt()
    await net.goes_on(HOUR)
    await net.scan(ping(CAMERA))
    assert (await net.mac(), await net.to_adopt()) == (None, [(HERE, CAMERA)])

    await net.adopt(HERE, CAMERA, same_device=True)

    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [])
    assert "other_macs" not in (await net.device()).discovery_data
    for _day in range(2):
        await net.goes_on(DAY)
        await net.scan(ping(CAMERA), ports(), ping(CAMERA, THERE))
        assert await net.is_online()
        assert (await net.mac(), await net.to_adopt()) == (CAMERA, [])


async def _refused(net: _Network, *host: str, status: int = 409, **request: Any) -> str:
    with pytest.raises(HTTPException) as refused:
        await net.adopt(*host, **{"same_device": True, **request})
    assert refused.value.status_code == status, refused.value.detail
    return refused.value.detail


async def test_the_user_can_say_so_only_of_a_host_at_the_devices_address(net: _Network) -> None:
    await net.scan(ports(), ping(LAPTOP, THERE))
    assert "any more" in await _refused(net, HERE, LAPTOP)  # There is no device yet
    await net.adopt()

    # One at another address is not meant.
    await _refused(net, HERE, LAPTOP)

    assert ((await net.device()).mac_address, await net.mac()) == (None, None)


async def test_the_user_says_so_of_a_mac_and_not_of_an_address(net: _Network) -> None:
    """Without the MAC the camera got the one that was seen at its address last."""
    await net.scan(ports(), ping(LAPTOP, THERE))
    await net.adopt()
    await net.scan(ping(LAPTOP))

    assert "mac_address" in await _refused(net, status=400)

    assert ((await net.device()).mac_address, await net.mac()) == (None, None)


async def test_a_device_that_has_a_mac_keeps_it(net: _Network) -> None:
    """The camera is off, and a laptop has its address now. Confirmed by mistake, the laptop
    became the camera, and nothing gave the camera its MAC back."""
    await net.scan(ping(CAMERA))
    await net.adopt(HERE, CAMERA)
    await net.goes_on(DAY)
    await net.scan(ping(LAPTOP))

    for confirmed in (False, True):
        why = await _refused(net, HERE, LAPTOP, same_device=confirmed)
        assert "Front door" in why and CAMERA in why and "same_device" not in why

    assert ((await net.device()).mac_address, await net.mac()) == (CAMERA, CAMERA)
    assert await net.to_adopt() == [(HERE, LAPTOP)]


async def _of_a_source(net: _Network, module: bool) -> None:
    """The device is a module's, or a controller's."""
    if module:
        (await net.device()).external_id = f"voip_phone:{uuid4()}"
        await net.session.commit()
        return
    controller = Controller(
        site_id=net.site.id, name="c", controller_type="omada", host="192.0.2.1", port=443
    )
    net.session.add(controller)
    await net.session.flush()
    (await net.device()).controller_id = controller.id
    await net.session.commit()


async def _changes(net: _Network) -> list[AuditLogRecord]:
    """What the audit log has of the user's only device."""
    device = await net.device()
    return list(
        await net.session.scalars(
            select(AuditLogRecord).where(AuditLogRecord.resource_id == str(device.id))
        )
    )


async def _why_not(net: _Network, bulk: bool, *host: str) -> str:
    """The reason against an adoption without the user's word that it is a known device."""
    if not bulk:
        return await _refused(net, *host, same_device=False)
    answer = await net.adopt_in_bulk(*host)
    assert (answer.succeeded, answer.failed) == (0, 1)
    return str(answer.results[0]["error"])


@pytest.mark.parametrize("bulk", [False, True])
async def test_a_device_moves_when_the_user_says_so(net: _Network, bulk: bool) -> None:
    """The camera's lease moved, and a laptop has its old address now. The laptop can be
    adopted once the user has said where the camera is."""
    await net.scan(ping(CAMERA))
    device_id = (await net.adopt(HERE, CAMERA)).device_id
    await net.goes_on(DAY)

    for _scan in range(2):
        await net.scan(ping(CAMERA, THERE), ping(LAPTOP))
        assert (await net.device()).ip_address == HERE
        assert await net.is_online()
        assert await net.to_adopt() == [(HERE, LAPTOP), (THERE, CAMERA)]
    assert await _changes(net) == []

    what_changes = f"this changes the IP address of Front door from {HERE} to {THERE}"
    why = await _why_not(net, bulk, HERE, LAPTOP)
    assert f"Front door was seen at {THERE}. If it has moved there, adopt that host" in why
    assert f"with the device_id {device_id} first, then this one: {what_changes}" in why
    for host in ((THERE, CAMERA), (THERE,)):
        why = await _why_not(net, bulk, *host)
        assert "Front door already has" in why
        assert f"adopt it with the device_id {device_id}: {what_changes}" in why
        assert "Leave it as it is when the device has both addresses" in why
    assert [device.id for device in await net._all(Device)] == [device_id]

    await net.adopt(THERE, CAMERA, device_id=device_id)

    for _scan in range(2):
        device = await net.device()
        assert (device.ip_address, device.mac_address) == (THERE, CAMERA)
        assert (await net.mac(), await net.to_adopt()) == (CAMERA, [(HERE, LAPTOP)])
        await net.goes_on(DAY)
        await net.scan(ping(CAMERA, THERE), ping(LAPTOP))
        assert await net.is_online()
    await (net.adopt_in_bulk if bulk else net.adopt)(HERE, LAPTOP, name="Laptop")
    assert await net.to_adopt() == []


PLACES = ["192.0.2.11", "192.0.2.12", "192.0.2.13"]


@pytest.mark.parametrize("many", [2, 3])
@pytest.mark.parametrize("by_mac", [True, False])
async def test_devices_that_changed_places_are_corrected_one_after_the_other(
    net: _Network, many: int, by_mac: bool
) -> None:
    """Each of them was to be corrected after the one that has its address."""
    macs = [f"02:00:00:00:00:0{n}" for n in range(many)]
    now = [*PLACES[1:many], PLACES[0]]
    ids = []
    for n, (mac, place) in enumerate(zip(macs, PLACES, strict=False)):
        await net.scan(ping(mac, place))
        host = (place, mac) if by_mac else (place,)
        ids.append((await net.adopt(*host, name=f"Device {n}")).device_id)
    await net.goes_on(DAY)
    moved = [ping(mac, place) for mac, place in zip(macs, now, strict=True)]
    await net.scan(*moved)
    assert await net.to_adopt() == sorted(zip(now, macs, strict=True))

    for n, (mac, place) in enumerate(zip(macs, now, strict=True)):
        for bulk in (False, True) if by_mac else ():
            why = await _why_not(net, bulk, place, mac)
            assert f"device_id {ids[n]}" in why and "first" not in why
        answer = await net.adopt(place, mac, device_id=ids[n])
        still = f"Device {n + 1} still has that IP address: correct it there too"
        assert (still in answer.message) == (n + 1 < many)

    stored = {device.id: device for device in await net._all(Device)}
    assert [stored[one].ip_address for one in ids] == now
    assert [stored[one].mac_address for one in ids] == macs
    assert await net.to_adopt() == []
    await net.goes_on(DAY)
    await net.scan(*moved)
    assert len(await net.online()) == many
    assert await net.to_adopt() == []


@pytest.mark.parametrize("module", [False, True])
async def test_the_address_of_a_controllers_device_is_corrected_where_it_comes_from(
    net: _Network, module: bool
) -> None:
    """The user was told to correct it too, which the device's page refuses."""
    await net.scan(ports(THERE))
    await net.adopt(THERE)
    await _of_a_source(net, module)
    (await net.device()).name = "Phone"
    await net.session.commit()
    await net.scan(ping(CAMERA))
    device_id = (await net.adopt(HERE, CAMERA)).device_id
    await net.goes_on(DAY)
    await net.scan(ping(CAMERA, THERE))

    said = (await net.adopt(THERE, CAMERA, device_id=device_id)).message

    assert "Phone still has that IP address" in said and "correct it there" not in said
    assert "its controller or its module" in said


async def test_a_new_machine_where_a_device_was_seen_once_is_a_host(net: _Network) -> None:
    """The camera was there for a day. What answers there now stayed hidden behind it."""
    await net.scan(ping(CAMERA))
    await net.adopt(HERE, CAMERA)
    await net.scan(ping(CAMERA, THERE))
    await net.goes_on(2 * DAY)

    await net.scan(ports(THERE))

    assert await net.to_adopt() == [(THERE, None), (THERE, CAMERA)]


async def test_an_address_of_the_other_kind_says_nothing_of_a_move(net: _Network) -> None:
    """The camera is still not where the user knows it, and its host was hidden again."""
    await net.scan(ping(CAMERA))
    await net.adopt(HERE, CAMERA)
    await net.scan(ping(CAMERA, THERE))

    await net.scan(ping(CAMERA, "2001:db8::10"))

    assert await net.to_adopt() == [("2001:db8::10", CAMERA)]
    await net.scan(ping(CAMERA))
    assert await net.to_adopt() == []


# ── The user corrects the address ───────────────────────────────


async def _corrected(net: _Network, ip_address: str) -> Device:
    """What the user enters on the page of the front door."""
    (device,) = [device for device in await net._all(Device) if device.name == "Front door"]
    change = DeviceUpdate(ip_address=ip_address)
    return await devices.update_device(device.id, change, net.user, net.session)


async def _not_corrected(net: _Network, ip_address: str, status: int = 409) -> str:
    before = [(device.name, device.ip_address) for device in await net._all(Device)]
    with pytest.raises(HTTPException) as refused:
        await _corrected(net, ip_address)
    assert refused.value.status_code == status, refused.value.detail
    assert [(device.name, device.ip_address) for device in await net._all(Device)] == before
    assert await _changes(net) == []
    return refused.value.detail


async def test_the_user_corrects_the_address_of_a_device_nobody_saw(net: _Network) -> None:
    """The refusal told them to change it, which no page and no request could do."""
    await net.scan(ping(CAMERA))
    await net.adopt(HERE, CAMERA)
    await net.scan(ping(LAPTOP))
    for bulk in (False, True):
        assert "Change the IP address of Front door" in await _why_not(net, bulk, HERE, LAPTOP)

    assert (await _corrected(net, THERE)).ip_address == THERE

    (entry,) = await _changes(net)
    assert (entry.action, entry.resource_type) == ("update", "device")
    assert (entry.actor_id, entry.site_id) == (str(net.user.id), net.site.id)
    assert entry.previous_state == {"ip_address": HERE}
    assert entry.new_state == {"ip_address": THERE}
    await net.scan(ping(CAMERA, THERE), ping(LAPTOP))
    assert await net.is_online()
    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [(HERE, LAPTOP)])
    await net.adopt(HERE, LAPTOP, name="Laptop")
    assert await net.to_adopt() == []


async def test_a_device_known_by_its_address_alone_is_known_by_the_new_one(net: _Network) -> None:
    """The next machine at the old address was the device otherwise."""
    await net.scan(ports())
    await net.adopt()
    await net.goes_on(DAY)
    await net.scan(ports(THERE))
    assert await net.to_adopt() == [(THERE, None)]

    await _corrected(net, THERE)

    assert await net.to_adopt() == []
    await net.scan(ping(LAPTOP))
    assert not await net.is_online()
    assert await net.to_adopt() == [(HERE, LAPTOP)]
    await net.scan(ping(CAMERA, THERE))
    assert await net.is_online()
    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [(HERE, LAPTOP)])


@pytest.mark.parametrize("own", [True, False])
async def test_a_device_whose_mac_was_seen_is_known_by_the_new_address(
    net: _Network, own: bool
) -> None:
    """Only its MAC address was looked for there. Its host stayed the one at the old address,
    where any machine kept it online, and the one at the new address could not be adopted."""
    await net.scan(ping(CAMERA) if own else ports())
    await net.adopt(HERE, *([CAMERA] if own else []))
    await net.scan(ping(CAMERA), ports(THERE))
    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [(THERE, None)])

    await _corrected(net, THERE)

    assert await net.to_adopt() == []
    await net.goes_on(HOUR)
    await net.scan(ports())
    assert not await net.is_online(), "it was seen where it is not any more"
    assert await net.to_adopt() == [(HERE, None)]
    await net.scan(ports(THERE))
    assert await net.is_online()
    await net.scan(ping(CAMERA, THERE))
    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [(HERE, None)])
    await net.adopt(HERE, name="Printer")
    assert await net.to_adopt() == []
    await _finds_both(net, "Front door", here="Printer")


async def test_the_mac_at_the_old_address_is_another_machine(net: _Network) -> None:
    """If a scan finds it there after the correction. Until then it may be the device's, and
    "adopt all" must not make a second one of it."""
    await net.scan(ports())
    await net.adopt()
    await net.scan(ping(LAPTOP))
    await _corrected(net, THERE)
    assert await net.to_adopt() == []

    await net.goes_on(HOUR)
    await net.scan(ping(LAPTOP))

    assert await net.to_adopt() == [(HERE, LAPTOP)]
    assert not await net.is_online()
    await net.adopt_in_bulk(HERE, LAPTOP, name="Laptop")
    await net.scan(ping(CAMERA, THERE))
    assert await net.online() == ["Front door", "Laptop"]


async def test_a_device_gets_an_address_of_the_other_kind(net: _Network) -> None:
    """Its host at the IPv4 address is still its own, and it is found by both."""
    await net.scan(ping(CAMERA))
    await net.adopt(HERE, CAMERA)

    await _corrected(net, "2001:db8::10")

    for scan in (ports("2001:db8::10"), ping(CAMERA), ping(CAMERA, "2001:db8::10")):
        await net.goes_on(DAY)
        await net.scan(scan)
        assert await net.is_online()
        assert await net.to_adopt() == []


async def test_the_host_at_the_corrected_address_is_the_device_at_once(net: _Network) -> None:
    await net.scan(ping(CAMERA))
    await net.adopt(HERE, CAMERA)
    await net.scan(ping(CAMERA, THERE))
    assert await net.to_adopt() == [(THERE, CAMERA)]

    await _corrected(net, THERE)

    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [])


@pytest.mark.parametrize("module", [False, True])
async def test_a_controllers_device_gets_no_other_address(net: _Network, module: bool) -> None:
    await net.scan(ports())
    await net.adopt()
    await _of_a_source(net, module)

    assert "from its controller or its module" in await _not_corrected(net, THERE)

    assert (await _corrected(net, HERE)).ip_address == HERE, "a page may send what it has"


async def test_the_address_of_another_device_is_not_entered(net: _Network) -> None:
    await net.scan(ports())
    device_id = (await net.adopt()).device_id
    net.session.add(
        Device(name="Printer", site_id=net.site.id, ip_address=THERE, device_type="other")
    )
    await net.session.commit()
    with pytest.raises(HTTPException) as refused:
        await _corrected(net, THERE)

    assert refused.value.status_code == 409
    assert "Printer" in refused.value.detail and f"device_id {device_id}" in refused.value.detail
    await _phone_elsewhere(net, LAPTOP)  # It has the address HERE, in another site
    assert (await _corrected(net, "192.0.2.79")).ip_address == "192.0.2.79"
    assert (await _corrected(net, HERE)).ip_address == HERE


async def test_who_may_not_change_devices_corrects_no_address(net: _Network) -> None:
    await net.scan(ports())
    await net.adopt()
    net.user = CurrentUser(net.user.user, ["device:read"], scoped=True)

    assert "device update" in await _not_corrected(net, THERE, status=403)


@pytest.mark.parametrize(
    "entered",
    [None, "", "cam.lan", "192.0.2.0/24", "192.0.2.300", "127.0.0.1", "0.0.0.0", "169.254.169.254"],
)
def test_only_an_address_a_device_can_have_is_taken(entered: str | None) -> None:
    with pytest.raises(ValidationError):
        DeviceUpdate(ip_address=entered)


def test_an_address_is_kept_in_one_spelling() -> None:
    assert DeviceUpdate(ip_address=" 192.0.2.10 ").ip_address == HERE
    assert DeviceUpdate(ip_address="2001:DB8:0::10").ip_address == "2001:db8::10"


@pytest.mark.parametrize(
    ("by_hand", "entered"), [(False, HERE), (True, HERE), (True, "cam.lan"), (True, None)]
)
async def test_a_device_nobody_saw_is_found_elsewhere(
    net: _Network, by_hand: bool, entered: str | None
) -> None:
    """It has no host yet that is linked to it, or one with its address alone."""
    if by_hand:
        device = Device(name="Front door", site_id=net.site.id, device_type="camera")
        device.ip_address, device.mac_address = entered, CAMERA.lower()
        net.session.add(device)
        await net.session.commit()
    else:
        await net.adopt(HERE, CAMERA)
    device_id = (await net.device()).id

    await net.scan(ping(CAMERA, THERE))

    assert (await net.device()).ip_address == entered
    assert await net.to_adopt() == [(THERE, CAMERA)]
    for bulk in (False, True):
        assert f"with the device_id {device_id}" in await _why_not(net, bulk, THERE, CAMERA)
    await net.adopt(THERE, CAMERA, device_id=device_id)
    await net.scan(ping(CAMERA, THERE))
    assert (await net.device()).ip_address == THERE
    assert await net.is_online()
    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [])


@pytest.mark.parametrize(
    ("scan", "found"),
    [
        ([ping(CAMERA, THERE)], [(THERE, CAMERA)]),  # A router, in the next network
        ([ping(CAMERA), ping(CAMERA, THERE)], []),
        ([ping(CAMERA, THERE), ping(CAMERA)], []),
        ([ping(CAMERA, THERE), ping(CAMERA, "192.0.2.78")], [("192.0.2.78", CAMERA)]),
        ([ping(CAMERA, "2001:db8::10")], []),  # It has one of each kind
        ([asks(CAMERA, THERE)], []),
        ([ports(THERE)], [(THERE, None)]),
    ],
)
async def test_no_scan_changes_the_address_of_a_device(
    net: _Network, scan: list[dict[str, Any]], found: list[tuple[str, str | None]]
) -> None:
    """Agents name one address of each MAC, now this one and now that one."""
    await net.scan(ping(CAMERA))
    await net.adopt(HERE, CAMERA)

    for _day in range(2):
        await net.goes_on(HOUR)
        await net.scan(*scan)
        assert ((await net.device()).ip_address, await net.to_adopt()) == (HERE, found)
        await net.scan(ping(CAMERA))
        assert await net.is_online()
        assert CAMERA not in [mac for _ip, mac in await net.to_adopt()]
    assert await _changes(net) == []


@pytest.mark.parametrize("module", [False, True])
async def test_a_controllers_device_keeps_the_address_it_says(net: _Network, module: bool) -> None:
    await net.scan(ping(CAMERA))
    await net.adopt(HERE, CAMERA)
    await _of_a_source(net, module)

    await net.scan(ping(CAMERA, THERE))

    assert ((await net.device()).ip_address, await net.to_adopt()) == (HERE, [])
    for bulk in (False, True):
        why = await _why_not(net, bulk, THERE, CAMERA)
        assert "Front door" in why and "device_id" not in why


async def test_a_mac_that_two_devices_have_is_neither_of_them(net: _Network) -> None:
    await net.scan(ping(CAMERA))
    device_id = (await net.adopt(HERE, CAMERA)).device_id
    await _phone_elsewhere(net, "0200.0000.00c1")

    await net.scan(ping(CAMERA, THERE))

    assert "Another device" in await _why_not(net, False, THERE, CAMERA)
    assert "Another device" in await _refused(net, THERE, CAMERA, device_id=device_id)
    await net.session.refresh(net.site)
    assert (await net.device()).ip_address == HERE


async def test_the_host_of_a_device_that_was_deleted_elsewhere_is_free(net: _Network) -> None:
    """It was seen at another address, and the user deleted the device there and then."""
    await net.scan(ping(CAMERA))
    await net.adopt(HERE, CAMERA)
    await net.scan(ping(CAMERA, THERE))
    device = await net.device()
    await free_hosts_of(net.session, device.id)
    device.deleted_at = datetime.now(UTC)
    await net.session.commit()

    await net.adopt(THERE, CAMERA)

    assert ((await net.device()).ip_address, await net.to_adopt()) == (THERE, [])


async def _left_its_address(net: _Network) -> Any:
    """The front door was adopted by its address alone. The one MAC that was seen there is
    seen elsewhere now: its lease moved, or that was another machine."""
    await net.scan(ports())
    device_id = (await net.adopt()).device_id
    await net.scan(ping(CAMERA))
    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [])
    await net.goes_on(DAY)
    await net.scan(ping(CAMERA, THERE))
    device = await net.device()
    assert (device.ip_address, device.mac_address) == (HERE, None)
    assert await net.to_adopt() == [(THERE, CAMERA)]
    return device_id


@pytest.mark.parametrize("it_is", [CAMERA, LAPTOP])
async def test_only_the_user_knows_which_one_was_adopted_by_its_address(
    net: _Network, it_is: str
) -> None:
    """The camera was hidden as the device it may be, could not be confirmed as that, and the
    laptop at the old address was only told to become the device itself."""
    device_id = await _left_its_address(net)
    await net.scan(ping(CAMERA, THERE), ping(LAPTOP))
    assert await net.to_adopt() == [(HERE, LAPTOP), (THERE, CAMERA)]

    for bulk in (False, True):
        why = await _why_not(net, bulk, HERE, LAPTOP)
        assert f"adopt it with same_device to give the device the MAC address {LAPTOP}" in why
        assert f"If Front door is the host {CAMERA} at {THERE}, adopt that host" in why
        assert f"with the device_id {device_id} first" in why
    if it_is == CAMERA:
        await net.adopt(THERE, CAMERA, device_id=device_id)
    else:
        await net.adopt(HERE, LAPTOP, same_device=True)

    where, other = {CAMERA: (THERE, (HERE, LAPTOP)), LAPTOP: (HERE, (THERE, CAMERA))}[it_is]
    for _day in range(2):
        device = await net.device()
        assert (device.id, device.ip_address, device.mac_address) == (device_id, where, it_is)
        assert (await net.mac(), await net.to_adopt()) == (it_is, [other])
        await net.goes_on(DAY)
        await net.scan(ping(*reversed(other)))
        assert not await net.is_online(), "the other one is still the device"
        await net.scan(ping(it_is, where))
        assert await net.is_online()
    await net.adopt(*other, name="The other one")
    assert await net.to_adopt() == []


async def test_a_host_without_a_mac_at_the_old_address_is_told_where_the_device_may_be(
    net: _Network,
) -> None:
    device_id = await _left_its_address(net)
    await net.scan(ports())

    for bulk in (False, True):
        why = await _why_not(net, bulk, HERE)
        assert f"{CAMERA} at {THERE}" in why and f"device_id {device_id}" in why
        assert "same_device" not in why, "that needs a MAC address"


async def _finds_both(net: _Network, there: str, here: str = "Front door") -> None:
    """Each device is online when its own host is seen, and only then."""
    for _day in range(2):
        for scan, online in ((ping(CAMERA, THERE), [there]), (ports(), [here])):
            await net.goes_on(DAY)
            await net.scan(scan)
            assert await net.online() == online


@pytest.mark.parametrize("host", [(THERE, CAMERA), (THERE,)])
async def test_what_left_the_address_of_a_device_may_be_another_machine(
    net: _Network, host: tuple[str, ...]
) -> None:
    """The front door had no host any more then, and stayed offline for good."""
    await _left_its_address(net)

    await net.adopt(*host, name="Printer")

    addresses = {device.name: device.ip_address for device in await net._all(Device)}
    assert addresses == {"Front door": HERE, "Printer": THERE}
    assert await net.to_adopt() == []
    await _finds_both(net, "Printer")


@pytest.mark.parametrize("host", [(THERE, CAMERA), (THERE,)])
async def test_many_at_once_make_no_second_device_of_one_that_moved(
    net: _Network, host: tuple[str, ...]
) -> None:
    """To adopt all does not ask which one it is, and made a second device of the front door."""
    device_id = await _left_its_address(net)

    why = await _why_not(net, True, *host)

    assert "This host may be Front door at a new address" in why
    assert f"device_id {device_id}" in why and f"from {HERE} to {THERE}" in why
    assert (await net.mac(), await net.to_adopt()) == (CAMERA, [(THERE, CAMERA)])
    await net.adopt(THERE, CAMERA, device_id=device_id)
    assert ((await net.device()).ip_address, await net.to_adopt()) == (THERE, [])


async def test_the_host_of_a_device_that_is_gone_is_adopted_with_many(net: _Network) -> None:
    """Deleted by a version that left its host linked."""
    await _left_its_address(net)
    (await net.device()).deleted_at = datetime.now(UTC)
    await net.session.commit()

    assert (await net.adopt_in_bulk(THERE, CAMERA)).succeeded == 1

    assert ((await net.device()).ip_address, await net.to_adopt()) == (THERE, [])


async def test_what_left_the_address_of_a_device_may_be_another_device(net: _Network) -> None:
    """One that the user has at the new address, adopted by that address alone as well."""
    await net.scan(ports(THERE))
    await net.adopt(THERE)
    (await net.device()).name = "Printer"
    await net.session.commit()
    await net.scan(ports())
    await net.adopt()
    await net.scan(ping(CAMERA))
    await net.goes_on(HOUR)
    await net.scan(ping(CAMERA, THERE))
    assert await net.to_adopt() == [(THERE, CAMERA)]

    assert (await net.adopt(THERE, CAMERA, same_device=True)).name == "Printer"

    assert await net.to_adopt() == []
    await _finds_both(net, "Printer")


async def test_the_user_names_the_device_that_came_back_elsewhere(net: _Network) -> None:
    """A new phone got the camera's old lease and with it, for nothing tells them apart, the
    camera's row. The camera comes back at another address, where the user has no device."""
    await net.scan(ports())
    device_id = (await net.adopt()).device_id
    await net.goes_on(3 * DAY)
    await net.scan(ping(LAPTOP), ports())
    assert await net.mac() == LAPTOP
    await net.goes_on(DAY)
    await net.scan(ping(LAPTOP), ping(CAMERA, THERE))

    answer = await net.adopt(THERE, CAMERA, device_id=device_id)

    device = await net.device()
    assert (answer.device_id, answer.name) == (device_id, "Front door")
    assert (device.mac_address, device.ip_address) == (CAMERA, THERE)
    for _day in range(2):
        await net.goes_on(DAY)
        await net.scan(ping(LAPTOP), ports())
        assert not await net.is_online(), "the phone is still the device"
        await net.scan(ping(CAMERA, THERE), ports(THERE))
        assert await net.is_online()
        assert (await net.mac(), await net.to_adopt()) == (CAMERA, [(HERE, LAPTOP)])

    (entry,) = await _changes(net)
    assert (entry.action, entry.resource_type) == ("update", "device")
    assert (entry.actor_id, entry.site_id) == (str(net.user.id), net.site.id)
    assert entry.previous_state == {"mac_address": None, "ip_address": HERE}
    assert entry.new_state == {"mac_address": CAMERA, "ip_address": THERE}


@pytest.mark.parametrize("named", [True, False])
async def test_who_may_not_change_devices_cannot_say_so(net: _Network, named: bool) -> None:
    """An API key that may only adopt hosts changed a device that exists."""
    await net.scan(ports(), ping(CAMERA, THERE))
    device_id = (await net.adopt()).device_id
    await net.scan(ping(CAMERA))
    one = {"device_id": device_id} if named else {}
    may_change, net.user = net.user, CurrentUser(net.user.user, ["discovery:write"], scoped=True)

    assert "device update" in await _refused(net, HERE, CAMERA, status=403, **one)

    assert ((await net.device()).mac_address, await net.to_adopt()) == (None, [(HERE, CAMERA)])
    net.user = may_change
    await net.adopt(HERE, CAMERA, **{"same_device": True, **one})
    assert (await net.device()).mac_address == CAMERA


async def test_the_device_that_is_named_is_one_of_the_site(net: _Network) -> None:
    await net.scan(ping(CAMERA))
    site = Site(organization_id=net.site.organization_id, name="B", slug=f"b-{uuid4().hex[:6]}")
    net.session.add(site)
    await net.session.flush()
    elsewhere = Device(name="PC", site_id=site.id, ip_address=HERE, device_type="other")
    net.session.add(elsewhere)
    await net.session.commit()

    for device_id in (elsewhere.id, uuid4()):
        await _refused(net, HERE, CAMERA, device_id=device_id, status=404)

    assert await net.to_adopt() == [(HERE, CAMERA)]


async def test_the_address_of_another_device_is_not_given_to_the_one_named(net: _Network) -> None:
    await net.scan(ports(), ports(THERE))
    device_id = (await net.adopt()).device_id
    await net.adopt(THERE, name="Printer")
    # What takes the printer's address is a host of its own: the printer has a MAC.
    (printer,) = [device for device in await net._all(Device) if device.name == "Printer"]
    printer.mac_address = LAPTOP
    await net.scan(ping(CAMERA, THERE))

    assert "Printer" in await _refused(net, THERE, CAMERA, device_id=device_id)


async def test_of_two_devices_with_one_address_the_user_names_one(net: _Network) -> None:
    """The adoption of any host at that address ended in an error 500."""
    await net.scan(ports(), ping(CAMERA, THERE))
    device_id = (await net.adopt()).device_id
    net.session.add(
        Device(name="Printer", site_id=net.site.id, ip_address=HERE, device_type="other")
    )
    await net.scan(ping(CAMERA))

    assert "device_id" in await _refused(net, HERE, CAMERA, same_device=False)
    assert "Printer" in await _refused(net, HERE, CAMERA)
    assert (await net.adopt_in_bulk(HERE, CAMERA)).results[0]["error"].startswith("Device already")
    answer = await net.adopt(HERE, CAMERA, device_id=device_id)

    assert (answer.device_id, answer.name) == (device_id, "Front door")


@pytest.mark.parametrize("module", [False, True])
async def test_a_controllers_device_keeps_the_mac_it_says(net: _Network, module: bool) -> None:
    """So does a module's phone or recorder: the next sync wrote its own MAC again."""
    await net.scan(ports(), ping(LAPTOP, THERE))
    await net.adopt()
    await _of_a_source(net, module)
    await net.scan(ping(LAPTOP))

    assert "same_device" not in await _refused(net, HERE, LAPTOP, same_device=False)
    assert "same_device" not in await _refused(net, HERE, LAPTOP)

    assert (await net.device()).mac_address is None


async def _phone_elsewhere(net: _Network, mac: str) -> None:
    """A device in another site that has this MAC."""
    site = Site(organization_id=net.site.organization_id, name="B", slug=f"b-{uuid4().hex[:6]}")
    net.session.add(site)
    await net.session.flush()
    net.session.add(
        Device(name="Phone", site_id=site.id, ip_address=HERE, mac_address=mac, device_type="other")
    )
    await net.session.commit()


SPELLINGS = [
    CAMERA,
    CAMERA.lower(),
    CAMERA.lower().replace(":", "-"),
    CAMERA.replace(":", ""),
    "0200.0000.00c1",
]


@pytest.mark.parametrize("mac", SPELLINGS)
async def test_the_host_is_found_however_its_mac_is_written(net: _Network, mac: str) -> None:
    await net.scan(ping(CAMERA))

    await net.adopt(HERE, mac)
    await net.scan(ping(mac))

    assert ((await net.device()).mac_address, await net.mac()) == (CAMERA, CAMERA)
    assert await net.to_adopt() == []


@pytest.mark.parametrize("mac", SPELLINGS)
async def test_a_mac_that_another_device_has_is_refused(net: _Network, mac: str) -> None:
    """However the other one has it written: a module keeps it in lower case."""
    await net.scan(ports(), ping(CAMERA, THERE))
    await net.adopt()
    await net.scan(ping(CAMERA))
    await _phone_elsewhere(net, mac)

    assert "Another device" in await _refused(net, HERE, CAMERA)

    await net.session.refresh(net.site)
    assert ((await net.device()).mac_address, await net.mac()) == (None, None)


@pytest.mark.parametrize("mac", SPELLINGS)
async def test_a_host_that_is_a_device_already_does_not_become_a_second_one(
    net: _Network, mac: str
) -> None:
    await net.scan(ping(CAMERA))
    await _phone_elsewhere(net, mac)

    for bulk in (True, False):
        why = await _why_not(net, bulk, HERE, CAMERA)
        assert "Another device" in why and "Phone" not in why, "the user may not see that site"

    assert await net.to_adopt() == [(HERE, CAMERA)]


async def test_several_hosts_at_once_are_not_confirmed(net: _Network) -> None:
    await net.scan(ping(CAMERA))

    for confirmed in ({"same_device": True}, {"device_id": uuid4()}):
        answer = await net.adopt_in_bulk(HERE, CAMERA, **confirmed)
        assert (answer.succeeded, answer.failed) == (0, 1)

    assert await net._all(Device) == []


@pytest.mark.parametrize(
    ("bad", "why"),
    [
        ({"name": "x\x00"}, "The database could not store this device"),
        ({"mac_address": CAMERA}, "Another device already has the MAC address of this host"),
    ],
)
async def test_a_host_that_cannot_be_stored_costs_the_others_nothing(
    net: _Network, monkeypatch: pytest.MonkeyPatch, bad: dict[str, str], why: str
) -> None:
    """The answer said that the ones before it are adopted, and then nothing was stored."""
    await net.scan(ping(CAMERA), ports(THERE), ports("192.0.2.78"))
    # Somebody else adopts a host with that MAC at the same moment.
    monkeypatch.setattr(discovery, "_why_mac_is_taken", AsyncMock(return_value=None))
    hosts = [
        net._host(HERE, CAMERA),
        {**net._host(THERE), **bad},
        net._host("192.0.2.78", name="Printer"),
    ]
    request = discovery.BulkAdoptRequest(devices=hosts)

    answer = await discovery.bulk_adopt_devices(request, net.user, net.session)

    assert [result["status"] for result in answer.results] == ["adopted", "failed", "adopted"]
    assert (answer.total, answer.succeeded, answer.failed) == (3, 2, 1)
    assert answer.results[1]["error"] == why
    await net.session.rollback()  # Only what was stored is left
    stored = {str(device.id) for device in await net._all(Device)}
    assert stored == {result["device_id"] for result in answer.results if "device_id" in result}
    assert await net.to_adopt() == [(THERE, None)]
