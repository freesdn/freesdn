# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What an agent's scan found reaches the discovered host's row (E350, E351).

E350: the agent sends the scanner's name, the open ports and the web page's title under
names the rows do not read, so a port scan stored a host without a single port.
E351: a scanner that knows no MAC address made a second row for a host that has one.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints.discovery import list_discovered_hosts
from app.core.dependencies import CurrentUser
from app.models.core import Organization, Site, User, UserRole
from app.models.devices import Device, DeviceStatus, DiscoveredHost
from app.services import discovered_hosts
from app.services.discovered_hosts import upsert_batch


def _from_an_older_agent(scanner: str, **fields: Any) -> dict[str, Any]:
    """``ScanResult.to_dict()`` of agent 1.0.4."""
    return {
        "ip_address": "192.0.2.10",
        "mac_address": None,
        "hostname": None,
        "vendor": None,
        "device_type": "unknown",
        "discovered_at": "2026-12-21T10:00:00",
        "discovered_by": scanner,
        "response_time_ms": None,
        "onvif_url": None,
        "http_port": None,
        "https_port": None,
        "serial_number": None,
        "firmware_version": None,
        "model": None,
        "manufacturer": None,
        "extra": {},
        "is_new": True,
        "confidence": 0.0,
        **fields,
    }


PING = _from_an_older_agent(
    "ping", mac_address="28:57:be:aa:bb:cc", vendor="Hikvision", device_type="camera"
)
PORTS = _from_an_older_agent(
    "tcp_port",
    http_port=80,
    extra={
        "open_ports": [
            {"port": 554, "service": "rtsp", "service_name": "RTSP", "banner": None},
            {"port": 80, "service": "http", "service_name": "HTTP", "banner": None},
        ]
    },
)
WEB = _from_an_older_agent(
    "http_service", http_port=80, extra={"title": "Login", "server_header": "App-webs/"}
)


@pytest_asyncio.fixture
async def place(db_session: AsyncSession) -> tuple[UUID, UUID]:
    org = Organization(name=f"scan-{uuid4()}", slug=f"scan-{uuid4().hex[:8]}")
    db_session.add(org)
    await db_session.flush()
    site = Site(organization_id=org.id, name="Lab", slug=f"lab-{uuid4().hex[:6]}")
    db_session.add(site)
    await db_session.flush()
    return org.id, site.id


async def _save(session: AsyncSession, place: tuple[UUID, UUID], *hosts: dict) -> dict:
    org, site = place
    return await upsert_batch(
        session,
        site_id=site,
        organization_id=org,
        discovered_by_agent_id=None,
        hosts=list(hosts),
    )


async def _rows(session: AsyncSession, place: tuple[UUID, UUID]) -> list[DiscoveredHost]:
    rows = await session.execute(
        select(DiscoveredHost).where(DiscoveredHost.site_id == place[1], DiscoveredHost.alive())
    )
    return list(rows.scalars())


async def test_an_older_agent_s_port_and_web_scans_fill_the_row(
    db_session: AsyncSession, place
) -> None:
    await _save(db_session, place, PORTS, WEB)

    (row,) = await _rows(db_session, place)
    assert row.discovered_via == ["tcp_port", "http_service"]
    assert row.open_ports == [80, 554]
    assert (row.http_title, row.http_server) == ("Login", "App-webs/")


async def test_the_scans_without_a_mac_belong_to_the_host_that_has_one(
    db_session: AsyncSession, place
) -> None:
    summary = await _save(db_session, place, PING, PORTS, WEB)

    (row,) = await _rows(db_session, place)
    assert row.mac_address == "28:57:BE:AA:BB:CC"
    assert row.discovered_via == ["ping", "tcp_port", "http_service"]
    assert row.open_ports == [80, 554]
    assert row.device_type == "camera", "a scanner that could not tell took the type back"
    assert (summary["created"], summary["updated"]) == (1, 2)


async def test_a_host_seen_again_without_its_mac_is_not_counted_as_new(
    db_session: AsyncSession, place
) -> None:
    """The count decides whether a schedule reports new devices."""
    await _save(db_session, place, PING)

    summary = await _save(db_session, place, PORTS)

    assert (summary["created"], summary["updated"]) == (0, 1)


async def test_an_address_two_hosts_had_belongs_to_the_one_seen_there_last(
    db_session: AsyncSession, place
) -> None:
    before = {**PING, "mac_address": "28:57:BE:00:00:01"}
    now = {**PING, "mac_address": "28:57:BE:00:00:02"}
    await _save(db_session, place, before)
    await _save(db_session, place, now)

    await _save(db_session, place, PORTS)

    ports = {row.mac_address: row.open_ports for row in await _rows(db_session, place)}
    assert ports == {"28:57:BE:00:00:01": [], "28:57:BE:00:00:02": [80, 554]}


async def _adopted_and_gone(
    session: AsyncSession, place: tuple[UUID, UUID], *, seen: timedelta, mac: str | None
) -> tuple[DiscoveredHost, Device]:
    """A host the site adopted, last seen ``seen`` ago and offline since."""
    await _save(session, place, {**PING, "mac_address": mac})
    (row,) = await _rows(session, place)
    row.last_seen = datetime.now(UTC) - seen
    device = Device(
        name="cam",
        site_id=place[1],
        ip_address=row.ip_address,
        mac_address=mac,
        device_type="camera",
        driver_id="hikvision",
        status=DeviceStatus.OFFLINE,
        last_seen=row.last_seen,
        is_adopted=True,
    )
    session.add(device)
    await session.flush()
    row.is_adopted, row.adopted_device_id = True, device.id
    await session.flush()
    return row, device


MAC = "28:57:BE:AA:BB:CC"


async def test_an_address_whose_mac_was_not_seen_for_days_is_another_host(
    db_session: AsyncSession, place
) -> None:
    """The camera is gone and DHCP gave its address to a machine a port scan finds."""
    await _save(db_session, place, PING)
    (old,) = await _rows(db_session, place)
    old.last_seen -= timedelta(days=3)
    await db_session.flush()

    summary = await _save(db_session, place, PORTS)

    assert summary["created"] == 1
    assert old.open_ports == [], "the new machine's ports went to the camera's row"
    assert len(await _rows(db_session, place)) == 2


async def test_a_device_that_is_gone_gets_no_second_row(db_session: AsyncSession, place) -> None:
    """Nor does what answers at its address bring it back: it may be another machine."""
    old, camera = await _adopted_and_gone(db_session, place, seen=timedelta(days=3), mac=MAC)

    summary = await _save(db_session, place, PORTS)

    assert summary["created"] == 0
    assert old.open_ports == [], "the new machine's ports went to the camera's row"
    assert camera.status == DeviceStatus.OFFLINE, "a camera that is gone came back online"
    assert await _rows(db_session, place) == [old]


# ── Two rows of one host, as a server up to 27.01.0-beta.2 stored them ──


@pytest_asyncio.fixture
async def two_rows(db_session: AsyncSession, place) -> tuple[DiscoveredHost, DiscoveredHost]:
    """The row of the ping scan, with the MAC, and the port scan's, with only the address."""
    now = datetime.now(UTC)
    common = {"organization_id": place[0], "site_id": place[1], "ip_address": "192.0.2.10"}
    by_mac = DiscoveredHost(
        **common,
        mac_address=MAC,
        hostname="cam-7",
        vendor="Hikvision",
        device_type="camera",
        discovered_via=["ping"],
        first_seen=now - timedelta(days=9),
        last_seen=now - timedelta(minutes=5),
    )
    by_address = DiscoveredHost(
        **common,
        device_type="unknown",
        discovered_via=["tcp_port"],
        open_ports=[443],
        first_seen=now - timedelta(days=8),
        last_seen=now - timedelta(minutes=40),
    )
    db_session.add_all([by_mac, by_address])
    await db_session.flush()
    return by_mac, by_address


async def _adopt(session: AsyncSession, row: DiscoveredHost, **device: Any) -> Device:
    """The user's device, offline since nothing reported it any more."""
    adopted = Device(
        name="Front door",
        site_id=row.site_id,
        ip_address=row.ip_address,
        mac_address=row.mac_address,
        device_type="camera",
        driver_id="hikvision",
        status=DeviceStatus.OFFLINE,
        last_seen=datetime.now(UTC) - timedelta(hours=2),
        is_adopted=True,
        **device,
    )
    session.add(adopted)
    await session.flush()
    row.is_adopted, row.adopted_device_id = True, adopted.id
    row.adopted_at = datetime.now(UTC) - timedelta(days=7)
    await session.flush()
    return adopted


@pytest.mark.parametrize("scans", [[PING], [PORTS], [PING, PORTS], [PORTS, PING]])
async def test_every_scan_reaches_the_device_adopted_by_its_address(
    db_session: AsyncSession, place, two_rows, scans: list[dict]
) -> None:
    """Every result went to the other row: the device went offline and stayed so."""
    _by_mac, row = two_rows
    device = await _adopt(db_session, row)
    adopted_at = row.adopted_at

    for scan in scans:
        device.status = DeviceStatus.OFFLINE
        await _save(db_session, place, scan)
        assert device.status == DeviceStatus.ONLINE

    assert (row.is_adopted, row.adopted_device_id, row.adopted_at) == (True, device.id, adopted_at)
    assert (row.deleted_at, device.name) == (None, "Front door")


async def test_the_two_rows_become_the_adopted_one(
    db_session: AsyncSession, place, two_rows
) -> None:
    by_mac, row = two_rows
    device, first_seen = await _adopt(db_session, row), by_mac.first_seen

    summary = await _save(db_session, place, PING)

    assert (summary["created"], summary["updated"], summary["skipped"]) == (0, 1, 0)
    assert await _rows(db_session, place) == [row]
    assert (row.mac_address, row.adopted_device_id) == (MAC, device.id)
    assert (row.hostname, row.device_type, row.first_seen) == ("cam-7", "camera", first_seen)
    assert (row.discovered_via, row.open_ports) == (["tcp_port", "ping"], [443])


async def test_the_row_adopted_with_its_mac_takes_the_other_one(
    db_session: AsyncSession, place, two_rows
) -> None:
    """The other one stayed on the list of hosts to adopt, where its address is refused."""
    row, by_address = two_rows
    by_address.last_seen = datetime.now(UTC)
    device = await _adopt(db_session, row)

    await _save(db_session, place, PORTS)
    assert device.status == DeviceStatus.ONLINE
    await _save(db_session, place, PING)

    assert await _rows(db_session, place) == [row]
    assert (row.adopted_device_id, row.open_ports) == (device.id, [80, 443, 554])


async def test_two_devices_of_one_host_both_stay(db_session: AsyncSession, place, two_rows) -> None:
    """The user adopted one row and the site's automatic adoption the other."""
    devices = [await _adopt(db_session, row) for row in two_rows]

    for scan in (PING, PORTS):
        for device in devices:
            device.status = DeviceStatus.OFFLINE
        await _save(db_session, place, scan)
        assert [device.status for device in devices] == [DeviceStatus.ONLINE] * 2

    assert {row.adopted_device_id for row in await _rows(db_session, place)} == {
        device.id for device in devices
    }


@pytest.mark.parametrize("scan", [PING, PORTS])
async def test_a_deleted_device_does_not_hide_its_host(
    db_session: AsyncSession, place, two_rows, scan: dict
) -> None:
    """The row that is left on the list stays there, to be adopted again."""
    by_mac, by_address = two_rows
    device = await _adopt(db_session, by_mac)
    device.deleted_at = datetime.now(UTC)
    await db_session.flush()

    await _save(db_session, place, scan)

    assert by_address in await _rows(db_session, place)
    assert device.status == DeviceStatus.OFFLINE


async def test_automatic_adoption_leaves_the_user_s_device_its_row(
    db_session: AsyncSession, place, two_rows
) -> None:
    """The device has no MAC, so the site made a second one and gave it the row."""
    _by_mac, row = two_rows
    device = await _adopt(db_session, row)
    site = await db_session.get(Site, place[1])
    site.settings = {"auto_adopt_known_vendors": True}
    await db_session.flush()

    summary = await _save(
        db_session, place, {**PING, "recommended_driver": "hikvision", "vendor_confidence": 95}
    )

    assert "auto_adopted" not in summary
    assert row.adopted_device_id == device.id


async def test_a_port_scan_does_not_keep_a_mac_alive(db_session: AsyncSession, place) -> None:
    """One scan a day without MAC addresses would hold the old machine there for good."""
    seen = timedelta(hours=20)
    row, camera = await _adopted_and_gone(db_session, place, seen=seen, mac=MAC)

    summary = await _save(db_session, place, PORTS)

    assert (summary["created"], summary["updated"]) == (0, 1)
    assert row.open_ports == [80, 554]
    assert camera.status == DeviceStatus.ONLINE, "its MAC was seen there last night"
    assert datetime.now(UTC) - row.last_seen > seen - timedelta(minutes=5)

    await _save(db_session, place, PING)
    assert datetime.now(UTC) - row.last_seen < timedelta(minutes=5)


async def test_a_new_host_is_counted_once(db_session: AsyncSession, place) -> None:
    """The port scan that follows leaves the row's times as the ping made them."""
    await _save(db_session, place, PING)
    summary = await _save(db_session, place, PORTS, WEB)
    assert (summary["created"], summary["updated"]) == (0, 2)


async def test_a_host_known_by_its_address_alone_comes_back(
    db_session: AsyncSession, place
) -> None:
    """Behind a router no scanner ever knows a MAC; the address is all there is."""
    _row, device = await _adopted_and_gone(db_session, place, seen=timedelta(days=3), mac=None)

    await _save(db_session, place, PORTS)

    assert device.status == DeviceStatus.ONLINE
    assert len(await _rows(db_session, place)) == 1


# ── Another machine at the address of a device that was adopted without a MAC ──


async def _adopted_by_address(session: AsyncSession, place) -> tuple[DiscoveredHost, Device]:
    row, device = await _adopted_and_gone(session, place, seen=timedelta(hours=1), mac=None)
    assert row.mac_address is None
    return row, device


async def _is_untouched(session: AsyncSession, row: DiscoveredHost, device: Device) -> None:
    """The user's device is offline as before, and its row has nobody's MAC."""
    await session.refresh(row)
    await session.refresh(device)
    assert (row.mac_address, row.adopted_device_id) == (None, device.id)
    assert device.status == DeviceStatus.OFFLINE, "another machine brought the device back"


OTHER = {**PING, "mac_address": "02:00:00:00:00:99"}
DHCP = {"ip_address": "192.0.2.10", "mac_address": OTHER["mac_address"], "discovered_via": "dhcp"}


async def test_the_mac_of_a_device_seen_lately_goes_to_it(db_session: AsyncSession, place) -> None:
    row, device = await _adopted_by_address(db_session, place)

    await _save(db_session, place, PING)

    assert await _rows(db_session, place) == [row]
    assert (row.mac_address, device.status) == (MAC, DeviceStatus.ONLINE)


async def test_a_machine_known_at_another_address_is_not_the_device(
    db_session: AsyncSession, place
) -> None:
    await _save(db_session, place, {**OTHER, "ip_address": "192.0.2.77"})
    (other,) = await _rows(db_session, place)
    other.first_seen -= timedelta(days=5)
    row, device = await _adopted_by_address_beside(db_session, place)

    for scan in (OTHER, OTHER, PORTS):
        await _save(db_session, place, scan)
        await _is_untouched(db_session, row, device)

    (other,) = [r for r in await _rows(db_session, place) if r is not row]
    assert other.ip_address == "192.0.2.10"


async def _adopted_by_address_beside(session: AsyncSession, place) -> tuple[DiscoveredHost, Device]:
    """The device adopted by its address, where the site has other hosts already."""
    now = datetime.now(UTC)
    row = DiscoveredHost(
        organization_id=place[0],
        site_id=place[1],
        ip_address="192.0.2.10",
        discovered_via=["tcp_port"],
        first_seen=now - timedelta(days=9),
        last_seen=now - timedelta(hours=1),
    )
    session.add(row)
    await session.flush()
    return row, await _adopt(session, row)


async def test_a_second_mac_at_the_address_is_not_given_to_the_device(
    db_session: AsyncSession, place, two_rows
) -> None:
    """A repeater answers for the machines behind it: which one is the device?"""
    by_mac, row = two_rows
    device = await _adopt(db_session, row)

    await _save(db_session, place, OTHER)

    await _is_untouched(db_session, row, device)
    assert {r.mac_address for r in await _rows(db_session, place)} == {
        None,
        by_mac.mac_address,
        OTHER["mac_address"],
    }


async def test_asking_for_an_address_is_not_having_it(db_session: AsyncSession, place) -> None:
    """The DHCP watcher reports the address a client asks for, also one it does not get."""
    row, device = await _adopted_by_address(db_session, place)

    await _save(db_session, place, DHCP)

    await _is_untouched(db_session, row, device)
    # The device is still there, and its own MAC is not the one that asked.
    await _save(db_session, place, PORTS)
    assert (device.status, row.mac_address) == (DeviceStatus.ONLINE, None)


async def test_the_client_that_asked_and_then_answers_is_the_device(
    db_session: AsyncSession, place
) -> None:
    row, device = await _adopted_by_address(db_session, place)

    await _save(db_session, place, {**DHCP, "mac_address": MAC})
    await _save(db_session, place, PING)

    assert await _rows(db_session, place) == [row]
    assert (row.mac_address, device.status) == (MAC, DeviceStatus.ONLINE)


# ── A host that belongs to another site by its address ──────────


async def test_automatic_adoption_makes_the_device_in_the_host_s_own_site(
    db_session: AsyncSession, place
) -> None:
    """The scanning agent's site was asked and used: the device came into the wrong site,
    its row stayed on the list to adopt, and the host's own site had no say."""
    org, site = place
    branch = Site(
        organization_id=org,
        name="Branch",
        slug=f"branch-{uuid4().hex[:6]}",
        subnets=[{"cidr": "192.0.2.0/24"}],
        settings={"auto_adopt_known_vendors": True},
    )
    db_session.add(branch)
    await db_session.flush()
    sure = {"recommended_driver": "hikvision", "vendor_confidence": 95}
    elsewhere = {**OTHER, **sure, "ip_address": "198.51.100.5"}

    summary = await _save(db_session, place, {**PING, **sure}, elsewhere)

    # The agent's own site did not ask for it.
    assert summary["auto_adopted"] == 1
    (device,) = (await db_session.scalars(select(Device).where(Device.mac_address == MAC))).all()
    (row,) = await _rows(db_session, (org, branch.id))
    assert (device.site_id, row.adopted_device_id) == (branch.id, device.id)
    assert [r.is_adopted for r in await _rows(db_session, (org, site))] == [False]


async def test_a_scan_result_without_a_driver_adopts_nothing(
    db_session: AsyncSession, place
) -> None:
    """E524: agents name no driver, and their 0 to 100 is above any limit from 0 to 1. The
    missing driver is all that keeps a site with the switch on from adopting every host."""
    org, site = place
    switched_on = {"auto_adopt_known_vendors": True}
    (await db_session.get(Site, site)).settings = switched_on
    branch = Site(
        organization_id=org,
        name="Branch",
        slug=f"branch-{uuid4().hex[:6]}",
        subnets=[{"cidr": "192.0.2.0/24"}],
        settings=switched_on,
    )
    db_session.add(branch)
    await db_session.flush()
    sure = {"vendor_confidence": 90}

    summary = await _save(
        db_session, place, {**PING, **sure}, {**OTHER, **sure, "ip_address": "198.51.100.5"}
    )

    assert (summary["created"], summary.get("auto_adopted")) == (2, None)
    for own_site in (site, branch.id):
        (row,) = await _rows(db_session, (org, own_site))
        assert (row.is_adopted, row.adopted_device_id) == (False, None)
    devices = await db_session.scalars(select(Device).where(Device.site_id.in_([site, branch.id])))
    assert devices.all() == []


def test_the_names_of_the_row_win_over_the_agent_s_own() -> None:
    host = discovered_hosts.host_from_agent(
        {
            "ip_address": "192.0.2.10",
            "discovered_by": "ping",
            "discovered_via": ["ping", "tcp_port"],
            "open_ports": [22, 443],
            "http_title": "New",
            "extra": {"title": "Old", "open_ports": [{"port": 8080}]},
        }
    )
    assert host["discovered_via"] == ["ping", "tcp_port"]
    assert host["open_ports"] == [22, 443, 8080]
    assert host["http_title"] == "New"


@pytest.mark.parametrize(
    "bad",
    [
        {"open_ports": "80"},
        {"open_ports": [True, None, "80", -1, 70000, {"port": "x"}, {}]},
        {"extra": ["not", "an", "object"]},
        {"services": ["http"], "mdns_services": "x", "ssdp_info": "y"},
    ],
)
def test_values_of_the_wrong_kind_are_left_out(bad: dict) -> None:
    host = discovered_hosts.host_from_agent({"ip_address": "192.0.2.10", **bad})
    assert host["open_ports"] == []
    assert host["services"] == {}
    assert host["mdns_services"] == []
    assert host["ssdp_info"] is None


async def test_text_longer_than_its_column_does_not_cost_the_scan(
    db_session: AsyncSession, place
) -> None:
    long = {**WEB, "hostname": "h" * 400, "extra": {"title": "t" * 900}}
    summary = await _save(db_session, place, long, PING)

    assert summary["skipped"] == 0
    (row,) = await _rows(db_session, place)
    assert len(row.http_title or "") == 255
    assert row.mac_address == "28:57:BE:AA:BB:CC"


async def test_the_pages_of_the_list_hold_every_host_once(db_session: AsyncSession, place) -> None:
    """E538: the agent's window reads the list in pages. The hosts of one scan have the same
    time, and then the database orders each page as it likes."""
    now = datetime.now(UTC)
    ips = [f"192.0.2.{n}" for n in range(1, 251)]
    db_session.add_all(
        DiscoveredHost(
            organization_id=place[0], site_id=place[1], ip_address=ip, first_seen=now, last_seen=now
        )
        for ip in ips
    )
    await db_session.flush()
    user = User(organization_id=place[0], role=UserRole.ORG_ADMIN, email="a@example.com")
    admin = CurrentUser(user=user, permissions=["*"])

    read: list[str] = []
    for offset in range(0, 250, 25):
        page = await list_discovered_hosts(
            db_session,
            admin,
            site_id=place[1],
            show_adopted=False,
            show_ignored=False,
            limit=25,
            offset=offset,
        )
        read += [host["ip_address"] for host in page]
    assert sorted(read) == sorted(ips)
