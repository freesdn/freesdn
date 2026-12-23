# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An agent's scan is stored host by host, each by its own site's settings.

E226: two hosts without a MAC in one site made every later scan of that site fail.
E227: the site the agent sent decided about auto-adopting hosts that belong to another
site, and the devices were created in the agent's site.
E228: one host the database refused took the rest of the scan (or of a bulk adoption)
with it.
E241: a MAC in another spelling made a second device of the same phone.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.api.v1.endpoints.discovery import (
    AdoptDeviceRequest,
    BulkAdoptRequest,
    adopt_device,
    bulk_adopt_devices,
)
from app.core.dependencies import CurrentUser
from app.models.core import Organization, Site, User
from app.models.devices import Device, DiscoveredHost
from app.services.discovered_hosts import upsert_batch


async def _org(db: Any) -> Organization:
    org = Organization(name="Scan", slug="scan-" + uuid4().hex)
    db.add(org)
    await db.flush()
    return org


async def _site(db: Any, org: Organization, *, cidr: str = "", adopts: bool = False) -> Site:
    site = Site(
        name="Scan",
        slug=uuid4().hex,
        organization_id=org.id,
        subnets=[{"cidr": cidr}] if cidr else [],
        settings={"auto_adopt_known_vendors": adopts},
    )
    db.add(site)
    await db.flush()
    return site


def _mac() -> str:
    tail = uuid4().hex[:6].upper()
    return f"00:0B:82:{tail[:2]}:{tail[2:4]}:{tail[4:]}"


def _host(ip: str, mac: str | None = None, **fields: Any) -> dict[str, Any]:
    return {
        "ip_address": ip,
        "mac_address": mac,
        "vendor": "Grandstream",
        "recommended_driver": "grandstream",
        "vendor_confidence": 90,
        "device_type": "voip_phone",
        **fields,
    }


async def _scan(db: Any, org: Organization, site: Site, hosts: list[dict[str, Any]]) -> Any:
    return await upsert_batch(
        db, site_id=site.id, organization_id=org.id, discovered_by_agent_id=None, hosts=hosts
    )


async def _devices(db: Any, *sites: Site) -> list[tuple[Any, str]]:
    rows = await db.execute(
        select(Device.site_id, Device.ip_address)
        .where(Device.site_id.in_([s.id for s in sites]))
        .order_by(Device.ip_address)
    )
    return [tuple(row) for row in rows.all()]


async def test_two_hosts_without_a_mac_do_not_stop_the_next_scan(db_session: Any) -> None:
    """E226: the check whether a host is known looked for "a host without a MAC", found
    two, and every scan of the site failed from then on."""
    org = await _org(db_session)
    site = await _site(db_session, org)
    hosts = [_host("192.0.2.11"), _host("192.0.2.12")]
    first = await _scan(db_session, org, site, hosts)
    assert (first["created"], first["updated"]) == (2, 0)

    again = await _scan(db_session, org, site, [*hosts, _host("192.0.2.13")])

    assert (again["created"], again["updated"]) == (1, 2)


async def test_a_host_is_adopted_by_the_site_it_belongs_to(db_session: Any) -> None:
    """E227: the agent's site has auto-adopt off and the host's own site has it on."""
    org = await _org(db_session)
    agents = await _site(db_session, org)
    branch = await _site(db_session, org, cidr="198.51.100.0/24", adopts=True)

    summary = await _scan(db_session, org, agents, [_host("198.51.100.7", _mac())])

    assert summary.get("auto_adopted") == 1
    assert await _devices(db_session, agents, branch) == [(branch.id, "198.51.100.7")]


async def test_a_site_that_does_not_adopt_keeps_its_hosts_in_the_queue(db_session: Any) -> None:
    """E227: the agent's site adopts, the host's does not. It was made a device of the
    agent's site, whose subnets it is not on."""
    org = await _org(db_session)
    agents = await _site(db_session, org, cidr="192.0.2.0/24", adopts=True)
    branch = await _site(db_session, org, cidr="198.51.100.0/24")

    summary = await _scan(
        db_session,
        org,
        agents,
        [_host("198.51.100.7", _mac()), _host("192.0.2.7", _mac())],
    )

    assert summary.get("auto_adopted") == 1
    assert await _devices(db_session, agents, branch) == [(agents.id, "192.0.2.7")]


async def test_one_refused_host_does_not_lose_the_others(db_session: Any) -> None:
    """E228: a value too long for its column ended the transaction, so the hosts after it
    were skipped too and the ones before it were not saved."""
    org = await _org(db_session)
    site = await _site(db_session, org)

    summary = await _scan(
        db_session,
        org,
        site,
        [
            _host("192.0.2.21", _mac()),
            _host("192.0.2.22", _mac(), lldp_port_id="x" * 300),
            _host("192.0.2.23", _mac()),
        ],
    )

    assert (summary["created"], summary["skipped"]) == (2, 1)
    stored = await db_session.execute(
        select(DiscoveredHost.ip_address)
        .where(DiscoveredHost.site_id == site.id)
        .order_by(DiscoveredHost.ip_address)
    )
    assert stored.scalars().all() == ["192.0.2.21", "192.0.2.23"]


async def test_a_mac_in_use_elsewhere_does_not_stop_the_other_adoptions(db_session: Any) -> None:
    """E228: another organization's device has the first host's MAC. The second host was
    not adopted either, and the whole scan was lost at the commit."""
    other_org, org = await _org(db_session), await _org(db_session)
    other = await _site(db_session, other_org)
    site = await _site(db_session, org, adopts=True)
    mac = _mac()
    db_session.add(Device(name="theirs", device_type="switch", site_id=other.id, mac_address=mac))
    await db_session.flush()

    summary = await _scan(
        db_session, org, site, [_host("192.0.2.31", mac), _host("192.0.2.32", _mac())]
    )
    await db_session.commit()

    assert (summary["created"], summary.get("auto_adopted")) == (2, 1)
    assert await _devices(db_session, site) == [(site.id, "192.0.2.32")]


async def test_a_phone_the_voip_module_stored_is_not_adopted_again(db_session: Any) -> None:
    """E241: the VoIP module writes MACs in lower case, a scan in upper case."""
    org = await _org(db_session)
    site = await _site(db_session, org, adopts=True)
    mac = _mac()
    db_session.add(
        Device(
            name="phone",
            device_type="voip_phone",
            site_id=site.id,
            ip_address="192.0.2.40",
            mac_address=mac.lower(),
        )
    )
    await db_session.flush()

    summary = await _scan(db_session, org, site, [_host("192.0.2.41", mac)])

    assert not summary.get("auto_adopted")
    assert await _devices(db_session, site) == [(site.id, "192.0.2.40")]


def _user(org: Organization) -> CurrentUser:
    return CurrentUser(
        user=User(
            id=uuid4(),
            email=f"{uuid4().hex[:10]}@example.com",
            organization_id=org.id,
            role="org_admin",
            hashed_password="x",
            is_active=True,
        ),
        permissions=["*"],
    )


def _adopt(site: Site, ip: str, mac: str | None) -> AdoptDeviceRequest:
    return AdoptDeviceRequest(
        ip_address=ip, name=f"dev {ip}", site_id=site.id, mac_address=mac, driver_id="generic"
    )


async def test_adopting_a_known_mac_in_another_spelling_is_refused(db_session: Any) -> None:
    """E241: the adoption by hand made the second device as well."""
    org = await _org(db_session)
    site = await _site(db_session, org)
    mac = _mac()
    db_session.add(
        Device(name="phone", device_type="voip_phone", site_id=site.id, mac_address=mac.lower())
    )
    await db_session.commit()

    with pytest.raises(HTTPException) as refused:
        await adopt_device(
            _adopt(site, "192.0.2.51", mac.replace(":", "-")), _user(org), db_session
        )

    assert refused.value.status_code == 409


async def test_an_adopted_device_has_its_mac_as_every_device(db_session: Any) -> None:
    """E241: one spelling, whatever the request had."""
    org = await _org(db_session)
    site = await _site(db_session, org)
    mac = _mac()

    answer = await adopt_device(
        _adopt(site, "192.0.2.52", mac.lower().replace(":", "-")), _user(org), db_session
    )

    device = await db_session.get(Device, answer.device_id)
    assert device.mac_address == mac


async def test_one_refused_device_does_not_lose_a_bulk_adoption(
    db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E228: the devices reported "adopted" before a refused one were not saved. The MAC
    is taken between the check and the insert, so the database refuses it."""
    from app.api.v1.endpoints import discovery

    org = await _org(db_session)
    site = await _site(db_session, org)
    mac = _mac()
    db_session.add(Device(name="first", device_type="switch", site_id=site.id, mac_address=mac))
    await db_session.commit()
    monkeypatch.setattr(discovery, "_mac_is_taken", AsyncMock(return_value=False))

    answer = await bulk_adopt_devices(
        BulkAdoptRequest(
            devices=[
                _adopt(site, "192.0.2.61", _mac()),
                _adopt(site, "192.0.2.62", mac),
                _adopt(site, "192.0.2.63", _mac()),
            ]
        ),
        _user(org),
        db_session,
    )

    assert [r["status"] for r in answer.results] == ["adopted", "failed", "adopted"]
    saved = await db_session.execute(
        select(Device.ip_address)
        .where(Device.site_id == site.id, Device.ip_address.is_not(None))
        .order_by(Device.ip_address)
    )
    assert saved.scalars().all() == ["192.0.2.61", "192.0.2.63"]
