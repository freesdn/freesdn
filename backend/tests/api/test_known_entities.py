# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Tests for the known-entity correlation index.

When an agent discovers an IP on the wire, FreeSDN should recognize it
if it's already known — a controller appliance (MikroTik / UniFi /
Omada host) or a managed/controller-synced device. These tests cover
the index builder + the match helper.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession


@pytest_asyncio.fixture
async def known_fixture(db_session: AsyncSession):
    from app.models.core import Controller, Organization, Site
    from app.models.devices import Device

    org = Organization(name=f"ke-{uuid4()}", slug=f"ke-{uuid4().hex[:8]}")
    db_session.add(org)
    await db_session.flush()

    site = Site(organization_id=org.id, name="lab", slug=f"lab-{uuid4().hex[:6]}")
    db_session.add(site)
    await db_session.flush()

    # A MikroTik controller appliance (host IP, no MAC, not in devices)
    mikrotik = Controller(
        name="MikroTik Gateway", controller_type="mikrotik",
        host="192.168.1.133", port=443, site_id=site.id,
    )
    # A managed device synced from a controller (has IP + MAC)
    ap = Device(
        name="Office AP", device_type="access_point",
        ip_address="192.168.1.40", mac_address="AA:BB:CC:00:11:22",
        site_id=site.id, controller_id=None,
    )
    db_session.add_all([mikrotik, ap])
    await db_session.flush()
    return {"org": org, "site": site, "mikrotik": mikrotik, "ap": ap}


class TestKnownEntityIndex:
    @pytest.mark.asyncio
    async def test_controller_indexed_by_host_ip(
        self, db_session: AsyncSession, known_fixture
    ) -> None:
        from app.services.discovered_hosts import build_known_entity_index

        idx = await build_known_entity_index(
            db_session, organization_id=known_fixture["org"].id,
        )
        assert "192.168.1.133" in idx["by_ip"]
        entry = idx["by_ip"]["192.168.1.133"]
        assert entry["kind"] == "controller"
        assert entry["controller_type"] == "mikrotik"
        assert "mikrotik" in entry["detail"]

    @pytest.mark.asyncio
    async def test_device_indexed_by_ip_and_mac(
        self, db_session: AsyncSession, known_fixture
    ) -> None:
        from app.services.discovered_hosts import build_known_entity_index

        idx = await build_known_entity_index(
            db_session, organization_id=known_fixture["org"].id,
        )
        assert "192.168.1.40" in idx["by_ip"]
        assert "AABBCC001122" in idx["by_mac"]

    @pytest.mark.asyncio
    async def test_match_by_mac_then_ip(
        self, db_session: AsyncSession, known_fixture
    ) -> None:
        from app.services.discovered_hosts import (
            build_known_entity_index,
            match_known_entity,
        )

        idx = await build_known_entity_index(
            db_session, organization_id=known_fixture["org"].id,
        )
        # MAC match (different format) wins
        m = match_known_entity(idx, ip_address="9.9.9.9", mac_address="aa-bb-cc-00-11-22")
        assert m is not None and m["name"] == "Office AP"
        # IP match for the controller (no MAC)
        m2 = match_known_entity(idx, ip_address="192.168.1.133", mac_address=None)
        assert m2 is not None and m2["kind"] == "controller"
        # Genuinely unknown
        assert match_known_entity(idx, ip_address="10.10.10.10", mac_address="FF:FF:FF:FF:FF:FF") is None

    @pytest.mark.asyncio
    async def test_org_scoping(
        self, db_session: AsyncSession, known_fixture
    ) -> None:
        """A different org must not see this org's controllers/devices."""
        from app.services.discovered_hosts import build_known_entity_index

        idx = await build_known_entity_index(
            db_session, organization_id=uuid4(),  # foreign org
        )
        assert idx["by_ip"] == {}
        assert idx["by_mac"] == {}


async def _listed(session: AsyncSession, user, site_id=None) -> dict:
    """What the page of hosts to adopt shows of each, by address."""
    from app.api.v1.endpoints import discovery

    hosts = await discovery.list_discovered_hosts(
        session, user, site_id=site_id, show_adopted=False, show_ignored=False, limit=50, offset=0
    )
    return {host["ip_address"]: host["known_as"] for host in hosts}


def _user(org, role: str, *sites):
    from app.core.dependencies import CurrentUser
    from app.models.core import User

    name = uuid4().hex
    user = User(
        email=f"{name}@example.invalid",
        username=name,
        organization_id=org.id,
        role=role,
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user, ["discovery:run"], accessible_site_ids={site.id for site in sites})


def _host(site, ip: str, mac: str | None = None):
    from app.models.devices import DiscoveredHost

    now = datetime.now(UTC)
    return DiscoveredHost(
        site_id=site.id,
        organization_id=site.organization_id,
        ip_address=ip,
        mac_address=mac,
        first_seen=now,
        last_seen=now,
    )


async def test_the_list_has_the_address_of_what_is_known(
    db_session: AsyncSession, known_fixture
) -> None:
    """A page could not tell a device at a new address from one that is where it was."""
    from app.models.devices import Device

    org, site = known_fixture["org"], known_fixture["site"]
    phone = Device(name="Phone", device_type="other", site_id=site.id)
    phone.mac_address = "02:00:00:00:00:01"
    hosts = [
        _host(site, "192.168.1.77", "AA:BB:CC:00:11:22"),
        _host(site, "192.168.1.40"),
        _host(site, "192.168.1.133"),
        _host(site, "192.168.1.78", "02:00:00:00:00:01"),
        _host(site, "192.168.1.79", "02:00:00:00:00:02"),
    ]
    db_session.add_all([phone, *hosts])
    await db_session.flush()

    listed = await _listed(db_session, _user(org, "org_admin"), site.id)

    known = {ip: entity and (entity["name"], entity["ip_address"]) for ip, entity in listed.items()}
    assert known == {
        "192.168.1.77": ("Office AP", "192.168.1.40"),
        "192.168.1.40": ("Office AP", "192.168.1.40"),
        "192.168.1.133": ("MikroTik Gateway", "192.168.1.133"),
        "192.168.1.78": ("Phone", None),
        "192.168.1.79": None,
    }


async def test_a_device_of_a_site_the_caller_may_not_see_is_not_named(
    db_session: AsyncSession, known_fixture
) -> None:
    """Neither one with the MAC address of a host the caller sees, nor one with its address."""
    from app.models.core import Site

    org, site = known_fixture["org"], known_fixture["site"]
    mine = Site(organization_id=org.id, name="mine", slug=f"mine-{uuid4().hex[:6]}")
    db_session.add(mine)
    await db_session.flush()
    hosts = [
        _host(mine, "192.168.1.77", "AA:BB:CC:00:11:22"),
        _host(mine, "192.168.1.40"),
        _host(mine, "192.168.1.133"),
    ]
    db_session.add_all(hosts)
    await db_session.flush()
    nothing = dict.fromkeys(["192.168.1.77", "192.168.1.40", "192.168.1.133"])

    limited = _user(org, "operator", mine)
    assert await _listed(db_session, limited) == nothing
    assert await _listed(db_session, limited, mine.id) == nothing
    assert await _listed(db_session, limited, site.id) == {}
    named = await _listed(db_session, _user(org, "operator", mine, site))
    assert [entity["name"] for entity in named.values()].count("Office AP") == 2
