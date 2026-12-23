# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E114: a drift the operator ignored or accepted stays answered. Real PostgreSQL.

Only an OPEN event covered a drift seen again, so one that was ignored or accepted came
back as a new event on the next 15-minute run. It now stands until a check finds the
resource on the device again: the next loss after that is news. A check that could not
read the device says nothing either way.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.adapters.base import AdapterResult
from app.core.crypto import encrypt_dict
from app.models.core import Organization, Site
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.models import (
    CanonicalDNSRecord,
    DriftEvent,
    NetworkRole,
    SiteRoleAssignment,
    SiteRoleMap,
    SuppressionRule,
)
from app.modules.gateway.services import drift_service
from app.modules.gateway.services.drift_service import DriftService


class _Brain:
    """A brain with (or without) the site's DNS record, and DHCP on (or off) on opt1."""

    record = False
    dhcp = False
    answers = True
    listed = True

    async def get_vlan_devices(self) -> AdapterResult:
        return AdapterResult.ok(data=[])

    async def get_dns_overrides(self) -> AdapterResult:
        if not self.answers:
            return AdapterResult.fail("timed out")
        rows = [{"id": "*1", "name": "nas.lab", "address": "10.40.0.5"}] if self.record else []
        return AdapterResult.ok(data=rows)

    async def get_dhcp_scopes(self) -> AdapterResult:
        if not self.answers:
            return AdapterResult.fail("timed out")
        rows = [{"interface": "opt1", "enabled": self.dhcp}] if self.listed else []
        return AdapterResult.ok(data={"scopes": rows})


@pytest_asyncio.fixture
async def world(db_session, monkeypatch):
    org = Organization(name="drift answers", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    gw = GatewayConnection(
        org_id=org.id,
        site_id=site.id,
        name="brain",
        vendor="mikrotik",
        host="192.0.2.14",
        credentials=encrypt_dict({"username": "u", "password": "p"}),
        settings={},
        sync_enabled=True,
    )
    db_session.add(gw)
    await db_session.flush()
    role_map = SiteRoleMap(organization_id=org.id, site_id=site.id)
    role_map.assignments = [
        SiteRoleAssignment(gateway_id=gw.id, device_type="gateway", role=NetworkRole.BRAIN)
    ]
    db_session.add_all(
        [
            role_map,
            CanonicalDNSRecord(
                organization_id=org.id,
                site_id=site.id,
                record_type="A",
                hostname="nas.lab",
                value="10.40.0.5",
            ),
            SuppressionRule(
                organization_id=org.id,
                site_id=site.id,
                device_id=gw.id,
                resource_type="dhcp",
                scope="opt1",
                reason="the brain serves DHCP elsewhere",
                suppression_action="disable",
                is_active=True,
            ),
        ]
    )
    await db_session.commit()

    brain = _Brain()

    @asynccontextmanager
    async def contact(_gw: Any, adapter: Any, _holder: str) -> Any:
        yield adapter

    monkeypatch.setattr(drift_service, "_may_contact", lambda gw: gw is not None)
    monkeypatch.setattr(drift_service, "_contact", contact)
    monkeypatch.setattr(drift_service, "build_adapter", lambda _gw: brain)
    return site, brain


async def _check(db, site: Any) -> list[str]:
    """One run of the drift beat: the kinds of the new events."""
    found = await DriftService(db).check_site(site.id)
    await db.commit()
    return sorted(e.resource_type for e in found)


async def _answer(db, action: str) -> None:
    pending = select(DriftEvent.id).where(DriftEvent.resolution == "pending")
    for event_id in (await db.execute(pending)).scalars().all():
        await DriftService(db).resolve_event(event_id, action)
    await db.commit()


@pytest.mark.parametrize("action", ["ignore", "accept"])
async def test_an_answered_drift_is_not_reported_again(db_session, world, action: str) -> None:
    site, brain = world
    brain.dhcp = True
    assert await _check(db_session, site) == ["dhcp", "dns_record"]
    await _answer(db_session, action)

    assert await _check(db_session, site) == []
    brain.answers = False
    assert await _check(db_session, site) == []
    brain.answers = True
    assert await _check(db_session, site) == []


@pytest.mark.parametrize("action", ["ignore", "accept"])
async def test_a_loss_after_the_resource_was_back_is_news(db_session, world, action: str) -> None:
    site, brain = world
    brain.dhcp = True
    await _check(db_session, site)
    await _answer(db_session, action)

    brain.record, brain.dhcp = True, False  # both put right on the device
    assert await _check(db_session, site) == []
    brain.record, brain.dhcp = False, True

    assert await _check(db_session, site) == ["dhcp", "dns_record"]


@pytest.mark.parametrize("action", ["ignore", "accept"])
async def test_a_dhcp_server_made_again_after_its_removal_is_news(
    db_session, world, action: str
) -> None:
    """Review of E114: a DHCP server is mostly put right by removing it. It was in no row
    then, so the answer stood for good and one made again later was never reported."""
    site, brain = world
    brain.dhcp = True
    assert "dhcp" in await _check(db_session, site)
    await _answer(db_session, action)

    brain.listed = False
    assert await _check(db_session, site) == []
    brain.listed = True

    assert await _check(db_session, site) == ["dhcp"]
