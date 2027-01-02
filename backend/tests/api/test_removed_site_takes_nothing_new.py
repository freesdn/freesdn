# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A site that was removed takes nothing new (E1856).

A form can still hold a site that somebody removed meanwhile. The check of the caller's
sites says nothing to an administrator, so a phone scan, an incident, a correlation run and
a door went into the removed site, where nobody sees them.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import correlation
from app.models.core import Organization, Site
from app.modules.access_control.service import AccessControlService, CrossTenantError
from app.modules.voip import api as voip_api
from app.modules.voip import tasks
from app.modules.voip.schemas import DiscoveryScanRequest
from app.modules.voip.service import VoIPService
from app.schemas.correlation import CorrelationTriggerRequest, IncidentCreate


@pytest.fixture
async def at(db_session: Any) -> Any:
    """An administrator of an organization with one site in use and one removed, and a site
    of another organization."""
    org, other = uuid4(), uuid4()
    for one in (org, other):
        db_session.add(Organization(id=one, name="Removed site", slug=one.hex))
    await db_session.flush()
    sites = {name: uuid4() for name in ("used", "removed", "foreign")}
    for name, site in sites.items():
        db_session.add(
            Site(
                id=site,
                organization_id=other if name == "foreign" else org,
                name=name,
                slug=site.hex,
                deleted_at=datetime.now(UTC) if name == "removed" else None,
            )
        )
    await db_session.flush()
    user = SimpleNamespace(
        id=uuid4(),
        organization_id=org,
        role="org_admin",
        is_site_limited=False,
        accessible_site_ids=None,
        can_access_site=lambda _site: True,
        site_level_allows=lambda _level, _site: True,
        has_permission=lambda _name: True,
    )
    return SimpleNamespace(db=db_session, org=org, user=user, **sites)


async def _scan(at: Any, site: UUID) -> Any:
    body = DiscoveryScanRequest(site_id=site, subnet="192.0.2.0/28")
    return await voip_api.trigger_discovery_scan(body, at.user, VoIPService(at.db), at.db)


async def _incident(at: Any, site: UUID) -> Any:
    body = IncidentCreate(site_id=site, title="Link down", severity="high")
    return await correlation.create_incident(body, at.db, at.user)


async def _correlation(at: Any, site: UUID) -> Any:
    body = CorrelationTriggerRequest(site_id=site, dry_run=True)
    return await correlation.trigger_correlation(body, at.db, at.user)


ROUTES = [_scan, _incident, _correlation]


@pytest.mark.parametrize("route", ROUTES, ids=["scan", "incident", "correlation"])
@pytest.mark.parametrize("site", ["used", "removed", "foreign"])
async def test_only_a_site_in_use_is_taken(
    route: Callable[[Any, UUID], Awaitable[Any]],
    site: str,
    at: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[Any] = []
    monkeypatch.setattr(
        tasks.run_discovery_scan_task, "apply_async", lambda *_a, **named: sent.append(named)
    )
    if route is _incident:
        made = AsyncMock(return_value=SimpleNamespace(id=uuid4()))
        monkeypatch.setattr(correlation.EventCorrelationService, "create_incident", made)
        monkeypatch.setattr(correlation, "publish_incident_event", AsyncMock())
    if site == "used":
        assert await route(at, at.used)
        assert len(sent) == (route is _scan)
        return
    with pytest.raises(HTTPException) as refused:
        await route(at, getattr(at, site))
    assert (refused.value.status_code, refused.value.detail) == (404, "Site not found")
    assert sent == []


async def test_a_door_is_not_added_to_a_removed_site(at: Any) -> None:
    service = AccessControlService(at.db, at.org)
    await service._assert_site_in_org(at.used)
    for site in (at.removed, at.foreign):
        with pytest.raises(CrossTenantError, match=f"site_id {site} is not"):
            await service.create_door({"site_id": site, "controller_id": uuid4(), "name": "Front"})
