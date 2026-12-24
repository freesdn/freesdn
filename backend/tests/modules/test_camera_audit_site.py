# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The Logs page of a site shows what was done to its cameras and recorders (E1210).

No audit record of a camera, a recorder or an evidence hold named a site, so the records
were left out as soon as a site was chosen on the Logs page.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import CurrentUser
from app.models.core import Organization, Site, User
from app.modules.cameras import api as cameras_api
from app.modules.cameras.models import NVR, Camera, CameraEvent
from app.services.audit import AuditAction, AuditQuery, AuditService, ResourceType


@pytest.fixture
async def yard(db_session: AsyncSession) -> SimpleNamespace:
    """Two sites, each with a camera; the first with a recorder and an event as well."""
    tag = uuid4().hex[:12]
    org = Organization(id=uuid4(), name="Yard", slug=f"yard-{tag}")
    db_session.add(org)
    await db_session.flush()
    here, there = (
        Site(id=uuid4(), organization_id=org.id, name=name, slug=f"{name}-{tag}")
        for name in ("here", "there")
    )
    user = User(
        id=uuid4(),
        email=f"yard-{tag}@example.com",
        username=f"yard-{tag}",
        hashed_password="not-used",
        role="org_admin",
        is_active=True,
        is_verified=True,
        organization_id=org.id,
    )
    db_session.add_all([here, there, user])
    await db_session.flush()
    door, gate = (
        Camera(
            id=uuid4(),
            organization_id=org.id,
            site_id=site.id,
            name=name,
            ip_address=address,
            channel_id=1,
        )
        for site, name, address in ((here, "Door", "192.0.2.41"), (there, "Gate", "192.0.2.42"))
    )
    recorder = NVR(
        id=uuid4(), organization_id=org.id, site_id=here.id, name="NVR", ip_address="192.0.2.40"
    )
    db_session.add_all([door, gate, recorder])
    await db_session.flush()
    event = CameraEvent(
        id=uuid4(),
        organization_id=org.id,
        camera_id=door.id,
        event_type="motion",
        timestamp=datetime.now(UTC),
    )
    db_session.add(event)
    await db_session.flush()
    return SimpleNamespace(
        db=db_session,
        org=org,
        here=here,
        there=there,
        user=user,
        door=door,
        gate=gate,
        recorder=recorder,
        event=event,
    )


async def _logs(yard: SimpleNamespace, site: Site) -> list[Any]:
    """What the Logs page shows with this site chosen."""
    entries, _ = await AuditService(yard.db).query(
        AuditQuery(organization_id=yard.org.id, site_id=site.id)
    )
    return entries


@pytest.mark.parametrize(
    ("kind", "named"),
    [
        (ResourceType.CAMERA, "door"),
        (ResourceType.NVR, "recorder"),
        (ResourceType.CAMERA_EVENT, "event"),
    ],
)
async def test_a_record_is_shown_with_its_site_chosen(
    yard: SimpleNamespace, kind: ResourceType, named: str
) -> None:
    row = getattr(yard, named)

    await AuditService(yard.db).log(
        action=AuditAction.UPDATE,
        resource_type=kind,
        resource_id=row.id,
        organization_id=yard.org.id,
        actor_id=yard.user.id,
    )

    assert [str(entry.resource_id) for entry in await _logs(yard, yard.here)] == [str(row.id)]
    assert await _logs(yard, yard.there) == []


async def test_the_record_of_a_deleted_camera_is_shown_too(yard: SimpleNamespace) -> None:
    yard.door.deleted_at = datetime.now(UTC)
    await yard.db.flush()

    await AuditService(yard.db).log(
        action=AuditAction.DELETE,
        resource_type=ResourceType.CAMERA,
        resource_id=yard.door.id,
        organization_id=yard.org.id,
        actor_id=yard.user.id,
    )

    assert len(await _logs(yard, yard.here)) == 1


async def test_what_has_no_site_is_still_recorded(yard: SimpleNamespace) -> None:
    """A recording template is logged as a camera, with an id that no camera has."""
    entry = await AuditService(yard.db).log(
        action=AuditAction.CREATE,
        resource_type=ResourceType.CAMERA,
        resource_id=uuid4(),
        organization_id=yard.org.id,
        actor_id=yard.user.id,
        strict=True,
    )

    assert entry.site_id is None


async def test_holds_on_the_cameras_of_two_sites_are_shown_at_each(
    yard: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.tasks.cameras.archive_evidence.delay", MagicMock())
    ended = datetime.now(UTC) - timedelta(hours=1)
    body = cameras_api.EvidenceBatchCreateRequest(
        camera_ids=[yard.door.id, yard.gate.id],
        start_time=ended - timedelta(minutes=5),
        end_time=ended,
    )

    await cameras_api.create_evidence_batch(
        body, current_user=CurrentUser(user=yard.user, permissions=["*"]), session=yard.db
    )

    for site in (yard.here, yard.there):
        (entry,) = await _logs(yard, site)
        assert entry.extra_metadata["action"] == "evidence_batch"
        assert entry.extra_metadata["count"] == len(entry.extra_metadata["archive_ids"]) == 1
