# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the first administrator of an installation makes on the camera pages is made (E1759).

The account of the setup is a super administrator with an organization. ``org_scope_or_platform``
answers None for it, a filter for reading that means every organization. Five routes stored
that None as the owner: an evidence hold, alone and for several cameras, a camera group, a
view and a recording template each answered "Internal server error", on every installation.
Audit entries and events carried the same None, and nobody in the organization saw them.
So did the record of each change of a camera's settings, and a browser that subscribed to
the camera alerts was refused with the same error, or, subscribed before, not let go.

Real PostgreSQL and the real routes; no device is contacted.
"""

from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from app.core.dependencies import (
    DEFAULT_ROLE_PERMISSIONS,
    CurrentUser,
    get_current_active_user,
)
from app.core.middleware import setup_exception_handlers
from app.db import get_session
from app.models.core import Site
from app.models.security_audit import AuditLogRecord
from app.modules.cameras import api
from app.modules.cameras.models import (
    Camera,
    CameraGroup,
    CameraView,
    EvidenceArchive,
    PushSubscription,
    Recording,
    RecordingScheduleTemplate,
)
from tests.account_helpers import account, organization

ROUTERS = (
    api.evidence_router,
    api.group_router,
    api.view_router,
    api.template_router,
    api.push_router,
    api.router,
)
WINDOW = {"start_time": "2026-12-01T10:00:00Z", "end_time": "2026-12-01T10:05:00Z"}
PERIOD = {key: datetime.fromisoformat(value) for key, value in WINDOW.items()}

ROWS = [
    ("/evidence", lambda c: {"camera_id": c, **WINDOW}, EvidenceArchive),
    ("/evidence/batch", lambda c: {"camera_ids": [c], **WINDOW}, EvidenceArchive),
    ("/groups/", lambda c: {"name": "yard", "camera_ids": [c]}, CameraGroup),
    ("/views/", lambda c: {"name": "wall", "layout": "2x2", "camera_ids": [c]}, CameraView),
    ("/recording-templates/", lambda _c: {"name": "t", "schedule": {}}, RecordingScheduleTemplate),
]


@pytest.fixture
async def desk(db_session, monkeypatch) -> Any:
    db = db_session
    org = await organization(db)
    site = Site(id=uuid4(), organization_id=org.id, name="hq", slug=uuid4().hex)
    db.add(site)
    await db.flush()
    camera = Camera(
        id=uuid4(),
        organization_id=org.id,
        site_id=site.id,
        name="gate",
        ip_address="192.0.2.21",
        port=80,
        vendor="hikvision",
        device_type="hikvision",
    )
    db.add(camera)
    users = {role: await account(db, org, role) for role in ("super_admin", "org_admin")}
    users["no organization"] = await account(db, None, "super_admin")
    await db.commit()
    recorded: list[Any] = []

    class Audit(api.AuditService):
        async def log(self, *args: Any, **entry: Any) -> Any:
            recorded.append(entry["organization_id"])
            return await super().log(*args, **entry)

    monkeypatch.setattr(api, "AuditService", Audit)
    monkeypatch.setattr("app.tasks.cameras.archive_evidence.delay", lambda *_a, **_k: None)
    who: dict[str, CurrentUser] = {}

    async def session() -> Any:
        yield db

    application = FastAPI()
    setup_exception_handlers(application)
    for router in ROUTERS:
        application.include_router(router)
    application.dependency_overrides[get_session] = session
    application.dependency_overrides[get_current_active_user] = lambda: who["is"]

    async def ask(role: str, method: str, path: str, body: Any = None) -> Any:
        user = users[role]
        who["is"] = CurrentUser(
            user,
            permissions=list(DEFAULT_ROLE_PERMISSIONS[user.role]),
            accessible_site_ids=set(),
        )
        return await client.request(method, path, json=body)

    transport = ASGITransport(app=application, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield SimpleNamespace(db=db, org=org, camera=camera, ask=ask, recorded=recorded)


@pytest.mark.parametrize("role", ["super_admin", "org_admin"])
@pytest.mark.parametrize(("path", "body", "model"), ROWS)
async def test_it_is_made_belongs_to_the_organization_and_is_recorded_there(
    desk, role: str, path: str, body: Any, model: Any
) -> None:
    made = await desk.ask(role, "POST", path, body(str(desk.camera.id)))

    assert made.status_code == 201, made.text
    rows = (
        await desk.db.scalars(select(model).where(model.organization_id == desk.org.id))
    ).all()
    assert len(rows) == 1
    assert desk.recorded
    assert set(desk.recorded) == {desk.org.id}
    listed = (await desk.ask(role, "GET", path.removesuffix("/batch"))).json()
    listed = listed["items"] if isinstance(listed, dict) else listed
    assert str(rows[0].id) in {item["id"] for item in listed}


@pytest.mark.parametrize("path", ["/groups/", "/views/", "/recording-templates/"])
async def test_without_an_organization_of_their_own_it_is_refused(desk, path: str) -> None:
    body = {"name": "new", "layout": "2x2", "schedule": {}}
    refused = await desk.ask("no organization", "POST", path, body)
    assert refused.status_code == 403, refused.text
    assert "Organization context required" in refused.text


def test_a_record_names_what_it_is_about_first() -> None:
    own, other = uuid4(), uuid4()
    first = SimpleNamespace(is_superuser=True, organization_id=own, _scoped=False)
    assert api._record_org(first) == own
    assert api._record_org(first, SimpleNamespace(organization_id=other)) == other
    assert api._record_org(first, SimpleNamespace(organization_id=None)) == own


@pytest.mark.parametrize("role", ["super_admin", "org_admin"])
async def test_the_record_of_a_deleted_hold_is_the_organization_s(desk, role: str) -> None:
    hold = EvidenceArchive(
        organization_id=desk.org.id, camera_id=desk.camera.id, status="ready", **PERIOD
    )
    desk.db.add(hold)
    await desk.db.flush()

    gone = await desk.ask(role, "DELETE", f"/evidence/{hold.id}")

    assert gone.status_code == 200, gone.text
    owners = await desk.db.scalars(
        select(AuditLogRecord.organization_id).where(
            AuditLogRecord.extra_metadata["archive_id"].astext == str(hold.id)
        )
    )
    assert owners.all() == [desk.org.id]


@pytest.mark.parametrize("role", ["super_admin", "org_admin"])
async def test_a_browser_can_subscribe_to_the_alerts_and_leave(
    desk, role: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.modules.cameras.push_service.push_enabled", lambda: True)
    address = {"endpoint": f"https://push.example.com/send/{uuid4().hex}"}
    keys = {"p256dh": "p", "auth": "a"}
    left = select(func.count()).where(
        PushSubscription.endpoint == address["endpoint"],
        PushSubscription.organization_id == desk.org.id,
    )

    made = await desk.ask(role, "POST", "/push/subscribe", {**address, "keys": keys})
    assert made.status_code == 200, made.text
    assert await desk.db.scalar(left) == 1

    gone = await desk.ask(role, "POST", "/push/unsubscribe", address)
    assert gone.json() == {"success": True, "removed": 1}
    assert await desk.db.scalar(left) == 0


@pytest.mark.parametrize("role", ["super_admin", "org_admin"])
async def test_a_stored_recording_is_found_by_the_search(desk, role: str) -> None:
    """The answer declares text and got the row's own id and times: a 500 for each row."""
    row = Recording(
        organization_id=desk.org.id,
        camera_id=desk.camera.id,
        recording_type="motion",
        duration_seconds=300,
        file_size_bytes=1024,
        **PERIOD,
    )
    desk.db.add(row)
    await desk.db.flush()

    found = await desk.ask(role, "GET", f"/recordings/search?camera_id={desk.camera.id}")

    assert found.status_code == 200, found.text
    assert found.json() == {
        "items": [
            {
                "id": str(row.id),
                "start_time": PERIOD["start_time"].isoformat(),
                "end_time": PERIOD["end_time"].isoformat(),
                "recording_type": "motion",
                "duration_seconds": 300,
                "channel": None,
                "file_size": 1024,
            }
        ],
        "total": 1,
    }
