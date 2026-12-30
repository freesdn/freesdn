# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A camera's answer says whether its recorder reports if it is online (E1563).

An ONVIF recorder lists its cameras and has no word for their state. They are kept as
online, so that they stay on the camera wall, and the page had no way to say that nobody
reported it.

Real PostgreSQL; no device is contacted.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest

from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.core import Organization, Site, User
from app.modules.cameras import api
from app.modules.cameras.models import NVR, Camera
from app.modules.cameras.schemas import CameraListResponse, CameraResponse, NVRRef, NVRResponse
from app.modules.cameras.service import CameraService, NVRService


@pytest.mark.parametrize(
    ("recorder", "reported"),
    [
        ({"vendor": "Hikvision", "device_type": "hikvision"}, True),
        ({"vendor": "ONVIF", "device_type": "onvif"}, False),
        ({"vendor": "Dahua", "device_type": "hikvision"}, False),
        (None, None),
    ],
    ids=["hikvision", "onvif", "another-maker", "no-recorder"],
)
async def test_every_answer_says_it(db_session: Any, recorder: Any, reported: Any) -> None:
    db = db_session
    org = Organization(name="status", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db.add(site)
    await db.flush()
    at = {"organization_id": org.id, "site_id": site.id, "ip_address": "192.0.2.8"}
    nvr = NVR(**at, name="recorder", port=80, **recorder) if recorder else None
    if nvr is not None:
        db.add(nvr)
        await db.flush()
    camera = Camera(
        **at, nvr_id=nvr.id if nvr else None, channel_id=1, name="gate", port=554, status="online"
    )
    row = User(
        email=f"{uuid4().hex[:8]}@example.com",
        username=uuid4().hex[:12],
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    db.add_all([camera, row])
    await db.commit()
    user = CurrentUser(user=row, permissions=list(DEFAULT_ROLE_PERMISSIONS["org_admin"]))
    service = CameraService(db)

    listed = CameraListResponse.model_validate(
        await api.list_cameras(user, service, search=None, vendor=None, limit=50, offset=0)
    )
    one = CameraResponse.model_validate(await api.get_camera(camera.id, user, service))

    for answer in (listed.items[0], one):
        assert answer.status == "online"
        assert (answer.nvr and answer.nvr.reports_camera_status) is reported
        assert (answer.nvr is None) is (recorder is None)
    if nvr is not None:
        own = await api.get_nvr(nvr.id, user, NVRService(db))
        assert NVRResponse.model_validate(own).reports_camera_status is reported


def test_a_recorder_that_is_only_named_says_nothing() -> None:
    assert NVRRef(id=uuid4(), name="recorder").reports_camera_status is None
