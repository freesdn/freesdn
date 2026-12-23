# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A privacy mask, line or intrusion area the camera does not have is refused (E166).

A Hikvision camera has a fixed set of each. One it did not list was skipped, the rest was
written back and success answered: the operator drew a new privacy mask, saw it saved and
the area stayed in view. The write is refused whole now, before anything is sent, and the
answer names the id.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from fastapi import HTTPException

import app.core.runtime_flags as rf
from app.adapters.hikvision.adapter import HikvisionAdapter
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.core import Organization, Site, User
from app.modules.cameras import api, schemas
from app.modules.cameras.models import Camera

NS = 'version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema"'
MASKS = (
    f"<PrivacyMask {NS}><id>1</id><enabled>false</enabled><PrivacyMaskRegionList>"
    "<PrivacyMaskRegion><id>1</id><enabled>false</enabled><RegionCoordinatesList/>"
    "</PrivacyMaskRegion><PrivacyMaskRegion><id>2</id><enabled>false</enabled>"
    "<RegionCoordinatesList/></PrivacyMaskRegion></PrivacyMaskRegionList></PrivacyMask>"
)
LINES = (
    f"<LineDetection {NS}><id>1</id><enabled>false</enabled><LineItemList><LineItem>"
    "<id>1</id><enabled>false</enabled><sensitivityLevel>50</sensitivityLevel>"
    "<directionSensitivity>both</directionSensitivity><CoordinatesList/></LineItem>"
    "</LineItemList></LineDetection>"
)
AREAS = (
    f"<FieldDetection {NS}><id>1</id><enabled>false</enabled><FieldDetectionRegionList>"
    "<FieldDetectionRegion><id>1</id><enabled>false</enabled>"
    "<sensitivityLevel>50</sensitivityLevel><timeThreshold>0</timeThreshold>"
    "<RegionCoordinatesList/></FieldDetectionRegion></FieldDetectionRegionList>"
    "</FieldDetection>"
)
SQUARE = [{"x": 0, "y": 0}, {"x": 500, "y": 0}, {"x": 500, "y": 500}, {"x": 0, "y": 500}]
CASES = [
    pytest.param(
        MASKS, "set_privacy_masks", schemas.PrivacyMaskUpdateRequest, "regions", id="mask"
    ),
    pytest.param(LINES, "set_line_crossing", schemas.LineCrossingUpdateRequest, "rules", id="line"),
    pytest.param(
        AREAS,
        "set_intrusion_detection",
        schemas.IntrusionDetectionUpdateRequest,
        "rules",
        id="area",
    ),
]


class _Page:
    """Saves through the endpoint, to a camera that answers every read with one document."""

    def __init__(self, db: Any, camera: Any, user: CurrentUser, patch: Any) -> None:
        self.db, self.camera, self.user, self.patch = db, camera, user, patch
        self.sent: list[str] = []

    async def save(self, document: str, endpoint: str, body: Any) -> None:
        def answer(request: httpx.Request) -> httpx.Response:
            if request.method == "PUT":
                self.sent.append(request.content.decode())
                return httpx.Response(200, text="")
            return httpx.Response(200, text=document)

        adapter = HikvisionAdapter(host="192.0.2.66", username="u", password="p", port=80)
        adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
        adapter._connected = True
        self.patch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
        service = SimpleNamespace(get_camera=AsyncMock(return_value=self.camera))
        await getattr(api, endpoint)(self.camera.id, body, self.user, service, self.db)


@pytest_asyncio.fixture
async def page(db_session, monkeypatch: pytest.MonkeyPatch) -> _Page:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    org = Organization(name="masks", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    # A stored row as well: the routes look up the camera's grant by it.
    row = Camera(
        organization_id=org.id, site_id=site.id, name="gate", ip_address="192.0.2.66", port=554
    )
    db_session.add(row)
    await db_session.commit()
    camera = SimpleNamespace(
        id=row.id,
        organization_id=org.id,
        site_id=site.id,
        name="gate",
        ip_address="192.0.2.66",
        nvr_id=None,
    )
    user = User(
        id=uuid4(),
        email="admin@example.com",
        username="admin",
        organization_id=org.id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    principal = CurrentUser(user=user, permissions=list(DEFAULT_ROLE_PERMISSIONS["org_admin"]))
    return _Page(db_session, camera, principal, monkeypatch)


@pytest.mark.parametrize(("document", "endpoint", "model", "field"), CASES)
async def test_an_id_the_camera_does_not_have_is_refused_before_anything_is_sent(
    page: _Page, document: str, endpoint: str, model: Any, field: str
) -> None:
    """Fails on the old write: the document went out without the new mask, and the page
    said it was saved."""
    entries = [
        {"id": 1, "enabled": True, "coordinates": SQUARE},
        {"id": 7, "enabled": True, "coordinates": SQUARE},
    ]

    with pytest.raises(HTTPException) as refused:
        await page.save(document, endpoint, model(enabled=True, **{field: entries}))

    assert refused.value.status_code == 400
    assert " 7 " in refused.value.detail and "Nothing was changed" in refused.value.detail
    assert page.sent == []  # nor a rollback write


@pytest.mark.parametrize(("document", "endpoint", "model", "field"), CASES)
async def test_the_ones_it_has_are_written(
    page: _Page, document: str, endpoint: str, model: Any, field: str
) -> None:
    entries = [{"id": 1, "enabled": True, "coordinates": SQUARE}]

    await page.save(document, endpoint, model(enabled=True, **{field: entries}))

    (written,) = page.sent
    assert written.count("<enabled>true</enabled>") == 2  # the feature and its first entry
    assert "positionX" in written
