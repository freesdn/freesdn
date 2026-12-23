# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A camera that refuses a PTZ tour write says why.

Hikvision answers a refused ISAPI write with HTTP 200 and a ResponseStatus whose
statusString says why; the adapter turns that into ``success: False`` with the
reason. The tour routes dropped it: a refused start or stop answered 200 with
``success: false`` (the response model has no field for the reason), a refused save
or delete a bare 500 "Failed to update PTZ tour". Now each answers 502 with the
camera's reason, as the other camera writes report a refusal (PTZ moves, thermal
thresholds). Asked for by the UI review (UI-REVIEW-27.01.md, 2026-12-08).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException

import app.core.runtime_flags as rf
from app.core.config import settings
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.core import Organization, Site, User
from app.modules.cameras import api
from app.modules.cameras.models import Camera
from app.modules.cameras.schemas import PTZPatrolAction, PTZPatrolCreateRequest

HOST = "192.0.2.67"
REFUSED = {
    "success": False,
    "status_code": 200,
    "isapi_status_code": "4",
    "error": "Device rejected the change: Invalid Operation (notSupport)",
}


@pytest.fixture
def mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(settings, "DEVICE_WRITE_SLOT_WAIT_SECONDS", 0.2)


@pytest_asyncio.fixture
async def camera(db_session) -> Any:
    org = Organization(name="cam tours", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    # A stored row as well: the routes look up the camera's grant by it.
    row = Camera(organization_id=org.id, site_id=site.id, name="gate", ip_address=HOST, port=554)
    db_session.add(row)
    await db_session.commit()
    return SimpleNamespace(
        id=row.id,
        organization_id=org.id,
        site_id=site.id,
        name="gate",
        ip_address=HOST,
        nvr_id=None,
    )


@pytest.fixture
def refusing(monkeypatch: pytest.MonkeyPatch, camera: Any) -> tuple[Any, Any]:
    class _Camera:
        host = HOST

        async def start_patrol(self, *_a: Any, **_k: Any) -> dict[str, Any]:
            return dict(REFUSED)

        async def stop_patrol(self, *_a: Any, **_k: Any) -> dict[str, Any]:
            return dict(REFUSED)

        async def set_patrol(self, *_a: Any, **_k: Any) -> dict[str, Any]:
            return dict(REFUSED)

        async def delete_patrol(self, *_a: Any, **_k: Any) -> dict[str, Any]:
            return dict(REFUSED)

        async def disconnect(self) -> None:
            return None

    async def _adapter(_camera: Any, _session: Any) -> tuple[Any, int]:
        return _Camera(), 1

    class _Service:
        async def get_camera(self, *_a: Any, **_k: Any) -> Any:
            return camera

    monkeypatch.setattr(api, "_get_adapter_for_camera", _adapter)
    user = User(
        id=uuid4(),
        email="admin@example.com",
        username="admin",
        organization_id=camera.organization_id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    principal = CurrentUser(user=user, permissions=list(DEFAULT_ROLE_PERMISSIONS["org_admin"]))
    return principal, _Service()


def _is_the_cameras_refusal(exc: HTTPException, what: str) -> None:
    assert exc.status_code == 502
    assert exc.detail == f"The camera did not {what}: {REFUSED['error']}"


@pytest.mark.parametrize(
    ("route", "what"), [("start", "start the tour"), ("stop", "stop the tour")]
)
async def test_a_refused_start_or_stop_says_why(
    db_session, camera, mode, refusing, route: str, what: str
) -> None:
    principal, service = refusing
    endpoint = api.start_ptz_tour if route == "start" else api.stop_ptz_tour
    with pytest.raises(HTTPException) as caught:
        await endpoint(camera.id, 1, principal, service, db_session)
    _is_the_cameras_refusal(caught.value, what)


async def test_a_refused_save_or_delete_says_why(db_session, camera, mode, refusing) -> None:
    principal, service = refusing
    tour = PTZPatrolCreateRequest(name="gate", actions=[PTZPatrolAction(preset_id=1)])
    with pytest.raises(HTTPException) as caught:
        await api.set_ptz_tour(camera.id, 1, tour, principal, service, db_session)
    _is_the_cameras_refusal(caught.value, "save the tour")
    with pytest.raises(HTTPException) as caught:
        await api.delete_ptz_tour(camera.id, 1, principal, service, db_session)
    _is_the_cameras_refusal(caught.value, "delete the tour")


async def test_a_close_that_fails_does_not_replace_the_refusal(
    db_session, camera, mode, refusing, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A close that failed in the route's ``finally`` replaced the camera's refusal
    with its own error. The close is logged and the refusal stands."""
    principal, service = refusing
    opened = api._get_adapter_for_camera
    closes: list[str] = []

    async def _failing_close() -> None:
        closes.append("close")
        raise OSError("connection reset while closing")

    async def _adapter(cam: Any, session: Any) -> tuple[Any, int]:
        adapter, channel = await opened(cam, session)
        adapter.disconnect = _failing_close
        return adapter, channel

    monkeypatch.setattr(api, "_get_adapter_for_camera", _adapter)
    with pytest.raises(HTTPException) as caught:
        await api.start_ptz_tour(camera.id, 1, principal, service, db_session)
    _is_the_cameras_refusal(caught.value, "start the tour")
    with pytest.raises(HTTPException) as caught:
        await api.delete_ptz_tour(camera.id, 1, principal, service, db_session)
    _is_the_cameras_refusal(caught.value, "delete the tour")
    assert closes == ["close", "close"]  # each route did try to close
