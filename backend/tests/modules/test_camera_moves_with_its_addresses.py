# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A camera without a recorder takes its stored addresses along when it moves (E1475, E1510).

Its address or port could be changed, and the stream and snapshot addresses stored with it
kept naming the old host: live view opened that one, and without the login, since it was no
longer the camera's own. A recorder's cameras have moved with it since E168.

Real PostgreSQL.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.core.crypto import encrypt_credential
from app.modules.cameras import api
from app.modules.cameras.models import Camera
from app.modules.cameras.schemas import CameraUpdateRequest
from app.modules.cameras.service import CameraService
from tests.security.test_camera_grant_limits_writes import fleet as fleet

OLD, NEW = "192.0.2.30", "192.0.2.99"
FIELDS = ("rtsp_main_stream", "rtsp_sub_stream", "snapshot_url")


async def _alone(fleet: Any, main: str, sub: str, snapshot: str, **fields: Any) -> Camera:
    row = Camera(
        **{
            "organization_id": fleet.org.id,
            "site_id": fleet.nvr.site_id,
            "name": "door",
            "ip_address": OLD,
            "port": 554,
            "web_port": 80,
            "username": "viewer",
            "password_encrypted": encrypt_credential("stored"),
            "vendor": "onvif",
            "device_type": "onvif",
            "rtsp_main_stream": main,
            "rtsp_sub_stream": sub,
            "snapshot_url": snapshot,
            **fields,
        }
    )
    fleet.db.add(row)
    await fleet.db.commit()
    return row


async def _patch(fleet: Any, camera: Camera, **change: Any) -> list[str | None]:
    """What is stored of its three addresses after the request."""
    await api.update_camera(
        camera.id,
        CameraUpdateRequest(**change),
        await fleet.user("org_admin"),
        CameraService(fleet.db),
    )
    await fleet.db.refresh(camera)
    return [getattr(camera, field) for field in FIELDS]


@pytest.mark.parametrize(
    ("stored", "change", "after"),
    [
        (
            (f"rtsp://{OLD}:554/a", f"rtsp://{OLD}:554/b?x=1", f"http://{OLD}:80/snap.jpg"),
            {"ip_address": NEW},
            [f"rtsp://{NEW}:554/a", f"rtsp://{NEW}:554/b?x=1", f"http://{NEW}:80/snap.jpg"],
        ),
        (
            (f"rtsp://{OLD}:554/a", f"rtsp://{OLD}/b", f"http://{OLD}/snap.jpg"),
            {"ip_address": NEW, "port": 8554, "web_port": 8080},
            [f"rtsp://{NEW}:8554/a", f"rtsp://{NEW}:8554/b", f"http://{NEW}:8080/snap.jpg"],
        ),
        (
            (f"rtsp://{OLD}/a", f"rtsp://{OLD}:7070/b", f"http://{OLD}:8000/snap.jpg"),
            {"ip_address": NEW, "port": 8554, "web_port": 8080},
            [f"rtsp://{NEW}:8554/a", f"rtsp://{NEW}:7070/b", f"http://{NEW}:8000/snap.jpg"],
        ),
        (
            (f"rtsp://{OLD}/a", f"rtsp://{OLD}/b", f"https://{OLD}/snap.jpg"),
            {"ip_address": NEW, "web_port": 8080},
            [f"rtsp://{NEW}/a", f"rtsp://{NEW}/b", f"https://{NEW}/snap.jpg"],
        ),
    ],
    ids=["host", "host and ports", "on ports of their own", "no port named"],
)
async def test_the_addresses_go_with_the_camera(
    fleet: Any, stored: tuple[str, str, str], change: dict[str, Any], after: list[str]
) -> None:
    """``port`` is the camera's RTSP port and ``web_port`` that of its web API. An address
    that names no port is on the usual one."""
    camera = await _alone(fleet, *stored)
    assert await _patch(fleet, camera, **change, password="again") == after


@pytest.mark.parametrize("snapshot", [f"http://{OLD}/snap.jpg", f"http://{OLD}:80/snap.jpg"])
async def test_another_web_port_moves_the_snapshot_only(fleet: Any, snapshot: str) -> None:
    streams = (f"rtsp://{OLD}:554/a", f"rtsp://{OLD}:80/b")
    camera = await _alone(fleet, *streams, snapshot)
    after = await _patch(fleet, camera, web_port=8080)
    assert after == [*streams, f"http://{OLD}:8080/snap.jpg"]


async def test_what_is_not_the_camera_s_old_address_stays(fleet: Any) -> None:
    """An address elsewhere, one with a login typed into it (given for the old host), one
    the request sets itself, and those of a recorder's camera, which go with that one."""
    typed = f"rtsp://viewer:own@{OLD}:554/a"
    camera = await _alone(
        fleet, typed, "rtsp://192.0.2.50:554/b", f"http://{OLD}/snap.jpg", port=8899
    )
    assert await _patch(fleet, camera, ip_address=NEW, password="again") == [
        typed,
        "rtsp://192.0.2.50:554/b",
        f"http://{NEW}/snap.jpg",
    ]

    given = f"rtsp://{OLD}:554/given"
    camera = await _alone(fleet, f"rtsp://{OLD}/a", f"rtsp://{OLD}/b", f"http://{OLD}/s.jpg")
    assert await _patch(
        fleet, camera, ip_address=NEW, password="again", rtsp_main_stream=given
    ) == [given, f"rtsp://{NEW}/b", f"http://{NEW}/s.jpg"]

    kept = (f"rtsp://{OLD}:554/a", f"rtsp://{OLD}:554/b", f"http://{OLD}:80/s.jpg")
    camera = await _alone(fleet, *kept, nvr_id=fleet.nvr.id)
    assert await _patch(fleet, camera, ip_address=NEW, password="again") == [*kept]


async def test_live_view_opens_the_new_address_with_the_login(fleet: Any) -> None:
    """Fails on the old update: it opened the old host, without the login."""
    camera = await _alone(fleet, f"rtsp://{OLD}:554/a", f"rtsp://{OLD}:554/b", "")
    await _patch(fleet, camera, ip_address=NEW, port=8554, password="again")
    opened = await api._live_stream_with_login(camera, fleet.db, NEW, "viewer", "pw", "main")
    assert opened == f"rtsp://viewer:pw@{NEW}:8554/a"
