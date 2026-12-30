# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A recorder is asked with the adapter of the vendor its row names.

E1198: a vendor that is Hikvision's name and more was asked as an ONVIF recorder, and the page
said "This recorder does not offer ..." for the storage and the holidays it has. A recorder
saved without a vendor is asked as it always was: its type "hikvision" is only the one every
recorder gets by default, and one that works over ONVIF must go on working. Each test stops
where the adapter is made, so nothing is contacted.
"""

from __future__ import annotations

import inspect
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.adapters.hikvision.adapter import HikvisionAdapter
from app.adapters.onvif.adapter import ONVIFAdapter
from app.adapters.unifi_protect.adapter import UniFiProtectAdapter
from app.core.crypto import encrypt_credential
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.core import User
from app.modules.cameras import api
from app.modules.cameras.models import Camera
from app.modules.cameras.schemas import HolidayUpdateRequest, PlaybackHLSStartRequest
from app.modules.cameras.service import (
    AudioService,
    NVRDiscoveryService,
    RecordingService,
    StreamService,
    ThermalService,
)


class _Made(Exception):
    """The adapter that was made for the recorder."""

    def __init__(self, adapter: Any) -> None:
        super().__init__(type(adapter).__name__)
        self.adapter = adapter


def _recorder(device_type: str | None, vendor: str | None) -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        site_id=uuid4(),
        ip_address="10.1.2.10",
        port=80,
        username="u",
        password_encrypted=encrypt_credential("p"),
        device_type=device_type,
        vendor=vendor,
    )


def _found(row: Any) -> MagicMock:
    return MagicMock(scalar_one_or_none=MagicMock(return_value=row))


@pytest.mark.parametrize(
    ("device_type", "vendor", "kind"),
    [
        ("hikvision", "HIKVISION Digital Technology", HikvisionAdapter),
        # Worked before, and goes on working: added over ONVIF, and a type of its own.
        ("onvif", "Hikvision", HikvisionAdapter),
        ("nvr", " HIKVISION ", HikvisionAdapter),
        ("onvif", "Dahua", ONVIFAdapter),
        ("onvif", None, ONVIFAdapter),
        # "hikvision" is only the type of a recorder saved without one.
        ("hikvision", "Dahua", ONVIFAdapter),
        ("hikvision", None, ONVIFAdapter),
        ("hikvision", " ", ONVIFAdapter),
        ("", None, ONVIFAdapter),
        # Names a Hikvision recorder may be sold under.
        ("hikvision", "Annke", ONVIFAdapter),
        ("hikvision", "House brand", ONVIFAdapter),
    ],
)
@pytest.mark.parametrize(
    "route",
    [
        api.get_nvr_storage,
        api.get_nvr_system_info,
        api.get_nvr_network,
        api.get_nvr_recording_status,
        api.search_nvr_recordings,
        api.reboot_nvr,
        api.get_playback_stream,
        api.get_nvr_channel_status,
        api.get_nvr_holidays,
        api.set_nvr_holidays,
    ],
    ids=lambda route: route.__name__,
)
async def test_a_recorder_s_page_asks_it_as_its_own_kind(
    monkeypatch: pytest.MonkeyPatch,
    route: Any,
    device_type: str | None,
    vendor: str | None,
    kind: type,
) -> None:
    nvr = _recorder(device_type, vendor)
    if (
        route is api.get_nvr_channel_status
        and device_type == "hikvision"
        and vendor in (None, " ", "Annke", "House brand")
    ):
        kind = HikvisionAdapter  # the one read that goes by the type, as the polls do
    for name in ("take_device_turn", "_enforce_nvr_configure", "_enforce_camera_access"):
        monkeypatch.setattr(api, name, AsyncMock())
    monkeypatch.setattr(api, "recorder_cameras", AsyncMock(return_value={}))

    def make(**login: Any) -> Any:
        raise _Made(NVRDiscoveryService._create_adapter(**login))

    user = User(
        id=uuid4(),
        email="admin@example.com",
        username="admin",
        organization_id=nvr.organization_id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    camera = SimpleNamespace(channel_id=1)
    db = SimpleNamespace(execute=AsyncMock(return_value=_found(camera)))
    named = {
        "nvr_id": nvr.id,
        "camera_id": uuid4(),
        "current_user": CurrentUser(
            user=user, permissions=list(DEFAULT_ROLE_PERMISSIONS["org_admin"])
        ),
        "service": SimpleNamespace(_create_adapter=make),
        "nvr_service": SimpleNamespace(get_nvr=AsyncMock(return_value=nvr), db=db),
        "body": HolidayUpdateRequest(holidays=[]),
        "confirmed": True,
        "channel": 1,
        "start_time": "2026-12-23T10:00:00Z",
        "end_time": "2026-12-23T11:00:00Z",
        "max_results": 10,
    }

    with pytest.raises(_Made) as made:
        await route(**{name: named[name] for name in inspect.signature(route).parameters})

    assert type(made.value.adapter) is kind


NOON = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)


def _the_camera(db: Any) -> Any:
    return SimpleNamespace(get_camera=AsyncMock(return_value=db.camera))


THROUGH_ITS_RECORDER = {
    "snapshot": lambda db, camera, org: StreamService(db).get_snapshot(camera, org),
    "recorded-frame": lambda db, camera, org: RecordingService(db).get_playback_frame(
        camera, NOON, org
    ),
    "audio": lambda db, camera, org: AudioService(db)._get_camera_and_adapter(camera, org),
    "thermal": lambda db, camera, org: ThermalService(db).get_thermal_data(camera, org),
    "thermal-alert": lambda db, camera, org: ThermalService(db).set_threshold_alert(
        camera_id=camera, min_temp=0, max_temp=60, organization_id=org
    ),
    "timeline": lambda db, camera, _org: api.get_camera_timeline(
        camera, SimpleNamespace(), _the_camera(db), db, NOON, NOON
    ),
    "recorded-video": lambda db, camera, _org: api.start_playback_hls_stream(
        camera, PlaybackHLSStartRequest(start_time=NOON), SimpleNamespace(), _the_camera(db), db
    ),
}

#: Only Hikvision's API finds these by time.
FOOTAGE = ("recorded-frame", "timeline", "recorded-video")


@pytest.mark.parametrize(
    ("device_type", "vendor", "camera_vendor", "kind"),
    [
        ("hikvision", "HIKVISION Digital Technology", None, HikvisionAdapter),
        ("onvif", "Hikvision", None, HikvisionAdapter),
        # The recorder is asked, not the camera.
        ("onvif", "Dahua", "Hikvision", ONVIFAdapter),
        # One without a vendor: what the camera says, as before.
        ("hikvision", None, "Hikvision", HikvisionAdapter),
        ("hikvision", None, "Acme", ONVIFAdapter),
        ("hikvision", None, None, ONVIFAdapter),
        # "hikvision" is only the type of a recorder saved without one.
        ("hikvision", "Dahua", None, ONVIFAdapter),
        ("hikvision", "unifi_protect", None, UniFiProtectAdapter),
        # Names a Hikvision recorder may be sold under; see FOOTAGE.
        ("hikvision", "Annke", None, ONVIFAdapter),
        ("hikvision", "Annke", "Acme", ONVIFAdapter),
        ("hikvision", "House brand", None, ONVIFAdapter),
        ("onvif", "Annke", None, ONVIFAdapter),
    ],
)
@pytest.mark.parametrize("use", THROUGH_ITS_RECORDER)
async def test_a_camera_is_reached_through_its_recorder_s_own_kind(
    monkeypatch: pytest.MonkeyPatch,
    use: str,
    device_type: str,
    vendor: str | None,
    camera_vendor: str | None,
    kind: type,
) -> None:
    """E1198. E1270: a camera behind an Annke, which the polls read over Hikvision's API, had
    no timeline, as that was looked for over ONVIF."""
    nvr = _recorder(device_type, vendor)
    if use in ("timeline", "recorded-video") and not (vendor or camera_vendor):
        kind = HikvisionAdapter  # what these two always took when nothing is named
    if use in FOOTAGE and device_type == "hikvision" and vendor in ("Annke", "House brand"):
        kind = HikvisionAdapter
    camera = SimpleNamespace(
        id=uuid4(),
        organization_id=nvr.organization_id,
        nvr_id=nvr.id,
        channel_id=1,
        vendor=camera_vendor,
        settings={"thermal_enabled": True},
    )
    create = StreamService._create_camera_adapter

    def make(**login: Any) -> Any:
        raise _Made(create(**login))

    monkeypatch.setattr(StreamService, "_create_camera_adapter", staticmethod(make))
    for name in ("_enforce_camera_access", "_camera_turn"):
        monkeypatch.setattr(api, name, AsyncMock())
    monkeypatch.setattr(api, "org_scope_or_platform", lambda _user: nvr.organization_id)

    async def rows(statement: Any) -> Any:
        return _found(camera if statement.column_descriptions[0]["entity"] is Camera else nvr)

    db = SimpleNamespace(execute=rows, camera=camera)

    with pytest.raises(_Made) as made:
        await THROUGH_ITS_RECORDER[use](db, camera.id, nvr.organization_id)

    assert type(made.value.adapter) is kind
