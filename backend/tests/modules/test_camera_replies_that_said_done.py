# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Camera endpoints that answered done, or empty, for what did not happen.

E165: a clip of a camera whose name has a letter outside Latin-1 could not be exported.
E169: a thermal alert that was switched off was written to the camera as on.
E170: an NVR storage read that failed was shown as an NVR with no disks.
E176: a long health history left out its newest part.
E179: stopping two-way audio answered "stopped" when the camera refused.
E633: recording tracks that could not be read were shown as a recorder with none.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import unquote
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException

import app.core.runtime_flags as runtime_flags
from app.adapters.hikvision.adapter import HikvisionAdapter
from app.adapters.onvif.adapter import ONVIFAdapter
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.core import Organization, Site, User
from app.modules.cameras import api
from app.modules.cameras.models import Camera, CameraHealthSnapshot
from app.modules.cameras.schemas import ThermalThresholdRequest, VideoExportRequest


@pytest.fixture(autouse=True)
def writes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)


def _admin(organization_id: Any = None) -> CurrentUser:
    user = User(
        id=uuid4(),
        email="admin@example.com",
        username="admin",
        organization_id=organization_id or uuid4(),
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=list(DEFAULT_ROLE_PERMISSIONS["org_admin"]))


def _hikvision(answer: Any) -> HikvisionAdapter:
    adapter = HikvisionAdapter(host="192.0.2.9", username="u", password="p", port=80)
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
    adapter._connected = True
    return adapter


async def _stored(db: Any, **fields: Any) -> Camera:
    org = Organization(name="replies", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db.add(site)
    await db.flush()
    camera = Camera(
        organization_id=org.id,
        site_id=site.id,
        name="gate",
        ip_address="192.0.2.9",
        port=554,
        channel_id=1,
        **fields,
    )
    db.add(camera)
    await db.commit()
    return camera


def _reads(camera: Any) -> Any:
    return SimpleNamespace(get_camera=AsyncMock(return_value=camera))


# ── E165 ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("name", ["Entrée Łódź", "倉庫 100%", "Door"])
async def test_a_clip_of_a_camera_with_any_name_is_exported(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    """Fails on the old headers: HTTP headers are Latin-1, so building the reply raised
    after the clip was ready."""
    adapter = SimpleNamespace(disconnect=AsyncMock(), ensure_recorded=AsyncMock())
    camera = SimpleNamespace(id=uuid4(), channel_id=1, name=name)
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
    monkeypatch.setattr(api, "record_before_handing_out", AsyncMock())
    start = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
    body = VideoExportRequest(start_time=start, end_time=start + timedelta(seconds=30))
    user = SimpleNamespace(
        id=uuid4(), email="a@example.com", organization_id=uuid4(), has_min_role=lambda _r: True
    )

    reply = await api.export_video_clip(camera.id, body, user, _reads(camera), MagicMock())

    shown = reply.headers["X-Export-Camera"]
    assert unquote(shown) == name
    assert shown.isascii()
    assert reply.headers["X-Export-Operator"] == "a@example.com"


# ── E169 ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("enabled", [True, False])
async def test_a_thermal_alert_is_written_as_it_was_set(
    db_session, monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    """Fails on the old write for False: the camera's rule was switched on."""
    sent: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        sent.append(request.content.decode())
        return httpx.Response(200, text="")

    camera = await _stored(db_session)
    monkeypatch.setattr(
        api, "_get_adapter_for_camera", AsyncMock(return_value=(_hikvision(answer), 1))
    )
    body = ThermalThresholdRequest(min_temp=0, max_temp=60, alert_enabled=enabled)

    await api.set_thermal_threshold(
        camera.id, body, _admin(camera.organization_id), _reads(camera), db_session
    )

    (rule,) = sent
    assert f"<enabled>{str(enabled).lower()}</enabled>" in rule


# ── E170, E633 ───────────────────────────────────────────────────────────────


async def _asked(monkeypatch: pytest.MonkeyPatch, route: Any, adapter: Any, vendor: str) -> Any:
    """What a recorder's page gets from ``route`` while the recorder is ``adapter``."""
    adapter.connect = AsyncMock(return_value=True)
    adapter.disconnect = AsyncMock()
    nvr = SimpleNamespace(
        id=uuid4(),
        site_id=uuid4(),
        ip_address="192.0.2.9",
        port=80,
        username="u",
        password_encrypted="x",
        vendor=vendor,
    )
    monkeypatch.setattr(api, "decrypt_credential", lambda _v: "p")
    monkeypatch.setattr(api, "take_device_turn", AsyncMock())
    monkeypatch.setattr(api, "_pinned_camera_address", AsyncMock(return_value="192.0.2.9"))
    service = SimpleNamespace(_create_adapter=lambda **_kw: adapter)
    return await route(
        nvr.id, _admin(), service, SimpleNamespace(get_nvr=AsyncMock(return_value=nvr))
    )


@pytest.mark.parametrize("vendor", ["hikvision", "onvif"])
async def test_a_storage_read_that_failed_is_not_an_nvr_without_disks(
    monkeypatch: pytest.MonkeyPatch, vendor: str
) -> None:
    """Fails on the old reply: 200 with no disks and 0 GB (Hikvision's error, or the
    refusal ONVIF gives, passed on as the storage)."""
    if vendor == "hikvision":
        adapter: Any = _hikvision(lambda _r: httpx.Response(500))
    else:
        adapter = ONVIFAdapter(host="192.0.2.9", username="u", password="p", port=80)

    with pytest.raises(HTTPException) as failed:
        await _asked(monkeypatch, api.get_nvr_storage, adapter, vendor)
    assert failed.value.status_code == 502


def _refusal(status: int, reason: str) -> httpx.Response:
    return httpx.Response(
        status,
        text='<ResponseStatus xmlns="http://www.hikvision.com/ver20/XMLSchema">'
        f"<statusCode>4</statusCode><subStatusCode>{reason}</subStatusCode></ResponseStatus>",
    )


def _onvif_that_refuses_its_recordings() -> ONVIFAdapter:
    adapter = ONVIFAdapter(host="192.0.2.9", username="u", password="p", port=80)
    adapter._connected = True
    adapter._onvif_caps.has_recording = True
    adapter._recording_service = SimpleNamespace(
        GetRecordings=MagicMock(side_effect=OSError("no answer"))
    )
    adapter._cam = MagicMock()
    return adapter


@pytest.mark.parametrize(
    "recorder",
    [
        lambda: _hikvision(lambda _r: httpx.Response(500)),
        lambda: _hikvision(lambda _r: httpx.Response(200, text="<html>busy")),
        lambda: _hikvision(lambda _r: _refusal(200, "deviceBusy")),
        _onvif_that_refuses_its_recordings,
    ],
    ids=["error", "unreadable", "refused", "onvif"],
)
async def test_recording_tracks_that_were_not_read_are_an_error(
    monkeypatch: pytest.MonkeyPatch, recorder: Any
) -> None:
    """E633. Fails on the old reply: 200 with an empty list, "no recordings"."""
    with pytest.raises(HTTPException) as failed:
        await _asked(monkeypatch, api.get_nvr_recording_status, recorder(), "any")
    assert failed.value.status_code == 502


async def test_a_device_that_records_nothing_itself_has_no_tracks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E633: a camera's own "I have no such thing" is an answer, not a failure."""
    camera = _hikvision(lambda _r: _refusal(403, "notSupport"))
    reply = await _asked(monkeypatch, api.get_nvr_recording_status, camera, "hikvision")
    assert reply == {"data": []}


async def test_the_system_info_says_which_part_was_not_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E633. Fails on the old reply: ``recording_tracks`` was [], as for a recorder that
    records nothing. The other parts stay."""

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ISAPI/System/Network/interfaces":
            return httpx.Response(
                200,
                text="<NetworkInterfaceList><NetworkInterface><id>1</id></NetworkInterface>"
                "</NetworkInterfaceList>",
            )
        return httpx.Response(500)

    reply = await _asked(monkeypatch, api.get_nvr_system_info, _hikvision(answer), "hikvision")

    assert reply["data"]["recording_tracks"] is None
    assert [nic["id"] for nic in reply["data"]["network_interfaces"]] == ["1"]


# ── E176 ─────────────────────────────────────────────────────────────────────


async def test_a_long_history_ends_with_the_newest_snapshot(db_session) -> None:
    """Fails on the old query: the oldest 500 of the week, so its last days were blank."""
    camera = await _stored(db_session)
    now = datetime.now(UTC)
    db_session.add_all(
        CameraHealthSnapshot(
            organization_id=camera.organization_id,
            camera_id=camera.id,
            captured_at=now - timedelta(minutes=15 * n),
            is_online=True,
            bitrate_kbps=n,
        )
        for n in range(520)
    )
    await db_session.commit()

    reply = await api.get_camera_health_history(
        camera.id, _admin(camera.organization_id), _reads(camera), db_session, hours=168
    )

    ages = [each.bitrate_kbps for each in reply.snapshots]
    assert ages == list(range(499, -1, -1))  # oldest first, up to the newest


# ── E179 ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("taken", [True, False])
async def test_a_refused_audio_stop_is_not_answered_as_stopped(
    monkeypatch: pytest.MonkeyPatch, taken: bool
) -> None:
    """Fails on the old route for a refusal: "stopped", while the channel stayed open."""
    adapter = _hikvision(lambda _r: httpx.Response(200 if taken else 403, text=""))
    adapter.disconnect = AsyncMock()  # type: ignore[method-assign]
    camera = SimpleNamespace(id=uuid4(), site_id=uuid4(), name="gate", channel_id=1)
    audit = SimpleNamespace(log=AsyncMock())
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(adapter, 1)))
    monkeypatch.setattr(api, "AuditService", lambda **_kw: audit)
    stop = api.stop_audio_session(camera.id, _admin(), _reads(camera), MagicMock())

    if taken:
        assert (await stop).status == "stopped"
        audit.log.assert_awaited_once()
    else:
        with pytest.raises(HTTPException) as failed:
            await stop
        assert failed.value.status_code == 502
        audit.log.assert_not_awaited()
