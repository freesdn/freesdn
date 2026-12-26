# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Camera endpoints that answered done, or empty, for what did not happen.

E165: a clip of a camera whose name has a letter outside Latin-1 could not be exported.
E169: a thermal alert that was switched off was written to the camera as on.
E170: an NVR storage read that failed was shown as an NVR with no disks.
E176: a long health history left out its newest part.
E179: stopping two-way audio answered "stopped" when the camera refused.
E633: recording tracks that could not be read were shown as a recorder with none.
E1089: a Hikvision device without a storage read was shown as one that failed.
E1099: a recorder of another kind was asked for its channels and its clock as a Hikvision one.
E1100: one without holidays was shown as one that failed, and a change of them was staged.
E1477: the time a recorder took to answer read as an error of its clock, and one whose clock
was not read counted as one in time.
"""

from __future__ import annotations

import asyncio
import inspect
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import unquote, urlsplit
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
from app.modules.cameras.schemas import (
    HolidayUpdateRequest,
    ThermalThresholdRequest,
    VideoExportRequest,
)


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

    async def clip(**_window: Any) -> Any:
        yield b"mp4"

    adapter = SimpleNamespace(
        disconnect=AsyncMock(), ensure_recorded=AsyncMock(), stream_clip_watermarked=clip
    )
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


async def _asked(
    monkeypatch: pytest.MonkeyPatch,
    route: Any,
    adapter: Any,
    vendor: str,
    stored: dict[str, Any] | None = None,
    **named: Any,
) -> Any:
    """What a recorder's page gets from ``route`` while the recorder is ``adapter``.
    ``stored``: what its row holds besides, or in place of the vendor."""
    adapter.connect = AsyncMock(return_value=True)
    adapter.disconnect = AsyncMock()
    nvr = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        site_id=uuid4(),
        ip_address="192.0.2.9",
        port=80,
        username="u",
        password_encrypted="x",
        vendor=vendor,
    )
    vars(nvr).update(stored or {})
    monkeypatch.setattr(api, "decrypt_credential", lambda _v: "p")
    monkeypatch.setattr(api, "take_device_turn", AsyncMock())
    monkeypatch.setattr(api, "_pinned_camera_address", AsyncMock(return_value="192.0.2.9"))

    def of_its_kind(**login: Any) -> Any:
        assert login["vendor"] == vendor
        return adapter

    named |= {
        "nvr_id": nvr.id,
        "current_user": _admin(),
        "service": SimpleNamespace(_create_adapter=of_its_kind),
        "nvr_service": SimpleNamespace(get_nvr=AsyncMock(return_value=nvr), db=MagicMock()),
    }
    return await route(**{k: named[k] for k in inspect.signature(route).parameters if k in named})


@pytest.mark.parametrize("vendor", ["hikvision", "onvif"])
async def test_a_storage_read_that_failed_is_not_an_nvr_without_disks(
    monkeypatch: pytest.MonkeyPatch, vendor: str
) -> None:
    """Fails on the old reply: 200 with no disks and 0 GB (Hikvision's error, or the
    refusal ONVIF gives, passed on as the storage). ONVIF has no storage read: 501, as a
    camera's read it does not offer, where a 502 said that the recorder failed."""
    if vendor == "hikvision":
        adapter: Any = _hikvision(lambda _r: httpx.Response(500))
    else:
        adapter = ONVIFAdapter(host="192.0.2.9", username="u", password="p", port=80)

    with pytest.raises(HTTPException) as failed:
        await _asked(monkeypatch, api.get_nvr_storage, adapter, vendor)
    if vendor == "hikvision":
        assert failed.value.status_code == 502
    else:
        assert failed.value.status_code == 501
        assert failed.value.detail == "This recorder does not offer storage information"


def _refusal(status: int, reason: str) -> httpx.Response:
    return httpx.Response(
        status,
        text='<ResponseStatus xmlns="http://www.hikvision.com/ver20/XMLSchema">'
        f"<statusCode>4</statusCode><subStatusCode>{reason}</subStatusCode></ResponseStatus>",
    )


@pytest.mark.parametrize(
    ("status", "reason", "answered"),
    [
        (403, "notSupport", 501),
        (403, "invalidOperation", 501),
        (404, "RequestUrlNotFound", 501),
        # The login may not read it, or the recorder is busy: failures.
        (403, "lowPrivilege", 502),
        (503, "deviceBusy", 502),
    ],
)
async def test_a_hikvision_device_without_a_storage_read_is_not_one_that_failed(
    monkeypatch: pytest.MonkeyPatch, status: int, reason: str, answered: int
) -> None:
    """E1089: 502 for its own "I have no such thing"; 501 as for ONVIF, with the same text."""
    adapter = _hikvision(lambda _r: _refusal(status, reason))
    with pytest.raises(HTTPException) as failed:
        await _asked(monkeypatch, api.get_nvr_storage, adapter, "hikvision")
    text = {
        501: "This recorder does not offer storage information",
        502: "Failed to retrieve storage info from NVR",
    }
    assert (failed.value.status_code, failed.value.detail) == (answered, text[answered])


def _no_hikvision_request(monkeypatch: pytest.MonkeyPatch) -> None:
    """Any adapter but the recorder's own one gets no answer."""
    unreachable = AsyncMock(side_effect=ConnectionError("a Hikvision request"))
    monkeypatch.setattr(HikvisionAdapter, "connect", unreachable)


@pytest.mark.parametrize(
    ("route", "text"),
    [
        (api.get_nvr_channel_status, "This recorder does not offer channel status"),
        (api.get_nvr_holidays, "This recorder does not offer holidays"),
    ],
    ids=["channel-status", "holidays"],
)
async def test_a_read_that_an_onvif_recorder_does_not_have_is_not_a_failure(
    monkeypatch: pytest.MonkeyPatch, route: Any, text: str
) -> None:
    """E1099, E1100: 502, as for a recorder that failed, each time the page asked."""
    _no_hikvision_request(monkeypatch)
    adapter = ONVIFAdapter(host="192.0.2.9", username="u", password="p", port=80)

    with pytest.raises(HTTPException) as failed:
        await _asked(monkeypatch, route, adapter, "onvif")

    assert (failed.value.status_code, failed.value.detail) == (501, text)


@pytest.mark.parametrize(
    "stored",
    [
        {},
        {"device_type": "hikvision", "vendor": None},
        {"device_type": None, "vendor": "HIKVISION Digital Technology"},
    ],
    ids=["by-vendor", "by-device-type", "by-a-longer-name"],
)
async def test_a_hikvision_recorder_s_channels_are_read_as_before(
    monkeypatch: pytest.MonkeyPatch, stored: dict[str, Any]
) -> None:
    """E1099: with the adapter of its own kind, however its row says that kind."""
    _no_hikvision_request(monkeypatch)
    adapter = _hikvision(
        lambda _r: httpx.Response(
            200,
            text="<InputProxyChannelStatusList><InputProxyChannelStatus><id>1</id>"
            "<online>true</online></InputProxyChannelStatus></InputProxyChannelStatusList>",
        )
    )

    reply = await _asked(
        monkeypatch, api.get_nvr_channel_status, adapter, "hikvision", stored=stored
    )

    assert [(channel.id, channel.online) for channel in reply.channels] == [(1, True)]


async def test_holidays_of_a_recorder_without_any_are_not_staged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1100: the change was recorded as a failed write, and answered as a 502."""
    staged: list[str] = []

    async def write(_db: Any, **change: Any) -> Any:
        staged.append(change["feature"])
        return await change["perform"]()

    monkeypatch.setattr(api, "write_through_staging", write)
    adapter = ONVIFAdapter(host="192.0.2.9", username="u", password="p", port=80)
    body = HolidayUpdateRequest.model_validate({"holidays": [{"id": 1, "name": "New Year"}]})

    with pytest.raises(HTTPException) as failed:
        await _asked(monkeypatch, api.set_nvr_holidays, adapter, "onvif", body=body)

    assert (failed.value.status_code, failed.value.detail) == (
        501,
        "This recorder does not offer holidays",
    )
    assert staged == []
    adapter.connect.assert_not_awaited()


@pytest.mark.parametrize(
    ("device_type", "vendor", "asked"),
    [
        ("hikvision", None, True),
        (None, "Hikvision", True),
        (None, "HIKVISION Digital Technology", True),
        ("hikvision", "Dahua", False),
        # The polls read these over Hikvision's API; skipped, a wrong clock looked right.
        ("hikvision", "Annke", True),
        ("hikvision", "House brand", True),
        (None, "Dahua", False),
        (None, None, False),
        ("onvif", "Hikvision", False),
    ],
)
async def test_only_a_hikvision_recorder_is_asked_for_its_clock(
    monkeypatch: pytest.MonkeyPatch, device_type: str | None, vendor: str | None, asked: bool
) -> None:
    """E1099: one without a device type was taken for a Hikvision one, whatever its vendor.
    E1198: and one that names another vendor by the type a recorder gets without one."""
    slow = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    connect = AsyncMock(return_value=True)
    monkeypatch.setattr(HikvisionAdapter, "connect", connect)
    monkeypatch.setattr(
        HikvisionAdapter, "get_time_info", AsyncMock(return_value={"device_time": slow})
    )
    monkeypatch.setattr(api, "decrypt_credential", lambda _v: "p")
    monkeypatch.setattr(api, "_pinned_camera_address", AsyncMock(return_value="192.0.2.9"))
    nvr = SimpleNamespace(
        id=uuid4(),
        name="recorder",
        ip_address="192.0.2.9",
        port=80,
        username="u",
        password_encrypted="x",
        device_type=device_type,
        vendor=vendor,
    )
    found = MagicMock()
    found.scalars.return_value.all.return_value = [nvr]
    db = SimpleNamespace(execute=AsyncMock(return_value=found))

    reply = await api.get_time_drift_summary(_admin(), db, threshold=30)

    assert (connect.await_count, reply.drifted_count) == (int(asked), int(asked))


async def _drift(monkeypatch: pytest.MonkeyPatch, clocks: list[Any], threshold: int) -> Any:
    """The reply for recorders whose clock reads run as ``clocks`` do, and the recorders."""

    def clock_of(adapter: HikvisionAdapter) -> Any:
        return clocks[(urlsplit(adapter.base_url).port or 80) - 80]()

    monkeypatch.setattr(HikvisionAdapter, "connect", AsyncMock(return_value=True))
    monkeypatch.setattr(HikvisionAdapter, "get_time_info", clock_of)
    monkeypatch.setattr(api, "decrypt_credential", lambda _v: "p")
    monkeypatch.setattr(api, "_pinned_camera_address", AsyncMock(return_value="192.0.2.9"))
    nvrs = [
        SimpleNamespace(
            id=uuid4(),
            name=f"recorder {number}",
            ip_address="192.0.2.9",
            port=80 + number,
            username="u",
            password_encrypted="x",
            device_type="hikvision",
            vendor="Hikvision" if clock else "Dahua",
        )
        for number, clock in enumerate(clocks)
    ]
    found = MagicMock()
    found.scalars.return_value.all.return_value = nvrs
    db = SimpleNamespace(execute=AsyncMock(return_value=found))
    return await api.get_time_drift_summary(_admin(), db, threshold=threshold), nvrs


async def test_the_time_a_recorder_took_to_answer_is_no_drift(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1477. Fails on the old summary: every answer was compared with the time at which
    the first recorder was asked."""

    async def slow() -> dict[str, str]:
        await asyncio.sleep(2.5)
        return {"device_time": datetime.now(UTC).isoformat()}

    reply, _nvrs = await _drift(monkeypatch, [slow], threshold=2)
    assert (reply.drifted, reply.drifted_count) == ([], 0)
    assert reply.unread == []


async def test_a_clock_that_was_not_read_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    """E1477. Fails on the old summary, which left them out as if they were right."""

    def at(hours: int) -> Any:
        async def read() -> dict[str, str]:
            return {"device_time": (datetime.now(UTC) - timedelta(hours=hours)).isoformat()}

        return read

    async def silent() -> dict[str, str]:
        raise OSError("no answer")

    async def nothing() -> dict[str, str]:
        return {}

    reply, nvrs = await _drift(monkeypatch, [at(0), at(2), silent, nothing, None], threshold=30)

    assert (reply.total_nvrs, reply.drifted_count) == (5, 1)
    assert [(entry.nvr_id, entry.severity) for entry in reply.drifted] == [
        (nvrs[1].id, "critical")
    ]
    assert [(nvr.id, nvr.name) for nvr in reply.unread] == [(n.id, n.name) for n in nvrs[2:]]


async def test_the_system_info_s_storage_part_stays_as_it_was(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1089: the reason is for the storage read's own answer."""
    adapter = _hikvision(lambda _r: _refusal(403, "notSupport"))
    reply = await _asked(monkeypatch, api.get_nvr_system_info, adapter, "hikvision")
    assert reply["data"]["storage"] == {"error": "HTTP 403"}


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
