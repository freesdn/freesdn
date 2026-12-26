# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A camera read the camera does not offer is a 501 with the camera's own reason.

Found on the two 27.01 lab cameras (2026-12-09): a feature a camera lacks came back as a
502 "failed" on some reads (holiday schedule, face detection) and as a 200 with
``supported: false`` on others (recording schedule, thermal, PTZ auto-tracking), where a
dead camera also read as "not supported". Agreed with the UI the same day: 501 for every
camera read the camera does not offer, its ISAPI reason in the detail; 502 only when the
camera failed. The recording timeline keeps its ``supported: false`` (the scrubber draws
an empty state from it).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from lxml.etree import QName
from zeep.exceptions import Fault

from app.adapters.exceptions import AdapterError
from app.adapters.hikvision.adapter import HikvisionAdapter, _isapi_read_error
from app.adapters.onvif.adapter import ONVIFAdapter
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.core import User
from app.modules.cameras import api

NS = 'xmlns="http://www.hikvision.com/ver20/XMLSchema"'


def _status(code: int, sub: str) -> str:
    return (
        f'<ResponseStatus version="2.0" {NS}><statusCode>{code}</statusCode>'
        f"<statusString>Invalid Operation</statusString><subStatusCode>{sub}</subStatusCode>"
        "</ResponseStatus>"
    )


# What the lab cameras answered, 2026-12-09.
NOT_SUPPORT = (403, _status(4, "notSupport"))  # face detection, DS-2CD2787G3T
INVALID_OPERATION = (403, _status(4, "invalidOperation"))  # holidays, DS-2CD2183G0, no storage
URL_NOT_FOUND = (404, _status(4, "RequestUrlNotFound"))  # holidays, V5.8 firmware


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (NOT_SUPPORT, "notSupport"),
        (INVALID_OPERATION, "invalidOperation"),
        (URL_NOT_FOUND, "RequestUrlNotFound"),
        ((403, _status(4, "notSupported")), "notSupported"),
    ],
)
def test_the_camera_s_own_reason_marks_a_missing_feature(
    answer: tuple[int, str], reason: str
) -> None:
    status, text = answer
    got = _isapi_read_error(httpx.Response(status, text=text))
    assert got == {"error": f"HTTP {status}", "unsupported": reason}


@pytest.mark.parametrize(
    ("status", "text"),
    [
        (401, ""),
        (403, ""),
        (500, "<html>oops</html>"),
        (403, _status(4, "badAuthorization")),
        (400, _status(6, "badXmlContent")),
    ],
)
def test_any_other_refusal_is_a_failure(status: int, text: str) -> None:
    assert _isapi_read_error(httpx.Response(status, text=text)) == {"error": f"HTTP {status}"}


def _camera_adapter(handler: Any) -> HikvisionAdapter:
    adapter = HikvisionAdapter(host="10.250.20.22", username="admin", password="x", port=80)
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    adapter._connected = True
    return adapter


def _answer(status: int, text: str) -> Any:
    return lambda _request: httpx.Response(status, text=text)


@pytest.mark.parametrize(
    "read",
    [
        "get_face_detection",
        "get_holiday_schedule",
        "get_motion_detection",
        "get_privacy_masks",
        "get_line_crossing",
        "get_intrusion_detection",
        "get_recording_schedule",
        "get_image_settings",
    ],
)
async def test_each_read_keeps_the_camera_s_reason(read: str) -> None:
    got = await getattr(_camera_adapter(_answer(*NOT_SUPPORT)), read)(channel=1)
    assert got["error"] == "HTTP 403" and got["unsupported"] == "notSupport"


@pytest.mark.parametrize(
    ("read", "flag"),
    [("get_thermal_capabilities", "is_thermal"), ("get_auto_tracking", "supported")],
)
async def test_a_camera_without_the_feature_says_so(read: str, flag: str) -> None:
    got = await getattr(_camera_adapter(_answer(*URL_NOT_FOUND)), read)(channel=1)
    assert got[flag] is False and got["unsupported"] == "RequestUrlNotFound"


@pytest.mark.parametrize(
    "answer",
    [(503, ""), (200, _status(4, "deviceBusy")), (200, "<html>sign in</html"), (401, "")],
    ids=["503", "refused with 200", "no XML", "401"],
)
@pytest.mark.parametrize("read", ["get_presets", "get_patrols", "get_network_interfaces"])
async def test_a_list_that_was_not_read_is_no_empty_list(
    read: str, answer: tuple[int, str]
) -> None:
    """E1474. Fails on the old reads: an empty list for both, so the page said that a camera
    which did not answer has no tours."""
    for absent in (NOT_SUPPORT, URL_NOT_FOUND):
        assert await getattr(_camera_adapter(_answer(*absent)), read)() == []
    with pytest.raises(AdapterError, match="could not be read"):
        await getattr(_camera_adapter(_answer(*answer)), read)()


@pytest.mark.parametrize(
    ("read", "operation"),
    [("get_presets", "GetPresets"), ("get_network_interfaces", "GetNetworkInterfaces")],
)
async def test_an_onvif_list_that_was_not_read_is_no_empty_list(read: str, operation: str) -> None:
    """E1474, over ONVIF: only "not implemented" says that the device has none."""

    def refused(exc: Exception) -> ONVIFAdapter:
        adapter = ONVIFAdapter(host="192.0.2.9", username="u", password="p", port=80)
        adapter._connected = adapter._onvif_caps.has_ptz = True
        adapter._profile_token = "main"
        asked = SimpleNamespace(**{operation: MagicMock(side_effect=exc)})
        adapter._cam = SimpleNamespace(devicemgmt=asked)
        adapter._ptz_service = asked
        return adapter

    absent = Fault("Optional Action Not Implemented", subcodes=[QName("t", "ActionNotSupported")])
    assert await getattr(refused(absent), read)() == []
    with pytest.raises(AdapterError, match="could not be read"):
        await getattr(refused(OSError("no answer")), read)()


async def test_tours_that_were_not_read_are_a_502(monkeypatch: pytest.MonkeyPatch) -> None:
    """E1474, as the page sees it."""
    adapter = _camera_adapter(_answer(503, ""))
    camera = SimpleNamespace(id=uuid4(), site_id=uuid4())

    async def reached(*_args: Any) -> Any:
        return adapter, 1

    async def stored(*_args: Any, **_kw: Any) -> Any:
        return camera

    monkeypatch.setattr(api, "_get_adapter_for_camera", reached)
    monkeypatch.setattr(api, "assert_can_access_site", lambda *_a, **_kw: None)
    user = SimpleNamespace(organization_id=uuid4(), is_superuser=False)
    monkeypatch.setattr(api, "org_scope_or_platform", lambda _user: user.organization_id)
    with pytest.raises(HTTPException) as failed:
        await api.get_ptz_tours(camera.id, user, SimpleNamespace(get_camera=stored), None)
    assert failed.value.status_code == 502


DEVICE_ERROR = (403, _status(3, "deviceError"))  # thermometry on the DS-2CD2787G3T


def _paths(answers: dict[str, tuple[int, str]]) -> Any:
    return lambda request: httpx.Response(
        answers[request.url.path][0], text=answers[request.url.path][1]
    )


async def test_a_camera_without_thermal_that_answers_device_error_is_not_thermal() -> None:
    camera = _paths(
        {
            "/ISAPI/Thermal/channels/1/thermometry/capabilities": DEVICE_ERROR,
            "/ISAPI/Thermal/capabilities": URL_NOT_FOUND,
        }
    )
    got = await _camera_adapter(camera).get_thermal_capabilities(channel=1)
    assert got["is_thermal"] is False and got["unsupported"] == "RequestUrlNotFound"


async def test_a_device_error_on_a_thermal_camera_stays_a_failure() -> None:
    thermal_root = (
        200,
        f'<ThermalCap version="2.0" {NS}><isSupportRealtime>true</isSupportRealtime></ThermalCap>',
    )
    camera = _paths(
        {
            "/ISAPI/Thermal/channels/1/thermometry/capabilities": DEVICE_ERROR,
            "/ISAPI/Thermal/capabilities": thermal_root,
        }
    )
    got = await _camera_adapter(camera).get_thermal_capabilities(channel=1)
    assert got["is_thermal"] is False and got["error"] == "HTTP 403"
    assert "unsupported" not in got


@pytest.mark.parametrize("read", ["get_thermal_capabilities", "get_auto_tracking"])
async def test_a_dead_camera_no_longer_reads_as_lacking_the_feature(read: str) -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host", request=request)

    with pytest.raises((httpx.HTTPError, AdapterError)):
        await getattr(_camera_adapter(down), read)(channel=1)


class _Reads:
    """An adapter whose every read answers the same dict."""

    def __init__(self, answer: dict[str, Any]) -> None:
        self.answer = answer

    def __getattr__(self, name: str) -> Any:
        async def read(*_a: Any, **_k: Any) -> dict[str, Any]:
            return dict(self.answer)

        return read

    async def disconnect(self) -> None:
        return None


async def _route(
    monkeypatch: pytest.MonkeyPatch,
    route: str,
    answer: dict[str, Any],
    *,
    ask: bool = True,
    **camera: Any,
) -> Any:
    org = uuid4()
    row = SimpleNamespace(
        id=uuid4(),
        organization_id=org,
        site_id=uuid4(),
        channel_id=1,
        device_type="hikvision",
        vendor="hikvision",
        has_ptz=True,
    )
    for key, value in camera.items():
        setattr(row, key, value)

    class _Service:
        async def get_camera(self, *_a: Any, **_k: Any) -> Any:
            return row

    async def adapter_for(*_a: Any, **_k: Any) -> tuple[Any, int]:
        if not ask:
            raise AssertionError("the camera was asked")
        return _Reads(answer), 1

    monkeypatch.setattr(api, "_get_adapter_for_camera", adapter_for)
    user = User(
        id=uuid4(),
        email="admin@example.com",
        username="admin",
        organization_id=org,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    principal = CurrentUser(user=user, permissions=list(DEFAULT_ROLE_PERMISSIONS["org_admin"]))
    return await getattr(api, route)(row.id, principal, _Service(), None)


ROUTES = [
    "get_motion_detection",
    "get_privacy_masks",
    "get_line_crossing",
    "get_intrusion_detection",
    "get_face_detection",
    "get_holiday_schedule",
    "get_recording_schedule",
    "get_thermal_data",
    "get_auto_tracking",
]
REFUSED = {
    "error": "HTTP 403",
    "unsupported": "notSupport",
    "is_thermal": False,
    "supported": False,
}
FAILED = {"error": "HTTP 500", "is_thermal": False, "supported": False}


@pytest.mark.parametrize("route", ROUTES)
async def test_a_feature_the_camera_does_not_offer_is_a_501_with_its_reason(
    monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    with pytest.raises(HTTPException) as err:
        await _route(monkeypatch, route, REFUSED)
    assert err.value.status_code == 501
    assert "does not offer" in err.value.detail and "notSupport" in err.value.detail


@pytest.mark.parametrize("route", ROUTES)
async def test_a_camera_that_failed_is_still_a_502(
    monkeypatch: pytest.MonkeyPatch, route: str
) -> None:
    with pytest.raises(HTTPException) as err:
        await _route(monkeypatch, route, FAILED)
    assert err.value.status_code == 502


async def test_an_nvr_channel_s_bare_403_still_means_no_recording_schedule(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The route's old judgement stays: an NVR manages recording itself and answers a
    per-channel schedule with a bare 401/403/404. Only the shape changed (200 -> 501)."""
    with pytest.raises(HTTPException) as err:
        await _route(monkeypatch, "get_recording_schedule", {"error": "HTTP 403"})
    assert err.value.status_code == 501 and "HTTP 403" in err.value.detail


async def test_auto_tracking_without_ptz_is_a_501_before_the_camera_is_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(HTTPException) as err:
        await _route(monkeypatch, "get_auto_tracking", {}, ask=False, has_ptz=False)
    assert err.value.status_code == 501 and "no PTZ" in err.value.detail
