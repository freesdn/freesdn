# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""ONVIF media requests as a real camera takes them (lab camera .22, 2026-12-09).

Found running every ONVIF read against the newer lab camera (DS-2CD2787G3T, V5.8.40,
Media1 only):

* The stream address was never the camera's. The Media1 GetStreamUri request built its
  StreamSetup with ``create_type("StreamSetup")``, a type of ONVIF's schema namespace,
  not of the media service's, so zeep raised LookupError before anything was sent; the
  adapter returned a guessed ``/onvif/profile/<token>`` path instead of the camera's
  ``/Streaming/Channels/101?transportmode=unicast&profile=Profile_1``.
* The OSD read sent the profile token where GetOSDs wants the video source
  configuration's; the camera answered "The requested configuration does not exist".

The fakes below answer like zeep and the camera did.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.onvif.adapter import ONVIFAdapter

REPORTED = {
    "Profile_1": "rtsp://192.168.1.64:554/Streaming/Channels/101?transportmode=unicast&profile=Profile_1",
    "Profile_2": "rtsp://192.168.1.64:554/Streaming/Channels/102?transportmode=unicast&profile=Profile_2",
}


class _Media:
    """Media1 as zeep builds it for the camera: StreamSetup is no element of its own
    namespace; GetOSDs knows only the video source configuration's token."""

    def __init__(self, *, reports: bool = True, login_in_uri: bool = False) -> None:
        self.reports = reports
        self.login_in_uri = login_in_uri
        self.stream_requests: list[Any] = []

    def create_type(self, name: str) -> SimpleNamespace:
        if name != "GetStreamUri":
            raise LookupError(
                f"No element {name!r} in namespace http://www.onvif.org/ver10/media/wsdl"
            )
        return SimpleNamespace()

    def GetStreamUri(self, params: Any) -> SimpleNamespace:  # noqa: N802 - ONVIF's name
        self.stream_requests.append(params)
        if not self.reports:
            raise RuntimeError("Unknown error: Action Not Implemented")
        setup = params["StreamSetup"]
        assert setup == {"Stream": "RTP-Unicast", "Transport": {"Protocol": "RTSP"}}
        uri = REPORTED[params["ProfileToken"]]
        if self.login_in_uri:
            uri = uri.replace("rtsp://", "rtsp://admin:hunter2@")
        return SimpleNamespace(Uri=uri)

    def GetOSDs(self, params: dict[str, Any]) -> list[SimpleNamespace]:  # noqa: N802
        if params.get("ConfigurationToken") != "VideoSourceToken":
            raise RuntimeError("Unknown error: The requested configuration does not exist.")
        return [
            SimpleNamespace(
                token="OSD_1",
                Type="Text",
                Position=None,
                TextString=SimpleNamespace(Type="DateAndTime", PlainText=None),
            ),
            SimpleNamespace(
                token="OSD_2",
                Type="Text",
                Position=None,
                TextString=SimpleNamespace(Type="Plain", PlainText="lab-cam-22"),
            ),
        ]


def _profile(token: str) -> SimpleNamespace:
    return SimpleNamespace(
        token=token,
        VideoSourceConfiguration=SimpleNamespace(
            token="VideoSourceToken", SourceToken="VideoSource_1"
        ),
    )


async def _connected(monkeypatch: pytest.MonkeyPatch, media: _Media) -> ONVIFAdapter:
    adapter = ONVIFAdapter(host="192.0.2.30", username="replay", password="replay", port=80)
    device = SimpleNamespace(
        Manufacturer="HIKVISION",
        Model="DS-2CD2787G3T-LIZSY",
        FirmwareVersion="V5.8.40",
        SerialNumber="lab",
        HardwareId="88",
    )

    async def camera() -> SimpleNamespace:
        return SimpleNamespace(devicemgmt=SimpleNamespace(GetDeviceInformation=lambda: device))

    async def no_caps() -> None:
        return None

    async def profiles() -> None:
        adapter._profiles = [_profile("Profile_1"), _profile("Profile_2"), _profile("Profile_3")]
        adapter._profile_token, adapter._sub_profile_token = "Profile_1", "Profile_2"
        adapter._media_service = media

    monkeypatch.setattr(adapter, "_create_onvif_camera", camera)
    monkeypatch.setattr(adapter, "_detect_capabilities", no_caps)
    monkeypatch.setattr(adapter, "_cache_media_profiles", profiles)
    assert await adapter.connect() is True
    return adapter


async def test_the_stream_address_is_the_camera_s_own(monkeypatch: pytest.MonkeyPatch) -> None:
    adapter = await _connected(monkeypatch, _Media())
    url = await adapter.get_stream_url(stream="main")
    assert url == (
        "rtsp://192.0.2.30:554/Streaming/Channels/101?transportmode=unicast&profile=Profile_1"
    )
    assert "/Streaming/Channels/102" in await adapter.get_stream_url(stream="sub")
    await adapter.disconnect()


async def test_the_stored_address_keeps_the_camera_s_path_with_the_login_masked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_rtsp_url (what an imported camera stores) uses what connect() asked for."""
    adapter = await _connected(monkeypatch, _Media())
    assert adapter.get_rtsp_url(stream="main") == (
        "rtsp://***:***@192.0.2.30:554/Streaming/Channels/101"
        "?transportmode=unicast&profile=Profile_1"
    )
    assert adapter.get_rtsp_url(stream="sub").startswith(
        "rtsp://***:***@192.0.2.30:554/Streaming/Channels/102"
    )
    await adapter.disconnect()


async def test_a_login_in_the_camera_s_answer_is_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    adapter = await _connected(monkeypatch, _Media(login_in_uri=True))
    url = await adapter.get_stream_url(stream="main")
    stored = adapter.get_rtsp_url(stream="main")
    assert "hunter2" not in url and "admin" not in url and "@" not in url
    assert "hunter2" not in stored and stored.startswith("rtsp://***:***@192.0.2.30:554/")
    await adapter.disconnect()


async def test_a_camera_that_reports_no_address_keeps_the_guess(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = await _connected(monkeypatch, _Media(reports=False))
    assert adapter.get_rtsp_url(stream="main") == (
        "rtsp://***:***@192.0.2.30:554/onvif/profile/Profile_1"
    )
    await adapter.disconnect()


async def test_osd_asks_for_the_video_source_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = await _connected(monkeypatch, _Media())
    got = await adapter.get_osd_settings()
    assert "error" not in got, got
    assert [(o["type"], o["text_type"]) for o in got["osds"]] == [
        ("Text", "DateAndTime"),
        ("Text", "Plain"),
    ]
    await adapter.disconnect()


async def test_each_soap_call_gets_its_own_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    """The older lab camera drops a kept-alive connection now and then (1 in 12 connects
    failed with RemoteDisconnected; requests does not retry a POST)."""
    import onvif

    built: dict[str, Any] = {}

    class _Camera:
        def __init__(self, **kwargs: Any) -> None:
            built.update(kwargs)

        def update_xaddrs(self) -> None:
            return None

    monkeypatch.setattr(onvif, "ONVIFCamera", _Camera)
    adapter = ONVIFAdapter(host="192.0.2.30", username="replay", password="replay", port=80)
    await adapter._create_onvif_camera()
    transport = built["transport"]
    assert transport.session.headers["Connection"] == "close"
    assert (transport.load_timeout, transport.operation_timeout) == (10, 30)
