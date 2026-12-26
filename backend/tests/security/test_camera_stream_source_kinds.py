"""go2rtc is only ever given a plain stream address, and a stored address gets the
request's check where it is used.

Security review 2026-12-12, N1 (not confirmed then, confirmed 2026-12-17): a camera
restore writes ``rtsp_main_stream`` without the request's URL check, the live HLS path
opened a stored address naming another host as it was, and go2rtc took it as its
source. go2rtc runs a program for an ``exec:`` or ``echo:`` source, so a crafted backup
ran a command in the restreamer; a loopback address reached internal services.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import HTTPException

from app.modules.cameras import api as cameras_api
from app.modules.cameras import restream


@pytest.fixture
def go2rtc(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """go2rtc, answering 200 to every stream it is given; records each source."""
    given: list[str] = []

    def _answer(request: httpx.Request) -> httpx.Response:
        given.append(request.url.params.get("src", ""))
        return httpx.Response(200, json={})

    real_client = httpx.AsyncClient
    monkeypatch.setattr(
        httpx,
        "AsyncClient",
        lambda **kw: real_client(transport=httpx.MockTransport(_answer), **kw),
    )
    return given


@pytest.mark.parametrize(
    "source",
    [
        "exec:sh -c id",
        "echo:/bin/id",
        "expr:let x = 1",
        "ffmpeg:rtsp://192.0.2.10/x#raw=-f null",
        "EXEC:id",
        "rtsp:/missing-slashes",
        "rtsp://192.0.2.10/a b",
        "rtsp://192.0.2.10/a\nexec:id",
    ],
)
async def test_go2rtc_is_never_given_a_source_that_runs_something(
    go2rtc: list[str], source: str
) -> None:
    with pytest.raises(ValueError):
        await restream.register("freesdn_x", source)
    assert go2rtc == []


async def test_a_plain_stream_address_still_goes_to_go2rtc(go2rtc: list[str]) -> None:
    for source in ("rtsp://u:p@192.0.2.10:554/Streaming/Channels/101", restream.ENDED_SOURCE):
        await restream.register("freesdn_x", source)
    assert len(go2rtc) == 2


def _camera(stored: str) -> Any:
    return SimpleNamespace(rtsp_main_stream=stored, channel_id=1)


@pytest.mark.parametrize(
    "stored",
    [
        "exec:sh -c id",  # no host: opened as stored before
        "rtsp://127.0.0.1:6379/x",  # another host, loopback
        "rtsp://viewer:pw@169.254.169.254/latest",  # a login in it, metadata address
    ],
)
async def test_a_stored_address_opened_as_stored_gets_the_request_check(
    monkeypatch: pytest.MonkeyPatch, stored: str
) -> None:
    monkeypatch.setattr(cameras_api, "_camera_device_host", AsyncMock(return_value="192.0.2.10"))
    with pytest.raises(HTTPException) as caught:
        await cameras_api._main_stream_with_login(
            _camera(stored),
            None,
            "192.0.2.10",
            "viewer",
            "pw",  # type: ignore[arg-type]
        )
    assert caught.value.status_code == 422


async def test_a_stored_address_on_the_camera_network_still_opens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cameras_api, "_camera_device_host", AsyncMock(return_value="192.0.2.10"))
    other = "rtsp://10.20.30.40:554/live"  # another host on a private camera subnet
    assert (
        await cameras_api._main_stream_with_login(
            _camera(other),
            None,
            "192.0.2.10",
            "viewer",
            "pw",  # type: ignore[arg-type]
        )
        == other
    )


def _answers(monkeypatch: pytest.MonkeyPatch, *ips: str) -> list[str]:
    """``socket.getaddrinfo`` answering ``cam.example`` with ``ips`` in turn (the last
    one from then on); any other name is unknown."""
    import socket

    asked: list[str] = []
    left = list(ips)

    def _getaddrinfo(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
        if host != "cam.example":
            raise socket.gaierror("unknown")
        asked.append(host)
        ip = left.pop(0) if len(left) > 1 else left[0]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))]

    monkeypatch.setattr(socket, "getaddrinfo", _getaddrinfo)
    return asked


async def _opened(monkeypatch: pytest.MonkeyPatch, stored: str) -> str:
    monkeypatch.setattr(cameras_api, "_camera_device_host", AsyncMock(return_value="192.0.2.10"))
    return await cameras_api._main_stream_with_login(
        _camera(stored),
        None,
        "192.0.2.10",
        "viewer",
        "pw",  # type: ignore[arg-type]
    )


# 12-17 evening security review (Medium): a stored address opened as stored was
# checked by name and handed to go2rtc by name, which resolved it again.


@pytest.mark.parametrize(
    ("stored", "opened"),
    [
        ("rtsp://cam.example:554/live", "rtsp://10.20.30.41:554/live"),
        ("rtsp://viewer2:pw2@cam.example/live?ch=1", "rtsp://viewer2:pw2@10.20.30.41/live?ch=1"),
    ],
)
async def test_a_stored_address_by_name_goes_to_go2rtc_as_the_address_checked(
    monkeypatch: pytest.MonkeyPatch, stored: str, opened: str
) -> None:
    asked = _answers(monkeypatch, "10.20.30.41")

    assert await _opened(monkeypatch, stored) == opened
    # 12-18 review (Medium): the name is looked up once (the check and the pin each
    # looked it up before).
    assert asked == ["cam.example"]


@pytest.mark.parametrize("answers", [("127.0.0.1",), ("127.0.0.1", "10.20.30.41")])
async def test_a_name_that_answers_a_blocked_address_is_refused(
    monkeypatch: pytest.MonkeyPatch, answers: tuple[str, ...]
) -> None:
    """The one lookup's answer is the one checked: blocked there, refused, whatever a
    second lookup would have answered."""
    _answers(monkeypatch, *answers)

    with pytest.raises(HTTPException) as caught:
        await _opened(monkeypatch, "rtsp://cam.example:554/live")
    assert caught.value.status_code == 422


@pytest.mark.parametrize(
    ("brand", "opens"),
    [
        ({"vendor": "Axis", "device_type": "onvif"}, False),
        ({"vendor": None, "device_type": "onvif"}, False),
        ({"vendor": "Hikvision", "device_type": "onvif"}, True),
        ({"vendor": None, "device_type": "hikvision"}, True),
        # The recorder answers for its channels, whatever is connected to them.
        ({"vendor": "Axis", "device_type": "onvif", "nvr_id": "a-recorder"}, True),
        ({}, True),  # nothing known: tried, as before
    ],
)
async def test_only_a_hikvision_path_is_guessed(brand: dict[str, Any], opens: bool) -> None:
    """E1231: a camera without a stored address got Hikvision's path, whatever its brand:
    the live picture failed as if the camera were offline, and nothing named the address."""
    camera = SimpleNamespace(rtsp_main_stream=None, rtsp_sub_stream=None, channel_id=1, **brand)
    login = ("192.0.2.10", "viewer", "pw")
    if opens:
        address = await cameras_api._main_stream_with_login(camera, None, *login)  # type: ignore[arg-type]
        assert address.endswith("@192.0.2.10:554/Streaming/Channels/101")
        return
    for asked in (
        cameras_api._main_stream_with_login(camera, None, *login),  # type: ignore[arg-type]
        cameras_api._live_stream_with_login(camera, None, *login, "sub"),  # type: ignore[arg-type]
    ):
        with pytest.raises(HTTPException) as caught:
            await asked
        assert caught.value.status_code == 409
        assert "main stream address" in caught.value.detail
