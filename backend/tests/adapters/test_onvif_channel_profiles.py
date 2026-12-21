# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""An ONVIF device's channel N is the channel ``get_channels`` lists as N.

``get_channels`` numbers an NVR's channels by video source (GetVideoSources, Media1),
but the profile a channel's command used was the Nth profile. With two profiles per
source, channel 2 was camera 1's sub-stream, so a PTZ stop for channel 2 went to camera 1
(12-18 recheck). Numbered by the profiles' own order instead, a device that lists its
sources in another order moved another camera. Commands now number channels
from the same source list; through Media2, or with no source listed, both number by
profile. A camera with a single source keeps its first profile as channel 1 and its
second as the sub-stream.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from lxml import etree
from zeep.exceptions import Fault

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.onvif.adapter import ONVIFAdapter


def _profile(token: str, source: str | None, *, media2: bool = False) -> SimpleNamespace:
    if source is None:
        return SimpleNamespace(token=token)
    shown = SimpleNamespace(token=f"vsc-{source}", SourceToken=source)
    if media2:
        return SimpleNamespace(token=token, Configurations=SimpleNamespace(VideoSource=shown))
    return SimpleNamespace(token=token, VideoSourceConfiguration=shown)


class _Media:
    """A Media1 service: its profiles and its video sources, in the device's order."""

    def __init__(self, profiles: list[Any], sources: list[str] | None) -> None:
        self.profiles = profiles
        self.sources = sources
        self.source_reads = 0

    def GetProfiles(self) -> list[Any]:  # noqa: N802 - ONVIF's name
        return self.profiles

    def GetVideoSources(self) -> list[Any]:  # noqa: N802 - ONVIF's name
        self.source_reads += 1
        if self.sources is None:
            raise RuntimeError("no answer")
        return [SimpleNamespace(token=token) for token in self.sources]


def _adapter(
    profiles: list[Any], sources: list[str] | None = None, *, media2: bool = False
) -> ONVIFAdapter:
    adapter = ONVIFAdapter(host="192.0.2.30", username="replay", password="replay", port=80)
    adapter._profiles = profiles
    # As connect caches them: the first two profiles.
    adapter._profile_token = profiles[0].token
    adapter._sub_profile_token = profiles[1].token if len(profiles) > 1 else ""
    if not media2:
        adapter._media_service = _Media(profiles, sources)
        adapter._source_tokens = list(sources) if sources is not None else None
    return adapter


def _nvr(*, media2: bool = False) -> ONVIFAdapter:
    return _adapter(
        [
            _profile("cam1-main", "source-1", media2=media2),
            _profile("cam1-sub", "source-1", media2=media2),
            _profile("cam2-main", "source-2", media2=media2),
            _profile("cam2-sub", "source-2", media2=media2),
        ],
        ["source-1", "source-2"],
        media2=media2,
    )


def test_an_nvr_channel_is_its_video_source() -> None:
    adapter = _nvr()

    assert adapter._resolve_profile_token(1) == "cam1-main"
    assert adapter._resolve_profile_token(2) == "cam2-main"
    assert adapter._resolve_profile_token(2, stream="sub") == "cam2-sub"
    assert adapter._get_video_source_token(2) == "source-2"


def test_channels_follow_the_order_the_device_lists_its_sources() -> None:
    adapter = _adapter(
        [
            _profile("a-main", "A"),
            _profile("a-sub", "A"),
            _profile("c-main", "C"),
            _profile("b-main", "B"),
        ],
        ["A", "B", "C"],
    )

    assert adapter._resolve_profile_token(2) == "b-main"
    assert adapter._resolve_profile_token(3) == "c-main"
    assert adapter._get_video_source_token(3) == "C"


def test_a_profile_without_a_source_does_not_renumber_the_channels() -> None:
    adapter = _adapter(
        [
            _profile("a-main", "A"),
            _profile("a-sub", "A"),
            _profile("b-main", "B"),
            _profile("other", None),
        ],
        ["A", "B"],
    )

    assert adapter._resolve_profile_token(2) == "b-main"
    assert adapter._resolve_profile_token(3) == ""


def test_through_media2_a_channel_is_the_profile_get_channels_lists() -> None:
    adapter = _nvr(media2=True)

    # get_channels lists every profile as its own channel through Media2.
    assert adapter._resolve_profile_token(3) == "cam2-main"
    assert adapter._resolve_profile_token(4) == "cam2-sub"
    # Channel 3's sub-stream is not channel 1's; channel 1's is not channel 2's
    # camera.
    assert adapter._resolve_profile_token(3, stream="sub") == "cam2-main"
    assert adapter._resolve_profile_token(1, stream="sub") == "cam1-main"
    # The source of a channel numbered by profile is read from Media2 too: imaging
    # for every channel was refused.
    assert adapter._get_video_source_token(1) == "source-1"
    assert adapter._get_video_source_token(3) == "source-2"


def test_a_media2_nvr_s_channel_1_sub_stream_is_not_another_camera() -> None:
    adapter = _adapter(
        [_profile("a", "A", media2=True), _profile("b", "B", media2=True)], media2=True
    )

    assert adapter._resolve_profile_token(1, stream="sub") == "a"


def test_listed_sources_number_the_channels_when_the_profiles_name_one() -> None:
    """Sources B, A over profiles of A: get_channels shows B as channel 1 with no
    profile, and a command for channel 1 reached A."""
    adapter = _adapter([_profile("a-main", "A"), _profile("a-sub", "A")], ["B", "A"])

    assert adapter._resolve_profile_token(1) == ""
    assert adapter._resolve_profile_token(2) == "a-main"
    assert adapter._resolve_profile_token(2, stream="sub") == "a-sub"
    assert adapter._get_video_source_token(1) == "B"


@pytest.mark.parametrize("media2", [True, False])
def test_a_channel_past_the_last_profile_has_none(media2: bool) -> None:
    """It fell back to the first profile: a PTZ command for channel 5 of a four-channel
    Media2 NVR moved channel 1."""
    adapter = _adapter(
        [_profile(f"p{n}", None) for n in range(1, 5)], [] if not media2 else None, media2=media2
    )

    assert adapter._resolve_profile_token(4) == "p4"
    assert adapter._resolve_profile_token(5) == ""
    assert adapter._resolve_profile_token(5, stream="sub") == ""
    assert adapter._get_video_source_token(5) == ""


def test_a_single_camera_s_channel_2_source_is_not_channel_1_s() -> None:
    adapter = _adapter([_profile("main", "source-1")])

    assert adapter._get_video_source_token(1) == "source-1"
    assert adapter._get_video_source_token(2) == ""


def test_an_nvr_whose_sources_were_not_read_has_no_channel() -> None:
    adapter = _nvr()
    adapter._source_tokens = None

    assert adapter._resolve_profile_token(1) == ""
    assert adapter._resolve_profile_token(2) == ""
    assert adapter._get_video_source_token(2) == ""


def test_a_channel_past_the_last_source_has_no_profile() -> None:
    adapter = _nvr()

    assert adapter._resolve_profile_token(3) == ""
    assert adapter._get_video_source_token(3) == ""


def test_a_single_camera_keeps_its_first_two_profiles() -> None:
    adapter = _adapter([_profile("main", "source-1"), _profile("sub", "source-1")])

    assert adapter._resolve_profile_token(1) == "main"
    assert adapter._resolve_profile_token(1, stream="sub") == "sub"
    assert adapter._get_video_source_token(1) == "source-1"


async def test_every_listed_channel_reaches_its_own_profile() -> None:
    adapter = _adapter(
        [
            _profile("a-main", "A"),
            _profile("a-sub", "A"),
            _profile("c-main", "C"),
            _profile("b-main", "B"),
        ],
        ["A", "B", "C"],
    )
    adapter._source_tokens = None
    adapter._connected = True

    channels = await adapter.get_channels()

    assert [ch["source_token"] for ch in channels] == ["A", "B", "C"]
    for ch in channels:
        assert adapter._resolve_profile_token(ch["id"]) == ch["profile_token"]
        assert adapter._get_video_source_token(ch["id"]) == ch["source_token"]


async def test_a_failed_source_read_forgets_the_order_it_does_not_list() -> None:
    """get_channels listed by profile when the sources could not be read; the commands
    kept the order an earlier read cached, so channel 1 shown (b-main) moved A
. They now have no channel until the sources are read again, and the list
    shows none either."""
    adapter = _adapter(
        [_profile("b-main", "B"), _profile("a-main", "A")],
        ["A", "B"],
    )
    adapter._connected = True
    assert adapter._resolve_profile_token(1) == "a-main"
    adapter._media_service.sources = None

    with pytest.raises(AdapterConnectionError):
        await adapter.get_channels()

    assert adapter._resolve_profile_token(1) == ""
    assert adapter._get_video_source_token(1) == ""


async def test_a_failed_source_read_lists_no_channel_a_later_read_renumbers(
    monkeypatch,
) -> None:
    """(High)profiles that name A only, and a source read that fails. Listed
    by profile, channel 1 was A; a new adapter (a PTZ request's) that read the sources
    B, A sent channel 1's command to B. Nothing is listed until the sources are read,
    and then every channel listed is the one a new adapter's command reaches."""
    profiles = [_profile("a-main", "A"), _profile("a-sub", "A")]
    adapter = _adapter(profiles, None)
    adapter._connected = True

    with pytest.raises(AdapterConnectionError):
        await adapter.get_channels()

    adapter._media_service.sources = ["B", "A"]
    channels = await adapter.get_channels()
    fresh, _media = await _connected(monkeypatch, profiles, ["B", "A"])

    assert [ch["source_token"] for ch in channels] == ["B", "A"]
    for ch in channels:
        assert fresh._resolve_profile_token(ch["id"]) == ch.get("profile_token", "")
        assert fresh._get_video_source_token(ch["id"]) == ch["source_token"]


async def _connected(monkeypatch, profiles: list[Any], sources: list[str] | None) -> Any:
    """A new adapter (as a PTZ request makes) that has cached the device's profiles."""
    adapter = ONVIFAdapter(host="192.0.2.30", username="replay", password="replay", port=80)
    media = _Media(profiles, sources)

    async def _service(name: str) -> Any:
        return media if name == "media" else None

    monkeypatch.setattr(adapter, "_get_service", _service)
    await adapter._cache_media_profiles()
    return adapter, media


@pytest.mark.parametrize(
    "profiles",
    [
        [_profile("main", "A"), _profile("sub", "A")],
        [_profile("a-main", "A"), _profile("b-main", "B")],
        [_profile("a-main", "A"), _profile("other", None)],
    ],
)
async def test_connect_reads_the_sources_of_every_media1_device(monkeypatch, profiles) -> None:
    """Profiles that all name one source do not show a single camera."""
    adapter, media = await _connected(monkeypatch, profiles, ["A", "B"])

    assert media.source_reads == 1
    assert adapter._source_tokens == ["A", "B"]


async def test_a_new_adapter_numbers_by_the_sources_when_the_profiles_name_one(
    monkeypatch,
) -> None:
    """Sources B, A over profiles of A: get_channels shows B as channel 1. A new
    adapter (a PTZ request's) skipped the source read, counted by profile, and sent
    channel 1's command to A."""
    adapter, _media = await _connected(
        monkeypatch, [_profile("a-main", "A"), _profile("a-sub", "A")], ["B", "A"]
    )

    assert adapter._resolve_profile_token(1) == ""
    assert adapter._resolve_profile_token(1, stream="sub") == ""
    assert adapter._resolve_profile_token(2) == "a-main"
    assert adapter._get_video_source_token(1) == "B"


async def test_a_new_adapter_whose_source_read_fails_has_no_channel(monkeypatch) -> None:
    """Unread sources left the profiles to decide, and profiles of A read as a single
    camera: channel 1 reached A whatever the device lists."""
    adapter, media = await _connected(
        monkeypatch, [_profile("a-main", "A"), _profile("a-sub", "A")], None
    )

    assert media.source_reads == 1
    assert adapter._resolve_profile_token(1) == ""
    assert adapter._resolve_profile_token(1, stream="sub") == ""
    assert adapter._get_video_source_token(1) == ""

    # Read again (a later connect or channel list), the channels are known again.
    media.sources = ["B", "A"]
    adapter._connected = True
    await adapter.get_channels()
    assert adapter._resolve_profile_token(2) == "a-main"


async def test_a_failed_channel_list_forgets_a_known_list_whatever_the_profiles_name() -> None:
    """Sources B, A read over profiles of A, then a channel list that cannot read
    them: the refusal only held when the profiles named several sources, so
    channel 1 went to A."""
    adapter = _adapter([_profile("a-main", "A"), _profile("a-sub", "A")], ["B", "A"])
    adapter._connected = True
    assert adapter._resolve_profile_token(1) == ""
    assert adapter._resolve_profile_token(2) == "a-main"
    adapter._media_service.sources = None

    with pytest.raises(AdapterConnectionError):
        await adapter.get_channels()

    assert adapter._resolve_profile_token(1) == ""
    assert adapter._resolve_profile_token(2) == ""
    assert adapter._get_video_source_token(1) == ""


class _Ptz:
    def __init__(self) -> None:
        self.stopped: list[Any] = []

    def create_type(self, _name: str) -> SimpleNamespace:
        return SimpleNamespace()

    def Stop(self, params: Any) -> None:  # noqa: N802 - ONVIF's name
        self.stopped.append(params.ProfileToken)


async def test_a_ptz_stop_for_channel_2_stops_camera_2(monkeypatch) -> None:
    adapter = _nvr()
    ptz = _Ptz()
    adapter._connected = True
    adapter._onvif_caps.has_ptz = True

    async def _service(_name: str) -> _Ptz:
        return ptz

    monkeypatch.setattr(adapter, "_get_service", _service)

    result = await adapter.ptz_control("cam", "stop", channel=2)

    assert result.success
    assert ptz.stopped == ["cam2-main"]


_TER = "http://www.onvif.org/ver10/error"


class _NoSourceList(_Media):
    """A Media1 service that answers GetVideoSources with a fault (``fault``)."""

    def __init__(self, profiles: list[Any], fault: Exception) -> None:
        super().__init__(profiles, None)
        self.fault = fault

    def GetVideoSources(self) -> list[Any]:  # noqa: N802 - ONVIF's name
        self.source_reads += 1
        raise self.fault


def _fault(subcode: str) -> Fault:
    return Fault(
        "Optional Action Not Implemented",
        code="env:Receiver",
        subcodes=[etree.QName(_TER, subcode)],
    )


async def _connected_without_list(monkeypatch, profiles: list[Any], fault: Exception) -> Any:
    """A new adapter (as a PTZ request makes) on a device with no source list."""
    adapter = ONVIFAdapter(host="192.0.2.30", username="replay", password="replay", port=80)
    media = _NoSourceList(profiles, fault)

    async def _service(name: str) -> Any:
        return media if name == "media" else None

    monkeypatch.setattr(adapter, "_get_service", _service)
    await adapter._cache_media_profiles()
    return adapter, media


def _nvr_profiles() -> list[Any]:
    return [
        _profile("cam1-main", "source-1"),
        _profile("cam1-sub", "source-1"),
        _profile("cam2-main", "source-2"),
        _profile("cam2-sub", "source-2"),
    ]


async def test_a_device_without_a_source_list_numbers_its_channels_by_profile(
    monkeypatch,
) -> None:
    """A Media1 NVR that answers GetVideoSources with ActionNotSupported had every
    per-channel command refused until a source read succeeded, which never comes.
    Its channels are its profiles, as 26.12.0 listed and commanded them: a camera
    row stored then keeps reaching the same profile, and a channel's commands reach
    the camera of the profile it lists. Numbered by source, the row stored as
    channel 2 (camera 1's sub-stream) sent its commands to camera 2."""
    adapter, media = await _connected_without_list(
        monkeypatch, _nvr_profiles(), _fault("ActionNotSupported")
    )

    assert media.source_reads == 1
    stored_by_26_12 = {1: "cam1-main", 2: "cam1-sub", 3: "cam2-main", 4: "cam2-sub"}
    for channel, profile in stored_by_26_12.items():
        assert adapter._resolve_profile_token(channel) == profile
    assert adapter._resolve_profile_token(5) == ""
    assert adapter._get_video_source_token(2) == "source-1"
    assert adapter._get_video_source_token(3) == "source-2"
    assert adapter._get_video_source_token(5) == ""

    adapter._connected = True
    channels = await adapter.get_channels()
    fresh, _media = await _connected_without_list(
        monkeypatch, _nvr_profiles(), _fault("ActionNotSupported")
    )
    assert [(ch["id"], ch["profile_token"], ch["source_token"]) for ch in channels] == [
        (1, "cam1-main", "source-1"),
        (2, "cam1-sub", "source-1"),
        (3, "cam2-main", "source-2"),
        (4, "cam2-sub", "source-2"),
    ]
    for ch in channels:
        assert fresh._resolve_profile_token(ch["id"]) == ch["profile_token"]
        assert fresh._get_video_source_token(ch["id"]) == ch["source_token"]


async def test_a_single_camera_without_a_source_list_keeps_its_two_profiles(
    monkeypatch,
) -> None:
    adapter, _media = await _connected_without_list(
        monkeypatch,
        [_profile("main", "A"), _profile("sub", "A")],
        _fault("ActionNotSupported"),
    )

    assert adapter._resolve_profile_token(1) == "main"
    assert adapter._resolve_profile_token(1, stream="sub") == "sub"
    adapter._connected = True
    assert [ch["profile_token"] for ch in await adapter.get_channels()] == ["main", "sub"]


@pytest.mark.parametrize(
    "fault",
    [
        _fault("NotAuthorized"),
        Fault("Internal error", code="env:Receiver"),
        RuntimeError("timed out"),
    ],
)
async def test_any_other_failed_source_read_still_numbers_no_channel(monkeypatch, fault) -> None:
    """Only the device's own answer that it has no source list numbers by profile: a
    refused login, another fault or a timeout says nothing about the order."""
    adapter, _media = await _connected_without_list(monkeypatch, _nvr_profiles(), fault)

    assert adapter._resolve_profile_token(1) == ""
    assert adapter._resolve_profile_token(2) == ""
    adapter._connected = True
    with pytest.raises(AdapterConnectionError):
        await adapter.get_channels()
