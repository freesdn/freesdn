# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An ONVIF device's recording and search services are found (E533).

A device names them under Extension in its capabilities, and onvif-zeep keeps the addresses
at the top level only: neither was ever found, and every recording search and track list was
empty, which reads as "no recordings".

The library is the installed one, with its own WSDL files; what the device answers is given
on the wire. No device is contacted.
"""

from __future__ import annotations

from typing import Any

import pytest
import requests
from lxml import etree

from app.adapters.exceptions import AdapterError, CapabilityNotSupportedError
from app.adapters.onvif.adapter import ONVIFAdapter

SOAP = "http://www.w3.org/2003/05/soap-envelope"
TT = 'xmlns:tt="http://www.onvif.org/ver10/schema"'
DEVICE = f'xmlns="http://www.onvif.org/ver10/device/wsdl" {TT}'
AT = "http://10.0.0.5/onvif"  # the device's own idea of its address
EXTENSION = (
    f"<tt:Extension><tt:Recording><tt:XAddr>{AT}/rec</tt:XAddr>"
    "<tt:ReceiverSource>false</tt:ReceiverSource><tt:MediaProfileSource>true"
    "</tt:MediaProfileSource><tt:DynamicRecordings>false</tt:DynamicRecordings>"
    "<tt:DynamicTracks>false</tt:DynamicTracks><tt:MaxStringLength>64</tt:MaxStringLength>"
    f"</tt:Recording><tt:Search><tt:XAddr>{AT}/search</tt:XAddr>"
    "<tt:MetadataSearch>false</tt:MetadataSearch></tt:Search></tt:Extension>"
)
SOURCE = (
    "<tt:Source><tt:SourceId>src-2</tt:SourceId><tt:Name>Gate</tt:Name><tt:Location/>"
    "<tt:Description/><tt:Address/></tt:Source><tt:Content/>"
)


def _capabilities(extension: str) -> str:
    return (
        f"<GetCapabilitiesResponse {DEVICE}><Capabilities><tt:Media><tt:XAddr>{AT}/media"
        f"</tt:XAddr><tt:StreamingCapabilities/></tt:Media>{extension}</Capabilities>"
        "</GetCapabilitiesResponse>"
    )


def _services(*names: str) -> str:
    return (
        f"<GetServicesResponse {DEVICE}>"
        + "".join(
            f"<Service><Namespace>http://www.onvif.org/ver10/{name}/wsdl</Namespace>"
            f"<XAddr>{AT}/{name}</XAddr><Version><tt:Major>2</tt:Major><tt:Minor>6</tt:Minor>"
            "</Version></Service>"
            for name in names
        )
        + "</GetServicesResponse>"
    )


SEARCH = {
    "FindRecordings": '<FindRecordingsResponse xmlns="http://www.onvif.org/ver10/search/wsdl">'
    "<SearchToken>s-1</SearchToken></FindRecordingsResponse>",
    "GetRecordingSearchResults": "<GetRecordingSearchResultsResponse "
    f'xmlns="http://www.onvif.org/ver10/search/wsdl" {TT}><ResultList><tt:SearchState>Completed'
    "</tt:SearchState><tt:RecordingInformation><tt:RecordingToken>rec-1</tt:RecordingToken>"
    f"{SOURCE}<tt:RecordingStatus>Recording</tt:RecordingStatus></tt:RecordingInformation>"
    "</ResultList></GetRecordingSearchResultsResponse>",
    "GetRecordings": '<GetRecordingsResponse xmlns="http://www.onvif.org/ver10/recording/wsdl" '
    f"{TT}><RecordingItem><tt:RecordingToken>rec-1</tt:RecordingToken><tt:Configuration>"
    f"{SOURCE}<tt:MaximumRetentionTime>PT0S</tt:MaximumRetentionTime></tt:Configuration>"
    "<tt:Tracks><tt:Track><tt:TrackToken>v-1</tt:TrackToken><tt:Configuration><tt:TrackType>"
    "Video</tt:TrackType><tt:Description/></tt:Configuration></tt:Track></tt:Tracks>"
    "</RecordingItem></GetRecordingsResponse>",
}


async def _device(
    monkeypatch: pytest.MonkeyPatch,
    answers: dict[str, str],
    host: str = "192.0.2.30",
    at: str = "http://192.0.2.30:80/",
) -> ONVIFAdapter:
    """A connected adapter for a device that answers ``answers`` and refuses the rest."""

    def send(_self: Any, request: Any, **_: Any) -> requests.Response:
        assert request.url.replace(":80/", "/").startswith(at.replace(":80/", "/")), request.url
        operation = etree.fromstring(request.body).find(f"{{{SOAP}}}Body")[0]
        body = answers.get(etree.QName(operation).localname)
        response = requests.Response()
        response.status_code = 500 if body is None else 200
        response.url, response.request = request.url, request
        response.headers["Content-Type"] = "application/soap+xml"
        fault = (
            "<s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason>"
            '<s:Text xml:lang="en">not implemented</s:Text></s:Reason></s:Fault>'
        )
        response._content = (
            f'<s:Envelope xmlns:s="{SOAP}"><s:Body>{body or fault}</s:Body></s:Envelope>'
        ).encode()
        return response

    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    adapter = ONVIFAdapter(host=host, username="u", password="p", port=80)
    adapter._cam = await adapter._create_onvif_camera()
    adapter._connected = True
    await adapter._detect_capabilities()
    return adapter


@pytest.mark.parametrize(
    "named",
    [
        {
            "GetCapabilities": _capabilities(EXTENSION),
            "GetServices": _services("media", "recording", "search"),
        },
        # An older device has no GetServices; its capabilities name them.
        {"GetCapabilities": _capabilities(EXTENSION)},
    ],
    ids=["services", "capabilities"],
)
async def test_the_recordings_of_a_device_are_found(
    monkeypatch: pytest.MonkeyPatch, named: dict[str, str]
) -> None:
    """Fails on the old adapter: both lists were empty."""
    device = await _device(monkeypatch, {**named, **SEARCH})

    (found,) = await device.search_recordings()
    (tracks,) = await device.get_recording_tracks()

    assert (found["recording_token"], found["source"]) == ("rec-1", "src-2")
    assert (tracks["recording_token"], tracks["source_id"]) == ("rec-1", "src-2")
    assert tracks["tracks"] == [{"token": "v-1", "track_type": "Video", "description": ""}]


async def test_a_device_without_a_search_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fails on the old adapter: an empty list."""
    device = await _device(
        monkeypatch, {"GetCapabilities": _capabilities(""), "GetServices": _services("media")}
    )

    with pytest.raises(CapabilityNotSupportedError):
        await device.search_recordings()


async def test_a_failed_search_is_not_an_empty_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fails on the old adapter: an empty list."""
    device = await _device(
        monkeypatch,
        {"GetCapabilities": _capabilities(EXTENSION), "GetServices": _services("search")},
    )

    with pytest.raises(AdapterError, match="search failed"):
        await device.search_recordings()


@pytest.mark.parametrize(("end", "count"), [("09:30:00", 0), ("09:30:01", 1)])
async def test_a_recording_without_any_length_is_none(
    monkeypatch: pytest.MonkeyPatch, end: str, count: int
) -> None:
    """E533. Fails on the old adapter: a camera without storage names one recording that
    begins and ends now, which was found as a recording (lab camera .21, 2026-12-22)."""
    times = (
        "<tt:EarliestRecording>2026-12-22T09:30:00Z</tt:EarliestRecording>"
        f"<tt:LatestRecording>2026-12-22T{end}Z</tt:LatestRecording><tt:Content/>"
    )
    name = "GetRecordingSearchResults"
    found = {**SEARCH, name: SEARCH[name].replace("<tt:Content/>", times)}
    device = await _device(
        monkeypatch,
        {"GetCapabilities": _capabilities(EXTENSION), "GetServices": _services("search"), **found},
    )

    assert len(await device.search_recordings()) == count


async def test_recording_tracks_that_were_not_read_are_not_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E633. Fails on the old adapter: a refused read was an empty list, "no recordings"."""
    device = await _device(
        monkeypatch,
        {"GetCapabilities": _capabilities(EXTENSION), "GetServices": _services("recording")},
    )

    with pytest.raises(AdapterError, match="could not be read"):
        await device.get_recording_tracks()


async def test_a_device_without_the_recording_service_has_no_tracks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E633: a camera that records nothing itself is no failure."""
    device = await _device(
        monkeypatch, {"GetCapabilities": _capabilities(""), "GetServices": _services("media")}
    )

    assert await device.get_recording_tracks() == []


async def test_a_device_with_an_ipv6_address_is_reached(monkeypatch: pytest.MonkeyPatch) -> None:
    """E595. Fails on the old adapter: the first address was http://fd00::30:80/..., which
    nothing can read, so the device never connected; and the stream and snapshot addresses
    stored for it had no brackets either."""
    stream = (
        '<GetStreamUriResponse xmlns="http://www.onvif.org/ver10/media/wsdl" '
        f"{TT}><MediaUri><tt:Uri>rtsp://10.0.0.5:8554/live</tt:Uri><tt:InvalidAfterConnect>"
        "false</tt:InvalidAfterConnect><tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>"
        "<tt:Timeout>PT0S</tt:Timeout></MediaUri></GetStreamUriResponse>"
    )
    device = await _device(
        monkeypatch,
        {
            "GetCapabilities": _capabilities(EXTENSION),
            "GetServices": _services("media", "search"),
            "GetStreamUri": stream,
            "GetSnapshotUri": stream.replace("GetStreamUri", "GetSnapshotUri").replace(
                "rtsp://10.0.0.5:8554/live", "http://10.0.0.5/snap.jpg"
            ),
            **SEARCH,
        },
        host="fd00::30",
        at="http://[fd00::30]:80/",
    )
    device._media_service = await device._get_service("media")
    device._profile_token = device._sub_profile_token = "main"

    assert len(await device.search_recordings()) == 1
    assert await device.reported_addresses(1) == {
        "rtsp_main_stream": "rtsp://[fd00::30]:8554/live",
        "rtsp_sub_stream": "rtsp://[fd00::30]:8554/live",
        "snapshot_url": "http://[fd00::30]:80/snap.jpg",
    }
