# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Hikvision alertStream parsing → canonical taxonomy (device-free).

Locks the automation-critical chain: the adapter parses the device-native
``<eventType>`` out of a real ``EventNotificationAlert`` (namespaced) XML chunk,
and the camera taxonomy normalizes it to the canonical type the Fabric fires on.
This is exactly where the line-crossing bug lived — Hikvision sends
``linedetection``, which must become ``line_cross`` and be push-worthy.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app.adapters.hikvision.adapter import HikvisionAdapter, _parse_xml
from app.modules.cameras.event_types import (
    INTRUSION,
    LINE_CROSS,
    MOTION,
    PUSH_ALERT_TYPES,
    TAMPER,
    normalize_event_type,
)

_NS = "http://www.hikvision.com/ver20/XMLSchema"


def _alert_xml(event_type: str, *, channel: int = 1, target: str | None = None) -> str:
    target_block = (
        f"""
      <DetectionRegionList>
        <DetectionRegionEntry><detectionTarget>{target}</detectionTarget></DetectionRegionEntry>
      </DetectionRegionList>"""
        if target
        else ""
    )
    return f"""<EventNotificationAlert version="2.0" xmlns="{_NS}">
      <ipAddress>192.168.254.{channel}</ipAddress>
      <channelID>{channel}</channelID>
      <dateTime>2026-06-17T10:00:00+00:00</dateTime>
      <activePostCount>1</activePostCount>
      <eventType>{event_type}</eventType>
      <eventState>active</eventState>
      <eventDescription>{event_type} alarm</eventDescription>{target_block}
    </EventNotificationAlert>"""


def _parse(xml: str) -> dict:
    root = _parse_xml(xml)
    assert root is not None, "XML failed to parse"
    return HikvisionAdapter._parse_alert(root)


def test_parse_line_crossing_extracts_native_fields() -> None:
    a = _parse(_alert_xml("linedetection", channel=2))
    assert a["event_type"] == "linedetection"  # device-native string preserved
    assert a["channel_id"] == 2
    assert a["event_state"] == "active"
    assert a["date_time"].startswith("2026-06-17T10:00:00")


@pytest.mark.parametrize(
    "native,canonical,pushed",
    [
        ("linedetection", LINE_CROSS, True),  # the headline bug
        ("fielddetection", INTRUSION, True),
        ("shelteralarm", TAMPER, True),
        ("VMD", MOTION, False),  # motion is parsed but NOT pushed
    ],
)
def test_parsed_event_type_normalizes_and_gates(native: str, canonical: str, pushed: bool) -> None:
    a = _parse(_alert_xml(native))
    got = normalize_event_type(a["event_type"])
    assert got == canonical
    assert (got in PUSH_ALERT_TYPES) is pushed


def test_smart_target_type_extracted_from_nested_region() -> None:
    # AcuSense/DeepinMind classify the object; we capture it for Person/Vehicle filtering.
    a = _parse(_alert_xml("linedetection", target="human"))
    assert a["target_type"] == "human"


def test_basic_event_has_empty_target_type() -> None:
    a = _parse(_alert_xml("VMD"))
    assert a["target_type"] == ""


def test_malformed_xml_returns_none() -> None:
    assert _parse_xml("<EventNotificationAlert><unclosed>") is None


# ── the stream itself (2026-12-09, both lab cameras) ───────────────────────────
# alertStream is a multipart stream that never ends: each part carries its own
# headers before the XML, the first part (a videoloss heartbeat in state inactive)
# came 0.3 s after connecting and another every 10 s. The read used to wait for the
# whole body, timed out, and returned nothing every time.


def _part(xml: str) -> str:
    return (
        "--boundary\r\n"
        'Content-Type: application/xml; charset="UTF-8"\r\n'
        f"Content-Length: {len(xml)}\r\n\r\n{xml}\r\n"
    )


def _heartbeat() -> str:
    return _alert_xml("videoloss").replace("<eventState>active", "<eventState>inactive")


def _camera(handler) -> HikvisionAdapter:
    cam = HikvisionAdapter(host="10.0.0.9", username="synthetic", password="synthetic", port=80)
    cam._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    cam._connected = True
    return cam


def test_each_complete_alert_in_the_stream_is_read() -> None:
    cut_off = _part(_alert_xml("linedetection"))[:150]  # the window closed mid-part
    text = _part(_heartbeat()) + _part(_alert_xml("VMD")) + _part(_alert_xml("VMD")) + cut_off
    events = HikvisionAdapter._parse_alert_stream(text)
    assert [(e["event_type"], e["event_state"]) for e in events] == [
        ("videoloss", "inactive"),
        ("VMD", "active"),
        ("VMD", "active"),
    ]


def test_a_line_crossing_behind_the_motion_of_many_channels_is_read() -> None:
    """E1468: each busy channel repeats its motion alert once a second, so the first 20
    alerts of a window were those of four channels and the rest was dropped."""
    motion = [_part(_alert_xml("VMD", channel=ch)) for _second in range(5) for ch in range(1, 65)]
    text = "".join(motion) + _part(_alert_xml("linedetection", channel=7))
    events = HikvisionAdapter._parse_alert_stream(text)
    assert (events[-1]["event_type"], events[-1]["channel_id"]) == ("linedetection", 7)
    assert len(events) == 5 * 64 + 1


def test_a_device_cannot_make_a_read_endless() -> None:
    """E1468: the number of alerts one read parses still has an end."""
    events = HikvisionAdapter._parse_alert_stream(_alert_xml("VMD") * 1200)
    assert len(events) == 1000


async def test_the_read_keeps_what_the_stream_sent_before_its_window_closed() -> None:
    parts = [_part(_heartbeat()), _part(_alert_xml("VMD")), _part(_alert_xml("VMD"))[:120]]

    async def stream():
        for part in parts:
            yield part.encode()
        await asyncio.sleep(30)  # a camera holds the stream open

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/ISAPI/Event/notification/alertStream"
        return httpx.Response(
            200, headers={"content-type": "multipart/mixed; boundary=boundary"}, content=stream()
        )

    cam = _camera(handler)
    try:
        got = await asyncio.wait_for(cam.get_event_state(window=0.3), timeout=5)
    finally:
        await cam._client.aclose()
    assert [(e["event_type"], e["event_state"]) for e in got["events"]] == [
        ("videoloss", "inactive"),
        ("VMD", "active"),
    ]


async def test_a_refused_stream_is_an_error_not_an_empty_feed() -> None:
    cam = _camera(lambda _request: httpx.Response(403, text="<ResponseStatus/>"))
    try:
        assert await cam.get_event_state(window=0.3) == {"error": "HTTP 403"}
    finally:
        await cam._client.aclose()
