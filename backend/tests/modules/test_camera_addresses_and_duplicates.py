# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The addresses an imported camera gets, and a camera imported twice.

E525: the cameras of an ONVIF recorder got Hikvision's stream and snapshot addresses, on the
import and on a later sync, so their live video failed; a standalone ONVIF camera got
Hikvision's snapshot address.
E534: a standalone Hikvision camera was not recognised the second time: its stored serial
number was compared with the device id, which is another number. Two ONVIF devices that both
report "0000" are two devices.
E621: and one of them imported again came in twice.

The adapters are the real ones; what they read from the device is given.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import select

import app.modules.cameras.host_guard as host_guard
from app.adapters.exceptions import AdapterConnectionError
from app.adapters.onvif import adapter as onvif_adapter
from app.adapters.onvif.adapter import ONVIFAdapter
from app.models.core import Organization, Site
from app.modules.cameras import service as camera_service
from app.modules.cameras.models import NVR, Camera
from app.modules.cameras.service import CameraError, NVRDiscoveryService
from tests.modules.test_camera_import_and_sync import LOGIN, _db, _finds, _hikvision, _known
from tests.modules.test_nvr_sync_keeps_maintenance import _Db, _nvr

#: What the device reports, by profile. It names its own address on the camera network.
STREAMS = {
    "main-1": "rtsp://10.0.0.5:8554/live/ch1/main",
    "sub-1": "rtsp://user:pw@10.0.0.5:8554/live/ch1/sub",
    "main-2": "rtsp://10.0.0.5:8554/live/ch2/main",
}
SNAPSHOTS = {"main-1": "http://10.0.0.5/snap/1.jpg"}


class _Media:
    """The media service of a device with two video sources."""

    def __init__(self, sources: int) -> None:
        self.sources = sources

    def create_type(self, _name: str) -> Any:
        return SimpleNamespace()

    def GetVideoSources(self) -> list[Any]:
        return [SimpleNamespace(token=f"src-{n + 1}") for n in range(self.sources)]

    def GetStreamUri(self, params: dict[str, Any]) -> Any:
        return SimpleNamespace(Uri=STREAMS[params["ProfileToken"]])

    def GetSnapshotUri(self, params: Any) -> Any:
        return SimpleNamespace(Uri=SNAPSHOTS[params.ProfileToken])


class _Media2:
    """The newer media service beside it, which takes and gives the same another way."""

    def create_type(self, _name: str) -> Any:
        return SimpleNamespace()

    def GetStreamUri(self, params: Any) -> str:
        return STREAMS[params.ProfileToken]

    def GetSnapshotUri(self, params: Any) -> str:
        return SNAPSHOTS[params.ProfileToken]


def _onvif(model: str, host: str = "192.0.2.9", sources: int = 2) -> ONVIFAdapter:
    adapter = ONVIFAdapter(host=host, username="u", password="p", port=8000)
    adapter._device_info = {"manufacturer": "Acme", "model": model, "serial": "SN-1"}
    adapter._connected = True
    adapter._media_service = _Media(sources)
    adapter._profiles = [
        SimpleNamespace(
            token=f"{kind}-{n}",
            Name=f"cam {n}",
            VideoSourceConfiguration=SimpleNamespace(SourceToken=f"src-{n}"),
        )
        for n in range(1, sources + 1)
        for kind in ("main", "sub")
    ]
    adapter._profile_token, adapter._sub_profile_token = "main-1", "sub-1"
    return adapter


def _addresses(camera: Any) -> tuple[Any, ...]:
    return camera.rtsp_main_stream, camera.rtsp_sub_stream, camera.snapshot_url


def _own(host: str) -> list[tuple[Any, ...]]:
    """The two channels: the second reports neither a sub stream nor a snapshot."""
    live = f"rtsp://{host}:8554/live"
    return [
        # The snapshot on the port the recorder names, 80, not on ONVIF's (E1469).
        (f"{live}/ch1/main", f"{live}/ch1/sub", f"http://{host}/snap/1.jpg"),
        (f"{live}/ch2/main", None, None),
    ]


# ── E525 ─────────────────────────────────────────────────────────────────────


async def test_an_onvif_recorders_cameras_get_the_addresses_it_reports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on the old import: rtsp://.../Streaming/Channels/101 for both."""
    db = _db()
    service = NVRDiscoveryService(db)
    _finds(service, _onvif("NVR-8"), monkeypatch)

    await service.import_nvr(organization_id=uuid4(), site_id=uuid4(), **LOGIN)

    cameras = [c.args[0] for c in db.add.call_args_list if isinstance(c.args[0], Camera)]
    assert [_addresses(camera) for camera in cameras] == _own("192.0.2.9")


async def test_an_address_that_cannot_be_read_costs_only_itself(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E525: asked for each channel's addresses, one nonsense answer must not fail the
    import of the whole recorder."""
    monkeypatch.setitem(STREAMS, "sub-2", "rtsp://10.0.0.5:abc/live")
    monkeypatch.setitem(SNAPSHOTS, "main-2", "http://[bad/snap")
    db = _db()
    service = NVRDiscoveryService(db)
    _finds(service, _onvif("NVR-8"), monkeypatch)

    await service.import_nvr(organization_id=uuid4(), site_id=uuid4(), **LOGIN)

    cameras = [c.args[0] for c in db.add.call_args_list if isinstance(c.args[0], Camera)]
    assert [_addresses(camera) for camera in cameras] == _own("192.0.2.9")


async def test_a_sync_gives_a_new_channel_its_own_and_fills_in_a_missing_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on the old sync. The recorder is asked at its checked address; its stored name
    is what the cameras' addresses keep. One set by the operator stays, one the old import
    guessed does not."""
    monkeypatch.setattr(host_guard, "check_stored_camera_host", lambda _host: "192.0.2.77")
    known = _known(
        1,
        rtsp_main_stream="rtsp://192.0.2.5/mine",
        rtsp_sub_stream="rtsp://recorder.example:554/Streaming/Channels/102",
        snapshot_url=None,
    )
    nvr = _nvr("online")
    nvr.ip_address, nvr.vendor, nvr.device_type = "recorder.example", "Acme", "onvif"
    db = _Db(nvr, [known])
    service = NVRDiscoveryService(db)  # type: ignore[arg-type]
    _finds(service, _onvif("NVR-8", host="192.0.2.77"), monkeypatch)

    await service.sync_nvr(nvr.id)

    first, second = _own("recorder.example")
    assert _addresses(known) == ("rtsp://192.0.2.5/mine", *first[1:])
    (added,) = db.added
    assert _addresses(added) == second


async def test_a_recorder_stored_as_hikvision_is_not_read_over_onvif(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on the old sync: one missed ISAPI sign-in, and the cameras got the addresses the
    same recorder reports over ONVIF."""
    monkeypatch.setattr(host_guard, "check_stored_camera_host", lambda host: host)
    known = _known(
        1,
        rtsp_main_stream="rtsp://192.0.2.40:554/Streaming/Channels/101",
        rtsp_sub_stream="rtsp://192.0.2.40:554/Streaming/Channels/102",
        snapshot_url="http://192.0.2.40:80/ISAPI/Streaming/channels/101/picture",
    )
    before = _addresses(known)
    db = _Db(_nvr("online"), [known])
    service = NVRDiscoveryService(db)  # type: ignore[arg-type]
    isapi = _hikvision()
    isapi.connect = AsyncMock(side_effect=AdapterConnectionError("busy", adapter_id="hikvision"))  # type: ignore[method-assign]
    over_onvif = _onvif("NVR-8", host="192.0.2.40")
    for adapter in (isapi, over_onvif):
        adapter.disconnect = AsyncMock()  # type: ignore[method-assign]
    over_onvif.connect = AsyncMock(return_value=True)  # type: ignore[method-assign]
    monkeypatch.setattr(
        service,
        "_create_adapter",
        lambda *_a, vendor=None, **_k: isapi if vendor == "hikvision" else over_onvif,
    )

    with pytest.raises(AdapterConnectionError):
        await service.sync_nvr(db.nvr.id)

    assert (_addresses(known), db.committed) == (before, False)


async def test_a_sync_asks_only_for_the_addresses_that_are_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E525. Fails on the old sync: it asked for every camera's, every time."""
    monkeypatch.setattr(host_guard, "check_stored_camera_host", lambda host: host)
    whole = _known(
        1, **dict(zip(("rtsp_main_stream", "rtsp_sub_stream", "snapshot_url"), "abc", strict=True))
    )
    lacks = _known(2, rtsp_main_stream="", rtsp_sub_stream="b", snapshot_url="c")
    nvr = _nvr("online")
    nvr.vendor, nvr.device_type = "Acme", "onvif"
    adapter = _onvif("NVR-8", host=nvr.ip_address)
    asked: list[int] = []
    ask = adapter.reported_addresses

    async def reported(channel: int, *fields: Any, **how: Any) -> Any:
        asked.append(channel)
        return await ask(channel, *fields, **how)

    adapter.reported_addresses = reported  # type: ignore[method-assign]
    service = NVRDiscoveryService(_Db(nvr, [whole, lacks]))  # type: ignore[arg-type]
    _finds(service, adapter, monkeypatch)

    await service.sync_nvr(nvr.id)

    assert asked == [2]
    assert _addresses(whole) == ("a", "b", "c")
    assert _addresses(lacks) == ("rtsp://192.0.2.40:8554/live/ch2/main", "b", "c")


@pytest.mark.parametrize(
    ("vendor", "kind", "asked_as"),
    [
        ("Hikvision", "hikvision", "hikvision"),
        ("Hikvision Digital Technology", "hikvision", "hikvision"),
        ("Hikvision Digital Technology", "onvif", None),
        ("Acme", "hikvision", None),
    ],
)
async def test_a_sync_asks_a_hikvision_by_its_longer_name_as_one(
    monkeypatch: pytest.MonkeyPatch, vendor: str, kind: str, asked_as: str | None
) -> None:
    """E1270. Fails on the old sync for the longer name: one missed sign-in made it an ONVIF
    recorder, and its cameras' addresses were replaced."""
    monkeypatch.setattr(host_guard, "check_stored_camera_host", lambda host: host)
    nvr = _nvr("online")
    nvr.vendor, nvr.device_type = vendor, kind
    service = NVRDiscoveryService(_Db(nvr, []))  # type: ignore[arg-type]
    asked = AsyncMock(side_effect=CameraError("asked"))
    monkeypatch.setattr(service, "discover_channels", asked)

    with pytest.raises(CameraError, match="asked"):
        await service.sync_nvr(nvr.id)

    assert asked.await_args is not None
    assert asked.await_args.args[4] == asked_as


async def _cameras_of(adapter: ONVIFAdapter, monkeypatch: pytest.MonkeyPatch) -> list[Camera]:
    """The cameras an import makes of the recorder."""
    db = _db()
    service = NVRDiscoveryService(db)
    _finds(service, adapter, monkeypatch)
    await service.import_nvr(organization_id=uuid4(), site_id=uuid4(), **LOGIN)
    return [c.args[0] for c in db.add.call_args_list if isinstance(c.args[0], Camera)]


def _faster(monkeypatch: pytest.MonkeyPatch, times: float) -> float:
    """All time limits shorter, each by as much. Returns how long a call hangs then: a SOAP
    call has 30 s. The first name is that of the code from before, for one call."""
    monkeypatch.setattr(camera_service, "_ADDRESS_CALL_SECONDS", 5.0 / times, raising=False)
    monkeypatch.setattr(onvif_adapter, "_CHANNEL_ADDRESS_SECONDS", 5.0 / times, raising=False)
    monkeypatch.setattr(camera_service, "_ADDRESSES_SECONDS", 30.0 / times)
    monkeypatch.setattr(camera_service, "_ASKED_UNTIL_SECONDS", 45.0 / times, raising=False)
    return 30.0 / times


def _answers(adapter: ONVIFAdapter, seconds: Any) -> list[str]:
    """Each call for an address takes ``seconds(service, profile, call)``. Returns the list
    those calls are written to, "main-1" for a stream and "main-1 snapshot"."""
    asked: list[str] = []

    async def call(func: Any, *args: Any) -> Any:
        if func.__name__ in ("GetStreamUri", "GetSnapshotUri"):
            (params,) = args
            profile = params["ProfileToken"] if isinstance(params, dict) else params.ProfileToken
            what = "" if func.__name__ == "GetStreamUri" else " snapshot"
            asked.append(profile + what)
            await asyncio.sleep(seconds(type(func.__self__), profile, what))
        return func(*args)

    adapter._run_in_executor = call  # type: ignore[method-assign]
    return asked


async def test_a_camera_that_does_not_answer_holds_up_no_other(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E525. Nor are two asked at once: the ONVIF client signs its calls with one object that
    keeps the time of the call in hand."""
    _faster(monkeypatch, 15)
    for n in range(1, 10):
        monkeypatch.setitem(STREAMS, f"main-{n}", f"rtsp://10.0.0.5/{n}")
    adapter = _onvif("NVR-8", sources=9)
    running = most = 0

    async def call(func: Any, *args: Any) -> Any:
        nonlocal running, most
        running += 1
        most = max(most, running)
        try:
            await asyncio.sleep(3 if "-1'" in str(args) else 0.01)
            return func(*args)
        finally:
            running -= 1

    adapter._run_in_executor = call  # type: ignore[method-assign]

    cameras = await _cameras_of(adapter, monkeypatch)

    assert [camera.rtsp_main_stream for camera in cameras] == [
        None,
        *(f"rtsp://192.0.2.9/{channel}" for channel in range(2, 10)),
    ]
    assert most == 1


@pytest.mark.parametrize("media2", [False, True], ids=["media1", "media2-and-media1"])
async def test_a_channel_that_hangs_is_asked_once(
    monkeypatch: pytest.MonkeyPatch, media2: bool
) -> None:
    """E525. Fails on the old import: the limit was for each call, of which a channel has up
    to six, so one or two that hang took all the time of the others."""
    hangs = _faster(monkeypatch, 20)
    monkeypatch.setattr(camera_service.random, "sample", lambda of, _count: list(of))
    for n in range(1, 10):
        monkeypatch.setitem(STREAMS, f"main-{n}", f"rtsp://10.0.0.5/{n}")
    adapter = _onvif("NVR-8", sources=9)
    adapter._media2_service = _Media2() if media2 else None
    asked = _answers(
        adapter, lambda _service, profile, _what: hangs if profile[-1] in "12" else 0.001
    )

    cameras = await _cameras_of(adapter, monkeypatch)

    assert [camera.rtsp_main_stream for camera in cameras] == [
        *(None, None),
        *(f"rtsp://192.0.2.9/{channel}" for channel in range(3, 10)),
    ]
    assert [call for call in asked if call.split()[0][-1] in "12"] == ["main-1", "main-2"]


async def test_a_slow_recorder_has_all_its_addresses_after_a_few_syncs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E525: 1.5 s a call, and its newer media service refuses each. What came in the 5 s is
    kept, and the next sync asks only for the rest."""
    monkeypatch.setattr(host_guard, "check_stored_camera_host", lambda host: host)
    call = _faster(monkeypatch, 10) / 20

    class Refuses(_Media2):
        def GetStreamUri(self, params: Any) -> str:
            raise RuntimeError("ActionNotSupported")

        GetSnapshotUri = GetStreamUri

    nvr = _nvr("online")
    nvr.vendor, nvr.device_type = "Acme", "onvif"
    known = _known(1, rtsp_main_stream=None, rtsp_sub_stream=None, snapshot_url=None)
    stored = []
    for _ in range(3):
        adapter = _onvif("NVR-8", host=nvr.ip_address, sources=1)
        adapter._media2_service = Refuses()
        _answers(adapter, lambda *_: call)
        service = NVRDiscoveryService(_Db(nvr, [known]))  # type: ignore[arg-type]
        _finds(service, adapter, monkeypatch)
        await service.sync_nvr(nvr.id)
        stored.append(_addresses(known))

    main, sub, snapshot = _own(nvr.ip_address)[0]
    assert stored == [(main, None, None), (main, sub, None), (main, sub, snapshot)]


async def _again(db: Any, monkeypatch: pytest.MonkeyPatch, seconds: Any, waits: float) -> Any:
    """A recorder with two channels imported a second time, when the first has only its main
    stream address and the second has none: what it is asked, and how long it takes. Each
    sign-in ``waits``."""
    monkeypatch.setattr(host_guard, "check_stored_camera_host", lambda host: host)
    where = await _place(db)
    service = NVRDiscoveryService(db)
    first = _onvif("NVR-8")
    first.reported_addresses = AsyncMock(return_value={})  # type: ignore[method-assign]
    _finds(service, first, monkeypatch)
    await service.import_nvr(**where, **LOGIN)
    cameras = (await db.scalars(select(Camera).order_by(Camera.channel_id))).all()
    cameras[0].rtsp_main_stream = "rtsp://192.0.2.9:8554/live/ch1/main"
    await db.commit()

    asked: list[str] = []

    async def sign_in(*_a: Any, **_k: Any) -> ONVIFAdapter:
        await asyncio.sleep(waits)
        adapter = _onvif("NVR-8")
        adapter._media2_service = _Media2()
        log = _answers(adapter, seconds)
        adapter.disconnect = AsyncMock(side_effect=lambda: asked.extend(log))  # type: ignore[method-assign]
        return adapter

    monkeypatch.setattr(service, "_connect_autodetect", sign_in)
    began = asyncio.get_running_loop().time()
    answer = await service.import_nvr(**where, **LOGIN)
    assert answer["synced"] is True
    return asked, asyncio.get_running_loop().time() - began


async def test_a_recorder_imported_again_is_asked_once_and_only_what_it_needs(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E525. Fails on the old import: it asked for all addresses before it knew that the
    recorder is here, then again for the missing ones, also for the snapshot of a camera
    that has its live video."""
    asked, _took = await _again(db_session, monkeypatch, lambda *_: 0.001, 0)

    assert {call.split()[0] for call in asked} == {"main-2", "sub-2"}
    assert asked.count("main-2") == 1


async def test_a_recorder_that_hangs_is_imported_again_before_the_browser_gives_up(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E525. Fails on the old import: 30 s for each of its two rounds of asking and three
    sign-ins; the web server in front waits 60 s."""
    times = 12
    hangs = _faster(monkeypatch, times)
    # One channel takes the time of many that hang.
    monkeypatch.setattr(onvif_adapter, "_CHANNEL_ADDRESS_SECONDS", 30.0 / times, raising=False)
    monkeypatch.setattr(camera_service, "_ADDRESS_CALL_SECONDS", 30.0 / times, raising=False)

    _asked, took = await _again(db_session, monkeypatch, lambda *_: hangs, 10 / times)

    assert took * times < 55


# ── The addresses asked for as it connects ───────────────────────────────────


def _connects(adapter: ONVIFAdapter, monkeypatch: pytest.MonkeyPatch) -> ONVIFAdapter:
    """The adapter with its own connect(), up to the calls that read what is given here."""
    info = SimpleNamespace(
        Manufacturer="Acme", Model="NVR-8", FirmwareVersion="1", SerialNumber="SN-1", HardwareId=""
    )
    device = SimpleNamespace(GetDeviceInformation=lambda: info)
    monkeypatch.setattr(
        adapter, "_create_onvif_camera", AsyncMock(return_value=SimpleNamespace(devicemgmt=device))
    )
    monkeypatch.setattr(adapter, "_detect_capabilities", AsyncMock())
    # The profiles are given; the order of the video sources is read after them.
    monkeypatch.setattr(adapter, "_cache_media_profiles", adapter._read_source_tokens)
    adapter._connected = False
    return adapter


@pytest.mark.parametrize("media2", [False, True], ids=["media1", "media2-and-media1"])
@pytest.mark.parametrize("hanging", ["main-1", "sub-1"])
async def test_a_camera_that_does_not_say_its_addresses_connects_in_time(
    monkeypatch: pytest.MonkeyPatch, hanging: str, media2: bool
) -> None:
    """E525. Fails on the old adapter: connecting waited 30 s for each call, up to 120 s. What
    came in is kept, and the channel is not asked again on this connection."""
    times = 20
    hangs = _faster(monkeypatch, times)
    adapter = _connects(_onvif("Dome-4", sources=1), monkeypatch)
    adapter._media2_service = _Media2() if media2 else None
    asked = _answers(
        adapter, lambda _service, profile, _what: hangs if profile == hanging else 0.001
    )
    clock = asyncio.get_running_loop().time
    began = clock()

    assert await adapter.connect() is True

    assert (clock() - began) * times < 10
    before = list(asked)
    main = "rtsp://192.0.2.9:8554/live/ch1/main" if hanging == "sub-1" else None
    assert (await adapter.reported_addresses(1))["rtsp_main_stream"] == main
    assert (asked, asked.count(hanging)) == (before, 1)
    await adapter.disconnect()


async def test_an_address_that_cannot_be_read_does_not_keep_a_camera_from_connecting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E525. Fails on the old adapter: "ONVIF connection failed"."""
    monkeypatch.setitem(STREAMS, "main-1", "rtsp://10.0.0.5:abc/live")
    adapter = _connects(_onvif("Dome-4", sources=1), monkeypatch)

    assert await adapter.connect() is True

    assert "8554/live/ch1/sub" in adapter.get_rtsp_url(stream="sub")
    await adapter.disconnect()


@pytest.mark.parametrize("recorder", [False, True], ids=["camera", "recorder"])
async def test_an_import_asks_for_no_address_twice(
    monkeypatch: pytest.MonkeyPatch, recorder: bool
) -> None:
    """E525. Fails on the old import: each of its sign-ins asked for channel 1's."""
    asked: list[str] = []

    def signs_in(*_a: Any, vendor: str | None = None, **_k: Any) -> Any:
        if vendor == "hikvision":
            return SimpleNamespace(connect=AsyncMock(return_value=False), disconnect=AsyncMock())
        device = "NVR-8" if recorder else "Dome-4"
        adapter = _connects(_onvif(device, sources=2 if recorder else 1), monkeypatch)
        log = _answers(adapter, lambda *_: 0)
        adapter.disconnect = AsyncMock(side_effect=lambda: asked.extend(log))  # type: ignore[method-assign]
        return adapter

    db = _db()
    service = NVRDiscoveryService(db)
    monkeypatch.setattr(service, "_create_adapter", signs_in)
    add = service.import_nvr if recorder else service.import_standalone_camera

    await add(organization_id=uuid4(), site_id=uuid4(), **LOGIN)

    first = next(row.args[0] for row in db.add.call_args_list if isinstance(row.args[0], Camera))
    assert _addresses(first) == _own("192.0.2.9")[0]
    assert sorted(asked) == sorted(set(asked))


async def test_a_sync_asks_first_for_the_cameras_that_have_no_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E525. Fails on the old sync: always from the first channel, so one that has all but its
    snapshot, which the recorder never reports, took the time of those behind it."""
    monkeypatch.setattr(host_guard, "check_stored_camera_host", lambda host: host)
    known = [
        _known(n, rtsp_main_stream="a", rtsp_sub_stream="b", snapshot_url=None) for n in (1, 2)
    ]
    nvr = _nvr("online")
    nvr.vendor, nvr.device_type = "Acme", "onvif"
    adapter = _onvif("NVR-8", host=nvr.ip_address, sources=4)
    adapter.reported_addresses = AsyncMock(return_value={})  # type: ignore[method-assign]
    service = NVRDiscoveryService(_Db(nvr, known))  # type: ignore[arg-type]
    _finds(service, adapter, monkeypatch)

    await service.sync_nvr(nvr.id)

    asked = [call.args[0] for call in adapter.reported_addresses.call_args_list]
    assert (set(asked[:2]), set(asked[2:])) == ({3, 4}, {1, 2})


async def test_nor_does_the_system_info_ask_two_things_at_once() -> None:
    """Fails on the old adapter: the interfaces and the clock were read at the same time, with
    the client that signs one call at a time."""
    adapter = _onvif("NVR-8")
    running = most = 0

    async def read() -> Any:
        nonlocal running, most
        running += 1
        most = max(most, running)
        await asyncio.sleep(0)
        running -= 1
        return {"read": most}

    adapter.get_network_interfaces = adapter.get_time_info = read  # type: ignore[method-assign]

    info = await adapter.get_full_system_info()

    assert (info["network_interfaces"], info["time"]) == ({"read": 1}, {"read": 1})


async def test_an_address_too_long_to_store_costs_only_itself(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E525. Fails on the old import: the database refused the whole recorder."""
    monkeypatch.setitem(STREAMS, "main-1", f"rtsp://10.0.0.5/{'x' * 600}")
    where = await _place(db_session)
    service = NVRDiscoveryService(db_session)
    _finds(service, _onvif("NVR-8"), monkeypatch)

    await service.import_nvr(**where, **LOGIN)

    cameras = await db_session.scalars(
        select(Camera)
        .where(Camera.organization_id == where["organization_id"])
        .order_by(Camera.channel_id)
    )
    first, second = _own("192.0.2.9")
    assert [_addresses(camera) for camera in cameras.all()] == [(None, *first[1:]), second]


async def test_a_hikvision_recorders_cameras_keep_hikvisions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tests.modules.test_camera_import_and_sync import CHANNELS, LIST_PATH

    db = _db()
    service = NVRDiscoveryService(db)
    adapter = _hikvision({LIST_PATH: CHANNELS})
    adapter.device_info["deviceType"] = "NVR"
    _finds(service, adapter, monkeypatch)

    await service.import_nvr(organization_id=uuid4(), site_id=uuid4(), **LOGIN)

    cameras = [c.args[0] for c in db.add.call_args_list if isinstance(c.args[0], Camera)]
    assert _addresses(cameras[1]) == (
        "rtsp://192.0.2.9:554/Streaming/Channels/201",
        "rtsp://192.0.2.9:554/Streaming/Channels/202",
        "http://192.0.2.9:80/ISAPI/Streaming/channels/201/picture",
    )


async def test_a_standalone_onvif_camera_gets_its_own_snapshot_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on the old import: Hikvision's /ISAPI/Streaming/channels/101/picture."""
    db = _db()
    service = NVRDiscoveryService(db)
    _finds(service, _onvif("Dome-4", sources=1), monkeypatch)

    await service.import_standalone_camera(organization_id=uuid4(), site_id=uuid4(), **LOGIN)

    # On the port the camera named, not on the one ONVIF answers on (E1469).
    assert db.add.call_args.args[0].snapshot_url == "http://192.0.2.9/snap/1.jpg"


async def test_an_onvif_camera_that_answers_once_gets_no_hikvision_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on the old import: the second sign-in failed and it got all of Hikvision's."""
    db = _db()
    service = NVRDiscoveryService(db)
    camera = _onvif("Dome-4", sources=1)
    camera.disconnect = AsyncMock()  # type: ignore[method-assign]
    monkeypatch.setattr(
        service, "_connect_autodetect", AsyncMock(side_effect=[camera, CameraError("gone")])
    )

    await service.import_standalone_camera(organization_id=uuid4(), site_id=uuid4(), **LOGIN)

    stored = db.add.call_args.args[0]
    assert _addresses(stored) == (None, None, None)
    assert stored.port == 554


# ── E534 ─────────────────────────────────────────────────────────────────────


async def _place(db: Any) -> dict[str, Any]:
    org = Organization(name="twice", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db.add(site)
    await db.commit()
    return {"organization_id": org.id, "site_id": site.id}


@pytest.mark.parametrize("serial", ["0000", "", "Unknown", "00:00:00:00"])
@pytest.mark.parametrize("recorder", [False, True], ids=["camera", "recorder"])
async def test_a_filler_is_no_serial_number(
    db_session, monkeypatch: pytest.MonkeyPatch, serial: str, recorder: bool
) -> None:
    """Fails on the old import for all but the empty one: the second camera "is already
    imported", and the second recorder was taken for the first, which was synced."""
    where = await _place(db_session)
    service = NVRDiscoveryService(db_session)
    model = NVR if recorder else Camera
    for host in ("192.0.2.9", "192.0.2.10"):
        device = _onvif("NVR-8" if recorder else "Dome-4", host=host, sources=1)
        device._device_info["serial"] = serial
        _finds(service, device, monkeypatch)
        add = service.import_nvr if recorder else service.import_standalone_camera
        await add(**where, **{**LOGIN, "host": host})

    stored = await db_session.scalars(
        select(model.ip_address)
        .where(model.organization_id == where["organization_id"], model.deleted_at.is_(None))
        .order_by(model.ip_address)
    )
    assert set(stored.all()) == {"192.0.2.9", "192.0.2.10"}


@pytest.mark.parametrize("rows", [1, 2], ids=["once", "already-twice"])
async def test_a_hikvision_camera_is_recognised_the_second_time(
    db_session, monkeypatch: pytest.MonkeyPatch, rows: int
) -> None:
    """Fails on the old import: it made a second camera. Two rows of it, from before, are
    recognised as well."""
    where = await _place(db_session)
    service = NVRDiscoveryService(db_session)
    _finds(service, _hikvision(), monkeypatch)
    await service.import_standalone_camera(**where, **LOGIN)
    if rows == 2:
        db_session.add(Camera(**where, name="again", ip_address="192.0.2.9", serial_number="SN-2"))
        await db_session.commit()

    with pytest.raises(CameraError, match="already imported"):
        await service.import_standalone_camera(**where, **LOGIN)

    stored = await db_session.scalars(
        select(Camera.id).where(Camera.organization_id == where["organization_id"])
    )
    assert len(stored.all()) == rows


# ── E621 ─────────────────────────────────────────────────────────────────────

MAC = "00:11:22:33:44:55"


def _without_a_serial(recorder: bool, host: str, mac: str) -> ONVIFAdapter:
    device = _onvif("NVR-8" if recorder else "Dome-4", host=host, sources=1)
    device._device_info["serial"] = "0000"
    card = SimpleNamespace(Info=SimpleNamespace(HwAddress=mac))
    device._cam = SimpleNamespace(
        devicemgmt=SimpleNamespace(GetNetworkInterfaces=lambda: [card]), transport=None
    )
    return device


async def _imported_twice(
    db: Any, monkeypatch: pytest.MonkeyPatch, recorder: bool, first: Any, second: Any
) -> int:
    """How many rows there are after importing a device at ``first`` and one at ``second``:
    each a host, a port, a MAC address and whether it is at the other site."""
    monkeypatch.setattr(host_guard, "check_stored_camera_host", lambda host: host)
    where = await _place(db)
    other = Site(name="o", slug=uuid4().hex, organization_id=where["organization_id"])
    db.add(other)
    await db.commit()
    service = NVRDiscoveryService(db)
    add = service.import_nvr if recorder else service.import_standalone_camera
    for host, port, mac, elsewhere in (first, second):
        _finds(service, _without_a_serial(recorder, host, mac), monkeypatch)
        site = {"site_id": other.id} if elsewhere else {}
        try:
            await add(**{**where, **site, **LOGIN, "host": host, "port": port})
        except CameraError as refused:
            assert "already imported" in str(refused)
    model = NVR if recorder else Camera
    rows = await db.scalars(
        select(model.id).where(
            model.organization_id == where["organization_id"], model.deleted_at.is_(None)
        )
    )
    return len(rows.all())


@pytest.mark.parametrize("recorder", [False, True], ids=["camera", "recorder"])
@pytest.mark.parametrize(
    "again",
    [
        ("192.0.2.10", 80, MAC, False),
        ("192.0.2.10", 8080, "00-11-22-33-44-55", True),
        ("192.0.2.9", 80, "", False),
    ],
    ids=["moved", "moved-to-another-site", "same-address"],
)
async def test_a_device_without_a_serial_is_recognised_the_second_time(
    db_session, monkeypatch: pytest.MonkeyPatch, recorder: bool, again: Any
) -> None:
    """Fails on the old import: two rows of one device."""
    first = ("192.0.2.9", 80, MAC, False)

    assert await _imported_twice(db_session, monkeypatch, recorder, first, again) == 1


@pytest.mark.parametrize("recorder", [False, True], ids=["camera", "recorder"])
@pytest.mark.parametrize(
    "another",
    [
        ("192.0.2.10", 80, "00:00:00:00:00:00", False),
        ("192.0.2.9", 8080, "", False),
        ("192.0.2.9", 80, "", True),
    ],
    ids=["another-address", "another-port", "another-site"],
)
async def test_two_devices_without_a_serial_stay_two(
    db_session, monkeypatch: pytest.MonkeyPatch, recorder: bool, another: Any
) -> None:
    """A MAC address of zeros is a filler too, and each site may have its own 192.0.2.9."""
    first = ("192.0.2.9", 80, "00:00:00:00:00:00", False)

    assert await _imported_twice(db_session, monkeypatch, recorder, first, another) == 2


@pytest.mark.parametrize("swapped", [False, True], ids=["", "swapped"])
@pytest.mark.parametrize("recorder", [False, True], ids=["camera", "recorder"])
@pytest.mark.parametrize(
    "another",
    [("192.0.2.9", 8080, MAC, False), ("192.0.2.9", 80, "00:11:22:33:44:66", False)],
    ids=["one-computer-two-ports", "two-macs-one-address"],
)
async def test_two_devices_at_one_host_stay_two(
    db_session, monkeypatch: pytest.MonkeyPatch, recorder: bool, another: Any, swapped: bool
) -> None:
    """E621. Fails on the old import: two devices on one computer (recorder software, an ONVIF
    bridge) and one that took over another's address were each taken for the first."""
    both = [("192.0.2.9", 80, MAC, False), another]
    first, second = reversed(both) if swapped else both

    assert await _imported_twice(db_session, monkeypatch, recorder, first, second) == 2


@pytest.mark.parametrize("recorder", [False, True], ids=["camera", "recorder"])
@pytest.mark.parametrize("unknown", ["", "00:00:00:00:00:00"])
async def test_a_device_that_did_not_say_its_mac_is_known_by_its_address(
    db_session, monkeypatch: pytest.MonkeyPatch, recorder: bool, unknown: str
) -> None:
    first, again = ("192.0.2.9", 80, unknown, False), ("192.0.2.9", 80, MAC, False)

    assert await _imported_twice(db_session, monkeypatch, recorder, first, again) == 1


@pytest.mark.parametrize("port", [80, 8080])
async def test_of_two_recorders_on_a_computer_that_moved_the_one_asked_for_is_synced(
    db_session, monkeypatch: pytest.MonkeyPatch, port: int
) -> None:
    """E621. Fails on the old import for one of the two: both have the MAC address, and either
    was taken."""
    where = await _place(db_session)
    recorders = {
        n: NVR(**where, name=f"on {n}", ip_address="192.0.2.9", port=n, mac_address=MAC)
        for n in (80, 8080)
    }
    db_session.add_all(recorders.values())
    await db_session.commit()
    service = NVRDiscoveryService(db_session)
    _finds(service, _without_a_serial(True, "192.0.2.10", MAC), monkeypatch)
    synced = AsyncMock(return_value={"added": 0})
    monkeypatch.setattr(service, "sync_nvr", synced)

    await service.import_nvr(**where, **{**LOGIN, "host": "192.0.2.10", "port": port})

    assert synced.call_args.args == (recorders[port].id,)


async def test_a_camera_added_by_hand_is_recognised_by_its_mac(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E621: it has only its RTSP port, which is not another web port; the status poll fills
    in its MAC address."""
    where = await _place(db_session)
    db_session.add(Camera(**where, name="c", ip_address="192.0.2.9", port=554, mac_address=MAC))
    await db_session.commit()
    service = NVRDiscoveryService(db_session)
    _finds(service, _without_a_serial(False, "192.0.2.9", MAC), monkeypatch)

    with pytest.raises(CameraError, match="already imported"):
        await service.import_standalone_camera(**where, **LOGIN)


async def test_a_camera_from_before_its_web_port_was_stored_is_recognised(
    db_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E621: an import before 27.01 stored the port it used as ``port``."""
    where = await _place(db_session)
    db_session.add(Camera(**where, name="old", ip_address="192.0.2.9", port=80))
    await db_session.commit()
    service = NVRDiscoveryService(db_session)
    _finds(service, _without_a_serial(False, "192.0.2.9", ""), monkeypatch)

    with pytest.raises(CameraError, match="already imported"):
        await service.import_standalone_camera(**where, **LOGIN)
