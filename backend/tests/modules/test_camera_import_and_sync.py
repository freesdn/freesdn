# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What an import and an NVR sync store about a camera.

E160: no ONVIF device could be added: the import read ``device_info`` from the adapter,
which had none, and passed on the refusal the ONVIF adapter gives for a storage read.
E161: a standalone Hikvision camera was stored as an unknown ONVIF one, whose health poll
and settings tabs skip it, with a stream address that carried the login "***:***".
E164: one failed read of the channel list, or of the cameras' status, marked every camera
of the NVR offline.
E175: every sync gave a camera the operator had renamed the recorder's name again.

The adapters are the real ones; what they read from the device is given.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest

from app.adapters.hikvision.adapter import HikvisionAdapter
from app.adapters.onvif.adapter import ONVIFAdapter
from app.modules.cameras.models import Camera
from app.modules.cameras.schemas import CameraResponse
from app.modules.cameras.service import CameraError, NVRDiscoveryService
from tests.modules.test_nvr_sync_keeps_maintenance import _Db, _nvr, _sync

INFO = {
    "manufacturer": "Acme",
    "model": "Dome-4",
    "firmware": "1.2",
    "serial": "SN-1",
}


def _db() -> Any:
    db = MagicMock()
    db.execute = AsyncMock(return_value=MagicMock(scalar_one_or_none=lambda: None))
    db.commit, db.refresh, db.flush = AsyncMock(), AsyncMock(), AsyncMock()
    db.scalar = AsyncMock()
    return db


def _onvif() -> ONVIFAdapter:
    adapter = ONVIFAdapter(host="192.0.2.9", username="u", password="p", port=8000)
    adapter._device_info = dict(INFO)
    adapter._connected = True
    return adapter


def _hikvision(routes: dict[str, Any] | None = None) -> HikvisionAdapter:
    def answer(request: httpx.Request) -> httpx.Response:
        found = (routes or {}).get(request.url.path)
        if found is None:
            return httpx.Response(404)
        return found if isinstance(found, httpx.Response) else httpx.Response(200, text=found)

    adapter = HikvisionAdapter(host="192.0.2.9", username="u", password="p", port=80)
    adapter.device_info = {
        "deviceName": "Lobby",
        "deviceID": "id-1",
        "deviceType": "IPCamera",
        "model": "DS-2CD2183G0-I",
        "firmware": "V5.6",
        "serial": "SN-2",
        "macAddress": "00:11:22:33:44:55",
    }
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
    adapter._connected = True
    return adapter


def _finds(service: NVRDiscoveryService, adapter: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    adapter.disconnect = AsyncMock()
    monkeypatch.setattr(service, "_connect_autodetect", AsyncMock(return_value=adapter))


LOGIN = {"host": "192.0.2.9", "port": 80, "username": "u", "password": "p"}


# ── E160: ONVIF ──────────────────────────────────────────────────────────────


async def test_an_onvif_device_passes_the_connection_test(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fails on the old test: "Connection failed" for every ONVIF device."""
    service = NVRDiscoveryService(_db())
    _finds(service, _onvif(), monkeypatch)

    found = await service.test_connection(**LOGIN)

    assert found["success"] is True, found
    assert (found["device_name"], found["model"]) == ("Dome-4", "Dome-4")
    assert (found["firmware_version"], found["serial_number"]) == ("1.2", "SN-1")


async def test_an_onvif_device_can_be_discovered(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fails on the old discovery: it read keys from the storage read's refusal, and the
    reply model refused it."""
    from app.modules.cameras.schemas import NVRDiscoveryResponse

    service = NVRDiscoveryService(_db())
    _finds(service, _onvif(), monkeypatch)

    found = await service.discover_channels(**LOGIN)

    assert found["storage"] == {}
    assert found["device_type"] == "camera"
    NVRDiscoveryResponse.model_validate(found)


async def test_a_camera_without_storage_is_discovered_as_before(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1089: its reason is for the storage read's own answer, not for this reply."""
    refused = httpx.Response(
        403,
        text='<ResponseStatus xmlns="http://www.hikvision.com/ver20/XMLSchema">'
        "<statusCode>4</statusCode><subStatusCode>notSupport</subStatusCode></ResponseStatus>",
    )
    service = NVRDiscoveryService(_db())
    _finds(service, _hikvision({"/ISAPI/ContentMgmt/Storage": refused}), monkeypatch)

    found = await service.discover_channels(**LOGIN)

    assert found["storage"] == {"error": "HTTP 403"}


async def test_an_onvif_camera_is_imported_as_one(monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db()
    service = NVRDiscoveryService(db)
    _finds(service, _onvif(), monkeypatch)

    await service.import_standalone_camera(organization_id=uuid4(), site_id=uuid4(), **LOGIN)

    camera = db.add.call_args.args[0]
    assert (camera.device_type, camera.vendor, camera.model) == ("onvif", "Acme", "Dome-4")
    assert "@" not in camera.rtsp_main_stream


# ── E161: a standalone Hikvision camera ──────────────────────────────────────


async def test_a_hikvision_camera_is_imported_as_one(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fails on the old import: device_type onvif, vendor unknown, and "***:***" stored
    as the login of its streams."""
    db = _db()
    service = NVRDiscoveryService(db)
    _finds(service, _hikvision(), monkeypatch)

    await service.import_standalone_camera(organization_id=uuid4(), site_id=uuid4(), **LOGIN)

    camera = db.add.call_args.args[0]
    assert (camera.device_type, camera.vendor) == ("hikvision", "Hikvision")
    assert camera.rtsp_main_stream.startswith("rtsp://192.0.2.9:554/Streaming/")
    assert camera.rtsp_sub_stream.startswith("rtsp://192.0.2.9:554/Streaming/")


# ── E1811: a camera that can be moved is stored as one ───────────────────────


def _ptz_answer(*spaces: str) -> str:
    inside = "".join(f"<{space}><XRange/></{space}>" for space in spaces)
    return f'<PTZChanelCap xmlns="http://www.hikvision.com/ver20/XMLSchema">{inside}</PTZChanelCap>'


@pytest.mark.parametrize(
    ("answer", "model", "movable", "kind"),
    [
        (_ptz_answer("ContinuousPanTiltSpace", "ContinuousZoomSpace"), "DS-2DE4425IW-DE", 1, "ptz"),
        (_ptz_answer("ContinuousPanTiltSpace", "ContinuousZoomSpace"), "DS-2CD2787G3T", 1, "ip"),
        (_ptz_answer(), "DS-2CD2183G0-I", 0, "ip"),
        (httpx.Response(500), "DS-2DE4425IW-DE", 0, "ip"),
    ],
    ids=["dome", "motor-lens", "fixed", "not-read"],
)
async def test_an_imported_hikvision_camera_says_whether_it_can_be_moved(
    monkeypatch: pytest.MonkeyPatch, answer: Any, model: str, movable: int, kind: str
) -> None:
    """Fails on the old import: only a device type with "ptz" in it did, and a Hikvision
    dome says "IPDome"."""
    db = _db()
    service = NVRDiscoveryService(db)
    adapter = _hikvision({"/ISAPI/PTZCtrl/channels/1/capabilities": answer})
    adapter.device_info = {**adapter.device_info, "model": model}
    _finds(service, adapter, monkeypatch)

    await service.import_standalone_camera(organization_id=uuid4(), site_id=uuid4(), **LOGIN)

    camera = db.add.call_args.args[0]
    assert camera.has_ptz is bool(movable)
    assert camera.camera_type == f"{kind}_camera"
    read = (camera.settings or {}).get("ptz_controls")
    assert (read is None) == isinstance(answer, httpx.Response)  # else the poll asks again
    if read is not None:
        assert read["zoom"] is bool(movable) and read["pan_tilt"] is (kind == "ptz")
        assert camera.settings["ptz_controls_firmware"] == "V5.6"


@pytest.mark.parametrize("movable", [False, True])
async def test_an_imported_onvif_camera_says_whether_it_can_be_moved(
    monkeypatch: pytest.MonkeyPatch, movable: bool
) -> None:
    db = _db()
    service = NVRDiscoveryService(db)
    adapter = _onvif()
    # Both have a PTZ service: a fixed camera can advertise one too (E1822).
    adapter._onvif_caps.has_ptz = True
    named = SimpleNamespace(token="ptz") if movable else None
    adapter._profiles = [
        SimpleNamespace(token="p1"),
        SimpleNamespace(token="p2", PTZConfiguration=named),
    ]
    _finds(service, adapter, monkeypatch)

    await service.import_standalone_camera(organization_id=uuid4(), site_id=uuid4(), **LOGIN)

    camera = db.add.call_args.args[0]
    assert (camera.has_ptz, camera.camera_type) == (
        movable,
        "ptz_camera" if movable else "ip_camera",
    )


async def test_a_camera_added_as_a_ptz_camera_is_one(db_session) -> None:
    """The add dialog sends its type and nothing else: every PTZ request was refused."""
    from app.models.core import Organization, Site
    from app.modules.cameras.service import CameraService

    org = Organization(name="ptz", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.commit()
    service = CameraService(db_session)
    where = {"organization_id": org.id, "site_id": site.id, "ip_address": "192.0.2.9"}

    dome = await service.create_camera({**where, "name": "dome", "camera_type": "ptz_camera"})
    fixed = await service.create_camera({**where, "name": "fixed", "camera_type": "ip_camera"})

    assert (dome.has_ptz, fixed.has_ptz) == (True, False)
    fixed = await service.update_camera(fixed.id, {"camera_type": "ptz_camera"})
    assert fixed.has_ptz is True
    fixed = await service.update_camera(fixed.id, {"has_ptz": False})
    assert (fixed.has_ptz, fixed.camera_type) == (False, "ptz_camera")
    fixed = await service.update_camera(
        fixed.id, {"camera_type": "ptz_camera", "has_ptz": False}
    )
    assert fixed.has_ptz is False
    # E1821: a client that sends the type again, and a camera that is added switched off.
    fixed = await service.update_camera(fixed.id, {"camera_type": "ptz_camera", "name": "f2"})
    assert (fixed.has_ptz, fixed.name) == (False, "f2")
    off = {**where, "name": "off", "camera_type": "ptz_camera", "has_ptz": False}
    assert (await service.create_camera(off)).has_ptz is False
    # A "no" in the request is somebody's word with every type of camera.
    told = await service.create_camera({**where, "name": "told", "has_ptz": False})
    assert told.settings == {"ptz_set_by_hand": True}


# ── E164: a read that failed is not an answer ────────────────────────────────


NS = 'version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema"'
CHANNELS = (
    f"<InputProxyChannelList {NS}>"
    + "".join(
        f"<InputProxyChannel><id>{n}</id><name>cam-{n}</name><sourceInputPortDescriptor>"
        f"<ipAddress>192.0.2.{n}</ipAddress></sourceInputPortDescriptor></InputProxyChannel>"
        for n in (1, 2)
    )
    + "</InputProxyChannelList>"
)
STATUS = (
    f"<InputProxyChannelStatusList {NS}><InputProxyChannelStatus><id>1</id>"
    "<online>false</online></InputProxyChannelStatus></InputProxyChannelStatusList>"
)
LIST_PATH = "/ISAPI/ContentMgmt/InputProxy/channels"


async def _sync_with(
    monkeypatch: pytest.MonkeyPatch,
    routes: dict[str, Any],
    cameras: list[Any],
    vendor: str | None = "Hikvision",
    adapter: Any = None,
) -> _Db:
    import app.modules.cameras.host_guard as host_guard

    monkeypatch.setattr(host_guard, "check_stored_camera_host", lambda host: host)
    if adapter is None:
        adapter = _hikvision(routes)
        adapter.device_info["deviceType"] = "NVR"
    db = _Db(_nvr("online"), cameras)
    db.nvr.vendor = vendor
    service = NVRDiscoveryService(db)  # type: ignore[arg-type]
    _finds(service, adapter, monkeypatch)
    await service.sync_nvr(db.nvr.id)
    return db


def _known(channel: int, status: str = "recording", **fields: Any) -> Any:
    fields = {"id": uuid4(), "organization_id": uuid4(), "site_id": uuid4(), **fields}
    return SimpleNamespace(
        channel_id=channel, name=f"cam-{channel}", status=status, settings={}, **fields
    )


async def test_a_channel_list_that_was_not_read_changes_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on the old sync: both cameras offline and the NVR with 0 channels."""
    cameras = [_known(1), _known(2)]

    with pytest.raises(CameraError, match="did not give its channel list"):
        await _sync_with(monkeypatch, {}, cameras)

    assert [camera.status for camera in cameras] == ["recording", "recording"]


async def test_a_status_that_was_not_read_keeps_each_cameras_own(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on the old sync: the channel list carries no status, and that read as
    offline for every camera."""
    cameras = [_known(1)]

    db = await _sync_with(monkeypatch, {LIST_PATH: CHANNELS}, cameras)

    assert cameras[0].status == "recording"
    (added,) = db.added  # channel 2 is new: its status is not known either
    assert (added.channel_id, added.status) == (2, "unknown")


async def test_a_channel_its_recorder_reports_offline_is_offline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cameras = [_known(1), _known(2)]

    await _sync_with(monkeypatch, {LIST_PATH: CHANNELS, f"{LIST_PATH}/status": STATUS}, cameras)

    # The status list left channel 2 out, as in the health poll it keeps its own.
    assert [camera.status for camera in cameras] == ["offline", "recording"]


# ── E1470, E1471, E1472: a list that failed; what a sync tells ──

INPUTS_PATH = "/ISAPI/System/Video/inputs/channels"
BUSY = httpx.Response(503)


def _inputs(*channels: int) -> str:
    """The recorder's own video inputs, the list that is asked for second."""
    rows = "".join(f"<VideoInputChannel><id>{n}</id></VideoInputChannel>" for n in channels)
    return f"<VideoInputChannelList {NS}>{rows}</VideoInputChannelList>"


async def test_an_empty_list_behind_one_that_failed_changes_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1471: a recorder too busy for its channel list, with no inputs of its own, had
    every camera marked offline."""
    cameras = [_known(1), _known(2)]

    with pytest.raises(CameraError, match="did not give its channel list"):
        await _sync_with(monkeypatch, {LIST_PATH: BUSY, INPUTS_PATH: _inputs()}, cameras)

    assert [camera.status for camera in cameras] == ["recording", "recording"]


async def test_another_list_says_nothing_of_what_it_leaves_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1471: the list that stands in for one that failed made camera 2 offline, which it
    does not name, and camera 1 online, of which it says nothing; camera 1 also lost the
    recorder's name for it. A recorder that has no first list is read as before."""

    def cameras() -> list[Any]:
        return [
            _known(1, "offline", snapshot_url="s"),
            _known(2, "recording", snapshot_url="s"),
        ]

    known = cameras()
    for camera in known:
        camera.settings = {"source_name": camera.name}
    db = await _sync_with(monkeypatch, {LIST_PATH: BUSY, INPUTS_PATH: _inputs(1)}, known)
    assert [camera.status for camera in known] == ["offline", "recording"]
    assert [camera.name for camera in known] == ["cam-1", "cam-2"]
    assert db.nvr.channel_count == 0  # as it was

    known = cameras()
    db = await _sync_with(monkeypatch, {INPUTS_PATH: _inputs(1)}, known)
    assert [camera.status for camera in known] == ["offline", "offline"]
    assert db.nvr.channel_count == 1


async def test_a_recorder_whose_list_failed_is_not_added(monkeypatch: pytest.MonkeyPatch) -> None:
    """E1470: it was added without cameras and answered as a success, and Discover showed
    a recorder that has none."""
    from fastapi import HTTPException

    from app.modules.cameras import api
    from app.modules.cameras.schemas import NVRConnectionTestRequest

    db = _db()
    service = NVRDiscoveryService(db)
    adapter = _hikvision({LIST_PATH: BUSY})
    adapter.device_info["deviceType"] = "NVR"
    _finds(service, adapter, monkeypatch)

    with pytest.raises(CameraError, match="did not give its channel list"):
        await service.import_nvr(organization_id=uuid4(), site_id=uuid4(), **LOGIN)
    db.add.assert_not_called()
    db.commit.assert_not_awaited()

    monkeypatch.setattr(api, "assert_can_probe_unsaved", lambda _user: None)
    monkeypatch.setattr(api, "_refuse_blocked_names", AsyncMock())
    with pytest.raises(HTTPException) as refused:
        await api.discover_nvr_channels(NVRConnectionTestRequest(**LOGIN), MagicMock(), service)
    assert refused.value.status_code == 502
    assert "did not give its channel list" in str(refused.value.detail)


async def test_a_change_a_sync_finds_is_published(monkeypatch: pytest.MonkeyPatch) -> None:
    """E1472: the health poll publishes what it changes, and finds nothing to change after
    a sync: an alert on a camera that went offline never fired."""
    from app.modules.cameras import service as camera_service

    published: list[Any] = []
    bus = SimpleNamespace(publish=AsyncMock(side_effect=published.append))
    monkeypatch.setattr(camera_service, "get_event_bus", lambda: bus)
    cameras = [_known(1, "online"), _known(2, "offline"), _known(3, "online"), _known(4, "online")]
    db = _Db(_nvr("online"), cameras)

    await _sync(monkeypatch, db, {1: False, 2: True, 3: True})

    assert [(e.event_type, e.payload["camera_id"]) for e in published] == [
        ("camera.status.offline", str(cameras[0].id)),
        ("camera.status.online", str(cameras[1].id)),
        ("camera.status.offline", str(cameras[3].id)),
    ]


# ── E175: a name set here ────────────────────────────────────────────────────


async def _names(monkeypatch: pytest.MonkeyPatch, camera: Any) -> str:
    """One sync; the recorder calls channel 1 "cam-1"."""
    db = _Db(_nvr("online"), [camera])
    await _sync(monkeypatch, db, {1: True})
    return camera.name


async def test_a_camera_the_operator_renamed_keeps_its_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on the old sync: the recorder's name came back every time."""
    camera = _known(1)
    assert await _names(monkeypatch, camera) == "cam-1"

    camera.name = "Front door"
    assert await _names(monkeypatch, camera) == "Front door"
    assert await _names(monkeypatch, camera) == "Front door"


async def test_a_camera_renamed_on_the_recorder_gets_that_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    camera = _known(1)
    camera.name, camera.settings = "Channel 1", {"source_name": "Channel 1", "codec": "h265"}

    assert await _names(monkeypatch, camera) == "cam-1"
    assert camera.settings == {"source_name": "cam-1", "codec": "h265"}


async def test_a_name_from_before_the_record_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    """No record yet, and the name differs: it may be the operator's."""
    camera = _known(1)
    camera.name = "Front door"

    assert await _names(monkeypatch, camera) == "Front door"
    assert camera.settings == {"source_name": "cam-1"}


async def test_a_new_camera_records_the_recorders_name(monkeypatch: pytest.MonkeyPatch) -> None:
    db = _Db(_nvr("online"), [])

    await _sync(monkeypatch, db, {1: True})

    (added,) = db.added
    assert added.settings == {"source_name": "cam-1"}


def test_the_record_is_not_shown_as_a_setting() -> None:
    from datetime import UTC, datetime

    camera = Camera(
        id=uuid4(),
        organization_id=uuid4(),
        site_id=uuid4(),
        name="Front door",
        ip_address="192.0.2.9",
        port=554,
        status="online",
        is_recording=False,
        camera_type="ip_camera",
        settings={"source_name": "cam-1", "codec": "h265"},
        has_ptz=False,
        has_audio=False,
        has_two_way_audio=False,
        has_ir=False,
        motion_detection_enabled=False,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )

    assert CameraResponse.model_validate(camera).settings == {"codec": "h265"}


# ── E1257: a recorder saved without a vendor ────────────────────────


@pytest.mark.parametrize(
    ("stored", "after"),
    [(None, "Hikvision"), (" ", "Hikvision"), ("Annke", "Annke"), ("HIKVISION", "HIKVISION")],
)
async def test_a_sync_stores_the_vendor_a_recorder_was_saved_without(
    monkeypatch: pytest.MonkeyPatch, stored: str | None, after: str
) -> None:
    """Fails on the old sync: the recorder answered over Hikvision's API at every sync, and
    its own pages went on asking it over ONVIF. What somebody typed stays."""
    from app.modules.cameras.service import recorder_adapter_vendor

    db = await _sync_with(monkeypatch, {LIST_PATH: CHANNELS}, [_known(1)], vendor=stored)

    assert db.nvr.vendor == after
    if stored != "Annke":
        assert recorder_adapter_vendor(db.nvr) == "hikvision"


@pytest.mark.parametrize(("says", "stored"), [("Acme", "Acme"), ("", None), ("Onvif", None)])
async def test_an_onvif_recorder_is_stored_under_the_maker_it_names(
    monkeypatch: pytest.MonkeyPatch, says: str, stored: str | None
) -> None:
    """One that names nobody stays without a vendor: the next sync asks again."""
    adapter = _onvif()
    adapter._device_info["manufacturer"] = says

    db = await _sync_with(monkeypatch, {}, [], vendor=None, adapter=adapter)

    assert db.nvr.vendor == stored
