# SPDX-License-Identifier: AGPL-3.0-only
"""The camera health poll reads the cameras that have no NVR.

Found on the 27.01 lab (2026-12-08 and 09): the two Hikvision cameras added on their own
stayed "unknown" with no last seen, model, firmware or MAC, and their live view said
"Camera offline, unable to connect to stream" while the stream itself worked: the page
opens it only for an online camera, and only cameras behind an NVR were ever polled.
Real PostgreSQL and Valkey; the camera is a double.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest_asyncio
from sqlalchemy import delete, select, update

from app.adapters.exceptions import AdapterAuthenticationError, AdapterConnectionError
from app.core.crypto import encrypt_credential
from app.db.session import CelerySessionLocal
from app.models.core import Organization, Site

INFO = {
    "model": "DS-2CD2143G2-I",
    "firmware": "V5.7.3 build 220112",
    "serial": "DS-2CD2143G2-I20220101AAWRJ00000000",
    "macAddress": "44:19:b6:00:00:01",
}


@pytest_asyncio.fixture
async def site():
    org_id, site_id = uuid4(), uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="standalone cams", slug=f"scs-{org_id.hex}"))
        await db.flush()
        db.add(Site(id=site_id, organization_id=org_id, name="s", slug=f"scs-{site_id.hex}"))
        await db.commit()
    try:
        yield SimpleNamespace(org=org_id, site=site_id)
    finally:
        from app.modules.cameras.models import NVR, Camera

        async with CelerySessionLocal() as db:
            await db.execute(delete(Camera).where(Camera.organization_id == org_id))
            await db.execute(delete(NVR).where(NVR.organization_id == org_id))
            await db.execute(delete(Site).where(Site.id == site_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


def _unreachable() -> Exception:
    """What the real adapter raises when the camera does not answer."""
    try:
        raise httpx.ConnectError("no route to host")
    except httpx.ConnectError:
        try:
            raise AdapterConnectionError("Failed to connect to device", adapter_id="hikvision")
        except AdapterConnectionError as exc:
            return exc


ZOOM_ONLY = {"pan_tilt": False, "zoom": True, "presets": False}  # lab camera .22


def _camera_double(
    connect_error: Exception | None = None,
    ptz: dict[str, bool] | Exception | None = None,
    info: dict[str, str] | None = None,
):
    class Camera:
        built: list[dict[str, Any]] = []
        ptz_reads: list[str | None] = []

        def __init__(self, **kw: Any) -> None:
            self.built.append(kw)
            self.device_info: dict[str, str] = {}

        async def connect(self) -> bool:
            if connect_error is not None:
                raise connect_error
            self.device_info = dict(info or INFO)
            return True

        async def get_ptz_controls(self, model: str | None = None) -> dict[str, bool] | None:
            self.ptz_reads.append(model)
            if isinstance(ptz, Exception):
                raise ptz
            return ptz

        async def disconnect(self) -> None:
            return None

    return Camera


async def _camera(site: Any, monkeypatch: Any, double: type, **kw: Any) -> Any:
    from app.modules.cameras import service
    from app.modules.cameras.models import Camera

    cam_id = uuid4()
    fields: dict[str, Any] = {
        "vendor": "hikvision",
        "device_type": None,
        "username": "freesdn",
        "password_encrypted": encrypt_credential("synthetic"),
        "status": "unknown",
        **kw,
    }
    async with CelerySessionLocal() as db:
        db.add(
            Camera(
                id=cam_id,
                organization_id=site.org,
                site_id=site.site,
                name="lab-cam",
                ip_address="10.99.0.21",
                port=554,
                web_port=80,
                **fields,
            )
        )
        await db.commit()

    published: list[Any] = []

    class Bus:
        async def publish(self, event: Any) -> None:
            published.append(event)

    monkeypatch.setattr("app.adapters.hikvision.adapter.HikvisionAdapter", double)
    monkeypatch.setattr(service, "get_event_bus", lambda: Bus())
    return SimpleNamespace(id=cam_id, published=published)


async def _row(cam: Any) -> Any:
    from app.modules.cameras.models import Camera

    async with CelerySessionLocal() as db:
        return await db.get(Camera, cam.id)


async def test_a_camera_that_answers_goes_online_with_its_facts(site, monkeypatch):
    from app.tasks import cameras

    double = _camera_double()
    cam = await _camera(site, monkeypatch, double)
    out = await cameras._poll_standalone_camera_health(cam.id)
    assert out["online"] is True and out["status_changes"] == 1
    row = await _row(cam)
    assert row.status == "online" and row.last_seen is not None
    assert (row.model, row.firmware_version) == (INFO["model"], INFO["firmware"])
    assert (row.serial_number, row.mac_address) == (INFO["serial"], INFO["macAddress"])
    assert row.device_type == "hikvision", "it answered ISAPI: the page's tabs key on this"
    assert double.built[0]["port"] == 80, "the camera's web port, not its RTSP port"
    assert cam.published == [], "unknown to online publishes nothing (camera_status_event)"


async def test_the_poll_stores_which_ptz_controls_the_camera_offers(site, monkeypatch):
    """A motorized lens without pan or tilt (lab .22) reads zoom only, and can be zoomed:
    has_ptz stayed false, so the page had no controls and every request was refused
    (E1811)."""
    from app.modules.cameras.schemas import CameraResponse
    from app.tasks import cameras

    double = _camera_double(ptz=ZOOM_ONLY)
    cam = await _camera(site, monkeypatch, double)
    await cameras._poll_standalone_camera_health(cam.id)
    row = await _row(cam)
    assert row.settings["ptz_controls"] == ZOOM_ONLY
    assert row.settings["ptz_controls_firmware"] == INFO["firmware"]
    assert double.ptz_reads == [INFO["model"]], "the model decides pan and tilt"
    assert row.has_ptz is True
    reply = CameraResponse.model_validate(row)
    assert reply.ptz_controls is not None and reply.ptz_controls.model_dump() == ZOOM_ONLY


NO_PTZ = {"pan_tilt": False, "zoom": False, "presets": False}


async def test_an_answer_stored_before_it_was_used_gives_the_controls(site, monkeypatch):
    """Every camera of a published version has its answer and no has_ptz: it is not read
    again before a new firmware."""
    from app.tasks import cameras

    double = _camera_double(ptz=ZOOM_ONLY)
    kept = {"ptz_controls": ZOOM_ONLY, "ptz_controls_firmware": INFO["firmware"], "note": 1}
    cam = await _camera(site, monkeypatch, double, settings=kept)
    await cameras._poll_standalone_camera_health(cam.id)
    row = await _row(cam)
    assert double.ptz_reads == []
    assert row.has_ptz is True and row.settings["note"] == 1


async def test_ptz_switched_off_by_hand_stays_off(site, monkeypatch):
    from app.modules.cameras.models import Camera
    from app.tasks import cameras

    cam = await _camera(site, monkeypatch, _camera_double(ptz=ZOOM_ONLY))
    await cameras._poll_standalone_camera_health(cam.id)
    async with CelerySessionLocal() as db:
        await db.execute(update(Camera).where(Camera.id == cam.id).values(has_ptz=False))
        await db.commit()
    await cameras._poll_standalone_camera_health(cam.id)
    assert (await _row(cam)).has_ptz is False

    # A new firmware with the same answer says nothing new, nor does a preset list that was
    # not read this time (E1821); another answer does.
    double = _camera_double(
        ptz={**ZOOM_ONLY, "presets": not ZOOM_ONLY["presets"]},
        info={**INFO, "firmware": "V5.8.40 build 260821"},
    )
    monkeypatch.setattr("app.adapters.hikvision.adapter.HikvisionAdapter", double)
    await cameras._poll_standalone_camera_health(cam.id)
    assert double.ptz_reads and (await _row(cam)).has_ptz is False
    double = _camera_double(ptz={**ZOOM_ONLY, "pan_tilt": True}, info={**INFO, "firmware": "V6"})
    monkeypatch.setattr("app.adapters.hikvision.adapter.HikvisionAdapter", double)
    await cameras._poll_standalone_camera_health(cam.id)
    assert (await _row(cam)).has_ptz is True


async def test_what_somebody_set_is_not_undone_by_a_later_answer(site, monkeypatch):
    """E1821: a camera set up as a PTZ camera while it was off, and switched off on its page
    before it ever answered, was switched on again by its first answer."""
    from app.modules.cameras.service import CameraService
    from app.tasks import cameras

    double = _camera_double(ptz=ZOOM_ONLY)
    cam = await _camera(site, monkeypatch, double, has_ptz=True, settings={"note": 1})
    async with CelerySessionLocal() as db:
        await CameraService(db).update_camera(cam.id, {"has_ptz": False})
    await cameras._poll_standalone_camera_health(cam.id)
    row = await _row(cam)
    assert row.has_ptz is False
    assert row.settings["ptz_controls"] == ZOOM_ONLY and row.settings["note"] == 1

    double = _camera_double(ptz={**ZOOM_ONLY, "pan_tilt": True}, info={**INFO, "firmware": "V6"})
    monkeypatch.setattr("app.adapters.hikvision.adapter.HikvisionAdapter", double)
    await cameras._poll_standalone_camera_health(cam.id)
    assert double.ptz_reads and (await _row(cam)).has_ptz is False


async def test_the_ptz_switch_keeps_what_was_stored_beside_it(site, monkeypatch):
    """The settings are written back whole (E396): what the poll or a preset stored after the
    request had read the camera was lost with the switch (E1821)."""
    from sqlalchemy import update

    from app.modules.cameras.models import Camera
    from app.modules.cameras.service import CameraService

    cam = await _camera(site, monkeypatch, _camera_double(), settings={"note": 1})
    async with CelerySessionLocal() as db:
        service = CameraService(db)
        read = service.get_camera

        async def and_then_another_request(*args: Any, **kw: Any) -> Any:
            row = await read(*args, **kw)
            async with CelerySessionLocal() as other:
                stored = {"note": 1, "ptz_presets": [{"id": 1, "name": "Gate"}]}
                await other.execute(
                    update(Camera).where(Camera.id == cam.id).values(settings=stored, has_ptz=True)
                )
                await other.commit()
            return row

        monkeypatch.setattr(service, "get_camera", and_then_another_request)
        # The first answer of the camera came in between too and switched PTZ on: the value
        # of the request is the one read before it, and was not written.
        await service.update_camera(cam.id, {"has_ptz": False})
    row = await _row(cam)
    assert row.has_ptz is False and row.settings["ptz_presets"] == [{"id": 1, "name": "Gate"}]


async def test_a_camera_without_ptz_keeps_what_it_was_set_up_as(site, monkeypatch):
    from app.tasks import cameras

    cam = await _camera(site, monkeypatch, _camera_double(ptz=NO_PTZ), has_ptz=True)
    await cameras._poll_standalone_camera_health(cam.id)
    assert (await _row(cam)).has_ptz is True
    fixed = await _camera(site, monkeypatch, _camera_double(ptz=NO_PTZ))
    await cameras._poll_standalone_camera_health(fixed.id)
    assert (await _row(fixed)).has_ptz is False


async def test_ptz_controls_are_read_once_and_again_after_a_firmware_change(site, monkeypatch):
    from app.tasks import cameras

    double = _camera_double(ptz=ZOOM_ONLY)
    cam = await _camera(site, monkeypatch, double)
    await cameras._poll_standalone_camera_health(cam.id)
    await cameras._poll_standalone_camera_health(cam.id)
    assert len(double.ptz_reads) == 1, "two requests a camera, not two every poll"

    upgraded = _camera_double(ptz=ZOOM_ONLY, info={**INFO, "firmware": "V5.8.40 build 260821"})
    monkeypatch.setattr("app.adapters.hikvision.adapter.HikvisionAdapter", upgraded)
    await cameras._poll_standalone_camera_health(cam.id)
    assert len(upgraded.ptz_reads) == 1
    assert (await _row(cam)).settings["ptz_controls_firmware"] == "V5.8.40 build 260821"


async def test_a_failed_ptz_read_keeps_the_camera_online_and_reads_again(site, monkeypatch):
    from app.tasks import cameras

    double = _camera_double(ptz=httpx.ReadTimeout("slow"))
    cam = await _camera(site, monkeypatch, double)
    out = await cameras._poll_standalone_camera_health(cam.id)
    row = await _row(cam)
    assert out["online"] is True and row.status == "online"
    assert "ptz_controls" not in (row.settings or {})
    await cameras._poll_standalone_camera_health(cam.id)
    assert len(double.ptz_reads) == 2, "nothing stored: the next poll asks again"


async def test_the_poll_waits_out_the_alert_ingest_instead_of_skipping(site, monkeypatch):
    """With the default intervals (300 s and 30 s) every health poll fires at the same
    tick as an alert ingest, which holds the camera's turn for its listen: skipping a
    busy turn meant skipping every time (lab, 2026-12-09)."""
    import asyncio

    from app.adapters.hikvision.adapter import HikvisionAdapter
    from app.core.device_slot import device_slots, host_slot_key
    from app.tasks import cameras

    assert cameras._HEALTH_TURN_WAIT_S >= 2 * HikvisionAdapter.EVENT_STATE_WINDOW_S
    double = _camera_double(ptz=ZOOM_ONLY)
    cam = await _camera(site, monkeypatch, double)
    key = host_slot_key("10.99.0.21", fallback=f"camera:{cam.id}")
    ingest = await device_slots.acquire(key, "camera alert ingest", ttl=30)
    assert ingest is not None

    async def listen_ends():
        await asyncio.sleep(0.5)
        await device_slots.arelease(ingest)

    ending = asyncio.create_task(listen_ends())
    try:
        out = await cameras._poll_standalone_camera_health(cam.id)
    finally:
        await ending
    assert "skipped" not in out and out["online"] is True
    assert (await _row(cam)).settings["ptz_controls"] == ZOOM_ONLY


async def test_a_camera_coming_back_publishes_online(site, monkeypatch):
    from app.tasks import cameras

    cam = await _camera(site, monkeypatch, _camera_double(), status="offline")
    await cameras._poll_standalone_camera_health(cam.id)
    assert (await _row(cam)).status == "online" and len(cam.published) == 1


async def test_a_camera_that_never_answered_goes_offline(site, monkeypatch):
    from app.tasks import cameras

    cam = await _camera(site, monkeypatch, _camera_double(_unreachable()))
    out = await cameras._poll_standalone_camera_health(cam.id)
    assert out["online"] is False
    assert (await _row(cam)).status == "offline"


async def test_one_lost_poll_does_not_flap_an_online_camera(site, monkeypatch):
    from app.tasks import cameras

    recent = datetime.now(UTC) - timedelta(seconds=60)
    cam = await _camera(
        site, monkeypatch, _camera_double(_unreachable()), status="online", last_seen=recent
    )
    await cameras._poll_standalone_camera_health(cam.id)
    assert (await _row(cam)).status == "online"


async def test_a_camera_silent_past_the_grace_goes_offline(site, monkeypatch):
    from app.tasks import cameras

    old = datetime.now(UTC) - timedelta(hours=1)
    cam = await _camera(
        site, monkeypatch, _camera_double(_unreachable()), status="online", last_seen=old
    )
    await cameras._poll_standalone_camera_health(cam.id)
    row = await _row(cam)
    assert row.status == "offline" and len(cam.published) == 1


async def test_a_refused_login_leaves_the_status_alone(site, monkeypatch):
    from app.tasks import cameras

    refused = AdapterAuthenticationError("Authentication failed", adapter_id="hikvision")
    cam = await _camera(site, monkeypatch, _camera_double(refused))
    await cameras._poll_standalone_camera_health(cam.id)
    row = await _row(cam)
    assert row.status == "unknown" and cam.published == []


async def test_maintenance_stays_while_the_camera_answers(site, monkeypatch):
    from app.tasks import cameras

    cam = await _camera(site, monkeypatch, _camera_double(), status="maintenance")
    await cameras._poll_standalone_camera_health(cam.id)
    row = await _row(cam)
    assert row.status == "maintenance" and row.last_seen is not None


async def test_the_poll_reads_standalone_isapi_cameras_only(site, monkeypatch):
    from app.modules.cameras.models import NVR, Camera
    from app.tasks import cameras

    nvr_id = uuid4()
    rows = {
        "typed": {"device_type": "hikvision", "vendor": None},
        "vendor only": {"vendor": "Hikvision"},
        "onvif": {"device_type": "onvif", "vendor": "Dahua"},
        "no login": {"vendor": "hikvision", "username": None, "password_encrypted": None},
        "behind an nvr": {"vendor": "hikvision", "nvr_id": nvr_id},
    }
    ids = {}
    async with CelerySessionLocal() as db:
        db.add(
            NVR(
                id=nvr_id,
                organization_id=site.org,
                site_id=site.site,
                name="nvr",
                ip_address="10.99.0.5",
                device_type="onvif",
            )
        )
        await db.flush()
        for name, kw in rows.items():
            fields: dict[str, Any] = {
                "username": "freesdn",
                "password_encrypted": encrypt_credential("synthetic"),
                **kw,
            }
            camera = Camera(
                organization_id=site.org,
                site_id=site.site,
                name=name,
                ip_address="10.99.0.30",
                **fields,
            )
            db.add(camera)
            await db.flush()
            ids[camera.id] = name
        await db.commit()

    polled: list[Any] = []

    async def _one(camera_id: Any) -> dict[str, Any]:
        polled.append(camera_id)
        return {"camera_id": str(camera_id), "errors": 0}

    async def _no_nvr(nvr_id: Any) -> dict[str, Any]:
        return {"nvr_id": str(nvr_id), "saved": 0, "errors": 0}

    monkeypatch.setattr(cameras, "_poll_standalone_camera_health", _one)
    monkeypatch.setattr(cameras, "_poll_single_nvr_health", _no_nvr)
    await cameras._poll_all_camera_health()
    assert sorted(ids[c] for c in polled if c in ids) == ["typed", "vendor only"]


async def test_a_hikvision_camera_saved_without_a_type_gets_one(site):
    """The camera page shows its Hikvision tabs by ``device_type``; a camera made through
    the API with only the vendor carried none (both lab cameras, 2026-12-08)."""
    from app.modules.cameras.service import CameraService

    async with CelerySessionLocal() as db:
        svc = CameraService(db)
        hik = await svc.create_camera(
            {
                "organization_id": site.org,
                "site_id": site.site,
                "name": "hik",
                "ip_address": "10.99.0.40",
                "vendor": "Hikvision",
            }
        )
        onvif = await svc.create_camera(
            {
                "organization_id": site.org,
                "site_id": site.site,
                "name": "other",
                "ip_address": "10.99.0.41",
                "vendor": "Dahua",
            }
        )
        assert hik.device_type == "hikvision" and onvif.device_type is None
        edited = await svc.update_camera(onvif.id, {"vendor": "hikvision"})
        assert edited.device_type == "hikvision"
        kept = await svc.update_camera(hik.id, {"device_type": "onvif"})
        assert kept.device_type == "onvif", "a type given is kept"


# ── a standalone camera's SLA measures its polls (baseline review B15) ──


async def _snapshots(cam: Any) -> list[Any]:
    from app.modules.cameras.models import CameraHealthSnapshot

    async with CelerySessionLocal() as db:
        rows = await db.execute(
            select(CameraHealthSnapshot)
            .where(CameraHealthSnapshot.camera_id == cam.id)
            .order_by(CameraHealthSnapshot.captured_at)
        )
        return list(rows.scalars().all())


async def _age_snapshots(cam: Any, minutes: int) -> None:
    """The camera's polls so far, taken ``minutes`` earlier."""
    from app.modules.cameras.models import CameraHealthSnapshot

    async with CelerySessionLocal() as db:
        await db.execute(
            update(CameraHealthSnapshot)
            .where(CameraHealthSnapshot.camera_id == cam.id)
            .values(captured_at=CameraHealthSnapshot.captured_at - timedelta(minutes=minutes))
        )
        await db.commit()


async def test_a_standalone_cameras_sla_measures_its_polls(site, monkeypatch):
    """Only the recorder path wrote health snapshots, so the SLA of a camera with no NVR
    measured nothing, no compliance and no breach, however long it ran. Over an hour's
    window: three answers, one poll it did not answer, one refused login (unknown); an
    outage before the window is not counted."""
    from app.models.sla import SLAPolicy
    from app.services.sla import SLAMonitoringService
    from app.tasks import cameras

    answers = _camera_double()
    refused = AdapterAuthenticationError("Authentication failed", adapter_id="hikvision")
    cam = await _camera(site, monkeypatch, answers)

    async def _poll(double: type) -> None:
        monkeypatch.setattr("app.adapters.hikvision.adapter.HikvisionAdapter", double)
        await cameras._poll_standalone_camera_health(cam.id)

    await _poll(_camera_double(_unreachable()))
    await _age_snapshots(cam, 61)
    for double in (
        answers,
        answers,
        _camera_double(_unreachable()),
        answers,
        _camera_double(refused),
    ):
        await _poll(double)
        await _age_snapshots(cam, 11)

    seen = [s.is_online for s in await _snapshots(cam)]
    assert seen == [False, True, True, False, True, None]
    policy = SLAPolicy(
        organization_id=site.org,
        name="standalone camera",
        scope="camera",
        scope_id=cam.id,
        thresholds={"uptime_percent_min": 99.0},
        evaluation_window_minutes=60,
    )
    async with CelerySessionLocal() as db:
        health = await SLAMonitoringService(db)._gather_health_data(policy)
    assert health["total_snapshots"] == 5, health
    assert (health["online_snapshots"], health["observed_snapshots"]) == (3, 4)
    assert health["uptime_percent"] == 75.0


async def test_a_refused_camera_host_records_an_unknown_poll(site, monkeypatch):
    from app.tasks import cameras

    cam = await _camera(site, monkeypatch, _camera_double())

    async def _refused(_camera: Any) -> tuple[None, bool]:
        return None, True

    monkeypatch.setattr(cameras, "_pinned_nvr_host", _refused)
    out = await cameras._poll_standalone_camera_health(cam.id)
    assert out["error"] == "Camera host refused"
    assert [s.is_online for s in await _snapshots(cam)] == [None]
    assert (await _row(cam)).status == "unknown", "the status is left as it was"
