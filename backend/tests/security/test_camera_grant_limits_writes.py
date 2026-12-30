# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A camera grant limits every way to change or move the camera (E452, E453), and what a
user finds of its recordings (E593), its events and its evidence. Nobody lifts their own, not
through a second account or by deleting the camera either (E594).

A grant says per camera what a user may do: live, playback, ptz, export, configure. The PTZ
pad asked it; starting and stopping a patrol did not (E452), and no write route asked for
"configure" (E453): a site admin limited to "viewer" on a camera could change its picture,
its masks and its schedules, or delete it.

``test_a_write_route_asks_the_grant`` walks the module's own router, so a new write route is
tried here too, or has to be named in ``NOT_ONE_CAMERA`` with a reason.

Real PostgreSQL; no device is contacted.
"""

from __future__ import annotations

import inspect
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from fastapi.params import Depends
from fastapi.routing import APIRoute
from sqlalchemy import select

import app.core.runtime_flags as runtime_flags
import app.modules.cameras.host_guard as host_guard
from app.adapters.exceptions import AdapterReadOnlyError
from app.core.crypto import encrypt_credential
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.core.site_access import request_need_var
from app.models.core import Organization, Site, User
from app.models.security_audit import AuditLogRecord
from app.modules.cameras import api
from app.modules.cameras.models import (
    NVR,
    Camera,
    CameraAccessGrant,
    CameraEvent,
    CameraGroup,
    CameraGroupMember,
    EvidenceArchive,
    Recording,
)
from app.modules.cameras.module import CamerasModule
from app.modules.cameras.schemas import (
    BulkAcknowledgeRequest,
    CameraAccessGrantCreate,
    CameraAccessGrantUpdate,
    CameraUpdateRequest,
    CrossSiteRecordingSearchRequest,
    GroupUpdateRequest,
    NVRImportRequest,
    NVRImportResponse,
    NVRSyncResponse,
)
from app.modules.cameras.service import (
    CameraAccessService,
    CameraEventService,
    CameraService,
    NVRDiscoveryService,
    NVRService,
    RecordingService,
)
from app.services.automation import Action, ActionType, AutomationEngine

FLAGS = ("live", "playback", "ptz", "export", "configure")

#: What a write route on one camera asks its grant for, where that is not "configure".
ASKS = {
    "control_ptz": ("ptz",),
    "start_ptz_tour": ("ptz",),
    "stop_ptz_tour": ("ptz",),
    # It moves the camera by itself, and the camera keeps the setting.
    "set_auto_tracking": ("configure", "ptz"),
    # Talking through the camera: a live action, as moving it is.
    "start_audio_session": ("ptz",),
    "stop_audio_session": ("ptz",),
    "search_nvr_recordings": ("playback",),
    "create_stream_token": ("live",),
    "start_hls_stream": ("live",),
    "start_playback_hls_stream": ("playback",),
    "export_video_clip": ("export",),
    # It looks at the picture and keeps the plate, not a setting.
    "recognize_plate": ("live",),
}

#: Routes with another method than GET that change nothing on one camera or recorder.
NOT_ONE_CAMERA = {
    "create_camera": "no grant can name a camera that does not exist yet",
    "create_nvr": "no grant can name a camera of a recorder that does not exist yet",
    "import_nvr": "as create_nvr; one that is here already is synced, tested below",
    "import_standalone_camera": "as create_camera",
    "test_nvr_connection": "an address typed in, no stored camera",
    "discover_nvr_channels": "an address typed in, no stored camera",
    "scan_for_cameras": "looks on the network, no stored camera",
    "search_recordings_cross_site": "a list; what it leaves out is tested below",
    "lock_recording": "asks for export on the camera of the recording; tested below",
    "acknowledge_event": "an event; one of a camera the caller may not view is tested below",
    "bulk_acknowledge_events": "events; as acknowledge_event",
    "push_subscribe": "the user's own browser",
    "push_unsubscribe": "the user's own browser",
    "create_evidence_hold": "asks for export on the camera in the body",
    "create_evidence_batch": "asks for export on each camera in the body",
    "delete_evidence": "asks for export on the camera of the hold",
    "create_group": "a list of cameras, not their settings",
    "update_group": "a list of cameras; one that carries the caller's grant is tested below",
    "delete_group": "a list of cameras; one that carries the caller's grant is tested below",
    "create_view": "a screen layout",
    "update_view": "a screen layout",
    "delete_view": "a screen layout",
    "create_template": "a stored schedule, on no camera",
    "update_template": "a stored schedule, on no camera",
    "delete_template": "a stored schedule, on no camera",
    "create_access_grant": "the grants themselves (cameras.access)",
    "update_access_grant": "the grants themselves (cameras.access)",
    "delete_access_grant": "the grants themselves (cameras.access)",
    "hls_heartbeat": "asks for live or playback on the camera of the session",
    "stop_hls_stream": "asks for live or playback on the camera of the session",
}


def _routes(router: Any) -> list[APIRoute]:
    found: list[APIRoute] = []
    for route in router.routes:
        if isinstance(route, APIRoute):
            found.append(route)
        else:  # an included router some FastAPI versions keep as one entry
            found += _routes(getattr(route, "original_router", None) or SimpleNamespace(routes=[]))
    return found


ROUTES = {route.endpoint.__name__: route for route in _routes(CamerasModule().get_router())}
WRITES = {
    name: route for name, route in ROUTES.items() if set(route.methods) - {"GET", "HEAD", "OPTIONS"}
}
ASKED = [
    (name, flag)
    for name in sorted(set(WRITES) - set(NOT_ONE_CAMERA))
    for flag in ASKS.get(name, ("configure",))
]


@pytest.fixture(autouse=True)
def no_device(monkeypatch: pytest.MonkeyPatch) -> None:
    """Writes are allowed, and reaching for a device fails the test."""
    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)

    def reached(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("the route went on to the device")

    monkeypatch.setattr(api, "_get_adapter_for_camera", reached)
    monkeypatch.setattr(api, "_hikvision_clock_adapter", reached)
    monkeypatch.setattr("app.adapters.get_adapter", reached)
    monkeypatch.setattr(NVRDiscoveryService, "_create_adapter", reached)


@pytest_asyncio.fixture
async def fleet(db_session) -> Any:
    db = db_session
    org = Organization(name="grants", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db.add(site)
    await db.flush()
    nvr = NVR(
        organization_id=org.id,
        site_id=site.id,
        name="recorder",
        ip_address="192.0.2.8",
        port=80,
        username="admin",
        vendor="hikvision",
        device_type="hikvision",
    )
    db.add(nvr)
    await db.flush()

    def camera(channel: int) -> Camera:
        made = Camera(
            organization_id=org.id,
            site_id=site.id,
            nvr_id=nvr.id,
            channel_id=channel,
            name=f"camera {channel}",
            ip_address="192.0.2.8",
            port=554,
            vendor="hikvision",
            device_type="hikvision",
            has_ptz=True,
            has_two_way_audio=True,
        )
        db.add(made)
        return made

    first, second = camera(1), camera(2)
    await db.commit()

    async def user(role: str = "site_admin") -> CurrentUser:
        row = User(
            id=uuid4(),
            email=f"{uuid4().hex[:8]}@example.com",
            username=uuid4().hex[:12],
            organization_id=org.id,
            role=role,
            hashed_password="x",
            is_active=True,
        )
        db.add(row)
        await db.commit()
        return CurrentUser(user=row, permissions=list(DEFAULT_ROLE_PERMISSIONS[role]))

    async def grant(to: CurrentUser, may: Any, **target: Any) -> None:
        target.setdefault("camera_id", None if "group_id" in target else first.id)
        db.add(
            CameraAccessGrant(
                user_id=to.id,
                organization_id=org.id,
                access_level="viewer",
                **{f"can_{flag}": flag in may for flag in FLAGS},
                **target,
            )
        )
        await db.commit()

    return SimpleNamespace(
        db=db, org=org, nvr=nvr, camera=first, other=second, user=user, grant=grant
    )


def _call(name: str, fleet: Any, user: CurrentUser) -> Any:
    """Call a route's own function as FastAPI would, the services on the test's session."""
    known = {
        "camera_id": fleet.camera.id,
        "nvr_id": fleet.nvr.id,
        "current_user": user,
        "tour_id": 1,
        "preset": 1,
        "name": "gate",
        "action": "stop",
        "speed": 50,
        "confirmed": True,
        "body": MagicMock(),
        "request": MagicMock(),
    }
    endpoint = WRITES[name].endpoint
    given = {}
    for param in inspect.signature(endpoint, eval_str=True).parameters.values():
        if param.name in known:
            given[param.name] = known[param.name]
            continue
        depends = next(
            (d for d in getattr(param.annotation, "__metadata__", ()) if isinstance(d, Depends)),
            None,
        )
        if depends is not None and depends.dependency.__name__ == "get_session":
            given[param.name] = fleet.db
        elif depends is not None:
            given[param.name] = depends.dependency(fleet.db)
        else:
            given[param.name] = getattr(param.default, "default", param.default)
    return endpoint(**given)


# ── The ratchet ──────────────────────────────────────────────────────────────


def test_the_lists_name_routes_that_exist() -> None:
    assert len(WRITES) > 50, "the router walk found too few routes to mean anything"
    assert not (set(NOT_ONE_CAMERA) | set(ASKS)) - set(WRITES)
    unplaced = [
        name
        for name, _flag in ASKED
        if "{camera_id}" not in WRITES[name].path and "{nvr_id}" not in WRITES[name].path
    ]
    assert not unplaced, (
        f"{unplaced} write without naming a camera or a recorder in the path: ask the grant of "
        "each camera they change, and say so in NOT_ONE_CAMERA"
    )


@pytest.mark.parametrize(("name", "flag"), ASKED)
async def test_a_write_route_asks_the_grant(fleet: Any, name: str, flag: str) -> None:
    """A site admin whose grant allows everything on the camera but ``flag`` is refused, and
    the device is not reached. A new route that fails here needs
    ``_enforce_camera_access(..., "configure")`` (or ``_enforce_nvr_configure``)."""
    limited = await fleet.user()
    await fleet.grant(limited, set(FLAGS) - {flag})

    with pytest.raises(HTTPException) as refused:
        await _call(name, fleet, limited)

    assert refused.value.status_code == 403, refused.value.detail
    assert f"'{flag}' access" in str(refused.value.detail)
    for row in (Camera, NVR):
        assert not (await fleet.db.scalars(select(row.id).where(row.deleted_at.is_not(None)))).all()


# ── Who is not limited ───────────────────────────────────────────────────────


async def _may_configure(fleet: Any, user: CurrentUser) -> bool:
    """Both checks agree in every case below: the recorder has the one granted camera."""
    allowed = []
    for check in (
        api._enforce_camera_access(fleet.db, user, fleet.camera.id, "configure"),
        api._enforce_nvr_configure(fleet.db, user, fleet.nvr.id),
    ):
        try:
            await check
            allowed.append(True)
        except HTTPException as refused:
            assert refused.status_code == 403
            allowed.append(False)
    assert len(set(allowed)) == 1, allowed
    return allowed[0]


@pytest.mark.parametrize(
    "role",
    [
        role
        for role, held in DEFAULT_ROLE_PERMISSIONS.items()
        if {"*", "cameras.*", "cameras.manage"} & set(held)
    ],
)
async def test_without_a_grant_the_role_decides_as_before(fleet: Any, role: str) -> None:
    """Every role that holds cameras.manage keeps it on every camera."""
    assert await _may_configure(fleet, await fleet.user(role))


async def test_a_grant_that_ended_or_is_for_another_camera_does_not_limit(fleet: Any) -> None:
    ended, elsewhere = await fleet.user(), await fleet.user()
    await fleet.grant(ended, (), expires_at=datetime.now(UTC) - timedelta(hours=1))
    await fleet.grant(elsewhere, (), camera_id=fleet.other.id)

    assert await _may_configure(fleet, ended)
    await api._enforce_camera_access(fleet.db, elsewhere, fleet.camera.id, "configure")
    # The recorder's settings reach that other camera too.
    with pytest.raises(HTTPException) as refused:
        await api._enforce_nvr_configure(fleet.db, elsewhere, fleet.nvr.id)
    assert refused.value.status_code == 403


@pytest.mark.parametrize("may", [("live",), ("live", "configure")], ids=["viewer", "configure"])
@pytest.mark.parametrize("through", ["camera", "group"])
async def test_a_grant_decides_where_there_is_one(
    fleet: Any, through: str, may: tuple[str, ...]
) -> None:
    user = await fleet.user()
    target: dict[str, Any] = {}
    if through == "group":
        group = CameraGroup(organization_id=fleet.org.id, name="gates")
        fleet.db.add(group)
        await fleet.db.flush()
        fleet.db.add(CameraGroupMember(group_id=group.id, camera_id=fleet.camera.id))
        target = {"group_id": group.id}
    await fleet.grant(user, may, **target)

    assert await _may_configure(fleet, user) is ("configure" in may)


# ── E593: recordings ─────────────────────────────────────────────────────────

LISTS = pytest.mark.parametrize("which", ["search", "cross-site"])


async def _record(fleet: Any) -> Recording:
    """Two recordings of the granted camera, one of the other; the granted one's first."""
    now = datetime.now(UTC)
    rows = [
        Recording(
            organization_id=fleet.org.id,
            camera_id=camera.id,
            start_time=now - timedelta(hours=age),
            end_time=now - timedelta(hours=age - 1),
        )
        for age, camera in ((1, fleet.camera), (2, fleet.camera), (3, fleet.other))
    ]
    fleet.db.add_all(rows)
    await fleet.db.commit()
    return rows[0]


async def _listed(which: str, fleet: Any, user: CurrentUser, limit: int = 50) -> tuple[list, int]:
    """The cameras of the recordings a list shows, and the total it gives."""
    if which == "search":
        found = await api.search_recordings(
            user, RecordingService(fleet.db), None, None, None, None, limit, None
        )
        return [row.camera_id for row in found["items"]], found["total"]
    page = await api.search_recordings_cross_site(
        CrossSiteRecordingSearchRequest(), user, fleet.db, page=1, per_page=limit
    )
    return [row.camera_id for row in page.results], page.total


async def _group(fleet: Any, *cameras: Camera, **more: Any) -> dict[str, Any]:
    group = CameraGroup(organization_id=fleet.org.id, name=uuid4().hex, **more)
    fleet.db.add(group)
    await fleet.db.flush()
    fleet.db.add_all(CameraGroupMember(group_id=group.id, camera_id=c.id) for c in cameras)
    return {"group_id": group.id}


@LISTS
async def test_a_list_leaves_out_recordings_a_grant_does_not_allow(fleet: Any, which: str) -> None:
    """Fails on the old lists. One row a page: the total and the page count what is shown."""
    await _record(fleet)
    user = await fleet.user("operator")
    await fleet.grant(user, ("live",))

    assert await _listed(which, fleet, user, limit=1) == ([fleet.other.id], 1)


@LISTS
@pytest.mark.parametrize("role", ["org_admin", "site_admin", "operator", "viewer"])
async def test_a_list_shows_who_has_no_grant_what_it_did(fleet: Any, which: str, role: str) -> None:
    await _record(fleet)

    assert (await _listed(which, fleet, await fleet.user(role)))[1] == 3


async def test_a_list_and_the_playback_routes_agree(fleet: Any) -> None:
    """The list asks for all cameras at once what the other routes ask for one: every mix of
    grants on the camera and its groups gives the same answer."""
    await _record(fleet)
    ended = {"expires_at": datetime.now(UTC) - timedelta(hours=1)}
    coming = {"expires_at": datetime.now(UTC) + timedelta(hours=1)}
    yes, no = ("live", "playback"), ("live",)
    mixes: list[list[tuple[Any, dict[str, Any]]]] = [
        [(no, coming)],
        [(no, ended)],
        [(no, await _group(fleet, fleet.camera))],
        [(no, await _group(fleet, fleet.camera)), (yes, await _group(fleet, fleet.camera))],
        [(no, await _group(fleet, fleet.camera) | ended)],
        [(no, await _group(fleet, fleet.camera, deleted_at=datetime.now(UTC)))],
        # The camera's own grant goes before its group's, either way.
        [(no, {}), (yes, await _group(fleet, fleet.camera))],
        [(yes, {}), (no, await _group(fleet, fleet.camera))],
        [(no, dict(ended)), (no, await _group(fleet, fleet.camera, fleet.other))],
    ]
    answers = []
    for mix in mixes:
        user = await fleet.user("operator")
        for may, target in mix:
            await fleet.grant(user, may, **target)
        shown = set((await _listed("search", fleet, user))[0])
        for camera in (fleet.camera, fleet.other):
            access = await CameraAccessService(fleet.db).check_access(
                user.id, camera.id, fleet.org.id, user_role="operator"
            )
            assert (camera.id in shown) is access["can_playback"], (mix, camera.name)
        answers.append(fleet.camera.id in shown)

    assert answers == [False, True, False, True, True, True, False, True, False]


@pytest.mark.parametrize("route", ["recording", "recorder"])
async def test_a_playback_address_asks_the_grant(fleet: Any, route: str) -> None:
    """Fails on the old routes: both gave the address."""
    recording = await _record(fleet)

    async def ask(user: CurrentUser) -> Any:
        if route == "recording":
            return await api.get_playback_url(recording.id, user, RecordingService(fleet.db), "hls")
        return await api.get_playback_stream(
            fleet.nvr.id,
            fleet.camera.id,
            user,
            NVRDiscoveryService(fleet.db),
            NVRService(fleet.db),
            "2026-12-07T00:00:00Z",
            "2026-12-07T01:00:00Z",
        )

    limited = await fleet.user()
    await fleet.grant(limited, set(FLAGS) - {"playback"})

    with pytest.raises(HTTPException) as refused:
        await ask(limited)
    assert (refused.value.status_code, "'playback' access" in refused.value.detail) == (403, True)

    # Without a grant the route's permission decides, also for a viewer, who has it: the
    # first version of this check refused them.
    for free in (await fleet.user(), await fleet.user("viewer")):
        if route == "recording":
            assert str(recording.id) in (await ask(free))["url"]
        else:  # on to the recorder, which has no login stored here
            with pytest.raises(HTTPException) as further:
                await ask(free)
            assert further.value.status_code == 400


async def test_a_platform_administrator_reaches_a_deleted_cameras_recordings(fleet: Any) -> None:
    """As before E593, whose check answered 404."""
    recording = await _record(fleet)
    fleet.camera.deleted_at = datetime.now(UTC)
    await fleet.db.commit()
    root, service = await fleet.user("super_admin"), RecordingService(fleet.db)

    url = (await api.get_playback_url(recording.id, root, service, "hls"))["url"]
    await api.lock_recording(recording.id, root, service, True)

    await fleet.db.refresh(recording)
    assert (str(recording.id) in url, recording.is_locked) == (True, True)


async def _permitted(route: str, user: CurrentUser) -> None:
    """The permission a route asks for before its own function runs."""
    (asks,) = [d for d in ROUTES[route].dependant.dependencies if d.name == "current_user"]
    await asks.call(current_user=user)


@pytest.mark.parametrize("route", ["search_recordings", "search_recordings_cross_site"])
@pytest.mark.parametrize(
    ("role", "allowed"),
    [("guest", False), ("viewer", True), ("operator", True), ("site_admin", True)],
)
async def test_every_list_of_recordings_asks_for_playback(
    fleet: Any, role: str, allowed: bool, route: str
) -> None:
    """Fails on the old search across sites: a guest may see the cameras, not what they
    recorded, and it listed the recordings of all of them."""
    user = await fleet.user(role)

    if allowed:
        await _permitted(route, user)
        return
    with pytest.raises(HTTPException) as refused:
        await _permitted(route, user)
    assert (refused.value.status_code, "cameras.playback" in refused.value.detail) == (403, True)


async def _lock(fleet: Any, user: CurrentUser, recording: Recording, locked: bool) -> None:
    await _permitted("lock_recording", user)
    await api.lock_recording(recording.id, user, RecordingService(fleet.db), locked)


@pytest.mark.parametrize("locked", [True, False], ids=["lock", "unlock"])
@pytest.mark.parametrize(
    ("role", "may", "allowed"),
    [
        ("viewer", None, False),
        ("viewer", ("live", "playback", "export"), False),
        ("operator", None, False),
        ("operator", ("live", "playback", "export"), False),
        ("site_admin", None, True),
        ("site_admin", ("live", "playback"), False),
        ("site_admin", ("live", "export"), True),
        ("org_admin", ("live",), True),
    ],
)
async def test_who_may_only_watch_a_recording_neither_locks_nor_unlocks_it(
    fleet: Any, role: str, may: tuple[str, ...] | None, allowed: bool, locked: bool
) -> None:
    """The rights an evidence hold asks for: cameras.manage, and "export" of a grant. Fails on
    the old route for viewers and operators: cameras.playback was enough to unlock one."""
    recording = await _record(fleet)
    recording.is_locked = not locked
    await fleet.db.commit()
    user = await fleet.user(role)
    if may is not None:
        await fleet.grant(user, may)

    if allowed:
        await _lock(fleet, user, recording, locked)
    else:
        with pytest.raises(HTTPException) as refused:
            await _lock(fleet, user, recording, locked)
        assert refused.value.status_code == 403
    await fleet.db.refresh(recording)
    assert recording.is_locked is (locked if allowed else not locked)


@pytest.mark.parametrize("locked", [True, False], ids=["lock", "unlock"])
async def test_a_read_only_site_locks_and_unlocks_nothing(fleet: Any, locked: bool) -> None:
    recording = await _record(fleet)
    user = await fleet.user()
    site_id = fleet.camera.site_id
    user._accessible_site_ids, user._site_access_levels = {site_id}, {site_id: "read"}

    with pytest.raises(HTTPException) as refused:
        await _lock(fleet, user, recording, locked)
    assert (refused.value.status_code, "read-only" in refused.value.detail) == (403, True)


async def test_an_unknown_recording_is_not_found(fleet: Any) -> None:
    """The lock crashed on one."""
    service = RecordingService(fleet.db)
    for ask in (
        api.get_playback_url(uuid4(), await fleet.user(), service, "hls"),
        api.lock_recording(uuid4(), await fleet.user(), service, True),
    ):
        with pytest.raises(HTTPException) as missing:
            await ask
        assert (missing.value.status_code, missing.value.detail) == (404, "Recording not found")


# ── Events, plates and evidence ──────────────────────────────────────────────


async def _events(fleet: Any) -> list[CameraEvent]:
    """A plate read by each camera, the granted one's first."""
    rows = [
        CameraEvent(
            organization_id=fleet.org.id,
            camera_id=camera.id,
            event_type="license_plate",
            timestamp=datetime.now(UTC),
            metadata_json={"plate": f"AB-{camera.channel_id}"},
        )
        for camera in (fleet.camera, fleet.other)
    ]
    fleet.db.add_all(rows)
    await fleet.db.commit()
    return rows


async def _events_seen(fleet: Any, user: CurrentUser) -> tuple[Any, ...]:
    """What the list, its total, the unread count and the plate search show."""
    service = CameraEventService(fleet.db)
    page = await api.list_camera_events(user, service, limit=50, offset=0)
    plates = await api.search_plate_reads(user, fleet.db, None, None, None, None, 50)
    return (
        {event.camera_id for event in page["items"]},
        page["total"],
        (await api.unacknowledged_event_count(user, service))["count"],
        {read.camera_id for read in plates.results},
    )


async def test_the_events_of_a_camera_a_grant_does_not_show_are_left_out(fleet: Any) -> None:
    """Fails on the old lists: they asked the site only."""
    hidden, shown = await _events(fleet)
    user, service = await fleet.user(), CameraEventService(fleet.db)
    await fleet.grant(user, set(FLAGS) - {"live"})

    assert await _events_seen(fleet, user) == ({fleet.other.id}, 1, 1, {fleet.other.id})
    for ask in (
        api.get_camera_event(hidden.id, user, service),
        api.acknowledge_event(hidden.id, user, service),
    ):
        with pytest.raises(HTTPException) as missing:
            await ask
        assert missing.value.status_code == 404
    both = BulkAcknowledgeRequest(event_ids=[hidden.id, shown.id])
    answer = await api.bulk_acknowledge_events(both, user, service)
    assert (answer["acknowledged_count"], answer["left_out"]) == (1, 1), "and says so (E1546)"
    await fleet.db.refresh(hidden)
    assert hidden.is_acknowledged is False
    # One that was acknowledged before is not left out.
    again = await api.bulk_acknowledge_events(both, user, service)
    assert (again["acknowledged_count"], again["left_out"]) == (0, 1)


async def test_an_event_that_does_not_exist_is_left_out_for_everybody(fleet: Any) -> None:
    """E1591: for a platform administrator, who is limited to nothing, it counted as neither. A
    limited account is told the same of one that is missing and of one it may not see."""
    hidden, shown = await _events(fleet)
    service = CameraEventService(fleet.db)
    user = await fleet.user()
    limits = {"organization_id": user.organization_id, "without_camera_ids": {hidden.camera_id}}
    counts = [
        await service.bulk_acknowledge([event, uuid4()], user.id, **limits)
        for event in (hidden.id, uuid4(), shown.id)
    ]
    assert counts == [(0, 2), (0, 2), (1, 1)]

    assert await service.bulk_acknowledge([hidden.id, shown.id, uuid4()], user.id) == (1, 1)
    assert await service.bulk_acknowledge([uuid4()], user.id) == (0, 1)


@pytest.mark.parametrize("role", ["org_admin", "site_admin", "operator", "viewer"])
async def test_who_has_no_grant_sees_the_events_they_did(fleet: Any, role: str) -> None:
    await _events(fleet)
    both = {fleet.camera.id, fleet.other.id}

    assert await _events_seen(fleet, await fleet.user(role)) == (both, 2, 2, both)


@pytest.mark.parametrize(
    ("may", "sees"),
    [
        (None, True),
        (("live", "ptz", "configure"), False),
        (("live", "playback"), True),
        # Who may make and download a hold sees it, also without playback.
        (("export",), True),
    ],
)
async def test_evidence_is_shown_to_who_may_see_the_footage(
    fleet: Any, may: tuple[str, ...] | None, sees: bool
) -> None:
    """Fails on the old routes: the hold was listed whatever the grant said."""
    now = datetime.now(UTC)
    holds = [
        EvidenceArchive(
            organization_id=fleet.org.id,
            camera_id=camera.id,
            start_time=now - timedelta(hours=1),
            end_time=now,
        )
        for camera in (fleet.camera, fleet.other)
    ]
    fleet.db.add_all(holds)
    await fleet.db.commit()
    user = await fleet.user("operator")
    if may is not None:
        await fleet.grant(user, may)

    listed = await api.list_evidence(user, fleet.db, None, 100)

    of_both = {str(fleet.camera.id), str(fleet.other.id)}
    assert {str(item.camera_id) for item in listed.items} == (
        of_both if sees else {str(fleet.other.id)}
    )
    if sees:
        assert str((await api.get_evidence(holds[0].id, user, fleet.db)).id) == str(holds[0].id)
    else:
        with pytest.raises(HTTPException) as missing:
            await api.get_evidence(holds[0].id, user, fleet.db)
        assert missing.value.status_code == 404


# ── A stream address on the recorder ─────────────────────────────────────────

AT_RECORDER = "rtsp://192.0.2.8:554/Streaming/Channels"


async def _point(fleet: Any, user: CurrentUser, **streams: str) -> str:
    """Save the first camera with ``streams``, and what came of it."""
    fleet.camera.rtsp_main_stream = f"{AT_RECORDER}/101"
    await fleet.db.commit()
    body = CameraUpdateRequest(name="gate", **streams)
    try:
        await api.update_camera(fleet.camera.id, body, user, CameraService(fleet.db))
    except HTTPException as refused:
        assert refused.status_code == 403
        await fleet.db.refresh(fleet.camera)
        assert fleet.camera.rtsp_main_stream == f"{AT_RECORDER}/101"
        return str(refused.detail)
    return "saved"


@pytest.mark.parametrize("kept", ["live", "playback"])
@pytest.mark.parametrize("deleted", [False, True])
async def test_a_camera_is_not_pointed_at_a_channel_the_user_may_not_see(
    fleet: Any, kept: str, deleted: bool
) -> None:
    """Fails on the old route: the recorder's login is added to an address on the recorder, so
    the camera the user may configure showed them the other one. Deleting that one, which its
    grant may allow, opens nothing either."""
    user = await fleet.user()
    await fleet.grant(user, set(FLAGS) - {kept}, camera_id=fleet.other.id)
    if deleted:
        fleet.other.deleted_at = datetime.now(UTC)
    refused = f"You do not have '{kept}' access to every camera of this recorder"

    assert await _point(fleet, user, rtsp_main_stream=f"{AT_RECORDER}/201") == refused
    assert await _point(fleet, user, rtsp_sub_stream=f"{AT_RECORDER}/202") == refused
    # With the masked login that is taken off again when the stream is opened.
    masked = f"{AT_RECORDER}/201".replace("//", "//***:***@", 1)
    assert await _point(fleet, user, rtsp_main_stream=masked) == refused

    # The page sends the address it has; another device gets no login of the recorder.
    assert await _point(fleet, user, rtsp_main_stream=f"{AT_RECORDER}/101") == "saved"
    assert await _point(fleet, user, rtsp_main_stream="rtsp://192.0.2.99:554/live") == "saved"


@pytest.mark.parametrize("may", [None, FLAGS])
async def test_who_may_see_every_channel_points_a_camera_at_any(
    fleet: Any, may: tuple[str, ...] | None
) -> None:
    user = await fleet.user()
    if may is not None:
        await fleet.grant(user, may)

    assert await _point(fleet, user, rtsp_main_stream=f"{AT_RECORDER}/201") == "saved"


# ── E594: one's own grant ────────────────────────────────────────────────────


@pytest.mark.parametrize("change", ["create", "update", "delete"])
@pytest.mark.parametrize(
    ("role", "whose", "allowed"),
    [("site_admin", "own", False), ("site_admin", "other", True), ("org_admin", "own", True)],
)
async def test_a_site_admin_does_not_change_their_own_grant(
    fleet: Any, change: str, role: str, whose: str, allowed: bool
) -> None:
    """Fails on the old routes: a site admin held to "live" gave themselves everything."""
    caller = await fleet.user(role)
    holder = caller if whose == "own" else await fleet.user("operator")
    service = CameraAccessService(fleet.db)
    grant_id = None
    if change != "create":
        await fleet.grant(holder, ("live",))
        grant_id = await fleet.db.scalar(
            select(CameraAccessGrant.id).where(CameraAccessGrant.user_id == holder.id)
        )
    if change == "create":
        body = CameraAccessGrantCreate(
            user_id=holder.id, camera_id=fleet.camera.id, can_configure=True
        )
        call = api.create_access_grant(body, caller, service, fleet.db)
    elif change == "update":
        wider = CameraAccessGrantUpdate(can_configure=True)
        call = api.update_access_grant(grant_id, wider, caller, service, fleet.db)
    else:
        call = api.delete_access_grant(grant_id, caller, service, fleet.db)

    if allowed:
        await call
    else:
        with pytest.raises(HTTPException) as refused:
            await call
        assert refused.value.status_code == 403
        assert "your own camera access" in refused.value.detail

    stored = await fleet.db.scalars(
        select(CameraAccessGrant.can_configure).where(CameraAccessGrant.user_id == holder.id)
    )
    before, after = ([], [True]) if change == "create" else ([False], [True])
    assert stored.all() == ((after if change != "delete" else []) if allowed else before)


@pytest.mark.parametrize("change", ["empty", "add", "delete"])
@pytest.mark.parametrize(
    ("role", "whose", "allowed"),
    [
        ("site_admin", "own", False),
        ("site_admin", "own, ended", True),
        ("site_admin", "other", True),
        ("org_admin", "own", True),
    ],
)
async def test_nor_the_cameras_of_a_group_it_is_for(
    fleet: Any, change: str, role: str, whose: str, allowed: bool
) -> None:
    """Fails on the old routes: emptying or deleting the group lifted the limit."""
    caller = await fleet.user(role)
    holder = await fleet.user("operator") if whose == "other" else caller
    group = await _group(fleet, fleet.camera)
    ended = {"expires_at": datetime.now(UTC) - timedelta(hours=1)} if "ended" in whose else {}
    await fleet.grant(holder, ("live",), **group, **ended)
    cameras = [fleet.camera.id, fleet.other.id] if change == "add" else []
    call = (
        api.delete_group(group["group_id"], caller, fleet.db)
        if change == "delete"
        else api.update_group(
            group["group_id"], GroupUpdateRequest(camera_ids=cameras), caller, fleet.db
        )
    )

    if allowed:
        await call
    else:
        with pytest.raises(HTTPException) as refused:
            await call
        assert refused.value.status_code == 403
        stored = await fleet.db.get(CameraGroup, group["group_id"], populate_existing=True)
        members = await fleet.db.scalars(
            select(CameraGroupMember.camera_id).where(CameraGroupMember.group_id == stored.id)
        )
        assert (stored.deleted_at, members.all()) == (None, [fleet.camera.id])


@pytest.mark.parametrize("deleted", [None, "on a channel", "of its own"])
async def test_such_a_group_can_be_renamed(fleet: Any, deleted: str | None) -> None:
    """The page saves the cameras with the name: those it shows, so not a deleted one, which
    refused the rename. That one stays a member: for the next camera on its channel, and
    without a recorder too, for what the grant says of its recordings (E837)."""
    caller = await fleet.user()
    group = await _group(fleet, fleet.camera, *([fleet.other] if deleted else []))
    await fleet.grant(caller, ("live",), **group)
    fleet.other.deleted_at = datetime.now(UTC) if deleted else None
    if deleted == "of its own":
        fleet.other.nvr_id = fleet.other.channel_id = None
    await fleet.db.commit()
    body = GroupUpdateRequest(name="yard", camera_ids=[fleet.camera.id])

    await api.update_group(group["group_id"], body, caller, fleet.db)

    (listed,) = (await api.list_groups(caller, fleet.db))["items"]
    assert (listed["name"], listed["camera_count"]) == ("yard", 1)
    members = await fleet.db.scalars(select(CameraGroupMember.camera_id))
    assert (fleet.other.id in members.all()) is (deleted is not None)


@pytest.mark.parametrize(
    ("gone", "allowed"),
    [
        ("of its own", True),
        ("replaced", True),
        ("with its recorder", True),
        # The next sync makes it again, in this group: the grant would show it.
        ("last on its channel", False),
    ],
)
async def test_a_deleted_camera_does_not_lock_its_groups_grants(
    fleet: Any, gone: str, allowed: bool
) -> None:
    """E594. Fails on the old route: a camera the caller was limited on, deleted since, stayed
    a member of the group, and they could give nobody a right on the others again."""
    caller, holder = await fleet.user(), await fleet.user("operator")
    await fleet.grant(caller, ("live", "configure"))
    group = await _group(fleet, fleet.camera, fleet.other)
    fleet.camera.deleted_at = datetime.now(UTC)
    if gone == "of its own":
        fleet.camera.nvr_id = fleet.camera.channel_id = None
    elif gone == "with its recorder":
        fleet.nvr.deleted_at = datetime.now(UTC)
    elif gone == "replaced":
        names = ("organization_id", "site_id", "nvr_id", "channel_id", "name", "ip_address")
        fleet.db.add(Camera(**{name: getattr(fleet.camera, name) for name in names}))
    await fleet.db.commit()
    body = CameraAccessGrantCreate(user_id=holder.id, **group, can_playback=True)
    call = api.create_access_grant(body, caller, CameraAccessService(fleet.db), fleet.db)

    if allowed:
        await call
    else:
        with pytest.raises(HTTPException) as refused:
            await call
        assert refused.value.status_code == 403


async def test_nor_does_one_at_a_site_the_user_does_not_have(fleet: Any) -> None:
    """E594. Fails on the old route: a deleted camera of another site kept every administrator
    of this one from the group's grants, for good."""
    there = Site(name="there", slug=uuid4().hex, organization_id=fleet.org.id)
    fleet.db.add(there)
    await fleet.db.flush()
    group = await _group(fleet, fleet.camera, fleet.other)
    fleet.other.site_id = there.id
    holder = await fleet.user("operator")
    here = fleet.camera.site_id
    caller = CurrentUser(
        user=(await fleet.user()).user,
        permissions=list(DEFAULT_ROLE_PERMISSIONS["site_admin"]),
        accessible_site_ids={here},
        site_access_levels={here: "write"},
    )
    body = CameraAccessGrantCreate(user_id=holder.id, **group)

    async def give() -> int:
        try:
            await api.create_access_grant(body, caller, CameraAccessService(fleet.db), fleet.db)
        except HTTPException as refused:
            return refused.status_code
        return 201

    assert await give() in (403, 404)
    fleet.other.deleted_at = datetime.now(UTC)
    await fleet.db.commit()
    assert await give() == 201


#: What a user held to live and configure does to a grant of somebody else (None: there is
#: none yet) and whether they may.
OTHERS = [
    ("create", "operator", None, {"can_playback": True}, False),
    ("create", "operator", None, {"can_configure": True}, True),
    ("update", "operator", ("live",), {"can_playback": True}, False),
    ("update", "operator", ("live", "playback"), {"can_playback": False}, False),
    ("update", "operator", ("live",), {"can_configure": True}, True),
    # When it ends, or is taken away, the role decides: an operator plays recordings back.
    ("update", "operator", ("live",), {"expires_at": datetime.now(UTC)}, False),
    ("update", "viewer", ("live",), {"expires_at": datetime.now(UTC)}, True),
    ("delete", "viewer", ("live", "playback"), None, False),
    ("delete", "operator", ("live",), None, False),
    ("delete", "viewer", ("live",), None, True),
]


@pytest.mark.parametrize("through", ["camera", "group"])
@pytest.mark.parametrize(("change", "role", "has", "body", "allowed"), OTHERS)
async def test_nobody_gives_another_a_right_they_lack(
    fleet: Any,
    through: str,
    change: str,
    role: str,
    has: tuple[str, ...] | None,
    body: dict[str, Any] | None,
    allowed: bool,
) -> None:
    """Fails on the old routes: only the caller's own grant was refused, so a second account
    did what the first may not."""
    caller, holder = await fleet.user(), await fleet.user(role)
    await fleet.grant(caller, ("live", "configure"))
    target = (
        {"camera_id": fleet.camera.id}
        if through == "camera"
        else await _group(fleet, fleet.camera, fleet.other)
    )
    await fleet.db.commit()
    service, grant_id = CameraAccessService(fleet.db), None
    if has is not None:
        await fleet.grant(holder, has, **target)
        grant_id = await fleet.db.scalar(
            select(CameraAccessGrant.id).where(CameraAccessGrant.user_id == holder.id)
        )
    if change == "create":
        new = CameraAccessGrantCreate(user_id=holder.id, **target, **(body or {}))
        call = api.create_access_grant(new, caller, service, fleet.db)
    elif change == "update":
        wider = CameraAccessGrantUpdate(**(body or {}))
        call = api.update_access_grant(grant_id, wider, caller, service, fleet.db)
    else:
        call = api.delete_access_grant(grant_id, caller, service, fleet.db)

    if allowed:
        await call
        return
    with pytest.raises(HTTPException) as refused:
        await call
    assert refused.value.status_code == 403
    assert "you cannot change who has it" in refused.value.detail
    stored = await fleet.db.scalars(
        select(CameraAccessGrant)
        .where(CameraAccessGrant.user_id == holder.id)
        .execution_options(populate_existing=True)
    )
    assert [[f for f in FLAGS if getattr(g, f"can_{f}")] for g in stored.all()] == (
        [] if has is None else [list(has)]
    )


@pytest.mark.parametrize(
    ("before", "after", "has", "allowed"),
    [
        ((), ("camera",), ("live", "playback"), False),
        ((), ("camera",), ("live",), True),
        ((), ("other",), ("live", "playback"), True),
        (("camera",), (), ("live",), False),
        (("other",), (), ("live",), True),
        (("camera", "other"), None, ("live",), False),
    ],
)
async def test_nor_through_a_group_with_somebodys_grant(
    fleet: Any,
    before: tuple[str, ...],
    after: tuple[str, ...] | None,
    has: tuple[str, ...],
    allowed: bool,
) -> None:
    """Fails on the old routes: the camera put into a group whose grant plays back, or taken
    out of the one that kept an operator from it."""
    caller, holder = await fleet.user(), await fleet.user("operator")
    await fleet.grant(caller, ("live", "configure"))
    group = await _group(fleet, *(getattr(fleet, name) for name in before))
    await fleet.grant(holder, has, **group)
    if after is None:
        call = api.delete_group(group["group_id"], caller, fleet.db)
    else:
        body = GroupUpdateRequest(camera_ids=[getattr(fleet, name).id for name in after])
        call = api.update_group(group["group_id"], body, caller, fleet.db)

    if allowed:
        await call
    else:
        with pytest.raises(HTTPException) as refused:
            await call
        assert refused.value.status_code == 403


async def test_a_camera_made_again_by_a_sync_keeps_its_grants(
    fleet: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on the old sync: a user who may configure the camera, but not play it back,
    deleted it, and the next sync made it again without a grant. Until then the recorder's
    own search asks the deleted one's."""
    limited, by_group, free = [await fleet.user() for _ in range(3)]
    await fleet.grant(limited, ("live", "configure"))
    await fleet.grant(by_group, ("live", "configure"), **await _group(fleet, fleet.camera))
    fleet.nvr.password_encrypted = encrypt_credential("pw")
    await fleet.db.commit()
    service = NVRDiscoveryService(fleet.db)

    async def searches(user: CurrentUser) -> int:
        try:
            await api.search_nvr_recordings(
                fleet.nvr.id, user, service, NVRService(fleet.db), 1, "a", "b", 10
            )
        except HTTPException as refused:
            return refused.status_code
        except AssertionError:  # the fixture's: it went on to the device
            return 200
        raise AssertionError("no device was asked")

    async def answers() -> list[int]:
        return [await searches(user) for user in (limited, by_group, free)]

    monkeypatch.setattr(host_guard, "check_stored_camera_host", lambda host: host)
    monkeypatch.setattr(api, "_pinned_camera_address", AsyncMock(return_value="192.0.2.8"))
    channels = [{"channel_id": n, "name": f"camera {n}", "online": True} for n in (1, 2)]
    monkeypatch.setattr(
        service, "discover_channels", AsyncMock(return_value={"channels": channels})
    )
    assert await answers() == [403, 403, 200]

    # Twice, so that the one deleted first is not asked any more.
    for _ in range(2):
        first = await fleet.db.scalar(
            select(Camera.id).where(Camera.channel_id == 1, Camera.deleted_at.is_(None))
        )
        await api.delete_camera(first, limited, CameraService(fleet.db))
        assert await answers() == [403, 403, 200]

        assert (await service.sync_nvr(fleet.nvr.id))["added"] == 1

        again = await fleet.db.scalar(
            select(Camera.id).where(Camera.channel_id == 1, Camera.deleted_at.is_(None))
        )
        assert again != first
        assert await answers() == [403, 403, 200]
        access = CameraAccessService(fleet.db)
        for user, source in ((limited, "camera_grant"), (by_group, "group_grant"), (free, "role")):
            may = await access.check_access(user.id, again, fleet.org.id, user_role="site_admin")
            assert (may["grant_source"], may["can_playback"]) == (source, user is free)


def _at(site_id: Any, user: CurrentUser) -> CurrentUser:
    """The user, held to one site."""
    return CurrentUser(
        user=user.user,
        permissions=list(DEFAULT_ROLE_PERMISSIONS["site_admin"]),
        accessible_site_ids={site_id},
        site_access_levels={site_id: "write"},
    )


async def _status(call: Any) -> int:
    try:
        await call
    except HTTPException as refused:
        return refused.status_code
    return 200


async def test_a_grant_waits_for_a_camera_that_comes_back_at_another_site(fleet: Any) -> None:
    """E594. Fails on the old route: a camera deleted at another site did not count, though
    the next sync there makes it again in this group, and the grant shows it."""
    there = Site(name="there", slug=uuid4().hex, organization_id=fleet.org.id)
    fleet.db.add(there)
    await fleet.db.flush()
    group = await _group(fleet, fleet.camera, fleet.other)
    fleet.nvr.site_id = fleet.other.site_id = there.id
    fleet.other.deleted_at = datetime.now(UTC)
    holder = await fleet.user("operator")
    caller = _at(fleet.camera.site_id, await fleet.user())
    body = CameraAccessGrantCreate(user_id=holder.id, **group)

    def give() -> Any:
        return api.create_access_grant(body, caller, CameraAccessService(fleet.db), fleet.db)

    assert await _status(give()) == 404

    fleet.nvr.deleted_at = datetime.now(UTC)  # nothing comes back without the recorder
    await fleet.db.commit()
    assert await _status(give()) == 200


@pytest.mark.parametrize(
    ("deleted", "elsewhere", "status"),
    [
        ((), (), 200),
        # Its cameras now decide, not one that may come back at another site.
        (("other",), ("other",), 200),
        # None is left: those it had.
        (("camera", "other"), (), 200),
        (("camera", "other"), ("other",), 404),
        ((), ("other",), 404),
    ],
)
async def test_a_group_grant_is_taken_away_at_the_sites_the_group_has_or_had(
    fleet: Any, deleted: tuple[str, ...], elsewhere: tuple[str, ...], status: int
) -> None:
    """E594. Fails on the old route once the group's cameras are deleted: no administrator of
    the site could take the grant away, and it holds again after the next sync."""
    here = fleet.camera.site_id
    there = Site(name="there", slug=uuid4().hex, organization_id=fleet.org.id)
    fleet.db.add(there)
    await fleet.db.flush()
    group = await _group(fleet, fleet.camera, fleet.other)
    for name in elsewhere:
        getattr(fleet, name).site_id = fleet.nvr.site_id = there.id
    for name in deleted:
        getattr(fleet, name).deleted_at = datetime.now(UTC)
    holder = await fleet.user("operator")
    await fleet.grant(holder, ("live",), **group)
    grant_id = await fleet.db.scalar(
        select(CameraAccessGrant.id).where(CameraAccessGrant.user_id == holder.id)
    )
    caller = _at(here, await fleet.user())

    took = api.delete_access_grant(grant_id, caller, CameraAccessService(fleet.db), fleet.db)

    assert await _status(took) == status


async def test_a_sync_says_what_a_new_camera_took_over(
    fleet: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E594. Fails on the old sync: whoever put a new camera on the channel was not told that
    it has the grants and groups of the one before."""
    for user in (await fleet.user(), await fleet.user()):
        await fleet.grant(user, ("live",))
    await _group(fleet, fleet.camera)
    fleet.nvr.password_encrypted = encrypt_credential("pw")
    fleet.camera.deleted_at = datetime.now(UTC)
    await fleet.db.commit()
    service = NVRDiscoveryService(fleet.db)
    monkeypatch.setattr(host_guard, "check_stored_camera_host", lambda host: host)
    channels = [{"channel_id": n, "name": f"camera {n}", "online": True} for n in (1, 2)]
    monkeypatch.setattr(
        service, "discover_channels", AsyncMock(return_value={"channels": channels})
    )

    said = []
    for _ in range(2):  # the second finds no new camera
        reply = await api.sync_nvr(
            fleet.nvr.id, await fleet.user("org_admin"), service, NVRService(fleet.db)
        )
        said.append(NVRSyncResponse.model_validate(reply).model_dump(exclude={"updated"}))

    none = {"grants_taken_over": 0, "groups_taken_over": 0}
    taken = {"grants_taken_over": 2, "groups_taken_over": 1}
    assert said == [{"added": 1, "removed": 0, **taken}, {"added": 0, "removed": 0, **none}]
    entries = await fleet.db.scalars(
        select(AuditLogRecord.extra_metadata)
        .where(AuditLogRecord.resource_id == str(fleet.nvr.id))
        .order_by(AuditLogRecord.append_sequence)
    )
    assert entries.all() == [taken, none]


# ── E453: through one camera to its recorder ─────────────────────────────────


async def test_the_clock_of_a_camera_behind_a_recorder_is_the_recorders(fleet: Any) -> None:
    """Fails on the old route: it asked the grant of the one camera in the path, and set the
    clock of the recorder that has another one."""
    user = await fleet.user()
    await fleet.grant(user, set(FLAGS) - {"configure"}, camera_id=fleet.other.id)

    with pytest.raises(HTTPException) as refused:
        await _call("set_camera_ntp", fleet, user)

    assert (refused.value.status_code, "every camera" in refused.value.detail) == (403, True)


@pytest.mark.parametrize(
    ("action", "refused"),
    [(ActionType.CAMERA_REBOOT, True), (ActionType.CAMERA_MOTION_DETECTION, False)],
)
async def test_a_rule_reboots_a_recorder_only_with_the_right_to_all_of_it(
    fleet: Any, monkeypatch: pytest.MonkeyPatch, action: ActionType, refused: bool
) -> None:
    """Fails on the old action. Motion detection is the one camera's own: that rule goes on
    to the device, which this file does not let it reach."""
    author = await fleet.user()
    await fleet.grant(author, set(FLAGS) - {"configure"}, camera_id=fleet.other.id)
    session = SimpleNamespace(close=AsyncMock())
    for name in ("get", "execute", "scalar", "scalars", "refresh"):
        setattr(session, name, getattr(fleet.db, name))
    monkeypatch.setattr("app.db.async_session_factory", lambda: session)

    result = await AutomationEngine()._execute_action(
        Action(action_type=action, params={"camera_id": str(fleet.camera.id)}),
        {"organization_id": str(fleet.org.id), "actor_id": str(author.id)},
    )

    assert result.success is False
    assert ("camera authorization denied" in str(result.error)) is refused, result.error


async def test_an_import_does_not_sync_a_recorder_the_user_may_not(
    fleet: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on the old route: importing a recorder that is here already syncs it."""
    fleet.nvr.external_device_id = "SN-77"
    await fleet.db.commit()
    user = await fleet.user()
    await fleet.grant(user, set(FLAGS) - {"configure"})
    service = NVRDiscoveryService(fleet.db)
    found = {"nvr": {"device_id": "SN-77"}, "channels": []}
    monkeypatch.setattr(service, "discover_channels", AsyncMock(return_value=found))
    monkeypatch.setattr(service, "_connect_autodetect", AsyncMock())
    body = NVRImportRequest(
        host="192.0.2.8", username="u", password="p", site_id=fleet.camera.site_id
    )

    with pytest.raises(HTTPException) as refused:
        await api.import_nvr(body, user, fleet.db, service)

    assert (refused.value.status_code, "'configure'" in refused.value.detail) == (403, True)


@pytest.mark.parametrize(
    ("level_there", "syncs"), [(None, False), ("read", False), ("write", True)]
)
async def test_an_import_says_nothing_of_a_recorder_at_a_site_out_of_reach(
    fleet: Any, monkeypatch: pytest.MonkeyPatch, level_there: str | None, syncs: bool
) -> None:
    """E620. Fails on the old route: it synced the recorder and answered with its name and
    its cameras. Somebody who may change that site gets it synced, as before."""
    there = fleet.camera.site_id
    here = Site(name="here", slug=uuid4().hex, organization_id=fleet.org.id)
    fleet.db.add(here)
    fleet.nvr.external_device_id, fleet.nvr.name = "SN-77", "vault door"
    await fleet.db.commit()
    levels = {here.id: "write"} | ({there: level_there} if level_there else {})
    user = CurrentUser(
        user=(await fleet.user()).user,
        permissions=list(DEFAULT_ROLE_PERMISSIONS["site_admin"]),
        accessible_site_ids=set(levels),
        site_access_levels=levels,
    )
    service = NVRDiscoveryService(fleet.db)
    found = {"nvr": {"device_id": "SN-77"}, "channels": []}
    monkeypatch.setattr(service, "discover_channels", AsyncMock(return_value=found))
    monkeypatch.setattr(service, "_connect_autodetect", AsyncMock())
    synced = AsyncMock(return_value={"added": 0})
    monkeypatch.setattr(service, "sync_nvr", synced)
    body = NVRImportRequest(host="192.0.2.8", username="u", password="p", site_id=here.id)

    token = request_need_var.set("write")
    try:
        answer = await api.import_nvr(body, user, fleet.db, service)
    except HTTPException as refused:
        answer = (refused.status_code, refused.detail)
    finally:
        request_need_var.reset(token)

    assert synced.await_count == int(syncs)
    if syncs:
        assert (answer["nvr_name"], len(answer["cameras"])) == ("vault door", 2)
    else:
        assert answer == (409, "This recorder is already added at another site.")


@pytest.mark.parametrize(
    ("found", "at_other_site", "says"),
    [
        ({"host": "192.0.2.8", "port": 8080}, False, ["vault door", "port 80,"]),
        ({"host": "192.0.2.8", "port": 8080}, True, ["at another site"]),
        # Another computer, or nothing to know it by.
        ({"host": "192.0.2.8", "port": 8080, "mac": "00:11:22:33:44:66"}, False, None),
        ({"host": "192.0.2.8", "port": 8080, "mac": "00:00:00:00:00:00"}, False, None),
    ],
)
async def test_an_import_names_the_recorder_it_may_be(
    fleet: Any,
    monkeypatch: pytest.MonkeyPatch,
    found: dict[str, Any],
    at_other_site: bool,
    says: list[str] | None,
) -> None:
    """E621. Fails on the old import: a recorder without a serial number that answers on a new
    port was added a second time without a word."""
    mac = "00:11:22:33:44:55"
    here = Site(name="here", slug=uuid4().hex, organization_id=fleet.org.id)
    fleet.db.add(here)
    fleet.nvr.name, fleet.nvr.mac_address = "vault door", mac
    await fleet.db.commit()
    service = NVRDiscoveryService(fleet.db)
    device = {"name": "recorder", "serial_number": "0000", "mac_address": found.pop("mac", mac)}
    answer = {"nvr": device, "channels": []}
    monkeypatch.setattr(service, "discover_channels", AsyncMock(return_value=answer))
    signed_in = SimpleNamespace(disconnect=AsyncMock())
    monkeypatch.setattr(service, "_connect_autodetect", AsyncMock(return_value=signed_in))
    site = here.id if at_other_site else fleet.camera.site_id
    body = NVRImportRequest(**found, username="u", password="p", site_id=site)

    reply = await api.import_nvr(body, _at(site, await fleet.user()), fleet.db, service)

    shown = NVRImportResponse.model_validate(reply).model_dump()
    assert (shown["synced"], shown["nvr_id"] != fleet.nvr.id) == (False, True)
    if says is None:
        assert shown["warnings"] == []
    else:
        (warning,) = shown["warnings"]
        assert all(part in warning for part in says), warning
        assert ("vault door" in warning) is not at_other_site


# ── E452: a patrol ───────────────────────────────────────────────────────────


@pytest.mark.parametrize("read_only", [False, True])
async def test_an_operator_with_ptz_stops_a_patrol_in_read_only_mode_too(
    fleet: Any, monkeypatch: pytest.MonkeyPatch, read_only: bool
) -> None:
    """The stop stays allowed in read-only mode; the start does not."""
    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: read_only)
    done = AsyncMock(return_value={"success": True, "message": "done"})
    device = SimpleNamespace(start_patrol=done, stop_patrol=done, disconnect=AsyncMock())
    monkeypatch.setattr(api, "_get_adapter_for_camera", AsyncMock(return_value=(device, 1)))
    operator = await fleet.user("operator")
    await fleet.grant(operator, {"live", "ptz"})

    assert (await _call("stop_ptz_tour", fleet, operator)).success is True
    assert done.await_count == 1
    if read_only:
        with pytest.raises(AdapterReadOnlyError):
            await _call("start_ptz_tour", fleet, operator)
        assert done.await_count == 1
    else:
        assert (await _call("start_ptz_tour", fleet, operator)).success is True


@pytest.mark.parametrize("route", ["start_ptz_tour", "stop_ptz_tour"])
async def test_an_operator_without_ptz_neither_starts_nor_stops_one(fleet: Any, route: str) -> None:
    """Fails on the old routes: only the pad refused this operator."""
    operator = await fleet.user("operator")
    await fleet.grant(operator, {"live", "playback"})

    with pytest.raises(HTTPException) as refused:
        await _call(route, fleet, operator)
    assert refused.value.status_code == 403
