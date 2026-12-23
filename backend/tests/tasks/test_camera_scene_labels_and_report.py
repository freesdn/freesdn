# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The scene labels, the daily report and a read plate, as they are stored.

E171: a number plate that was read could not be stored: its event had no organization.
E177: the scene labels' task signed in to every camera for a snapshot although no AI
address was set to send it to, also those of an organization with Cameras switched off.
E178: the daily report counted a camera as online when it was seen in the last 5 minutes,
although the health poll may run every 15.

Real PostgreSQL. No camera and no AI service is contacted.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.core.config import settings
from app.models.core import Organization, Site
from app.modules.ai.governance import LLMOrgPolicy
from app.modules.ai.models import OrgLLMPolicy
from app.modules.cameras.models import Camera, CameraEvent, CameraReport
from app.modules.cameras.service import CameraError, LPRService, SceneLabelingService, StreamService
from app.modules.models import OrganizationModule
from app.tasks import cameras as cam_tasks

AI = "https://vision.example.com/v1"


class _Org:
    """An organization with cameras in it."""

    def __init__(self, db: Any, org: Organization, site: Site) -> None:
        self.db, self.org, self.site = db, org, site

    async def camera(self, name: str, **fields: Any) -> Camera:
        made = Camera(
            organization_id=self.org.id,
            site_id=self.site.id,
            name=name,
            ip_address="192.0.2.9",
            port=554,
            **fields,
        )
        self.db.add(made)
        await self.db.commit()  # the task rolls back what a failed camera left open,
        await self.db.refresh(made)
        self.db.expunge(made)  # after which a row of this session has to be read again
        return made


async def _org(db: Any) -> _Org:
    org = Organization(name="labels", slug=uuid4().hex)
    db.add(org)
    await db.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db.add(site)
    # A picture goes to a model only where the organization allows it (E517).
    db.add(OrgLLMPolicy(organization_id=org.id, llm_org_policy=LLMOrgPolicy.CLOUD_APPROVED.value))
    await db.flush()
    return _Org(db, org, site)


@pytest_asyncio.fixture
async def asked(db_session, monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """The cameras asked for a snapshot. The tasks run in the test's session."""

    class _Ctx:
        async def __aenter__(self) -> Any:
            return db_session

        async def __aexit__(self, *_exc: Any) -> bool:
            return False

    monkeypatch.setattr(cam_tasks, "AsyncSessionLocal", lambda: _Ctx())
    monkeypatch.delenv("AI_VISION_URL", raising=False)
    monkeypatch.setenv("LLM_GLOBALLY_ENABLED", "true")
    out: list[Any] = []

    async def snapshot(self: Any, camera_id: Any, **_kw: Any) -> bytes:
        out.append(camera_id)
        return b"jpeg"

    monkeypatch.setattr(StreamService, "get_snapshot", snapshot)
    return out


# ── E177 ─────────────────────────────────────────────────────────────────────


async def test_only_cameras_with_an_ai_address_are_asked_for_a_picture(
    db_session, asked: list[Any]
) -> None:
    """Fails on the old task: it asked all three, every night."""
    on, off = await _org(db_session), await _org(db_session)
    db_session.add(
        OrganizationModule(organization_id=off.org.id, module_id="cameras", is_enabled=False)
    )
    await on.camera("no address", settings={})
    await off.camera("module off", settings={"ai_vision_url": AI})
    wanted = await on.camera("wanted", settings={"ai_vision_url": AI})

    await cam_tasks._label_camera_scenes()

    assert asked == [wanted.id]


async def test_the_cameras_that_need_a_label_most_come_first(
    db_session, asked: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E535. Fails on the old task: it took its cameras in no order, those that needed
    nothing included, and asked every one that was due."""
    monkeypatch.setattr(cam_tasks, "SCENE_LABELS_PER_RUN", 3, raising=False)
    org = await _org(db_session)

    async def labeled(name: str, days: int | None, **more: Any) -> Camera:
        when = (datetime.now(UTC) - timedelta(days=days)).isoformat() if days is not None else ""
        labels = {"scene_labels": {"labels": [], "analyzed_at": when}} if when else {}
        return await org.camera(name, settings={"ai_vision_url": AI, **labels, **more})

    await labeled("fresh", 1)
    await labeled("due, but not today", 8)
    old = await labeled("oldest", 30)
    unreadable = await labeled("a date nobody can read", None, scene_labels={"analyzed_at": "x"})
    never = await labeled("never", None)
    await org.camera("no address, never", settings={})

    await cam_tasks._label_camera_scenes()

    assert set(asked[:2]) == {never.id, unreadable.id}
    assert asked[2:] == [old.id]


async def test_cameras_that_always_fail_let_the_others_have_a_turn(
    db_session, asked: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E535. Fails on the old task: a camera never labeled came first in every run, also when
    it failed in every run. A failed try leaves the label as it is."""
    monkeypatch.setattr(cam_tasks, "SCENE_LABELS_PER_RUN", 1, raising=False)

    async def refuse(*_a: Any, **_k: Any) -> Any:
        raise OSError("no answer")

    monkeypatch.setattr("app.core.security_utils.safe_http_request", refuse)
    org = await _org(db_session)
    label = {
        "labels": ["yard"],
        "analyzed_at": (datetime.now(UTC) - timedelta(days=30)).isoformat(),
    }
    never = await org.camera("never", settings={"ai_vision_url": AI})
    old = await org.camera("old", settings={"ai_vision_url": AI, "scene_labels": label})
    never_id, old_id, org_id = never.id, old.id, org.org.id

    for _night in range(3):
        await cam_tasks._label_camera_scenes()

    assert asked == [never_id, old_id, never_id]
    shown = await SceneLabelingService(db_session).get_labels(old_id, org_id)
    assert {key: shown[key] for key in label} == label


async def test_the_applications_ai_address_counts_for_every_camera(
    db_session, asked: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AI_VISION_URL", AI)
    camera = await (await _org(db_session)).camera("plain", settings={})

    await cam_tasks._label_camera_scenes()

    assert asked == [camera.id]


async def test_an_analysis_without_an_address_does_not_reach_the_camera(
    db_session, asked: list[Any]
) -> None:
    """Fails on the old service: the snapshot was taken first."""
    org = await _org(db_session)
    camera = await org.camera("plain", settings={})

    with pytest.raises(CameraError, match="not configured"):
        await SceneLabelingService(db_session).analyze_scene(camera.id, org.org.id)
    assert asked == []


# ── E178 ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(("interval", "online"), [(900, 2), (120, 1)])
async def test_the_daily_report_counts_by_the_poll_interval(
    db_session, asked: list[Any], monkeypatch: pytest.MonkeyPatch, interval: int, online: int
) -> None:
    """Fails on the old report for 900 s: a camera seen at the last poll, 14 minutes ago,
    was missing from the online count."""
    monkeypatch.setattr(settings, "CAMERA_HEALTH_INTERVAL_SECONDS", interval)
    now = datetime.now(UTC)
    org = await _org(db_session)
    await org.camera("just now", last_seen=now - timedelta(minutes=1))
    await org.camera("last poll", last_seen=now - timedelta(minutes=14))
    await org.camera("gone", last_seen=now - timedelta(hours=3))

    await cam_tasks._generate_daily_report()

    report = (
        await db_session.execute(
            select(CameraReport).where(CameraReport.organization_id == org.org.id)
        )
    ).scalar_one()
    assert (report.data["total_cameras"], report.data["online_cameras"]) == (3, online)


# ── E171 ─────────────────────────────────────────────────────────────────────


async def test_a_plate_that_was_read_is_stored_for_its_organization(
    db_session, asked: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fails on the old service: the organization is required, so the insert was refused
    after the plate was read."""

    async def reader(_method: str, _url: str, **_kw: Any) -> Any:
        return SimpleNamespace(
            raise_for_status=lambda: None,
            json=lambda: {"plate": "AB123", "confidence": 0.9, "vehicle_type": "car"},
        )

    monkeypatch.setattr("app.core.security_utils.safe_http_request", reader)
    org = await _org(db_session)
    camera = await org.camera(
        "gate", settings={"lpr_config": {"enabled": True, "api_url": "https://plates.example.com"}}
    )

    read = await LPRService(db_session).recognize_plate(camera.id, org.org.id)

    assert read["plate"] == "AB123"
    event = (
        await db_session.execute(select(CameraEvent).where(CameraEvent.camera_id == camera.id))
    ).scalar_one()
    assert event.organization_id == org.org.id
    assert event.metadata_json["plate"] == "AB123"
