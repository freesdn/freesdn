# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The scene labels, the daily report and a read plate, as they are stored.

E171: a number plate that was read could not be stored: its event had no organization.
E177: the scene labels' task signed in to every camera for a snapshot although no AI
address was set to send it to, also those of an organization with Cameras switched off.
E178: the daily report counted a camera as online when it was seen in the last 5 minutes,
although the health poll may run every 15.
E1476: a picture without a plate was stored as the plate "None", one read with too little
confidence like any other, and the database connection was held while the service answered.
E1511: neither named reading service was asked or read in its own format.

Real PostgreSQL. No camera and no AI service is contacted.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import select

from app.core.config import settings
from app.core.crypto import encrypt_credential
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
            status_code=200,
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


# ── E1476 ──


async def _read_plate(
    db: Any,
    monkeypatch: pytest.MonkeyPatch,
    answer: Any,
    held: list[bool] | None = None,
    *,
    sent: list[httpx.Request] | None = None,
    status: int = 200,
    **provider: Any,
) -> tuple[Any, list[Any]]:
    """The reply for a camera whose threshold is 0.7, and the plates stored for it."""

    async def snapshot(
        _self: Any, _camera: Any, *, free_connection: bool = False, **_kw: Any
    ) -> Any:
        if free_connection:
            await db.commit()
        return b"jpeg"

    async def reader(method: str, url: str, *, timeout: float, **kw: Any) -> Any:
        request = httpx.Request(method, url, **kw)
        request.read()
        if sent is not None:
            sent.append(request)
        if held is not None:
            held.append(db.in_transaction())
        return httpx.Response(status, json=answer, request=request)

    monkeypatch.setattr(StreamService, "get_snapshot", snapshot)
    monkeypatch.setattr("app.core.security_utils.safe_http_request", reader)
    org = await _org(db)
    config = {"enabled": True, "api_url": "https://plates.example.com", "confidence_threshold": 0.7}
    config |= provider
    camera = await org.camera("gate", settings={"lpr_config": config})
    try:
        reply: Any = await LPRService(db).recognize_plate(camera.id, org.org.id)
    except CameraError as exc:
        reply = exc
    rows = await db.execute(select(CameraEvent).where(CameraEvent.camera_id == camera.id))
    return reply, [row.metadata_json["plate"] for row in rows.scalars()]


@pytest.mark.parametrize(
    ("answer", "plate"),
    [
        ({"plate": None, "confidence": 0.0}, ""),
        ({"plate": "  ", "confidence": 0.9}, ""),
        ({"results": []}, ""),
        ({"plate": "AB123", "confidence": 0.41}, "AB123"),
    ],
    ids=["null", "blank", "not named", "not sure enough"],
)
async def test_only_a_plate_that_was_read_is_stored(
    db_session, asked: list[Any], monkeypatch: pytest.MonkeyPatch, answer: Any, plate: str
) -> None:
    reply, stored = await _read_plate(db_session, monkeypatch, answer)
    assert (reply["plate"], reply["event_id"], stored) == (plate, None, [])


async def test_a_plate_without_a_confidence_is_stored(
    db_session, asked: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reader that names none did not say that it is unsure. And no database connection is
    held while the reader, up to half a minute, looks at the picture."""
    held: list[bool] = []
    _reply, stored = await _read_plate(db_session, monkeypatch, {"plate": 1234567}, held)
    assert (stored, held) == (["1234567"], [False])


async def test_an_answer_of_another_kind_is_said(
    db_session, asked: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    reply, stored = await _read_plate(db_session, monkeypatch, ["AB123"])
    assert "did not answer with a plate" in str(reply)
    assert stored == []


# ── E1511 ──

_KEY = "made-up-key-of-this-test"


def _snapshot_answer(*plates: tuple[str, float]) -> dict[str, Any]:
    """As Plate Recognizer's Snapshot documentation shows it."""
    rows = [{"plate": p, "score": s, "vehicle": {"type": "Sedan", "score": 0.8}} for p, s in plates]
    return {"usage": {"calls": 1, "max_calls": 2500}, "results": rows, "filename": "snapshot.jpg"}


def _cloud_answer(*plates: tuple[str, float]) -> dict[str, Any]:
    """As the code samples of Rekor (OpenALPR) show it."""
    body = [{"name": "sedan-compact", "confidence": 99.85}, {"name": "suv", "confidence": 0.1}]
    rows = [{"plate": p, "confidence": c, "vehicle": {"body_type": body}} for p, c in plates]
    return {"data_type": "alpr_results", "credit_cost": 1, "results": rows}


async def test_plate_recognizer_is_asked_as_it_wants_it(
    db_session, asked: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The picture went out bare with a "Bearer" key, and the plate was looked for where only
    a "custom" reader puts it: the default provider never read one."""
    sent: list[httpx.Request] = []
    reply, stored = await _read_plate(
        db_session,
        monkeypatch,
        _snapshot_answer(("xx000x", 0.55), ("ab123cd", 0.91)),
        sent=sent,
        provider="plate_recognizer",
        api_key_encrypted=encrypt_credential(_KEY),
        regions=["us-ca", "MX"],
    )
    assert (reply["plate"], reply["confidence"]) == ("ab123cd", 0.91)
    assert reply["vehicle_type"] == "Sedan"
    assert stored == ["ab123cd"]
    request = sent[0]
    assert request.headers["Authorization"] == f"Token {_KEY}"
    assert request.headers["Content-Type"].startswith("multipart/form-data; boundary=")
    assert b'name="upload"; filename="snapshot.jpg"' in request.content
    assert b"jpeg" in request.content
    for region in (b"us-ca", b"mx"):
        assert b'name="regions"\r\n\r\n' + region + b"\r\n" in request.content


async def test_openalpr_is_asked_as_it_wants_it(
    db_session, asked: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[httpx.Request] = []
    reply, stored = await _read_plate(
        db_session,
        monkeypatch,
        _cloud_answer(("627WWI", 94.09)),
        sent=sent,
        provider="openalpr",
        api_url="https://plates.example.com/v3/recognize_bytes?topn=3",
        api_key_encrypted=encrypt_credential(_KEY),
        regions=["eu"],
    )
    assert reply["plate"] == "627WWI"
    assert reply["confidence"] == pytest.approx(0.9409)
    assert reply["vehicle_type"] == "sedan-compact"
    assert stored == ["627WWI"]
    request = sent[0]
    assert request.url.path == "/v3/recognize_bytes"
    assert dict(request.url.params) == {
        "topn": "3",
        "recognize_vehicle": "1",
        "country": "eu",
        "secret_key": _KEY,
    }
    assert base64.b64decode(request.content) == b"jpeg"
    assert "Authorization" not in request.headers


@pytest.mark.parametrize(
    ("provider", "answer"),
    [
        ("plate_recognizer", _snapshot_answer()),
        ("plate_recognizer", _snapshot_answer(("ab123cd", 0.41))),
        ("openalpr", _cloud_answer()),
        ("openalpr", _cloud_answer(("627WWI", 41.0))),
    ],
)
async def test_no_plate_or_an_unsure_one_of_a_provider_is_not_stored(
    db_session,
    asked: list[Any],
    monkeypatch: pytest.MonkeyPatch,
    provider: str,
    answer: dict[str, Any],
) -> None:
    reply, stored = await _read_plate(db_session, monkeypatch, answer, provider=provider)
    assert (reply["event_id"], stored) == (None, [])


async def test_a_refusal_says_its_status_and_keeps_the_key_to_itself(
    db_session,
    asked: list[Any],
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """OpenALPR takes the key in the address, and the error text of a refused request names
    the address."""
    reply, stored = await _read_plate(
        db_session,
        monkeypatch,
        {"error": "no"},
        status=403,
        provider="openalpr",
        api_key_encrypted=encrypt_credential(_KEY),
    )
    assert str(reply) == "The LPR API answered with HTTP 403"
    assert stored == []
    assert _KEY not in caplog.text


async def test_a_custom_reader_is_asked_as_before(
    db_session, asked: list[Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[httpx.Request] = []
    _reply, stored = await _read_plate(
        db_session,
        monkeypatch,
        {"plate": "AB123", "confidence": 0.9},
        sent=sent,
        provider="custom",
        api_key_encrypted=encrypt_credential(_KEY),
    )
    assert stored == ["AB123"]
    assert sent[0].content == b"jpeg"
    assert sent[0].headers["Authorization"] == f"Bearer {_KEY}"
