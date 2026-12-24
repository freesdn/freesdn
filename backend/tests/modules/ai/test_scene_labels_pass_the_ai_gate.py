# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E517: a camera's picture leaves only when the AI switch, the organization's policy and
its token budget allow it, and each call is on record.

The scene labels sent pictures to a model with all three saying no, once a week by
themselves. Real PostgreSQL with committed rows; the camera and the model are fakes.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from sqlalchemy import delete, select, update

from app.core import security_utils
from app.core.dependencies import CurrentUser
from app.core.events import event_bus
from app.db.session import CelerySessionLocal
from app.models.core import User
from app.models.notification import InAppNotification
from app.models.notification_outbox import InAppNotificationEvent
from app.models.platform_settings import PlatformSetting
from app.modules.ai import api as ai_api
from app.modules.ai.governance import LLMBudgetExceededError, LLMOperation, governance
from app.modules.ai.models import AIProviderConfig, LLMCallLog, OrgLLMPolicy
from app.modules.ai.service import AIChatService
from app.modules.cameras import api as cameras_api
from app.modules.cameras import service as cameras
from app.modules.cameras.models import Camera
from app.tasks import cameras as camera_tasks
from tests.tasks.test_discovery_tenant_device_authority import inventory

__all__ = ["inventory"]

LAN = "http://vision.lan:8000/v1"
CLOUD = "https://vision.example.net/v1"
ADDRESSES = {"vision.lan": ["192.168.1.20"], "vision.example.net": ["203.0.114.9"]}


@pytest_asyncio.fixture
async def world(inventory, monkeypatch: pytest.MonkeyPatch):
    """Two cameras of an organization whose gate is open, and a model on the LAN."""
    org = inventory.org
    async with CelerySessionLocal() as db:
        db.add_all(
            [
                Camera(
                    site_id=inventory.site,
                    organization_id=org,
                    name=f"Yard {n}",
                    ip_address=f"192.0.2.{n}",
                    device_type="hikvision",
                    settings={},
                )
                for n in (30, 31)
            ]
        )
        db.add(OrgLLMPolicy(organization_id=org, llm_org_policy="cloud_approved"))
        await db.commit()
        ids = list((await db.scalars(select(Camera.id).where(Camera.organization_id == org))).all())

    monkeypatch.setenv("LLM_GLOBALLY_ENABLED", "true")
    monkeypatch.setenv("AI_VISION_URL", LAN)
    monkeypatch.setattr(event_bus, "_redis", None)
    monkeypatch.setattr(security_utils, "_resolve_hostname", lambda host: ADDRESSES.get(host, []))
    picture = AsyncMock(return_value=b"jpeg")
    monkeypatch.setattr(cameras.StreamService, "get_snapshot", picture)
    answer = {
        "choices": [{"message": {"content": "yard, night"}}],
        "usage": {"prompt_tokens": 900, "completion_tokens": 12},
    }
    sent = AsyncMock(
        return_value=httpx.Response(200, json=answer, request=httpx.Request("POST", LAN))
    )
    monkeypatch.setattr("app.core.security_utils.safe_http_request", sent)
    yield SimpleNamespace(org=org, cameras=ids, picture=picture, sent=sent)
    async with CelerySessionLocal() as db:
        await db.execute(delete(LLMCallLog).where(LLMCallLog.organization_id == org))
        await db.execute(delete(AIProviderConfig).where(AIProviderConfig.organization_id == org))
        await db.execute(delete(OrgLLMPolicy).where(OrgLLMPolicy.organization_id == org))
        await db.execute(delete(Camera).where(Camera.id.in_(ids)))
        await db.commit()


async def _set(world: Any, **values: Any) -> None:
    async with CelerySessionLocal() as db:
        await db.execute(
            update(OrgLLMPolicy).where(OrgLLMPolicy.organization_id == world.org).values(**values)
        )
        await db.commit()


async def _calls(world: Any) -> list[LLMCallLog]:
    async with CelerySessionLocal() as db:
        found = await db.scalars(select(LLMCallLog).where(LLMCallLog.organization_id == world.org))
        return list(found.all())


async def _press_the_button(world: Any) -> Any:
    user = User(id=uuid4(), email="a@example.com", organization_id=world.org, role="super_admin")
    async with CelerySessionLocal() as db:
        return await cameras_api.analyze_scene(
            world.cameras[0],
            current_user=CurrentUser(user=user, permissions=["*"]),
            service=cameras.CameraService(db),
            session=db,
        )


async def _switch_off(world: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_GLOBALLY_ENABLED", "false")


async def _organization_off(world: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    await _set(world, llm_org_policy="disabled")


async def _local_only(world: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    await _set(world, llm_org_policy="local_only")
    monkeypatch.setenv("AI_VISION_URL", CLOUD)


async def _no_tokens(world: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    await _set(world, monthly_token_budget=0)


CLOSED = [
    (_switch_off, 503, "globally disabled"),
    (_organization_off, 403, "disabled for this organization"),
    (_local_only, 403, "on your own network"),
    (_no_tokens, 429, "token budget"),
]


@pytest.mark.parametrize(("close", "status", "said"), CLOSED)
async def test_the_button_is_refused_and_no_picture_is_taken(
    world, monkeypatch, close, status, said
) -> None:
    await close(world, monkeypatch)
    with pytest.raises(cameras_api.HTTPException) as refused:
        await _press_the_button(world)
    world.picture.assert_not_awaited()
    world.sent.assert_not_awaited()
    assert refused.value.status_code == status
    assert said in str(refused.value.detail)


@pytest.mark.parametrize(("close", "status", "said"), CLOSED)
async def test_the_daily_task_says_so_once_for_an_organization(
    world, monkeypatch, caplog, close, status, said
) -> None:
    await close(world, monkeypatch)
    with caplog.at_level(logging.INFO, logger="app.tasks.cameras"):
        result = await camera_tasks._label_camera_scenes()
    world.picture.assert_not_awaited()
    world.sent.assert_not_awaited()
    assert result["labeled"] == 0
    lines = [r.getMessage() for r in caplog.records if str(world.org) in r.getMessage()]
    assert len(lines) == 1
    assert "skipped 2 camera(s)" in lines[0]
    assert said in lines[0]


@pytest.mark.parametrize("policy", ["cloud_approved", "local_only"])
async def test_an_allowed_call_is_on_record_and_counted(world, policy) -> None:
    await _set(world, llm_org_policy=policy)
    answer = await _press_the_button(world)
    assert answer.labels == ["yard", "night"]
    world.sent.assert_awaited_once()

    (call,) = await _calls(world)
    assert (call.provider, call.operation, call.success) == ("vision", "scene_label", True)
    assert (call.prompt_tokens, call.completion_tokens) == (900, 12)
    assert call.input_fields_sent == ["snapshot"]
    async with CelerySessionLocal() as db:
        used = await db.scalar(
            select(OrgLLMPolicy.tokens_used_this_month).where(
                OrgLLMPolicy.organization_id == world.org
            )
        )
    assert used == 912


@pytest.mark.parametrize(
    "outcome",
    [
        httpx.ConnectError("refused"),
        httpx.Response(500, request=httpx.Request("POST", LAN)),
        httpx.Response(200, text="<html>", request=httpx.Request("POST", LAN)),
    ],
    ids=["unreachable", "error", "not_json"],
)
async def test_a_failed_call_is_on_record_too(world, monkeypatch, outcome) -> None:
    world.sent.side_effect = [outcome]
    given_back: list[int] = []

    async def _rollback(_org: Any, tokens: int) -> None:
        given_back.append(tokens)

    monkeypatch.setattr(governance, "_redis_budget_rollback", _rollback)
    with pytest.raises(cameras_api.HTTPException) as failed:
        await _press_the_button(world)
    assert failed.value.status_code == 502
    (call,) = await _calls(world)
    assert call.success is False
    assert call.error
    assert given_back == [cameras.SceneLabelingService.TOKENS_PER_PICTURE]


async def _stored_labels(camera_id: Any) -> dict[str, Any] | None:
    async with CelerySessionLocal() as db:
        settings = await db.scalar(select(Camera.settings).where(Camera.id == camera_id))
    return (settings or {}).get("scene_labels")


@pytest.mark.parametrize(
    "useless",
    [
        {"choices": [{"message": {"content": None}}], "usage": {"prompt_tokens": 900}},
        {"choices": [], "usage": {"prompt_tokens": 900}},
        {"error": "busy"},
    ],
    ids=["null", "no_choice", "another_form"],
)
async def test_a_useless_answer_is_paid_once_and_holds_nothing(world, useless) -> None:
    """Its tokens were used, so it is on record and not asked again tomorrow. It ended the
    camera's turn with an error before anything was stored, and the organization's budget
    row stayed locked while the next camera was asked for its picture."""
    taken: list[int] = []

    async def _picture(*_args: Any, **_kwargs: Any) -> bytes:
        async with CelerySessionLocal() as other:
            row = select(OrgLLMPolicy.id).where(OrgLLMPolicy.organization_id == world.org)
            await other.execute(row.with_for_update(nowait=True))
        taken.append(1)
        return b"jpeg"

    world.picture.side_effect = _picture
    world.sent.return_value = httpx.Response(200, json=useless, request=httpx.Request("POST", LAN))
    for _ in range(2):
        result = await camera_tasks._label_camera_scenes()
        assert result["errors"] == 0
    assert (len(taken), world.sent.await_count) == (2, 2)
    for camera_id in world.cameras:
        stored = await _stored_labels(camera_id)
        assert stored is not None and stored["labels"] == [] and stored["analyzed_at"]
    # A provider that reports no tokens counts as the estimate, never as none.
    each = 900 if "usage" in useless else cameras.SceneLabelingService.TOKENS_PER_PICTURE
    assert [c.prompt_tokens for c in await _calls(world)] == [each, each]
    async with CelerySessionLocal() as db:
        used = await db.scalar(
            select(OrgLLMPolicy.tokens_used_this_month).where(
                OrgLLMPolicy.organization_id == world.org
            )
        )
    assert used == 2 * each


async def test_a_picture_is_on_record_when_its_labels_cannot_be_stored(world, monkeypatch) -> None:
    """And stays counted: the whole reservation was given back over the committed tokens."""
    from sqlalchemy.ext.asyncio import AsyncSession

    counter = _Counter()
    monkeypatch.setattr(event_bus, "_redis", counter)
    monkeypatch.setattr(AsyncSession, "refresh", AsyncMock(side_effect=RuntimeError("gone")))
    with pytest.raises((RuntimeError, cameras_api.HTTPException)):
        await _press_the_button(world)
    (call,) = await _calls(world)
    assert (call.success, call.prompt_tokens) == (True, 900)
    assert counter.value == 912


@pytest_asyncio.fixture
async def people(world, inventory):
    """The organization's administrators, and those who are not told."""
    rows = {
        name: User(
            email=f"{uuid4().hex[:8]}@example.com",
            username=uuid4().hex,
            organization_id=org,
            role=role,
            hashed_password="x",
            is_active=active,
        )
        for name, org, role, active in (
            ("admin", world.org, "org_admin", True),
            ("second", world.org, "super_admin", True),
            ("viewer", world.org, "viewer", True),
            ("left", world.org, "org_admin", False),
            ("elsewhere", inventory.other, "org_admin", True),
        )
    }
    async with CelerySessionLocal() as db:
        db.add_all(rows.values())
        await db.commit()
        ids = {name: row.id for name, row in rows.items()}
    yield ids
    async with CelerySessionLocal() as db:
        for model in (InAppNotificationEvent, InAppNotification):
            await db.execute(delete(model).where(model.user_id.in_(ids.values())))
        await db.execute(delete(User).where(User.id.in_(ids.values())))
        await db.execute(delete(PlatformSetting).where(PlatformSetting.key.like(f"%{world.org}")))
        await db.commit()


async def _told(people: dict[str, Any]) -> dict[str, list[InAppNotification]]:
    async with CelerySessionLocal() as db:
        rows = await db.scalars(
            select(InAppNotification).where(InAppNotification.user_id.in_(people.values()))
        )
        found = list(rows.all())
    told = {name: [n for n in found if n.user_id == who] for name, who in people.items()}
    return {name: notices for name, notices in told.items() if notices}


@pytest.mark.parametrize(
    ("close", "said"),
    [(_switch_off, "globally disabled"), (_organization_off, "disabled for this organization")],
)
async def test_administrators_are_told_once_that_the_labels_stopped(
    world, people, monkeypatch, close, said
) -> None:
    """Until 27.01 the labels were made whatever the AI switch and policy said, so with the
    upgrade they end without anybody having changed a setting."""
    await close(world, monkeypatch)
    for _ in range(2):
        await camera_tasks._label_camera_scenes()
    told = await _told(people)
    assert set(told) == {"admin", "second"}
    for (notice,) in told.values():
        assert "scene labels" in notice.title
        assert said in notice.body
        assert notice.action_url == "/settings/ai"

    # Not again when the reader deletes it.
    async with CelerySessionLocal() as db:
        for model in (InAppNotificationEvent, InAppNotification):
            await db.execute(delete(model).where(model.user_id.in_(people.values())))
        await db.commit()
    await camera_tasks._label_camera_scenes()
    assert await _told(people) == {}


async def test_they_are_told_again_after_the_labels_worked_in_between(
    world, people, monkeypatch
) -> None:
    """Once for good: the next time the labels stopped, nothing said so."""
    seen = []
    for policy in ("disabled", "disabled", "cloud_approved", "disabled"):
        await _set(world, llm_org_policy=policy)
        async with CelerySessionLocal() as db:  # a week later: the labels are due
            await db.execute(update(Camera).where(Camera.id.in_(world.cameras)).values(settings={}))
            await db.commit()
        await camera_tasks._label_camera_scenes()
        seen.append(len((await _told(people)).get("admin", [])))
    assert seen == [1, 1, 1, 2]


async def test_a_name_that_does_not_resolve_is_no_answer_of_the_policy(
    world, people, monkeypatch
) -> None:
    """A name server that was away for a moment told every administrator that the labels
    had stopped, by the policy, and nothing told them again when that was true."""
    await _set(world, llm_org_policy="local_only")
    monkeypatch.setenv("AI_VISION_URL", "https://nowhere.example.net/v1")
    with pytest.raises(cameras_api.HTTPException) as failed:
        await _press_the_button(world)
    assert failed.value.status_code == 502
    result = await camera_tasks._label_camera_scenes()
    assert result == {"labeled": 0, "errors": 2}
    world.picture.assert_not_awaited()
    assert await _told(people) == {}


async def test_nobody_is_told_of_labels_that_never_were(world, people, monkeypatch) -> None:
    """No vision address: there were none. A spent budget has a notice of its own."""
    await _set(world, monthly_token_budget=0)
    await camera_tasks._label_camera_scenes()
    monkeypatch.delenv("AI_VISION_URL")
    await _set(world, llm_org_policy="disabled", monthly_token_budget=1000)
    await camera_tasks._label_camera_scenes()
    assert await _told(people) == {}


# ── the budget, counted in the API and in the workers ────────────────────────


class _Counter:
    """The month's reserved tokens in Valkey, which only the API's process reaches."""

    def __init__(self) -> None:
        self.value = 0

    async def incrby(self, _key: str, by: int) -> int:
        self.value += by
        return self.value

    async def decrby(self, _key: str, by: int) -> int:
        self.value -= by
        return self.value

    async def expire(self, _key: str, _seconds: int) -> None:
        return None


async def test_what_a_worker_used_counts_for_the_api_too(world, monkeypatch) -> None:
    """A worker has no connection to the counter, so what it used stood in the database
    only, and the API compared its budget with the counter alone."""
    counter = _Counter()
    monkeypatch.setattr(event_bus, "_redis", counter)
    this_month = datetime.now(UTC)
    await _set(world, monthly_token_budget=1000, tokens_used_this_month=950)
    await _set(world, budget_reset_at=this_month)
    async with CelerySessionLocal() as db:
        with pytest.raises(LLMBudgetExceededError):
            await governance.check_token_budget(db, world.org, estimated_tokens=100)
        assert counter.value == 0
        await governance.check_token_budget(db, world.org, estimated_tokens=50)


@pytest.mark.parametrize("counted", [True, False], ids=["with_counter", "without"])
async def test_last_months_tokens_do_not_count(world, monkeypatch, counted) -> None:
    """The task that starts the new count runs at night."""
    monkeypatch.setattr(event_bus, "_redis", _Counter() if counted else None)
    last_month = datetime.now(UTC).replace(day=1) - timedelta(days=2)
    await _set(world, monthly_token_budget=1000, tokens_used_this_month=1000)
    await _set(world, budget_reset_at=last_month)
    async with CelerySessionLocal() as db:
        await governance.check_token_budget(db, world.org, estimated_tokens=100)


async def _shown(world: Any) -> set[int]:
    """The month's tokens as the settings pages show them."""
    user = User(id=uuid4(), email="a@example.com", organization_id=world.org, role="super_admin")
    admin = CurrentUser(user=user, permissions=["*"])
    async with CelerySessionLocal() as db:
        usage = await ai_api.get_governance_usage(admin, db)
        providers = await ai_api.list_providers(admin, db)
    return {usage["tokens_used_this_month"], *(p.tokens_used_this_month for p in providers)}


async def test_a_new_month_starts_at_zero_and_counts(world) -> None:
    """E865: the pages showed last month's tokens until the monthly task ran, and what was
    used before it was added to them."""
    this_month = datetime.now(UTC).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    await _set(world, tokens_used_this_month=950, budget_reset_at=this_month - timedelta(days=2))
    assert await _shown(world) == {0}

    for used in (30, 12):
        async with CelerySessionLocal() as db:
            await governance.record_token_usage(db, world.org, used)
            await db.commit()

    assert await _shown(world) == {42}
    async with CelerySessionLocal() as db:
        # So the monthly task, when it comes, leaves this month's count alone.
        counted_from = await db.scalar(
            select(OrgLLMPolicy.budget_reset_at).where(OrgLLMPolicy.organization_id == world.org)
        )
    assert counted_from >= this_month


async def test_a_policy_without_a_date_gets_one_with_its_next_call(world) -> None:
    """E865: nothing is earlier than no date, so while the monthly task did not run such a
    policy added every month to the one before. What it had counts on: its month is not
    known."""
    await _set(world, tokens_used_this_month=950, budget_reset_at=None)
    before = datetime.now(UTC) - timedelta(minutes=1)

    async with CelerySessionLocal() as db:
        await governance.record_token_usage(db, world.org, 30)
        await db.commit()

    assert await _shown(world) == {980}
    async with CelerySessionLocal() as db:
        counted_from = await db.scalar(
            select(OrgLLMPolicy.budget_reset_at).where(OrgLLMPolicy.organization_id == world.org)
        )
    assert counted_from is not None and counted_from >= before


async def test_a_count_from_a_clock_that_was_ahead_still_counts(world, monkeypatch) -> None:
    """E865: the pages showed 0 and the limit let calls past, while each call was added to
    the count all the same."""
    monkeypatch.setattr(event_bus, "_redis", None)
    ahead = datetime.now(UTC) + timedelta(days=40)
    await _set(world, monthly_token_budget=1000, tokens_used_this_month=950)
    await _set(world, budget_reset_at=ahead)

    assert await _shown(world) == {950}
    async with CelerySessionLocal() as db:
        with pytest.raises(LLMBudgetExceededError):
            await governance.check_token_budget(db, world.org, estimated_tokens=100)


async def test_a_new_policy_says_since_when_it_counts(world) -> None:
    """E865: without it, the first month's tokens could not be told from the next one's."""
    async with CelerySessionLocal() as db:
        await db.execute(delete(OrgLLMPolicy).where(OrgLLMPolicy.organization_id == world.org))
        row = await ai_api._get_or_create_org_policy(db, world.org)
        assert row.budget_reset_at is not None
        await db.rollback()


def test_every_refusal_of_the_gate_is_known() -> None:
    from app.modules.ai import governance as module

    raised = {
        kind
        for name, kind in vars(module).items()
        if name.startswith("LLM") and isinstance(kind, type) and issubclass(kind, Exception)
    }
    assert raised == set(module.LLM_REFUSALS)


async def test_a_failed_call_of_a_rule_stays_on_record(world, monkeypatch) -> None:
    """E565: the action's session ends without a commit when the provider fails, and the
    record of the failed call went with it."""
    provider = SimpleNamespace(
        chat=AsyncMock(side_effect=RuntimeError("503 from the provider")), close=AsyncMock()
    )
    monkeypatch.setattr(AIChatService, "_get_provider", AsyncMock(return_value=provider))
    with pytest.raises(RuntimeError):
        async with CelerySessionLocal() as db:
            await governance.execute_structured(
                db, world.org, LLMOperation.SUMMARIZE, {"text": "x"}, provider_id="ollama"
            )
    (call,) = await _calls(world)
    assert (call.provider, call.operation, call.success) == ("ollama", "summarize", False)
    assert "503" in (call.error or "")
