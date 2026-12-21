"""S9b: correlation rules, SLA policies, agents and agent schedules returned their
notification channels as stored, webhook URLs, signing secrets and headers included,
to every reader (event:read, config:read, agent:read, discovery:run). As alert rules
(S9): the reply hides them; an edit that sends back what it opened keeps them; the
placeholder with nothing stored behind it is refused (422) and never stored. Since
R22 what an edit stores is sealed, and read here opened. Real PostgreSQL through the
``db_session`` fixture."""

from __future__ import annotations

import hashlib
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import agent_schedules as schedules_api
from app.api.v1.endpoints import agents as agents_api
from app.api.v1.endpoints import correlation as correlation_api
from app.api.v1.endpoints import sla as sla_api
from app.api.v1.endpoints.agent_schedules import AgentScheduleIn, AgentScheduleResponse
from app.core.channel_secrets import (
    HIDDEN_SETTING_CHANGED,
    HIDDEN_SETTING_MOVED,
    HIDDEN_SETTING_UNKNOWN,
    MASK,
    is_mask,
    open_channels,
)
from app.core.dependencies import CurrentUser
from app.models.agents import AgentSchedule, RemoteAgent
from app.models.core import Organization, Site, User
from app.models.correlation import CorrelationRule
from app.models.sla import SLAPolicy
from app.schemas.agents import AgentUpdateRequest
from app.schemas.correlation import (
    CorrelationRuleCreate,
    CorrelationRuleResponse,
    CorrelationRuleUpdate,
)
from app.schemas.sla import SLAPolicyCreate, SLAPolicyResponse, SLAPolicyUpdate

HOOK = "https://hooks.slack.com/services/T000/B000/abcdefghijklmnop"
CHANNELS = {
    "email": {"enabled": True, "recipients": "ops@example.com"},
    "slack": {"enabled": True, "channel": "#noc"},
    "webhook": {
        "enabled": True,
        "url": HOOK,
        "secret": "s3cr3t-signing",
        "headers": '{"Authorization": "Bearer tok-123"}',
    },
}
SECRETS = ("hooks.slack.com", "s3cr3t", "tok-123")
EDITED = {**CHANNELS, "slack": {"enabled": True, "channel": "#alerts"}}


def _leaks(value: object) -> list[str]:
    text = repr(value)
    return [s for s in SECRETS if s in text]


def _opened_stored(row: Any) -> Any:
    """A record's stored settings, sealed (R22), opened as written."""
    stored = row.notification_channels
    assert _leaks(stored) == [] and "://" not in repr(stored), "stored in plain text"
    return open_channels(stored)


def _opened_and_edited(reply_channels: dict) -> tuple[dict, dict]:
    """What an editor opened, and what it sends back with the Slack channel changed."""
    assert _leaks(reply_channels) == [], "the reply showed a secret"
    assert is_mask(reply_channels["webhook"]["url"])
    return reply_channels, {**reply_channels, "slack": {"enabled": True, "channel": "#alerts"}}


def _refused(exc: pytest.ExceptionInfo[HTTPException]) -> None:
    assert (exc.value.status_code, exc.value.detail) == (422, HIDDEN_SETTING_UNKNOWN)


@pytest.fixture
async def world(db_session, monkeypatch):
    monkeypatch.setattr(sla_api, "_emit_sla_policy_event", AsyncMock())
    monkeypatch.setattr(schedules_api, "push_schedules_to_agents", AsyncMock())
    org = Organization(id=uuid4(), name="s9b", slug="s9b-" + uuid4().hex[:10])
    db_session.add(org)
    await db_session.flush()
    site = Site(id=uuid4(), organization_id=org.id, name="Main", slug="m-" + uuid4().hex[:8])
    user = User(
        id=uuid4(),
        username="s9b-" + uuid4().hex[:8],
        email=uuid4().hex[:10] + "@s9b.example.test",
        hashed_password="synthetic",
        role="org_admin",
        organization_id=org.id,
        is_active=True,
    )
    db_session.add_all([site, user])
    await db_session.flush()
    return {"site": site, "user": CurrentUser(user=user, permissions=["*"], scoped=False)}


async def test_a_correlation_rule_hides_its_secrets_and_an_edit_keeps_them(db_session, world):
    user = world["user"]
    created = await correlation_api.create_correlation_rule(
        CorrelationRuleCreate(
            name="s9b rule",
            event_patterns=[{"event_type": "camera.*", "min_count": 1}],
            notification_channels=CHANNELS,
        ),
        db=db_session,
        user=user,
    )
    opened, sent = _opened_and_edited(
        CorrelationRuleResponse.model_validate(created).notification_channels
    )

    updated = await correlation_api.update_correlation_rule(
        created.id, CorrelationRuleUpdate(notification_channels=sent), db=db_session, user=user
    )

    assert _leaks(CorrelationRuleResponse.model_validate(updated).model_dump()) == []
    assert _opened_stored(await db_session.get(CorrelationRule, created.id)) == EDITED
    with pytest.raises(HTTPException) as exc:
        await correlation_api.update_correlation_rule(
            created.id,
            CorrelationRuleUpdate(notification_channels={**sent, "sms": {"to": MASK}}),
            db=db_session,
            user=user,
        )
    _refused(exc)
    with pytest.raises(HTTPException) as exc:
        await correlation_api.create_correlation_rule(
            CorrelationRuleCreate(
                name="s9b copy",
                event_patterns=[{"event_type": "camera.*", "min_count": 1}],
                notification_channels=opened,
            ),
            db=db_session,
            user=user,
        )
    _refused(exc)
    assert _opened_stored(await db_session.get(CorrelationRule, created.id)) == EDITED


async def test_a_removed_target_keeps_no_other_targets_secret(db_session, world):
    """a correlation rule with two webhook targets; the editor
    removed the first, and the second was stored with the first one's URL. Now a mask
    sent back anywhere but its own place is refused."""
    user = world["user"]
    two = {"targets": [{"url": "https://one.example.com/a"}, {"url": "https://two.example.com/b"}]}
    created = await correlation_api.create_correlation_rule(
        CorrelationRuleCreate(
            name="s9b targets",
            event_patterns=[{"event_type": "camera.*", "min_count": 1}],
            notification_channels={"webhook": two},
        ),
        db=db_session,
        user=user,
    )
    opened = CorrelationRuleResponse.model_validate(created).notification_channels
    first, second = opened["webhook"]["targets"]

    for moved in (
        {"webhook": {"targets": [second]}},  # the first removed
        {"webhook": {"targets": [second, first]}},
        {"webhook": opened["webhook"], "slack": {"channel": first["url"]}},
    ):
        with pytest.raises(HTTPException) as refused:
            await correlation_api.update_correlation_rule(
                created.id,
                CorrelationRuleUpdate(notification_channels=moved),
                db=db_session,
                user=user,
            )
        assert (refused.value.status_code, refused.value.detail) == (422, HIDDEN_SETTING_MOVED)
    await db_session.refresh(created)
    assert _opened_stored(created) == {"webhook": two}

    await correlation_api.update_correlation_rule(
        created.id,
        CorrelationRuleUpdate(notification_channels={"webhook": {"targets": [first]}}),
        db=db_session,
        user=user,
    )
    stored = _opened_stored(await db_session.get(CorrelationRule, created.id))
    assert stored == {"webhook": {"targets": [{"url": "https://one.example.com/a"}]}}
    # The second target's mask names no value stored now: a conflict, nothing stored.
    with pytest.raises(HTTPException) as exc:
        await correlation_api.update_correlation_rule(
            created.id,
            CorrelationRuleUpdate(notification_channels=opened),
            db=db_session,
            user=user,
        )
    assert (exc.value.status_code, exc.value.detail) == (409, HIDDEN_SETTING_CHANGED)


async def test_an_sla_policy_hides_its_secrets_and_an_edit_keeps_them(db_session, world):
    user, site = world["user"], world["site"]
    created = await sla_api.create_sla_policy(
        body=SLAPolicyCreate(
            name="s9b health",
            scope="site",
            scope_id=site.id,
            thresholds={"health_score_min": 80},
            notification_channels=CHANNELS,
        ),
        db=db_session,
        user=user,
    )
    opened, sent = _opened_and_edited(
        SLAPolicyResponse.model_validate(created).notification_channels
    )

    updated = await sla_api.update_sla_policy(
        policy_id=created.id,
        body=SLAPolicyUpdate(notification_channels=sent),
        db=db_session,
        user=user,
    )

    assert _leaks(SLAPolicyResponse.model_validate(updated).model_dump()) == []
    assert _opened_stored(await db_session.get(SLAPolicy, created.id)) == EDITED
    with pytest.raises(HTTPException) as exc:
        await sla_api.update_sla_policy(
            policy_id=created.id,
            body=SLAPolicyUpdate(notification_channels={**sent, "sms": {"to": MASK}}),
            db=db_session,
            user=user,
        )
    _refused(exc)
    with pytest.raises(HTTPException) as exc:
        await sla_api.create_sla_policy(
            body=SLAPolicyCreate(
                name="s9b copy",
                scope="site",
                scope_id=site.id,
                thresholds={"health_score_min": 80},
                notification_channels=opened,
            ),
            db=db_session,
            user=user,
        )
    _refused(exc)


async def test_an_agent_hides_its_secrets_and_an_edit_keeps_them(db_session, world):
    user, site = world["user"], world["site"]
    agent = RemoteAgent(
        id=uuid4(),
        agent_key=hashlib.sha256(uuid4().bytes).hexdigest(),
        name="s9b agent",
        site_id=site.id,
        organization_id=site.organization_id,
        is_enabled=True,
        is_approved=True,
        notification_channels=CHANNELS,
    )
    db_session.add(agent)
    await db_session.flush()
    await db_session.refresh(agent)  # its site and owner, as a read loads them
    _opened, sent = _opened_and_edited(agents_api._agent_to_response(agent).notification_channels)

    updated = await agents_api.update_agent(
        agent.id,
        AgentUpdateRequest(notification_channels=sent),
        current_user=user,
        session=db_session,
    )

    assert _leaks(updated.model_dump()) == []
    assert _opened_stored(await db_session.get(RemoteAgent, agent.id)) == EDITED
    with pytest.raises(HTTPException) as exc:
        await agents_api.update_agent(
            agent.id,
            AgentUpdateRequest(notification_channels={**sent, "sms": {"to": MASK}}),
            current_user=user,
            session=db_session,
        )
    _refused(exc)
    assert _opened_stored(await db_session.get(RemoteAgent, agent.id)) == EDITED


async def test_an_agent_schedule_hides_its_secrets_and_an_edit_keeps_them(db_session, world):
    user, site = world["user"], world["site"]
    created = await schedules_api.create_schedule(
        AgentScheduleIn(name="s9b nightly", cron="0 3 * * *", notification_channels=CHANNELS),
        site.id,
        db_session,
        user,
    )
    listed = await schedules_api.list_schedules(db_session, user, site_id=site.id, agent_id=None)
    assert _leaks([s.model_dump() for s in listed]) == []
    opened, sent = _opened_and_edited(created.notification_channels)

    updated = await schedules_api.update_schedule_endpoint(
        created.id,
        AgentScheduleIn(name="s9b nightly", cron="0 3 * * *", notification_channels=sent),
        db_session,
        user,
    )

    assert _leaks(AgentScheduleResponse.model_validate(updated).model_dump()) == []
    assert _opened_stored(await db_session.get(AgentSchedule, created.id)) == EDITED
    with pytest.raises(HTTPException) as exc:
        await schedules_api.update_schedule_endpoint(
            created.id,
            AgentScheduleIn(
                name="s9b nightly",
                cron="0 3 * * *",
                notification_channels={**sent, "sms": {"to": MASK}},
            ),
            db_session,
            user,
        )
    _refused(exc)
    with pytest.raises(HTTPException) as exc:
        await schedules_api.create_schedule(
            AgentScheduleIn(name="s9b copy", cron="0 4 * * *", notification_channels=opened),
            site.id,
            db_session,
            user,
        )
    _refused(exc)
