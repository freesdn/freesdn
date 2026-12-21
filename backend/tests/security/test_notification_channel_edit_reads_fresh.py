# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""S9b: an edit checks its masks against the channels as committed, under the row lock.

Correlation rules, SLA policies, agents and agent schedules compared the masks an edit
sent back with the copy of the record their request had read. Two editors that
overlapped both passed: the second, which opened the hidden webhook address the first
then replaced, put the old one back (a lost update). The stored channels are now read
under the row lock as committed: the second editor waits for the first and gets 409.

Each case loads the record (the request's copy), lets another editor's change reach the
database underneath it, then sends the edit that opened the old value.
"""

from __future__ import annotations

import hashlib
from typing import Any
from uuid import uuid4

import pytest
import sqlalchemy as sa
from fastapi import HTTPException

from app.api.v1.endpoints import agent_schedules as schedules_api
from app.api.v1.endpoints import agents as agents_api
from app.api.v1.endpoints import correlation as correlation_api
from app.api.v1.endpoints import sla as sla_api
from app.api.v1.endpoints.agent_schedules import AgentScheduleIn
from app.core.channel_secrets import (
    HIDDEN_SETTING_CHANGED,
    open_channels,
    stored_channels_held,
)
from app.db.session import CelerySessionLocal
from app.models.agents import AgentSchedule, RemoteAgent
from app.models.correlation import CorrelationRule
from app.models.sla import SLAPolicy
from app.schemas.agents import AgentUpdateRequest
from app.schemas.correlation import (
    CorrelationRuleCreate,
    CorrelationRuleResponse,
    CorrelationRuleUpdate,
)
from app.schemas.sla import SLAPolicyCreate, SLAPolicyResponse, SLAPolicyUpdate
from tests.security.test_notification_channel_secrets_elsewhere import (
    CHANNELS,
    _opened_and_edited,
    world,  # noqa: F401
)
from tests.services.test_threshold_rules_read_metrics import fleet  # noqa: F401

#: What another editor saved meanwhile: the hidden webhook address replaced.
REPLACED = {**CHANNELS, "webhook": {**CHANNELS["webhook"], "url": "https://hooks.example.test/b"}}


async def _saved_underneath(db: Any, model: Any, row_id: Any) -> None:
    """Another editor's committed change, as the database has it, while this session
    keeps the copy it read (as a request that read before that commit does). Saved
    through the API, the copy is sealed (R22): compared opened."""
    copy = await db.get(model, row_id)
    assert open_channels(copy.notification_channels) == CHANNELS
    await db.execute(
        sa.update(model)
        .where(model.id == row_id)
        .values(notification_channels=REPLACED)
        .execution_options(synchronize_session=False)
    )
    assert open_channels(copy.notification_channels) == CHANNELS, "the old copy"


async def _stored(db: Any, model: Any, row_id: Any) -> Any:
    statement = sa.select(model.notification_channels).where(model.id == row_id)
    return (await db.execute(statement)).scalar_one()


def _conflict(exc: pytest.ExceptionInfo[HTTPException]) -> None:
    assert (exc.value.status_code, exc.value.detail) == (409, HIDDEN_SETTING_CHANGED)


async def test_a_correlation_rule_edit_over_another_s_save_conflicts(db_session, world) -> None:  # noqa: F811
    user = world["user"]
    created = await correlation_api.create_correlation_rule(
        CorrelationRuleCreate(
            name="s9b race",
            event_patterns=[{"event_type": "camera.*", "min_count": 1}],
            notification_channels=CHANNELS,
        ),
        db=db_session,
        user=user,
    )
    _opened, sent = _opened_and_edited(
        CorrelationRuleResponse.model_validate(created).notification_channels
    )
    await _saved_underneath(db_session, CorrelationRule, created.id)

    with pytest.raises(HTTPException) as exc:
        await correlation_api.update_correlation_rule(
            created.id, CorrelationRuleUpdate(notification_channels=sent), db=db_session, user=user
        )

    _conflict(exc)
    assert await _stored(db_session, CorrelationRule, created.id) == REPLACED


async def test_an_sla_policy_edit_over_another_s_save_conflicts(db_session, world) -> None:  # noqa: F811
    user, site = world["user"], world["site"]
    created = await sla_api.create_sla_policy(
        body=SLAPolicyCreate(
            name="s9b race",
            scope="site",
            scope_id=site.id,
            thresholds={"health_score_min": 80},
            notification_channels=CHANNELS,
        ),
        db=db_session,
        user=user,
    )
    _opened, sent = _opened_and_edited(
        SLAPolicyResponse.model_validate(created).notification_channels
    )
    await _saved_underneath(db_session, SLAPolicy, created.id)

    with pytest.raises(HTTPException) as exc:
        await sla_api.update_sla_policy(
            policy_id=created.id,
            body=SLAPolicyUpdate(notification_channels=sent),
            db=db_session,
            user=user,
        )

    _conflict(exc)
    assert await _stored(db_session, SLAPolicy, created.id) == REPLACED


async def test_an_agent_schedule_edit_over_another_s_save_conflicts(db_session, world) -> None:  # noqa: F811
    user, site = world["user"], world["site"]
    created = await schedules_api.create_schedule(
        AgentScheduleIn(name="s9b race", cron="0 3 * * *", notification_channels=CHANNELS),
        site.id,
        db_session,
        user,
    )
    _opened, sent = _opened_and_edited(created.notification_channels)
    await _saved_underneath(db_session, AgentSchedule, created.id)

    with pytest.raises(HTTPException) as exc:
        await schedules_api.update_schedule_endpoint(
            created.id,
            AgentScheduleIn(name="s9b race", cron="0 3 * * *", notification_channels=sent),
            db_session,
            user,
        )

    _conflict(exc)
    assert await _stored(db_session, AgentSchedule, created.id) == REPLACED


async def test_an_agent_edit_over_another_s_save_conflicts(db_session, world) -> None:  # noqa: F811
    user, site = world["user"], world["site"]
    agent = RemoteAgent(
        id=uuid4(),
        agent_key=hashlib.sha256(uuid4().bytes).hexdigest(),
        name="s9b race agent",
        site_id=site.id,
        organization_id=site.organization_id,
        is_enabled=True,
        is_approved=True,
        notification_channels=CHANNELS,
    )
    db_session.add(agent)
    await db_session.flush()
    await db_session.refresh(agent)
    _opened, sent = _opened_and_edited(agents_api._agent_to_response(agent).notification_channels)
    await _saved_underneath(db_session, RemoteAgent, agent.id)

    with pytest.raises(HTTPException) as exc:
        await agents_api.update_agent(
            agent.id,
            AgentUpdateRequest(notification_channels=sent),
            current_user=user,
            session=db_session,
        )

    _conflict(exc)
    assert await _stored(db_session, RemoteAgent, agent.id) == REPLACED


async def test_the_read_holds_the_row_until_the_edit_ends(fleet) -> None:  # noqa: F811
    """A second edit's read waits: while one holds the row, a lock on it is refused."""
    rule_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(
            CorrelationRule(
                id=rule_id,
                organization_id=fleet["org"],
                name="s9b lock",
                event_patterns=[{"event_type": "camera.*", "min_count": 1}],
                notification_channels=CHANNELS,
            )
        )
        await db.commit()
    try:
        async with CelerySessionLocal() as first, CelerySessionLocal() as second:
            assert await stored_channels_held(first, CorrelationRule, rule_id) == CHANNELS
            with pytest.raises(sa.exc.DBAPIError):
                await second.execute(
                    sa.select(CorrelationRule.id)
                    .where(CorrelationRule.id == rule_id)
                    .with_for_update(nowait=True)
                )
            await second.rollback()
            await first.rollback()
            async with CelerySessionLocal() as third:
                held = await third.execute(
                    sa.select(CorrelationRule.id)
                    .where(CorrelationRule.id == rule_id)
                    .with_for_update(nowait=True)
                )
                assert held.scalar_one() == rule_id, "free once the first edit ended"
                await third.rollback()
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(sa.delete(CorrelationRule).where(CorrelationRule.id == rule_id))
            await db.commit()
