# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An SLA policy, a correlation rule and a scan schedule go on after their author lost
access, and their replies say so (E1374, decided 2026-12-26): they belong to the
organization and must not stop unnoticed. Saved again by somebody who may, they say
nothing any more."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.api.v1.endpoints import agent_schedules, correlation, sla
from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
from app.models.agents import AgentSchedule
from app.models.core import Site, UserSiteAccess
from app.models.correlation import CorrelationRule
from app.models.sla import SLAPolicy
from app.schemas.correlation import CorrelationRuleUpdate
from app.schemas.sla import SLAPolicyUpdate
from tests.account_helpers import account, organization

ROLE = {"sla policy": "site_admin", "correlation rule": "org_admin", "scan schedule": "org_admin"}
KINDS = list(ROLE)


@pytest.fixture
async def estate(db_session, monkeypatch) -> SimpleNamespace:
    org = await organization(db_session)
    sites = [
        Site(id=uuid4(), organization_id=org.id, name=name, slug=f"{name}-{uuid4().hex[:8]}")
        for name in ("north", "south")
    ]
    db_session.add_all(sites)
    admin = await account(db_session, org, role="org_admin")
    await db_session.flush()

    async def no_push(*_args: Any, **_kw: Any) -> None:
        return None

    monkeypatch.setattr(agent_schedules, "push_schedules_to_agents", no_push)
    return SimpleNamespace(
        db=db_session,
        org=org,
        north=sites[0],
        south=sites[1],
        admin=CurrentUser(admin, DEFAULT_ROLE_PERMISSIONS["org_admin"], accessible_site_ids=set()),
    )


async def _made(estate: Any, kind: str, author: Any, **fields: Any) -> Any:
    common = {"organization_id": estate.org.id, "name": "Night", "created_by": author}
    if kind == "sla policy":
        common |= {"scope": "site", "scope_id": estate.north.id, "thresholds": {}}
        row: Any = SLAPolicy(**(common | fields))
    elif kind == "correlation rule":
        row = CorrelationRule(**(common | {"event_patterns": [], "scope": "site"} | fields))
    else:
        row = AgentSchedule(**(common | {"site_id": estate.north.id, "cron": "0 3 * * *"} | fields))
    estate.db.add(row)
    await estate.db.commit()
    return row


async def _listed(estate: Any, kind: str) -> list[Any]:
    """What the page's list says of each: whether its author has lost access."""
    db, admin = estate.db, estate.admin
    if kind == "sla policy":
        reply = await sla.list_sla_policies(None, None, None, 50, 0, db, admin)
        return [p.author_lost_access for p in reply.policies]
    if kind == "correlation rule":
        reply = await correlation.list_correlation_rules(None, db, admin)
        return [r.author_lost_access for r in reply.rules]
    rows = await agent_schedules.list_schedules(db, admin, None, None)
    return [r.author_lost_access for r in rows]


async def _saved_again(estate: Any, kind: str, row: Any) -> None:
    db, admin = estate.db, estate.admin
    if kind == "sla policy":
        await sla.update_sla_policy(row.id, SLAPolicyUpdate(description="kept"), db, admin)
    elif kind == "correlation rule":
        edit = CorrelationRuleUpdate(description="kept")
        await correlation.update_correlation_rule(row.id, edit, db, admin)
    else:
        edit = agent_schedules.AgentScheduleIn(name="Night", cron="0 4 * * *")
        await agent_schedules.update_schedule_endpoint(row.id, edit, db, admin)


@pytest.mark.parametrize("kind", KINDS)
async def test_an_author_who_still_may_is_not_mentioned(estate, kind) -> None:
    author = await account(estate.db, estate.org, role=ROLE[kind])
    await _made(estate, kind, author.id)

    assert await _listed(estate, kind) == [False]


@pytest.mark.parametrize("kind", KINDS)
async def test_one_without_a_known_author_has_not_lost_it(estate, kind) -> None:
    await _made(estate, kind, None)

    assert await _listed(estate, kind) == [False]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("lost", ["disabled", "deleted", "a viewer now", "never known"])
async def test_an_author_who_lost_access_is_shown_until_it_is_saved_again(
    estate, kind, lost
) -> None:
    author = await account(estate.db, estate.org, role=ROLE[kind])
    row = await _made(estate, kind, uuid4() if lost == "never known" else author.id)
    if lost == "disabled":
        author.is_active = False
    elif lost == "deleted":
        author.deleted_at = row.created_at
    elif lost == "a viewer now":
        author.role = "viewer"
    await estate.db.commit()

    assert await _listed(estate, kind) == [True]

    await _saved_again(estate, kind, row)
    assert row.updated_by == estate.admin.id
    assert await _listed(estate, kind) == [False]


@pytest.mark.parametrize(
    ("site", "level", "shown"),
    [("north", "write", False), ("north", "read", True), ("south", "write", True)],
)
@pytest.mark.parametrize("kind", ["sla policy", "scan schedule"])
async def test_the_author_s_grants_count_as_for_an_edit(
    estate, monkeypatch, kind, site, level, shown
) -> None:
    # Only administrators, who have no site limit, may write schedules today. The check
    # of an edit asks for the site all the same, and so does this.
    rights = [*DEFAULT_ROLE_PERMISSIONS["site_admin"], "discovery:write"]
    monkeypatch.setitem(DEFAULT_ROLE_PERMISSIONS, "site_admin", rights)
    author = await account(estate.db, estate.org, role="site_admin")
    granted = getattr(estate, site).id
    estate.db.add(UserSiteAccess(user_id=author.id, site_id=granted, access_level=level))
    await _made(estate, kind, author.id)

    assert await _listed(estate, kind) == [shown]


async def test_what_covers_the_organization_needs_an_author_without_a_site_limit(estate) -> None:
    author = await account(estate.db, estate.org, role="site_admin")
    estate.db.add(
        UserSiteAccess(user_id=author.id, site_id=estate.north.id, access_level="write")
    )
    await _made(estate, "sla policy", author.id, scope="organization", scope_id=None)
    await _made(estate, "correlation rule", author.id)

    assert await _listed(estate, "sla policy") == [True]
    assert await _listed(estate, "correlation rule") == [True]


async def test_a_super_administrator_of_another_organization_still_may(estate) -> None:
    other = await organization(estate.db)
    author = await account(estate.db, other, role="super_admin")
    for kind in KINDS:
        await _made(estate, kind, author.id)
        assert await _listed(estate, kind) == [False]


async def test_a_single_policy_and_rule_say_it_too(estate) -> None:
    author = await account(estate.db, estate.org, role="viewer")
    policy = await _made(
        estate, "sla policy", author.id, status="active", current_compliance_percent=12.0
    )
    rule = await _made(estate, "correlation rule", author.id)

    shown = await sla.get_sla_policy(policy.id, estate.db, estate.admin)
    assert sla.SLAPolicyResponse.model_validate(shown).author_lost_access is True
    read = await correlation.get_correlation_rule(rule.id, estate.db, estate.admin)
    assert correlation.CorrelationRuleResponse.model_validate(read).author_lost_access is True

    summary = await sla.get_compliance_summary(None, estate.db, estate.admin)
    worst = sla.SLAComplianceSummary.model_validate(summary).worst_policy
    assert worst is not None and worst.author_lost_access is True
