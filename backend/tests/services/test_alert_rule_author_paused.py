# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An alert rule acts with what its author can do now; one they cannot is paused (G05-4).

The worker evaluated and notified with the sites a rule's author could reach when it
was saved, after they were deactivated, demoted or lost a site's grant.
Project decision 2026-12-16, option (a): such a rule is not
evaluated, and the reply says why (``paused_reason``) until an administrator saves it
again. A rule no one authored is not paused.
"""

from __future__ import annotations

from uuid import uuid4

import pytest_asyncio
from sqlalchemy import delete, update

from app.api.v1.endpoints.alert_rules import _shown
from app.db.session import CelerySessionLocal
from app.models.alert_rules import Alert, AlertRule, AlertStatus
from app.models.core import Site, User, UserSiteAccess
from app.schemas.alert_rules import AlertRuleResponse
from app.services.alert_rules import AlertRuleService
from tests.services.test_alert_auto_resolve import _alert, _status
from tests.services.test_alert_rules_cadence_and_duration import (  # noqa: F401
    _evaluate,
    _rule,
    events_table,
    fleet,
)


@pytest_asyncio.fixture
async def people(fleet, events_table):  # noqa: F811
    """Users of the fleet's organization, and a second site, removed after."""
    other = uuid4()
    made: list = []
    async with CelerySessionLocal() as db:
        db.add(
            Site(id=other, name="Other site", slug="oth-" + other.hex, organization_id=fleet["org"])
        )
        await db.commit()

    async def user(role: str, *, sites=(), active: bool = True, level: str = "write"):
        uid = uuid4()
        async with CelerySessionLocal() as db:
            db.add(
                User(
                    id=uid,
                    email=f"{uid.hex[:10]}@example.com",
                    username=uid.hex[:10],
                    full_name="Author",
                    hashed_password="x",
                    role=role,
                    is_active=active,
                    is_verified=True,
                    organization_id=fleet["org"],
                    auth_provider="local",
                )
            )
            await db.flush()
            for site in sites:
                db.add(UserSiteAccess(user_id=uid, site_id=site, access_level=level))
            await db.commit()
        made.append(uid)
        return uid

    try:
        yield {"user": user, "other": other}
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(Alert).where(Alert.organization_id == fleet["org"]))
            await db.execute(delete(AlertRule).where(AlertRule.organization_id == fleet["org"]))
            await db.execute(delete(UserSiteAccess).where(UserSiteAccess.user_id.in_(made)))
            await db.execute(delete(User).where(User.id.in_(made)))
            await db.execute(delete(Site).where(Site.id == other))
            await db.commit()


async def _paused(rule) -> tuple[str | None, str | None, str | None]:
    """The reply's code, site name and English text."""
    async with CelerySessionLocal() as db:
        # Read as stored now (a merge would write the test's stale copy over it).
        (held,) = await _shown(db, [await db.get(AlertRule, rule.id)])
        reply = AlertRuleResponse.model_validate(held)
        return reply.paused_reason_code, reply.paused_site_name, reply.paused_reason


RUNS = (None, None, None)


async def test_a_rule_whose_author_lost_its_site_is_paused_until_an_admin_saves_it(
    fleet,  # noqa: F811
    people,
) -> None:
    author = await people["user"]("site_admin", sites=[fleet["site"]])
    rule = await _rule(fleet, scope="site", scope_ids=[str(fleet["site"])], created_by=author)
    assert await _paused(rule) == RUNS
    assert (await _evaluate(fleet))["rules_evaluated"] == 1

    # The author keeps another site only: the rule's site is no longer theirs.
    async with CelerySessionLocal() as db:
        await db.execute(
            update(UserSiteAccess)
            .where(UserSiteAccess.user_id == author)
            .values(site_id=people["other"])
        )
        await db.commit()

    assert await _paused(rule) == (
        "author_lacks_site",
        "Threshold site",
        "its author can no longer edit rules for site Threshold site",
    )
    assert (await _evaluate(fleet))["rules_evaluated"] == 0

    admin = await people["user"]("org_admin")
    async with CelerySessionLocal() as db:
        await AlertRuleService(db).update_rule(rule.id, {"name": "kept"}, updated_by=admin)
        await db.commit()
    assert await _paused(rule) == RUNS
    assert (await _evaluate(fleet))["rules_evaluated"] == 1


async def test_a_deactivated_author_pauses_the_rule(fleet, people) -> None:  # noqa: F811
    author = await people["user"]("org_admin", active=False)
    rule = await _rule(fleet, created_by=author)

    assert await _paused(rule) == (
        "author_cannot_edit",
        None,
        "its author can no longer edit alert rules",
    )
    assert (await _evaluate(fleet))["rules_evaluated"] == 0


async def test_an_author_demoted_to_viewer_pauses_the_rule(fleet, people) -> None:  # noqa: F811
    author = await people["user"]("viewer")
    rule = await _rule(fleet, created_by=author)

    assert await _paused(rule) == (
        "author_cannot_edit",
        None,
        "its author can no longer edit alert rules",
    )


async def test_an_org_wide_rule_of_an_author_now_site_limited_is_paused(
    fleet,  # noqa: F811
    people,
) -> None:
    author = await people["user"]("site_admin", sites=[people["other"]])
    rule = await _rule(fleet, scope="organization", created_by=author)

    assert await _paused(rule) == (
        "author_lacks_all_sites",
        None,
        "its author can no longer edit rules for every site",
    )


async def test_a_rule_no_one_authored_runs(fleet, people) -> None:  # noqa: F811
    rule = await _rule(fleet)

    assert await _paused(rule) == RUNS
    assert (await _evaluate(fleet))["rules_evaluated"] == 1


async def test_an_author_whose_grant_only_reads_the_site_pauses_the_rule(
    fleet,  # noqa: F811
    people,
) -> None:
    """A read grant sees its site and changes nothing there, as the Alert Rules page
    holds the author's edit to."""
    author = await people["user"]("site_admin", sites=[fleet["site"]], level="read")
    rule = await _rule(fleet, scope="site", scope_ids=[str(fleet["site"])], created_by=author)

    assert (await _paused(rule))[:2] == ("author_lacks_site", "Threshold site")
    assert (await _evaluate(fleet))["rules_evaluated"] == 0


async def test_the_author_is_read_in_the_worker_s_own_session(
    fleet,  # noqa: F811
    people,
    monkeypatch,
) -> None:
    """A pooled session of the API's failed in a worker's fresh event loop, and the
    failure read as a denial paused a rule that was fine."""
    import app.db.session as sessions

    def _no_pooled_session(*_args, **_kw):
        raise RuntimeError("the API's pool is not this loop's")

    monkeypatch.setattr(sessions, "async_session_factory", _no_pooled_session)
    author = await people["user"]("org_admin")
    rule = await _rule(fleet, created_by=author)

    assert await _paused(rule) == RUNS
    assert (await _evaluate(fleet))["rules_evaluated"] == 1


async def test_a_paused_rule_s_alerts_are_not_auto_resolved(fleet, people) -> None:  # noqa: F811
    """A resolution sends its rule's notification: a paused rule's alerts stay as they
    are until an administrator saves it again."""
    kept = await _rule(fleet, created_by=await people["user"]("org_admin"), auto_resolve=True)
    paused = await _rule(
        fleet, created_by=await people["user"]("org_admin", active=False), auto_resolve=True
    )
    resolves = await _alert(fleet["org"], kept, quiet_for=960)
    stays = await _alert(fleet["org"], paused, quiet_for=960)

    async with CelerySessionLocal() as db:
        assert await AlertRuleService(db).auto_resolve_alerts(fleet["org"]) == 1
        await db.commit()

    assert await _status(resolves) == AlertStatus.RESOLVED
    assert await _status(stays) == AlertStatus.FIRING
