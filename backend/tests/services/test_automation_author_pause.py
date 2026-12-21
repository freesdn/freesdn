# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""SORT row 92: an automation rule acts as its author, whoever saved it last.

It went on acting after that author was deactivated, deleted, demoted or moved to
another organization. Such a rule is now paused: no event starts it, a manual run is
refused (409), and the Automation page says why, until an administrator saves it again
and so takes it over. A rule no one authored (sample data, an import) is not paused.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import automation as automation_routes
from app.core.dependencies import is_unscoped_org_admin, is_unscoped_superuser
from app.models.automation import AutomationRuleRecord
from app.models.core import Organization, User, UserRole
from app.services.automation import (
    AUTHOR_CANNOT_EDIT,
    AUTOMATION_EDITOR_ROLES,
    AutomationEngine,
    AutomationService,
    RuleAuthorCannotEditError,
    _PersistentAutomationEngine,
)


@pytest_asyncio.fixture
async def org(db_session: AsyncSession) -> Organization:
    row = Organization(name="Automation authors", slug="automation-authors-" + uuid4().hex)
    db_session.add(row)
    await db_session.flush()
    return row


async def _user(db: AsyncSession, org_id: Any, role: str, **extra: Any) -> User:
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:10]}@example.com",
        username="author-" + uuid4().hex[:12],
        organization_id=org_id,
        role=role,
        hashed_password="x",
        **{"is_active": True, **extra},
    )
    db.add(user)
    await db.flush()
    return user


async def _rule(db: AsyncSession, org_id: Any, name: str, **authors: Any) -> AutomationRuleRecord:
    record = AutomationRuleRecord(
        id=uuid4(),
        organization_id=org_id,
        name=name,
        trigger_type="event",
        trigger_config={"event_pattern": "device.*"},
        actions=[],
        status="active",
        priority=0,
        cooldown_seconds=0,
        max_triggers_per_hour=100,
        **authors,
    )
    db.add(record)
    await db.flush()
    return record


@pytest_asyncio.fixture
async def rules(db_session: AsyncSession, org: Organization) -> dict[str, AutomationRuleRecord]:
    elsewhere = Organization(name="Elsewhere", slug="elsewhere-" + uuid4().hex)
    db_session.add(elsewhere)
    await db_session.flush()
    admin = await _user(db_session, org.id, "org_admin")
    inactive = await _user(db_session, org.id, "org_admin", is_active=False)
    deleted = await _user(db_session, org.id, "org_admin", deleted_at=datetime.now(UTC))
    demoted = await _user(db_session, org.id, "operator")
    moved = await _user(db_session, elsewhere.id, "org_admin")
    platform = await _user(db_session, elsewhere.id, "super_admin")
    platform_here = await _user(db_session, org.id, "super_admin")
    return {
        "admin": await _rule(db_session, org.id, "admin", created_by=admin.id),
        "inactive": await _rule(db_session, org.id, "inactive", created_by=inactive.id),
        "deleted": await _rule(db_session, org.id, "deleted", created_by=deleted.id),
        "demoted": await _rule(db_session, org.id, "demoted", created_by=demoted.id),
        "moved": await _rule(db_session, org.id, "moved", created_by=moved.id),
        # A super administrator saves rules in their own organization only.
        "platform": await _rule(db_session, org.id, "platform", created_by=platform.id),
        "platform here": await _rule(
            db_session, org.id, "platform here", created_by=platform_here.id
        ),
        "nobody": await _rule(db_session, org.id, "nobody"),
        # Saved since by an administrator who may: theirs now.
        "taken over": await _rule(
            db_session, org.id, "taken over", created_by=demoted.id, updated_by=admin.id
        ),
        # Saved since by one who no longer may: the creator's right does not count.
        "saved by demoted": await _rule(
            db_session, org.id, "saved by demoted", created_by=admin.id, updated_by=demoted.id
        ),
    }


PAUSED = {"inactive", "deleted", "demoted", "moved", "platform", "saved by demoted"}


async def test_a_rule_whose_author_may_no_longer_edit_rules_is_paused(db_session, rules) -> None:
    by_id = {record.id: name for name, record in rules.items()}

    paused = await AutomationService(db_session).paused_rule_ids(by_id)

    assert {by_id[rule_id] for rule_id in paused} == PAUSED


async def test_no_event_starts_a_paused_rule(db_session, org, rules) -> None:
    statement = _PersistentAutomationEngine._rules_statement(
        organization_id=org.id, event_only=True
    )

    started = {row.name for row in (await db_session.execute(statement)).scalars().all()}

    assert started == set(rules) - PAUSED


async def test_a_paused_rule_is_not_run_by_hand(db_session, org, rules) -> None:
    service = AutomationService(db_session, AutomationEngine())

    with pytest.raises(RuleAuthorCannotEditError):
        await service.trigger_rule(rules["demoted"].id, {}, organization_id=org.id)


async def test_the_trigger_route_refuses_a_paused_rule_with_409(db_session, org, rules) -> None:
    caller = SimpleNamespace(
        role="org_admin", is_org_admin=True, is_superuser=False, organization_id=org.id
    )

    with pytest.raises(HTTPException) as refused:
        await automation_routes.trigger_automation_rule(
            rules["inactive"].id,
            automation_routes.TriggerRuleRequest(),
            db_session,
            caller,
        )

    assert refused.value.status_code == 409
    assert "its author can no longer edit automation rules" in refused.value.detail


async def test_saving_a_paused_rule_takes_it_over(db_session, org, rules) -> None:
    admin = await _user(db_session, org.id, "org_admin")
    service = AutomationService(db_session, AutomationEngine())

    saved = await service.update_rule(
        rules["demoted"].id, organization_id=org.id, updated_by=admin.id, name="saved"
    )

    assert saved is not None and saved.updated_by == admin.id
    assert rules["demoted"].updated_by == admin.id
    assert await service.paused_rule_ids([rules["demoted"].id]) == set()


async def test_the_rule_reply_says_why_it_is_paused(db_session, rules) -> None:
    paused = await AutomationService(db_session).paused_rule_ids(
        [rules["moved"].id, rules["admin"].id]
    )

    moved = automation_routes._record_to_response(rules["moved"], paused)
    fine = automation_routes._record_to_response(rules["admin"], paused)

    assert moved.paused_reason_code == AUTHOR_CANNOT_EDIT
    assert moved.paused_reason == "its author can no longer edit automation rules"
    assert (fine.paused_reason, fine.paused_reason_code) == (None, None)


def test_a_paused_rule_acts_as_the_one_who_saved_it_last() -> None:
    from app.services.automation import AutomationRule, TriggerType, _rule_author

    creator, saver = uuid4(), uuid4()
    rule = AutomationRule(
        id=uuid4(),
        name="r",
        description=None,
        organization_id=uuid4(),
        trigger_type=TriggerType.EVENT,
        trigger_config={},
        conditions=None,
        actions=[],
        created_by=creator,
    )
    assert _rule_author(rule) == creator
    rule.updated_by = saver
    assert _rule_author(rule) == saver
    # Its definition names the saver: a run admitted before the save is of another.
    assert _PersistentAutomationEngine._definition(rule)["updated_by"] == str(saver)
    rule.updated_by = None
    assert "updated_by" not in _PersistentAutomationEngine._definition(rule)


def test_the_editor_roles_are_the_automation_pages_gate() -> None:
    """The SQL's roles drift from the page's gate only with this test failing."""
    roles = [role.value for role in UserRole] + ["admin"]

    admitted = {
        role
        for role in roles
        if is_unscoped_org_admin(SimpleNamespace(role=role))
        or is_unscoped_superuser(SimpleNamespace(role=role))
    }

    assert admitted == set(AUTOMATION_EDITOR_ROLES)


async def test_a_saver_whose_row_went_away_keeps_the_rule_paused(db_session, org) -> None:
    """Set null with the user's row, the author fell back to the creator, an active
    administrator, and the rule acted as them again."""
    from sqlalchemy import text

    creator = await _user(db_session, org.id, "org_admin")
    saver = await _user(db_session, org.id, "org_admin")
    record = await _rule(db_session, org.id, "saved", created_by=creator.id, updated_by=saver.id)
    await db_session.execute(text("DELETE FROM core.users WHERE id = :id"), {"id": saver.id})
    await db_session.refresh(record)

    assert record.updated_by == saver.id
    assert await AutomationService(db_session).paused_rule_ids([record.id]) == {record.id}


async def test_every_rule_read_leaves_a_paused_rule_out(db_session, org, rules) -> None:
    """A run's definition check, its lease renewal before each action and recovery
    read the rule here: an author deactivated during a delay still had the delayed
    action run."""
    for name, record in rules.items():
        statement = _PersistentAutomationEngine._rules_statement(
            organization_id=org.id, rule_id=record.id
        )
        found = (await db_session.execute(statement)).scalars().all()
        assert (len(found) == 0) == (name in PAUSED), name


async def test_a_save_writes_its_author_even_when_this_session_read_it(db_session, org) -> None:
    """Two administrators save one rule: the one who saves last is its author. The ORM
    left an author equal to the one it had read out of the UPDATE, so the other's
    committed save stayed the author of these actions."""
    from sqlalchemy import select, text

    first = await _user(db_session, org.id, "org_admin")
    second = await _user(db_session, org.id, "org_admin")
    record = await _rule(db_session, org.id, "shared", created_by=first.id, updated_by=first.id)
    # The other save, committed meanwhile; this session still holds ``first``.
    await db_session.execute(
        text("UPDATE core.automation_rules SET updated_by = :by WHERE id = :id"),
        {"by": second.id, "id": record.id},
    )

    await AutomationService(db_session, AutomationEngine()).update_rule(
        record.id, organization_id=org.id, updated_by=first.id, name="first saves last"
    )

    stored = (
        await db_session.execute(
            select(AutomationRuleRecord.updated_by).where(AutomationRuleRecord.id == record.id)
        )
    ).scalar_one()
    assert stored == first.id


async def test_a_new_rule_s_author_is_its_creator(db_session, org) -> None:
    from app.services.automation import TriggerType

    creator = await _user(db_session, org.id, "org_admin")

    rule = await AutomationService(db_session, AutomationEngine()).create_rule(
        name="new",
        organization_id=org.id,
        trigger_type=TriggerType.EVENT,
        trigger_config={"event_pattern": "device.*"},
        actions=[],
        created_by=creator.id,
    )

    record = await db_session.get(AutomationRuleRecord, rule.id)
    assert record is not None and record.updated_by == creator.id == rule.updated_by
    # Its definition is as a rule's before this field: the author is its creator.
    assert "updated_by" not in _PersistentAutomationEngine._definition(rule)


async def test_a_save_writes_every_field_it_sets_against_the_row_as_it_stands(
    db_session, org
) -> None:
    """A read a manual rule; B saved it as an event rule (and was then deactivated); A
    saved it as a manual rule from the copy A had read. The ORM left the trigger, equal
    to A's copy, out of the UPDATE: B's event trigger stayed in the database under A's
    authority, while A's reply and this worker's rules said manual (High)."""
    from sqlalchemy import select, text

    from app.services.automation import TriggerType

    first = await _user(db_session, org.id, "org_admin")
    second = await _user(db_session, org.id, "org_admin")
    record = await _rule(db_session, org.id, "shared", created_by=first.id, updated_by=first.id)
    record.trigger_type = "manual"
    await db_session.flush()
    # B's save, committed meanwhile; this session still holds the manual trigger.
    await db_session.execute(
        text(
            "UPDATE core.automation_rules SET trigger_type = 'event', updated_by = :by "
            "WHERE id = :id"
        ),
        {"by": second.id, "id": record.id},
    )

    saved = await AutomationService(db_session, AutomationEngine()).update_rule(
        record.id, organization_id=org.id, updated_by=first.id, trigger_type=TriggerType.MANUAL
    )

    stored = (
        await db_session.execute(
            select(AutomationRuleRecord.trigger_type, AutomationRuleRecord.updated_by).where(
                AutomationRuleRecord.id == record.id
            )
        )
    ).one()
    assert saved is not None and saved.trigger_type == TriggerType.MANUAL
    assert (stored.trigger_type, stored.updated_by) == ("manual", first.id)


class _RacedSession(AsyncSession):
    """A session that runs ``before_flush`` once, before its next flush."""

    before_flush: Any = None

    async def flush(self, objects: Any = None) -> None:
        hook, self.before_flush = self.before_flush, None
        if hook is not None:
            await hook()
        await super().flush(objects)


async def _backend_pid(session: AsyncSession) -> int:
    """The server process of ``session``'s connection, which holds its locks."""
    connection = await session.connection()
    return int((await connection.exec_driver_sql("SELECT pg_backend_pid()")).scalar_one())


async def _until_waiting_on_a_lock(
    engine: Any, task: asyncio.Task[Any], statement: str, holder: int
) -> None:
    """Return once ``task`` has ended, or a session of this database waits, in a
    statement containing ``statement``, on a lock the session ``holder`` (its server
    process) holds; at most ten seconds. Any session's wait in such a statement was
    taken before (F100): another transaction waiting elsewhere ended the probe before
    the session under test had asked for the lock."""
    from sqlalchemy import text

    for _ in range(200):
        if task.done():
            return
        async with engine.connect() as probe:
            waiting = (
                await probe.execute(
                    text(
                        "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                        "AND datname = current_database() AND query LIKE :statement "
                        "AND CAST(:holder AS integer) = ANY(pg_blocking_pids(pid))"
                    ),
                    {"statement": f"%{statement}%", "holder": holder},
                )
            ).scalar_one()
        if waiting:
            return
        await asyncio.sleep(0.05)
    raise AssertionError("the task neither ended nor waited on a lock")


@contextlib.asynccontextmanager
async def _another_share_wait(engine: Any) -> AsyncIterator[None]:
    """Another transaction waits meanwhile in a ``FOR SHARE`` statement, on the row of an
    organization of its own that a third session holds: a probe that took any session's
    wait for the renewal's returned at once, before the renewal had asked for its
    author's row (F100)."""
    from sqlalchemy import delete, select, text

    async with AsyncSession(engine, expire_on_commit=False) as db:
        decoy = Organization(name="Share decoy", slug="share-decoy-" + uuid4().hex)
        db.add(decoy)
        await db.commit()
        decoy_id = decoy.id
    holding = AsyncSession(engine)
    waiting: list[asyncio.Task[None]] = []

    async def _wait() -> None:
        async with AsyncSession(engine) as db:
            await db.execute(text("SET LOCAL lock_timeout = '20s'"))
            await db.execute(
                select(Organization.id)
                .where(Organization.id == decoy_id)
                .with_for_update(read=True)
            )
            await db.rollback()

    try:
        await holding.execute(
            select(Organization.id).where(Organization.id == decoy_id).with_for_update()
        )
        holder = await _backend_pid(holding)
        waiting.append(asyncio.create_task(_wait()))
        await _until_waiting_on_a_lock(engine, waiting[0], "FOR SHARE", holder)
        assert not waiting[0].done()
        yield
    finally:
        with contextlib.suppress(Exception):
            await holding.rollback()
        await holding.close()
        for task in waiting:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(task, 10)
        async with AsyncSession(engine) as db:
            await db.execute(delete(Organization).where(Organization.id == decoy_id))
            await db.commit()


async def test_a_save_holds_the_row_from_its_read_until_it_commits() -> None:
    """(Low)the test above commits the other save before this one reads. Here
    the other save is sent between this save's read and its write. Held from the read,
    the row keeps it waiting until this save commits, and it then lands whole. Read but
    not held, it committed first, and this save's write left its event trigger under
    this saver's authority."""
    from sqlalchemy import delete, select, text

    from app.db.session import create_test_engine
    from app.services.automation import TriggerType

    engine = create_test_engine()
    async with AsyncSession(engine, expire_on_commit=False) as db:
        organization = Organization(name="Save race", slug="save-race-" + uuid4().hex)
        db.add(organization)
        await db.flush()
        first = await _user(db, organization.id, "org_admin")
        second = await _user(db, organization.id, "org_admin")
        record = await _rule(db, organization.id, "raced", created_by=first.id, updated_by=first.id)
        record.trigger_type = "manual"
        await db.commit()
    other: list[asyncio.Task[None]] = []
    saving_sessions: list[AsyncSession] = []

    async def _other_save() -> None:
        async with AsyncSession(engine) as db:
            await db.execute(text("SET LOCAL lock_timeout = '10s'"))
            await db.execute(
                text(
                    "UPDATE core.automation_rules SET trigger_type = 'event', "
                    "updated_by = :by WHERE id = :id"
                ),
                {"by": second.id, "id": record.id},
            )
            await db.commit()

    async def _race() -> None:
        # Waiting on this save's own hold of the row, not on any other session's.
        holder = await _backend_pid(saving_sessions[0])
        other.append(asyncio.create_task(_other_save()))
        await _until_waiting_on_a_lock(engine, other[0], "SET trigger_type = 'event'", holder)

    try:
        async with _RacedSession(engine, expire_on_commit=False) as saving:
            saving_sessions.append(saving)
            saving.before_flush = _race
            saved = await AutomationService(saving, AutomationEngine()).update_rule(
                record.id,
                organization_id=organization.id,
                updated_by=first.id,
                trigger_type=TriggerType.MANUAL,
            )
            await saving.commit()
        await asyncio.wait_for(other[0], 10)
        async with AsyncSession(engine) as db:
            stored = (
                await db.execute(
                    select(
                        AutomationRuleRecord.trigger_type, AutomationRuleRecord.updated_by
                    ).where(AutomationRuleRecord.id == record.id)
                )
            ).one()
        assert saved is not None and saved.trigger_type == TriggerType.MANUAL
        # The other save waited for this one's commit, then landed whole.
        assert (stored.trigger_type, stored.updated_by) == ("event", second.id)
    finally:
        for task in other:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(task, 15)
        async with AsyncSession(engine) as db:
            await db.execute(
                delete(AutomationRuleRecord).where(
                    AutomationRuleRecord.organization_id == organization.id
                )
            )
            await db.execute(delete(User).where(User.organization_id == organization.id))
            await db.execute(delete(Organization).where(Organization.id == organization.id))
            await db.commit()
        await engine.dispose()


@contextlib.asynccontextmanager
async def _committed_run(monkeypatch: Any, name: str) -> AsyncIterator[SimpleNamespace]:
    """A durable run of an active rule, committed in an organization of its own (the
    renewal is judged by sessions of its own): the engine, the run's author and rule,
    and ``renew()``, the run's last check before an action. Removed afterwards."""
    from datetime import timedelta

    from sqlalchemy import delete
    from sqlalchemy.ext.asyncio import async_sessionmaker

    import app.db.session as db_module
    from app.db.session import create_test_engine
    from app.models.automation import AutomationRunRecord
    from app.services.automation import automation_engine

    engine = create_test_engine()
    monkeypatch.setattr(
        db_module,
        "run_session_factory",
        async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False),
    )
    runtime = type(automation_engine)()
    token = uuid4()
    async with AsyncSession(engine, expire_on_commit=False) as db:
        org = Organization(name=name, slug="renewal-authors-" + uuid4().hex)
        db.add(org)
        await db.flush()
        author = await _user(db, org.id, "org_admin")
        record = await _rule(db, org.id, "renewed", created_by=author.id)
        selected = runtime._snapshot(record)
        assert selected is not None
        run = AutomationRunRecord(
            rule_id=record.id,
            organization_id=org.id,
            event_id=uuid4().hex,
            status="running",
            definition_digest=runtime._digest(selected),
            triggered_at=datetime.now(UTC),
            trigger_data={},
            lease_token=token,
            lease_until=datetime.now(UTC) + timedelta(seconds=60),
        )
        db.add(run)
        await db.commit()
    try:
        yield SimpleNamespace(
            engine=engine,
            author_id=author.id,
            rule_id=record.id,
            renew=lambda: runtime._renew_for_action(run.id, token, selected),
        )
    finally:
        async with AsyncSession(engine) as db:
            await db.execute(
                delete(AutomationRunRecord).where(AutomationRunRecord.organization_id == org.id)
            )
            await db.execute(
                delete(AutomationRuleRecord).where(AutomationRuleRecord.organization_id == org.id)
            )
            await db.execute(delete(User).where(User.organization_id == org.id))
            await db.execute(delete(Organization).where(Organization.id == org.id))
            await db.commit()
        await engine.dispose()


async def test_a_lease_renewal_holds_the_author_it_judges(monkeypatch) -> None:
    """The last check before each action read the author through EXISTS, holding only
    the rule's and the organization's rows: a deactivation committed between that read
    and the renewal's commit, and the action still ran for an author who may no longer
    edit rules (High). The author's row is held too: a deactivation under way
    holds the renewal (the run is handed back from this action), and once committed the
    rule is paused and the action refused."""
    from sqlalchemy import update

    async with _committed_run(monkeypatch, "Renewal authors") as held:
        async with AsyncSession(held.engine) as deactivating:
            await deactivating.execute(
                update(User).where(User.id == held.author_id).values(is_active=False)
            )
            # Under way: the renewal waits on the author's row, gives up, and the run is
            # handed back from this action.
            assert await held.renew() is None
            await deactivating.commit()
        # Committed: the rule is paused, and the action is refused.
        assert await held.renew() == "changed"


async def test_a_renewal_waiting_on_its_author_judges_the_commit_it_waited_for(
    monkeypatch,
) -> None:
    """(Low)the test above lets the wait run out and judges a later renewal.
    Here the deactivation commits while the renewal waits on the author's row, and that
    same renewal refuses the action. Unheld, the author was read before the commit and
    the lease renewed; held but not judged again once granted, it renewed too.

    F100: the probe waits for the renewal to wait on the deactivation's own hold, with
    another transaction waiting meanwhile in a ``FOR SHARE`` statement of its own. Taken
    for the renewal's, that wait let the deactivation commit before the renewal read its
    author, and a renewal that never held the author's row refused the action too."""
    from sqlalchemy import text, update

    from app.services import automation as automation_module

    # Long enough to commit while it waits (a run's own wait is a tenth of a second).
    monkeypatch.setattr(
        automation_module, "_lock_wait_sql", lambda: text("SET LOCAL lock_timeout = '10s'")
    )
    async with _committed_run(monkeypatch, "Renewal waiting") as held:
        async with (
            _another_share_wait(held.engine),
            AsyncSession(held.engine) as deactivating,
        ):
            await deactivating.execute(
                update(User).where(User.id == held.author_id).values(is_active=False)
            )
            holder = await _backend_pid(deactivating)
            renewal = asyncio.create_task(held.renew())
            await _until_waiting_on_a_lock(held.engine, renewal, "FOR SHARE", holder)
            # Waiting on the author's row, not already decided.
            assert not renewal.done()
            await deactivating.commit()
        assert await asyncio.wait_for(renewal, 10) == "changed"


async def test_a_rule_seen_changed_is_refused_without_waiting_for_its_author(
    monkeypatch,
) -> None:
    """(High)the last check before an action took the author's row before it
    compared the rule. A rule disabled before that check, its author's row held
    elsewhere (a profile saved meanwhile), ran out the wait: the run was handed back,
    and the rule turned on again before recovery ran the action that check had seen
    refused. A rule no longer the definition the run holds is refused first."""
    from sqlalchemy import update

    async with _committed_run(monkeypatch, "Renewal disabled") as held:
        async with AsyncSession(held.engine) as disabling:
            await disabling.execute(
                update(AutomationRuleRecord)
                .where(AutomationRuleRecord.id == held.rule_id)
                .values(status="disabled")
            )
            await disabling.commit()
        async with AsyncSession(held.engine) as profile:
            await profile.execute(
                update(User).where(User.id == held.author_id).values(full_name="Renamed")
            )
            assert await held.renew() == "changed"
