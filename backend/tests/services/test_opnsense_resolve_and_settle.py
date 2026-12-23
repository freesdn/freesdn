# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E208: a person resolves the alert about a rule that cuts FreeSDN off while a load ends.

Each reads the records of what a load left behind and writes them back whole. Real
connections and committed rows (``db_session`` has one connection); they are removed after.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters.opnsense.client import LOAD_NEWER_NOT_SAVED
from app.api.v1.endpoints import alert_rules as alerts_api
from app.core.dependencies import CurrentUser
from app.db.session import create_test_engine
from app.db.session import engine as shared_engine
from app.models.alert_rules import Alert, AlertRule
from app.models.core import Organization, Site, User
from app.models.staging import AdapterPendingChange
from app.modules.firewall.models import GatewayConnection
from app.services.adapter_opnsense_firewall import FILTER_HISTORY
from app.services.opnsense_waiting_loads import load_cut_off, page_changes_waiting
from tests.services.gateway._opnsense_left_behind import left_behind


@pytest.fixture
async def left() -> AsyncIterator[Any]:
    """A gateway, the record of a page's rule that cut FreeSDN off, and its open alerts: the
    one about it, and one about others' changes that a load took out."""
    engine = create_test_engine()
    factory = async_sessionmaker(
        engine, class_=AsyncSession, expire_on_commit=False, autoflush=False
    )
    org, site, gateway, user = uuid4(), uuid4(), uuid4(), uuid4()
    tag = uuid4().hex
    async with factory() as seed:
        seed.add(Organization(id=org, name="Resolve race", slug=tag))
        await seed.flush()
        seed.add(Site(id=site, organization_id=org, name="s", slug=tag))
        seed.add(
            User(
                id=user,
                organization_id=org,
                email=f"{tag}@example.com",
                username=tag,
                hashed_password="!",
                role="super_admin",
                is_active=True,
            )
        )
        rule = AlertRule(organization_id=org, name=tag, rule_type="custom", severity="critical")
        seed.add(rule)
        await seed.flush()
        seed.add(
            GatewayConnection(
                id=gateway, org_id=org, site_id=site, name="edge", vendor="opnsense", host=tag
            )
        )
        record = left_behind(org, gateway, resolved=False)
        alert, not_saved = (
            Alert(
                organization_id=org,
                site_id=site,
                rule_id=rule.id,
                severity="critical",
                title="edge",
                message="x",
                fingerprint=f"opnsense_load:opnsense.firewall.apply:{gateway}{kind}",
                source="opnsense_load",
                fired_at=datetime.now(UTC),
            )
            for kind in ("", ":not_saved")
        )
        seed.add_all([record, alert, not_saved])
        await seed.commit()
        person = await seed.get(User, user)
    try:
        yield SimpleNamespace(
            factory=factory,
            gateway=gateway,
            record=record.id,
            alert=alert.id,
            not_saved=not_saved.id,
            person=CurrentUser(user=person, permissions=["*"], accessible_site_ids=set()),
        )
    finally:
        async with factory() as clean:
            for model in (Alert, AlertRule, AdapterPendingChange):
                await clean.execute(delete(model).where(model.organization_id == org))
            await clean.execute(delete(GatewayConnection).where(GatewayConnection.org_id == org))
            await clean.execute(delete(User).where(User.organization_id == org))
            await clean.execute(delete(Site).where(Site.organization_id == org))
            await clean.execute(delete(Organization).where(Organization.id == org))
            await clean.commit()
        await engine.dispose()
        await shared_engine.dispose()


async def _waits_for(f: Any, holder: AsyncSession, work: Awaitable[Any]) -> asyncio.Future[Any]:
    """``work``, begun, once it waits for what ``holder`` holds."""
    pid = await holder.scalar(text("SELECT pg_backend_pid()"))
    sent = asyncio.ensure_future(work)
    blocked = text("SELECT count(*) FROM pg_stat_activity WHERE :pid = ANY(pg_blocking_pids(pid))")
    async with f.factory() as watch, asyncio.timeout(20):
        while not sent.done() and not await watch.scalar(blocked, {"pid": pid}):
            await watch.rollback()
            await asyncio.sleep(0.05)
    return sent


async def test_a_resolved_alert_brings_no_ended_record_back(left) -> None:
    """A load that was kept ended the record while the person's request had read it: the
    request wrote it back, and FreeSDN asked before a restart about a rule that ran, and went
    back to a configuration from before it."""
    async with left.factory() as load, left.factory() as page:
        row = await load.get(AdapterPendingChange, left.record)
        row.payload = {key: value for key, value in row.payload.items() if key != "cut_off"}
        await load.flush()

        resolving = await _waits_for(
            left, load, alerts_api.resolve_alert(left.alert, None, page, left.person)
        )
        await load.commit()
        await resolving

        assert await page_changes_waiting(page, [left.gateway], FILTER_HISTORY) == []


async def test_a_load_that_ends_meanwhile_holds_no_record_before_the_alert(left) -> None:
    """The person's request takes the alert and then the record. A load that took them the
    other way round could wait for it and be waited for: one of the two was thrown out."""
    async with left.factory() as page, left.factory() as load:
        await page.scalar(select(Alert.id).where(Alert.id == left.not_saved).with_for_update())
        waiting = await page_changes_waiting(load, [left.gateway], FILTER_HISTORY)

        ending = await _waits_for(
            left,
            page,
            load_cut_off(
                load, left.gateway, FILTER_HISTORY, LOAD_NEWER_NOT_SAVED, "again", waiting
            ),
        )
        free = await page.scalar(
            select(AdapterPendingChange.id)
            .where(AdapterPendingChange.id == left.record)
            .with_for_update(skip_locked=True)
        )
        await page.commit()
        await ending

        assert free == left.record
        said = await page.scalar(select(Alert.message).where(Alert.id == left.not_saved))
        # And what ends it (E935).
        assert said.startswith("again ") and "resolves the alert about it" in said
