# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A brute-force attack is published as ``security.alert``, with its organization (E493).

The event was offered to webhooks, integrations and automations, and nothing sent it: its
only publisher had no caller, named no organization and called the bus in a way that raises.
The rows are committed, as the sweep reads them in its own session, and removed afterwards.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import delete

import app.core.events as events
from app.db.session import CelerySessionLocal
from app.models.core import Organization, User
from app.models.security_audit import (
    FailedLoginRecord,
    IPBlockRecord,
    SecurityAnomalyRecord,
    SecurityEventRecord,
)
from app.services.security_audit import PersistentSecurityAuditService as Svc
from app.services.webhook_events import webhook_wants
from app.tasks.security_audit import scan_brute_force

ADDRESS = "203.0.113.77"


@pytest_asyncio.fixture
async def account():
    """A committed account, and nothing left of the attack on it afterwards."""
    async with CelerySessionLocal() as db:
        org = Organization(name="Attacked", slug="att-" + uuid4().hex)
        db.add(org)
        await db.flush()
        user = User(
            email=f"{uuid4().hex}@example.com",
            username="u-" + uuid4().hex,
            organization_id=org.id,
            role="viewer",
            hashed_password="x",
            is_active=True,
        )
        db.add(user)
        await db.commit()
    yield user
    async with CelerySessionLocal() as db:
        for model in (
            FailedLoginRecord,
            IPBlockRecord,
            SecurityEventRecord,
            SecurityAnomalyRecord,
        ):
            await db.execute(delete(model).where(model.ip_address == ADDRESS))
        await db.execute(delete(User).where(User.id == user.id))
        await db.execute(delete(Organization).where(Organization.id == user.organization_id))
        await db.commit()


@pytest.fixture
def published(monkeypatch) -> list[events.Event]:
    seen: list[events.Event] = []

    async def publish(event, **_kwargs):
        seen.append(event)

    monkeypatch.setattr(events, "get_event_bus", lambda: SimpleNamespace(publish=publish))
    return seen


async def _attack(*names: str) -> None:
    """Twelve failed logins with the first name, two more with each of the next."""
    async with CelerySessionLocal() as db:
        db.add_all(
            FailedLoginRecord(timestamp=datetime.now(UTC), username=name, ip_address=ADDRESS)
            for more, name in enumerate(names)
            for _ in range(12 + 2 * more)
        )
        await db.commit()
    # The task runs a loop of its own, as in a worker.
    await asyncio.to_thread(scan_brute_force.run)


async def test_a_brute_force_attack_reaches_the_accounts_organization(account, published):
    await _attack(account.email)

    alerts = [event for event in published if event.event_type == "security.alert"]
    assert [event.organization_id for event in alerts] == [str(account.organization_id)]
    assert webhook_wants(["security.alert"], alerts[0].event_type)
    payload = alerts[0].payload
    assert payload["event_type"] == "ip_blocked"
    assert payload["ip_address"] == ADDRESS
    assert payload["risk_score"] == 80

    await asyncio.to_thread(scan_brute_force.run)
    assert len(published) == 1, "the address is blocked already: that is no new event"


async def test_an_attack_on_a_name_nobody_has_is_recorded_only(account, published):
    await _attack("nobody-" + uuid4().hex)

    assert published == []


@pytest.mark.parametrize("by", ["email", "username"])
async def test_a_name_nobody_has_does_not_hide_the_account_attacked(account, published, by):
    """E493: only the name an address tried most was looked at. One made-up name tried more
    often, as each list of common names has, and no organization heard of the attack."""
    await _attack(getattr(account, by), "admin-" + uuid4().hex)

    (alert,) = [event for event in published if event.event_type == "security.alert"]
    assert alert.organization_id == str(account.organization_id)


async def test_only_high_risk_is_published_and_only_what_was_committed(account, published):
    async def record(db, risk: int) -> None:
        await Svc.create_security_event(
            db,
            event_type="account_locked",
            ip_address=ADDRESS,
            risk_score=risk,
            organization_id=account.organization_id,
        )

    async with CelerySessionLocal() as db:
        await record(db, 60)
        await db.commit()
        await Svc.publish_security_alerts(db)
        assert published == []

        await record(db, 90)
        assert published == [], "not before the commit"
        await db.commit()
        await Svc.publish_security_alerts(db)
        await Svc.publish_security_alerts(db)
    assert [event.payload["risk_score"] for event in published] == [90]
