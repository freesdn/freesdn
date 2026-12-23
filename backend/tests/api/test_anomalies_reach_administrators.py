# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The anomalies the system finds are shown to somebody who can resolve them (E286).

None had an organization, and the page asks for the caller's organization, so nobody saw
one. The half-hourly sweep also wrote the same anomaly anew each time it looked.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import create_test_engine
from app.models.core import Organization, User
from app.models.security_audit import (
    FailedLoginRecord,
    SecurityAnomalyRecord,
    SecurityEventRecord,
)
from app.services.security_audit import PersistentSecurityAuditService as Svc
from app.tasks.security_audit import detect_anomalies
from tests.account_helpers import (
    account,
    client_from,
    fresh_address,
    organization,
    sign_in_as,
    signed_in,
    use_session,
)


@pytest.fixture
async def people(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    org, elsewhere = await organization(db_session), await organization(db_session)
    return {
        "org": org,
        "member": await account(db_session, org),
        "org_admin": await account(db_session, org, "org_admin"),
        "super_admin": await account(db_session, org, "super_admin"),
        "outsider": await account(db_session, elsewhere, "org_admin"),
    }


async def _brute_force(db_session, name: str) -> str:
    address = fresh_address()
    for _ in range(10):
        await Svc.record_failed_login(db_session, username=name, ip_address=address)
    assert await Svc.auto_block_brute_force(db_session, address, name) is not None
    return address


async def _listed(user: User, address: str) -> list[str]:
    async with signed_in(user) as client:
        answer = await client.get("/api/v1/security/anomalies", params={"page_size": 100})
    assert answer.status_code == 200, answer.text
    return [row["id"] for row in answer.json()["items"] if row["ip_address"] == address]


async def _resolve(user: User, anomaly_id: str) -> int:
    async with signed_in(user) as client:
        answer = await client.post(
            f"/api/v1/security/anomalies/{anomaly_id}/resolve", json={"resolution_notes": "seen"}
        )
    return answer.status_code


async def test_guesses_at_an_account_are_shown_to_its_administrators(db_session, people) -> None:
    address = await _brute_force(db_session, people["member"].email.upper())

    assert len(await _listed(people["super_admin"], address)) == 1
    assert await _listed(people["outsider"], address) == []
    (found,) = await _listed(people["org_admin"], address)
    assert await _resolve(people["org_admin"], found) == 200
    # Its security event too: the summary counts the events of the organization.
    event = await db_session.scalar(
        select(SecurityEventRecord).where(
            SecurityEventRecord.ip_address == address,
            SecurityEventRecord.event_type == "ip_blocked",
        )
    )
    assert event.organization_id == people["org"].id


async def test_guesses_at_a_name_nobody_has_are_for_a_super_admin(db_session, people) -> None:
    address = await _brute_force(db_session, "nobody@example.com")
    row = await db_session.scalar(
        select(SecurityAnomalyRecord).where(SecurityAnomalyRecord.ip_address == address)
    )

    assert await _listed(people["org_admin"], address) == []
    assert await _resolve(people["org_admin"], str(row.id)) == 404
    assert await _listed(people["super_admin"], address) == [str(row.id)]
    assert await _resolve(people["super_admin"], str(row.id)) == 200


def test_the_sweep_names_the_organization_and_reports_a_finding_once() -> None:
    """The scheduled task itself, with sessions of its own."""
    org_id, user_id, tag = uuid4(), uuid4(), uuid4().hex[:12]
    email = f"swept-{tag}@example.com"
    started = datetime.now(UTC)

    async def with_session(work: Any) -> Any:
        engine = create_test_engine()
        try:
            async with AsyncSession(engine) as session:
                result = await work(session)
                await session.commit()
                return result
        finally:
            await engine.dispose()

    async def seed(session: AsyncSession) -> None:
        session.add(Organization(id=org_id, name="Swept", slug=tag))
        await session.flush()
        session.add(
            User(
                id=user_id,
                organization_id=org_id,
                email=email,
                username=f"swept-{tag}",
                hashed_password="x",
                role="operator",
                is_active=True,
            )
        )
        await session.flush()
        for _ in range(6):
            await Svc.record_failed_login(session, username=email, ip_address=fresh_address())
            # An identity provider vouched for them, and the account here is locked: no finding.
            await Svc.record_failed_login(
                session,
                username=f"locked-{tag}@example.com",
                ip_address=fresh_address(),
                reason="account_locked",
            )
            # A directory password was typed here, so it is an attempt whatever refused it.
            await Svc.record_failed_login(
                session,
                username=f"directory-{tag}",
                ip_address=fresh_address(),
                reason="ldap_account_locked",
            )
        for _ in range(6):
            await Svc.create_security_event(
                session,
                event_type="login_success",
                user_id=user_id,
                user_email=email,
                ip_address=fresh_address(),
                organization_id=org_id,
            )

    async def found(session: AsyncSession) -> list[tuple[str, Any, Any]]:
        rows = await session.execute(
            select(
                SecurityAnomalyRecord.title,
                SecurityAnomalyRecord.organization_id,
                SecurityAnomalyRecord.user_id,
            )
            .where(SecurityAnomalyRecord.title.contains(tag))
            .order_by(SecurityAnomalyRecord.title)
        )
        return [tuple(row) for row in rows]

    async def resolved_two_hours_ago(session: AsyncSession) -> None:
        rows = await session.scalars(
            select(SecurityAnomalyRecord).where(SecurityAnomalyRecord.title.contains(tag))
        )
        for row in rows:
            row.resolved = True
            row.detected_at = datetime.now(UTC) - timedelta(hours=2)

    async def clean(session: AsyncSession) -> None:
        for model, condition in (
            (SecurityAnomalyRecord, SecurityAnomalyRecord.detected_at >= started),
            (SecurityAnomalyRecord, SecurityAnomalyRecord.title.contains(tag)),
            (SecurityEventRecord, SecurityEventRecord.organization_id == org_id),
            (FailedLoginRecord, FailedLoginRecord.username.contains(tag)),
            (User, User.id == user_id),
            (Organization, Organization.id == org_id),
        ):
            await session.execute(delete(model).where(condition))

    asyncio.run(with_session(seed))
    try:
        for _sweep in range(2):
            assert "error" not in detect_anomalies.run()
        once = asyncio.run(with_session(found))
        assert once == [
            (f"Excessive failed logins for directory-{tag}", None, None),
            (f"Excessive failed logins for {email}", org_id, user_id),
            (f"Multiple IPs for {email}", org_id, user_id),
        ]
        # Resolved, and it goes on: reported again.
        asyncio.run(with_session(resolved_two_hours_ago))
        detect_anomalies.run()
        assert len(asyncio.run(with_session(found))) == 6
    finally:
        asyncio.run(with_session(clean))


async def test_a_users_failed_sign_ins_are_counted(db_session, people) -> None:
    """E299: the count asked for an event type nothing writes, so it was always 0."""
    member = people["member"]
    for event_type in ("login_failed", "login_failed", "login_success"):
        await Svc.create_security_event(
            db_session,
            event_type=event_type,
            user_id=member.id,
            user_email=member.email,
            organization_id=member.organization_id,
        )
    activity = await Svc.get_user_activity(
        db_session, member.id, organization_id=member.organization_id
    )
    assert (activity["failed_login_count"], activity["login_count"]) == (2, 1)


@pytest.mark.parametrize(
    "path",
    [
        "/events",
        "/events/{id}",
        "/summary",
    ],
)
async def test_the_security_log_needs_the_permission_to_read_it(
    db_session, people, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    """E296: only the event list asked for it; the rest was open to every account. The
    audit log and another user's activity ask for an administrator since E505
    (test_security_log_readers.py)."""
    url = "/api/v1/security" + path.format(id=uuid4())
    async with client_from(fresh_address()) as client:
        sign_in_as(people["member"], monkeypatch, "device:read")
        without = await client.get(url)
        sign_in_as(people["member"], monkeypatch, "audit:read")
        with_it = await client.get(url)
    assert without.status_code == 403
    assert with_it.status_code in (200, 404), with_it.text
