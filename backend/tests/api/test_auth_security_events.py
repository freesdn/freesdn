# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Logins, logouts, password changes and lockouts show on the security pages.

Both security pages read the security events, and only an automatic brute-force
block ever created one: on the lab (2026-12-10) the Security Audit summary said 0
successful logins, 0 failed logins and 0 lockouts while the audit log held 25
logins. The auth helpers that write the audit log and the failed-login record now
write the matching security event too. Real PostgreSQL: the summary the page
reads counts them.
"""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.api.v1.endpoints import auth as auth_mod
from app.models import User
from app.models.core import Organization
from app.services.security_audit import PersistentSecurityAuditService as Svc


class _SameSession:
    """audit_session_factory, but the test's own session (rolled back afterwards)."""

    def __init__(self, session) -> None:
        self._session = session

    async def __aenter__(self):
        return self._session

    async def __aexit__(self, *exc) -> bool:
        return False


def _request():
    return SimpleNamespace(
        client=SimpleNamespace(host="203.0.113.7"),
        headers={"user-agent": "pytest-agent"},
        url=SimpleNamespace(path="/api/v1/auth/token"),
    )


@pytest.fixture
async def member(db_session, monkeypatch: pytest.MonkeyPatch):
    org = Organization(id=uuid4(), name="Sec", slug="sec-" + uuid4().hex[:10])
    db_session.add(org)
    await db_session.flush()
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:10]}@example.com",
        username="sec-" + uuid4().hex[:10],
        organization_id=org.id,
        role="operator",
        hashed_password="x",
        is_active=True,
        failed_login_attempts=5,
    )
    db_session.add(user)
    await db_session.flush()
    monkeypatch.setattr("app.db.session.audit_session_factory", lambda: _SameSession(db_session))
    return user


async def _summary(db_session, user):
    return await Svc.get_security_summary(db_session, organization_id=user.organization_id)


async def test_a_login_and_a_logout_are_counted(db_session, member) -> None:
    await auth_mod._audit_auth_event(action="login", request=_request(), user=member)
    await auth_mod._audit_auth_event(action="login", request=_request(), user=member, method="mfa")
    await auth_mod._audit_auth_event(action="logout", request=_request(), user=member)

    summary = await _summary(db_session, member)
    assert summary["successful_logins"] == 2
    assert summary["by_event_type"] == {"login_success": 2, "logout": 1}
    assert summary["by_category"] == {"authentication": 3}


async def test_a_failed_password_change_is_a_medium_event(db_session, member) -> None:
    await auth_mod._audit_auth_event(
        action="password_change", request=_request(), user=member, status_="failure"
    )

    summary = await _summary(db_session, member)
    assert summary["by_event_type"] == {"password_change": 1}
    assert summary["by_severity"] == {"medium": 1}


async def test_a_wrong_password_that_locks_the_account_is_counted(db_session, member) -> None:
    await auth_mod._audit_failed_login(
        identifier=member.email, request=_request(), user=member, locked_now=True
    )

    summary = await _summary(db_session, member)
    assert summary["by_event_type"] == {"login_failed": 1, "account_locked": 1}
    assert summary["account_lockouts"] == 1


async def test_an_unknown_name_stays_a_platform_record_only(db_session, member) -> None:
    await auth_mod._audit_failed_login(identifier="nobody@example.com", request=_request())

    summary = await _summary(db_session, member)
    assert summary["total_events"] == 0
