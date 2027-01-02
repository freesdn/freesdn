# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Whoever had an SSO account that was deleted gets no new one by signing in again: it waits
until an administrator activates it (project decision 2026-12-25)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import event, select

from app.db.soft_delete_filter import _add_soft_delete_criteria, register_soft_delete_filter
from app.models.core import User
from app.models.notification import InAppNotification
from app.schemas.sso import SSOProviderCreate
from app.services.sso import SSOAuthError, SSOService
from tests.account_helpers import account, organization, use_session


@pytest.fixture
async def org(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    return await organization(db_session)


async def _provider(db_session, org: Any) -> Any:
    body = {
        "name": "Company sign-in",
        "slug": uuid4().hex,
        "organization_id": str(org.id),
        "protocol": "oidc",
        "status": "active",
        "oidc_issuer": f"https://{uuid4().hex}.example.invalid",
        "oidc_client_id": "client",
        "jit_provisioning": True,
        "default_role": "viewer",
    }
    return await SSOService(db_session).create_provider(SSOProviderCreate(**body))


async def _sign_in(db_session, provider: Any, subject: str, email: str) -> User:
    service = SSOService(db_session)
    return await service._provision_or_update_user(
        provider,
        {"email": email, "username": email.split("@")[0], "full_name": "J. Smith"},
        {"sub": subject, "iss": provider.oidc_issuer},
        verified_provider_state=service._provider_security_state(provider),
    )


async def _delete(db_session, user: User) -> None:
    user.deleted_at = datetime.now(UTC)
    await db_session.flush()


async def _notices(db_session, user: User) -> int:
    rows = await db_session.scalars(
        select(InAppNotification).where(
            InAppNotification.user_id == user.id,
            InAppNotification.data["kind"].astext == "account_returned",
        )
    )
    return len(rows.all())


@pytest.mark.parametrize("found_by", ["the same identity", "the same address"])
async def test_a_deleted_account_waits_for_an_administrator(
    db_session, org, found_by: str
) -> None:
    admin = await account(db_session, org, "org_admin")
    first, email = uuid4().hex, f"{uuid4().hex[:12]}@example.com"
    provider = await _provider(db_session, org)
    old = await _sign_in(db_session, provider, first, email)
    assert old.is_active and await _notices(db_session, admin) == 0
    await _delete(db_session, old)

    subject = first
    if found_by == "the same address":
        # The provider was set up anew, so it names the person anew.
        provider, subject, email = await _provider(db_session, org), uuid4().hex, email.upper()
    else:
        email = f"new-{email}"
    with pytest.raises(SSOAuthError, match="administrator has to activate") as refused:
        await _sign_in(db_session, provider, subject, email.lower())
    assert refused.value.why == "account_waits"
    await db_session.rollback()

    new = await db_session.scalar(
        select(User).where(User.external_id == subject, User.deleted_at.is_(None))
    )
    assert new is not None and new.id != old.id, "the administrator has an account to activate"
    assert (new.is_active, new.last_login, new.role) == (False, None, "viewer")
    assert await _notices(db_session, admin) == 1
    with pytest.raises(SSOAuthError):
        await _sign_in(db_session, provider, subject, email.lower())
    assert await _notices(db_session, admin) == 1, "one notice, however often they try"

    new.is_active = True
    await db_session.flush()
    assert (await _sign_in(db_session, provider, subject, email.lower())).id == new.id


async def test_nobody_else_waits(db_session, org) -> None:
    """A deleted account with a password is how its person moves to SSO, and an account that
    was deleted in another organization says nothing about this one."""
    provider = await _provider(db_session, org)
    local = await account(db_session, org, "viewer", email=f"{uuid4().hex[:12]}@example.com")
    await _delete(db_session, local)
    elsewhere = await _provider(db_session, await organization(db_session))
    other = await _sign_in(db_session, elsewhere, uuid4().hex, f"{uuid4().hex[:12]}@example.com")
    await _delete(db_session, other)

    for address in (local.email, other.email, f"{uuid4().hex[:12]}@example.com"):
        assert (await _sign_in(db_session, provider, uuid4().hex, address)).is_active


async def test_the_global_soft_delete_filter_does_not_hide_the_deleted_account(
    db_session, org
) -> None:
    """ENABLE_SOFT_DELETE_GLOBAL_FILTER=true: every query leaves deleted rows out unless it
    asks for them, and the person got an active account."""
    subject, email = uuid4().hex, f"{uuid4().hex[:12]}@example.com"
    provider = await _provider(db_session, org)
    await _delete(db_session, await _sign_in(db_session, provider, subject, email))
    sync = db_session.sync_session
    register_soft_delete_filter(sync)
    try:
        with pytest.raises(SSOAuthError, match="administrator has to activate"):
            await _sign_in(db_session, provider, subject, email)
    finally:
        event.remove(sync, "do_orm_execute", _add_soft_delete_criteria)
