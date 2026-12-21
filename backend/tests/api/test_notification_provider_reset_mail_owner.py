# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Who may change the email provider that carries the password reset links (S7).

A reset link is mailed through the organization's email provider. An organization
administrator could point it at a mail server they run, request a reset for a super
administrator or a peer, and read the link. Changing an email provider now needs a
caller whose role is above every other account of the organization, as a change to
another account does (gate S2), or an unscoped super administrator. Real PostgreSQL.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException

from app.api.v1.endpoints import notifications as endpoint
from app.core.dependencies import CurrentUser
from app.models.core import Organization, User

SMTP = {"host": "smtp.example.test", "port": 587, "from_email": "freesdn@example.test"}


async def _account(db_session, org_id, role: str) -> CurrentUser:
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        username=f"rm-{uuid4().hex[:8]}",
        organization_id=org_id,
        role=role,
        hashed_password="x",
        is_active=True,
    )
    db_session.add(user)
    await db_session.flush()
    return CurrentUser(user=user, permissions=["*"], scoped=False)


@pytest_asyncio.fixture
async def org(db_session):
    row = Organization(name="reset mail owner", slug=uuid4().hex)
    db_session.add(row)
    await db_session.flush()
    return row


async def _create(db_session, caller, provider_type="smtp", config=None):
    return await endpoint.create_provider(
        endpoint.ProviderCreateRequest(
            name="mail", provider_type=provider_type, config=config or dict(SMTP)
        ),
        session=db_session,
        current_user=caller,
    )


async def test_an_org_admin_cannot_add_a_mail_provider_beside_a_super_admin(db_session, org):
    await _account(db_session, org.id, "super_admin")
    admin = await _account(db_session, org.id, "org_admin")
    with pytest.raises(HTTPException) as refused:
        await _create(db_session, admin)
    assert refused.value.status_code == 403
    assert "password reset links" in refused.value.detail


async def test_a_peer_org_admin_blocks_it_too(db_session, org):
    await _account(db_session, org.id, "org_admin")
    admin = await _account(db_session, org.id, "org_admin")
    with pytest.raises(HTTPException) as refused:
        await _create(db_session, admin)
    assert refused.value.status_code == 403


async def test_an_org_admin_above_everyone_else_may_add_one(db_session, org):
    await _account(db_session, org.id, "viewer")
    await _account(db_session, org.id, "site_admin")
    admin = await _account(db_session, org.id, "org_admin")
    made = await _create(db_session, admin)
    assert made.channel == "email"


async def test_another_organizations_super_admin_does_not_block_it(db_session, org):
    other = Organization(name="other", slug=uuid4().hex)
    db_session.add(other)
    await db_session.flush()
    await _account(db_session, other.id, "super_admin")
    admin = await _account(db_session, org.id, "org_admin")
    assert (await _create(db_session, admin)).channel == "email"


async def test_a_deleted_account_does_not_block_it(db_session, org):
    gone = await _account(db_session, org.id, "super_admin")
    gone.user.deleted_at = datetime.now(UTC)
    await db_session.flush()
    admin = await _account(db_session, org.id, "org_admin")
    assert (await _create(db_session, admin)).channel == "email"


async def test_other_channels_stay_open_to_an_org_admin(db_session, org, monkeypatch):
    from app.core.config import settings

    monkeypatch.setattr(settings, "NOTIFICATION_ALLOWED_HOSTS", "198.51.100.9")
    await _account(db_session, org.id, "super_admin")
    admin = await _account(db_session, org.id, "org_admin")
    made = await _create(
        db_session, admin, "generic_webhook", {"url": "http://198.51.100.9/notify"}
    )
    assert made.channel == "webhook"


async def test_an_org_admin_cannot_change_or_delete_the_super_admins_mail_provider(db_session, org):
    owner = await _account(db_session, org.id, "super_admin")
    admin = await _account(db_session, org.id, "org_admin")
    made = await _create(db_session, owner)
    provider_id = UUID(str(made.id))
    with pytest.raises(HTTPException) as changed:
        await endpoint.update_provider(
            provider_id,
            endpoint.ProviderUpdateRequest(config={**SMTP, "host": "mail.attacker.test"}),
            session=db_session,
            current_user=admin,
        )
    assert changed.value.status_code == 403
    with pytest.raises(HTTPException) as deleted:
        await endpoint.delete_provider(provider_id, session=db_session, current_user=admin)
    assert deleted.value.status_code == 403
    kept = await endpoint.update_provider(
        provider_id,
        endpoint.ProviderUpdateRequest(name="office mail"),
        session=db_session,
        current_user=owner,
    )
    assert kept.name == "office mail"
