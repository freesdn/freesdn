# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A provider marked for an owner check keeps working until it is confirmed (row 50).

Before 056 a hard-deleted organization's providers lost their organization and
became platform providers; nothing recorded whose they were. 077 marks every provider
with no organization at the upgrade. A marked provider still sends; an unscoped super
administrator confirms it here (an audited change) or deletes it. Real PostgreSQL.
"""

from __future__ import annotations

from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select
from starlette.requests import Request

from app.api.v1.endpoints import notifications as endpoint
from app.core.dependencies import CurrentUser
from app.models.core import Organization, User
from app.models.notification import NotificationProviderRecord
from app.models.security_audit import AuditLogRecord
from app.services.notification import NotificationChannel, NotificationService

SMTP = {"host": "smtp.example.test", "port": 587, "from_email": "freesdn@example.test"}


def _request(provider_id) -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "scheme": "http",
            "server": ("testserver", 80),
            "path": f"/api/v1/notifications/providers/{provider_id}/confirm-owner",
            "root_path": "",
            "query_string": b"",
            "headers": [],
            "client": ("192.0.2.7", 50000),
        }
    )


async def _account(db_session, org_id, role: str) -> CurrentUser:
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        username=f"oc-{uuid4().hex[:8]}",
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
    row = Organization(name="owner check", slug=uuid4().hex)
    db_session.add(row)
    await db_session.flush()
    return row


async def _platform_provider(db_session, super_admin, *, marked: bool):
    made = await endpoint.create_provider(
        endpoint.ProviderCreateRequest(name="mail", provider_type="smtp", config=dict(SMTP)),
        session=db_session,
        current_user=super_admin,
    )
    record = await db_session.get(NotificationProviderRecord, UUID(made.id))
    assert record is not None and record.organization_id is None
    record.owner_check_pending = marked
    await db_session.commit()
    return made, record


async def test_a_new_platform_provider_is_not_marked(db_session):
    super_admin = await _account(db_session, None, "super_admin")
    made, _ = await _platform_provider(db_session, super_admin, marked=False)
    assert made.owner_check_pending is False


async def test_a_marked_provider_keeps_sending_until_confirmed(db_session):
    super_admin = await _account(db_session, None, "super_admin")
    _, record = await _platform_provider(db_session, super_admin, marked=True)
    listed = await endpoint.list_providers(
        session=db_session, current_user=super_admin, channel=None, enabled_only=False
    )
    assert [p.owner_check_pending for p in listed if p.id == str(record.id)] == [True]
    service = NotificationService(db=db_session)
    await service.load_providers_from_db(None)
    assert NotificationChannel.EMAIL in service._providers


async def test_a_super_admin_confirms_it_and_the_change_is_audited(db_session):
    super_admin = await _account(db_session, None, "super_admin")
    _, record = await _platform_provider(db_session, super_admin, marked=True)
    confirmed = await endpoint.confirm_provider_owner(
        record.id,
        request=_request(record.id),
        session=db_session,
        current_user=super_admin,
    )
    endpoint.ProviderResponse.model_validate(confirmed.model_dump())
    assert confirmed.owner_check_pending is False
    await db_session.refresh(record)
    assert record.owner_check_pending is False
    assert record.is_enabled is True
    audited = (
        (
            await db_session.execute(
                select(AuditLogRecord).where(
                    AuditLogRecord.resource_type == "notification_provider",
                    AuditLogRecord.resource_id == str(record.id),
                )
            )
        )
        .scalars()
        .all()
    )
    assert len(audited) == 1
    assert audited[0].actor_id == str(super_admin.id)


async def test_an_org_admin_cannot_confirm_one(db_session, org):
    super_admin = await _account(db_session, None, "super_admin")
    _, record = await _platform_provider(db_session, super_admin, marked=True)
    admin = await _account(db_session, org.id, "org_admin")
    with pytest.raises(HTTPException) as refused:
        await endpoint.confirm_provider_owner(
            record.id, request=_request(record.id), session=db_session, current_user=admin
        )
    assert refused.value.status_code == 403
    await db_session.refresh(record)
    assert record.owner_check_pending is True


async def test_an_organizations_provider_is_not_found(db_session, org):
    super_admin = await _account(db_session, None, "super_admin")
    _, record = await _platform_provider(db_session, super_admin, marked=False)
    record.organization_id = org.id
    await db_session.commit()
    with pytest.raises(HTTPException) as missing:
        await endpoint.confirm_provider_owner(
            record.id, request=_request(record.id), session=db_session, current_user=super_admin
        )
    assert missing.value.status_code == 404
