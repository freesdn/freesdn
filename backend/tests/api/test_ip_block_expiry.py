# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A manual IP block lasts until the expiry the caller gave, and an address can be
blocked again after an unblock.

POST /security/ip/block takes ``expires_at`` and dropped it: every manual block
lasted the default 24 hours (lab, 2026-12-10: asked for 12:00 the next day, got
the same time as the request). And an unblock keeps the address's row (the address
is unique), but blocking looked for active rows only and inserted another: the
manual block answered 500, and the brute-force sweep, which blocks in one
transaction, rolled back every run, so nobody was blocked automatically any more.
Real PostgreSQL.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints.security import block_ip
from app.core.dependencies import CurrentUser
from app.models.core import User
from app.schemas.security_audit import IPBlockCreate
from app.services.security_audit import PersistentSecurityAuditService as Svc

# The administrator's own address, which nobody may block (test_ip_block_enforcement).
_REQUEST = SimpleNamespace(client=SimpleNamespace(host="198.51.100.1"))


def _super_admin() -> CurrentUser:
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=uuid4(),
        role="super_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=["*"])


async def test_the_block_ends_when_the_caller_said(db_session) -> None:
    until = (datetime.now(UTC) + timedelta(hours=3)).replace(microsecond=0)

    answer = await block_ip(
        IPBlockCreate(ip_address="203.0.113.7", expires_at=until),
        _REQUEST,
        db_session,
        _super_admin(),
    )

    assert answer.expires_at == until


async def test_without_an_expiry_the_default_still_applies(db_session) -> None:
    before = datetime.now(UTC)

    answer = await block_ip(
        IPBlockCreate(ip_address="203.0.113.8"), _REQUEST, db_session, _super_admin()
    )

    assert timedelta(hours=23) < answer.expires_at - before < timedelta(hours=25)


@pytest.mark.parametrize(
    "until",
    [datetime.now(UTC) - timedelta(minutes=1), datetime.now() + timedelta(hours=1)],
    ids=["in the past", "no time zone"],
)
async def test_an_expiry_that_cannot_be_kept_is_refused(db_session, until) -> None:
    with pytest.raises(HTTPException) as refused:
        await block_ip(
            IPBlockCreate(ip_address="203.0.113.9", expires_at=until),
            _REQUEST,
            db_session,
            _super_admin(),
        )
    assert refused.value.status_code == 422


async def test_an_address_can_be_blocked_again_after_an_unblock(db_session) -> None:
    admin = _super_admin()
    await block_ip(IPBlockCreate(ip_address="203.0.113.10"), _REQUEST, db_session, admin)
    await Svc.unblock_ip(db_session, "203.0.113.10")

    again = await block_ip(IPBlockCreate(ip_address="203.0.113.10"), _REQUEST, db_session, admin)

    assert again.is_active is True
    assert again.unblocked_at is None
    assert await Svc.is_ip_blocked(db_session, "203.0.113.10")


async def test_the_brute_force_block_reaches_an_address_unblocked_before(db_session) -> None:
    admin = _super_admin()
    await block_ip(IPBlockCreate(ip_address="203.0.113.11"), _REQUEST, db_session, admin)
    await Svc.unblock_ip(db_session, "203.0.113.11")
    for _ in range(10):
        await Svc.record_failed_login(db_session, username="admin", ip_address="203.0.113.11")

    block = await Svc.auto_block_brute_force(db_session, "203.0.113.11", username="admin")

    assert block is not None and block.reason == "brute_force"
    assert await Svc.is_ip_blocked(db_session, "203.0.113.11")
