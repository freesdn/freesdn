# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""G05-10: a delivery's tracking row that failed its flush
(a provider message id past 255 characters) left the caller's transaction failed,
and an alert check rolled back the alert whose notification had gone out. The row is
fitted to its columns and written in a savepoint: the caller's work stands."""

from __future__ import annotations

from uuid import uuid4

from sqlalchemy import select

from app.models.core import Organization
from app.models.notification import NotificationDelivery
from app.services.notification import (
    DeliveryResult,
    DeliveryStatus,
    NotificationChannel,
    NotificationPayload,
    NotificationService,
)


def _sent(message_id: str | None) -> DeliveryResult:
    return DeliveryResult(
        success=True,
        channel=NotificationChannel.EMAIL,
        status=DeliveryStatus.SENT,
        message_id=message_id,
    )


async def test_a_message_id_past_its_column_is_not_kept_and_the_caller_s_work_stands(
    db_session,
) -> None:
    org = Organization(name="tracking", slug=uuid4().hex)
    db_session.add(org)  # the caller's own work (an alert check's alert)
    outcome = _sent("m" * 300)
    await NotificationService(db_session)._track_delivery(
        None, None, NotificationChannel.EMAIL, outcome, NotificationPayload("t" * 400, "body")
    )
    await db_session.flush()
    assert outcome.delivery_id is not None
    row = await db_session.get(NotificationDelivery, outcome.delivery_id)
    assert row is not None
    assert (row.message_id, len(row.subject or "")) == (None, 255)
    assert await db_session.get(Organization, org.id) is not None


async def test_a_tracking_row_that_fails_leaves_the_caller_s_transaction_usable(
    db_session,
) -> None:
    org = Organization(name="tracking", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    outcome = _sent("kept-id")
    # A user that does not exist: the row's foreign key refuses it at the flush.
    await NotificationService(db_session)._track_delivery(
        uuid4(), None, NotificationChannel.EMAIL, outcome, NotificationPayload("t", "body")
    )
    assert outcome.delivery_id is None
    later = Organization(name="after", slug=uuid4().hex)
    db_session.add(later)
    await db_session.flush()  # the transaction was not left failed
    found = await db_session.execute(
        select(Organization.id).where(Organization.id.in_([org.id, later.id]))
    )
    assert len(found.all()) == 2
