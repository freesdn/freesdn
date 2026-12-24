# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A webhook whose stored secret or address was sealed with another key fails with that
reason (E1214). Real PostgreSQL, committed rows.

After a restore onto another installation, or a changed SECRET_KEY, the secret was opened
before the attempt was counted. The delivery stayed pending, was queued again every 15
minutes for as long as its row was kept, and never became a dead letter; the event went to
none of the organization's later webhooks either.
"""

from __future__ import annotations

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select, update

from app.db.session import CelerySessionLocal
from app.models.webhooks import DeliveryStatus, Webhook, WebhookDeadLetter, WebhookDelivery
from app.services.webhooks import PersistentWebhookService
from app.tasks import webhooks as webhook_tasks
from tests.services.test_webhook_at_least_once import (
    _dispatch,
    _envelope,
    _make_webhook,
    _rows,
    _run,
    queued,
    receiver,
    webhook,
)

__all__ = ["queued", "receiver", "webhook"]

REASONS = {
    "secret": "The signing secret of this webhook was saved with another SECRET_KEY and "
    "cannot be read. Enter it again on the Webhooks page",
    "url": "The address of this webhook was saved with another SECRET_KEY and cannot be read. "
    "Enter it again on the Webhooks page",
}


async def _seal_with_another_key(webhook_id, column: str) -> None:
    token = Fernet(Fernet.generate_key()).encrypt(b"https://198.51.100.7/hook").decode()
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Webhook).where(Webhook.id == webhook_id).values({column: f"fernet:{token}"})
        )
        await db.commit()


@pytest.mark.parametrize("column", ["secret", "url"])
async def test_it_fails_with_its_reason_and_ends(webhook, receiver, queued, column) -> None:
    await _seal_with_another_key(webhook.id, column)
    await _dispatch(_envelope(webhook.org), webhook.org)

    (row,) = await _rows(webhook.id)
    assert (row.status, row.error_message) == (DeliveryStatus.RETRYING, REASONS[column])
    assert queued == [str(row.id)]

    async with CelerySessionLocal() as db:
        await db.execute(
            update(WebhookDelivery)
            .where(WebhookDelivery.id == row.id)
            .values(attempt_number=webhook_tasks.MAX_ATTEMPTS - 1)
        )
        await db.commit()
    await _run(webhook_tasks.retry_webhook_delivery, str(row.id))

    (row,) = await _rows(webhook.id)
    assert (row.status, row.error_message) == (DeliveryStatus.FAILED, REASONS[column])
    assert row.attempt_number == webhook_tasks.MAX_ATTEMPTS
    async with CelerySessionLocal() as db:
        dead = (
            await db.scalars(
                select(WebhookDeadLetter).where(WebhookDeadLetter.webhook_id == webhook.id)
            )
        ).one()
    assert dead.failure_reason == REASONS[column]
    assert receiver.posts == []


async def test_the_other_webhooks_get_the_event(webhook, receiver, queued) -> None:
    second = await _make_webhook(webhook.org)
    await _seal_with_another_key(webhook.id, "secret")

    assert await _dispatch(_envelope(webhook.org), webhook.org) == 2

    assert [r.status for r in await _rows(webhook.id)] == [DeliveryStatus.RETRYING]
    assert [r.status for r in await _rows(second)] == [DeliveryStatus.DELIVERED]


async def test_a_test_delivery_says_the_reason(webhook, receiver, queued) -> None:
    await _seal_with_another_key(webhook.id, "secret")
    async with CelerySessionLocal() as db:
        said = await PersistentWebhookService.test_webhook(db, webhook.id)
        await db.commit()
    assert said["error"] == REASONS["secret"]


async def test_a_secret_that_can_be_read_still_signs(webhook, receiver, queued) -> None:
    async with CelerySessionLocal() as db:
        await PersistentWebhookService.update_webhook(db, webhook.id, {"secret": "s3"})
        await db.commit()
    receiver.status = 503
    await _dispatch(_envelope(webhook.org), webhook.org)
    receiver.status = 200
    (row,) = await _rows(webhook.id)
    await _run(webhook_tasks.retry_webhook_delivery, str(row.id))

    assert len(receiver.posts) == 2
    for post in receiver.posts:
        assert post["headers"]["X-Webhook-Signature"]
        assert post["headers"]["X-Webhook-Timestamp"]
        assert post["headers"]["X-Webhook-Event-Id"] == row.event_id
