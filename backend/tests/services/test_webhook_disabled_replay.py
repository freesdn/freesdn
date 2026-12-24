# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A disabled webhook loses no event (E412), and a secret too long for its column is
refused by name (E429). Real PostgreSQL, committed rows.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import select, update

from app.api.v1.endpoints import webhooks as endpoint
from app.api.v1.endpoints.webhook_templates import WebhookTemplateApply
from app.core.dependencies import CurrentUser
from app.core.security_utils import decrypt_webhook_secret
from app.db.session import CelerySessionLocal
from app.models.core import User
from app.models.webhooks import DeliveryStatus, Webhook, WebhookDeadLetter, WebhookDelivery
from app.schemas.webhooks import WebhookCreate, WebhookUpdate
from app.tasks import webhooks as webhook_tasks
from tests.services.test_webhook_at_least_once import _run, queued, receiver, webhook

__all__ = ["queued", "receiver", "webhook"]


async def _disabled_with_a_delivery(webhook) -> WebhookDelivery:
    async with CelerySessionLocal() as db:
        row = WebhookDelivery(
            webhook_id=webhook.id,
            event_id=str(uuid4()),
            event_type="alert.fired",
            status=DeliveryStatus.RETRYING,
            payload={"title": "link down"},
            attempt_number=2,
        )
        db.add(row)
        await db.execute(update(Webhook).where(Webhook.id == webhook.id).values(enabled=False))
        await db.commit()
        return row


async def _dead_letters(webhook) -> list[WebhookDeadLetter]:
    async with CelerySessionLocal() as db:
        rows = await db.execute(
            select(WebhookDeadLetter).where(WebhookDeadLetter.webhook_id == webhook.id)
        )
        return list(rows.scalars())


def _admin(org) -> CurrentUser:
    user = User(id=uuid4(), email="a@example.com", organization_id=org, role="super_admin")
    return CurrentUser(user=user, permissions=["*"])


async def test_a_retry_met_by_a_disabled_webhook_is_kept(webhook, receiver, queued) -> None:
    """E412: the delivery was marked failed and nothing else, so there was nothing to
    replay once the webhook was enabled again."""
    row = await _disabled_with_a_delivery(webhook)
    await _run(webhook_tasks.retry_webhook_delivery, str(row.id))
    assert receiver.posts == []
    (kept,) = await _dead_letters(webhook)
    assert (kept.event_type, kept.payload, kept.delivery_id) == (
        "alert.fired",
        {"title": "link down"},
        row.id,
    )
    assert kept.attempt_count == 2
    assert kept.replayed_at is None


@pytest.mark.parametrize("which", ["one", "all"])
async def test_a_replay_on_a_disabled_webhook_is_refused(webhook, receiver, queued, which) -> None:
    """E412: the entry was marked replayed, and the task then dropped the event."""
    row = await _disabled_with_a_delivery(webhook)
    async with CelerySessionLocal() as db:
        db.add(
            WebhookDeadLetter(
                webhook_id=webhook.id,
                delivery_id=row.id,
                organization_id=webhook.org,
                event_type="alert.fired",
                payload={},
                attempt_count=5,
                final_attempt_at=row.created_at,
            )
        )
        await db.commit()
    (letter,) = await _dead_letters(webhook)
    async with CelerySessionLocal() as db:
        with pytest.raises(HTTPException) as exc:
            if which == "one":
                await endpoint.replay_dead_letter(
                    webhook.id, letter.id, session=db, user=_admin(webhook.org)
                )
            else:
                await endpoint.replay_all_dead_letters(
                    webhook.id, session=db, user=_admin(webhook.org)
                )
    assert exc.value.status_code == 409
    assert "disabled" in exc.value.detail
    assert queued == []
    assert [d.replayed_at for d in await _dead_letters(webhook)] == [None]


async def test_the_waiting_entries_are_counted_apart(webhook, queued) -> None:
    """E865: the total counts the replayed ones too, and the page took every entry that is
    not on its first page for a waiting one."""
    row = await _disabled_with_a_delivery(webhook)
    async with CelerySessionLocal() as db:
        for replayed_at in (None, row.created_at, row.created_at):
            db.add(
                WebhookDeadLetter(
                    webhook_id=webhook.id,
                    delivery_id=row.id,
                    organization_id=webhook.org,
                    event_type="alert.fired",
                    payload={},
                    attempt_count=5,
                    final_attempt_at=row.created_at,
                    replayed_at=replayed_at,
                )
            )
        await db.commit()
        page = await endpoint.list_dead_letters(
            webhook.id, page=1, per_page=2, session=db, user=_admin(webhook.org)
        )
    assert (page["unreplayed"], page["total"], page["pages"], len(page["items"])) == (1, 3, 2, 2)


# ── E429 ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "secret", ["x" * 128, "\u00e9" * 64, "x" * 256], ids=["plain", "accented", "long"]
)
def test_a_secret_too_long_for_its_column_is_refused(secret: str) -> None:
    """E429: it was accepted, and saving the webhook answered 500. Counted in bytes: an
    accented letter takes two."""
    with pytest.raises(ValidationError, match="127 bytes"):
        WebhookCreate(name="n", url="https://example.com/h", event_types=[], secret=secret)
    with pytest.raises(ValidationError, match="127 bytes"):
        WebhookUpdate(secret=secret)


@pytest.mark.parametrize("secret", ["x" * 127, "\u00e9" * 63], ids=["plain", "accented"])
async def test_the_longest_secret_is_stored_whole(webhook, secret: str) -> None:
    accepted = WebhookUpdate(secret=secret).secret
    async with CelerySessionLocal() as db:
        await endpoint.update_webhook(
            webhook.id, WebhookUpdate(secret=accepted), session=db, user=_admin(webhook.org)
        )
        await db.commit()
    async with CelerySessionLocal() as db:
        stored = await db.scalar(select(Webhook.secret).where(Webhook.id == webhook.id))
    assert decrypt_webhook_secret(stored) == secret


# ── nulls and limits (E974, E975) ───────────────────────────────────────────


@pytest.mark.parametrize("field", ["event_types", "name", "enabled", "verify_ssl"])
async def test_a_null_for_what_a_webhook_always_has_is_refused(webhook, field: str) -> None:
    """E974: it went to the database, which refused it, and the edit answered 500. A field
    left out keeps its value."""
    with pytest.raises(ValidationError, match="cannot be null"):
        WebhookUpdate(**{field: None})
    async with CelerySessionLocal() as db:
        saved = await endpoint.update_webhook(
            webhook.id, WebhookUpdate(description=None), session=db, user=_admin(webhook.org)
        )
        await db.commit()
    assert (saved.name, saved.event_types, saved.enabled) == ("n8n", [], True)


@pytest.mark.parametrize(
    "too_long",
    [{"name": "n" * 201}, {"secret": "s" * 128}, {"url": "https://example.com/" + "u" * 2048}],
    ids=["name", "secret", "url"],
)
def test_a_template_takes_what_a_webhook_takes(too_long: dict[str, str]) -> None:
    """E975: applying a template had none of the limits of a new webhook, and a name or a
    secret past its column answered 500."""
    with pytest.raises(ValidationError):
        WebhookTemplateApply(**{"url": "https://example.com/h", **too_long})
    assert WebhookTemplateApply(url="https://example.com/h", secret="s" * 127).name is None
