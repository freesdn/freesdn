# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Retry failed notifications under the persisted delivery's authority.

Only the next attempt on an owned failed row may send. A PostgreSQL row lock
serializes competing retries until their outcome commits. Explicit providers
must remain enabled and match the delivery organization and channel. Platform
retries may use only platform providers, never a tenant's default provider.

Queue submission logs success only after the broker call returns; a failed
submission remains visible and is not a durable dead-letter queue. Delivery
content still comes from the trusted task payload. A crash after a provider
accepts a message but before commit can cause a duplicate on a later retry;
this module does not provide a transactional outbox or exactly-once effects.
"""

import asyncio
import logging
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy import update as sa_update

from app.core.celery_app import celery_app
from app.core.url_secrets import reply_text
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.models.alert_rules import Alert, AlertStatus
from app.models.core import Organization
from app.models.notification import NotificationDelivery, NotificationProviderRecord
from app.services.notification import (
    DeliveryResult,
    DeliveryStatus,
    NotificationChannel,
    NotificationPayload,
    NotificationService,
)

logger = logging.getLogger("freesdn.tasks.notification_retry")

# Public knobs — referenced from dispatch_notifications too.
DEFAULT_MAX_RETRIES: int = 5
MAX_BACKOFF_MINUTES: int = 60


# ---------------------------------------------------------------------------
# Helpers — error classification + backoff
# ---------------------------------------------------------------------------

# Substrings indicating a *permanent* failure that should NOT be retried.
# Anything outside this list is treated as transient (network blip, 5xx,
# rate limit, timeout) and retried with backoff.
_PERMANENT_ERROR_MARKERS: tuple[str, ...] = (
    "header injection",
    "smtp permanent failure",
    "invalid email",
    "config error",
    "no provider configured",
    "ssrf",
    "unauthorized",  # 401 — credentials wrong, retry won't help
    "forbidden",  # 403
    "bad request",  # 400
    "not found",  # 404
    "user-disabled",
    "channel disabled",
)


def is_transient_error(error: str | None) -> bool:
    """Return True if ``error`` looks like a retryable transient failure.

    Permanent failures (bad config, 4xx-except-429, SSRF, header injection)
    are intentionally NOT retried — flooding a misconfigured webhook with
    100 retries serves no one.
    """
    if not error:
        # Generic failure with no error string — assume transient and retry
        # rather than silently dropping. The DLQ guard prevents loops.
        return True
    e = error.lower()
    # 429 (rate limit) IS transient — Slack/Twilio will accept later.
    if "429" in e or "rate limit" in e or "too many requests" in e:
        return True
    return not any(marker in e for marker in _PERMANENT_ERROR_MARKERS)


def _backoff_minutes(attempt: int) -> int:
    """Exponential backoff capped at ``MAX_BACKOFF_MINUTES`` minutes.

    attempt=1 → 2 min, 2 → 4, 3 → 8, 4 → 16, 5 → 32, 6+ → 60.
    """
    return min(2 ** min(attempt, 6), MAX_BACKOFF_MINUTES)


# ---------------------------------------------------------------------------
# The retry intent, recorded with its delivery (G11-1)
# ---------------------------------------------------------------------------

#: The sweep sends again a retry this long past its due time whose attempt never came.
RETRY_SWEEP_GRACE_SECONDS = 600
#: A retry the sweep queued is not queued again by it before this long.
RETRY_SWEEP_CLAIM_SECONDS = 900
#: The most retries one sweep sends again.
RETRY_SWEEP_LIMIT = 100


def retry_due_at(attempt: int, now: datetime | None = None) -> datetime:
    """When the attempt after ``attempt`` is due: :func:`schedule_retry`'s countdown."""
    return (now or datetime.now(UTC)) + timedelta(minutes=_backoff_minutes(attempt))


def retry_payload(
    *,
    provider_id: str | None,
    recipient: str,
    body: str,
    body_html: str | None,
    max_retries: int,
    organization_id: str | None,
    alert_id: str | None = None,
) -> dict[str, Any]:
    """What a retry sends, kept on its delivery (the title is the delivery's subject,
    the channel its own column). The organization is kept too: the delivery's column
    is cleared when its organization is deleted, and a retry rebuilt from it would go
    out through the platform's providers (gate 11, High 8). ``alert_id``: the
    alert a firing notification announces (:data:`ALERT_ENDED`).

    The recipient is kept sealed with the field key, as the rule settings it was opened
    from are: a database dump or backup does not carry the address, a webhook URL that
    is its own credential included (R24). The sweep opens it (:func:`_swept_kwargs`)."""
    from app.core.channel_secrets import seal_value

    payload: dict[str, Any] = {
        "provider_id": provider_id,
        "recipient": seal_value(recipient),
        "body": body,
        "body_html": body_html,
        "max_retries": max_retries,
        "organization_id": organization_id,
    }
    if alert_id is not None:
        payload["alert_id"] = alert_id
    return payload


#: The payload key naming an attempt the retry task claimed and has not recorded yet.
CLAIMED = "claimed_attempt"

#: The payload key naming an attempt the sweep has sent once more after its worker
#: stopped holding it. Stopped holding it again, it counts as sent: a provider that took
#: it while each worker died before the record was sent it on every sweep (12-18 review).
RESENT = "resent_attempt"


#: A firing notification's retry whose alert has resolved (or is gone) is not sent: it
#: arrived after the resolve notification and read as an alert still open (G05-8 M4).
ALERT_ENDED = "Not sent: its alert resolved before this retry"


async def record_retry_intent(
    db: Any, *, delivery_id: Any, attempt: int, payload: dict[str, Any]
) -> bool:
    """Record on the delivery, in the caller's transaction, that its next attempt is
    due and what it sends, so a retry the broker loses is sent by the sweep
    (:func:`sweep_due_retries`). In a savepoint of its
    own: a failure leaves the caller's transaction as it was. Whether it was recorded."""
    try:
        async with db.begin_nested():
            result = await db.execute(
                sa_update(NotificationDelivery)
                .where(NotificationDelivery.id == UUID(str(delivery_id)))
                .values(retry_due_at=retry_due_at(attempt), retry_payload=payload)
                .execution_options(synchronize_session=False)
            )
        return bool(getattr(result, "rowcount", 0))
    except Exception:
        logger.warning(
            "notification.delivery.retry_intent_not_recorded delivery_id=%s", delivery_id
        )
        return False


# ---------------------------------------------------------------------------
# Public scheduling helper (called from dispatch_notifications)
# ---------------------------------------------------------------------------


def schedule_retry(
    *,
    delivery_id: str,
    provider_id: str | None,
    channel: str,
    recipient: str,
    title: str,
    body: str,
    body_html: str | None,
    organization_id: str | None,
    error: str | None,
    attempt: int = 1,
    max_retries: int = DEFAULT_MAX_RETRIES,
    alert_id: str | None = None,
) -> bool:
    """Return whether the broker accepted scheduling the next bounded attempt.

    The caller owns committing the failed delivery before this operation.
    False means no acknowledgement, not proof that a timed-out broker could
    not have accepted a task. Logs contain identifiers, not message content
    or transport exceptions. They are not a recoverable payload store.
    """
    if (
        type(attempt) is not int
        or type(max_retries) is not int
        or not 1 <= attempt < max_retries <= DEFAULT_MAX_RETRIES
    ):
        logger.error(
            "notification.delivery.retry_not_scheduled",
            extra={
                "delivery_id": delivery_id,
                "provider_id": provider_id,
                "channel": channel,
                "organization_id": organization_id,
                "attempt": attempt,
            },
        )
        return False

    if not is_transient_error(error):
        logger.info(
            "notification.delivery.permanent_failure",
            extra={
                "delivery_id": delivery_id,
                "provider_id": provider_id,
                "channel": channel,
                "organization_id": organization_id,
                "attempt": attempt,
            },
        )
        return False

    countdown = _backoff_minutes(attempt) * 60

    try:
        retry_notification_delivery.apply_async(
            kwargs={
                "delivery_id": delivery_id,
                "provider_id": provider_id,
                "channel": channel,
                "recipient": recipient,
                "title": title,
                "body": body,
                "body_html": body_html,
                "organization_id": organization_id,
                "attempt": attempt + 1,
                "max_retries": max_retries,
                **({"alert_id": alert_id} if alert_id is not None else {}),
            },
            countdown=countdown,
            queue="default",
        )
    except Exception:
        logger.warning(
            "notification.delivery.retry_enqueue_failed delivery_id=%s",
            delivery_id,
        )
        return False
    logger.info(
        "notification.delivery.retry_scheduled",
        extra={
            "delivery_id": delivery_id,
            "provider_id": provider_id,
            "channel": channel,
            "organization_id": organization_id,
            "attempt": attempt,
            "next_attempt": attempt + 1,
            "countdown_seconds": countdown,
        },
    )
    return True


#: How many times, a minute apart, a retry looks again for a delivery its sender had not
#: committed yet (a long evaluation pass commits its first attempts at its end).
UNCOMMITTED_LOOKS = 10


def _look_again(kwargs: dict[str, Any]) -> bool:
    """Queue this retry again in a minute, one look later. Whether the broker took it."""
    try:
        retry_notification_delivery.apply_async(
            kwargs={**kwargs, "looked": int(kwargs.get("looked") or 0) + 1},
            countdown=60,
            queue="default",
        )
    except Exception:
        logger.warning(
            "notification.delivery.retry_look_again_failed delivery_id=%s",
            kwargs.get("delivery_id"),
        )
        return False
    return True


# ---------------------------------------------------------------------------
# Async worker body
# ---------------------------------------------------------------------------


async def _alert_ended(
    session: Any, *, delivery_id: str, alert_uuid: UUID, attempt: int, hold: bool = False
) -> dict[str, Any] | None:
    """Dead-letter the retry (``ALERT_ENDED``) when the alert its firing notice announces
    has resolved or is gone, and return the outcome; ``None`` while the alert is open.

    ``hold`` reads the alert ``FOR SHARE`` in the transaction that claims the attempt: a
    resolve in flight is waited for and seen. The retry checked the alert only before
    its provider lookup; resolved and announced during the lookup, the alert was then
    announced as firing (12-17 evening logic review, Medium). The resolve locks no
    delivery row, so the lock order (delivery, then alert) cannot deadlock with it.
    """
    statement = select(Alert.status).where(Alert.id == alert_uuid)
    if hold:
        statement = statement.with_for_update(read=True)
    alert_status = (await session.execute(statement)).scalar_one_or_none()
    if alert_status is not None and str(alert_status) != AlertStatus.RESOLVED.value:
        return None
    await _mark_dead_letter(
        session, delivery_id=delivery_id, attempt=attempt - 1, error=ALERT_ENDED
    )
    await session.commit()
    logger.info("notification.delivery.retry_alert_ended delivery_id=%s", delivery_id)
    return {"success": False, "error": "alert_resolved", "dead_letter": True}


async def _do_retry(
    *,
    delivery_id: str,
    provider_id: str | None,
    channel: str,
    recipient: str,
    title: str,
    body: str,
    body_html: str | None,
    organization_id: str | None,
    attempt: int,
    max_retries: int,
    looked: int = 0,
    alert_id: str | None = None,
) -> dict[str, Any]:
    """Retry only the current failed attempt under its persisted tenant scope.

    A delivery not committed yet (its sender's transaction is still open) is looked for
    again a minute later, :data:`UNCOMMITTED_LOOKS` times. An attempt that failed and
    whose next one cannot be queued is moved to the dead letters, never left as a
    failed attempt nothing will retry.

    The row lock prevents concurrent workers from sending the same committed
    attempt. A provider effect followed by a failed database commit is still
    uncertain: this is not an exactly-once protocol or a transactional outbox.
    """
    try:
        delivery_uuid = UUID(delivery_id)
        organization_uuid = UUID(organization_id) if organization_id is not None else None
        provider_uuid = UUID(provider_id) if provider_id is not None else None
        alert_uuid = UUID(alert_id) if alert_id is not None else None
        ch_enum = NotificationChannel(channel)
    except (ValueError, TypeError, AttributeError):
        return {"success": False, "error": "invalid_retry_arguments"}
    if (
        type(attempt) is not int
        or type(max_retries) is not int
        or not 2 <= attempt <= max_retries <= DEFAULT_MAX_RETRIES
    ):
        return {"success": False, "error": "invalid_retry_arguments"}

    try:
        async with AsyncSessionLocal() as session:
            # One read of the row by its id, under its lock, and its eligibility judged
            # on that same row: a first read for an eligible row and a second for any
            # row by the id could miss a delivery committed between them.
            delivery = (
                await session.execute(
                    select(NotificationDelivery)
                    .where(NotificationDelivery.id == delivery_uuid)
                    .with_for_update()
                )
            ).scalar_one_or_none()
            if delivery is not None and not (
                delivery.organization_id == organization_uuid
                and delivery.channel == ch_enum.value
                and delivery.subject == title
                and delivery.success is False
                and delivery.status == DeliveryStatus.FAILED.value
                and delivery.retry_dead_letter is False
                and delivery.attempt == attempt - 1
            ):
                return {"success": False, "error": "delivery_not_retryable"}
            if delivery is None:
                if type(looked) is int and 0 <= looked < UNCOMMITTED_LOOKS:
                    queued = _look_again(
                        {
                            "delivery_id": delivery_id,
                            "provider_id": provider_id,
                            "channel": channel,
                            "recipient": recipient,
                            "title": title,
                            "body": body,
                            "body_html": body_html,
                            "organization_id": organization_id,
                            "attempt": attempt,
                            "max_retries": max_retries,
                            "looked": looked,
                            **({"alert_id": alert_id} if alert_id is not None else {}),
                        }
                    )
                    if not queued:
                        logger.error(
                            "notification.delivery.retry_lost delivery_id=%s: not committed, "
                            "and the next look could not be queued",
                            delivery_id,
                        )
                    return {"success": False, "error": "delivery_not_committed", "queued": queued}
                logger.error(
                    "notification.delivery.retry_lost delivery_id=%s: not committed after %d looks",
                    delivery_id,
                    UNCOMMITTED_LOOKS,
                )
                return {"success": False, "error": "delivery_not_retryable"}
            if organization_uuid is not None:
                organization = await session.execute(
                    select(Organization.id).where(
                        Organization.id == organization_uuid,
                        Organization.is_active.is_(True),
                        Organization.deleted_at.is_(None),
                    )
                )
                if organization.scalar_one_or_none() is None:
                    return {"success": False, "error": "delivery_not_retryable"}
            if alert_uuid is not None:
                ended = await _alert_ended(
                    session, delivery_id=delivery_id, alert_uuid=alert_uuid, attempt=attempt
                )
                if ended is not None:
                    return ended

            service = NotificationService(session)
            runtime = None
            if provider_uuid is not None:
                # No fallback from an explicit stale, disabled or foreign ID.
                record = (
                    await session.execute(
                        select(NotificationProviderRecord).where(
                            NotificationProviderRecord.id == provider_uuid,
                            NotificationProviderRecord.organization_id == organization_uuid,
                            NotificationProviderRecord.channel == ch_enum.value,
                            NotificationProviderRecord.is_enabled.is_(True),
                        )
                    )
                ).scalar_one_or_none()
                if record is not None:
                    runtime = service._build_runtime_provider(record)
            elif organization_uuid is not None:
                # A fresh worker has no in-memory providers. Load only this org.
                await service.load_providers_from_db(organization_id=organization_uuid)
                runtime = service._providers.get(ch_enum)
            else:
                # list_providers(None) means all organizations for management.
                # A platform-scoped delivery may use only a platform provider.
                record = (
                    await session.execute(
                        select(NotificationProviderRecord)
                        .where(
                            NotificationProviderRecord.organization_id.is_(None),
                            NotificationProviderRecord.channel == ch_enum.value,
                            NotificationProviderRecord.is_enabled.is_(True),
                        )
                        .order_by(
                            NotificationProviderRecord.is_default.desc(),
                            NotificationProviderRecord.created_at.desc(),
                            NotificationProviderRecord.id,
                        )
                        .limit(1)
                    )
                ).scalar_one_or_none()
                if record is not None:
                    runtime = service._build_runtime_provider(record)

            if runtime is None:
                await _mark_dead_letter(
                    session,
                    delivery_id=delivery_id,
                    attempt=attempt,
                    error="No provider available for retry",
                )
                await session.commit()
                return {"success": False, "error": "no_provider", "dead_letter": True}

            # The attempt is claimed before the send. A copy of this retry waiting on the
            # row's lock took it as soon as a failed commit's rollback let it go, found
            # the attempt before this one and sent again before the send was recorded.
            # Claimed, the row names this attempt: a copy
            # refuses it, and the sweep sends it again only once the claim has lapsed
            # (a worker stopped between the claim and the record). The payload names
            # the claimed attempt until the attempt is recorded: the sweep tells such a
            # claim from an attempt that ran, and sends the claimed one again, the last
            # one included (12-17 late review, Medium).
            if alert_uuid is not None:
                # Again, after the provider lookup, in the claim's transaction.
                ended = await _alert_ended(
                    session,
                    delivery_id=delivery_id,
                    alert_uuid=alert_uuid,
                    attempt=attempt,
                    hold=True,
                )
                if ended is not None:
                    return ended
            claimed: dict[str, Any] = {
                "attempt": attempt,
                "retry_due_at": datetime.now(UTC) + timedelta(seconds=RETRY_SWEEP_CLAIM_SECONDS),
            }
            if isinstance(delivery.retry_payload, dict):
                claimed["retry_payload"] = {**delivery.retry_payload, CLAIMED: attempt}
            else:
                # A retry queued after its intent's savepoint failed has no payload on
                # its row: the claim records this task's own, or a worker stopped before
                # the send left an attempt the sweep cannot rebuild (12-18 review). As
                # JSONB holds it: a NUL in the body (a webhook's answer quoted in it) may
                # be what failed the intent, and it failed the claim too, so the retry
                # was never sent (12-18 recheck). The send keeps the body as it came.
                from app.services.adapter_staging import storable_json

                claimed["retry_payload"] = storable_json(
                    {
                        **retry_payload(
                            provider_id=provider_id,
                            recipient=recipient,
                            body=body,
                            body_html=body_html,
                            max_retries=max_retries,
                            organization_id=organization_id,
                            alert_id=alert_id,
                        ),
                        CLAIMED: attempt,
                    }
                )
            await session.execute(
                sa_update(NotificationDelivery)
                .where(NotificationDelivery.id == delivery_uuid)
                .values(**claimed)
            )
            await session.commit()
            payload = NotificationPayload(title=title, body=body, body_html=body_html)
            try:
                result: DeliveryResult = await runtime.send(recipient, payload)
            except Exception:
                result = DeliveryResult(
                    success=False,
                    channel=ch_enum,
                    status=DeliveryStatus.FAILED,
                    error="Notification retry failed",
                    provider=getattr(runtime, "provider_type", None),
                )

            if result.success:
                sent = {
                    "status": result.status.value,
                    "success": True,
                    "attempt": attempt,
                    "last_error": None,
                    # A send's note stays with it, as the first send's does: an SMTP
                    # message the relay never confirmed read as confirmed.
                    "error_message": reply_text(result.error),
                    "retry_dead_letter": False,
                    "sent_at": datetime.now(UTC),
                    "retry_due_at": None,
                    "retry_payload": None,
                }
                await session.execute(
                    sa_update(NotificationDelivery)
                    .where(
                        NotificationDelivery.id == delivery_uuid,
                        NotificationDelivery.attempt == attempt,
                        NotificationDelivery.success.is_(False),
                    )
                    .values(**sent)
                )
                try:
                    await session.commit()
                except Exception:
                    # The provider took the message: a row left a failed attempt became
                    # due, and the sweep sent it again (gate 11, Medium 9). A
                    # second commit, in a fresh session, records the send while the row
                    # still holds this attempt's claim; the first error stands either way.
                    with suppress(Exception):
                        await session.rollback()
                    await _record_sent_again(delivery_uuid, attempt, sent)
                    raise
                logger.info(
                    "notification.delivery.retry_completed delivery_id=%s attempt=%d",
                    delivery_id,
                    attempt,
                )
                return {"success": True, "attempt": attempt, "status": result.status.value}

            if attempt >= max_retries or not is_transient_error(result.error):
                await _mark_dead_letter(
                    session,
                    delivery_id=delivery_id,
                    attempt=attempt,
                    error=reply_text(result.error),
                )
                await session.commit()
                logger.error(
                    "notification.delivery.dlq delivery_id=%s attempt=%d",
                    delivery_id,
                    attempt,
                )
                return {"success": False, "dead_letter": True, "error": reply_text(result.error)}

            # The next attempt's payload as JSONB holds it, as the claim's: a NUL in the
            # body failed this record, the claim stayed, and the sweep sent this attempt
            # again in place of the next (12-18). The next send keeps the body.
            from app.services.adapter_staging import storable_json

            await session.execute(
                sa_update(NotificationDelivery)
                .where(NotificationDelivery.id == delivery_uuid)
                .values(
                    status=DeliveryStatus.FAILED.value,
                    success=False,
                    attempt=attempt,
                    last_error=reply_text(result.error),
                    error_message=reply_text(result.error),
                    retry_due_at=retry_due_at(attempt),
                    retry_payload=storable_json(
                        retry_payload(
                            provider_id=provider_id,
                            recipient=recipient,
                            body=body,
                            body_html=body_html,
                            max_retries=max_retries,
                            organization_id=organization_id,
                            alert_id=alert_id,
                        )
                    ),
                )
            )
            await session.commit()
            scheduled = schedule_retry(
                delivery_id=delivery_id,
                provider_id=provider_id,
                channel=channel,
                recipient=recipient,
                title=title,
                body=body,
                body_html=body_html,
                organization_id=organization_id,
                error=reply_text(result.error),
                attempt=attempt,
                max_retries=max_retries,
                alert_id=alert_id,
            )
            if not scheduled:
                # Recorded with the row above: the sweep sends it (G11-1).
                logger.warning(
                    "notification.delivery.retry_left_to_sweep delivery_id=%s attempt=%d",
                    delivery_id,
                    attempt,
                )
                return {
                    "success": False,
                    "rescheduled": False,
                    "left_to_sweep": True,
                    "error": reply_text(result.error),
                }
            return {"success": False, "rescheduled": scheduled, "error": reply_text(result.error)}
    except Exception:
        # Includes a failed/uncertain commit after a provider effect. Never
        # report successful persistence or serialize database/transport secrets.
        logger.warning("notification.delivery.retry_state_unavailable")
        return {"success": False, "error": "retry_state_unavailable"}


async def _record_sent_again(delivery_id: UUID, attempt: int, sent: dict[str, Any]) -> None:
    """Record a send whose commit failed, in a fresh session, while the row still holds
    this attempt's claim (best effort: a database still down leaves it for the sweep
    once the claim lapses)."""
    with suppress(Exception):
        async with AsyncSessionLocal() as session:
            await session.execute(
                sa_update(NotificationDelivery)
                .where(
                    NotificationDelivery.id == delivery_id,
                    NotificationDelivery.success.is_(False),
                    NotificationDelivery.attempt == attempt,
                )
                .values(**sent)
            )
            await session.commit()


async def _mark_dead_letter(
    session: Any,
    *,
    delivery_id: str,
    attempt: int,
    error: str | None,
) -> None:
    """Flip the row to DLQ state with the final error."""
    await session.execute(
        sa_update(NotificationDelivery)
        .where(NotificationDelivery.id == UUID(delivery_id))
        .values(
            status=DeliveryStatus.FAILED.value,
            success=False,
            attempt=attempt,
            last_error=error,
            error_message=error,
            retry_dead_letter=True,
            retry_due_at=None,
            retry_payload=None,
        )
    )


def _abandoned(row: Any) -> bool:
    """Whether the row holds an attempt the retry task claimed and never recorded (its
    worker stopped between the claim and the record): that attempt is sent again."""
    payload = row.retry_payload
    return (
        isinstance(payload, dict)
        and type(payload.get(CLAIMED)) is int
        and payload.get(CLAIMED) == row.attempt
        and payload.get(RESENT) != row.attempt
    )


def _swept_kwargs(row: Any) -> dict[str, Any] | None:
    """The retry task's arguments for a delivery whose recorded retry never came, or
    None when they cannot be rebuilt (no payload, retries used up, or arguments the
    retry task refuses: a provider id that is no UUID, a channel it does not know).

    An attempt claimed and never recorded is sent again under its own number; the
    sweep reopens the claim (:func:`_reopened`)."""
    from app.core.channel_secrets import is_sealed, open_value

    payload = row.retry_payload
    if not isinstance(payload, dict):
        return None
    # Kept sealed (R24): opened here. One this key cannot open stays sealed and is not
    # sent: the retry cannot be rebuilt.
    recipient, body = open_value(payload.get("recipient")), payload.get("body")
    body_html, provider_id = payload.get("body_html"), payload.get("provider_id")
    max_retries = payload.get("max_retries")
    owner = payload.get("organization_id")
    alert_id = payload.get("alert_id")
    current = str(row.organization_id) if row.organization_id else None
    if (
        "organization_id" not in payload
        or not isinstance(owner, str | None)
        or owner != current
        or not isinstance(recipient, str)
        or is_sealed(recipient)
        or not isinstance(body, str)
        or not isinstance(body_html, str | None)
        or not isinstance(provider_id, str | None)
        or not isinstance(alert_id, str | None)
        or type(max_retries) is not int
        or not isinstance(row.subject, str)
        or type(row.attempt) is not int
    ):
        return None
    attempt = row.attempt if _abandoned(row) else row.attempt + 1
    if not 2 <= attempt <= max_retries <= DEFAULT_MAX_RETRIES:
        return None
    # Refused by the retry task, they would be queued again by every sweep.
    try:
        NotificationChannel(row.channel)
        if provider_id is not None:
            UUID(provider_id)
        if alert_id is not None:
            UUID(alert_id)
    except ValueError:
        return None
    return {
        "delivery_id": str(row.id),
        "provider_id": provider_id,
        "channel": row.channel,
        "recipient": recipient,
        "title": row.subject,
        "body": body,
        "body_html": body_html,
        "organization_id": current,
        "attempt": attempt,
        "max_retries": max_retries,
        **({"alert_id": alert_id} if alert_id is not None else {}),
    }


def _reopened(row: Any) -> dict[str, Any]:
    """What the sweep writes to a row whose claimed attempt it sends again: the attempt
    before it, which the retry task takes, and the payload without the claim."""
    if not _abandoned(row):
        return {}
    payload = {k: v for k, v in row.retry_payload.items() if k != CLAIMED}
    payload[RESENT] = row.attempt
    return {"attempt": row.attempt - 1, "retry_payload": payload}


async def _sweep_due_retries(limit: int = RETRY_SWEEP_LIMIT) -> dict[str, int]:
    """Send again the retries recorded with their deliveries whose attempt never came
    (a task the broker lost, a worker stopped holding it): past their due time by
    :data:`RETRY_SWEEP_GRACE_SECONDS`. Each is claimed for
    :data:`RETRY_SWEEP_CLAIM_SECONDS` before it is queued; the retry task takes it only
    while its attempt count is the one it was queued for, so a late original and the
    sweep's copy send it once. One that cannot be rebuilt goes to the dead letters, as
    does one of an organization made inactive or deleted: the retry task refuses those
    and leaves them as they are, so each sweep would queue them again.
    """
    now = datetime.now(UTC)
    sends: list[dict[str, Any]] = []
    lost = 0
    async with AsyncSessionLocal() as session:
        rows = list(
            (
                await session.execute(
                    select(NotificationDelivery)
                    .where(
                        NotificationDelivery.retry_due_at.is_not(None),
                        NotificationDelivery.retry_due_at
                        <= now - timedelta(seconds=RETRY_SWEEP_GRACE_SECONDS),
                        NotificationDelivery.retry_dead_letter.is_(False),
                        NotificationDelivery.success.is_(False),
                        NotificationDelivery.status == DeliveryStatus.FAILED.value,
                    )
                    .order_by(NotificationDelivery.retry_due_at)
                    .limit(limit)
                    .with_for_update(skip_locked=True)
                )
            )
            .scalars()
            .all()
        )
        owners = {row.organization_id for row in rows if row.organization_id is not None}
        live: set[UUID] = set()
        if owners:
            live = set(
                (
                    await session.execute(
                        select(Organization.id).where(
                            Organization.id.in_(owners),
                            Organization.is_active.is_(True),
                            Organization.deleted_at.is_(None),
                        )
                    )
                )
                .scalars()
                .all()
            )
        for row in rows:
            gone = row.organization_id is not None and row.organization_id not in live
            kwargs = None if gone else _swept_kwargs(row)
            if kwargs is None:
                await _mark_dead_letter(
                    session,
                    delivery_id=str(row.id),
                    attempt=row.attempt,
                    error=(
                        "The retry's organization is inactive or deleted"
                        if gone
                        else "The retry was lost and cannot be sent again"
                    ),
                )
                lost += 1
                continue
            await session.execute(
                sa_update(NotificationDelivery)
                .where(NotificationDelivery.id == row.id)
                .values(
                    retry_due_at=now + timedelta(seconds=RETRY_SWEEP_CLAIM_SECONDS),
                    **_reopened(row),
                )
            )
            sends.append(kwargs)
        await session.commit()
    queued = 0
    for kwargs in sends:
        try:
            retry_notification_delivery.apply_async(kwargs=kwargs, queue="default")
        except Exception:
            # The claim lapses and the next sweep tries again.
            logger.warning(
                "notification.delivery.retry_sweep_not_queued delivery_id=%s",
                kwargs["delivery_id"],
            )
            continue
        queued += 1
    if sends or lost:
        logger.warning(
            "notification.delivery.retry_sweep queued=%d not_queued=%d lost=%d",
            queued,
            len(sends) - queued,
            lost,
        )
    return {"queued": queued, "lost": lost}


# ---------------------------------------------------------------------------
# Celery task entry point
# ---------------------------------------------------------------------------


@celery_app.task(
    name="app.tasks.notification_retry.retry_notification_delivery",
    bind=True,
    max_retries=0,  # We own retry scheduling ourselves via schedule_retry().
    soft_time_limit=60,
    time_limit=120,
)
def retry_notification_delivery(
    self: Any,
    delivery_id: str,
    provider_id: str | None,
    channel: str,
    recipient: str,
    title: str,
    body: str,
    body_html: str | None = None,
    organization_id: str | None = None,
    attempt: int = 2,
    max_retries: int = DEFAULT_MAX_RETRIES,
    looked: int = 0,
    alert_id: str | None = None,
) -> dict[str, Any]:
    """Celery task: retry a single notification delivery."""
    return asyncio.run(
        _do_retry(
            delivery_id=delivery_id,
            provider_id=provider_id,
            channel=channel,
            recipient=recipient,
            title=title,
            body=body,
            body_html=body_html,
            organization_id=organization_id,
            attempt=attempt,
            max_retries=max_retries,
            looked=looked,
            alert_id=alert_id,
        )
    )


@celery_app.task(
    name="app.tasks.notification_retry.sweep_due_retries",
    soft_time_limit=60,
    time_limit=120,
)
def sweep_due_retries() -> dict[str, int]:
    """Celery beat task: send again the retries whose attempt never came (G11-1)."""
    return asyncio.run(_sweep_due_retries())
