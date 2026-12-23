# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Notification Dispatch Helpers
==========================================

Shared helper to dispatch notifications from alert rules and SLA breaches.
Parses the notification_channels JSONB config and calls NotificationService.

Retry behavior
--------------
Recipients are sent sequentially because provider checks and tracking share the
caller's mutable database session. Before the retry queue existed, a transient SMTP / Slack 5xx returned
``DeliveryResult(success=False)`` and was silently dropped. Now, every
unsuccessful result whose error shape looks transient is enqueued onto
:func:`app.tasks.notification_retry.schedule_retry` for exponential
backoff. Permanent failures (header injection, SSRF, 4xx-except-429)
short-circuit and skip the retry queue. See ``notification_retry.py``
for the classification logic.
"""

import hashlib
import logging
from collections.abc import Collection
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.task_time_limit import time_limit_in
from app.core.url_secrets import reply_text
from app.services.notification import (
    DeliveryResult,
    DeliveryStatus,
    NotificationCategory,
    NotificationChannel,
    NotificationPayload,
    NotificationPreferences,
    NotificationService,
)

logger = logging.getLogger(__name__)

# Channel name → NotificationChannel enum mapping
_CHANNEL_MAP: dict[str, NotificationChannel] = {
    "email": NotificationChannel.EMAIL,
    "slack": NotificationChannel.SLACK,
    "teams": NotificationChannel.TEAMS,
    "webhook": NotificationChannel.WEBHOOK,
    "in_app": NotificationChannel.IN_APP,
    "sms": NotificationChannel.SMS,
}


def recipient_key(channel: str, recipient: Any) -> str:
    """A recipient of a channel as a caller may keep it: hashed, never the address."""
    digest = hashlib.sha256(f"{channel}\0{recipient}".encode()).hexdigest()[:24]
    return f"{channel}:{digest}"


def channel_enabled(config: Any) -> bool:
    """A channel's stored configuration is on: anything but one saying ``enabled:
    false`` (the editor keeps a channel it turned off, with its recipients)."""
    return not (isinstance(config, dict) and config.get("enabled") is False)


#: The longest title a delivery or an in-app notification keeps (their columns).
NOTIFICATION_TITLE_MAX = 255


def bounded_title(title: str) -> str:
    """``title`` cut to what the delivery and in-app columns keep: a longer one (a long
    alert title behind "[RESOLVED] ") failed the insert, and the notification with it."""
    if len(title) <= NOTIFICATION_TITLE_MAX:
        return title
    return title[: NOTIFICATION_TITLE_MAX - 1] + "\u2026"


async def turned_off_by_user(
    db: AsyncSession, channel: NotificationChannel, recipient: Any
) -> tuple[UUID, str] | None:
    """The user whose bell or mail address ``recipient`` is, and why their saved
    preferences turn an alert off there; None when they do not, or it is nobody's own.

    The preferences were saved and never read (E124). For alerts and automation only:
    mail about the account itself (a password reset) goes through
    ``NotificationService.send`` and always goes out. Quiet hours are not applied: they
    are stored without the time zone the page asks for, and the severity is not known
    here, so they would hold back critical alerts, at the wrong hours."""
    from app.models.core import User
    from app.models.notification import NotificationPreference

    if channel == NotificationChannel.EMAIL:
        whose = func.lower(User.email) == str(recipient).strip().lower()
    elif channel == NotificationChannel.IN_APP:
        try:
            whose = User.id == UUID(str(recipient))
        except ValueError:
            return None
    else:
        return None
    saved = (
        await db.execute(
            select(
                NotificationPreference.user_id,
                NotificationPreference.enabled_channels,
                NotificationPreference.category_settings,
            )
            .join(User, User.id == NotificationPreference.user_id)
            .where(whose, User.deleted_at.is_(None))
            .limit(1)
        )
    ).first()
    if saved is None or not isinstance(saved.enabled_channels, list):
        return None
    prefs = NotificationPreferences(
        user_id=saved.user_id,
        enabled_channels=saved.enabled_channels,
        category_settings=saved.category_settings or {},
    )
    reason = prefs.turned_off(channel, NotificationCategory.ALERT.value)
    return (saved.user_id, reason) if reason else None


@dataclass(frozen=True)
class SeveralSites:
    """For a notice about several sites: which, and what it says in the bell of someone
    who may see one of them but not all. Who may see none of them is not told."""

    site_ids: frozenset[UUID]
    title: str
    body: str


async def dispatch_notifications(
    db: AsyncSession,
    channels_config: dict[str, Any] | None,
    title: str,
    body: str,
    organization_id: UUID | None = None,
    body_html: str | None = None,
    *,
    skip: Collection[str] = (),
    outcomes: dict[str, str] | None = None,
    only: Collection[str] | None = None,
    site_id: UUID | None = None,
    alert_id: UUID | None = None,
    severity: str | None = None,
    several_sites: SeveralSites | None = None,
) -> list[DeliveryResult]:
    """
    Parse a notification_channels JSONB config and send notifications.

    The config format (from AlertRule / SLAPolicy models):
        {
            "email": {"to": ["admin@example.com", "ops@example.com"]},
            "slack": {"channel": "#alerts"},
            "webhook": {"url": "https://..."},
            "teams": {"webhook_url": "https://..."},
        }

    Each recipient is sent to through the first provider of its channel, and through the
    next one only when that one failed or is at its own limit (E547,
    :meth:`NotificationService.send`).

    Returns a list of DeliveryResult for each send attempt. Transient
    failures are also enqueued onto the retry queue — the original
    ``DeliveryResult(success=False)`` is still returned so callers can
    surface the first-attempt error to the user immediately.

    ``skip``: recipients (:func:`recipient_key`) a caller settled before; not sent.
    ``alert_id``: the alert a firing notification announces: a retry of it is not sent
    once the alert has resolved (G05-8 M4).
    ``several_sites``: the subject is about these sites: the bell, also of a person the
    channel names, tells only who may see one of them, and what they may see of it.
    ``site_id``: the subject's site: the bell, also of a person the channel names, tells
    only who may see it (:func:`who_may_see_site`); None, the whole organization.
    ``outcomes``: filled with each recipient sent to: ``made`` (sent, or skipped by the
    user's preferences), ``handed`` (failed, and the retry queue took it), ``refused``
    (failed for good: retrying cannot help) or ``failed`` (failed, and nothing will
    send it again: no retry was queued); and with each enabled channel that has no
    destination (``recipient_key(channel, "")``: ``no_destination``, logged), or whose
    in-app recipients could not be read (``recipient_key("in_app", "*")``: ``failed``), or
    none of them may see the subject's sites (``recipient_key("in_app", "")``: ``unseen``,
    logged once: it is owed to nobody, so a caller that keeps it in ``skip`` is done).
    A channel stored with ``enabled: false`` is not sent to.
    ``severity``: what the message is about, kept with its delivery: of the messages a
    provider's limit holds back, the most severe go first (E125).
    ``only``: when given, a recipient outside it is not sent to now: its outcome is
    ``held`` (an alert's resolve notification to a recipient its firing has not reached
    yet).
    """
    told: dict[str, str] = outcomes if outcomes is not None else {}
    if not channels_config:
        return []
    # An alert rule's hidden settings (webhook and Teams URLs, keys, headers) are stored
    # sealed and opened here, where they are sent (R20); plain ones are read as they are.
    from app.core.channel_secrets import open_channels

    channels_config = open_channels(channels_config)
    channels_config = {
        name: config for name, config in channels_config.items() if channel_enabled(config)
    }
    if not channels_config:
        return []
    title = bounded_title(title)

    service = NotificationService(db)
    results: list[DeliveryResult] = []

    # Prepare sends without sharing the session across concurrent tasks
    async def _send_one(
        ch_name: str, ch_enum: NotificationChannel, recipient: str
    ) -> DeliveryResult:
        try:
            if off := await turned_off_by_user(db, ch_enum, recipient):
                result = DeliveryResult(
                    success=True, channel=ch_enum, status=DeliveryStatus.SKIPPED, error=off[1]
                )
                # In the delivery log, so that "why did I get no mail" has an answer.
                await service._track_delivery(
                    user_id=off[0],
                    organization_id=organization_id,
                    channel=ch_enum,
                    result=result,
                    payload=NotificationPayload(title=title, body=body),
                    category_override=NotificationCategory.ALERT.value,
                    severity_override=severity,
                )
                return result
            result = await service.send(
                channel=ch_enum,
                recipient=recipient,
                title=title,
                body=body,
                body_html=body_html,
                organization_id=organization_id,
                severity=severity or None,
            )
            if result.success:
                logger.debug("Notification attempt completed via %s", ch_name)
            else:
                logger.warning("Notification attempt failed via %s", ch_name)
        except Exception as exc:
            if time_limit_in(exc):
                raise  # the task's time limit ends the dispatch
            # Retain the failed attempt without disclosing transport credentials
            # or looking up an unrelated row for an untracked exception.
            logger.error("Error sending notification via %s", ch_name)
            result = DeliveryResult(
                success=False,
                channel=ch_enum,
                status=DeliveryStatus.FAILED,
                error="Notification attempt failed",
            )
        return result

    # The in_app channel has NO provider in NotificationService.send (only
    # email/slack/teams/webhook are registered), so routing it through send()
    # always returns "No provider configured for channel: in_app" and the bell
    # row is never written. Write the real InAppNotification row directly via
    # create_in_app (which queues its event in the same transaction for a
    # worker to publish after the caller commits). Handled before the generic provider loop so it doesn't
    # produce a spurious FAILED DeliveryResult / retry-queue entry.
    in_app_cfg = channels_config.get("in_app")
    if in_app_cfg is not None:
        in_app_targets = _extract_recipients("in_app", in_app_cfg)
        seen_in_part: set[str] = set()
        nobody = recipient_key("in_app", "")
        sites = several_sites.site_ids if several_sites else None
        if sites is None and site_id is not None and in_app_targets:
            # People named once: their access may have changed since, or never covered this
            # site, and the notice told them what the page keeps from them.
            sites = frozenset({site_id})
        if not in_app_targets:
            # The Alert Rules dialog offers In-App as a bare enable toggle and
            # collects no user IDs at all, so this list was ALWAYS empty and the
            # channel could never deliver. Enabling it plainly means "raise this
            # in the bell for this organization", so resolve the org's active
            # users rather than doing nothing. Scoped to the org and skipped
            # entirely when organization_id is unknown, so this cannot fan out
            # across tenants.
            if organization_id is not None:
                try:
                    in_app_targets = [
                        str(uid)
                        for uid in await _org_user_ids(
                            db, organization_id, None if several_sites else site_id
                        )
                    ]
                except Exception as exc:
                    if time_limit_in(exc):
                        raise
                    # Not "nobody": a caller that tracks its recipients sends again.
                    logger.warning(
                        "Could not resolve in_app recipients for org %s", organization_id
                    )
                    told[recipient_key("in_app", "*")] = "failed"
        if sites is not None and in_app_targets:
            try:
                whole, seen_in_part = await _who_sees(db, in_app_targets, sites)
                in_app_targets = [uid for uid in in_app_targets if uid in whole | seen_in_part]
                if not in_app_targets:
                    told[nobody] = "unseen"
            except Exception as exc:
                if time_limit_in(exc):
                    raise
                logger.warning("Could not resolve who may see a notice of org %s", organization_id)
                in_app_targets = []
                told[recipient_key("in_app", "*")] = "failed"
        if told.get(nobody) == "unseen":
            if nobody in skip:
                del told[nobody]  # said before
            else:
                logger.warning(
                    "in_app notification not sent: nobody it is for may see its site "
                    "(organization_id=%s)",
                    organization_id,
                )
        elif not in_app_targets:
            if recipient_key("in_app", "*") not in told:
                logger.warning(
                    "in_app notification channel is enabled but resolved no "
                    "recipients (organization_id=%s)",
                    organization_id,
                )
                told[nobody] = "no_destination"
        for uid in in_app_targets:
            key = recipient_key("in_app", uid)
            if key in skip:
                continue
            if only is not None and key not in only:
                told[key] = "held"
                continue
            try:
                if off := await turned_off_by_user(db, NotificationChannel.IN_APP, uid):
                    results.append(
                        DeliveryResult(
                            success=True,
                            channel=NotificationChannel.IN_APP,
                            status=DeliveryStatus.SKIPPED,
                            error=off[1],
                        )
                    )
                    told[key] = "made"
                    continue
                part = several_sites if uid in seen_in_part else None
                await service.create_in_app(
                    user_id=UUID(str(uid)),
                    title=bounded_title(part.title) if part else title,
                    body=part.body if part else body,
                    organization_id=organization_id,
                    commit=False,
                )
                results.append(
                    DeliveryResult(
                        success=True,
                        channel=NotificationChannel.IN_APP,
                        status=DeliveryStatus.SENT,
                    )
                )
                told[key] = "made"
            except Exception as exc:  # one bad user_id must not abort the batch
                if time_limit_in(exc):
                    raise
                logger.warning("In-app notification attempt failed")
                told[key] = "failed"
                results.append(
                    DeliveryResult(
                        success=False,
                        channel=NotificationChannel.IN_APP,
                        status=DeliveryStatus.FAILED,
                        error="In-app notification attempt failed",
                    )
                )

    # Load the org's configured providers into the service BEFORE sending. Without
    # this, send() finds no provider for email/slack/teams/webhook/sms and every
    # network-channel alert is silently dropped ("No provider configured") — only
    # in_app (handled above) ever delivers. Skip the DB hit when nothing but
    # in_app is configured.
    if any(name != "in_app" for name in channels_config):
        await service.load_providers_from_db(organization_id=organization_id)

    tasks = []
    for channel_name, config in channels_config.items():
        if channel_name == "in_app":
            continue  # already handled above
        channel_enum = _CHANNEL_MAP.get(channel_name)
        if not channel_enum:
            # Nothing can deliver on it: said so, never taken as nobody to reach
            # (gate 11, High 6).
            logger.warning("Unknown notification channel: %s", channel_name)
            told[recipient_key(channel_name, "")] = "no_destination"
            continue

        recipients = _extract_recipients(channel_name, config)
        if not recipients:
            logger.warning(
                "%s notification channel is enabled but has no destination", channel_name
            )
            told[recipient_key(channel_name, "")] = "no_destination"
        for recipient in recipients:
            key = recipient_key(channel_name, recipient)
            if key in skip:
                continue
            if only is not None and key not in only:
                told[key] = "held"
                continue
            tasks.append((channel_name, channel_enum, recipient))

    if not tasks:
        return results

    # SQLAlchemy sessions represent one mutable transaction. Provider policy
    # queries and tracking flushes must finish before another recipient uses
    # that session. Construct no background coroutines: cancellation propagates
    # immediately and later recipients have not started. Collect all outcomes
    # before retry publication so a cancelled dispatch publishes no retries.
    raw_results = [
        (ch_name, recipient, await _send_one(ch_name, ch_enum, recipient))
        for ch_name, ch_enum, recipient in tasks
    ]

    # Import here to avoid pulling Celery into hot import paths.
    from app.tasks.notification_retry import (
        DEFAULT_MAX_RETRIES,
        is_transient_error,
        record_retry_intent,
        retry_payload,
        schedule_retry,
    )

    announced = str(alert_id) if alert_id is not None else None
    for ch_name, recipient, result in raw_results:
        results.append(result)
        key = recipient_key(ch_name, recipient)

        # Only retry failed sends. SKIPPED (preference / quiet hours) is a
        # success path, not a failure. Permanent failures are filtered out
        # inside ``schedule_retry`` itself.
        if result.success or result.status == DeliveryStatus.SKIPPED:
            told[key] = "made"
            continue
        if not is_transient_error(result.error):
            told[key] = "refused"

        delivery_id = result.delivery_id
        if delivery_id is None:
            # An absent tracking identity is not permission to guess by title,
            # channel or organization. Two recipients can share all three.
            logger.warning("notification.delivery.retry_no_row channel=%s", ch_name)
            told.setdefault(key, "failed")
            continue

        # One retry for the message, which begins with the channel's first provider; after
        # a try with no clear end, through that provider only (E547).
        provider_id = result.through
        # The retry is recorded with its delivery first (committed with it), so one
        # the broker loses is sent by the sweep (G11-1).
        transient = is_transient_error(result.error)
        recorded = transient and await record_retry_intent(
            db,
            delivery_id=delivery_id,
            attempt=1,
            payload=retry_payload(
                provider_id=provider_id,
                recipient=recipient,
                body=body,
                body_html=body_html,
                max_retries=DEFAULT_MAX_RETRIES,
                organization_id=str(organization_id) if organization_id else None,
                alert_id=announced,
            ),
        )
        if transient and not recorded and outcomes is not None and provider_id is None:
            # Not recorded, a retry the broker lost would leave the sweep nothing, and
            # its caller would count it handed (gate 11, High 7). A caller that
            # collects outcomes owes the resend: not queued, reported failed, it sends
            # again. Any other caller keeps the queued retry, its only further attempt
            # (High 5: a fired alert's or an SLA breach's notification was lost),
            # and so does a message that may have arrived: sent again by its caller, it
            # would begin with another provider.
            told[key] = "failed"
            continue
        queued = schedule_retry(
            delivery_id=delivery_id,
            provider_id=provider_id,
            channel=result.channel.value,
            recipient=recipient,
            title=title,
            body=body,
            body_html=body_html,
            organization_id=str(organization_id) if organization_id else None,
            error=reply_text(result.error),
            attempt=1,
            alert_id=announced,
        )
        told.setdefault(key, "handed" if queued or recorded else "failed")

    return results


# Which config keys hold the recipients, per channel.
#
# This map exists because the reader and the writer disagreed. The Alert Rules
# dialog persists ``recipients`` for email and ``phone_numbers`` for SMS
# (AlertRulesPage.tsx: updateChannelConfig('email', 'recipients', ...) and
# ('sms', 'phone_numbers', ...)), while this function read ``to`` for both. The
# key never matched, so ``_extract_recipients`` returned [] and NO email or SMS
# alert has ever been delivered from an alert rule -- silently, because an empty
# recipient list produces no task, no DeliveryResult and no error. Slack, Teams
# and webhook happened to agree on their key and worked fine, which is why the
# feature looked healthy.
#
# Both spellings are accepted rather than picking one: existing rows in the
# database carry whichever key was written when they were saved, and a
# notification config is exactly the kind of thing nobody notices is broken
# until an incident.
_RECIPIENT_KEYS: dict[str, tuple[str, ...]] = {
    "email": ("to", "recipients", "emails"),
    "sms": ("to", "phone_numbers", "numbers"),
    "in_app": ("user_ids", "users"),
    "slack": ("channel",),
    "teams": ("webhook_url",),
    "webhook": ("url",),
}

# Channels whose recipient field is genuinely multi-valued and may arrive as one
# delimited string from a text input. A slack channel or webhook URL is single
# valued and must never be split -- a URL containing a comma would be shredded.
_SPLITTABLE = {"email", "sms", "in_app"}

# Channels whose provider posts to the URL the admin configured on it and ignores
# the recipient. A rule's own URL for them was required (without one nothing was
# sent) and then ignored, so an alert went to the provider's URL either way (lab,
# 2026-12-10). The destination stays the provider's: providers are admin-only and
# may carry auth headers and the signing secret, which must not follow a URL a
# site_admin typed into a rule. Per-URL delivery is the Webhooks page's job.
_PROVIDER_ADDRESSED = {"webhook", "teams"}
_PROVIDER_RECIPIENT = "notification provider"

_RECIPIENT_DELIMITERS = (",", ";", chr(10), chr(13), chr(9))


# The key the Alert Rules editor reads and writes each channel's recipients under. A
# rule stored with another spelling (``to``, written through the API) showed an empty
# field there, and an address typed into it was not sent to while ``to`` held one, as
# delivery reads ``to`` first (gate 04 follow-up). The rule's reply and every save use
# this key, holding what delivery sends to; delivery itself reads as before.
_EDITOR_RECIPIENT_KEY = {"email": "recipients", "sms": "phone_numbers"}


def editor_recipient_keys(channels: Any) -> Any:
    """``channels`` with each email and SMS recipient list under the editor's key
    (:data:`_EDITOR_RECIPIENT_KEY`), holding the value delivery uses: the first
    spelling, in :data:`_RECIPIENT_KEYS` order, that names anyone. The other spellings
    go. Anything else is returned as it is."""
    if not isinstance(channels, dict):
        return channels
    out = dict(channels)
    for channel, shown in _EDITOR_RECIPIENT_KEY.items():
        config = out.get(channel)
        if not isinstance(config, dict):
            continue
        spellings = [key for key in _RECIPIENT_KEYS[channel] if key in config]
        if spellings in ([], [shown]):
            continue
        used = next(
            (key for key in spellings if _split_recipients(config[key])),
            shown if shown in config else spellings[0],
        )
        rest = {k: v for k, v in config.items() if k not in _RECIPIENT_KEYS[channel]}
        out[channel] = {**rest, shown: config[used]}
    return out


def _split_recipients(raw: Any) -> list[str]:
    """Normalise a recipient field into a clean list.

    The dialog's inputs are free-text, so ``recipients`` arrives as
    ``"ops@example.com, devops@example.com"`` -- a single string. Passing that
    through unsplit is not merely untidy: ``email.utils.parseaddr`` returns
    ``("", "")`` for it, so ``_validate_email_address`` rejects the whole thing
    and the send fails. Re-keying without splitting would have swapped a silent
    no-op for a hard failure.
    """
    if raw is None:
        return []
    values = raw if isinstance(raw, list | tuple | set) else [raw]

    out: list[str] = []
    for value in values:
        if value is None:
            continue
        text = str(value)
        for delimiter in _RECIPIENT_DELIMITERS[1:]:
            text = text.replace(delimiter, _RECIPIENT_DELIMITERS[0])
        for part in text.split(_RECIPIENT_DELIMITERS[0]):
            part = part.strip()
            if part and part not in out:
                out.append(part)
    return out


#: Roles that see every site of their organization (``CurrentUser.is_org_admin``).
_EVERY_SITE_ROLES = ("super_admin", "admin", "org_admin")


def who_may_see_site(site_id: Any) -> Any:
    """The users who may see ``site_id``, as
    ``CurrentUser.can_access_site`` reads it: an administrator, a user with no site
    grant (no grant is unrestricted) or one granted this site. A clause on ``User``;
    None when there is no site (a subject of the whole organization reaches all)."""
    if site_id is None:
        return None
    from app.models.core import User, UserSiteAccess

    this_site = (
        select(UserSiteAccess.user_id).where(UserSiteAccess.site_id == site_id).scalar_subquery()
    )
    return _sees_every_site() | User.id.in_(this_site)


def _sees_every_site() -> Any:
    """The users no site grant limits, as a clause on ``User``."""
    from app.models.core import User, UserSiteAccess

    # Any grant makes a user site-limited, as a request reads it (every grant the user
    # holds); the caller's query keeps to the organization.
    granted = select(UserSiteAccess.user_id).scalar_subquery()
    return User.role.in_(_EVERY_SITE_ROLES) | User.id.not_in(granted)


async def _who_sees(
    db: Any, user_ids: list[str], site_ids: Collection[UUID]
) -> tuple[set[str], set[str]]:
    """Of ``user_ids`` those who may see all of ``site_ids``, and those who may see only
    some of them. One that is no id is among the first: it is refused when it is told."""
    from app.models.core import User, UserSiteAccess

    whole: set[str] = set()
    ids: dict[UUID, str] = {}
    for user_id in user_ids:
        try:
            ids[UUID(user_id)] = user_id
        except ValueError:
            whole.add(user_id)
    unlimited = await db.scalars(
        select(User.id).where(User.id.in_(list(ids)), User.deleted_at.is_(None), _sees_every_site())
    )
    whole |= {ids[user_id] for user_id in unlimited}
    granted = await db.execute(
        select(UserSiteAccess.user_id, func.count(UserSiteAccess.site_id.distinct()))
        .where(UserSiteAccess.user_id.in_(list(ids)), UserSiteAccess.site_id.in_(site_ids))
        .group_by(UserSiteAccess.user_id)
    )
    part: set[str] = set()
    for user_id, sites in granted:
        (whole if sites == len(site_ids) else part).add(ids[user_id])
    return whole, part - whole


async def _org_user_ids(db: Any, organization_id: Any, site_id: Any = None) -> list[Any]:
    """Active, non-deleted user ids for one organization; for a subject on a site, only
    those who may see that site (:func:`who_may_see_site`).

    Used only as the in_app fallback when a rule enables the channel without
    naming anyone. Org-scoped by construction. An alert on one site went to every
    active user of the organization, a site-limited operator not granted that site
    included.
    """

    from app.models.core import User

    stmt = select(User.id).where(
        User.organization_id == organization_id,
        User.is_active.is_(True),
    )
    sees = who_may_see_site(site_id)
    if sees is not None:
        stmt = stmt.where(sees)
    if hasattr(User, "deleted_at"):
        stmt = stmt.where(User.deleted_at.is_(None))
    # A failed read raises: the caller records it as a failure, not as nobody.
    rows = await db.execute(stmt)
    return list(rows.scalars().all())


def _extract_recipients(channel_name: str, config: dict[str, Any]) -> list[str]:
    """Extract recipient addresses from a channel config block."""
    if not isinstance(config, dict):
        return []

    keys = _RECIPIENT_KEYS.get(channel_name)
    if not keys:
        return []

    for key in keys:
        if key not in config:
            continue
        raw = config[key]
        if channel_name in _SPLITTABLE:
            found = _split_recipients(raw)
        else:
            found = [str(raw).strip()] if raw else []
        if found:
            return found

    if channel_name in _PROVIDER_ADDRESSED and config.get("enabled", True) is not False:
        return [_PROVIDER_RECIPIENT]
    return []
