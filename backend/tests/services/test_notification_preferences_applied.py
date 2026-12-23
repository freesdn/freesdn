# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a user saves on the Notifications page is applied (E124).

The page saved each user's channels and categories, and nothing read them: alerts went on
arriving in the bell and in the mailbox of someone who had turned both off. Turning
everything off was even saved as everything on.

Real PostgreSQL; the mail provider is a recorder.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.api.v1.endpoints import notifications as endpoint
from app.core.dependencies import get_current_active_user
from app.main import app
from app.models.core import Organization, User
from app.models.notification import InAppNotification, NotificationDelivery
from app.services.automation import ActionType, AutomationEngine
from app.services.notification import (
    DeliveryResult,
    DeliveryStatus,
    NotificationChannel,
    NotificationService,
)
from app.services.notification_helpers import dispatch_notifications


@pytest_asyncio.fixture
async def people(db_session, monkeypatch):
    """An organization with two users; ``mailed`` holds the addresses mail went to."""
    org = Organization(name="Preferences", slug="pref-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    users = [
        User(
            username=uuid4().hex,
            email=f"{name}.{uuid4().hex}@Preferences.example.test",
            hashed_password="synthetic",
            role="org_admin",
            organization_id=org.id,
            is_active=True,
        )
        for name in ("quiet", "other")
    ]
    db_session.add_all(users)
    await db_session.flush()
    mailed: list[str] = []

    async def _send(recipient: str, _payload: Any) -> DeliveryResult:
        mailed.append(recipient)
        return DeliveryResult(True, NotificationChannel.EMAIL, DeliveryStatus.SENT)

    async def _load(self: NotificationService, organization_id: Any = None) -> None:
        self._providers[NotificationChannel.EMAIL] = SimpleNamespace(
            provider_type="smtp", send=_send
        )

    monkeypatch.setattr(NotificationService, "load_providers_from_db", _load)
    return SimpleNamespace(org=org, quiet=users[0], other=users[1], mailed=mailed)


async def _save(db: Any, user: User, **preferences: Any) -> dict[str, Any]:
    """Save as the page does, and read back what the page then shows."""
    await endpoint.update_notification_preferences(
        endpoint.NotificationPreferencesUpdate(**preferences), session=db, current_user=user
    )
    return await endpoint.get_notification_preferences(session=db, current_user=user)


async def _alert(db: Any, people: Any) -> list[DeliveryResult]:
    return await dispatch_notifications(
        db,
        {
            "in_app": {},  # everybody in the organization
            "email": {"to": [people.quiet.email.lower(), people.other.email, "noc@example.test"]},
        },
        "Switch down",
        "core-1 is offline",
        organization_id=people.org.id,
    )


async def _bells(db: Any, people: Any) -> set[Any]:
    return set(
        await db.scalars(
            select(InAppNotification.user_id).where(
                InAppNotification.organization_id == people.org.id
            )
        )
    )


async def test_without_saved_preferences_everything_arrives(db_session, people):
    await _alert(db_session, people)

    assert await _bells(db_session, people) == {people.quiet.id, people.other.id}
    assert len(people.mailed) == 3


@pytest.mark.parametrize(
    ("saved", "bell", "mail"),
    [
        ({"enabled_channels": []}, False, False),  # the master switch
        ({"enabled_channels": ["in_app"]}, True, False),
        ({"enabled_channels": ["email"]}, False, True),
        (
            {
                "enabled_channels": ["email", "in_app"],
                "category_settings": {"alert": {"email": False, "slack": True, "in_app": True}},
            },
            True,
            False,
        ),
        (
            {
                "enabled_channels": ["email", "in_app"],
                "category_settings": {"alert": {"muted_until": None}},
            },
            False,
            False,
        ),
        (
            {
                "enabled_channels": ["email", "in_app"],
                "category_settings": {
                    "alert": {"muted_until": (datetime.now(UTC) - timedelta(hours=1)).isoformat()},
                    "network": {"email": False, "in_app": False},
                },
            },
            True,
            True,
        ),
    ],
    ids=["all-off", "no-mail", "no-bell", "category-no-mail", "category-muted", "mute-over"],
)
async def test_an_alert_follows_the_users_own_preferences(db_session, people, saved, bell, mail):
    shown = await _save(db_session, people.quiet, **saved)
    assert shown["enabled_channels"] == saved["enabled_channels"]

    results = await _alert(db_session, people)

    assert (people.quiet.id in await _bells(db_session, people)) is bell
    assert (people.quiet.email.lower() in people.mailed) is mail
    # Nobody else's: another user, and an address that is no user's.
    assert people.other.id in await _bells(db_session, people)
    assert {people.other.email, "noc@example.test"} <= set(people.mailed)
    assert all(result.success for result in results)
    skipped = [r for r in results if r.status == DeliveryStatus.SKIPPED]
    assert len(skipped) == [bell, mail].count(False)
    logged = list(
        await db_session.scalars(
            select(NotificationDelivery.status).where(
                NotificationDelivery.user_id == people.quiet.id
            )
        )
    )
    assert logged == ([] if mail else ["skipped"])


async def test_a_save_that_names_no_categories_keeps_the_mutes(db_session, people):
    """E124: a save without ``category_settings`` cleared them, and the categories the
    user had muted came back."""
    muted = {"alert": {"muted_until": None}}
    await _save(db_session, people.quiet, category_settings=muted)

    shown = await _save(db_session, people.quiet, enabled_channels=["email", "in_app"])
    assert shown["category_settings"] == muted

    shown = await _save(db_session, people.quiet, category_settings={})
    assert shown["category_settings"] == {}  # cleared when that is what is saved


async def test_a_save_that_names_no_channels_keeps_those_saved(db_session, people):
    """E124: a save of the quiet hours alone turned every channel on again."""
    await _save(db_session, people.quiet, enabled_channels=["email"])

    shown = await _save(db_session, people.quiet, **_NIGHT)
    assert shown["enabled_channels"] == ["email"]

    # None of them is a choice as well, and stays one.
    await _save(db_session, people.quiet, enabled_channels=[])
    assert (await _save(db_session, people.quiet, **_NIGHT))["enabled_channels"] == []

    # Nothing saved yet: all of them, as before.
    shown = await _save(db_session, people.other, **_NIGHT)
    assert set(shown["enabled_channels"]) >= {"email", "in_app", "webhook"}


_NIGHT = {"quiet_hours_start": 22, "quiet_hours_end": 7}


@pytest.mark.parametrize(
    ("sent", "kept"),
    [
        ({"enabled_channels": ["email"]}, {"start": 22, "end": 7}),
        ({"quiet_hours_end": 6}, {"start": 22, "end": 6}),
        # What the page sends with its switch off.
        ({"quiet_hours_start": None, "quiet_hours_end": None}, None),
        ({"quiet_hours_start": None}, None),
        ({"quiet_hours_start": 0, "quiet_hours_end": 5}, {"start": 0, "end": 5}),
    ],
    ids=["left-out", "one-left-out", "switched-off", "one-null", "changed"],
)
async def test_a_save_changes_only_the_quiet_hours_it_names(db_session, people, sent, kept):
    """E124: a save without them turned the stored quiet hours off."""
    await _save(db_session, people.quiet, **_NIGHT)

    shown = await _save(db_session, people.quiet, **sent)

    assert shown["quiet_hours"] == kept


async def test_half_of_the_quiet_hours_alone_saves_none(db_session, people):
    shown = await _save(db_session, people.quiet, quiet_hours_start=22)
    assert shown["quiet_hours"] is None


async def test_a_save_the_database_refuses_is_not_answered_as_made(
    db_session, people, async_client
):
    """E124: it was logged, and the page was told "updated"."""
    await _save(db_session, people.quiet, enabled_channels=["email"], **_NIGHT)
    await db_session.commit()
    app.dependency_overrides[get_current_active_user] = lambda: people.quiet
    try:
        answer = await async_client.put(
            "/api/v1/notifications/preferences",
            headers={"X-CSRF-Token": "t", "Cookie": "freesdn_csrf=t"},
            # PostgreSQL cannot hold this character.
            json={"enabled_channels": [], "category_settings": {"alert": {"note": "a\x00b"}}},
        )
    finally:
        app.dependency_overrides.pop(get_current_active_user, None)
    await db_session.rollback()
    await db_session.refresh(people.quiet)

    assert answer.status_code == 400 and "updated" not in answer.text
    shown = await endpoint.get_notification_preferences(
        session=db_session, current_user=people.quiet
    )
    assert shown["enabled_channels"] == ["email"]


async def test_the_answer_comes_after_the_commit(db_session, people, monkeypatch):
    """E124: the request's session is committed after the answer, too late to say so."""
    monkeypatch.setattr(db_session, "commit", AsyncMock(side_effect=ConnectionError("gone")))

    with pytest.raises(ConnectionError):
        await _save(db_session, people.quiet, enabled_channels=["email"])


async def test_quiet_hours_hold_nothing_back(db_session, people):
    """They are stored without their time zone, and an alert's severity is not known
    where it is sent: applied like this they would hold back critical alerts."""
    hour = datetime.now(UTC).hour
    await _save(
        db_session,
        people.quiet,
        enabled_channels=["email", "in_app"],
        quiet_hours_start=hour,
        quiet_hours_end=(hour + 2) % 24,
    )
    await _alert(db_session, people)

    assert people.quiet.email.lower() in people.mailed
    assert people.quiet.id in await _bells(db_session, people)


async def test_account_mail_goes_out_whatever_was_saved(db_session, people):
    """A password reset is sent as this is (``endpoints/auth.py``)."""
    await _save(db_session, people.quiet, enabled_channels=[])
    service = NotificationService(db_session)
    await service.load_providers_from_db(organization_id=people.org.id)

    result = await service.send(
        channel=NotificationChannel.EMAIL,
        recipient=people.quiet.email,
        title="FreeSDN Password Reset",
        body="Use the following link",
        organization_id=people.org.id,
    )

    assert result.status == DeliveryStatus.SENT
    assert people.mailed == [people.quiet.email]


async def test_an_automation_follows_them_too(db_session, people, monkeypatch):
    @asynccontextmanager
    async def _session():
        yield db_session

    monkeypatch.setattr("app.db.async_session_factory", _session)
    await _save(db_session, people.quiet, enabled_channels=[])
    handlers = AutomationEngine()._action_handlers
    context = {"organization_id": str(people.org.id), "actor_id": str(people.quiet.id)}

    bell = await handlers[ActionType.NOTIFY_IN_APP]({"title": "Ran", "__context__": context})
    mail = await handlers[ActionType.NOTIFY_EMAIL](
        {"to": people.quiet.email, "title": "Ran", "__context__": context}
    )

    for result in (bell, mail):
        assert result["success"] is True and "disabled" in result["skipped"]
    assert await _bells(db_session, people) == set() and people.mailed == []
