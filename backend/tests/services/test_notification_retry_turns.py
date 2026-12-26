# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which waiting messages a sweep takes when more are due than it takes at once (E125).

It took the hundred most severe of all organizations and channels. With one provider at
its hourly limit and a long backlog of critical messages, those filled every sweep, were
put off again, and nothing went out through any other provider.

Real PostgreSQL: the turns are made by the database.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest

from app.models.alert_rules import Alert, AlertRule
from app.models.core import Organization
from app.models.notification import NotificationDelivery
from app.tasks import notification_retry as retry

NOW = datetime.now(UTC)


@pytest.fixture
def swept(db_session, monkeypatch) -> list[str]:
    """The subjects of the messages the sweep handed over, in its order."""
    titles: list[str] = []

    @asynccontextmanager
    async def _factory():
        yield db_session

    async def _flush() -> None:
        await db_session.flush()

    monkeypatch.setattr(retry, "AsyncSessionLocal", _factory)
    monkeypatch.setattr(db_session, "commit", _flush)
    monkeypatch.setattr(
        retry.retry_notification_delivery,
        "apply_async",
        lambda *_a, **kw: titles.append(kw["kwargs"]["title"]),
    )
    return titles


async def _org(db: Any) -> UUID:
    org = uuid4()
    db.add(Organization(id=org, name="Turns", slug="trn-" + org.hex))
    await db.flush()
    return org


def _waiting(
    org: UUID,
    subject: str,
    *,
    severity: str = "warning",
    channel: str = "email",
    provider: UUID | None = None,
    alert_id: Any = None,
    minutes_old: float = 60,
) -> NotificationDelivery:
    return NotificationDelivery(
        organization_id=org,
        channel=channel,
        category="alerts",
        severity=severity,
        subject=subject,
        status="failed",
        success=False,
        attempt=1,
        sent_at=NOW - timedelta(minutes=minutes_old),
        retry_due_at=NOW - timedelta(hours=1),
        retry_payload=retry.retry_payload(
            provider_id=str(provider) if provider else None,
            recipient="ops@example.com",
            body="b",
            body_html=None,
            max_retries=3,
            organization_id=str(org),
            alert_id=str(alert_id) if alert_id else None,
        ),
    )


async def test_a_long_critical_backlog_leaves_room_for_the_others(db_session, swept) -> None:
    storm, calm = await _org(db_session), await _org(db_session)
    bound = uuid4()
    db_session.add_all(
        [_waiting(storm, f"storm {n}", severity="critical", minutes_old=n) for n in range(1, 9)]
    )
    db_session.add_all(
        [
            _waiting(calm, "of another organization"),
            _waiting(storm, "of another channel", channel="sms", severity="info"),
            _waiting(storm, "bound to one provider", provider=bound, severity="info"),
        ]
    )
    await db_session.flush()

    await retry._sweep_due_retries(limit=5)

    assert swept[0] == "storm 1"  # the most severe still goes first, the newest of them
    assert swept[1] == "of another organization"
    assert set(swept[2:4]) == {"of another channel", "bound to one provider"}
    assert swept[4:] == ["storm 2"]


async def _alert(db: Any, org: UUID, severity: str) -> UUID:
    rule = AlertRule(
        id=uuid4(), organization_id=org, name="r", rule_type="threshold", conditions={}
    )
    db.add(rule)
    await db.flush()
    alert = Alert(
        id=uuid4(),
        organization_id=org,
        rule_id=rule.id,
        severity=severity,
        title="t",
        message="m",
        status="firing",
        fingerprint=uuid4().hex,
    )
    db.add(alert)
    await db.flush()
    return alert.id


async def test_a_retry_from_before_the_upgrade_has_its_alerts_severity(db_session, swept) -> None:
    """Deliveries did not keep their alert's severity: all said "info", and a critical one
    waited behind every newer warning."""
    org = await _org(db_session)
    critical = await _alert(db_session, org, "critical")
    db_session.add_all(
        [
            _waiting(org, "newer warning", minutes_old=1),
            _waiting(org, "old critical", severity="info", alert_id=critical, minutes_old=90),
            _waiting(org, "not an alert's id", severity="info", alert_id="gone?", minutes_old=2),
        ]
    )
    await db_session.flush()

    swept_rows = await retry._sweep_due_retries()

    assert swept == ["old critical", "newer warning"]
    # One that cannot be read stops nothing: it goes to the dead letters, as before.
    assert swept_rows == {"queued": 2, "lost": 1}


def test_no_result_of_a_retry_is_kept():
    """E1381: Valkey kept the recipient and the text of each retried message for a day.
    What became of it is on the delivery itself."""
    from app.tasks.notification_retry import retry_notification_delivery

    assert retry_notification_delivery.ignore_result is True
