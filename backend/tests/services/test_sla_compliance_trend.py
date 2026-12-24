# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1165: the compliance trend of the SLA summary covers its 24 hours. Real PostgreSQL."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import insert

from app.models.core import Organization
from app.models.sla import SLAPolicy, SLASnapshot
from app.services.sla import SLAMonitoringService


@pytest.mark.parametrize(("policies", "hours_apart"), [(1, 1.0), (10, 2.4)])
async def test_the_trend_reaches_back_a_day_for_every_policy(
    db_session: Any, policies: int, hours_apart: float
) -> None:
    """The newest 100 snapshots, one per policy every five minutes, were eight hours of one
    policy and fifty minutes of ten."""
    org = Organization(name="Trend", slug="trend-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    watched = [
        SLAPolicy(organization_id=org.id, name=f"Policy {n}", scope="organization")
        for n in range(policies)
    ]
    db_session.add_all(watched)
    await db_session.flush()
    now = datetime.now(UTC)
    every_five_minutes = range(2, 24 * 60, 5)
    await db_session.execute(
        insert(SLASnapshot),
        [
            {
                "id": uuid4(),
                "policy_id": policy.id,
                "recorded_at": now - timedelta(minutes=minutes),
                "compliance_percent": 100.0,
                "metrics": {},
                "in_breach": False,
            }
            for policy in watched
            for minutes in every_five_minutes
        ],
    )

    trend = (await SLAMonitoringService(db_session).get_compliance_summary(org.id))[
        "compliance_trend"
    ]

    assert len(trend) <= 100
    assert [s.recorded_at for s in trend] == sorted((s.recorded_at for s in trend), reverse=True)
    for policy in watched:
        ages = [
            (now - s.recorded_at).total_seconds() / 3600 for s in trend if s.policy_id == policy.id
        ]
        assert ages[0] < 0.1  # the newest one is there
        assert ages[-1] >= 24 - hours_apart - 0.1
        gaps = [later - sooner for sooner, later in zip(ages, ages[1:], strict=False)]
        assert max(gaps) <= hours_apart + 0.1


async def test_the_trend_of_many_policies_has_an_end(db_session: Any) -> None:
    """E1165: one snapshot of each policy was the least it returned, however many there are."""
    org = Organization(name="Trend", slug="trend-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    watched = [
        SLAPolicy(organization_id=org.id, name=f"Policy {n}", scope="organization")
        for n in range(130)
    ]
    db_session.add_all(watched)
    await db_session.flush()
    now = datetime.now(UTC)
    db_session.add_all(
        SLASnapshot(
            policy_id=policy.id,
            recorded_at=now - timedelta(minutes=n),
            compliance_percent=100.0,
            metrics={},
            in_breach=False,
        )
        for n, policy in enumerate(watched)
    )
    await db_session.flush()

    trend = (await SLAMonitoringService(db_session).get_compliance_summary(org.id))[
        "compliance_trend"
    ]

    assert [s.policy_id for s in trend] == [policy.id for policy in watched[:100]]
