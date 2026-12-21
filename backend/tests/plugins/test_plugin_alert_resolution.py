# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A plugin resolves and raises alerts the way every other path does.

Gate 11 follow-up: ``AlertSDK.resolve`` wrote ``status = "resolved"`` and
nothing else (no ``resolved_at``, no ``alert.resolved`` event, no resolve notification,
the note dropped), and ``AlertSDK.create`` counted a repeat on the open alert it read
without a lock, so a resolution committed meanwhile left the occurrence on a resolved
alert that never reopens, and no alert was raised.

Real PostgreSQL, committed rows; the event bus and the channels are recorded.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select

import app.tasks.alert_rules as alert_tasks
from app.db.session import CelerySessionLocal
from app.models.alert_rules import Alert, AlertStatus
from app.plugins.sdk import AlertSDK
from app.services.alert_rules import AlertRuleService
from tests.services.test_alert_auto_resolve import (  # noqa: F401 (fixtures)
    _alert,
    _row,
    _rule,
    announced,
    org,
)


def _sdk(org_id, db) -> AlertSDK:
    return AlertSDK("resolution-test", ["alerts.read", "alerts.write"], org_id, db)


async def test_a_plugin_resolution_is_announced_like_any_other(org, announced):  # noqa: F811 (fixtures)
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=10)

    async with CelerySessionLocal() as db:
        await _sdk(org, db).resolve(alert.id, "fixed by the plugin")

    row = await _row(alert)
    assert row.status == AlertStatus.RESOLVED
    assert row.resolved_at is not None and row.resolved_at <= datetime.now(UTC)
    assert (row.extra_metadata or {}).get("resolution_note") == "fixed by the plugin"
    # Announced once, after the commit: the event and the rule's resolve notification.
    assert announced.committed == [True]
    assert [e["alert_id"] for e in announced.events] == [str(alert.id)]
    assert announced.notified == [f"[RESOLVED] {alert.title}"]
    # Nothing is left for the sweep to announce again.
    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 0}
    assert len(announced.events) == 1


async def test_resolving_an_alert_already_resolved_announces_nothing(org, announced):  # noqa: F811 (fixtures)
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=10)
    async with CelerySessionLocal() as db:
        service = AlertRuleService(db)
        await service.resolve_alert(alert.id, None)
        await db.commit()
        await service.deliver_resolutions()

    async with CelerySessionLocal() as db:
        await _sdk(org, db).resolve(alert.id, "again")

    assert len(announced.events) == 1
    assert (await _row(alert)).extra_metadata.get("resolution_note") is None


async def test_a_repeat_is_not_counted_on_an_alert_resolved_meanwhile(org, announced):  # noqa: F811 (fixtures)
    async with CelerySessionLocal() as db:
        first = await _sdk(org, db).create(title="port flapping", message="ge-0/0/1")
    assert first["deduplicated"] is False

    async with CelerySessionLocal() as resolver:
        assert await AlertRuleService(resolver).resolve_alert(UUID(first["id"]), None)

        async def _repeat() -> dict:
            async with CelerySessionLocal() as db:
                return await _sdk(org, db).create(title="port flapping", message="ge-0/0/1")

        repeating = asyncio.create_task(_repeat())
        await asyncio.sleep(0.5)
        assert not repeating.done(), "the repeat waits for the resolution's lock"
        await resolver.commit()
    second = await asyncio.wait_for(repeating, 10)

    # The resolved alert keeps its one occurrence; the repeat is a new alert.
    assert second["deduplicated"] is False and second["id"] != first["id"]
    async with CelerySessionLocal() as db:
        rows = {
            str(a.id): (a.status, a.occurrence_count)
            for a in (await db.execute(select(Alert).where(Alert.organization_id == org)))
            .scalars()
            .all()
        }
    assert rows == {
        first["id"]: (AlertStatus.RESOLVED, 1),
        second["id"]: (AlertStatus.FIRING, 1),
    }


async def _counts(org_id: UUID) -> list[int]:
    async with CelerySessionLocal() as db:
        return [
            a.occurrence_count
            for a in (await db.execute(select(Alert).where(Alert.organization_id == org_id)))
            .scalars()
            .all()
        ]


async def test_two_raises_at_once_of_a_new_finding_are_one_alert(org, announced):  # noqa: F811 (fixtures)
    """R1: two workers' raises of one new finding both read no open alert and both
    inserted one. One raise of a finding at a time now (a transaction lock)."""

    async def _raise() -> dict:
        async with CelerySessionLocal() as db:
            return await _sdk(org, db).create(title="fan failed", message="psu 2")

    outs = await asyncio.gather(*(_raise() for _ in range(4)))

    assert sorted(o["deduplicated"] for o in outs) == [False, True, True, True]
    assert len({o["id"] for o in outs}) == 1
    assert await _counts(org) == [4]


async def test_a_long_lived_session_counts_a_repeat_on_the_row(org, announced):  # noqa: F811 (fixtures)
    """R1: the plugin's session keeps the alert as it read it; a repeat another worker
    counted meanwhile was overwritten with that copy's count plus one."""
    async with CelerySessionLocal() as kept:
        plugin = _sdk(org, kept)
        await plugin.create(title="disk full", message="/var")
        for _ in range(2):
            async with CelerySessionLocal() as other:
                await _sdk(org, other).create(title="disk full", message="/var")
        await plugin.create(title="disk full", message="/var")

    assert await _counts(org) == [4]
