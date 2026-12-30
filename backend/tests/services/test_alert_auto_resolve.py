# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A rule with Auto-resolve on resolves its alerts, and says so.

Release gate 11: the editor's Auto-resolve switch is on by
default and sends no timeout; the worker passed over every rule without one, so the
default made rules whose alerts never resolved. A rule with a timeout was resolved by
a bulk update that published no ``alert.resolved`` event and sent no resolve
notification. Now a rule without a timeout of its own uses the default (three checks,
at least 15 minutes), its reply shows it, and every resolution (manual, automation,
automatic) is announced once, after it is committed.

Real PostgreSQL, committed rows, through the worker's own task function.
"""

from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import delete, select, text, update

import app.tasks.alert_rules as alert_tasks
from app.api.v1.endpoints import alert_rules as alert_endpoints
from app.db.session import CelerySessionLocal
from app.models.alert_rules import (
    CLEAR_BASIS_KEY,
    CLEAR_SEEN_KEY,
    RESOLUTION_ANNOUNCE_KEY,
    RESOLUTION_ANNOUNCED_KEY,
    RESOLUTION_ATTEMPTS_KEY,
    RESOLUTION_SENT_KEY,
    Alert,
    AlertRule,
    AlertStatus,
)
from app.models.core import Organization, Site, User, UserSiteAccess
from app.models.notification import InAppNotification
from app.models.notification_outbox import InAppNotificationEvent
from app.schemas.alert_rules import AlertResponse, AlertRuleCreate, AlertRuleResponse
from app.services.alert_rules import (
    AlertRuleService,
    effective_auto_resolve_seconds,
    evidence_basis,
)


@pytest_asyncio.fixture
async def org(monkeypatch: pytest.MonkeyPatch):
    org_id = uuid4()
    async with CelerySessionLocal() as db:
        db.add(Organization(id=org_id, name="Auto-resolve", slug="ar-" + org_id.hex))
        await db.commit()
    # The worker's sessions: NullPool ones, the pooled engine would outlive this loop.
    monkeypatch.setattr(alert_tasks, "AsyncSessionLocal", CelerySessionLocal)
    try:
        yield org_id
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(Alert).where(Alert.organization_id == org_id))
            await db.execute(delete(AlertRule).where(AlertRule.organization_id == org_id))
            await db.execute(delete(Organization).where(Organization.id == org_id))
            await db.commit()


class _Announced:
    """What reached the event bus and the notification channels, and whether the
    resolution was already committed when it did (read on a session of its own)."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self.notified: list[str] = []
        self.committed: list[bool] = []
        # Publishes and dispatches still to fail (a publish that reached no other
        # process, a dispatch that did not run), and how many were tried.
        self.failing_publishes = 0
        self.failing_dispatches = 0
        self.publishes_tried = 0
        self.event_ids: list[str] = []
        # Each dispatch's recipients to report (key: outcome), and the skips it was given.
        self.outcomes: list[dict[str, str]] = []
        self.skips: list[set[str]] = []

    async def _status(self, alert_id: Any) -> Any:
        async with CelerySessionLocal() as db:
            return await db.scalar(select(Alert.status).where(Alert.id == alert_id))

    async def publish(self, event: Any, *, fanout_required: bool = False) -> None:
        self.publishes_tried += 1
        self.event_ids.append(event.id)
        if self.failing_publishes:
            self.failing_publishes -= 1
            assert fanout_required  # the resolution asks to be told
            raise ConnectionError("valkey unreachable")
        self.events.append(event.payload)
        status = await self._status(event.payload["alert_id"])
        self.committed.append(status == AlertStatus.RESOLVED)

    async def dispatch(
        self,
        *,
        db,
        channels_config,
        title,
        body,
        organization_id=None,
        skip=(),
        outcomes=None,
        **_kw,
    ):
        if self.failing_dispatches:
            self.failing_dispatches -= 1
            raise ConnectionError("database went away")
        self.notified.append(title)
        self.skips.append(set(skip))
        if self.outcomes and outcomes is not None:
            outcomes.update(self.outcomes.pop(0))
        return []


@pytest.fixture
def announced(monkeypatch: pytest.MonkeyPatch) -> _Announced:
    seen = _Announced()
    monkeypatch.setattr(
        "app.services.alert_rules.get_event_bus", lambda: SimpleNamespace(publish=seen.publish)
    )
    monkeypatch.setattr("app.services.notification_helpers.dispatch_notifications", seen.dispatch)
    return seen


async def _rule(org_id, checked_ago: float | None = 30, **fields) -> AlertRule:
    """A rule as the editor creates it: Auto-resolve on (the default), no timeout. Its
    latest successful check began ``checked_ago`` seconds ago (None: never checked)."""
    body = AlertRuleCreate(
        name=f"r-{uuid4().hex[:6]}",
        rule_type="threshold",
        conditions={"metric": "device.cpu_usage", "operator": ">", "value": 90},
        notification_channels={"webhook": {"enabled": True}},
        **fields,
    )
    async with CelerySessionLocal() as db:
        rule = await AlertRuleService(db).create_rule(org_id, body.model_dump())
        if checked_ago is not None:
            rule.last_evaluated_at = datetime.now(UTC) - timedelta(seconds=checked_ago)
            await db.commit()
            await db.refresh(rule)  # the commit expired updated_at
        else:
            await db.commit()
        return rule


# What the evaluator's check sees again (no device: a new alert needs no device row).
SEEN = {"metric": "device.cpu_usage", "message": "cpu hot"}


async def _alert(
    org_id,
    rule: AlertRule,
    quiet_for: float,
    *,
    fired_ago: float | None = None,
    clear_ago: float | None = 30,
) -> Alert:
    """A firing alert whose last occurrence was ``quiet_for`` seconds ago, with the
    fingerprint the evaluator gives :data:`SEEN`, and a check that saw it clear
    ``clear_ago`` seconds ago (None: never seen clear)."""
    now = datetime.now(UTC)
    seen = (now - timedelta(seconds=clear_ago)).timestamp() if clear_ago is not None else None
    async with CelerySessionLocal() as db:
        alert = Alert(
            organization_id=org_id,
            rule_id=rule.id,
            severity="warning",
            title=f"[WARNING] {rule.name}",
            message="cpu hot",
            fingerprint=AlertRuleService(db)._generate_fingerprint(rule, SEEN),
            status=AlertStatus.FIRING,
            fired_at=now - timedelta(seconds=fired_ago or quiet_for + 60),
            last_occurrence_at=now - timedelta(seconds=quiet_for),
            extra_metadata=(
                {CLEAR_SEEN_KEY: seen, CLEAR_BASIS_KEY: evidence_basis(rule)}
                if seen is not None
                else {}
            ),
        )
        db.add(alert)
        await db.commit()
        return alert


async def _status(alert: Alert) -> Any:
    async with CelerySessionLocal() as db:
        return await db.scalar(select(Alert.status).where(Alert.id == alert.id))


async def test_the_editors_default_rule_resolves_its_alerts(org, announced):
    """Auto-resolve on and no timeout, checked every 5 minutes: 15 minutes without a
    new occurrence resolves the alert, once, announced after the commit."""
    rule = await _rule(org)
    assert rule.auto_resolve is True and rule.auto_resolve_after_seconds is None
    quiet = await _alert(org, rule, quiet_for=960)
    recent = await _alert(org, rule, quiet_for=600)

    answer = await alert_tasks._auto_resolve_for_org(str(org))

    assert answer == {"resolved": 1}
    assert await _status(quiet) == AlertStatus.RESOLVED
    assert await _status(recent) == AlertStatus.FIRING
    assert [e["alert_id"] for e in announced.events] == [str(quiet.id)]
    assert announced.events[0]["resolved_by"] is None
    assert announced.committed == [True]
    assert announced.notified == [f"[RESOLVED] {quiet.title}"]


async def test_the_resolution_names_the_rule_as_the_alert_did(org, announced):
    """An automation rule on "alert.*" that asks for the alert rule's name never heard of
    the resolution, and a ticket's text had no rule: it carries all the alert did (E1760)."""
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=960)
    async with CelerySessionLocal() as db:
        await AlertRuleService(db)._publish_fired(await db.merge(alert))
    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 1}

    fired, resolved = announced.events
    assert resolved["rule_name"] == rule.name and resolved["message"] == "cpu hot"
    assert {k: resolved.get(k) for k in fired} == fired


async def test_a_rule_with_its_own_timeout_uses_it(org, announced):
    rule = await _rule(org, auto_resolve_after_seconds=1200)
    quiet = await _alert(org, rule, quiet_for=1260)
    await _alert(org, rule, quiet_for=1000)

    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 1}
    assert await _status(quiet) == AlertStatus.RESOLVED
    assert announced.committed == [True]


async def test_a_timeout_shorter_than_two_checks_waits_for_two(org, announced):
    """Checked every 5 minutes with a 2-minute timeout: an alert last seen 4 minutes
    ago may still be breached (the next check has not come), so it stays."""
    rule = await _rule(org, auto_resolve_after_seconds=120)
    live = await _alert(org, rule, quiet_for=240)
    quiet = await _alert(org, rule, quiet_for=660)

    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 1}
    assert await _status(live) == AlertStatus.FIRING
    assert await _status(quiet) == AlertStatus.RESOLVED


async def test_auto_resolve_off_leaves_the_alert(org, announced):
    rule = await _rule(org, auto_resolve=False)
    quiet = await _alert(org, rule, quiet_for=86400)

    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 0}
    assert await _status(quiet) == AlertStatus.FIRING
    assert announced.events == []


async def test_two_passes_resolve_and_announce_an_alert_once(org, announced):
    rule = await _rule(org)
    await _alert(org, rule, quiet_for=1000)

    answers = await asyncio.gather(
        alert_tasks._auto_resolve_for_org(str(org)), alert_tasks._auto_resolve_for_org(str(org))
    )

    assert sorted(a["resolved"] for a in answers) == [0, 1]
    assert len(announced.events) == 1 and len(announced.notified) == 1


async def test_a_manual_resolve_is_announced_after_its_commit(org, announced):
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=10)

    async with CelerySessionLocal() as db:
        service = AlertRuleService(db)
        resolved = await service.resolve_alert(alert.id, None, note="fixed")
        assert resolved is not None
        assert announced.events == []  # nothing before the commit
        await db.commit()
        await service.deliver_resolutions()
        await db.commit()

    assert announced.committed == [True]
    assert announced.notified == [f"[RESOLVED] {alert.title}"]
    # The worker that comes after finds nothing left to resolve or announce.
    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 0}
    assert len(announced.events) == 1


@pytest.mark.parametrize(
    ("fields", "shown"),
    [
        pytest.param({}, 900, id="default, every 5 minutes"),
        pytest.param({"check_interval_seconds": 600}, 1800, id="default, every 10 minutes"),
        pytest.param({"check_interval_seconds": 60}, 900, id="default, at least 15 minutes"),
        pytest.param({"auto_resolve_after_seconds": 1200}, 1200, id="its own"),
        pytest.param({"auto_resolve_after_seconds": 120}, 600, id="its own, two checks at least"),
        pytest.param({"auto_resolve": False}, None, id="off"),
        pytest.param(
            {"auto_resolve": False, "auto_resolve_after_seconds": 1200},
            None,
            id="off, with a timeout of its own",
        ),
    ],
)
async def test_the_reply_shows_the_timeout_in_effect(org, fields, shown):
    rule = await _rule(org, **fields)

    reply = AlertRuleResponse.model_validate(rule)
    assert reply.auto_resolve_after_seconds == shown
    assert effective_auto_resolve_seconds(rule) == shown
    # 12-18 review: the own timeout as stored, null for the default.
    assert reply.auto_resolve_after_seconds_own == fields.get("auto_resolve_after_seconds")


# ── gate 11 ─────────────────────────────────────────────────────────


async def _row(alert: Alert) -> Alert:
    async with CelerySessionLocal() as db:
        row = await db.get(Alert, alert.id)
        assert row is not None
        return row


async def _system_rule(org_id, **fields) -> AlertRule:
    """A rule as the automation engine or a plugin makes one."""
    async with CelerySessionLocal() as db:
        rule = AlertRule(
            organization_id=org_id,
            name=f"system-{uuid4().hex[:6]}",
            rule_type="custom",
            status="active",
            severity="warning",
            conditions={},
            auto_resolve=True,
            last_evaluated_at=datetime.now(UTC),
            **fields,
        )
        db.add(rule)
        await db.commit()
        await db.refresh(rule)
        return rule


async def test_system_and_custom_rules_keep_their_own_lifecycle(org, announced):
    """the automation engine's and the plugins' rules (Auto-resolve on,
    no timeout) took the implicit timeout; nothing checks their conditions again, so
    their alerts closed after 15 minutes with the condition still there. With a
    timeout of their own they resolve as before."""
    system = await _system_rule(org, is_system=True)
    custom = await _system_rule(org)
    timed = await _system_rule(org, is_system=True, auto_resolve_after_seconds=1200)
    kept = [await _alert(org, rule, quiet_for=86400) for rule in (system, custom)]
    quiet = await _alert(org, timed, quiet_for=1300)

    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 1}
    assert [await _status(a) for a in kept] == [AlertStatus.FIRING] * 2
    assert await _status(quiet) == AlertStatus.RESOLVED
    assert effective_auto_resolve_seconds(system) is None
    assert AlertRuleResponse.model_validate(system).auto_resolve_after_seconds is None


async def test_the_editors_own_rule_resolves_after_three_checks(org, announced):
    """What the editor sends: checked every 3 minutes, no resolve notification."""
    rule = await _rule(org, check_interval_seconds=180, notify_on_resolve=False)
    quiet = await _alert(org, rule, quiet_for=960)
    live = await _alert(org, rule, quiet_for=840)

    assert effective_auto_resolve_seconds(rule) == 900
    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 1}
    assert (await _status(quiet), await _status(live)) == (AlertStatus.RESOLVED, AlertStatus.FIRING)
    assert [e["alert_id"] for e in announced.events] == [str(quiet.id)]
    assert announced.notified == []


@pytest.mark.parametrize("cooldown", [0, 7200], ids=["a new alert fires", "cooldown holds"])
async def test_a_breach_that_outlasts_the_dedupe_window_keeps_its_first_alert_open(
    org, announced, cooldown
):
    """past the dedupe window a breach that goes on fired a new alert
    (or cooldown held it back), the first one was no longer counted on, and the pass
    resolved and announced it while the breach went on."""
    rule = await _rule(org, dedupe_window_seconds=600, cooldown_seconds=cooldown)
    first = await _alert(org, rule, quiet_for=960, fired_ago=1020)

    async with CelerySessionLocal() as db:
        stored = await db.get(AlertRule, rule.id)
        assert stored is not None
        stored.last_evaluated_at = datetime.now(UTC)  # the check that sees it begins
        fired = await AlertRuleService(db)._fire_alert(stored, SEEN)
        await db.commit()

    assert (fired is None) == bool(cooldown)
    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 0}
    row = await _row(first)
    assert row.status == AlertStatus.FIRING
    assert row.last_occurrence_at > datetime.now(UTC) - timedelta(seconds=60)
    assert row.occurrence_count == 1  # counted on the new alert, not the old one


async def test_an_occurrence_is_not_counted_on_an_alert_resolved_meanwhile(org, announced):
    """the evaluator read the alert firing, a resolution committed, and
    the occurrence was written on the resolved row (never reopened)."""
    rule = await _rule(org, cooldown_seconds=7200)
    alert = await _alert(org, rule, quiet_for=30)

    async with CelerySessionLocal() as resolver:
        assert await AlertRuleService(resolver).resolve_alert(alert.id, None) is not None

        async def _evaluate() -> Alert | None:
            async with CelerySessionLocal() as db:
                stored = await db.get(AlertRule, rule.id)
                assert stored is not None
                seen = await AlertRuleService(db)._fire_alert(stored, SEEN)
                await db.commit()
                return seen

        evaluating = asyncio.create_task(_evaluate())
        await asyncio.sleep(0.5)
        assert not evaluating.done(), "the occurrence waits for the resolution's lock"
        await resolver.commit()
    fired = await asyncio.wait_for(evaluating, 10)

    row = await _row(alert)
    assert (row.status, row.occurrence_count) == (AlertStatus.RESOLVED, 1)
    assert row.last_occurrence_at < datetime.now(UTC) - timedelta(seconds=20)
    assert fired is None  # cooldown, from that alert


async def test_an_acknowledgement_does_not_undo_a_resolution(org, announced):
    """an acknowledgement read the alert firing and wrote
    "acknowledged" over a resolution committed meanwhile; the next pass resolved and
    announced it again."""
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=30)

    async with CelerySessionLocal() as resolver:
        assert await AlertRuleService(resolver).resolve_alert(alert.id, None) is not None

        async def _acknowledge() -> Alert | None:
            async with CelerySessionLocal() as db:
                answer = await AlertRuleService(db).acknowledge_alert(alert.id, None)  # type: ignore[arg-type]
                await db.commit()
                return answer

        acknowledging = asyncio.create_task(_acknowledge())
        await asyncio.sleep(0.5)
        await resolver.commit()
    assert await asyncio.wait_for(acknowledging, 10) is None

    assert (await _row(alert)).status == AlertStatus.RESOLVED


@pytest.mark.parametrize(
    ("fields", "quiet_for", "clear_ago"),
    [
        pytest.param({}, 960, None, id="never seen clear"),
        pytest.param({}, 960, 1000, id="seen clear before its last occurrence"),
        pytest.param({}, 960, 700, id="seen clear, then checks failing"),
        pytest.param(
            {"auto_resolve_after_seconds": 600}, 610, 650, id="the clear check began before"
        ),
        pytest.param({"status": "disabled"}, 960, 30, id="a disabled rule"),
    ],
)
async def test_an_alert_resolves_only_on_a_recent_clear_check_of_it(
    org, announced, fields, quiet_for, clear_ago
):
    """time with failing reads counted as recovery, disabled
    rules took part, and a rule-wide check time stood for every alert (a check with no
    LogDB, or one that never read the alert's device). The evidence is on the alert: a
    recent check saw its subject clear after its last occurrence."""
    status = fields.pop("status", None)
    rule = await _rule(org, **fields)
    if status:
        async with CelerySessionLocal() as db:
            await db.execute(update(AlertRule).where(AlertRule.id == rule.id).values(status=status))
            await db.commit()
    alert = await _alert(org, rule, quiet_for=quiet_for, clear_ago=clear_ago)

    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 0}
    assert await _status(alert) == AlertStatus.FIRING


async def _sweep(monkeypatch: pytest.MonkeyPatch) -> None:
    """The worker's fan-out pass (its per-organization tasks not sent)."""
    monkeypatch.setattr(alert_tasks.auto_resolve_alerts, "apply_async", lambda **_kw: None)
    await alert_tasks._auto_resolve_all()


def _announced_for(announced: _Announced, alert: Alert) -> int:
    return sum(1 for e in announced.events if e["alert_id"] == str(alert.id))


async def _set_pending(alert: Alert, value: float) -> None:
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Alert)
            .where(Alert.id == alert.id)
            .values(extra_metadata={RESOLUTION_ANNOUNCE_KEY: value})
        )
        await db.commit()


async def test_announcements_that_take_all_the_time_do_not_stop_the_resolving(org, monkeypatch):
    """E1401: the sweep ran before the organizations' own tasks were sent. A mail server that
    does not answer used up the task's time limit there, and nothing was resolved."""
    await _rule(org)
    sent: list[str] = []
    monkeypatch.setattr(
        alert_tasks.auto_resolve_alerts, "apply_async", lambda *, args, **_kw: sent.extend(args)
    )

    async def _cut(_self: AlertRuleService) -> None:
        raise asyncio.CancelledError  # what the time limit does to the pass

    monkeypatch.setattr(AlertRuleService, "deliver_pending_announcements", _cut)
    with pytest.raises(asyncio.CancelledError):
        await alert_tasks._auto_resolve_all()
    assert str(getattr(org, "id", org)) in sent


async def test_an_announcement_never_made_is_made_by_the_sweep(org, announced, monkeypatch):
    """the resolutions were committed, then announced from a list held
    in memory; a worker stopped in between (its 60-second limit) lost them for good."""
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=10)
    async with CelerySessionLocal() as db:
        await AlertRuleService(db).resolve_alert(alert.id, None)
        await db.commit()  # and the process stops: nothing announced
    assert announced.events == []

    await _sweep(monkeypatch)
    await _sweep(monkeypatch)

    assert _announced_for(announced, alert) == 1
    assert announced.notified.count(f"[RESOLVED] {alert.title}") == 1
    assert RESOLUTION_ANNOUNCE_KEY not in (await _row(alert)).extra_metadata


async def test_a_delivery_cut_short_is_made_again_once_its_claim_lapses(
    org, announced, monkeypatch
):
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=10)
    async with CelerySessionLocal() as db:
        await AlertRuleService(db).resolve_alert(alert.id, None)
        await db.commit()
    await _set_pending(alert, time.time() + 300)  # claimed by a delivery that stopped

    await _sweep(monkeypatch)
    assert _announced_for(announced, alert) == 0

    await _set_pending(alert, time.time() - 60)  # its claim lapsed
    await _sweep(monkeypatch)
    assert _announced_for(announced, alert) == 1


async def test_two_deliveries_of_one_resolution_announce_it_once(org, announced):
    """The API's delivery and the sweep at the same time."""
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=10)
    async with CelerySessionLocal() as db:
        await AlertRuleService(db).resolve_alert(alert.id, None)
        await db.commit()

    async def _deliver() -> bool:
        async with CelerySessionLocal() as db:
            return await AlertRuleService(db)._deliver(alert.id)

    assert sorted(await asyncio.gather(_deliver(), _deliver())) == [False, True]
    assert _announced_for(announced, alert) == 1


async def test_a_delivery_slower_than_its_claim_does_not_finish_the_next_one(
    org, announced, monkeypatch
):
    """Gate 11 follow-up: a delivery holds its claim for 300 s. One slower than that went
    on after the sweep had given the claim to another delivery: it sent the resolve
    notification a second time and removed the marks of the delivery holding the claim.
    It now stops at its next step."""
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=10)
    async with CelerySessionLocal() as db:
        await AlertRuleService(db).resolve_alert(alert.id, None)
        await db.commit()
    entered, release = asyncio.Event(), asyncio.Event()
    publish = AlertRuleService._publish_resolved
    slow: list[Any] = []

    async def the_first_is_slow(self: AlertRuleService, row: Alert) -> None:
        if not slow:
            slow.append(row.id)
            entered.set()
            await release.wait()
        await publish(self, row)

    monkeypatch.setattr(AlertRuleService, "_publish_resolved", the_first_is_slow)

    async def _deliver() -> bool:
        async with CelerySessionLocal() as db:
            return await AlertRuleService(db)._deliver(alert.id)

    first = asyncio.create_task(_deliver())
    await asyncio.wait_for(entered.wait(), 10)
    async with CelerySessionLocal() as db:
        meta = dict((await db.get(Alert, alert.id)).extra_metadata)
        meta[RESOLUTION_ANNOUNCE_KEY] = time.time() - 60  # its claim lapsed
        await db.execute(update(Alert).where(Alert.id == alert.id).values(extra_metadata=meta))
        await db.commit()

    assert await _deliver() is True  # the sweep's delivery, start to end
    release.set()
    assert await asyncio.wait_for(first, 10) is False

    assert announced.notified.count(f"[RESOLVED] {alert.title}") == 1
    marks = {
        RESOLUTION_ANNOUNCE_KEY,
        RESOLUTION_ANNOUNCED_KEY,
        RESOLUTION_ATTEMPTS_KEY,
        RESOLUTION_SENT_KEY,
        "_resolution_claim",
    }
    assert not marks & set((await _row(alert)).extra_metadata)


async def test_a_count_that_cannot_be_written_leaves_the_others_and_the_reply(
    org, announced, monkeypatch
):
    """a notification count whose write failed broke the session the
    other announcements and the resolve's reply used (an error after the resolution was
    committed). The failed write is undone alone."""
    rule = await _rule(org)
    first = await _alert(org, rule, quiet_for=10)
    second = await _alert(org, await _rule(org), quiet_for=10)
    real = AlertRuleService._record_notifications

    async def _failing(self: AlertRuleService, alert: Alert, results: list[Any]) -> None:
        if alert.id == first.id:
            await self.db.execute(text("SELECT 1 / 0"))
        await real(self, alert, results)

    monkeypatch.setattr(AlertRuleService, "_record_notifications", _failing)
    async with CelerySessionLocal() as db:
        service = AlertRuleService(db)
        await service.resolve_alert(first.id, None)
        await service.resolve_alert(second.id, None)
        await db.commit()
        await service.deliver_resolutions()
        assert await service.get_alert(first.id, fresh=True) is not None  # still usable

    assert (_announced_for(announced, first), _announced_for(announced, second)) == (1, 1)
    for alert in (first, second):
        assert RESOLUTION_ANNOUNCE_KEY not in (await _row(alert)).extra_metadata


async def test_the_resolve_reply_survives_a_count_that_cannot_be_written(
    org, announced, monkeypatch
):
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=10)

    async def _failing(self: AlertRuleService, alert: Alert, results: list[Any]) -> None:
        await self.db.execute(text("SELECT 1 / 0"))

    monkeypatch.setattr(AlertRuleService, "_record_notifications", _failing)
    user = SimpleNamespace(id=None, organization_id=org, is_site_limited=False)
    async with CelerySessionLocal() as db:
        reply = await alert_endpoints.resolve_alert(alert.id, None, db=db, user=user)
        shown = AlertResponse.model_validate(reply)

    assert shown.status == AlertStatus.RESOLVED
    assert RESOLUTION_ANNOUNCE_KEY not in shown.extra_metadata
    assert _announced_for(announced, alert) == 1


async def test_the_reply_does_not_show_a_pending_announcement(org, announced):
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=10)
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Alert)
            .where(Alert.id == alert.id)
            .values(
                extra_metadata={
                    RESOLUTION_ANNOUNCE_KEY: 0,
                    RESOLUTION_ANNOUNCED_KEY: ["event"],
                    RESOLUTION_ATTEMPTS_KEY: 1,
                    CLEAR_SEEN_KEY: time.time(),
                    "resolution_note": "fan replaced",
                }
            )
        )
        await db.commit()

    assert AlertResponse.model_validate(await _row(alert)).extra_metadata == {
        "resolution_note": "fan replaced"
    }


# ── gate 11, ────────────────────────────────────────────────────────


async def _lapse(alert: Alert) -> None:
    """The claim of a delivery that failed lapses (the rest of the metadata kept)."""
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Alert)
            .where(Alert.id == alert.id)
            .values(
                extra_metadata=Alert.extra_metadata.op("||")(
                    {RESOLUTION_ANNOUNCE_KEY: time.time() - 60}
                )
            )
        )
        await db.commit()


async def _resolved(org) -> Alert:
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=10)
    async with CelerySessionLocal() as db:
        service = AlertRuleService(db)
        await service.resolve_alert(alert.id, None)
        await db.commit()
        await service.deliver_resolutions()
    return alert


async def test_an_event_that_reached_no_one_is_published_again(org, announced, monkeypatch):
    """a publish or a dispatch that failed was logged and the mark
    removed, so the sweep never made it."""
    announced.failing_publishes = 1
    alert = await _resolved(org)

    # the notification waited on the event; it is tried anyway.
    meta = (await _row(alert)).extra_metadata
    assert RESOLUTION_ANNOUNCE_KEY in meta and meta[RESOLUTION_ANNOUNCED_KEY] == ["notify"]
    assert (announced.events, announced.notified) == ([], [f"[RESOLVED] {alert.title}"])

    await _lapse(alert)
    await _sweep(monkeypatch)

    assert _announced_for(announced, alert) == 1
    assert announced.notified == [f"[RESOLVED] {alert.title}"]  # not sent twice
    assert len(set(announced.event_ids)) == 1  # the retry published the same event
    meta = (await _row(alert)).extra_metadata
    assert not {RESOLUTION_ANNOUNCE_KEY, RESOLUTION_ANNOUNCED_KEY, RESOLUTION_ATTEMPTS_KEY} & set(
        meta
    )


async def test_a_notification_that_failed_is_sent_again_without_a_second_event(
    org, announced, monkeypatch
):
    announced.failing_dispatches = 1
    alert = await _resolved(org)

    assert _announced_for(announced, alert) == 1
    assert announced.notified == []
    assert (await _row(alert)).extra_metadata[RESOLUTION_ANNOUNCED_KEY] == ["event"]

    await _lapse(alert)
    await _sweep(monkeypatch)

    assert _announced_for(announced, alert) == 1  # the event is not made twice
    assert announced.notified == [f"[RESOLVED] {alert.title}"]
    assert RESOLUTION_ANNOUNCE_KEY not in (await _row(alert)).extra_metadata


async def test_an_announcement_that_keeps_failing_is_tried_less_often(org, announced, monkeypatch):
    """six failed publishes gave the announcement up for good, its
    notification with it. Each claim now holds twice as long as the one before, at
    most an hour, for a day after the resolution."""
    announced.failing_publishes = 100
    alert = await _resolved(org)
    holds = []
    for _ in range(8):
        holds.append((await _row(alert)).extra_metadata[RESOLUTION_ANNOUNCE_KEY] - time.time())
        await _lapse(alert)
        await _sweep(monkeypatch)

    assert announced.publishes_tried == 9
    assert announced.notified == [f"[RESOLVED] {alert.title}"]  # made at the first try
    assert [round(h / 300) for h in holds[:4]] == [1, 2, 4, 8]
    assert all(3500 < h <= 3600 for h in holds[5:])


async def test_an_announcement_left_a_day_after_its_resolution_is_given_up(
    org, announced, monkeypatch, caplog
):
    announced.failing_publishes = 100
    alert = await _resolved(org)
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Alert)
            .where(Alert.id == alert.id)
            .values(resolved_at=datetime.now(UTC) - timedelta(hours=25))
        )
        await db.commit()
    await _lapse(alert)
    tried = announced.publishes_tried

    await _sweep(monkeypatch)

    assert announced.publishes_tried == tried
    meta = (await _row(alert)).extra_metadata
    assert not {RESOLUTION_ANNOUNCE_KEY, RESOLUTION_ANNOUNCED_KEY, RESOLUTION_ATTEMPTS_KEY} & set(
        meta
    )
    assert any("given up" in r.getMessage() for r in caplog.records)


async def test_an_announcement_a_day_after_its_resolution_is_not_claimed(org, announced):
    """Gate 11 past a day after the resolution, the announcement is not
    claimed even where the sweep has not given it up yet (a delivery started as the
    day ran out): nothing is published."""
    announced.failing_publishes = 100
    alert = await _resolved(org)
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Alert)
            .where(Alert.id == alert.id)
            .values(resolved_at=datetime.now(UTC) - timedelta(hours=25))
        )
        await db.commit()
    await _lapse(alert)
    tried = announced.publishes_tried

    async with CelerySessionLocal() as db:
        assert await AlertRuleService(db)._deliver(alert.id) is False

    assert announced.publishes_tried == tried


async def test_a_worker_publish_that_reached_no_one_says_so_when_asked(monkeypatch):
    from app.core.events import Event, EventBus, EventCategory, EventPriority

    def _unreachable():
        raise ConnectionError("valkey unreachable")

    monkeypatch.setattr("app.core.redis_client.get_sync_redis", _unreachable)
    bus = EventBus(redis_url=None)

    def _event() -> Event:
        return Event(
            event_type="alert.resolved",
            category=EventCategory.SECURITY,
            priority=EventPriority.NORMAL,
            organization_id=str(uuid4()),
            payload={},
        )

    await bus.publish(_event())  # telemetry: logged, never fails the caller
    with pytest.raises(ConnectionError):
        await bus.publish(_event(), fanout_required=True)


@pytest.mark.parametrize("dirty", [False, True], ids=["before a change", "after a change"])
async def test_a_count_that_cannot_be_written_keeps_the_in_app_notification(
    org, monkeypatch, dirty
):
    """the dispatch (an in-app notification and its event, written in
    the session) and the count shared a savepoint: a failed count undid the
    notification, and the announcement was marked made. a flush that fails
    after the alert was changed expires it with the savepoint, and reading its id in
    the log then failed outside the async context, undoing the notification."""
    published: list[Any] = []

    async def _publish(event: Any, **_kw: Any) -> None:
        published.append(event)

    monkeypatch.setattr(
        "app.services.alert_rules.get_event_bus", lambda: SimpleNamespace(publish=_publish)
    )

    async def _failing(self: AlertRuleService, alert: Alert, results: list[Any]) -> None:
        if dirty:
            alert.title = None  # type: ignore[assignment]
            await self.db.flush()
        await self.db.execute(text("SELECT 1 / 0"))

    monkeypatch.setattr(AlertRuleService, "_record_notifications", _failing)
    async with CelerySessionLocal() as db:
        user = User(
            username=uuid4().hex,
            email=uuid4().hex + "@alerts.example.test",
            hashed_password="synthetic",
            role="org_admin",
            organization_id=org,
            is_active=True,
        )
        db.add(user)
        await db.commit()
        user_id = user.id
    try:
        rule = await _rule(org)
        async with CelerySessionLocal() as db:
            await db.execute(
                update(AlertRule)
                .where(AlertRule.id == rule.id)
                .values(notification_channels={"in_app": {"enabled": True}})
            )
            await db.commit()
        alert = await _alert(org, rule, quiet_for=10)
        async with CelerySessionLocal() as db:
            service = AlertRuleService(db)
            await service.resolve_alert(alert.id, None)
            await db.commit()
            await service.deliver_resolutions()

        async with CelerySessionLocal() as db:
            titles = (
                await db.scalars(
                    select(InAppNotification.title).where(InAppNotification.user_id == user_id)
                )
            ).all()
        assert titles == [f"[RESOLVED] {alert.title}"]
        assert RESOLUTION_ANNOUNCE_KEY not in (await _row(alert)).extra_metadata
        assert len(published) == 1
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(InAppNotificationEvent).where(InAppNotificationEvent.user_id == user_id)
            )
            await db.execute(delete(InAppNotification).where(InAppNotification.user_id == user_id))
            await db.execute(delete(User).where(User.id == user_id))
            await db.commit()


# ── gate 11, ────────────────────────────────────────────────────────


async def test_a_recipient_nothing_will_send_to_is_sent_again_alone(org, announced, monkeypatch):
    """the dispatch answers a failure without raising (an
    in-app row it could not write, a send without a delivery row, a retry the queue
    did not take), and the announcement was marked made. The recipients it settled
    are kept; the next delivery sends only the one left."""
    announced.outcomes = [
        {"webhook:aa": "made", "email:bb": "handed", "email:cc": "failed"},
        {"email:cc": "made"},
    ]
    alert = await _resolved(org)

    meta = (await _row(alert)).extra_metadata
    assert meta[RESOLUTION_ANNOUNCED_KEY] == ["event"]
    assert sorted(meta[RESOLUTION_SENT_KEY]) == ["email:bb", "webhook:aa"]

    await _lapse(alert)
    await _sweep(monkeypatch)

    assert announced.skips == [set(), {"email:bb", "webhook:aa"}]
    assert _announced_for(announced, alert) == 1
    assert RESOLUTION_ANNOUNCE_KEY not in (await _row(alert)).extra_metadata


async def test_a_publish_no_other_process_received_is_not_made(monkeypatch):
    """PUBLISH answers how many subscribers received it; 0 (the
    API's listeners disconnected) was taken as made. This process's subscribers get the
    event only with the publish that reached the others, never once per try."""
    from app.core.events import Event, EventBus, EventCategory, EventNotDelivered

    received: list[int] = []
    redis = SimpleNamespace(publish=lambda *_a: received.pop(0) if received else 0)
    monkeypatch.setattr("app.core.redis_client.get_sync_redis", lambda: redis)
    bus = EventBus(redis_url=None)
    seen: list[str] = []

    async def _local(event: Any) -> None:
        seen.append(event.id)

    bus.subscribe("alert.resolved", _local)
    event = Event(
        event_type="alert.resolved",
        category=EventCategory.SECURITY,
        organization_id=str(uuid4()),
        payload={},
    )

    with pytest.raises(EventNotDelivered):
        await bus.publish(event, fanout_required=True)
    await asyncio.sleep(0)
    assert seen == []

    received.append(1)
    await bus.publish(event, fanout_required=True)
    await asyncio.sleep(0)
    assert seen == [event.id]

    await bus.publish(event)  # telemetry: 0 receivers is not a failure


# ── gate 11, ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "change",
    [
        {"conditions": {"metric": "device.cpu_usage", "operator": ">", "value": 50}},
        {"device_types": ["switch"]},
        {"scope": "site", "scope_ids": [str(uuid4())]},
        {"enabled_at": datetime.now(UTC)},
        # the windows a check reads.
        {"check_interval_seconds": 600},
        {"for_duration_seconds": 300},
    ],
    ids=["conditions", "device types", "scope", "turned on again", "interval", "held duration"],
)
async def test_a_clear_mark_made_before_the_rule_changed_is_no_evidence(org, announced, change):
    """a check saw the alert clear under the rule's old
    threshold; an edit lowered it, and the old mark resolved the alert."""
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=3600)
    async with CelerySessionLocal() as db:
        await db.execute(update(AlertRule).where(AlertRule.id == rule.id).values(**change))
        await db.commit()

    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 0}
    assert await _status(alert) == AlertStatus.FIRING


async def test_a_resolve_notification_owed_by_a_deleted_rule_is_not_sent_and_says_so(
    org, announced, monkeypatch, caplog
):
    """a rule deleted with its resolve notification pending
    marked the announcement made, silently."""
    announced.failing_dispatches = 1
    alert = await _resolved(org)
    assert (await _row(alert)).extra_metadata[RESOLUTION_ANNOUNCED_KEY] == ["event"]
    async with CelerySessionLocal() as db:
        await db.execute(
            update(AlertRule)
            .where(AlertRule.id == alert.rule_id)
            .values(deleted_at=datetime.now(UTC))
        )
        await db.commit()

    await _lapse(alert)
    with caplog.at_level("WARNING", logger="freesdn.enterprise.alert_rules"):
        await _sweep(monkeypatch)

    assert announced.notified == []
    assert RESOLUTION_ANNOUNCE_KEY not in (await _row(alert)).extra_metadata
    assert any(
        "resolve notification is not sent: its rule was deleted" in r.getMessage()
        for r in caplog.records
    )


async def test_a_rule_that_sent_no_resolve_notification_owes_none(
    org, announced, monkeypatch, caplog
):
    """A resolution whose rule did not ask for a resolve notification owes none: one
    turned on while its event is still pending sends nothing, and nothing is logged."""
    announced.failing_publishes = 1
    rule = await _rule(org, notify_on_resolve=False)
    alert = await _alert(org, rule, quiet_for=10)
    async with CelerySessionLocal() as db:
        service = AlertRuleService(db)
        await service.resolve_alert(alert.id, None)
        await db.commit()
        await service.deliver_resolutions()
    assert (await _row(alert)).extra_metadata[RESOLUTION_ANNOUNCED_KEY] == ["notify"]
    async with CelerySessionLocal() as db:
        await db.execute(
            update(AlertRule).where(AlertRule.id == rule.id).values(notify_on_resolve=True)
        )
        await db.commit()

    await _lapse(alert)
    with caplog.at_level("WARNING", logger="freesdn.enterprise.alert_rules"):
        await _sweep(monkeypatch)

    assert announced.notified == []
    assert _announced_for(announced, alert) == 1
    assert RESOLUTION_ANNOUNCE_KEY not in (await _row(alert)).extra_metadata
    assert not any("resolve notification" in r.getMessage() for r in caplog.records)


async def test_an_auto_resolution_of_a_rule_without_resolve_notifications_owes_none(org, announced):
    rule = await _rule(org, notify_on_resolve=False)
    alert = await _alert(org, rule, quiet_for=3600)
    async with CelerySessionLocal() as db:
        service = AlertRuleService(db)
        assert await service.auto_resolve_alerts(org) == 1
        await db.commit()
    meta = (await _row(alert)).extra_metadata
    assert meta[RESOLUTION_ANNOUNCED_KEY] == ["notify"] and RESOLUTION_ANNOUNCE_KEY in meta


async def test_a_long_title_is_cut_to_what_its_notification_keeps(org, monkeypatch):
    """"[RESOLVED] " before a long alert title passed the 255
    characters the in-app notification and the delivery keep: the insert failed, and
    the notification with it."""
    published: list[Any] = []

    async def _publish(event: Any, **_kw: Any) -> None:
        published.append(event)

    monkeypatch.setattr(
        "app.services.alert_rules.get_event_bus", lambda: SimpleNamespace(publish=_publish)
    )
    async with CelerySessionLocal() as db:
        user = User(
            username=uuid4().hex,
            email=uuid4().hex + "@alerts.example.test",
            hashed_password="synthetic",
            role="org_admin",
            organization_id=org,
            is_active=True,
        )
        db.add(user)
        await db.commit()
        user_id = user.id
    try:
        rule = await _rule(org)
        async with CelerySessionLocal() as db:
            await db.execute(
                update(AlertRule)
                .where(AlertRule.id == rule.id)
                .values(notification_channels={"in_app": {"enabled": True}})
            )
            await db.commit()
        alert = await _alert(org, rule, quiet_for=10)
        async with CelerySessionLocal() as db:
            await db.execute(update(Alert).where(Alert.id == alert.id).values(title="t" * 300))
            await db.commit()
        async with CelerySessionLocal() as db:
            service = AlertRuleService(db)
            await service.resolve_alert(alert.id, None)
            await db.commit()
            await service.deliver_resolutions()

        async with CelerySessionLocal() as db:
            titles = (
                await db.scalars(
                    select(InAppNotification.title).where(InAppNotification.user_id == user_id)
                )
            ).all()
        assert titles == ["[RESOLVED] " + "t" * 243 + "\u2026"]
        assert RESOLUTION_ANNOUNCE_KEY not in (await _row(alert)).extra_metadata
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(InAppNotificationEvent).where(InAppNotificationEvent.user_id == user_id)
            )
            await db.execute(delete(InAppNotification).where(InAppNotification.user_id == user_id))
            await db.execute(delete(User).where(User.id == user_id))
            await db.commit()


async def test_a_rule_bell_reaches_only_who_may_see_the_alerts_site(org, monkeypatch):
    """an in-app channel naming no one
    went to every active user of the organization, an operator granted only another
    site included, and automatic resolutions use it too. It reaches who may see the
    alert's site, as the camera bell does: administrators, users with no grant, and
    users granted that site."""

    async def _publish(event: Any, **_kw: Any) -> None:
        return None

    monkeypatch.setattr(
        "app.services.alert_rules.get_event_bus", lambda: SimpleNamespace(publish=_publish)
    )
    users: dict[str, Any] = {}
    async with CelerySessionLocal() as db:
        here = Site(organization_id=org, name="Here", slug=uuid4().hex)
        there = Site(organization_id=org, name="There", slug=uuid4().hex)
        db.add_all([here, there])
        await db.flush()
        sites = [here.id, there.id]
        for name, role, granted in (
            ("admin", "org_admin", []),
            ("here", "operator", [here.id]),
            ("there", "operator", [there.id]),
            ("no grant", "operator", []),
        ):
            user = User(
                username=uuid4().hex,
                email=uuid4().hex + "@alerts.example.test",
                hashed_password="synthetic",
                role=role,
                organization_id=org,
                is_active=True,
            )
            db.add(user)
            await db.flush()
            db.add_all([UserSiteAccess(user_id=user.id, site_id=s) for s in granted])
            users[name] = user.id
        await db.commit()
    try:
        rule = await _rule(org)
        async with CelerySessionLocal() as db:
            await db.execute(
                update(AlertRule)
                .where(AlertRule.id == rule.id)
                .values(notification_channels={"in_app": {"enabled": True}})
            )
            await db.commit()
        alert = await _alert(org, rule, quiet_for=10)
        async with CelerySessionLocal() as db:
            await db.execute(update(Alert).where(Alert.id == alert.id).values(site_id=sites[0]))
            await db.commit()
        async with CelerySessionLocal() as db:
            service = AlertRuleService(db)
            await service.resolve_alert(alert.id, None)
            await db.commit()
            await service.deliver_resolutions()

        async with CelerySessionLocal() as db:
            told = set(
                (
                    await db.scalars(
                        select(InAppNotification.user_id).where(
                            InAppNotification.user_id.in_(list(users.values()))
                        )
                    )
                ).all()
            )
        assert {name for name, uid in users.items() if uid in told} == {
            "admin",
            "here",
            "no grant",
        }
    finally:
        ids = list(users.values())
        async with CelerySessionLocal() as db:
            await db.execute(
                delete(InAppNotificationEvent).where(InAppNotificationEvent.user_id.in_(ids))
            )
            await db.execute(delete(InAppNotification).where(InAppNotification.user_id.in_(ids)))
            await db.execute(delete(UserSiteAccess).where(UserSiteAccess.user_id.in_(ids)))
            await db.execute(delete(Alert).where(Alert.organization_id == org))
            await db.execute(delete(User).where(User.id.in_(ids)))
            await db.execute(delete(Site).where(Site.organization_id == org))
            await db.commit()


async def _listen(bus: Any, *events: Any) -> None:
    """``events`` as this process's listener receives them from Valkey."""
    messages = [
        {"type": "pmessage", "data": json.dumps(event.to_dict(), default=str)} for event in events
    ]

    class _PubSub:
        async def get_message(self, **_kw: Any) -> Any:
            if messages:
                return messages.pop(0)
            bus._running = False
            return None

    bus._pubsub = _PubSub()
    bus._running = True
    await bus._listen_redis()
    await asyncio.sleep(0)


def _bus_with(monkeypatch: pytest.MonkeyPatch, receivers: list[int]) -> tuple[Any, Any, list[str]]:
    """A worker's bus whose publishes reach ``receivers`` (in turn, then 0), the
    ``alert.resolved`` event, and what this process's subscribers saw."""
    from app.core.events import Event, EventBus, EventCategory

    redis = SimpleNamespace(publish=lambda *_a: receivers.pop(0) if receivers else 0)
    monkeypatch.setattr("app.core.redis_client.get_sync_redis", lambda: redis)
    bus = EventBus(redis_url=None)
    seen: list[str] = []

    async def _local(event: Any) -> None:
        seen.append(event.id)

    bus.subscribe("alert.resolved", _local)
    event = Event(
        event_type="alert.resolved",
        category=EventCategory.SECURITY,
        organization_id=str(uuid4()),
        payload={},
    )
    return bus, event, seen


async def test_a_publish_that_failed_here_does_not_hide_its_retry_from_elsewhere(monkeypatch):
    """a publish that reached no one marked its event as
    dispatched here; the retry another process made came back through this process's
    listener, which skipped it."""
    from app.core.events import EventNotDelivered

    bus, event, seen = _bus_with(monkeypatch, [])
    with pytest.raises(EventNotDelivered):
        await bus.publish(event, fanout_required=True)

    await _listen(bus, event)
    assert seen == [event.id]


async def test_an_event_published_again_elsewhere_is_dispatched_here_once(monkeypatch):
    """another process published a resolution again (its record
    could not be written after the publish), and every listener dispatched it twice."""
    bus, event, seen = _bus_with(monkeypatch, [])
    await _listen(bus, event, event)
    assert seen == [event.id]


async def test_a_publish_that_came_back_is_dispatched_here_once(monkeypatch):
    bus, event, seen = _bus_with(monkeypatch, [2])
    await bus.publish(event, fanout_required=True)
    await asyncio.sleep(0)
    await _listen(bus, event)
    assert seen == [event.id]


async def test_a_publish_that_came_back_before_its_answer_is_dispatched_here_once(monkeypatch):
    """Valkey delivers to its subscribers before it answers PUBLISH: this process's
    listener may dispatch the event before the publish returns."""
    bus, event, seen = _bus_with(monkeypatch, [2])
    await _listen(bus, event)
    await bus.publish(event, fanout_required=True)
    await asyncio.sleep(0)
    assert seen == [event.id]


async def test_a_publish_that_came_back_before_its_answer_is_in_local_history(monkeypatch):
    """Gate 11 (Medium): this process's listener dispatched its own publish
    before the publish returned, and the event was left out of this process's history.
    It is kept there once, a retry of it included."""
    bus, event, seen = _bus_with(monkeypatch, [2, 2])
    await _listen(bus, event)
    await bus.publish(event, fanout_required=True)
    await bus.publish(event, fanout_required=True)

    assert [e.id for e in await bus.get_history()] == [event.id]
    assert seen == [event.id]


# ── gate 11, ────────────────────────────────────────────────────────


async def test_an_edit_committed_after_the_rules_were_listed_is_judged(org, announced):
    """the resolver judged each rule as it had listed
    it; an edit committed meanwhile (a threshold lowered) left the old clear mark good."""
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=3600)
    async with CelerySessionLocal() as db:
        real = db.execute
        reads = 0

        async def execute(statement, *args, **kwargs):
            nonlocal reads
            result = await real(statement, *args, **kwargs)
            reads += 1
            if reads == 1:  # the rules listed: an edit commits now
                async with CelerySessionLocal() as other:
                    await other.execute(
                        update(AlertRule)
                        .where(AlertRule.id == rule.id)
                        .values(
                            conditions={"metric": "device.cpu_usage", "operator": ">", "value": 50}
                        )
                    )
                    await other.commit()
            return result

        db.execute = execute  # type: ignore[method-assign]
        assert await AlertRuleService(db).auto_resolve_alerts(org) == 0
        await db.commit()

    assert reads > 1
    assert await _status(alert) == AlertStatus.FIRING


async def test_a_rule_an_edit_holds_is_left_to_the_next_pass(org, announced):
    """High 4: an edit not committed yet holds its rule's row; the resolver passes the
    rule over (its alerts judged by the next pass, under the rule as saved)."""
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=3600)
    async with CelerySessionLocal() as edit:
        await edit.execute(select(AlertRule).where(AlertRule.id == rule.id).with_for_update())
        assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 0}
        await edit.rollback()

    assert await _status(alert) == AlertStatus.FIRING
    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 1}


async def test_a_backlog_past_a_day_is_given_up_a_sweep_at_a_time(org, announced, caplog):
    """the give-up took every expired announcement in one
    statement and one burst of log lines; a sweep gives up at most its limit."""
    announced.failing_publishes = 100
    alerts = [await _resolved(org) for _ in range(3)]
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Alert)
            .where(Alert.id.in_([a.id for a in alerts]))
            .values(resolved_at=datetime.now(UTC) - timedelta(hours=25))
        )
        await db.commit()

    def pending() -> Any:
        return [a for a in rows if RESOLUTION_ANNOUNCE_KEY in a.extra_metadata]

    async with CelerySessionLocal() as db:
        await AlertRuleService(db).deliver_pending_announcements(limit=2)
    rows = [await _row(a) for a in alerts]
    assert len(pending()) == 1
    assert sum("given up" in r.getMessage() for r in caplog.records) == 2

    async with CelerySessionLocal() as db:
        await AlertRuleService(db).deliver_pending_announcements(limit=2)
    rows = [await _row(a) for a in alerts]
    assert pending() == []


async def test_the_resolution_event_names_the_alerts_site_and_device(monkeypatch):
    """``alert.resolved`` carried no site, so a site-limited
    subscriber was told an alert of its site fired and never that it resolved."""
    sent: list[Any] = []

    async def publish(event: Any, *, fanout_required: bool = False) -> None:
        sent.append(event)

    monkeypatch.setattr(
        "app.services.alert_rules.get_event_bus", lambda: SimpleNamespace(publish=publish)
    )
    site, device = uuid4(), uuid4()
    alert = Alert(
        id=uuid4(),
        organization_id=uuid4(),
        rule_id=uuid4(),
        site_id=site,
        device_id=device,
        severity="warning",
        title="[WARNING] r",
        resolved_at=datetime.now(UTC),
    )

    await AlertRuleService(None)._publish_resolved(alert)  # type: ignore[arg-type]

    (event,) = sent
    assert event.payload["site_id"] == str(site)
    assert event.payload["device_id"] == str(device)


async def test_a_resolution_is_dispatched_once_past_50000_other_events(monkeypatch):
    """a busy process dispatched 50,000 other events
    within a resolution's day of retries; its id was forgotten, and a retry another
    process made was dispatched here again."""
    bus, event, seen = _bus_with(monkeypatch, [])
    await _listen(bus, event)
    for _ in range(bus._locally_dispatched_ids.maxlen or 0):
        bus._mark_local(SimpleNamespace(id=str(uuid4()), event_type="device.cpu"))

    await _listen(bus, event)
    assert seen == [event.id]
    assert list(bus._republished_until) == [event.id]


def test_this_process_listens_once_its_subscribers_are_in_place():
    """the API listened to the bus before automation
    and the webhook forwarder subscribed; Valkey counted it as a receiver of a
    resolution it had no handler for yet, and the publish was not retried."""
    import inspect

    from app import main

    source = inspect.getsource(main.lifespan)
    # The lifespan listens through _start_bus_listening, and a connect that failed is
    # tried again through _listen_when_valkey_answers (B23); both call start_listening.
    for helper in (main._start_bus_listening, main._listen_when_valkey_answers):
        assert "event_bus.start_listening()" in inspect.getsource(helper)
    for listen in (
        source.index("_start_bus_listening(app)"),
        source.index("_listen_when_valkey_answers()"),
    ):
        assert source.index("automation_engine.start()") < listen
        assert source.index("webhook_event_forwarder.start()") < listen
        assert source.index("wire_and_start()") < listen


# ── gate 11, ────────────────────────────────────────────────────────


async def test_a_channel_with_no_destination_leaves_the_announcement_outstanding(
    org, announced, monkeypatch
):
    """an enabled channel with nobody to send to was
    settled, and the resolve notification counted as made though it reached no one."""
    announced.outcomes = [{"email:": "no_destination"}, {"email:": "no_destination"}]
    alert = await _resolved(org)

    meta = (await _row(alert)).extra_metadata
    assert RESOLUTION_ANNOUNCE_KEY in meta
    assert "email:" not in meta.get(RESOLUTION_SENT_KEY, [])

    await _lapse(alert)
    await _sweep(monkeypatch)
    assert len(announced.notified) == 2  # tried again, not taken as made
    assert RESOLUTION_ANNOUNCE_KEY in (await _row(alert)).extra_metadata


@pytest.mark.parametrize(
    ("status", "listens"),
    [
        ({"event_bus": "healthy", "automation": "healthy", "webhooks": "healthy"}, True),
        ({"event_bus": "healthy", "automation": "healthy", "webhooks": "degraded"}, False),
        ({"event_bus": "healthy", "automation": "degraded", "webhooks": "healthy"}, False),
        ({"event_bus": "degraded", "automation": "healthy", "webhooks": "healthy"}, False),
    ],
    ids=["all started", "webhooks failed", "automation failed", "bus down"],
)
def test_this_process_listens_only_with_its_subscribers_running(status, listens):
    """the API listened after the webhook forwarder
    failed to start, and counted as the receiver of a resolution it could not forward."""
    import inspect

    from app import main

    assert main._bus_listen_ready(status) is listens
    source = inspect.getsource(main.lifespan)
    ready = source.index("_bus_listen_ready(SUBSYSTEM_STATUS)")
    assert ready < source.index("_start_bus_listening(app)")
    assert ready < source.index("_listen_when_valkey_answers()")


# ── gate 11, ────────────────────────────────────────────────────────


async def test_a_refused_recipient_leaves_the_announcement_outstanding(org, announced, monkeypatch):
    """a recipient refused (no provider to send it)
    was settled, and the resolve notification counted as made though nobody got it."""
    announced.outcomes = [{"email:x": "refused"}, {"email:x": "made"}]
    alert = await _resolved(org)

    meta = (await _row(alert)).extra_metadata
    assert RESOLUTION_ANNOUNCE_KEY in meta
    assert "email:x" not in meta.get(RESOLUTION_SENT_KEY, [])

    await _lapse(alert)
    await _sweep(monkeypatch)
    assert len(announced.notified) == 2
    assert RESOLUTION_ANNOUNCE_KEY not in (await _row(alert)).extra_metadata


async def test_the_bus_listens_only_once_asked(monkeypatch):
    """connecting subscribed at once, so the API
    counted as a receiver before its handlers ran (and after they stopped)."""
    import asyncio
    import inspect

    from app import main
    from app.core import events

    pubsubs = []

    class _PubSub:
        def __init__(self) -> None:
            self.patterns: list[str] = []
            self.closed = False

        async def psubscribe(self, pattern: str) -> None:
            self.patterns.append(pattern)

        async def aclose(self) -> None:
            self.closed = True

    class _Client:
        def pubsub(self) -> _PubSub:
            pubsubs.append(_PubSub())
            return pubsubs[-1]

        async def aclose(self) -> None:
            return None

    async def _idle(self) -> None:
        await asyncio.Event().wait()

    monkeypatch.setattr("app.core.redis_client.get_async_redis", lambda **_: _Client())
    monkeypatch.setattr(events.EventBus, "_listen_redis", _idle)
    bus = events.EventBus()
    bus._redis_url = "redis://test"
    await bus.connect(listen=False)
    assert pubsubs == []
    await bus.start_listening()
    assert [p.patterns for p in pubsubs] == [["freesdn:events:*"]]
    await bus.stop_listening()
    assert pubsubs[0].closed and bus._redis is not None
    await bus.disconnect()

    source = inspect.getsource(main.lifespan)
    assert "event_bus.connect(listen=False)" in source
    assert source.index("event_bus.stop_listening()") < source.index(
        "webhook_event_forwarder.stop()"
    )


# ── gate 11, tracked G11-6 ─────────────────────────────────────────────────


async def test_stopping_to_listen_delivers_what_was_received(monkeypatch):
    """the listener was cancelled while Valkey still
    counted it as a receiver, so a message received meanwhile reached no subscriber,
    and one being delivered was cut off."""
    import asyncio

    from app.core import events

    sent = events.Event(event_type="alert.resolved", payload={"x": 1})
    order: list[str] = []

    class _PubSub:
        def __init__(self) -> None:
            self.queue: list[dict] = []

        async def psubscribe(self, pattern: str) -> None:
            return None

        async def punsubscribe(self) -> None:
            order.append("unsubscribed")
            # Valkey sent one more message before it answered the unsubscription.
            self.queue += [
                {"type": "pmessage", "data": json.dumps(sent.to_dict())},
                {"type": "punsubscribe", "data": 0},
            ]

        async def get_message(self, ignore_subscribe_messages: bool, timeout: float):
            if self.queue:
                message = self.queue.pop(0)
                if ignore_subscribe_messages and message["type"] != "pmessage":
                    return None
                return message
            await asyncio.sleep(0.01)
            return None

        async def aclose(self) -> None:
            order.append("closed")

    class _Client:
        def pubsub(self) -> _PubSub:
            return _PubSub()

        async def aclose(self) -> None:
            return None

    monkeypatch.setattr("app.core.redis_client.get_async_redis", lambda **_: _Client())
    bus = events.EventBus()
    bus._redis_url = "redis://test"

    async def handler(event) -> None:
        await asyncio.sleep(0.05)  # a delivery under way when the stop begins
        order.append(f"delivered {event.id}")

    bus.subscribe("*", handler)
    await bus.connect(listen=False)
    await bus.start_listening()
    listener = bus._listener_task
    await bus.stop_listening(drain=1.0)
    assert order == ["unsubscribed", f"delivered {sent.id}", "closed"]
    assert listener.done() and not listener.cancelled()
    await bus.disconnect()


async def test_automation_leaves_the_bus_after_it_stops_listening():
    """automation unsubscribed while the bus still
    received, so an event received in between ran no automation."""
    import asyncio
    import inspect

    from app import main

    order: list[str] = []

    async def stop_listening() -> None:
        await asyncio.sleep(0.05)
        order.append("listening stopped")

    async def stop() -> None:
        order.append("automation stopped")

    await main._after(asyncio.ensure_future(stop_listening()), stop)
    assert order == ["listening stopped", "automation stopped"]
    source = inspect.getsource(main.lifespan)
    assert "_after(listening_stopped, _automation.stop)" in source
    assert source.index("event_bus.stop_listening()") < source.index("_automation.begin_stop()")


# ── gate 11, G11-2 ──────────────────────────────────────────────────────────


async def test_a_rule_a_check_holds_is_left_to_the_next_pass(org, announced):
    """G11-2: the resolver took the rule's row, the
    check its advisory lock; a check that saw a breach and had not committed it yet was
    overtaken by a resolution made on the clear mark before it."""
    rule = await _rule(org)
    alert = await _alert(org, rule, quiet_for=3600)
    async with CelerySessionLocal() as check:
        evaluator = AlertRuleService(check)
        assert await evaluator._take_rule(rule, due_only=False, filters=[])
        await evaluator._mark_checking(rule.id)
        answer = await alert_tasks._auto_resolve_for_org(str(org))
        assert answer == {"resolved": 0, "passed_over": 1}
        await check.rollback()

    assert await _status(alert) == AlertStatus.FIRING
    assert await alert_tasks._auto_resolve_for_org(str(org)) == {"resolved": 1}


async def test_a_check_waits_for_a_resolver_that_holds_its_rule(org, announced):
    """G11-2: a check that finds the resolver holding the rule takes it for an edit and
    waits for it to commit, rather than passing the rule over or running beside it."""
    rule = await _rule(org)
    await _alert(org, rule, quiet_for=3600)
    async with CelerySessionLocal() as resolver:
        assert await AlertRuleService(resolver).auto_resolve_alerts(org) == 1
        async with CelerySessionLocal() as check:
            assert await AlertRuleService(check)._holder(rule.id) == "edit"
            await check.rollback()
        await resolver.rollback()


async def test_a_check_and_the_resolver_taking_two_rules_in_opposite_orders_both_finish(
    org, announced
):
    """Gate 11 follow-up: a check held its rules to its
    commit, newest first, and the resolver had no order: two rules taken in opposite
    orders could deadlock and abort a pass. Since G11-2 the resolver only tries a rule's
    locks and passes over one a check holds, and a check that finds the resolver holding
    a rule waits for it as for an edit: no cycle. Pinned with the two orders forced."""
    first, second = await _rule(org), await _rule(org)
    held = await _alert(org, first, quiet_for=3600)
    resolvable = await _alert(org, second, quiet_for=3600)
    async with CelerySessionLocal() as check, CelerySessionLocal() as resolver:
        evaluator = AlertRuleService(check)
        # The check holds the first rule and its alert's row, as one that fired on it.
        assert await evaluator._take_rule(first, due_only=False, filters=[])
        await evaluator._mark_checking(first.id)
        assert await evaluator.get_alert(held.id, for_update=True) is not None
        # The resolver's pass: the first rule is held, so it resolves the second only.
        assert await AlertRuleService(resolver).auto_resolve_alerts(org) == 1
        # The check comes to the second rule while the resolver holds it: it waits.
        take = asyncio.create_task(evaluator._take_rule(second, due_only=False, filters=[]))
        await asyncio.sleep(0.3)
        assert not take.done()
        await resolver.commit()
        assert await asyncio.wait_for(take, 10) is True
        await check.rollback()

    assert await _status(held) == AlertStatus.FIRING
    assert await _status(resolvable) == AlertStatus.RESOLVED
