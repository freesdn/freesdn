# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A new alert is announced once the check that fired it is committed (G05-8).

The notification and the ``alert.fired`` event went out inside the check, before its
commit: a check rolled back afterwards (a later rule's failure in its savepoint, a
commit that failed, the task's time limit) left a notification out for an alert that was
never stored, and the next check fired and sent it again. A new alert now carries its
announcement with it, as a resolution does (marks on the alert, claimed, made part by
part, swept again when a delivery failed): undone with its check, it announces nothing.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import update

from app.models.alert_rules import (
    FIRED_ANNOUNCE_KEY,
    JOINED_ANNOUNCE_KEY,
    JOINED_AT_KEY,
    Alert,
    AlertRule,
)
from app.models.core import Organization
from app.services.alert_rules import FIRED_EVENT_NAMESPACE, AlertRuleService
from app.services.notification import DeliveryResult, DeliveryStatus, NotificationChannel


@pytest_asyncio.fixture
async def rule(db_session):
    org = Organization(name="alert fired announcement", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    row = AlertRule(
        organization_id=org.id,
        name="disk full",
        cooldown_seconds=300,
        notify_on_resolve=True,
        notification_channels={"webhook": {"enabled": True}},
    )
    db_session.add(row)
    await db_session.flush()
    return row


@pytest.fixture
def deliveries(monkeypatch):
    """The notifications sent (their titles); ``fail`` makes the next dispatch raise."""
    sent: list[str] = []
    state = {"fail": 0}

    async def _dispatch(*, db, channels_config, title, body, organization_id=None, **_kw):
        if state["fail"]:
            state["fail"] -= 1
            raise RuntimeError("provider down")
        sent.append(title)
        return [DeliveryResult(True, NotificationChannel.WEBHOOK, DeliveryStatus.SENT)]

    monkeypatch.setattr("app.services.notification_helpers.dispatch_notifications", _dispatch)
    return sent, state


@pytest.fixture
def events(monkeypatch):
    published: list[Any] = []

    class _Bus:
        async def publish(self, event: Any, *, fanout_required: bool = False) -> None:
            published.append(event)

    monkeypatch.setattr("app.services.alert_rules.get_event_bus", lambda: _Bus())
    return published


def _subject() -> dict[str, Any]:
    return {"metric": f"m-{uuid4().hex[:8]}"}


async def test_a_check_undone_after_firing_announces_nothing(db_session, rule, deliveries, events):
    sent, _ = deliveries
    service = AlertRuleService(db_session)
    check = await db_session.begin_nested()
    fired = await service._fire_alert(rule, _subject())
    assert fired is not None
    assert sent == [] and events == []  # nothing goes out before the commit
    await check.rollback()

    await service.deliver_fired()

    assert sent == [] and events == []


async def test_a_new_alert_is_announced_once_after_its_commit(db_session, rule, deliveries, events):
    sent, _ = deliveries
    service = AlertRuleService(db_session)
    name = rule.name
    alert = await service._fire_alert(rule, _subject())
    assert alert is not None
    alert_id, title = alert.id, alert.title

    await service.deliver_fired()
    await service.deliver_pending_announcements()

    assert sent == [title]
    assert [e.event_type for e in events] == ["alert.fired"]
    assert events[0].id == str(uuid.uuid5(FIRED_EVENT_NAMESPACE, str(alert_id)))
    assert events[0].payload["rule_name"] == name
    stored = await service.get_alert(alert_id, fresh=True)
    assert stored is not None
    assert FIRED_ANNOUNCE_KEY not in (stored.extra_metadata or {})
    assert stored.notifications_sent == 1


async def test_a_notification_that_failed_is_sent_by_the_sweep(
    db_session, rule, deliveries, events
):
    sent, state = deliveries
    service = AlertRuleService(db_session)
    alert = await service._fire_alert(rule, _subject())
    assert alert is not None
    alert_id, title = alert.id, alert.title
    state["fail"] = 1

    await service.deliver_fired()
    assert sent == [] and len(events) == 1  # the event made, the notification owed

    owed = await service.get_alert(alert_id, fresh=True)
    assert owed is not None
    lapsed = {**(owed.extra_metadata or {}), FIRED_ANNOUNCE_KEY: 0}  # its claim lapsed
    await db_session.execute(
        update(Alert).where(Alert.id == alert_id).values(extra_metadata=lapsed)
    )
    await db_session.commit()
    assert await service.deliver_pending_announcements() == 1

    assert sent == [title]
    assert len(events) == 1  # not published again


async def test_a_resolution_is_announced_after_the_alert_firing(
    db_session, rule, deliveries, events
):
    sent, _ = deliveries
    service = AlertRuleService(db_session)
    alert = await service._fire_alert(rule, _subject())
    assert alert is not None
    alert_id, title = alert.id, alert.title
    service._fired.clear()  # its delivery did not run (a stopped worker)
    await db_session.commit()

    assert await service.resolve_alert(alert_id, None) is not None
    await service.deliver_resolutions()
    assert sent == [] and events == []  # the resolution waits for the firing

    assert await service.deliver_pending_announcements() == 1

    assert sent == [title, f"[RESOLVED] {title}"]
    assert [e.event_type for e in events] == ["alert.fired", "alert.resolved"]


# the resolution waited for the whole firing announcement,
# every notification recipient included. One the firing could not reach (a channel with
# no destination) held the alert.resolved event and every resolve notification until
# both announcements were given up a day later: subscribers had a firing and never its
# resolution. Now the resolution waits for the alert.fired event, and a recipient's
# resolve notification for that recipient's firing notification only.

_A = "webhook:a"
_B = "webhook:b"


def _per_recipient(monkeypatch, failing: set[str]) -> list[tuple[str, str]]:
    """A dispatch to recipients ``a`` and ``b`` as the real one reports them; a fire
    notification to a recipient in ``failing`` fails. Returns (title, recipient) per
    notification sent."""
    sent: list[tuple[str, str]] = []

    async def _dispatch(*, title, skip=(), outcomes=None, only=None, **_kw):
        for key in (_A, _B):
            if key in skip:
                continue
            if only is not None and key not in only:
                outcomes[key] = "held"
                continue
            if key in failing and not title.startswith("[RESOLVED]"):
                outcomes[key] = "failed"
                continue
            outcomes[key] = "made"
            sent.append((title, key))
        return []

    monkeypatch.setattr("app.services.notification_helpers.dispatch_notifications", _dispatch)
    return sent


async def _lapse(db_session, alert_id: Any, keys: tuple[str, ...] = ()) -> None:
    """The announcements' claims lapsed (both unless ``keys`` names them): the sweep
    may take them."""
    from app.models.alert_rules import RESOLUTION_ANNOUNCE_KEY

    stored = await db_session.get(Alert, alert_id)
    await db_session.refresh(stored)
    meta = dict(stored.extra_metadata or {})
    for key in keys or (FIRED_ANNOUNCE_KEY, RESOLUTION_ANNOUNCE_KEY):
        if key in meta:
            meta[key] = 0
    await db_session.execute(update(Alert).where(Alert.id == alert_id).values(extra_metadata=meta))
    await db_session.commit()


async def test_a_firing_notification_still_owed_does_not_hold_the_resolution_event(
    db_session, rule, events, monkeypatch
):
    async def _nowhere(*, outcomes=None, **_kw):
        outcomes["webhook:"] = "no_destination"
        return []

    monkeypatch.setattr("app.services.notification_helpers.dispatch_notifications", _nowhere)
    service = AlertRuleService(db_session)
    alert = await service._fire_alert(rule, _subject())
    assert alert is not None
    alert_id = alert.id
    await service.deliver_fired()
    assert [e.event_type for e in events] == ["alert.fired"]  # its notification is owed

    assert await service.resolve_alert(alert_id, None) is not None
    await service.deliver_resolutions()

    assert [e.event_type for e in events] == ["alert.fired", "alert.resolved"]


async def test_a_resolve_notification_waits_only_for_its_own_recipients_firing(
    db_session, rule, events, monkeypatch
):
    sent = _per_recipient(monkeypatch, failing={_B})
    service = AlertRuleService(db_session)
    alert = await service._fire_alert(rule, _subject())
    assert alert is not None
    alert_id, title = alert.id, alert.title
    await service.deliver_fired()
    assert sent == [(title, _A)]  # b's fire notification is owed

    assert await service.resolve_alert(alert_id, None) is not None
    await service.deliver_resolutions()
    # a is told it resolved; b waits for its fire notification.
    assert sent == [(title, _A), (f"[RESOLVED] {title}", _A)]
    assert [e.event_type for e in events] == ["alert.fired", "alert.resolved"]

    sent_fire_to_b = _per_recipient(monkeypatch, failing=set())
    await _lapse(db_session, alert_id)
    await service.deliver_pending_announcements()

    # b's fire notification first, then its resolve notification.
    assert sent_fire_to_b == [(title, _B), (f"[RESOLVED] {title}", _B)]
    assert len(events) == 2


@pytest.mark.parametrize("channel", ["email", "in_app"])
async def test_a_dispatch_holds_a_recipient_outside_only(monkeypatch, channel):
    from app.services import notification_helpers as helpers
    from tests.services.test_notification_outcome_integrity import result, service_fixture

    service, db, _retry = service_fixture(monkeypatch)
    service.send.return_value = result()
    if channel == "in_app":
        targets = [str(uuid4()), str(uuid4())]
        config: dict[str, Any] = {channel: {"user_ids": targets}}
    else:
        targets = ["first@example.invalid", "second@example.invalid"]
        config = {channel: {"to": targets}}
    first, second = (helpers.recipient_key(channel, target) for target in targets)
    told: dict[str, str] = {}

    await helpers.dispatch_notifications(
        db, config, "subject", "body", uuid4(), outcomes=told, only={first}
    )

    assert told == {first: "made", second: "held"}
    called = service.create_in_app if channel == "in_app" else service.send
    assert called.await_count == 1


# a resolution that held a recipient for its fire
# notification waited out its own retry delay (up to an hour) after that firing was
# made or given up; near the end of its day it could be given up first, and the
# recipient never told the alert resolved.


async def _held_for_b(db_session, rule, monkeypatch) -> tuple[Any, str, Any]:
    """An alert whose fire notification reached a only, resolved: a is told, b held."""
    sent = _per_recipient(monkeypatch, failing={_B})
    service = AlertRuleService(db_session)
    alert = await service._fire_alert(rule, _subject())
    assert alert is not None
    alert_id, title = alert.id, alert.title
    await service.deliver_fired()
    assert await service.resolve_alert(alert_id, None) is not None
    await service.deliver_resolutions()
    assert sent == [(title, _A), (f"[RESOLVED] {title}", _A)]
    return service, title, alert_id


async def test_a_resolution_held_for_a_firing_is_made_once_that_firing_is(
    db_session, rule, events, monkeypatch
):
    service, title, alert_id = await _held_for_b(db_session, rule, monkeypatch)
    sent = _per_recipient(monkeypatch, failing=set())
    await _lapse(db_session, alert_id, (FIRED_ANNOUNCE_KEY,))  # the firing's only

    await service.deliver_pending_announcements()

    assert sent == [(title, _B), (f"[RESOLVED] {title}", _B)]


async def test_a_resolution_held_for_a_firing_is_made_once_that_firing_is_given_up(
    db_session, rule, events, monkeypatch
):
    from datetime import UTC, datetime, timedelta

    service, title, alert_id = await _held_for_b(db_session, rule, monkeypatch)
    sent = _per_recipient(monkeypatch, failing={_B})
    await db_session.execute(
        update(Alert)
        .where(Alert.id == alert_id)
        .values(fired_at=datetime.now(UTC) - timedelta(hours=25))
    )
    await db_session.commit()

    await service.deliver_pending_announcements()

    # The firing is given up; its resolution no longer waits for it.
    assert sent == [(f"[RESOLVED] {title}", _B)]


async def test_a_notification_count_adds_to_what_the_database_holds(db_session, rule) -> None:
    """two deliveries of one alert each wrote the count
    they had read plus theirs, and one was lost."""
    from app.services.notification import DeliveryResult, DeliveryStatus, NotificationChannel

    service = AlertRuleService(db_session)
    alert = await service._fire_alert(rule, _subject())
    assert alert is not None
    await db_session.commit()
    # Another delivery counted one since this alert was read.
    await db_session.execute(
        update(Alert)
        .where(Alert.id == alert.id)
        .values(notifications_sent=1)
        .execution_options(synchronize_session=False)
    )
    assert alert.notifications_sent in (0, None)

    sent = DeliveryResult(True, NotificationChannel.WEBHOOK, DeliveryStatus.SENT)
    await service._record_notifications(alert, [sent])

    assert alert.notifications_sent == 2


# Celery's soft time limit is an ``Exception``. Handlers
# inside a delivery took it for one failed recipient, a failed count or a failed
# publish, and the delivery went on past the task's time.


@pytest.mark.parametrize("where", ["a send", "an in-app row", "the in-app recipients"])
async def test_a_time_limit_inside_a_dispatch_ends_it(monkeypatch, where):
    from celery.exceptions import SoftTimeLimitExceeded

    from app.services import notification_helpers as helpers
    from tests.services.test_notification_outcome_integrity import service_fixture

    service, db, _retry = service_fixture(monkeypatch)
    service.send.side_effect = SoftTimeLimitExceeded()
    service.create_in_app.side_effect = SoftTimeLimitExceeded()
    config: dict[str, Any]
    if where == "a send":
        config = {"email": {"to": ["first@example.invalid", "second@example.invalid"]}}
    elif where == "an in-app row":
        config = {"in_app": {"user_ids": [str(uuid4()), str(uuid4())]}}
    else:
        config = {"in_app": {}}

        async def _users(*_a: Any) -> list[Any]:
            raise SoftTimeLimitExceeded()

        monkeypatch.setattr(helpers, "_org_user_ids", _users)

    with pytest.raises(SoftTimeLimitExceeded):
        await helpers.dispatch_notifications(db, config, "subject", "body", uuid4())

    # The second recipient was not tried.
    assert service.send.await_count == (1 if where == "a send" else 0)
    assert service.create_in_app.await_count == (1 if where == "an in-app row" else 0)


async def test_a_time_limit_while_counting_ends_the_delivery(db_session, rule, events, monkeypatch):
    from celery.exceptions import SoftTimeLimitExceeded

    _per_recipient(monkeypatch, failing=set())

    async def _count(self, alert, results):
        raise SoftTimeLimitExceeded()

    monkeypatch.setattr(AlertRuleService, "_record_notifications", _count)
    service = AlertRuleService(db_session)
    assert await service._fire_alert(rule, _subject()) is not None

    with pytest.raises(SoftTimeLimitExceeded):
        await service.deliver_fired()


async def test_a_time_limit_in_a_workers_publish_ends_the_task() -> None:
    from celery.exceptions import SoftTimeLimitExceeded

    import app.core.redis_client as rc
    from app.core.events import Event, EventBus

    bus = EventBus()
    assert bus._redis is None  # a worker's bus

    class _SyncRedis:
        def publish(self, channel: str, message: str) -> None:
            raise SoftTimeLimitExceeded()

    original = rc.get_sync_redis
    rc.get_sync_redis = lambda *_a, **_k: _SyncRedis()  # type: ignore[assignment]
    try:
        with pytest.raises(SoftTimeLimitExceeded):
            await bus.publish(Event(event_type="alert.fired", category="alert", payload={}))
    finally:
        rc.get_sync_redis = original  # type: ignore[assignment]


async def test_a_firing_event_that_reached_no_other_process_is_published_again(
    db_session, rule, monkeypatch
):
    """a worker's publish that reached no other process was
    logged and its part marked made; automation in the API never saw the alert fire."""
    from app.core.events import REPUBLISHED_EVENT_TYPES, EventNotDelivered

    _per_recipient(monkeypatch, failing=set())
    published: list[Any] = []
    required: list[bool] = []

    class _Bus:
        async def publish(self, event: Any, *, fanout_required: bool = False) -> None:
            required.append(fanout_required)
            if len(required) == 1:
                raise EventNotDelivered("alert.fired reached no subscriber in another process")
            published.append(event)

    monkeypatch.setattr("app.services.alert_rules.get_event_bus", lambda: _Bus())
    service = AlertRuleService(db_session)
    alert = await service._fire_alert(rule, _subject())
    assert alert is not None
    alert_id = alert.id

    await service.deliver_fired()
    assert published == []
    await _lapse(db_session, alert_id, (FIRED_ANNOUNCE_KEY,))
    await service.deliver_pending_announcements()

    assert [e.event_type for e in published] == ["alert.fired"]
    assert required == [True, True]
    # Each process remembers its id for the whole retry horizon.
    assert "alert.fired" in REPUBLISHED_EVENT_TYPES


async def test_a_rule_renamed_before_its_alert_is_announced_keeps_the_name_it_fired_under(
    db_session, rule, deliveries, events
):
    """the event carried the rule's name at delivery, beside
    the title and message of the firing."""
    from app.models.alert_rules import AlertRule as Rule

    service = AlertRuleService(db_session)
    assert await service._fire_alert(rule, _subject()) is not None
    await db_session.execute(
        update(Rule)
        .where(Rule.id == rule.id)
        .values(name="renamed meanwhile")
        .execution_options(synchronize_session=False)
    )
    await db_session.commit()
    db_session.expire(rule)  # as the sweep's own session reads it: renamed

    await service.deliver_fired()

    assert [e.payload["rule_name"] for e in events] == ["disk full"]


async def test_a_channel_turned_off_after_the_check_committed_is_honoured(
    db_session, rule, deliveries, events
):
    """the pass delivered with the rule it had loaded for
    the check, its channels as they were before an operator turned them off."""
    from app.models.alert_rules import AlertRule as Rule

    service = AlertRuleService(db_session)
    assert await service._fire_alert(rule, _subject()) is not None
    assert rule.notification_channels  # the pass's rule, loaded with its channel on
    await db_session.execute(
        update(Rule)
        .where(Rule.id == rule.id)
        .values(notification_channels={})
        .execution_options(synchronize_session=False)
    )
    await db_session.commit()

    await service.deliver_fired()

    sent, _ = deliveries
    assert sent == []
    assert [e.event_type for e in events] == ["alert.fired"]


@pytest.fixture
def bodies(monkeypatch):
    """What the notifications say; ``fail`` makes the next dispatch raise."""
    said: list[str] = []
    state = {"fail": 0}

    async def _dispatch(*, body: str, **_kw: Any) -> list[Any]:
        if state["fail"]:
            state["fail"] -= 1
            raise RuntimeError("provider down")
        said.append(body)
        return []

    monkeypatch.setattr("app.services.notification_helpers.dispatch_notifications", _dispatch)
    return said, state


async def _open(service: AlertRuleService, rule: Any) -> Any:
    alert = await service._fire_alert(rule, {**_subject(), "message": "a is off"})
    assert alert is not None
    alert_id = alert.id
    await service.deliver_fired()
    return alert_id


async def _joins(service: AlertRuleService, alert_id: Any, *devices: str) -> None:
    alert = await service.get_alert(alert_id, fresh=True)
    assert alert is not None
    await service._owe_joined(alert, list(devices))
    await service.db.commit()


async def _marks(service: AlertRuleService, alert_id: Any) -> list[str]:
    alert = await service.get_alert(alert_id, fresh=True)
    assert alert is not None
    return [key for key in alert.extra_metadata or {} if key.startswith("_joined")]


async def test_devices_that_join_while_one_is_owed_are_told_together(
    db_session, rule, bodies, events
):
    """E1028: one notification names them all, and the alert's event is not sent again."""
    said, state = bodies
    service = AlertRuleService(db_session)
    alert_id = await _open(service, rule)
    state["fail"] = 1
    await _joins(service, alert_id, "b", "c")
    await service.deliver_fired()
    assert said == ["a is off"], "the provider was down"

    await _joins(service, alert_id, "d")
    await service.deliver_fired()
    await service.deliver_pending_announcements()

    assert said == ["a is off", "Now also: b, c, d. The alert was: a is off"]
    assert [event.event_type for event in events] == ["alert.fired"]
    assert await _marks(service, alert_id) == []


async def test_a_failed_one_is_sent_by_the_sweep(db_session, rule, bodies, events):
    said, state = bodies
    service = AlertRuleService(db_session)
    alert_id = await _open(service, rule)
    state["fail"] = 1
    await _joins(service, alert_id, "b")
    await service.deliver_fired()
    alert = await service.get_alert(alert_id, fresh=True)
    lapsed = {**(alert.extra_metadata or {}), JOINED_ANNOUNCE_KEY: 0}
    await db_session.execute(
        update(Alert).where(Alert.id == alert_id).values(extra_metadata=lapsed)
    )
    await db_session.commit()

    assert await service.deliver_pending_announcements() == 1
    assert said[1:] == ["Now also: b. The alert was: a is off"]


@pytest.mark.parametrize("state_of_alert", ["resolved", "suppressed"])
async def test_nobody_hears_of_a_device_of_an_alert_that_is_over_or_silent(
    db_session, rule, bodies, events, state_of_alert: str
):
    said, _ = bodies
    service = AlertRuleService(db_session)
    alert_id = await _open(service, rule)
    await _joins(service, alert_id, "b")
    now = datetime.now(UTC)
    values: dict[str, Any] = {"status": "resolved", "resolved_at": now}
    if state_of_alert == "suppressed":
        values = {"suppressed": True, "suppressed_until": now + timedelta(hours=1)}
    await db_session.execute(update(Alert).where(Alert.id == alert_id).values(**values))
    await db_session.commit()

    await service.deliver_fired()
    await service.deliver_pending_announcements()

    assert not [body for body in said if "Now also" in body]
    # Over: nothing is owed any more. Silent: told once the suppression ends.
    assert bool(await _marks(service, alert_id)) == (state_of_alert == "suppressed")


@pytest.mark.parametrize("lifted", [False, True], ids=["before-the-pass", "after-the-pass"])
async def test_a_long_suppression_does_not_use_up_the_time_to_tell_of_a_device(
    db_session, rule, bodies, events, lifted: bool
):
    """It joined three days ago. The pass that lifts expired suppressions left no trace of
    when this one ended, so the day to tell of the device had long run out."""
    said, _ = bodies
    service = AlertRuleService(db_session)
    alert_id = await _open(service, rule)
    await _joins(service, alert_id, "b")
    alert = await service.get_alert(alert_id, fresh=True)
    now = datetime.now(UTC)
    values: dict[str, Any] = {
        "extra_metadata": {
            **(alert.extra_metadata or {}),
            JOINED_AT_KEY: (now - timedelta(days=3)).timestamp(),
        },
        "suppressed": True,
        "suppressed_until": now - timedelta(minutes=1),
    }
    await db_session.execute(update(Alert).where(Alert.id == alert_id).values(**values))
    await db_session.commit()
    if lifted:
        assert await service.unsuppress_expired() >= 1
        await db_session.commit()

    await service.deliver_pending_announcements()

    assert said[1:] == ["Now also: b. The alert was: a is off"]
    assert await _marks(service, alert_id) == []


@pytest.fixture
def two_people(monkeypatch):
    """Two recipients, as the dispatcher treats ``skip``, ``only`` and ``outcomes``; those
    in ``down`` cannot be reached."""
    said: list[tuple[str, str]] = []
    down: set[str] = set()

    async def _dispatch(*, body: str, skip: Any, outcomes: dict, only: Any = None, **_: Any):
        for person in ("ann", "bob"):
            if person in skip:
                continue
            if only is not None and person not in only:
                outcomes[person] = "held"
            elif person in down:
                outcomes[person] = "failed"
            else:
                outcomes[person] = "made"
                said.append((person, body))
        return []

    monkeypatch.setattr("app.services.notification_helpers.dispatch_notifications", _dispatch)
    return said, down


async def _due_now(db_session, alert_id: Any) -> None:
    """The retry delays of what is still owed are over."""
    alert = await AlertRuleService(db_session).get_alert(alert_id, fresh=True)
    meta = dict(alert.extra_metadata or {})
    meta.update({k: 0 for k in (FIRED_ANNOUNCE_KEY, JOINED_ANNOUNCE_KEY) if k in meta})
    await db_session.execute(update(Alert).where(Alert.id == alert_id).values(extra_metadata=meta))
    await db_session.commit()


async def test_who_was_told_of_a_device_hears_only_of_the_next(
    db_session, rule, two_people, events
):
    """E1306: Bob could not be reached when b and c joined; Ann got both names again with d."""
    said, down = two_people
    service = AlertRuleService(db_session)
    alert_id = await _open(service, rule)
    said.clear()
    down.add("bob")
    await _joins(service, alert_id, "b", "c")
    await service.deliver_fired()
    assert said == [("ann", "Now also: b, c. The alert was: a is off")]

    await _joins(service, alert_id, "d")
    await service.deliver_fired()
    assert said[1:] == [("ann", "Now also: d. The alert was: a is off")]
    await _joins(service, alert_id, "e")
    down.clear()
    await service.deliver_fired()

    assert sorted(said[2:]) == [
        ("ann", "Now also: e. The alert was: a is off"),
        ("bob", "Now also: b, c, d, e. The alert was: a is off"),
    ]
    assert await _marks(service, alert_id) == []


async def test_nobody_hears_now_also_before_the_alert_itself(db_session, rule, two_people, events):
    """E1307: the alert's own notification still waits for Bob."""
    said, down = two_people
    down.add("bob")
    service = AlertRuleService(db_session)
    alert_id = await _open(service, rule)
    await _joins(service, alert_id, "b")
    down.clear()
    await service.deliver_fired()
    assert said == [("ann", "a is off"), ("ann", "Now also: b. The alert was: a is off")]

    for _ in range(2):
        await _due_now(db_session, alert_id)
        await service.deliver_pending_announcements()

    assert said[2:] == [("bob", "a is off"), ("bob", "Now also: b. The alert was: a is off")]
    assert await _marks(service, alert_id) == []
