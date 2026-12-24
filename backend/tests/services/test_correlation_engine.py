# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The correlation engine against stored events (E129 to E135, E140).

Events in the LogDB, rules and incidents in the main database, both real, each pass in a
session of its own as the scheduled task has it. The bus and the notifications are
recorders.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio
from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import delete, event, select, text, update

from app.core.events import EventNotDelivered
from app.db.base import LogBase
from app.db.session import CelerySessionLocal, get_logdb_celery_factory
from app.models.core import Organization, Site
from app.models.correlation import CorrelationRule, Incident, IncidentEvent, IncidentStatus
from app.models.devices import Device, DeviceStatus
from app.models.enterprise import DeviceGroup, DeviceGroupMembership
from app.models.events import EventRecord
from app.models.notification import NotificationDelivery, NotificationProviderRecord
from app.services import correlation
from app.services import notification as nt
from app.services.correlation import EventCorrelationService
from app.tasks import correlation as correlation_tasks


async def _create_lab() -> dict[str, UUID]:
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(text("CREATE SCHEMA IF NOT EXISTS events"))
        await logdb.commit()
        conn = await logdb.connection()
        await conn.run_sync(
            lambda sync: LogBase.metadata.create_all(sync, tables=[EventRecord.__table__])
        )
        await logdb.commit()
    lab = {key: uuid4() for key in ("org", "site", "core", "edge")}
    async with CelerySessionLocal() as db:
        db.add(Organization(id=lab["org"], name="Correlation", slug="cor-" + lab["org"].hex))
        await db.flush()
        db.add(
            Site(
                id=lab["site"],
                name="Correlation site",
                slug="cor-" + lab["site"].hex,
                organization_id=lab["org"],
            )
        )
        await db.flush()
        for key in ("core", "edge"):
            db.add(
                Device(
                    id=lab[key],
                    site_id=lab["site"],
                    name=key,
                    device_type="switch",
                    status=DeviceStatus.ONLINE,
                )
            )
        await db.commit()
    return lab


async def _drop_lab(lab: dict[str, UUID]) -> None:
    async with get_logdb_celery_factory()() as logdb:
        await logdb.execute(delete(EventRecord).where(EventRecord.organization_id == lab["org"]))
        await logdb.commit()
    async with CelerySessionLocal() as db:
        await db.execute(delete(Incident).where(Incident.organization_id == lab["org"]))
        await db.execute(
            delete(CorrelationRule).where(CorrelationRule.organization_id == lab["org"])
        )
        await db.execute(delete(Device).where(Device.site_id == lab["site"]))
        await db.execute(delete(Site).where(Site.id == lab["site"]))
        await db.execute(delete(Organization).where(Organization.id == lab["org"]))
        await db.commit()


@pytest_asyncio.fixture
async def lab(monkeypatch):
    made = await _create_lab()
    # Whatever factory the engine asks for, these tests have one event loop each.
    monkeypatch.setattr("app.db.session.get_logdb_factory", get_logdb_celery_factory)
    try:
        yield made
    finally:
        await _drop_lab(made)


@pytest.fixture(autouse=True)
def published(monkeypatch) -> list[Any]:
    """The events the engine published."""
    events: list[Any] = []

    class _Bus:
        async def publish(self, event: Any, **_kw: Any) -> None:
            events.append(event)

    monkeypatch.setattr("app.core.events.get_event_bus", lambda: _Bus())
    return events


async def _events(lab: dict[str, UUID], kind: str, *seconds_ago: float, **payload: Any) -> None:
    now = datetime.now(UTC)
    async with get_logdb_celery_factory()() as logdb:
        for ago in seconds_ago:
            logdb.add(
                EventRecord(
                    event_type=kind,
                    organization_id=lab["org"],
                    site_id=lab["site"],
                    timestamp=now - timedelta(seconds=ago),
                    correlation_id=uuid4(),  # as the bus gives every event
                    payload={"message": "lab", **payload},
                )
            )
        await logdb.commit()


async def _rule(lab: dict[str, UUID], *patterns: dict[str, Any], **values: Any) -> UUID:
    async with CelerySessionLocal() as db:
        rule = CorrelationRule(
            organization_id=lab["org"],
            name=values.pop("name", "burst"),
            event_patterns=list(patterns),
            time_window_seconds=values.pop("time_window_seconds", 300),
            **values,
        )
        db.add(rule)
        await db.commit()
        return rule.id


async def _pass(lab: dict[str, UUID], **kwargs: Any) -> dict[str, Any]:
    async with CelerySessionLocal() as db:
        done = await EventCorrelationService(db).correlate(lab["org"], **kwargs)
        await db.commit()
        return done


async def _incidents(lab: dict[str, UUID]) -> list[Incident]:
    async with CelerySessionLocal() as db:
        rows = await db.scalars(
            select(Incident)
            .where(Incident.organization_id == lab["org"])
            .order_by(Incident.opened_at, Incident.id)
        )
        return list(rows)


async def _set_status(incident: Incident, status: IncidentStatus) -> None:
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Incident).where(Incident.id == incident.id).values(status=status.value)
        )
        await db.commit()


def _kind() -> str:
    return f"lab.{uuid4().hex[:8]}"


# ── the windows (E129) ──────────────────────────────────────────────────────


async def test_a_burst_that_ended_before_the_pass_opens_an_incident(lab):
    """E129: a one-minute window, three events around three minutes ago, one pass now.
    The pass looked only at the minute ending with it, so the burst was never seen."""
    kind = _kind()
    await _events(lab, kind, 200, 190, 180)
    await _rule(lab, {"event_type": kind, "min_count": 3}, time_window_seconds=60)

    done = await _pass(lab)

    assert done["incidents_created"] == 1
    (incident,) = await _incidents(lab)
    assert incident.event_count == 3


async def test_a_window_longer_than_the_look_back_is_read_whole(lab):
    """E129: a rule over an hour was given the events of the last fifteen minutes."""
    kind = _kind()
    await _events(lab, kind, 3000, 2000, 10)
    await _rule(lab, {"event_type": kind, "min_count": 3}, time_window_seconds=3600)

    assert (await _pass(lab))["incidents_created"] == 1
    assert (await _incidents(lab))[0].event_count == 3


async def test_events_too_far_apart_open_nothing(lab):
    kind = _kind()
    await _events(lab, kind, 300, 200, 100)
    await _rule(lab, {"event_type": kind, "min_count": 3}, time_window_seconds=60)

    assert (await _pass(lab))["incidents_created"] == 0


# ── once for each event (E132, E140) ────────────────────────────────────────


@pytest.mark.parametrize("ended", [IncidentStatus.RESOLVED, IncidentStatus.CLOSED])
async def test_a_resolved_incident_is_not_opened_again_from_its_own_events(lab, ended):
    """E132: the pass after an operator resolved an incident opened it again from the
    events it already held, for as long as they were in the window."""
    kind = _kind()
    await _events(lab, kind, 30, 20)
    await _rule(lab, {"event_type": kind, "min_count": 2})
    await _pass(lab)
    (first,) = await _incidents(lab)
    await _set_status(first, ended)

    assert (await _pass(lab))["incidents_created"] == 0
    assert len(await _incidents(lab)) == 1

    # What happens afterwards is a new incident, made of new events alone.
    await _events(lab, kind, 2, 1)
    await _pass(lab)
    old, new = await _incidents(lab)
    assert (old.id, old.event_count) == (first.id, 2)
    assert (new.status, new.event_count) == ("open", 2)


async def test_an_incident_being_mitigated_takes_the_next_events(lab):
    """E132: "mitigating" was not counted as open, and a second incident was opened
    beside the one an operator was working on."""
    kind = _kind()
    await _events(lab, kind, 30, 20)
    await _rule(lab, {"event_type": kind, "min_count": 2})
    await _pass(lab)
    (first,) = await _incidents(lab)
    await _set_status(first, IncidentStatus.MITIGATING)

    await _events(lab, kind, 5)
    done = await _pass(lab)

    assert (done["incidents_created"], done["incidents_updated"]) == (0, 1)
    (same,) = await _incidents(lab)
    assert (same.id, same.event_count, same.status) == (first.id, 3, "mitigating")


async def test_a_repeated_pass_changes_nothing(lab, published):
    """E140: each pass over the same events raised the rule's fire count by one."""
    kind = _kind()
    await _events(lab, kind, 30, 20)
    rule_id = await _rule(lab, {"event_type": kind, "min_count": 2})

    for _ in range(3):
        await _pass(lab)

    assert len(await _incidents(lab)) == 1
    async with CelerySessionLocal() as db:
        rule = await db.get(CorrelationRule, rule_id)
        links = list(
            await db.scalars(
                select(IncidentEvent.event_id)
                .join(Incident)
                .where(Incident.organization_id == lab["org"])
            )
        )
    assert rule.fire_count == 1
    assert len(links) == len(set(links)) == 2
    assert [e.event_type for e in published] == ["incident.created"]


async def test_a_rule_another_pass_holds_is_left_to_it(lab):
    """Two passes at once (the schedule and "Run now") each found no incident and both
    opened one."""
    kind = _kind()
    await _events(lab, kind, 30, 20)
    rule_id = await _rule(lab, {"event_type": kind, "min_count": 2})
    async with CelerySessionLocal() as other:
        await other.execute(
            select(CorrelationRule.id).where(CorrelationRule.id == rule_id).with_for_update()
        )
        done = await asyncio.wait_for(_pass(lab), 20)
        await other.rollback()

    assert (done["rules_evaluated"], done["incidents_created"]) == (0, 0)
    assert (await _pass(lab))["incidents_created"] == 1


async def test_a_dry_run_counts_and_stores_nothing(lab, published):
    kind = _kind()
    await _events(lab, kind, 30, 20)
    rule_id = await _rule(lab, {"event_type": kind, "min_count": 2})

    done = await _pass(lab, dry_run=True)

    assert (done["incidents_created"], done["events_correlated"]) == (1, 2)
    assert await _incidents(lab) == [] and published == []
    async with CelerySessionLocal() as db:
        assert (await db.get(CorrelationRule, rule_id)).fire_count == 0


# ── the patterns (E133, E140) ───────────────────────────────────────────────


async def test_an_event_that_matches_two_patterns_is_linked_once(lab):
    """E133: it was linked twice, the second link broke the unique key, and the whole
    organization's pass was rolled back, the other rules' incidents with it."""
    kind = _kind()
    await _events(lab, kind, 30)
    await _rule(lab, {"event_type": "lab.*"}, {"event_type": kind}, name="overlap")
    await _rule(lab, {"event_type": kind}, name="plain")

    assert (await _pass(lab))["incidents_created"] == 2
    assert [i.event_count for i in await _incidents(lab)] == [1, 1]


async def test_a_rule_that_cannot_be_evaluated_leaves_the_others(lab):
    """E133: one rule's failure undid every rule's work of the organization."""
    kind = _kind()
    await _events(lab, kind, 30)
    await _rule(lab, {"event_type": kind, "min_count": "many"}, name="broken")
    await _rule(lab, {"event_type": kind}, name="sound")

    done = await _pass(lab)

    assert (done["rules_evaluated"], done["incidents_created"]) == (1, 1)
    assert (await _incidents(lab))[0].title.startswith("[sound]")


async def test_the_rules_conditions_choose_the_events_that_count(lab):
    """E140: the conditions were applied after the counting, so a rule that asks for two
    critical events opened an incident for one."""
    kind = _kind()
    await _events(lab, kind, 40, severity="critical")
    await _events(lab, kind, 30, 20, severity="info")
    await _rule(lab, {"event_type": kind, "min_count": 2}, conditions={"severity": "critical"})
    assert (await _pass(lab))["incidents_created"] == 0

    await _events(lab, kind, 10, severity="critical")
    assert (await _pass(lab))["incidents_created"] == 1
    assert (await _incidents(lab))[0].event_count == 2


@pytest.mark.parametrize("on_the_rule", [True, False], ids=["rule", "pattern"])
async def test_an_event_without_a_payload_meets_no_condition(lab, on_the_rule):
    """E140: it met every condition, so a rule for critical events counted events that
    say nothing about their severity."""
    kind = _kind()
    async with get_logdb_celery_factory()() as logdb:
        logdb.add(
            EventRecord(
                event_type=kind,
                organization_id=lab["org"],
                site_id=lab["site"],
                timestamp=datetime.now(UTC) - timedelta(seconds=30),
                payload={},
            )
        )
        await logdb.commit()
    asked = {"conditions": {"severity": "critical"}}
    pattern = {"event_type": kind}
    if on_the_rule:
        await _rule(lab, pattern, **asked)
    else:
        await _rule(lab, {**pattern, **asked})

    assert (await _pass(lab))["incidents_created"] == 0


# ── the scope (E134) ────────────────────────────────────────────────────────


async def _group(lab: dict[str, UUID], name: str, *members: str) -> None:
    async with CelerySessionLocal() as db:
        group = DeviceGroup(id=uuid4(), organization_id=lab["org"], site_id=lab["site"], name=name)
        db.add(group)
        await db.flush()
        for key in members:
            db.add(DeviceGroupMembership(device_id=lab[key], group_id=group.id))
        await db.commit()


async def test_an_event_counts_in_each_group_of_its_device(lab):
    """E134: linked to the first group's incident, an event was not counted for the
    second, whose own burst was never reported."""
    kind = _kind()
    await _group(lab, "access switches", "core", "edge")
    await _group(lab, "building A", "core", "edge")
    await _events(lab, kind, 30, device_id=str(lab["core"]))
    await _events(lab, kind, 20, device_id=str(lab["edge"]))
    await _rule(lab, {"event_type": kind, "min_count": 2}, scope="device_group")

    assert (await _pass(lab))["incidents_created"] == 2
    assert [i.event_count for i in await _incidents(lab)] == [2, 2]

    # Once in each, ever.
    done = await _pass(lab)
    assert (done["incidents_created"], done["incidents_updated"]) == (0, 0)
    assert [i.event_count for i in await _incidents(lab)] == [2, 2]


async def test_a_pass_over_many_sites_asks_for_their_incidents_once(lab):
    """E129: a rule asked for the open incident of each site on its own, 300 queries for
    300 sites, and an organization's rules outlasted the pass's time limit."""
    kind = _kind()
    async with get_logdb_celery_factory()() as logdb:
        for _ in range(12):
            logdb.add(
                EventRecord(
                    event_type=kind,
                    organization_id=lab["org"],
                    site_id=uuid4(),
                    timestamp=datetime.now(UTC) - timedelta(seconds=30),
                    payload={"message": "lab"},
                )
            )
        await logdb.commit()
    await _rule(lab, {"event_type": kind, "min_count": 5})
    asked: list[str] = []

    def _record(_conn: Any, _cursor: Any, statement: str, *_rest: Any) -> None:
        if "events.incidents" in statement:
            asked.append(statement)

    engine = CelerySessionLocal.kw["bind"].sync_engine
    event.listen(engine, "before_cursor_execute", _record)
    try:
        done = await _pass(lab)
    finally:
        event.remove(engine, "before_cursor_execute", _record)

    assert (done["rules_evaluated"], done["incidents_created"]) == (1, 0)
    # The events held already, the open incidents, those to give up and those left to
    # announce.
    assert len(asked) <= 4


async def test_the_device_group_scope_groups_by_the_devices_groups(lab):
    """E134: events were grouped by their correlation id, a new one for every event, so
    a rule over a device group never saw two events together."""
    kind = _kind()
    await _group(lab, "access switches", "core", "edge")
    await _events(lab, kind, 30, device_id=str(lab["core"]))
    await _events(lab, kind, 20, device_id=str(lab["edge"]))
    await _rule(lab, {"event_type": kind, "min_count": 2}, scope="device_group")

    assert (await _pass(lab))["incidents_created"] == 1
    (incident,) = await _incidents(lab)
    assert incident.event_count == 2
    assert incident.site_id == lab["site"]
    assert incident.affected_devices == sorted([str(lab["core"]), str(lab["edge"])])


# ── the announcement (E135) ─────────────────────────────────────────────────


@pytest_asyncio.fixture
async def mail(lab, monkeypatch):
    """The organization's mail service. ``to``: whom a message was handed over for;
    ``answers``: what the service answers for one instead of 200 (a status, or an
    exception); ``before``: called with each address first."""
    case = SimpleNamespace(to=[], answers={}, before=None)

    async def _request(_method: str, url: str, **kwargs: Any) -> httpx.Response:
        to = kwargs["json"]["To"]
        if case.before is not None:
            await case.before(to)
        case.to.append(to)
        answer = case.answers.get(to, 200)
        if isinstance(answer, BaseException):
            raise answer
        return httpx.Response(answer, json={}, request=httpx.Request("POST", url))

    monkeypatch.setattr(nt, "safe_http_request", _request)
    async with CelerySessionLocal() as db:
        db.add(
            NotificationProviderRecord(
                organization_id=lab["org"],
                name="mail",
                channel="email",
                provider_type="postmark",
                config={"server_token": "t", "from_email": "noc@example.com"},
                is_default=True,
            )
        )
        await db.commit()
    yield case
    async with CelerySessionLocal() as db:
        for model in (NotificationDelivery, NotificationProviderRecord):
            await db.execute(delete(model).where(model.organization_id == lab["org"]))
        await db.commit()


ADA, BEN, CY = (f"{who}@example.com" for who in ("ada", "ben", "cy"))


async def _burst(lab: dict[str, UUID], **values: Any) -> None:
    """A rule that mails Ada, Ben and Cy, and the events that open its incident."""
    kind = _kind()
    await _events(lab, kind, 30, 20)
    channels = {"email": {"to": [ADA, BEN, CY]}}
    await _rule(lab, {"event_type": kind, "min_count": 2}, notification_channels=channels, **values)


@pytest.fixture
def at_once(monkeypatch) -> None:
    """The next pass may go on with what one left, without waiting for its hold to end."""
    monkeypatch.setattr(correlation, "ANNOUNCE_HOLD_SECONDS", -1)


async def test_an_opened_incident_is_announced_once(lab, published, mail):
    """E135: the notification channels of a rule were stored and never used, and nothing
    was published, so no webhook or automation heard of an incident."""
    kind = _kind()
    await _events(lab, kind, 30, 20)
    await _rule(
        lab,
        {"event_type": kind, "min_count": 2},
        severity="high",
        notification_channels={"email": {"to": [ADA]}},
    )

    await _pass(lab)
    await _events(lab, kind, 5)
    await _pass(lab)  # adds to it: not a new incident

    (incident,) = await _incidents(lab)
    assert incident.event_count == 3
    (event,) = published
    assert event.event_type == "incident.created"
    assert event.organization_id == str(lab["org"])
    assert event.payload["incident_id"] == str(incident.id)
    assert mail.to == [ADA]
    async with CelerySessionLocal() as db:
        (row,) = await db.scalars(
            select(NotificationDelivery).where(NotificationDelivery.organization_id == lab["org"])
        )
    assert row.subject.startswith("[HIGH] [burst]") and row.severity == "high"


async def test_an_incident_its_pass_did_not_announce_is_announced_by_a_later_one(
    lab, published, monkeypatch
):
    """E135: announced after the commit with nothing left to say so, the incidents of a
    pass whose worker stopped in between were never announced."""
    kind = _kind()
    await _events(lab, kind, 30, 20)
    await _rule(lab, {"event_type": kind, "min_count": 2})
    announce = correlation.publish_incident_event

    async def _stopped(*_args: Any, **_kwargs: Any) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(correlation, "publish_incident_event", _stopped)
    with pytest.raises(asyncio.CancelledError):
        await _pass(lab)
    monkeypatch.setattr(correlation, "publish_incident_event", announce)
    (incident,) = await _incidents(lab)

    await _pass(lab)
    assert published == []  # its own pass may still be at it

    async with CelerySessionLocal() as db:
        state = {**incident.context["announce"], "after": 0}
        await db.execute(
            update(Incident)
            .where(Incident.id == incident.id)
            .values(context={**incident.context, "announce": state})
        )
        await db.commit()
    await _pass(lab)
    await _pass(lab)

    (told,) = published
    assert told.event_type == "incident.created"
    assert told.payload["incident_id"] == str(incident.id)
    (stored,) = await _incidents(lab)
    assert "announce" not in stored.context
    assert stored.context["scope_key"] == str(lab["site"])


async def test_a_pass_cut_off_while_it_mails_leaves_only_the_rest(lab, published, mail, at_once):
    """E135: what was made was recorded once all of it was. With slow mail servers the
    pass ran out of time, and every ten minutes the event was published again under a new
    id and those already reached got another mail, without an end."""
    await _burst(lab)
    mail.answers[BEN] = SoftTimeLimitExceeded()
    with pytest.raises(SoftTimeLimitExceeded):
        await _pass(lab)
    assert mail.to == [ADA, BEN]
    mail.answers.clear()

    await _pass(lab)
    await _pass(lab)

    assert mail.to == [ADA, BEN, BEN, CY]
    assert len(published) == 1
    assert "announce" not in (await _incidents(lab))[0].context


async def test_messages_that_do_not_fit_in_a_pass_go_out_with_the_next(
    lab, published, mail, monkeypatch
):
    """E135: the time a pass gives to messages is over: nothing is cut off, and the next
    pass goes on at once."""
    await _burst(lab)
    monkeypatch.setattr(correlation, "ANNOUNCE_SECONDS", 0, raising=False)
    await _pass(lab)
    assert mail.to == [] and len(published) == 1

    monkeypatch.setattr(correlation, "ANNOUNCE_SECONDS", 30, raising=False)
    await _pass(lab)

    assert mail.to == [ADA, BEN, CY] and len(published) == 1


async def test_the_rules_are_checked_before_what_was_left_is_announced(lab, mail, at_once):
    """E135: announced first, the backlog could use up the pass and no rule was checked."""
    await _burst(lab)
    mail.answers[ADA] = SoftTimeLimitExceeded()
    with pytest.raises(SoftTimeLimitExceeded):
        await _pass(lab)
    mail.answers.clear()
    kind = _kind()
    await _events(lab, kind, 30, 20)
    await _rule(lab, {"event_type": kind, "min_count": 2}, name="second")
    open_when_mailed: list[int] = []

    async def _count(_to: str) -> None:
        open_when_mailed.append(len(await _incidents(lab)))

    mail.before = _count
    await _pass(lab)

    assert open_when_mailed == [2, 2, 2]


async def test_an_announcement_is_given_up_after_a_day(lab, published, mail, at_once):
    """E135: it was tried for as long as the incident was open."""
    await _burst(lab)
    mail.answers[ADA] = SoftTimeLimitExceeded()
    with pytest.raises(SoftTimeLimitExceeded):
        await _pass(lab)
    mail.answers.clear()
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Incident)
            .where(Incident.organization_id == lab["org"])
            .values(opened_at=datetime.now(UTC) - timedelta(hours=25))
        )
        await db.commit()

    await _pass(lab)

    assert mail.to == [ADA] and len(published) == 1
    assert "announce" not in (await _incidents(lab))[0].context


async def test_an_event_nobody_got_is_published_again_and_nobody_is_mailed_twice(
    lab, mail, at_once, monkeypatch
):
    """E135: with Valkey down the event was lost. It goes out later under the same id, by
    which one who got it all the same knows it."""
    tried: list[str] = []

    class _Bus:
        async def publish(self, event: Any, **_kw: Any) -> None:
            tried.append(event.id)
            if len(tried) == 1:
                raise EventNotDelivered("nobody")

    monkeypatch.setattr("app.core.events.get_event_bus", lambda: _Bus())
    await _burst(lab)

    await _pass(lab)
    await _pass(lab)
    await _pass(lab)

    assert len(tried) == 2 and len(set(tried)) == 1
    assert mail.to == [ADA, BEN, CY]


async def test_a_message_that_is_refused_is_tried_less_and_less_often(lab, mail):
    """E135: each pass that takes an announcement over holds it twice as long."""
    await _burst(lab)
    mail.answers[BEN] = 401
    held: list[float] = []
    for _ in range(4):
        await _pass(lab)
        (incident,) = await _incidents(lab)
        state = incident.context["announce"]
        held.append(round((state["after"] - datetime.now(UTC).timestamp()) / 60))
        async with CelerySessionLocal() as db:
            await db.execute(
                update(Incident)
                .where(Incident.id == incident.id)
                .values(context={**incident.context, "announce": {**state, "after": 0}})
            )
            await db.commit()

    assert held == [10, 20, 40, 60]
    assert mail.to == [ADA, BEN, CY, BEN, BEN, BEN]


# ── quiet incidents (E131) ──────────────────────────────────────────────────


async def _linked_ago(incident: Incident, seconds: float) -> None:
    """The incident's events were linked ``seconds`` ago."""
    async with CelerySessionLocal() as db:
        await db.execute(
            update(IncidentEvent)
            .where(IncidentEvent.incident_id == incident.id)
            .values(added_at=datetime.now(UTC) - timedelta(seconds=seconds))
        )
        await db.commit()


async def _resolve(lab: dict[str, UUID]) -> int:
    async with CelerySessionLocal() as db:
        return await EventCorrelationService(db).auto_resolve_incidents(lab["org"])


async def test_an_incident_is_not_resolved_between_two_scans(lab):
    """E131: events are linked every five minutes. A rule that resolves after one ended
    its incident in the middle of the burst, and the next scan announced another."""
    kind = _kind()
    await _events(lab, kind, 30, 20)
    await _rule(lab, {"event_type": kind, "min_count": 2}, auto_resolve_seconds=60)
    await _pass(lab)
    (incident,) = await _incidents(lab)

    await _linked_ago(incident, 400)
    assert await _resolve(lab) == 0

    await _linked_ago(incident, correlation.AUTO_RESOLVE_MIN_SECONDS + 10)
    assert await _resolve(lab) == 1


async def test_a_quiet_incident_is_resolved(lab, published):
    """E131: the query joined the LogDB's event table on the main database, failed
    there, and no incident was ever resolved by its rule."""
    kind = _kind()
    await _events(lab, kind, 30, 20)
    await _rule(lab, {"event_type": kind, "min_count": 2}, auto_resolve_seconds=1200)
    await _pass(lab)
    (incident,) = await _incidents(lab)

    assert await _resolve(lab) == 0  # its events were linked just now
    await _linked_ago(incident, 1100)
    assert await _resolve(lab) == 0
    await _linked_ago(incident, 1300)

    assert await _resolve(lab) == 1
    (stored,) = await _incidents(lab)
    assert stored.status == "resolved" and stored.resolved_at is not None
    assert [e.event_type for e in published] == ["incident.created", "incident.resolved"]
    assert await _resolve(lab) == 0


# ── the worker (E130) ───────────────────────────────────────────────────────


def test_a_second_task_of_the_same_worker_reads_the_events_too():
    """E130: each task runs on an event loop of its own, and the pooled connection the
    first one left behind belongs to a loop that is closed."""
    lab = asyncio.run(_create_lab())
    kind = _kind()
    try:
        asyncio.run(_rule(lab, {"event_type": kind}))
        for expected in (1, 2):
            asyncio.run(_events(lab, kind, 1))
            done = asyncio.run(correlation_tasks._correlate_events_for_org(str(lab["org"])))
            assert done.get("success") is not False, done
            (incident,) = asyncio.run(_incidents(lab))
            assert incident.event_count == expected
    finally:
        asyncio.run(_drop_lab(lab))


# ── what a condition reads (E966) ───────────────────────────────────────────


async def test_a_condition_reads_into_the_payload(lab):
    """E966: a condition on "changes.status" was looked up as one key of that name, which
    no event has, and the rule never fired. The same path works in an automation."""
    kind = _kind()
    await _events(lab, kind, 30, changes={"status": "offline"})
    await _events(lab, kind, 20, changes={"status": "online"})
    await _rule(lab, {"event_type": kind, "conditions": {"changes.status": "offline"}})

    assert (await _pass(lab))["incidents_created"] == 1
    (incident,) = await _incidents(lab)
    assert incident.event_count == 1


async def test_a_key_with_a_dot_in_its_name_is_read_first(lab):
    """E966: a payload key that has the name of the condition whole is the one meant."""
    kind = _kind()
    await _events(lab, kind, 30, **{"a.b": 1, "a": {"b": 2}})
    await _rule(lab, {"event_type": kind, "conditions": {"a.b": 1}}, name="whole")
    await _rule(lab, {"event_type": kind, "conditions": {"a.b": 2}}, name="path")

    assert (await _pass(lab))["incidents_created"] == 1


# ── opened again (E972) ─────────────────────────────────────────────────────


async def test_an_incident_opened_again_is_not_resolved_at_once(lab):
    """E972: an operator opened a resolved incident again, and the next pass resolved it
    from its old events and wrote over the notes."""
    kind = _kind()
    await _events(lab, kind, 30, 20)
    await _rule(lab, {"event_type": kind, "min_count": 2}, auto_resolve_seconds=1200)
    await _pass(lab)
    (incident,) = await _incidents(lab)
    await _linked_ago(incident, 1300)
    assert await _resolve(lab) == 1

    async with CelerySessionLocal() as db:
        await EventCorrelationService(db).update_incident(
            incident.id, {"status": "investigating", "resolution_notes": "Looking at the uplink"}
        )
        await db.commit()
    assert await _resolve(lab) == 0
    (stored,) = await _incidents(lab)
    assert (stored.status, stored.resolution_notes) == ("investigating", "Looking at the uplink")

    # Quiet for as long as the rule says since then: resolved, the notes kept.
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Incident)
            .where(Incident.id == incident.id)
            .values(updated_at=datetime.now(UTC) - timedelta(seconds=1300))
        )
        await db.commit()
    assert await _resolve(lab) == 1
    (stored,) = await _incidents(lab)
    assert (stored.status, stored.resolution_notes) == ("resolved", "Looking at the uplink")
