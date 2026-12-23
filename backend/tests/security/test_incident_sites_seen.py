# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a user limited to some sites sees of an incident over several (E602, E597).

A rule over an organization or a device group joins events of several sites, and its
incident has no site. That passed for "not limited to a site": the events of every site
were handed to a user with a grant for one of them, with their devices and their number.

The engine makes the incidents here, from events in the LogDB, and the real endpoints
answer; the request's user is set as the auth dependency sets it.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import delete, select, update

from app.api.v1.endpoints import correlation as endpoint
from app.core.dependencies import CurrentUser
from app.core.site_access import current_user_var, request_need_var
from app.db.session import CelerySessionLocal, get_logdb_celery_factory
from app.models.core import Site, User, UserSiteAccess
from app.models.correlation import Incident, IncidentStatus
from app.models.devices import Device, DeviceStatus
from app.models.events import EventRecord
from app.models.notification import InAppNotification
from app.schemas.correlation import IncidentCreate, IncidentResponse, IncidentUpdate
from app.services import correlation
from app.services.correlation import EventCorrelationService
from tests.services.test_correlation_engine import (
    _create_lab,
    _drop_lab,
    _group,
    _incidents,
    _pass,
    _rule,
    _set_status,
)


@pytest_asyncio.fixture
async def lab(monkeypatch):
    """Two sites, a switch at each, and an organization's rule for two offline events."""
    made: dict[str, Any] = await _create_lab()
    made["other"], made["far"] = uuid4(), uuid4()
    monkeypatch.setattr("app.db.session.get_logdb_factory", get_logdb_celery_factory)
    async with CelerySessionLocal() as db:
        db.add(
            Site(
                id=made["other"],
                name="Other site",
                slug="oth-" + made["other"].hex,
                organization_id=made["org"],
            )
        )
        await db.flush()
        db.add(
            Device(
                id=made["far"],
                site_id=made["other"],
                name="far",
                device_type="switch",
                status=DeviceStatus.ONLINE,
            )
        )
        await db.commit()
    made["kind"] = f"lab.{uuid4().hex}"
    try:
        yield made
    finally:
        async with CelerySessionLocal() as db:
            await db.execute(delete(Incident).where(Incident.organization_id == made["org"]))
            await db.execute(delete(Device).where(Device.site_id == made["other"]))
            await db.execute(delete(Site).where(Site.id == made["other"]))
            await db.commit()
        await _drop_lab(made)


async def _happened(lab: dict[str, Any], site: UUID | None, device: str, count: int = 1) -> None:
    async with get_logdb_celery_factory()() as logdb:
        for ago in range(count):
            logdb.add(
                EventRecord(
                    event_type=lab["kind"],
                    organization_id=lab["org"],
                    site_id=site,
                    timestamp=datetime.now(UTC) - timedelta(seconds=5 + ago),
                    payload={"message": "offline", "device_id": str(lab[device])},
                )
            )
        await logdb.commit()


async def _org_rule(lab: dict[str, Any], **values: Any) -> UUID:
    return await _rule(
        lab, {"event_type": lab["kind"], "min_count": 2}, scope="organization", **values
    )


def _user(lab: dict[str, Any], *sites: UUID, level: str = "write") -> CurrentUser:
    """One limited to ``sites``; none: the organization's administrator."""
    return CurrentUser(
        user=User(
            id=uuid4(),
            email="u@example.com",
            organization_id=lab["org"],
            role="site_admin" if sites else "org_admin",
            hashed_password="x",
            is_active=True,
        ),
        permissions=["event:read", "event:write"],
        accessible_site_ids=set(sites),
        site_access_levels=dict.fromkeys(sites, level),
    )


@contextmanager
def _request(user: CurrentUser, need: str = "read") -> Iterator[None]:
    who, what = current_user_var.set(user), request_need_var.set(need)
    try:
        yield
    finally:
        current_user_var.reset(who)
        request_need_var.reset(what)


async def _listed(
    user: CurrentUser, site_id: UUID | None = None
) -> tuple[list[IncidentResponse], int]:
    """``site_id``: the site chosen on the page."""
    with _request(user):
        async with CelerySessionLocal() as db:
            answer = await endpoint.list_incidents(
                incident_status=None,
                severity=None,
                site_id=site_id,
                limit=50,
                offset=0,
                db=db,
                user=user,
            )
    return answer.incidents, answer.total


async def _shown(user: CurrentUser, incident_id: UUID) -> IncidentResponse:
    with _request(user):
        async with CelerySessionLocal() as db:
            return IncidentResponse.model_validate(
                await endpoint.get_incident(incident_id, db=db, user=user)
            )


async def _events_shown(user: CurrentUser, incident_id: UUID) -> list[dict[str, Any]]:
    with _request(user):
        async with CelerySessionLocal() as db:
            return await endpoint.get_incident_events(incident_id, db=db, user=user)


async def _stats(user: CurrentUser, site_id: UUID | None = None) -> dict[str, Any]:
    with _request(user):
        async with CelerySessionLocal() as db:
            return await endpoint.get_correlation_stats(site_id=site_id, db=db, user=user)


async def _change(
    user: CurrentUser, incident_id: UUID, status: str | None = None, **written: Any
) -> IncidentResponse:
    body = IncidentUpdate(**({"status": status} if status else {}), **written)
    with _request(user, "write"):
        async with CelerySessionLocal() as db:
            return IncidentResponse.model_validate(
                await endpoint.update_incident(incident_id, body, db=db, user=user)
            )


async def _refused(user: CurrentUser, incident_id: UUID, **change: Any) -> int:
    """The status a change is refused with."""
    with pytest.raises(HTTPException) as refused:
        await _change(user, incident_id, **change)
    return refused.value.status_code


async def test_a_site_limited_user_gets_only_their_sites_part(lab) -> None:
    """E602: the payloads, the devices and the number of the other site's events."""
    await _happened(lab, lab["site"], "core")
    await _happened(lab, lab["other"], "far", 3)
    await _org_rule(lab)
    await _pass(lab)
    (incident,) = await _incidents(lab)
    assert (incident.site_id, incident.event_count) == (None, 4)
    limited, admin = _user(lab, lab["site"]), _user(lab)

    (event,) = await _events_shown(limited, incident.id)
    assert event["event_payload"]["device_id"] == str(lab["core"])

    (listed,), total = await _listed(limited)
    for seen in (listed, await _shown(limited, incident.id)):
        assert (seen.id, seen.event_count) == (incident.id, 1)
        assert seen.affected_devices == [str(lab["core"])]
        assert seen.title == "[burst] correlated events" and seen.description is None
        assert str(lab["other"]) not in seen.model_dump_json()
        assert str(lab["far"]) not in seen.model_dump_json()
    stats = await _stats(limited)
    assert total == stats["open_incidents"] == 1
    assert stats["events_correlated_last_24h"] == 1

    whole = await _shown(admin, incident.id)
    assert (whole.event_count, len(whole.affected_devices)) == (4, 2)
    assert whole.title == incident.title and whole.description
    assert len(await _events_shown(admin, incident.id)) == 4
    assert (await _stats(admin))["events_correlated_last_24h"] == 4


async def test_an_incident_of_other_sites_only_is_not_there(lab) -> None:
    """E602: hidden the same way in the list, by its id, with its events, in the
    statistics and for a change."""
    await _happened(lab, lab["other"], "far", 2)
    rule_id = await _org_rule(lab)
    await _pass(lab)
    (made,) = await _incidents(lab)
    async with CelerySessionLocal() as db:  # as one its group's later events spread
        await db.execute(update(Incident).where(Incident.id == made.id).values(site_id=None))
        await db.commit()
    limited = _user(lab, lab["site"])

    assert await _listed(limited) == ([], 0)
    stats = await _stats(limited)
    assert (stats["open_incidents"], stats["incidents_last_24h"]) == (0, 0)
    assert stats["events_correlated_last_24h"] == 0
    for asked in (_shown, _events_shown):
        with pytest.raises(HTTPException) as refused:
            await asked(limited, made.id)
        assert refused.value.status_code == 404
    with pytest.raises(HTTPException) as refused:
        await _change(limited, made.id, "resolved")
    assert refused.value.status_code == 404
    assert (await _incidents(lab))[0].rule_id == rule_id
    assert (await _incidents(lab))[0].status == "open"


async def test_one_from_before_the_upgrade_is_shown_only_to_the_unlimited(lab) -> None:
    """E602: which sites its events are from was not recorded with it."""
    await _happened(lab, lab["site"], "core", 2)
    await _org_rule(lab)
    await _pass(lab)
    (made,) = await _incidents(lab)
    context = {k: v for k, v in made.context.items() if k != "sites"}
    async with CelerySessionLocal() as db:
        await db.execute(update(Incident).where(Incident.id == made.id).values(context=context))
        await db.commit()

    assert (await _listed(_user(lab, lab["site"])))[1] == 0
    assert (await _listed(_user(lab)))[1] == 1

    # Its next event is recorded, those before it are not: only that one is counted.
    await _happened(lab, lab["site"], "core")
    await _pass(lab)
    (seen,), _total = await _listed(_user(lab, lab["site"]))
    assert seen.event_count == 1


async def test_one_with_events_of_their_sites_only_is_shown_whole(lab) -> None:
    await _happened(lab, lab["site"], "core", 2)
    await _happened(lab, None, "core")  # at no site: anyone in the organization sees it
    await _org_rule(lab)
    await _pass(lab)
    (made,) = await _incidents(lab)

    seen = await _shown(_user(lab, lab["site"]), made.id)

    assert seen.title == made.title and seen.event_count == 3


async def test_one_made_by_hand_for_the_organization_stays_visible(lab) -> None:
    """The rule of the list: what belongs to no site is for everyone."""
    limited = _user(lab, lab["site"])
    async with CelerySessionLocal() as db:
        made = await endpoint.create_incident(
            IncidentCreate(title="Power cut", description="Whole city"), db=db, user=_user(lab)
        )

    (seen,), total = await _listed(limited)

    assert total == 1 and (seen.id, seen.title) == (made.id, "Power cut")
    assert (await _shown(limited, made.id)).description == "Whole city"


async def test_a_change_needs_a_grant_that_allows_one_at_every_site(lab) -> None:
    """Write access at one of its sites was enough to close, rename or assign it for the
    people of the other. Who sees it and may not change it is told so (403)."""
    await _happened(lab, lab["site"], "core")
    await _happened(lab, lab["other"], "far")
    await _org_rule(lab)
    await _pass(lab)
    (made,) = await _incidents(lab)
    both = (lab["site"], lab["other"])
    one = _user(lab, lab["site"])
    reads_the_other = CurrentUser(
        user=one.user,
        permissions=["event:read", "event:write"],
        accessible_site_ids=set(both),
        site_access_levels={lab["site"]: "write", lab["other"]: "read"},
    )

    for user in (
        one,
        _user(lab, lab["other"]),
        reads_the_other,
        _user(lab, *both, level="read"),
    ):
        for change in ({"status": "closed"}, {"title": "Mine"}, {"assigned_to": uuid4()}):
            assert await _refused(user, made.id, **change) == 403
    (kept,) = await _incidents(lab)
    assert (kept.status, kept.title, kept.assigned_to) == ("open", made.title, None)

    changed = await _change(_user(lab, *both), made.id, "resolved")
    assert changed.status == "resolved" and changed.event_count == 2
    assert (await _change(_user(lab), made.id, "closed")).status == "closed"


async def test_what_was_written_about_every_site_is_read_by_who_sees_them_all(lab) -> None:
    """The root cause and the resolution notes tell of the other site, as the description
    the engine writes does. A title and a description somebody wrote stay."""
    await _happened(lab, lab["site"], "core")
    await _happened(lab, lab["other"], "far")
    await _org_rule(lab)
    await _pass(lab)
    (made,) = await _incidents(lab)
    both = _user(lab, lab["site"], lab["other"])
    await _change(
        both,
        made.id,
        "resolved",
        title="Uplink of both sites",
        description="Fibre cut",
        root_cause="The switch far lost power",
        resolution_notes="Replaced at Other site",
    )

    (listed,), _total = await _listed(_user(lab, lab["site"]))
    for seen in (listed, await _shown(_user(lab, lab["site"]), made.id)):
        assert (seen.title, seen.description) == ("Uplink of both sites", "Fibre cut")
        assert (seen.event_count, seen.root_cause, seen.resolution_notes) == (1, None, None)
    whole = await _shown(both, made.id)
    assert whole.root_cause == "The switch far lost power"
    assert whole.resolution_notes == "Replaced at Other site"


async def test_a_change_at_ones_own_site_needs_only_its_grant(lab) -> None:
    await _happened(lab, lab["site"], "core", 2)
    await _org_rule(lab)
    await _pass(lab)
    (made,) = await _incidents(lab)
    async with CelerySessionLocal() as db:
        by_hand = await endpoint.create_incident(
            IncidentCreate(title="Power cut"), db=db, user=_user(lab)
        )

    assert await _refused(_user(lab, lab["site"], level="read"), made.id, status="closed") == 403
    assert (await _change(_user(lab, lab["site"]), made.id, "resolved")).status == "resolved"
    # Made by hand for the organization, it is about no site.
    assert (await _change(_user(lab, lab["site"]), by_hand.id, "resolved")).status == "resolved"


async def test_one_whose_sites_cannot_be_told_is_changed_by_the_unlimited(lab) -> None:
    """Events from before their sites were recorded may be of any site."""
    await _happened(lab, lab["other"], "far", 2)
    await _org_rule(lab)
    await _pass(lab)
    (made,) = await _incidents(lab)
    context = {k: v for k, v in made.context.items() if k != "sites"}
    async with CelerySessionLocal() as db:
        await db.execute(update(Incident).where(Incident.id == made.id).values(context=context))
        await db.commit()
    await _happened(lab, lab["site"], "core")
    await _pass(lab)

    assert (await _shown(_user(lab, lab["site"]), made.id)).event_count == 1
    assert await _refused(_user(lab, lab["site"]), made.id, status="closed") == 403
    assert (await _change(_user(lab), made.id, "closed")).status == "closed"


async def test_a_chosen_site_shows_what_spread_to_it(lab) -> None:
    """The page always sends the site that is chosen, and the filter knew only the site an
    incident was opened for: the people of the second site never saw it."""
    await _group(lab, "core switches", "core", "far")
    await _happened(lab, lab["site"], "core", 2)
    await _rule(lab, {"event_type": lab["kind"], "min_count": 2}, scope="device_group")
    await _pass(lab)
    admin, there = _user(lab), _user(lab, lab["other"])
    assert await _listed(admin, lab["other"]) == ([], 0)
    assert (await _stats(admin, lab["other"]))["open_incidents"] == 0

    await _happened(lab, lab["other"], "far")
    await _pass(lab)

    (made,) = await _incidents(lab)
    for user, site, events in (
        (there, lab["other"], 1),
        (admin, lab["other"], 1),
        (admin, lab["site"], 2),
        (admin, None, 3),
    ):
        listed, total = await _listed(user, site)
        assert ([incident.id for incident in listed], total) == ([made.id], 1)
        stats = await _stats(user, site)
        assert (stats["open_incidents"], stats["incidents_last_24h"]) == (1, 1)
        assert stats["events_correlated_last_24h"] == events, "of the chosen site"
    assert await _listed(admin, uuid4()) == ([], 0)


async def test_an_incident_that_spreads_is_there_for_the_second_site(lab) -> None:
    """Opened for a group's events at one site, it kept that site when the group's next
    events were at another, and who sees only that one never saw it."""
    await _group(lab, "core switches", "core", "far")
    await _happened(lab, lab["site"], "core", 2)
    await _rule(lab, {"event_type": lab["kind"], "min_count": 2}, scope="device_group")
    await _pass(lab)
    there = _user(lab, lab["other"])
    assert await _listed(there) == ([], 0)

    await _happened(lab, lab["other"], "far")
    await _pass(lab)

    (made,) = await _incidents(lab)
    assert (made.site_id, made.event_count) == (lab["site"], 3)
    (listed,), total = await _listed(there)
    for seen in (listed, await _shown(there, made.id)):
        assert (seen.event_count, seen.affected_devices) == (1, [str(lab["far"])])
        assert seen.site_id is None and seen.title == "[burst] correlated events"
        assert str(lab["site"]) not in seen.model_dump_json()
    assert total == (await _stats(there))["open_incidents"] == 1
    (event,) = await _events_shown(there, made.id)
    assert event["event_payload"]["device_id"] == str(lab["far"])

    here = await _shown(_user(lab, lab["site"]), made.id)
    assert (here.site_id, here.event_count) == (lab["site"], 2)

    assert await _refused(there, made.id, status="resolved") == 403


# ── the bell ────────────────────────────────────────────────────────────────


@pytest_asyncio.fixture
async def staff(lab):
    """People of the organization by what they may see: ``admin``, ``everywhere`` (no
    grant), ``here`` and ``there`` (one of the two sites), ``both``, ``elsewhere``."""
    third = uuid4()
    sites = {
        "admin": (),
        "everywhere": (),
        "here": (lab["site"],),
        "there": (lab["other"],),
        "both": (lab["site"], lab["other"]),
        "elsewhere": (third,),
    }
    people = {name: uuid4() for name in sites}
    async with CelerySessionLocal() as db:
        db.add(Site(id=third, name="Third", slug="thi-" + third.hex, organization_id=lab["org"]))
        for name, identity in people.items():
            db.add(
                User(
                    id=identity,
                    username=identity.hex,
                    email=f"{identity.hex}@example.com",
                    hashed_password="x",
                    role="org_admin" if name == "admin" else "operator",
                    organization_id=lab["org"],
                    is_active=True,
                )
            )
        await db.flush()
        for name, granted in sites.items():
            for site in granted:
                db.add(UserSiteAccess(user_id=people[name], site_id=site, access_level="read"))
        await db.commit()
    yield people
    async with CelerySessionLocal() as db:
        ids = list(people.values())
        await db.execute(delete(InAppNotification).where(InAppNotification.user_id.in_(ids)))
        await db.execute(delete(UserSiteAccess).where(UserSiteAccess.user_id.in_(ids)))
        await db.execute(delete(User).where(User.id.in_(ids)))
        await db.execute(delete(Site).where(Site.id == third))
        await db.commit()


async def _bells(people: dict[str, UUID]) -> dict[str, tuple[str, str]]:
    names = {identity: name for name, identity in people.items()}
    async with CelerySessionLocal() as db:
        rows = await db.scalars(
            select(InAppNotification).where(InAppNotification.user_id.in_(list(names)))
        )
        found = [(names[row.user_id], (row.title, row.body)) for row in rows]
    assert len(found) == len(dict(found)), "one each"
    return dict(found)


@pytest.mark.parametrize("named", [False, True], ids=["everybody", "people-named"])
async def test_the_bell_tells_what_the_page_shows(lab, staff, named, monkeypatch) -> None:
    """The bell gave the numbers of every site to everyone in the organization, the page
    only to who may see them."""
    bus = SimpleNamespace(publish=AsyncMock())
    monkeypatch.setattr("app.core.events.get_event_bus", lambda: bus)
    await _happened(lab, lab["site"], "core")
    await _happened(lab, lab["other"], "far", 3)
    config = {"user_ids": [str(who) for who in staff.values()]} if named else {"enabled": True}
    await _org_rule(lab, severity="high", notification_channels={"in_app": config})
    await _pass(lab)
    await _pass(lab)

    (made,) = await _incidents(lab)
    whole = (f"[HIGH] {made.title}", made.description)
    part = ("[HIGH] [burst] correlated events", "[burst] correlated events")
    assert "4" in made.title
    assert await _bells(staff) == {
        "admin": whole,
        "everywhere": whole,
        "both": whole,
        "here": part,
        "there": part,
    }
    assert "announce" not in made.context, "nothing is left to announce"


async def test_the_bell_of_an_incident_at_one_site_is_its_peoples(lab, staff) -> None:
    await _happened(lab, lab["other"], "far", 2)
    await _org_rule(lab, notification_channels={"in_app": {"enabled": True}})
    await _pass(lab)

    (made,) = await _incidents(lab)
    bells = await _bells(staff)
    assert set(bells) == {"admin", "everywhere", "both", "there"}
    assert {title for title, _body in bells.values()} == {f"[MEDIUM] {made.title}"}


@pytest.mark.parametrize("mailed", [False, True], ids=["the-bell-only", "mail-still-owed"])
async def test_a_bell_nobody_may_hear_is_owed_to_nobody(
    lab, staff, mailed, monkeypatch, caplog
) -> None:
    """The people a rule names may all be limited to other sites: the incident was tried
    for a day, and then an error said that it was not announced."""
    monkeypatch.setattr(correlation, "ANNOUNCE_HOLD_SECONDS", -1)  # the next pass goes on
    bus = SimpleNamespace(publish=AsyncMock())
    monkeypatch.setattr("app.core.events.get_event_bus", lambda: bus)
    await _happened(lab, lab["other"], "far", 2)
    named = [str(staff["here"]), str(staff["elsewhere"])]
    channels: dict[str, Any] = {"in_app": {"user_ids": named}}
    if mailed:
        channels["email"] = {"to": []}  # not made: this part is tried again
    await _org_rule(lab, notification_channels=channels)

    with caplog.at_level("WARNING"):
        for _ in range(3):
            await _pass(lab)

    assert await _bells(staff) == {}
    (made,) = await _incidents(lab)
    assert ("announce" in made.context) is mailed
    said = [r for r in caplog.records if "nobody it is for may see" in r.getMessage()]
    assert len(said) == 1


# ── two open incidents of one rule and scope (E597) ─────────────────────────


async def _two(lab: dict[str, Any]) -> tuple[Incident, Incident]:
    """A resolved incident, and the open one the rule opened after it."""
    await _happened(lab, lab["site"], "core", 2)
    await _org_rule(lab)
    await _pass(lab)
    (first,) = await _incidents(lab)
    await _set_status(first, IncidentStatus.RESOLVED)
    await _happened(lab, lab["site"], "core", 2)
    await _pass(lab)
    second = next(i for i in await _incidents(lab) if i.id != first.id)
    return first, second


async def test_an_incident_is_not_reopened_beside_the_open_one(lab) -> None:
    """E597: that made two open incidents of one rule and scope."""
    first, second = await _two(lab)

    for status in ("open", "investigating", "mitigating"):
        with pytest.raises(HTTPException) as refused:
            await _change(_user(lab), first.id, status)
        assert refused.value.status_code == 409

    await _change(_user(lab), first.id, "closed")  # not opened by that
    await _change(_user(lab), second.id, "resolved")
    assert (await _change(_user(lab), first.id, "open")).status == "open"
    assert (await _change(_user(lab), first.id, "investigating")).status == "investigating"


async def test_two_open_ones_stop_nothing_and_the_newest_goes_on(lab) -> None:
    """E597: they raised in every later pass, and no rule of the organization was
    checked any more."""
    first, second = await _two(lab)
    await _set_status(first, IncidentStatus.OPEN)
    kind = f"lab.{uuid4().hex}"
    await _rule(lab, {"event_type": kind, "min_count": 1}, name="next rule")
    await _happened(lab, lab["site"], "core")
    await _happened({**lab, "kind": kind}, lab["site"], "core")

    done = await _pass(lab)

    assert (done["rules_evaluated"], done["incidents_created"]) == (2, 1)
    counted = {incident.id: incident.event_count for incident in await _incidents(lab)}
    assert (counted[first.id], counted[second.id]) == (2, 3)


async def test_the_service_opens_a_hand_made_incident_again(lab) -> None:
    """One of no rule has no other beside it."""
    async with CelerySessionLocal() as db:
        service = EventCorrelationService(db)
        made = await service.create_incident(lab["org"], {"title": "by hand", "severity": "low"})
        await db.commit()
    await _change(_user(lab), made.id, "resolved")

    assert (await _change(_user(lab), made.id, "open")).status == "open"
