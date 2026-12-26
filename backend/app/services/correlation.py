# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Event Correlation Service
=========================================

Pattern-matching engine that groups related events into incidents.

Strategy:
  1. Scan the events of every window of a rule that ended recently
  2. Group by scope (site/device_group/org)
  3. Match against rule patterns (event_type, min_count, conditions)
  4. If all patterns match in one window → create or update an incident
  5. Auto-resolve incidents whose trigger events have stopped
"""

import logging
import re
import time
import uuid
from collections.abc import Collection
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatch
from typing import TYPE_CHECKING, Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import (
    Float,
    Text,
    and_,
    any_,
    cast,
    false,
    func,
    literal,
    not_,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.site_access import (
    assert_can_access_site,
    reachable_site_ids,
    request_need_var,
    site_ids_for_request,
)
from app.core.task_time_limit import time_limit_in
from app.models.correlation import (
    CorrelationRule,
    CorrelationRuleStatus,
    Incident,
    IncidentEvent,
    IncidentStatus,
)
from app.models.events import EventRecord
from app.schemas.correlation import IncidentResponse

if TYPE_CHECKING:
    from app.services.notification_helpers import SeveralSites

logger = logging.getLogger("freesdn.enterprise.correlation")

#: The most events one rule's pass reads (the newest); one that holds more says so.
MAX_EVENTS_PER_RULE = 50_000

#: The shortest time without a new event after which an incident resolves by itself,
#: however short its rule says. Events are added by the scan every five minutes: resolved
#: sooner, an incident ended between two scans of one burst, and the next scan opened and
#: announced another (E131). Three scans, as for an alert rule.
AUTO_RESOLVE_MIN_SECONDS = 900

#: The incident statuses of one that is not over.
_OPEN_STATUSES = (
    IncidentStatus.OPEN.value,
    IncidentStatus.INVESTIGATING.value,
    IncidentStatus.MITIGATING.value,
)

#: In an incident's ``context`` from the commit that opens it until it is announced, what
#: an alert keeps of its own announcement (E135): ``after``, the epoch second from which
#: another pass may go on with it; ``attempts``, the passes that took it over; ``event``,
#: once ``incident.created`` is published; ``sent``, the recipients reached.
ANNOUNCE_KEY = "announce"
#: How long a pass holds what it announces, past its time limit: this long at first,
#: twice as long for each pass that took it over, at most ANNOUNCE_HOLD_MAX_SECONDS.
ANNOUNCE_HOLD_SECONDS = 600
ANNOUNCE_HOLD_MAX_SECONDS = 3600
#: How long after the incident was opened it is still announced; what is left is then
#: given up and logged.
ANNOUNCE_GIVE_UP_SECONDS = 24 * 3600
#: The most incidents left unannounced that one pass takes over.
ANNOUNCE_LEFT_LIMIT = 20
#: How long a pass goes on starting messages. A slow mail server used up the task's two
#: minutes, and a pass cut off in the middle of a message has it sent again.
ANNOUNCE_SECONDS = 30
#: In an incident's ``context``: how many of its events happened at each site (by its id;
#: ``""``: at none). A rule over an organization or a device group joins events of several
#: sites, and a user limited to some of them sees only those (E602).
SITES_KEY = "sites"
#: How the description the engine writes begins.
_DESCRIBED = "Correlation rule '"
#: The ``incident.created`` event of one incident has one id, however often it is tried.
INCIDENT_EVENT_NAMESPACE = uuid.UUID("8f0d3f6e-52b7-4c1a-9a0e-6b1c7d2e9f35")


def _announce_hold(attempts: int) -> float:
    """The epoch second until which a pass holds an incident it announces."""
    held = ANNOUNCE_HOLD_SECONDS * 2 ** min(attempts, 10)
    return time.time() + min(held, ANNOUNCE_HOLD_MAX_SECONDS)


def _any_of(column: Any, ids: list[Any]) -> Any:
    """``column = ANY(:ids)``: one array parameter, however many ids (asyncpg takes at
    most 32,767 parameters, and an IN list is one an id)."""
    return column == any_(literal(ids, ARRAY(PG_UUID(as_uuid=True))))


def _incidents_seen() -> Any:
    """Which incidents the request's user may see, as a condition; None: all of them. The
    one rule for the list, a single incident, its events and the statistics (E602).

    A site-limited user sees those of their sites, those made by hand for the whole
    organization, and one the engine opened when at least one of its events happened at
    their sites, whichever site it was opened for: a group's incident of one site goes on
    with the group's events at another. One over several sites from before that was
    recorded is not shown to them: it cannot be told."""
    granted = reachable_site_ids(need="read")
    if granted is None:
        return None
    return or_(
        Incident.site_id.in_(granted),
        _has_events_at(granted),
        and_(
            Incident.site_id.is_(None),
            not_(func.coalesce(Incident.context.has_key("scope_key"), false())),
        ),
    )


def _has_events_at(site_ids: Collection[UUID]) -> Any:
    """The incidents with an event recorded at one of ``site_ids``, as a condition."""
    sites = literal([str(site_id) for site_id in site_ids], ARRAY(Text))
    return func.coalesce(Incident.context[SITES_KEY].has_any(sites), false())


def _incidents_at(site_id: UUID) -> Any:
    """The page's site filter: the incidents opened for the site, and those with events
    there. By the first alone, one that spread from another site was hidden from the people
    of the second, as the page always sends the site that is chosen."""
    return or_(Incident.site_id == site_id, _has_events_at([site_id]))


def _event_sites(incident: Any) -> dict[str, int]:
    """How many of the incident's events happened at each site, as far as recorded."""
    sites = (getattr(incident, "context", None) or {}).get(SITES_KEY)
    return sites if isinstance(sites, dict) else {}


def _sites_of(incident: Any) -> frozenset[UUID] | None:
    """The sites the incident is about: the one it was opened for and those of its events.
    None: it cannot be told, as it has events from before their sites were recorded and was
    opened for no site."""
    recorded = _event_sites(incident)
    if incident.site_id is None and sum(recorded.values()) < (incident.event_count or 0):
        return None
    return frozenset({UUID(site) for site in recorded if site} | ({incident.site_id} - {None}))


#: Why someone who sees an incident may not change it.
NOT_AT_EVERY_SITE = "Changing an incident needs write access at every site it has events at."


def assert_can_access_incident(user: Any, incident: Any) -> None:
    """404 for an incident the user may not see: to read it takes one of its sites
    (:func:`_incidents_seen`). 403 for a change without a grant that allows one at each of
    them: closed, renamed or assigned at one site, it is so for the others too."""
    granted = reachable_site_ids(user, need="read")
    if granted is None:
        return
    if not any(str(site_id) in _event_sites(incident) for site_id in granted):
        assert_can_access_site(user, incident.site_id, detail="Incident not found", need="read")
    if request_need_var.get() == "read":
        return
    sites = _sites_of(incident)
    if sites is None or not sites <= (reachable_site_ids(user) or set()):
        raise HTTPException(status_code=403, detail=NOT_AT_EVERY_SITE)


def notice_of_incident(incident: Any, prefix: str = "") -> "SeveralSites":
    """Whose bell a notice of the incident rings, and what it says to someone who may not
    see all of its sites, whom its title and description would tell of the others."""
    from app.services.notification_helpers import SeveralSites

    in_part = _title_in_part(incident)
    return SeveralSites(
        site_ids=_sites_of(incident) or frozenset(),
        title=f"{prefix}{in_part}",
        body=_description_in_part(incident) or in_part,
    )


def _title_in_part(incident: Any) -> str:
    """Its title for who may see a part of its events: the one the engine wrote counts all
    of them. What someone wrote in its place stays."""
    name = f"[{(incident.context or {}).get('rule_name')}] "
    return f"{name}correlated events" if incident.title.startswith(name) else incident.title


def _description_in_part(incident: Any) -> str | None:
    """Its description for who may see a part of its events, as :func:`_title_in_part`."""
    return None if (incident.description or "").startswith(_DESCRIBED) else incident.description


async def incidents_as_seen(db: AsyncSession, incidents: list[Any]) -> list[Any]:
    """``incidents`` as the request's user may see them. Of one with events at other sites
    a site-limited user gets their own events' number, their own devices, no site that is
    not theirs, no root cause and resolution notes, which are of all its sites, and not the
    title and the description the engine wrote, which count all of its events (E602). What
    someone wrote in place of those two stays."""
    granted = reachable_site_ids(need="read")
    if granted is None:
        return incidents
    from app.models.devices import Device

    own = {"", *(str(site_id) for site_id in granted)}
    #: Of each incident that covers more than the user's sites: their events by site.
    theirs: dict[Any, dict[str, int]] = {}
    devices: set[UUID] = set()
    for incident in incidents:
        sites = _event_sites(incident)
        if not sites:
            continue
        seen = {site: count for site, count in sites.items() if site in own}
        # Fewer: some are at other sites, or from before the sites were recorded.
        if sum(seen.values()) == incident.event_count:
            continue
        theirs[incident.id] = seen
        for device in incident.affected_devices or []:
            try:
                devices.add(UUID(str(device)))
            except ValueError:
                continue
    if not theirs:
        return incidents
    at_theirs = {
        str(device)
        for device in await db.scalars(
            select(Device.id).where(
                _any_of(Device.id, list(devices)),
                Device.site_id.in_(granted),
                Device.deleted_at.is_(None),
            )
        )
    }

    def as_seen(incident: Any) -> Any:
        return IncidentResponse.model_validate(incident).model_copy(
            update={
                "event_count": sum(theirs[incident.id].values()),
                "affected_devices": [d for d in incident.affected_devices if d in at_theirs],
                "context": {**incident.context, SITES_KEY: theirs[incident.id]},
                "site_id": incident.site_id if str(incident.site_id) in own else None,
                "title": _title_in_part(incident),
                "description": _description_in_part(incident),
                "root_cause": None,
                "resolution_notes": None,
            }
        )

    return [as_seen(incident) if incident.id in theirs else incident for incident in incidents]


async def publish_incident_event(
    event_type: str,
    incident: Any,
    *,
    user_id: Any,
    prior_status: str | None,
    event_id: str | None = None,
) -> bool:
    """Best-effort event-bus publish for incident lifecycle.

    Before this helper existed, incident state changes were invisible to
    notifications, WebSocket broadcast, automation rules, and audit
    pipelines: operators could acknowledge / resolve / close an
    incident and the wider platform never heard about it. Subscribers
    can now route alerts off ``incident.created``,
    ``incident.acknowledged``, ``incident.resolved``, etc. Failure is
    swallowed so a bus hiccup never breaks the CRUD path.

    ``event_id``: the one id of an event that is published again until it reached
    another process. Returns whether it was published (with an id: whether it did).
    """
    try:
        from app.core.events import Event, EventCategory, EventPriority, get_event_bus

        bus = get_event_bus()

        severity = getattr(incident, "severity", None)
        # Severity → bus priority for downstream routing.
        priority = {
            "critical": EventPriority.CRITICAL,
            "high": EventPriority.HIGH,
            "medium": EventPriority.NORMAL,
            "low": EventPriority.LOW,
            "info": EventPriority.LOW,
        }.get(str(severity).lower() if severity else "medium", EventPriority.NORMAL)

        await bus.publish(
            Event(
                event_type=event_type,
                category=EventCategory.SYSTEM,
                priority=priority,
                payload={
                    "incident_id": str(incident.id),
                    "title": getattr(incident, "title", None),
                    "severity": str(severity) if severity else None,
                    "status": getattr(incident, "status", None),
                    "prior_status": prior_status,
                    "site_id": str(incident.site_id)
                    if getattr(incident, "site_id", None)
                    else None,
                    "user_id": str(user_id) if user_id else None,
                },
                organization_id=str(incident.organization_id),
                **({"id": event_id} if event_id else {}),
            ),
            fanout_required=event_id is not None,
        )
    except Exception as exc:
        if time_limit_in(exc):
            raise
        logger.debug(
            "Failed to emit %s event",
            event_type,
            exc_info=True,
        )
        return False
    return True


def never_matched(event_patterns: list[dict[str, Any]]) -> str | None:
    """Why a rule with ``event_patterns`` can never fire, or None: every pattern has to
    match, and the events counted are the stored ones, which are few (E965)."""
    from app.services.alert_rules import recorded_event_types

    stored = recorded_event_types()
    for pattern in event_patterns:
        named = pattern.get("event_type", "*")
        # As ``_pattern_matches`` reads it.
        if not any(fnmatch(name, named) for name in stored):
            return (
                f'no event of the type "{named}" is stored, so this rule could never '
                f"fire; a correlation rule can match {', '.join(stored)}"
            )
    return None


def _apply_edit(row: Any, data: dict[str, Any]) -> None:
    """Set the sent fields on ``row``. A null clears a field that can be empty (it was
    dropped, and the edit answered 200 with the old value: E971); one a row must have
    keeps its value, as before."""
    columns = type(row).__table__.c
    for key, value in data.items():
        if value is not None or (key in columns and columns[key].nullable):
            setattr(row, key, value)


class EventCorrelationService:
    """Correlates events into incidents based on configured rules."""

    def __init__(self, db: AsyncSession):
        self.db = db

    # ------------------------------------------------------------------
    # Rule CRUD
    # ------------------------------------------------------------------

    async def list_rules(
        self,
        organization_id: UUID,
        status: str | None = None,
    ) -> tuple[list[CorrelationRule], int]:
        # CorrelationRule is org-level (no site_id column); its
        # rule-level data (names / conditions / fire counts) can reveal
        # sibling-site activity. Consistent with the get_stats rule-level gate,
        # hide the rule list from a site-limited caller. ``site_ids_for_request``
        # is None for unrestricted / admin / background callers (no-op).
        if site_ids_for_request() is not None:
            return [], 0
        stmt = select(CorrelationRule).where(CorrelationRule.organization_id == organization_id)
        if status:
            stmt = stmt.where(CorrelationRule.status == status)
        stmt = stmt.order_by(CorrelationRule.created_at.desc())

        count_stmt = select(func.count()).select_from(stmt.subquery())
        total = (await self.db.execute(count_stmt)).scalar_one()
        result = await self.db.execute(stmt)
        return list(result.scalars().all()), total

    async def get_rule(self, rule_id: UUID) -> CorrelationRule | None:
        result = await self.db.execute(select(CorrelationRule).where(CorrelationRule.id == rule_id))
        return result.scalar_one_or_none()

    async def create_rule(
        self,
        organization_id: UUID,
        data: dict[str, Any],
        created_by: UUID | None = None,
    ) -> CorrelationRule:
        rule = CorrelationRule(
            organization_id=organization_id,
            created_by=created_by,
            **data,
        )
        self.db.add(rule)
        await self.db.flush()
        return rule

    async def update_rule(
        self, rule_id: UUID, data: dict[str, Any], updated_by: UUID | None = None
    ) -> CorrelationRule | None:
        rule = await self.get_rule(rule_id)
        if not rule:
            return None
        _apply_edit(rule, data)
        if updated_by is not None:
            rule.updated_by = updated_by
        await self.db.flush()
        # The flush expired ``updated_at`` (set by the database on update); the
        # response read it outside the async session and every edit answered 500,
        # the switch off and on included (lab, 2026-12-11), although it was saved.
        await self.db.refresh(rule)
        return rule

    async def delete_rule(self, rule_id: UUID) -> bool:
        rule = await self.get_rule(rule_id)
        if not rule:
            return False
        await self.db.delete(rule)
        await self.db.flush()
        return True

    # ------------------------------------------------------------------
    # Incident CRUD
    # ------------------------------------------------------------------

    async def list_incidents(
        self,
        organization_id: UUID,
        status: str | None = None,
        severity: str | None = None,
        site_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Incident], int]:
        stmt = select(Incident).where(Incident.organization_id == organization_id)
        if status:
            stmt = stmt.where(Incident.status == status)
        if severity:
            stmt = stmt.where(Incident.severity == severity)
        if site_id:
            stmt = stmt.where(_incidents_at(site_id))
        # (R5): fold the request caller's per-user site grant so a
        # site-limited operator cannot list sibling-site incidents via the
        # org-wide (no-site_id) path. None = unrestricted/admin/background (no-op).
        seen = _incidents_seen()
        if seen is not None:
            stmt = stmt.where(seen)
        stmt = stmt.order_by(Incident.opened_at.desc())

        count_stmt = select(func.count()).select_from(stmt.subquery())
        total = (await self.db.execute(count_stmt)).scalar_one()
        result = await self.db.execute(stmt.offset(offset).limit(limit))
        return list(result.scalars().all()), total

    async def get_incident(self, incident_id: UUID) -> Incident | None:
        """The incident, or None when there is none the request's user may see."""
        stmt = select(Incident).where(Incident.id == incident_id)
        seen = _incidents_seen()
        if seen is not None:
            stmt = stmt.where(seen)
        result = await self.db.execute(stmt)
        return result.scalar_one_or_none()

    async def create_incident(
        self,
        organization_id: UUID,
        data: dict[str, Any],
        created_by: UUID | None = None,
    ) -> Incident:
        incident = Incident(
            organization_id=organization_id,
            created_by=created_by,
            **data,
        )
        self.db.add(incident)
        await self.db.flush()
        return incident

    async def another_is_open(self, incident: Incident, status: str | None) -> bool:
        """Whether changing ``incident`` to ``status`` opens it again beside another open
        one of its rule and scope. The engine keeps one: two of them stopped every later
        pass of the organization before it took the newest (E597). Holds the rule, so no
        pass opens one meanwhile."""
        scope_key = (incident.context or {}).get("scope_key")
        if (
            status not in _OPEN_STATUSES
            or incident.status in _OPEN_STATUSES
            or incident.rule_id is None
            or scope_key is None
        ):
            return False
        await self.db.execute(
            select(CorrelationRule.id)
            .where(CorrelationRule.id == incident.rule_id)
            .with_for_update(key_share=True)
        )
        return bool(
            await self._open_incidents(
                incident.organization_id, incident.rule_id, [scope_key], hold=False
            )
        )

    async def update_incident(self, incident_id: UUID, data: dict[str, Any]) -> Incident | None:
        incident = await self.get_incident(incident_id)
        if not incident:
            return None

        now = datetime.now(UTC)

        # Handle status transitions with timestamp tracking
        new_status = data.get("status")
        if new_status and new_status != incident.status:
            if new_status == IncidentStatus.INVESTIGATING.value:
                data.setdefault("acknowledged_at", now)
            elif new_status == IncidentStatus.RESOLVED.value:
                data.setdefault("resolved_at", now)
            elif new_status == IncidentStatus.CLOSED.value:
                data.setdefault("closed_at", now)
                if not incident.resolved_at:
                    data.setdefault("resolved_at", now)

        _apply_edit(incident, data)
        await self.db.flush()
        return incident

    async def get_incident_events(self, incident_id: UUID) -> list[dict[str, Any]]:
        """Get events linked to an incident with inline event data.

        The links live in the main database and the events in the LogDB, so this is
        two reads, not a join: the join ran on the main database, where
        ``events.event_records`` does not exist, and every call answered 500 (lab,
        2026-12-10). A link whose event retention has already removed is kept, with
        no event details, rather than dropped without a word.

        A site-limited user gets the events of their sites and those of none, as from the
        event log (E602), and no link whose event is gone: its site is not known.
        """
        granted = reachable_site_ids(need="read")
        links = list(
            (
                await self.db.execute(
                    select(IncidentEvent).where(IncidentEvent.incident_id == incident_id)
                )
            )
            .scalars()
            .all()
        )
        if not links:
            return []
        found = await self._events_seen(EventRecord, [link.event_id for link in links], granted)
        by_id = {event.id: event for event in found}
        if granted is not None:
            links = [link for link in links if link.event_id in by_id]

        def _order(link: IncidentEvent) -> tuple[bool, float]:
            event = by_id.get(link.event_id)
            stamp = event.timestamp if event is not None else link.added_at
            return (event is not None, stamp.timestamp() if stamp else 0.0)

        out: list[dict[str, Any]] = []
        for link in sorted(links, key=_order, reverse=True):
            event = by_id.get(link.event_id)
            out.append(
                {
                    "id": link.id,
                    "event_id": link.event_id,
                    "matched_pattern": link.matched_pattern,
                    "added_at": link.added_at,
                    "event_type": event.event_type if event is not None else None,
                    "event_category": (
                        getattr(event.category, "value", event.category)
                        if event is not None and event.category
                        else None
                    ),
                    "event_timestamp": event.timestamp if event is not None else None,
                    "event_payload": event.payload if event is not None else None,
                }
            )
        return out

    async def _events_seen(
        self, what: Any, event_ids: list[Any], granted: set[UUID] | None
    ) -> list[Any]:
        """``what`` of the events ``event_ids``, from the LogDB: of those at ``granted``
        sites or at none, or of all of them (None)."""
        stmt = select(what).where(_any_of(EventRecord.id, event_ids))
        if granted is not None:
            stmt = stmt.where(or_(EventRecord.site_id.is_(None), EventRecord.site_id.in_(granted)))
        try:
            from app.db.session import get_logdb_factory

            logdb_factory = get_logdb_factory()
        except RuntimeError:
            logdb_factory = None
        if logdb_factory is None:
            # LogDB not configured (dev/single-DB): the events live beside the links.
            return list((await self.db.execute(stmt)).scalars().all())
        async with logdb_factory() as logdb:
            return list((await logdb.execute(stmt)).scalars().all())

    # ------------------------------------------------------------------
    # Correlation Engine
    # ------------------------------------------------------------------

    async def correlate(
        self,
        organization_id: UUID,
        time_window_minutes: int = 15,
        site_id: UUID | None = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """
        Run the correlation engine: scan events, match rules, create/update incidents.

        ``time_window_minutes``: how far back the rules' windows are checked. Each window
        of a rule that ended in that time counts, however long the rule's own window is:
        a burst between two passes, one a late pass missed, and one spread over hours are
        all seen (E129; a pass looked only at the window ending at that moment, and at
        no event older than fifteen minutes).

        An event counts for one incident of a rule, once, ever, whatever became of the
        incident. So a pass can be repeated, and an incident someone resolved is not
        opened again from the events it already holds (E132).

        Each rule is its own transaction: one that fails leaves the others' work, and is
        logged (E133). Returns a summary; a rule another pass or an edit holds, and one
        that failed, is not counted as evaluated.

        What the rules opened is announced once all of them are done, then what earlier
        passes left: announced first, and in between, slow mail servers used up the time
        and the rules went unchecked (E135).
        """
        opened: list[UUID] = []
        now = datetime.now(UTC)
        rule_ids = list(
            (
                await self.db.execute(
                    select(CorrelationRule.id)
                    .where(
                        CorrelationRule.organization_id == organization_id,
                        CorrelationRule.status == CorrelationRuleStatus.ACTIVE.value,
                    )
                    .order_by(CorrelationRule.created_at, CorrelationRule.id)
                )
            )
            .scalars()
            .all()
        )
        if not rule_ids:
            if not dry_run:
                await self._announce(organization_id, opened)
            return {"rules_evaluated": 0, "incidents_created": 0, "incidents_updated": 0}

        done = {"created": 0, "updated": 0, "events": 0}
        evaluated = 0
        failure: Exception | None = None
        for rule_id in rule_ids:
            try:
                counts = await self._correlate_rule(
                    rule_id, now, timedelta(minutes=time_window_minutes), site_id, dry_run, opened
                )
            except Exception as exc:
                if time_limit_in(exc):
                    raise
                logger.exception("Correlation rule %s could not be evaluated", rule_id)
                await self.db.rollback()
                failure = exc
                continue
            if counts is None:
                continue
            evaluated += 1
            for key, count in counts.items():
                done[key] += count
        if not dry_run:
            await self._announce(organization_id, opened)
        if failure is not None and not evaluated:
            raise failure  # nothing could be read: not a pass that found nothing

        return {
            "rules_evaluated": evaluated,
            "incidents_created": done["created"],
            "incidents_updated": done["updated"],
            "events_correlated": done["events"],
            "dry_run": dry_run,
        }

    async def _correlate_rule(
        self,
        rule_id: UUID,
        now: datetime,
        lookback: timedelta,
        site_id: UUID | None,
        dry_run: bool,
        opened: list[UUID],
    ) -> dict[str, int] | None:
        """One rule's part of :meth:`correlate`, in a transaction of its own: what it
        created and updated, or None when the rule is left to the next pass. The
        incidents it opened are added to ``opened``, once they are committed."""
        rule = await self.get_rule(rule_id)
        if rule is None:
            return None
        ends_from = now - lookback
        events = await self._rule_events(
            rule, ends_from - timedelta(seconds=rule.time_window_seconds), site_id
        )
        counts = {"created": 0, "updated": 0, "events": 0}
        if not events:
            return counts
        if not dry_run:
            # Held to this rule's commit, and the links read after it: two passes at once
            # (a scan and "Run now") would each find no incident and both open one. One
            # held elsewhere is left to the next pass, which looks back over this one.
            rule = await self._hold_rule(rule_id)
            if rule is None:
                await self.db.commit()
                return None
        linked = await self._linked_events(rule_id, [event.id for event in events])
        created: list[UUID] = []
        window = timedelta(seconds=rule.time_window_seconds)
        groups = await self._scope_groups(rule, events)
        # Check for existing open incidents from this rule, one a scope
        open_incidents = await self._open_incidents(
            rule.organization_id, rule_id, [key for key, _, _ in groups], hold=not dry_run
        )
        for scope_key, scope_site, group in groups:
            existing = open_incidents.get(scope_key)
            holder = existing.id if existing is not None else None
            # Its own events still count towards a window: what follows a burst within
            # the rule's window joins the incident the burst opened. An event of a
            # device in two groups counts once in each.
            usable = [
                event for event in group if linked.get((event.id, scope_key), holder) == holder
            ]
            matched = self._match_windows(
                usable, rule.event_patterns, rule.conditions, window, ends_from
            )
            new = [event for event in matched if (event.id, scope_key) not in linked]
            if not new:
                continue
            counts["events"] += len(new)
            counts["created" if existing is None else "updated"] += 1
            if dry_run:
                continue
            incident = existing
            if incident is None:
                incident = Incident(
                    organization_id=rule.organization_id,
                    rule_id=rule_id,
                    site_id=scope_site,
                    title=self._generate_title(rule, new),
                    description=self._generate_description(rule, new),
                    severity=rule.severity,
                    status=IncidentStatus.OPEN.value,
                    event_count=0,
                    affected_devices=[],
                    context={
                        "scope_key": scope_key,
                        "rule_name": rule.name,
                        "patterns_matched": len(rule.event_patterns),
                        ANNOUNCE_KEY: {"after": _announce_hold(0), "attempts": 0},
                    },
                )
                self.db.add(incident)
                await self.db.flush()
                created.append(incident.id)
            self._link_events(incident, new)
            # Counted when it found something: not again by each pass that sees the same
            # events (E140).
            rule.fire_count += 1
            rule.last_fired_at = now
        if dry_run:
            return counts
        await self.db.commit()
        opened.extend(created)
        return counts

    async def _hold_rule(self, rule_id: UUID) -> CorrelationRule | None:
        """The rule as it stands, locked to the end of the transaction; None when it is
        no longer active, or a pass or an edit holds it."""
        return (
            await self.db.execute(
                select(CorrelationRule)
                .where(
                    CorrelationRule.id == rule_id,
                    CorrelationRule.status == CorrelationRuleStatus.ACTIVE.value,
                )
                .with_for_update(skip_locked=True, key_share=True)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()

    async def _rule_events(
        self, rule: CorrelationRule, since: datetime, site_id: UUID | None
    ) -> list[Any]:
        """The organization's events since ``since`` that a pattern of ``rule`` may match
        by type, oldest first.

        EventRecord lives in the LogDB, a separate database: read through ``self.db`` it
        sees no rows. The factory without a pool, as the alert engine's: the worker runs
        each task on an event loop of its own, and a pooled connection kept from an
        earlier task's closed loop cannot be used (E130)."""
        prefixes = {
            re.split(r"[*?\[]", str(pattern.get("event_type", "*")), maxsplit=1)[0]
            for pattern in rule.event_patterns
        }
        if not prefixes:
            return []
        stmt = (
            select(
                EventRecord.id,
                EventRecord.event_type,
                EventRecord.category,
                EventRecord.site_id,
                EventRecord.timestamp,
                EventRecord.payload,
            )
            .where(
                EventRecord.organization_id == rule.organization_id,
                EventRecord.timestamp >= since,
                # What comes before the first wildcard: the patterns judge the rest.
                or_(
                    *(
                        EventRecord.event_type.startswith(prefix, autoescape=True)
                        for prefix in sorted(prefixes)
                    )
                ),
            )
            .order_by(EventRecord.timestamp.desc(), EventRecord.id.desc())
            .limit(MAX_EVENTS_PER_RULE)
        )
        if site_id:
            stmt = stmt.where(EventRecord.site_id == site_id)
        try:
            from app.db.session import get_logdb_celery_factory

            logdb_factory = get_logdb_celery_factory()
        except RuntimeError:
            logdb_factory = None
        if logdb_factory is not None:
            async with logdb_factory() as logdb:
                events = list((await logdb.execute(stmt)).all())
        else:
            # LogDB not configured (dev/single-DB): fall back to self.db.
            events = list((await self.db.execute(stmt)).all())
        if len(events) >= MAX_EVENTS_PER_RULE:
            logger.warning(
                "Correlation rule %s: over %d events may match in its window; the older "
                "ones are not checked",
                rule.id,
                MAX_EVENTS_PER_RULE,
            )
        events.reverse()
        return events

    async def _linked_events(
        self, rule_id: UUID, event_ids: list[Any]
    ) -> dict[tuple[Any, str | None], Any]:
        """Which of ``event_ids`` an incident of the rule holds already, open or not, for
        which scope, and which incident."""
        rows = await self.db.execute(
            select(
                IncidentEvent.event_id,
                IncidentEvent.incident_id,
                Incident.context["scope_key"].astext.label("scope_key"),
            )
            .join(Incident, IncidentEvent.incident_id == Incident.id)
            .where(Incident.rule_id == rule_id, _any_of(IncidentEvent.event_id, event_ids))
        )
        return {(row.event_id, row.scope_key): row.incident_id for row in rows.all()}

    async def _announce(self, organization_id: UUID, opened: list[UUID]) -> None:
        """Announce the incidents this pass ``opened``, then those earlier passes left,
        for :data:`ANNOUNCE_SECONDS`. Best effort: an incident stands whatever becomes of
        its announcement."""
        until = time.monotonic() + ANNOUNCE_SECONDS
        try:
            for incident_id in opened:
                await self._announce_one(incident_id, until)
            for incident_id in await self._take_left(organization_id):
                await self._announce_one(incident_id, until)
        except Exception as exc:
            if time_limit_in(exc):
                raise
            logger.exception("Incidents of %s could not be announced", organization_id)
            await self.db.rollback()

    async def _announce_one(self, incident_id: UUID, until: float) -> None:
        """Go on with an incident's announcement: the ``incident.created`` event one opened
        by hand has, and its rule's notification channels, which were stored and never
        used (E135).

        What was made is recorded after each message, so a pass that stops leaves only the
        rest to a later one (:meth:`_take_left`). Recorded at the end only, one slow mail
        server had the event published, and those reached mailed, every ten minutes."""
        from app.services.notification_helpers import dispatch_notifications

        found = (
            await self.db.execute(
                select(Incident, CorrelationRule.notification_channels)
                .outerjoin(CorrelationRule, Incident.rule_id == CorrelationRule.id)
                .where(Incident.id == incident_id)
                .execution_options(populate_existing=True)
            )
        ).one_or_none()
        state = (found[0].context or {}).get(ANNOUNCE_KEY) if found is not None else None
        if found is None or not isinstance(state, dict):
            return
        incident, channels = found
        state = dict(state)
        sent = [str(key) for key in state.get("sent") or []]
        severity = f"[{incident.severity.upper()}] "
        message = {
            "title": f"{severity}{incident.title}",
            "body": incident.description or incident.title,
            "organization_id": incident.organization_id,
            "site_id": incident.site_id,
            "severity": incident.severity,
            # Its title and description tell of every site: the bell of someone who may not
            # see them all said what the page keeps from them.
            "several_sites": notice_of_incident(incident, severity),
        }

        async def _send(config: dict[str, Any], only: list[str]) -> dict[str, str]:
            told: dict[str, str] = {}
            try:
                async with self.db.begin_nested():
                    await dispatch_notifications(
                        db=self.db,
                        channels_config=config,
                        skip=sent,
                        only=only,
                        outcomes=told,
                        **message,
                    )
            except Exception as exc:
                if time_limit_in(exc):
                    raise
                logger.exception("Incident %s: its notifications could not be sent", incident_id)
                await self.db.rollback()
                return {"": "failed"}
            return told

        if not state.get("event") and await publish_incident_event(
            "incident.created",
            incident,
            user_id=None,
            prior_status=None,
            event_id=str(uuid.uuid5(INCIDENT_EVENT_NAMESPACE, str(incident_id))),
        ):
            state["event"] = True
            await self._keep_announced(incident_id, state)
        # Whom it is still owed to: asked first, sending nothing. Then one message at a
        # time, but for the bell, which waits for no server.
        owed = await _send(channels, []) if channels else {}
        held = [key for key, outcome in owed.items() if outcome == "held"]
        # Nobody the bell names may see it: it is owed to nobody, and said once.
        unseen = [key for key, outcome in owed.items() if outcome == "unseen"]
        done = bool(state.get("event")) and len(held) + len(unseen) == len(owed)
        if unseen:
            sent += unseen
            state["sent"] = sent
            await self._keep_announced(incident_id, state)
        bell = [key for key in held if key.startswith("in_app:")]
        for keys in ([bell] if bell else []) + [[key] for key in held if key not in bell]:
            if time.monotonic() >= until:
                # Not a failure: the next pass goes on with it.
                state["after"] = 0
                await self._keep_announced(incident_id, state, hold=False)
                return
            name = keys[0].split(":", 1)[0]
            told = await _send({name: channels[name]}, keys)
            settled = [key for key in keys if told.get(key) in ("made", "handed")]
            done = done and len(settled) == len(keys)
            sent += settled
            state["sent"] = sent
            await self._keep_announced(incident_id, state)
        if done:
            await self._keep_announced(incident_id, None)

    async def _keep_announced(
        self, incident_id: UUID, state: dict[str, Any] | None, *, hold: bool = True
    ) -> None:
        """Record what of an incident's announcement is made, with the deliveries it
        wrote, and hold it for the rest; None: all of it is."""
        if state is None:
            context = Incident.context.op("-", return_type=JSONB)(literal(ANNOUNCE_KEY, Text))
        else:
            if hold:
                state["after"] = _announce_hold(int(state.get("attempts") or 0))
            context = Incident.context.op("||", return_type=JSONB)(
                literal({ANNOUNCE_KEY: state}, JSONB)
            )
        await self.db.execute(
            update(Incident)
            .where(Incident.id == incident_id, Incident.context.has_key(ANNOUNCE_KEY))
            .values(context=context)
            .execution_options(synchronize_session=False)
        )
        await self.db.commit()

    async def _take_left(self, organization_id: UUID) -> list[UUID]:
        """Take over the open incidents whose announcement an earlier pass left: its
        worker was restarted, its time ran out, or a message failed (E135). Each is held
        first, so two passes do not both go on with it; one opened over
        :data:`ANNOUNCE_GIVE_UP_SECONDS` ago is given up."""
        from types import SimpleNamespace

        from app.core.tenancy import tenant_filter

        owner = SimpleNamespace(organization_id=organization_id, is_site_limited=False)
        owing = (tenant_filter(Incident, owner), Incident.context.has_key(ANNOUNCE_KEY))
        is_open = Incident.status.in_(_OPEN_STATUSES)
        ended = await self.db.execute(
            update(Incident)
            .where(
                *owing,
                or_(
                    ~is_open,
                    Incident.opened_at <= func.now() - timedelta(seconds=ANNOUNCE_GIVE_UP_SECONDS),
                ),
            )
            .values(
                context=Incident.context.op("-", return_type=JSONB)(literal(ANNOUNCE_KEY, Text))
            )
            .returning(Incident.id, is_open)
            .execution_options(synchronize_session=False)
        )
        for incident_id, still_open in ended.all():
            if still_open:
                logger.error(
                    "Incident %s was not fully announced within %d hours; given up",
                    incident_id,
                    ANNOUNCE_GIVE_UP_SECONDS // 3600,
                )
        left = await self.db.scalars(
            select(Incident)
            .where(
                *owing,
                is_open,
                cast(Incident.context[ANNOUNCE_KEY]["after"].astext, Float)
                <= func.extract("epoch", func.now()),
            )
            .order_by(Incident.opened_at)
            .limit(ANNOUNCE_LEFT_LIMIT)
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
        taken: list[UUID] = []
        for incident in left.all():
            state = incident.context[ANNOUNCE_KEY]
            attempts = int(state.get("attempts") or 0) + 1
            held = {**state, "attempts": attempts, "after": _announce_hold(attempts)}
            incident.context = {**incident.context, ANNOUNCE_KEY: held}
            taken.append(incident.id)
        await self.db.commit()
        return taken

    async def auto_resolve_incidents(self, organization_id: UUID) -> int:
        """
        Auto-resolve incidents whose rules have auto_resolve_seconds set
        and no new events have arrived within that window, or within
        :data:`AUTO_RESOLVE_MIN_SECONDS` when that is longer.

        Judged by when the incident's newest event was linked to it. The events
        themselves are in the LogDB: joined here, on the main database, the query failed
        and no incident was ever resolved (E131).
        """
        now = datetime.now(UTC)
        # Held to the commit, as a correlation pass holds its rule: one adding an event
        # to an incident now is waited for by leaving the rule to the next run.
        held = await self.db.execute(
            select(CorrelationRule.id, CorrelationRule.auto_resolve_seconds)
            .where(
                CorrelationRule.organization_id == organization_id,
                CorrelationRule.auto_resolve_seconds.isnot(None),
            )
            .with_for_update(skip_locked=True, key_share=True)
        )
        limits = {row.id: row.auto_resolve_seconds for row in held.all()}
        if not limits:
            return 0
        last_event = (
            select(func.max(IncidentEvent.added_at))
            .where(IncidentEvent.incident_id == Incident.id)
            .correlate(Incident)
            .scalar_subquery()
        )
        rows = await self.db.execute(
            select(Incident, last_event)
            .where(
                Incident.rule_id.in_(list(limits)),
                Incident.status.in_(
                    [
                        IncidentStatus.OPEN.value,
                        IncidentStatus.INVESTIGATING.value,
                    ]
                ),
            )
            # One an operator is changing now is left to them.
            .with_for_update(of=Incident, skip_locked=True)
            .execution_options(populate_existing=True)
        )
        resolved: list[tuple[Incident, str]] = []
        for incident, last_added in rows.all():
            quiet = limits[incident.rule_id]
            if not quiet or last_added is None:
                continue
            # One resolved before and opened again by an operator: quiet since that
            # change, not since an event that was old already. The next pass resolved it
            # again, over the operator's notes (E972).
            since = last_added
            if incident.resolved_at is not None and incident.updated_at is not None:
                since = max(since, incident.updated_at)
            if (now - since).total_seconds() > max(quiet, AUTO_RESOLVE_MIN_SECONDS):
                resolved.append((incident, incident.status))
                incident.status = IncidentStatus.RESOLVED.value
                incident.resolved_at = now
                if not incident.resolution_notes:
                    incident.resolution_notes = "Auto-resolved: no new events within window"
        await self.db.commit()
        for incident, prior_status in resolved:
            await publish_incident_event(
                "incident.resolved", incident, user_id=None, prior_status=prior_status
            )
        return len(resolved)

    # ------------------------------------------------------------------
    # Stats
    # ------------------------------------------------------------------

    async def get_stats(self, organization_id: UUID, site_id: UUID | None = None) -> dict[str, Any]:
        now = datetime.now(UTC)
        day_ago = now - timedelta(hours=24)
        # narrow incident counts to the selected site when supplied.
        site_pred = [_incidents_at(site_id)] if site_id else []
        # (R5): constrain the incident aggregates to the caller's
        # per-user site grant (org-wide path). None = unrestricted/admin/background.
        _granted = reachable_site_ids(need="read")
        seen = _incidents_seen()
        if seen is not None:
            site_pred.append(seen)

        # CorrelationRule carries NO site_id column — its scope is a
        # free-text ``scope`` field, not a per-site grant dimension. So a
        # site-limited caller has no legitimate site-scoped view of the
        # rule-level aggregates; org-wide rule counts / top-firing rules would
        # leak sibling-site activity. Expose rule-level figures ONLY to
        # unrestricted callers (``_granted is None`` = super/org-admin/
        # background); return 0 / [] for a site-limited operator.
        _rule_level_allowed = _granted is None

        total_rules = (
            (
                await self.db.execute(
                    select(func.count()).where(CorrelationRule.organization_id == organization_id)
                )
            ).scalar_one()
            if _rule_level_allowed
            else 0
        )

        active_rules = (
            (
                await self.db.execute(
                    select(func.count()).where(
                        CorrelationRule.organization_id == organization_id,
                        CorrelationRule.status == CorrelationRuleStatus.ACTIVE.value,
                    )
                )
            ).scalar_one()
            if _rule_level_allowed
            else 0
        )

        open_incidents = (
            await self.db.execute(
                select(func.count()).where(
                    Incident.organization_id == organization_id,
                    Incident.status.in_(
                        [
                            IncidentStatus.OPEN.value,
                            IncidentStatus.INVESTIGATING.value,
                            IncidentStatus.MITIGATING.value,
                        ]
                    ),
                    *site_pred,
                )
            )
        ).scalar_one()

        incidents_24h = (
            await self.db.execute(
                select(func.count()).where(
                    Incident.organization_id == organization_id,
                    Incident.opened_at >= day_ago,
                    *site_pred,
                )
            )
        ).scalar_one()

        # Top firing rules — rule-level (no site dimension); see _rule_level_allowed.
        # Site-limited callers get an empty list rather than org-wide rule names.
        if _rule_level_allowed:
            top_rules_result = await self.db.execute(
                select(
                    CorrelationRule.id,
                    CorrelationRule.name,
                    CorrelationRule.fire_count,
                    CorrelationRule.last_fired_at,
                )
                .where(
                    CorrelationRule.organization_id == organization_id,
                    CorrelationRule.fire_count > 0,
                )
                .order_by(CorrelationRule.fire_count.desc())
                .limit(5)
            )
            top_rules = [
                {
                    "id": str(r.id),
                    "name": r.name,
                    "fire_count": r.fire_count,
                    "last_fired_at": r.last_fired_at.isoformat() if r.last_fired_at else None,
                }
                for r in top_rules_result.all()
            ]
        else:
            top_rules = []

        # events_correlated_last_24h is incident-derived: the SAME per-user site-grant
        # predicate (``site_pred``, computed above) the incident counts use, empty for
        # unrestricted callers. A site-limited one is told of their own sites' events
        # only, and with a site chosen everyone of that site's: an incident counted here
        # may hold those of others (E602).
        linked = (
            select(IncidentEvent.event_id)
            .join(Incident, IncidentEvent.incident_id == Incident.id)
            .where(
                Incident.organization_id == organization_id,
                IncidentEvent.added_at >= day_ago,
                *site_pred,
            )
        )
        counted_at = {site_id} if site_id else _granted
        if counted_at is None:
            events_24h = (
                await self.db.execute(select(func.count()).select_from(linked.subquery()))
            ).scalar_one()
        else:
            event_ids = list((await self.db.execute(linked)).scalars().all())
            theirs = (
                set(await self._events_seen(EventRecord.id, event_ids, counted_at))
                if event_ids
                else set()
            )
            events_24h = sum(event_id in theirs for event_id in event_ids)

        return {
            "total_rules": total_rules,
            "active_rules": active_rules,
            "open_incidents": open_incidents,
            "incidents_last_24h": incidents_24h,
            "events_correlated_last_24h": events_24h,
            "top_firing_rules": top_rules,
        }

    # ------------------------------------------------------------------
    # Internal Helpers
    # ------------------------------------------------------------------

    async def _scope_groups(
        self, rule: CorrelationRule, events: list[Any]
    ) -> list[tuple[str, UUID | None, list[Any]]]:
        """The events by the rule's scope boundary: each group's key, its site when it
        is one site's, and its events (in the order given)."""
        if rule.scope == "organization":
            return [(str(rule.organization_id), None, events)] if events else []
        groups_of = (
            await self._device_groups(rule.organization_id, events)
            if rule.scope == "device_group"
            else {}
        )
        grouped: dict[str, list[Any]] = {}
        sites: dict[str, set[UUID | None]] = {}
        for event in events:
            # A device's groups (E134: events were grouped by their correlation id, one
            # group an event). An event of a device in no group is grouped by its site.
            keys = groups_of.get(str((event.payload or {}).get("device_id"))) or [
                str(event.site_id) if event.site_id else "no-site"
            ]
            for key in keys:
                grouped.setdefault(key, []).append(event)
                sites.setdefault(key, set()).add(event.site_id)
        return [
            (key, next(iter(sites[key])) if len(sites[key]) == 1 else None, grouped[key])
            for key in sorted(grouped)
        ]

    async def _device_groups(
        self, organization_id: UUID, events: list[Any]
    ) -> dict[str, list[str]]:
        """The organization's device groups each event's device is a member of."""
        from types import SimpleNamespace

        from app.core.tenancy import tenant_filter
        from app.models.enterprise import DeviceGroup, DeviceGroupMembership

        device_ids: set[UUID] = set()
        for event in events:
            try:
                device_ids.add(UUID(str((event.payload or {}).get("device_id"))))
            except ValueError:
                continue
        if not device_ids:
            return {}
        owner = SimpleNamespace(organization_id=organization_id, is_site_limited=False)
        rows = await self.db.execute(
            select(DeviceGroupMembership.device_id, DeviceGroupMembership.group_id)
            .join(DeviceGroup, DeviceGroupMembership.group_id == DeviceGroup.id)
            .where(
                tenant_filter(DeviceGroup, owner),
                _any_of(DeviceGroupMembership.device_id, sorted(device_ids)),
            )
            .order_by(DeviceGroupMembership.group_id)
        )
        groups: dict[str, list[str]] = {}
        for device_id, group_id in rows.all():
            groups.setdefault(str(device_id), []).append(str(group_id))
        return groups

    def _match_windows(
        self,
        events: list[Any],
        patterns: list[dict[str, Any]],
        conditions: dict[str, Any] | None,
        window: timedelta,
        ends_from: datetime,
    ) -> list[Any]:
        """
        The events (given oldest first) of every window of ``window`` that ended at or
        after ``ends_from`` and satisfies ALL patterns, each event once: one that
        matches several patterns counts for each and is linked once (E133).

        The rule-level conditions choose the events that count at all. Applied after the
        counting, they left a rule that asks for five events firing on one (E140).
        """
        if not patterns:
            return []
        hits: list[tuple[Any, list[int]]] = []
        for event in events:
            if conditions and not self._payload_matches(event.payload, conditions):
                continue
            which = [i for i, p in enumerate(patterns) if self._pattern_matches(event, p)]
            if which:
                hits.append((event, which))
        needed = [max(int(pattern.get("min_count") or 1), 1) for pattern in patterns]
        counts = [0] * len(patterns)
        matched: list[Any] = []
        first = taken = 0
        for last, (event, which) in enumerate(hits):
            for i in which:
                counts[i] += 1
            while event.timestamp - hits[first][0].timestamp > window:
                for i in hits[first][1]:
                    counts[i] -= 1
                first += 1
            if event.timestamp >= ends_from and all(
                count >= least for count, least in zip(counts, needed, strict=True)
            ):
                matched.extend(hit for hit, _ in hits[max(first, taken) : last + 1])
                taken = last + 1
        return matched

    def _pattern_matches(self, event: Any, pattern: dict[str, Any]) -> bool:
        """Whether an event is one a pattern asks for."""
        if not fnmatch(event.event_type, pattern.get("event_type", "*")):
            return False
        category = pattern.get("category")
        actual = getattr(event.category, "value", event.category)
        if category and actual and actual != category:
            return False
        return self._payload_matches(event.payload, pattern.get("conditions") or {})

    def _payload_matches(self, payload: dict[str, Any], conditions: dict[str, Any]) -> bool:
        """Check if event payload matches JSONB conditions (simple key=value). An event
        without a payload says none of what a condition asks for: it matched them all
        (E140). A key the payload does not have is read as a path into it
        ("changes.status"), as an automation's condition is (E966)."""

        def value(key: str) -> Any:
            current: Any = payload or {}
            if key in current:
                return current[key]
            for part in key.split("."):
                if not isinstance(current, dict) or part not in current:
                    return None
                current = current[part]
            return current

        return all(value(key) == expected for key, expected in conditions.items())

    async def _open_incidents(
        self,
        organization_id: UUID,
        rule_id: UUID,
        scope_keys: list[str],
        *,
        hold: bool,
    ) -> dict[str, Incident]:
        """The rule's open incident for each of ``scope_keys`` that has one, the newest if
        there are several (two passes at once opened one each before they took turns). One
        being mitigated is open: a second one was opened beside it (E132). ``hold`` locks
        them to the end of the transaction. One read for all: with one a scope, a rule
        over 300 sites made 300, and an organization's rules outlasted the pass's time."""
        stmt = (
            select(Incident)
            .where(
                Incident.organization_id == organization_id,
                Incident.rule_id == rule_id,
                Incident.status.in_(_OPEN_STATUSES),
                Incident.context["scope_key"].astext == any_(literal(scope_keys, ARRAY(Text))),
            )
            .order_by(Incident.opened_at, Incident.id)
        )
        if hold:
            stmt = stmt.with_for_update().execution_options(populate_existing=True)
        rows = (await self.db.execute(stmt)).scalars()
        return {incident.context["scope_key"]: incident for incident in rows}

    def _link_events(self, incident: Incident, events: list[Any]) -> None:
        """Add events no incident of the rule holds to ``incident``."""
        for event in events:
            self.db.add(
                IncidentEvent(
                    incident_id=incident.id,
                    event_id=event.id,
                    matched_pattern=event.event_type,
                )
            )
        incident.event_count += len(events)
        devices = {
            str(e.payload["device_id"]) for e in events if (e.payload or {}).get("device_id")
        }
        incident.affected_devices = sorted({*(incident.affected_devices or []), *devices})
        context = incident.context or {}
        sites = dict(context.get(SITES_KEY) or {})
        for event in events:
            site = str(event.site_id) if event.site_id else ""
            sites[site] = sites.get(site, 0) + 1
        incident.context = {**context, SITES_KEY: sites}

    def _generate_title(self, rule: CorrelationRule, events: list[EventRecord]) -> str:
        """Generate a human-readable incident title."""
        event_types = list({e.event_type for e in events})
        if len(event_types) == 1:
            return f"[{rule.name}] {len(events)} {event_types[0]} events"
        return f"[{rule.name}] {len(events)} correlated events ({len(event_types)} types)"

    def _generate_description(self, rule: CorrelationRule, events: list[EventRecord]) -> str:
        """Generate an incident description from matched events."""
        type_counts = {}
        for e in events:
            type_counts[e.event_type] = type_counts.get(e.event_type, 0) + 1

        lines = [
            f"{_DESCRIBED}{rule.name}' fired.",
            f"Time window: {rule.time_window_seconds}s, Scope: {rule.scope}",
            "",
            "Event breakdown:",
        ]
        for et, count in sorted(type_counts.items(), key=lambda x: -x[1]):
            lines.append(f"  - {et}: {count} events")

        return "\n".join(lines)
