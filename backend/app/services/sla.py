# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - SLA Monitoring Service
======================================

Evaluates SLA policies against health scores and metrics,
detects breaches, tracks compliance over time.
"""

import logging
import math
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, NamedTuple
from uuid import UUID

from sqlalchemy import Text, and_, func, literal, or_, select, update
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import Event, EventCategory, EventPriority, get_event_bus
from app.core.site_access import site_ids_for_request
from app.core.task_time_limit import time_limit_in
from app.core.tenancy import tenant_filter
from app.models.enterprise import DeviceHealth, HealthStatus
from app.models.sla import (
    BREACH_UNTOLD_KEY,
    SLABreach,
    SLABreachSeverity,
    SLABreachStatus,
    SLAPolicy,
    SLAPolicyScope,
    SLAPolicyStatus,
    SLASnapshot,
)

if TYPE_CHECKING:
    from app.services.notification_helpers import SeveralSites

logger = logging.getLogger("freesdn.enterprise.sla")

#: How long the pass that found a breach has to tell of it before another one does.
_TELLING_SECONDS = 900
# How often the mails and the like of one breach are begun, should the pass be cut off.
_MOST_TRIES = 3


class _Notice(NamedTuple):
    """What to say of a breach once its pass is committed. ``mark`` is kept with a breach
    until everybody was told: ``since``, ``said`` (the event and the bell are done) and how
    often its mails and the like were begun (``tries``)."""

    breach: SLABreach
    event: Event | None
    message: dict[str, Any] | None = None
    mark: dict[str, Any] | None = None


#: What evaluation measures for each scope (``_gather_health_data``). A threshold
#: outside this was accepted and never evaluated: the policy showed no data for
#: ever, and site group, device group and SSID policies measure nothing at all
#: (lab, 2026-12-10).
MEASURED_THRESHOLDS: dict[str, frozenset[str]] = {
    "organization": frozenset({"health_score_min"}),
    "site": frozenset({"health_score_min"}),
    "camera": frozenset({"uptime_percent_min"}),
    "nvr": frozenset({"uptime_percent_min"}),
}


# The share of a window's camera snapshots that must carry a status (the recorder
# reported the channel) before uptime is measured over them: a window that saw only a
# few readings claims no compliance either way (gate 08).
CAMERA_UPTIME_MIN_OBSERVED_SHARE = 0.5


def _uptime(total: int, online: int, observed: int, *, devices: int) -> dict[str, Any]:
    """Camera or recorder availability over a window: uptime over the snapshots that
    saw a status (``observed_snapshots``), measured only once they are at least
    :data:`CAMERA_UPTIME_MIN_OBSERVED_SHARE` of all of them. ``total_snapshots`` and
    ``online_snapshots`` keep their meaning: every snapshot, and those seen online."""
    data: dict[str, Any] = {
        "total_snapshots": total,
        "online_snapshots": online,
        "observed_snapshots": observed,
        "total_devices": devices,
    }
    if observed and observed >= total * CAMERA_UPTIME_MIN_OBSERVED_SHARE:
        data["uptime_percent"] = float(online) / float(observed) * 100.0
    return data


def unmeasured_threshold_error(scope: str, thresholds: Any) -> str | None:
    """Why a policy of ``scope`` with ``thresholds`` would never be evaluated, or None."""
    if hasattr(thresholds, "model_dump"):
        thresholds = thresholds.model_dump(exclude_none=True)
    named = sorted(k for k, v in (thresholds or {}).items() if v is not None)
    measured = MEASURED_THRESHOLDS.get(scope)
    if not measured:
        return (
            f"{scope} policies are not measured yet. Use an organization or site policy "
            "(health score) or a camera or NVR policy (uptime)."
        )
    allowed = ", ".join(sorted(measured))
    article = "an" if scope[:1] in "aeiou" else "a"
    if not named:
        return f"Set a threshold: {article} {scope} policy measures {allowed}."
    unmeasured = [k for k in named if k not in measured]
    if unmeasured:
        return (
            f"{article.capitalize()} {scope} policy measures {allowed}; {', '.join(unmeasured)} "
            "is not measured for it yet."
        )
    return None


class SLAMonitoringService:
    """Manages SLA policies, evaluates compliance, and tracks breaches."""

    def __init__(self, db: AsyncSession):
        self.db = db
        self._owed: list[_Notice] = []

    # ------------------------------------------------------------------
    # Per-user site grant
    # ------------------------------------------------------------------

    @staticmethod
    def _policy_grant_predicate(
        current_user: Any | None = None, *, site_id: UUID | None = None
    ) -> Any | None:
        """Predicate restricting site-scoped policies to the caller's grants
        (``site_id``: to that one site, see :meth:`_policies_of_site`).

        Returns ``None`` (no restriction) for unrestricted callers / system
        context. Otherwise it confines a site-limited caller to the
        policy scopes whose OWNING SITE is granted: ``site`` (scope_id is the
        site), and ``device_group`` / ``camera`` / ``nvr`` (whose owning site is
        resolved via a subquery on the resource's ``site_id``). Genuinely
        org-wide scopes with no single owning site (``organization``, ``ssid``)
        stay visible to org members. ``site_group`` spans multiple sites and may
        include siblings, so it is NOT visible to a site-limited caller (fail
        closed). The previous ``scope != site`` arm wrongly admitted every
        non-site scope, leaking sibling-site device_group/camera/nvr policies.

        Reads the request-scoped contextvar when ``current_user`` is omitted,
        so the periodic Celery evaluator (no request user) stays a no-op.
        """
        ids = {site_id} if site_id is not None else site_ids_for_request(current_user)
        if ids is None:
            return None
        granted = list(ids)
        if not granted:
            # site-limited caller with no grants -> see nothing site-derived.
            return SLAPolicy.scope.in_([SLAPolicyScope.ORGANIZATION.value, "ssid"])

        from app.models.enterprise import DeviceGroup
        from app.modules.cameras.models import NVR, Camera

        return or_(
            # org-wide scopes (no single owning site): visible to org members.
            SLAPolicy.scope.in_([SLAPolicyScope.ORGANIZATION.value, "ssid"]),
            # site-anchored scopes: confine to the caller's granted sites.
            and_(
                SLAPolicy.scope == SLAPolicyScope.SITE.value,
                SLAPolicy.scope_id.in_(granted),
            ),
            and_(
                SLAPolicy.scope == "device_group",
                SLAPolicy.scope_id.in_(
                    select(DeviceGroup.id).where(DeviceGroup.site_id.in_(granted))
                ),
            ),
            and_(
                SLAPolicy.scope == "camera",
                SLAPolicy.scope_id.in_(select(Camera.id).where(Camera.site_id.in_(granted))),
            ),
            and_(
                SLAPolicy.scope == "nvr",
                SLAPolicy.scope_id.in_(select(NVR.id).where(NVR.site_id.in_(granted))),
            ),
        )

    async def told_sites(self, policy: SLAPolicy, title: str) -> "SeveralSites | None":
        """Whose bell a notice of ``policy`` reaches: those who may see the policy, by the
        rule above; None: everyone, as the policy is the whole organization's."""
        from app.models.enterprise import DeviceGroup
        from app.modules.cameras.models import NVR, Camera
        from app.services.notification_helpers import SeveralSites

        if policy.scope in (SLAPolicyScope.ORGANIZATION.value, "ssid"):
            return None
        owners: dict[str, Any] = {
            "device_group": select(DeviceGroup.site_id).where(DeviceGroup.id == policy.scope_id),
            "camera": select(Camera.site_id).where(
                Camera.id == policy.scope_id, Camera.deleted_at.is_(None)
            ),
            "nvr": select(NVR.site_id).where(NVR.id == policy.scope_id, NVR.deleted_at.is_(None)),
        }
        site_id: UUID | None = None
        if policy.scope == SLAPolicyScope.SITE.value:
            site_id = policy.scope_id
        elif policy.scope in owners:
            site_id = await self.db.scalar(owners[policy.scope])
        # Of a site that cannot be told, only those who may see all of them.
        sites: frozenset[UUID] = frozenset({site_id}) if site_id else frozenset()
        return SeveralSites(sites, title, title)

    def _policies_of_site(self, site_id: UUID) -> Any:
        """The page's site filter: the policies whose owning site it is, and the org-wide
        ones. By the same rule as a grant for that one site: the filter had one of its
        own that knew only the organization and site scopes, so camera and recorder
        policies vanished as soon as a site was chosen (E138)."""
        return self._policy_grant_predicate(site_id=site_id)

    # ------------------------------------------------------------------
    # Policy CRUD
    # ------------------------------------------------------------------

    async def list_policies(
        self,
        organization_id: UUID,
        status: str | None = None,
        scope: str | None = None,
        site_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
        current_user: Any | None = None,
    ) -> tuple[list[SLAPolicy], int]:
        stmt = select(SLAPolicy).where(SLAPolicy.organization_id == organization_id)
        if status:
            stmt = stmt.where(SLAPolicy.status == status)
        if scope:
            stmt = stmt.where(SLAPolicy.scope == scope)
        grant = self._policy_grant_predicate(current_user)
        if grant is not None:
            stmt = stmt.where(grant)
        if site_id:
            stmt = stmt.where(self._policies_of_site(site_id))
        stmt = stmt.order_by(SLAPolicy.created_at.desc())

        count_stmt = select(func.count()).select_from(stmt.subquery())
        total = (await self.db.execute(count_stmt)).scalar_one()
        result = await self.db.execute(stmt.offset(offset).limit(limit))
        return list(result.scalars().all()), total

    async def get_policy(self, policy_id: UUID) -> SLAPolicy | None:
        result = await self.db.execute(select(SLAPolicy).where(SLAPolicy.id == policy_id))
        return result.scalar_one_or_none()

    async def create_policy(
        self,
        organization_id: UUID,
        data: dict[str, Any],
        created_by: UUID | None = None,
    ) -> SLAPolicy:
        # Convert SLAThresholds model to dict if needed
        thresholds = data.get("thresholds", {})
        if hasattr(thresholds, "model_dump"):
            data["thresholds"] = thresholds.model_dump(exclude_none=True)

        policy = SLAPolicy(
            organization_id=organization_id,
            created_by=created_by,
            **data,
        )
        self.db.add(policy)
        await self.db.flush()
        return policy

    async def update_policy(
        self, policy_id: UUID, data: dict[str, Any], updated_by: UUID | None = None
    ) -> SLAPolicy | None:
        policy = await self.get_policy(policy_id)
        if not policy:
            return None

        thresholds = data.get("thresholds")
        if thresholds and hasattr(thresholds, "model_dump"):
            data["thresholds"] = thresholds.model_dump(exclude_none=True)

        reset_observation = any(
            key in data and data[key] is not None and data[key] != getattr(policy, key)
            for key in (
                "status",
                "thresholds",
                "scope",
                "scope_id",
                "breach_after_consecutive",
                "evaluation_window_minutes",
            )
        )
        for key, value in data.items():
            if value is not None:
                setattr(policy, key, value)
        if reset_observation:
            policy.current_compliance_percent = None
            policy.last_evaluated_at = None
        if updated_by is not None:
            policy.updated_by = updated_by
        await self.db.flush()
        # The flush of a changed row expires its onupdate ``updated_at``; the endpoint
        # builds its response after commit and the lazy load answered 500 after
        # saving (lab, 2026-12-10). Load it back here.
        await self.db.refresh(policy)
        return policy

    async def delete_policy(self, policy_id: UUID) -> bool:
        policy = await self.get_policy(policy_id)
        if not policy:
            return False
        await self.db.delete(policy)
        await self.db.flush()
        return True

    # ------------------------------------------------------------------
    # Breach Management
    # ------------------------------------------------------------------

    async def list_breaches(
        self,
        organization_id: UUID,
        policy_id: UUID | None = None,
        status: str | None = None,
        site_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
        current_user: Any | None = None,
    ) -> tuple[list[SLABreach], int]:
        stmt = select(SLABreach).where(SLABreach.organization_id == organization_id)
        if policy_id:
            stmt = stmt.where(SLABreach.policy_id == policy_id)
        if status:
            stmt = stmt.where(SLABreach.status == status)
        if site_id and not policy_id:
            # Filter breaches whose policy belongs to this site or is org-wide
            # Skip when policy_id is provided — caller already scoped to a specific policy
            stmt = stmt.join(SLAPolicy, SLABreach.policy_id == SLAPolicy.id).where(
                self._policies_of_site(site_id)
            )
        # Per-user site grant: a site-limited caller may only see breaches whose
        # owning policy is org-level or anchored to a granted site. Constrain
        # ``policy_id`` to an accessible-policy subquery rather than a join, so
        # the predicate composes whether or not the site_id-join above ran.
        grant = self._policy_grant_predicate(current_user)
        if grant is not None:
            accessible_policies = (
                select(SLAPolicy.id)
                .where(SLAPolicy.organization_id == organization_id)
                .where(grant)
                .scalar_subquery()
            )
            stmt = stmt.where(SLABreach.policy_id.in_(accessible_policies))
        stmt = stmt.order_by(SLABreach.started_at.desc())

        count_stmt = select(func.count()).select_from(stmt.subquery())
        total = (await self.db.execute(count_stmt)).scalar_one()
        result = await self.db.execute(stmt.offset(offset).limit(limit))
        return list(result.scalars().all()), total

    async def acknowledge_breach(
        self,
        breach_id: UUID,
        user_id: UUID,
        notes: str | None = None,
        organization_id: UUID | None = None,
    ) -> SLABreach | None:
        conditions = [SLABreach.id == breach_id]
        if organization_id:
            conditions.append(SLABreach.organization_id == organization_id)
        result = await self.db.execute(select(SLABreach).where(*conditions))
        breach = result.scalar_one_or_none()
        if not breach:
            return None
        if breach.status == SLABreachStatus.RESOLVED.value:
            return breach

        breach.status = SLABreachStatus.ACKNOWLEDGED.value
        breach.acknowledged_at = datetime.now(UTC)
        breach.acknowledged_by = user_id
        if notes:
            breach.notes = notes
        await self.db.flush()
        return breach

    # ------------------------------------------------------------------
    # Compliance Evaluation
    # ------------------------------------------------------------------

    async def evaluate_all_policies(
        self,
        organization_id: UUID,
        current_user: Any | None = None,
    ) -> dict[str, Any]:
        """
        Evaluate all active SLA policies for an organization.

        For each policy:
          1. Gather relevant health scores based on scope
          2. Check each threshold
          3. Create/resolve breaches as needed
          4. Record compliance snapshot

        Per-user site grant: when triggered from a request by a site-limited
        operator, the evaluation (which mutates breaches + snapshots and fires
        notifications) must NOT fan out to sibling-site policies. Constrain the
        evaluated set to accessible policies. The periodic Celery evaluator runs
        in background context (no request user) → ``_policy_grant_predicate``
        returns ``None`` and the full org set is evaluated, unchanged.
        """
        now = datetime.now(UTC)

        stmt = select(SLAPolicy).where(
            SLAPolicy.organization_id == organization_id,
            SLAPolicy.status == SLAPolicyStatus.ACTIVE.value,
        )
        grant = self._policy_grant_predicate(current_user)
        if grant is not None:
            stmt = stmt.where(grant)
        # The scheduler and an operator may evaluate the same organization.
        # Keep each policy's read/update/create sequence in one transaction;
        # a concurrent pass skips policies already being evaluated.
        stmt = stmt.order_by(SLAPolicy.id).with_for_update(skip_locked=True)
        result = await self.db.execute(stmt.execution_options(populate_existing=True))
        policies = list(result.scalars().all())

        evaluated = 0
        breaches_created = 0
        breaches_resolved = await self._close_unwatched_breaches(organization_id, grant, now)
        gone = await self._without_subject(policies)

        for policy in policies:
            if policy.id in gone:
                policy.current_compliance_percent = None
                continue
            eval_result = await self._evaluate_policy(policy, now)
            evaluated += 1
            breaches_created += eval_result.get("breaches_created", 0)
            breaches_resolved += eval_result.get("breaches_resolved", 0)

        await self.db.commit()
        await self._tell()

        return {
            "policies_evaluated": evaluated,
            "breaches_created": breaches_created,
            "breaches_resolved": breaches_resolved,
        }

    async def _close_unwatched_breaches(
        self, organization_id: UUID, grant: Any | None, now: datetime
    ) -> int:
        """Close the open breaches nothing measures any more: their policy was disabled,
        or no longer has their threshold. Only an evaluation closes a breach, and these
        get none, so they stood as active for ever (E138)."""
        stmt = (
            select(SLABreach, SLAPolicy)
            .join(SLAPolicy, SLABreach.policy_id == SLAPolicy.id)
            .where(
                tenant_filter(
                    SLAPolicy,
                    SimpleNamespace(organization_id=organization_id, is_site_limited=False),
                ),
                SLABreach.status.in_(
                    [SLABreachStatus.ACTIVE.value, SLABreachStatus.ACKNOWLEDGED.value]
                ),
            )
            .order_by(SLABreach.id)
            .with_for_update(of=SLABreach, skip_locked=True)
        )
        if grant is not None:
            stmt = stmt.where(grant)
        rows = (await self.db.execute(stmt.execution_options(populate_existing=True))).all()
        gone = await self._without_subject([policy for _breach, policy in rows])
        closed = 0
        for breach, policy in rows:
            if policy.status != SLAPolicyStatus.ACTIVE.value:
                why = "Closed: the policy is no longer active."
            elif policy.id in gone:
                why = "Closed: what the policy watched was deleted."
            elif (policy.thresholds or {}).get(breach.violated_metric) is None:
                why = "Closed: the policy no longer has this threshold."
            else:
                continue
            breach.notes = f"{breach.notes}\n{why}" if breach.notes else why
            await self._resolve_breach(policy, breach, now)
            closed += 1
        if closed:
            await self.db.flush()
        return closed

    async def _without_subject(self, policies: list[SLAPolicy]) -> set[UUID]:
        """The policies whose site, camera, recorder or device group was deleted. Nothing is
        measured for them again, so a breach stood as active for ever, and the last hour of
        a deleted camera's readings could still open one (E1403)."""
        from app.models.core import Site
        from app.models.enterprise import DeviceGroup
        from app.modules.cameras.models import NVR, Camera

        there: dict[str, Any] = {
            SLAPolicyScope.SITE.value: select(Site.id).where(Site.deleted_at.is_(None)),
            SLAPolicyScope.CAMERA.value: select(Camera.id).where(Camera.deleted_at.is_(None)),
            SLAPolicyScope.NVR.value: select(NVR.id).where(NVR.deleted_at.is_(None)),
            SLAPolicyScope.DEVICE_GROUP.value: select(DeviceGroup.id),
        }
        gone: set[UUID] = set()
        for scope, live in there.items():
            asked = {p.id: p.scope_id for p in policies if p.scope == scope and p.scope_id}
            if asked:
                column = live.selected_columns[0]
                found = await self.db.scalars(live.where(column.in_(set(asked.values()))))
                still = set(found.all())
                gone |= {policy for policy, subject in asked.items() if subject not in still}
        return gone

    async def _resolve_breach(self, policy: SLAPolicy, breach: SLABreach, now: datetime) -> None:
        """Mark a breach resolved and say so on the event bus."""
        breach.status = SLABreachStatus.RESOLVED.value
        breach.resolved_at = now
        breach.duration_minutes = int((now - breach.started_at).total_seconds() / 60)
        if BREACH_UNTOLD_KEY in (breach.context or {}):
            # It is over: nobody needs a late mail that it began.
            breach.context = self._unmarked(breach)

        self._owed.append(
            _Notice(
                breach,
                Event(
                    event_type="sla.breach.resolved",
                    category=EventCategory.SYSTEM,
                    priority=EventPriority.NORMAL,
                    organization_id=str(policy.organization_id),
                    payload={
                        "policy_id": str(policy.id),
                        "policy_name": policy.name,
                        "violated_metric": breach.violated_metric,
                        "duration_minutes": breach.duration_minutes,
                        "organization_id": str(policy.organization_id),
                    },
                ),
            )
        )

    async def _owe_breach(self, policy: SLAPolicy, breach: SLABreach) -> None:
        """``breach`` is told of once this pass is committed (:meth:`_tell`). Until then it
        carries a mark: a pass cut off in between leaves it, and a later one tells."""
        old = (breach.context or {}).get(BREACH_UNTOLD_KEY) or {"said": False, "tries": 0}
        mark = {**old, "since": datetime.now(UTC).timestamp()}
        if mark["tries"] >= _MOST_TRIES:
            logger.error(
                "SLA breach %s: its messages were cut off %d times", breach.id, mark["tries"]
            )
            breach.context = self._unmarked(breach)
            return
        breach.context = {**(breach.context or {}), BREACH_UNTOLD_KEY: mark}
        metric, deviation = breach.violated_metric, breach.deviation_percent
        message: dict[str, Any] | None = None
        if policy.notification_channels:
            title = f"SLA Breach: {policy.name} - {metric}"
            message = {
                "channels_config": policy.notification_channels,
                "title": title,
                "body": (
                    f"SLA policy '{policy.name}' breached on {metric}. "
                    f"Threshold: {breach.threshold_value}, Actual: {breach.actual_value} "
                    f"(deviation: {round(deviation, 1)}%)"
                ),
                "organization_id": policy.organization_id,
                "severity": breach.severity,
                "several_sites": await self.told_sites(policy, title),
            }
        event = Event(
            event_type="sla.breach.created",
            category=EventCategory.SYSTEM,
            priority=EventPriority.HIGH,
            # Webhooks, automation and the live updates read the owner here, never in
            # the payload (E122).
            organization_id=str(policy.organization_id),
            payload={
                "policy_id": str(policy.id),
                "policy_name": policy.name,
                "severity": breach.severity,
                "violated_metric": metric,
                "threshold_value": breach.threshold_value,
                "actual_value": breach.actual_value,
                "deviation_percent": deviation,
                "organization_id": str(policy.organization_id),
            },
        )
        self._owed.append(_Notice(breach, None if mark["said"] else event, message, mark))

    @staticmethod
    def _unmarked(breach: SLABreach) -> dict[str, Any]:
        return {k: v for k, v in (breach.context or {}).items() if k != BREACH_UNTOLD_KEY}

    async def _tell(self) -> None:
        """Send what this pass found, now that it is committed. Sent during the pass, a
        pass that failed afterwards kept no breach, and the next one told everybody of the
        same again.

        The events and the bell go first, for all. A mail server that does not answer can
        use up the time of the pass: each try is counted before it begins, the breach
        tried least goes first, and after ``_MOST_TRIES`` it is left."""
        owed, self._owed = self._owed, []
        slow: list[tuple[Any, dict[str, Any], dict[str, Any]]] = []
        # Ids are read before any savepoint: one rolled back expires what it touched.
        for breach_id, notice in [(notice.breach.id, notice) for notice in owed]:
            if notice.event is not None:
                try:
                    await get_event_bus().publish(notice.event)
                except Exception as e:
                    logger.error("Failed to publish %s event: %s", notice.event.event_type, e)
            if notice.mark is None:
                continue
            message = notice.message or {"channels_config": {}}
            bell = {k: v for k, v in message["channels_config"].items() if k == "in_app"}
            rest = {k: v for k, v in message["channels_config"].items() if k != "in_app"}
            if bell and not notice.mark["said"]:
                await self._send({**message, "channels_config": bell})
            said = {**notice.mark, "said": True}
            await self._mark(breach_id, said if rest else None)
            if rest:
                slow.append((breach_id, said, {**message, "channels_config": rest}))
        for breach_id, mark, message in sorted(slow, key=lambda one: one[1]["tries"]):
            begun = {**mark, "tries": mark["tries"] + 1, "since": datetime.now(UTC).timestamp()}
            await self._mark(breach_id, begun)
            await self._send(message)
            await self._mark(breach_id, None)

    async def _send(self, message: dict[str, Any]) -> None:
        from app.services.notification_helpers import dispatch_notifications

        try:
            async with self.db.begin_nested():
                await dispatch_notifications(db=self.db, **message)
        except Exception as e:
            if time_limit_in(e):
                raise
            logger.error("Failed to dispatch SLA breach notifications: %s", e)

    async def _mark(self, breach_id: Any, mark: dict[str, Any] | None) -> None:
        """Keep how far the telling of this breach is, or that it is done (None)."""
        context: Any = SLABreach.context.op("-", return_type=JSONB)(
            literal(BREACH_UNTOLD_KEY, Text)
        )
        if mark is not None:
            context = SLABreach.context.op("||", return_type=JSONB)(
                literal({BREACH_UNTOLD_KEY: mark}, JSONB)
            )
        await self.db.execute(
            update(SLABreach)
            .where(SLABreach.id == breach_id)
            .values(context=context)
            .execution_options(synchronize_session=False)
        )
        await self.db.commit()

    async def _evaluate_policy(self, policy: SLAPolicy, now: datetime) -> dict[str, Any]:
        """Evaluate a single SLA policy against current metrics."""
        thresholds = {
            key: value for key, value in (policy.thresholds or {}).items() if value is not None
        }
        previous_evaluated_at = policy.last_evaluated_at
        previous_compliance = policy.current_compliance_percent
        # An evaluation attempt is not evidence of compliance. Clear stale
        # current values even when no configured target can be measured.
        policy.current_compliance_percent = None
        policy.last_evaluated_at = now
        if not thresholds:
            return {"breaches_created": 0, "breaches_resolved": 0}

        # Gather health data based on scope
        health_data = await self._gather_health_data(policy)

        if not health_data:
            return {"breaches_created": 0, "breaches_resolved": 0}

        required = max(1, min(policy.breach_after_consecutive or 1, 100))
        observations = {key: self._extract_metric(health_data, key) for key in thresholds}
        complete_observation = all(value is not None for value in observations.values())
        previous_metrics: dict[str, Any] = {}
        # A numeric snapshot exists only for a complete observation. Match the
        # previous attempt exactly so missing/partial passes break the sequence.
        # Legacy snapshots lack counter metadata and start a fresh sequence.
        if (
            required > 1
            and complete_observation
            and previous_compliance is not None
            and previous_evaluated_at is not None
        ):
            previous = await self.db.execute(
                select(SLASnapshot.metrics)
                .where(
                    SLASnapshot.policy_id == policy.id,
                    SLASnapshot.recorded_at == previous_evaluated_at,
                )
                .order_by(SLASnapshot.id)
                .limit(1)
            )
            previous_metrics = previous.scalar_one_or_none() or {}

        # A policy that was evaluated and had no value so far starts with this one: it is
        # no breach yet. The devices a controller reports have a health score since 27.01,
        # and each of their sites below its target was a breach at the first evaluation.
        baseline = False
        if (
            complete_observation
            and previous_evaluated_at is not None
            and previous_compliance is None
        ):
            measured = select(SLASnapshot.id).where(SLASnapshot.policy_id == policy.id).limit(1)
            baseline = (await self.db.execute(measured)).scalar_one_or_none() is None

        breaches_created = 0
        breaches_resolved = 0
        metrics_snapshot = {}
        any_breach = False
        breached_metric_count = 0

        # Acknowledged incidents remain unresolved. Keep every matching row
        # so historical duplicates also recover; do not silently discard one.
        _active_rows = await self.db.execute(
            select(SLABreach).where(
                SLABreach.policy_id == policy.id,
                SLABreach.status.in_(
                    [SLABreachStatus.ACTIVE.value, SLABreachStatus.ACKNOWLEDGED.value]
                ),
            )
        )
        active_breaches: dict[str, list[SLABreach]] = {}
        for breach_row in _active_rows.scalars():
            active_breaches.setdefault(breach_row.violated_metric, []).append(breach_row)

        # Evaluate each threshold
        for metric_name, threshold_value in thresholds.items():
            if threshold_value is None:
                continue

            actual_value = observations[metric_name]
            if actual_value is None:
                continue

            metrics_snapshot[metric_name] = {
                "threshold": threshold_value,
                "actual": actual_value,
            }

            is_violated = self._is_threshold_violated(metric_name, threshold_value, actual_value)
            consecutive = 0
            if is_violated:
                previous_metric = previous_metrics.get(metric_name, {})
                prior_count = previous_metric.get("consecutive_violations", 0)
                if (
                    previous_metric.get("threshold") != threshold_value
                    or previous_metric.get("required_consecutive") != required
                    or type(prior_count) is not int
                    or prior_count < 0
                ):
                    prior_count = 0
                consecutive = 0 if baseline else min(required, prior_count + 1)
            metrics_snapshot[metric_name]["consecutive_violations"] = consecutive
            metrics_snapshot[metric_name]["required_consecutive"] = required

            if is_violated:
                breached_metric_count += 1
                deviation = abs(actual_value - threshold_value) / max(threshold_value, 0.01) * 100

                # Check for existing active breach on this metric (fetched once)
                existing_breaches = active_breaches.get(metric_name, [])
                if not existing_breaches and consecutive < required:
                    continue
                any_breach = True

                if not existing_breaches:
                    severity = (
                        SLABreachSeverity.CRITICAL.value
                        if deviation > 20
                        else SLABreachSeverity.WARNING.value
                    )
                    breach = SLABreach(
                        policy_id=policy.id,
                        organization_id=policy.organization_id,
                        severity=severity,
                        violated_metric=metric_name,
                        threshold_value=threshold_value,
                        actual_value=actual_value,
                        deviation_percent=round(deviation, 2),
                        context={
                            "scope": policy.scope,
                            "scope_id": str(policy.scope_id) if policy.scope_id else None,
                            "all_metrics": metrics_snapshot,
                        },
                    )
                    self.db.add(breach)
                    active_breaches[metric_name] = [breach]
                    breaches_created += 1

                    await self._owe_breach(policy, breach)
                else:
                    for existing_breach in existing_breaches:
                        existing_breach.actual_value = actual_value
                        existing_breach.deviation_percent = round(deviation, 2)
                        mark = (existing_breach.context or {}).get(BREACH_UNTOLD_KEY)
                        if mark and now.timestamp() - mark["since"] > _TELLING_SECONDS:
                            # The pass that found it was cut off before it told anybody.
                            await self._owe_breach(policy, existing_breach)
            else:
                # Metric is compliant — resolve any active breach (fetched once)
                for existing_breach in active_breaches.get(metric_name, []):
                    await self._resolve_breach(policy, existing_breach, now)
                    breaches_resolved += 1

        # Breaches from measured targets still matter when other targets are
        # unavailable. Missing targets are neither successes nor recoveries;
        # do not manufacture a whole-policy percentage or numeric snapshot.
        if len(metrics_snapshot) != len(thresholds):
            return {
                "breaches_created": breaches_created,
                "breaches_resolved": breaches_resolved,
            }
        total_metrics = len(thresholds)
        compliant_metrics = total_metrics - breached_metric_count
        compliance_pct = compliant_metrics / total_metrics * 100

        # Update policy stats
        policy.current_compliance_percent = round(compliance_pct, 2)
        policy.last_evaluated_at = now

        # Record snapshot
        self.db.add(
            SLASnapshot(
                policy_id=policy.id,
                recorded_at=now,
                compliance_percent=round(compliance_pct, 2),
                metrics=metrics_snapshot,
                in_breach=any_breach,
            )
        )

        return {
            "breaches_created": breaches_created,
            "breaches_resolved": breaches_resolved,
        }

    async def _gather_health_data(self, policy: SLAPolicy) -> dict[str, Any]:
        """Gather aggregated health metrics based on policy scope."""
        if policy.scope == SLAPolicyScope.SITE.value and policy.scope_id:
            # Average health for all devices in this site
            result = await self.db.execute(
                select(
                    func.avg(DeviceHealth.measured_score),
                    func.count(DeviceHealth.id),
                    func.count().filter(DeviceHealth.health_status == HealthStatus.HEALTHY.value),
                    func.count().filter(DeviceHealth.health_status == HealthStatus.CRITICAL.value),
                ).where(
                    DeviceHealth.site_id == policy.scope_id,
                    DeviceHealth.organization_id == policy.organization_id,
                )
            )
            row = result.one_or_none()
            if row is None or row[0] is None:
                return {}
            return {
                "avg_health_score": float(row[0]),
                "total_devices": row[1],
                "healthy_count": row[2],
                "critical_count": row[3],
            }

        elif policy.scope == SLAPolicyScope.ORGANIZATION.value:
            result = await self.db.execute(
                select(
                    func.avg(DeviceHealth.measured_score),
                    func.count(DeviceHealth.id),
                ).where(DeviceHealth.organization_id == policy.organization_id)
            )
            row = result.one_or_none()
            if row is None or row[0] is None:
                return {}
            return {
                "avg_health_score": float(row[0]),
                "total_devices": row[1],
            }

        elif policy.scope == SLAPolicyScope.CAMERA.value and policy.scope_id:
            # Real availability uptime from CameraHealthSnapshot.is_online over
            # the policy's evaluation window (the snapshots are written every
            # 60s by the poll_camera_health task). uptime% = online/observed: a
            # snapshot whose recorder did not report the channel (null) is neither.
            from app.modules.cameras.models import CameraHealthSnapshot

            window = policy.evaluation_window_minutes or 60
            since = datetime.now(UTC) - timedelta(minutes=window)
            result = await self.db.execute(
                select(
                    func.count(CameraHealthSnapshot.id),
                    func.count().filter(CameraHealthSnapshot.is_online.is_(True)),
                    func.count().filter(CameraHealthSnapshot.is_online.is_not(None)),
                ).where(
                    CameraHealthSnapshot.camera_id == policy.scope_id,
                    # Re-assert tenancy independently of the create-time scope
                    # check — index-backed, zero behaviour change.
                    CameraHealthSnapshot.organization_id == policy.organization_id,
                    CameraHealthSnapshot.captured_at >= since,
                )
            )
            row = result.one_or_none()
            total = row[0] if row else 0
            if row is None or not total:
                return {}
            return _uptime(total, row[1] or 0, row[2] or 0, devices=1)

        elif policy.scope == SLAPolicyScope.NVR.value and policy.scope_id:
            # All cameras on one NVR: join snapshots through Camera.nvr_id
            # (CameraHealthSnapshot has no nvr_id of its own).
            from app.modules.cameras.models import Camera, CameraHealthSnapshot

            window = policy.evaluation_window_minutes or 60
            since = datetime.now(UTC) - timedelta(minutes=window)
            result = await self.db.execute(
                select(
                    func.count(CameraHealthSnapshot.id),
                    func.count().filter(CameraHealthSnapshot.is_online.is_(True)),
                    func.count(func.distinct(CameraHealthSnapshot.camera_id)),
                    func.count().filter(CameraHealthSnapshot.is_online.is_not(None)),
                )
                .select_from(CameraHealthSnapshot)
                .join(Camera, Camera.id == CameraHealthSnapshot.camera_id)
                .where(
                    Camera.nvr_id == policy.scope_id,
                    Camera.organization_id == policy.organization_id,
                    CameraHealthSnapshot.captured_at >= since,
                )
            )
            row = result.one_or_none()
            total = row[0] if row else 0
            if row is None or not total:
                return {}
            return _uptime(total, row[1] or 0, row[3] or 0, devices=row[2] or 0)

        # Fallback — org-wide
        return {}

    def _extract_metric(self, health_data: dict[str, Any], metric_name: str) -> float | None:
        """Extract a metric value from health data for threshold comparison."""
        metric_map = {
            "health_score_min": "avg_health_score",
            "uptime_percent_min": "uptime_percent",
            "latency_ms_max": "avg_latency_ms",
            "packet_loss_percent_max": "avg_packet_loss",
            "client_satisfaction_min": "client_satisfaction",
            "error_rate_max": "error_rate",
        }
        key = metric_map.get(metric_name, metric_name)
        value = health_data.get(key)
        if value is None:
            return None
        measured = float(value)
        return measured if math.isfinite(measured) else None

    def _is_threshold_violated(self, metric_name: str, threshold: float, actual: float) -> bool:
        """Check if a metric violates its threshold (min or max)."""
        if metric_name.endswith("_min"):
            return actual < threshold
        elif metric_name.endswith("_max"):
            return actual > threshold
        return False

    async def _find_active_breach(self, policy_id: UUID, metric: str) -> SLABreach | None:
        result = await self.db.execute(
            select(SLABreach)
            .where(
                SLABreach.policy_id == policy_id,
                SLABreach.violated_metric == metric,
                SLABreach.status.in_(
                    [SLABreachStatus.ACTIVE.value, SLABreachStatus.ACKNOWLEDGED.value]
                ),
            )
            .order_by(SLABreach.started_at, SLABreach.id)
            .limit(1)
        )
        return result.scalar_one_or_none()

    # ------------------------------------------------------------------
    # Compliance Summary
    # ------------------------------------------------------------------

    async def get_compliance_summary(
        self,
        organization_id: UUID,
        site_id: UUID | None = None,
        current_user: Any | None = None,
    ) -> dict[str, Any]:
        """Get org-wide SLA compliance overview, optionally scoped to a site."""
        now = datetime.now(UTC)
        day_ago = now - timedelta(hours=24)

        # Build policy scope filter
        policy_base = [SLAPolicy.organization_id == organization_id]
        if site_id:
            policy_base.append(self._policies_of_site(site_id))
        # Per-user site grant: a site-limited caller's org-wide rollup must
        # exclude site-scoped policies for ungranted sibling sites.
        _grant = self._policy_grant_predicate(current_user)
        if _grant is not None:
            policy_base.append(_grant)
            # Subquery of the policies this caller may see, to constrain the raw
            # SLABreach counts below (which otherwise only join SLAPolicy when an
            # explicit site_id is supplied).
            _accessible_policies = (
                select(SLAPolicy.id)
                .where(SLAPolicy.organization_id == organization_id)
                .where(_grant)
                .scalar_subquery()
            )
        else:
            _accessible_policies = None

        total = (await self.db.execute(select(func.count()).where(*policy_base))).scalar_one()

        active = (
            await self.db.execute(
                select(func.count()).where(
                    *policy_base,
                    SLAPolicy.status == SLAPolicyStatus.ACTIVE.value,
                )
            )
        ).scalar_one()

        # Breach filter: join to policy to scope by site
        breach_stmt = (
            select(func.count())
            .select_from(SLABreach)
            .where(
                SLABreach.organization_id == organization_id,
                SLABreach.status.in_(
                    [SLABreachStatus.ACTIVE.value, SLABreachStatus.ACKNOWLEDGED.value]
                ),
            )
        )
        if site_id:
            breach_stmt = breach_stmt.join(SLAPolicy, SLABreach.policy_id == SLAPolicy.id).where(
                self._policies_of_site(site_id)
            )
        if _accessible_policies is not None:
            breach_stmt = breach_stmt.where(SLABreach.policy_id.in_(_accessible_policies))
        active_breaches = (await self.db.execute(breach_stmt)).scalar_one()

        avg_compliance = (
            await self.db.execute(
                select(func.avg(SLAPolicy.current_compliance_percent)).where(
                    *policy_base,
                    SLAPolicy.status == SLAPolicyStatus.ACTIVE.value,
                    SLAPolicy.current_compliance_percent.isnot(None),
                )
            )
        ).scalar_one_or_none()

        breaches_24h_stmt = (
            select(func.count())
            .select_from(SLABreach)
            .where(
                SLABreach.organization_id == organization_id,
                SLABreach.started_at >= day_ago,
            )
        )
        if site_id:
            breaches_24h_stmt = breaches_24h_stmt.join(
                SLAPolicy, SLABreach.policy_id == SLAPolicy.id
            ).where(self._policies_of_site(site_id))
        if _accessible_policies is not None:
            breaches_24h_stmt = breaches_24h_stmt.where(
                SLABreach.policy_id.in_(_accessible_policies)
            )
        breaches_24h = (await self.db.execute(breaches_24h_stmt)).scalar_one()

        # Worst policy
        worst_result = await self.db.execute(
            select(SLAPolicy)
            .where(
                *policy_base,
                SLAPolicy.status == SLAPolicyStatus.ACTIVE.value,
                SLAPolicy.current_compliance_percent.isnot(None),
            )
            .order_by(SLAPolicy.current_compliance_percent.asc())
            .limit(1)
        )
        worst_policy = worst_result.scalar_one_or_none()

        # Compliance trend: the last 24 hours in at most 24 parts, no more than 100 snapshots
        # in all, and of each policy the newest one in each part. A policy gets a snapshot
        # every five minutes, so the newest 100 were eight hours of one policy and fifty
        # minutes of ten (E1165).
        parts = max(1, min(24, 100 // max(total, 1)))
        part = func.floor(
            func.extract("epoch", now - SLASnapshot.recorded_at) / (24 * 3600 / parts)
        )
        ranked = (
            select(
                SLASnapshot.id,
                func.row_number()
                .over(
                    partition_by=[SLASnapshot.policy_id, part],
                    order_by=SLASnapshot.recorded_at.desc(),
                )
                .label("nth"),
            )
            .join(SLAPolicy, SLASnapshot.policy_id == SLAPolicy.id)
            .where(
                *policy_base,
                SLASnapshot.recorded_at >= day_ago,
            )
            .subquery()
        )
        trend_stmt = (
            select(SLASnapshot)
            .join(ranked, ranked.c.id == SLASnapshot.id)
            .where(ranked.c.nth == 1)
            .order_by(SLASnapshot.recorded_at.desc())
            .limit(100)
        )
        trend_result = await self.db.execute(trend_stmt)
        trend = list(trend_result.scalars().all())

        return {
            "total_policies": total,
            "active_policies": active,
            "active_breaches": active_breaches,
            "avg_compliance_percent": round(float(avg_compliance), 2)
            if avg_compliance is not None
            else None,
            "worst_policy": worst_policy,
            "breaches_last_24h": breaches_24h,
            "compliance_trend": trend,
        }
