# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN — storage health monitor (Celery), across every registered vendor.

Polls every active storage controller on a schedule -- whatever
``modules.storage.providers`` claims -- rolls up its pool / alert /
temperature health, and emits ``storage.*`` Fabric events ONLY on state
transitions (degraded↔healthy, capacity crossing the warn threshold, a new
critical alert, appliance unreachable↔online). This is what makes "something
happens *on* TrueNAS → trigger something elsewhere" real — e.g.
``storage.pool.degraded → fabric.notify`` or ``→ hypervisor.vm.snapshot``.

Enterprise-grade properties:
  * **Transition-only emission** — last state is persisted per controller (in
    ``Controller.config['_fabric_storage_health']``, no migration), so a steady
    degraded pool does not spam an event every 2 minutes; only the edge fires.
  * **Per-appliance fault isolation** — one unreachable NAS never aborts the
    poll of the others; an unreachable transition is itself an event.
  * **Solo-locked** — overlapping beat runs (a slow/partitioned fleet) don't
    double-poll across workers.
  * **Org-scoped fail-closed** — every event carries the appliance's
    organization_id (resolved via its site); a controller with no resolvable
    org is skipped, never emitted cross-tenant.
  * **Best-effort publish** — a bus failure never fails the poll or the
    last-state persistence.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm.attributes import flag_modified

from app.core.celery_app import acquire_solo_lock, celery_app, release_solo_lock
from app.db.session import CelerySessionLocal
from app.models.core import Controller, Site
from app.modules.storage.health import summarize_health

logger = logging.getLogger(__name__)

_SNAP_KEY = "_fabric_storage_health"
_DEFAULT_CAPACITY_WARN_PCT = 85.0
#: For so many rounds in a row without the usable space (an hour, at a round every two
#: minutes) a pool stays full by what was read before; then the raw size counts.
_RAW_ROUNDS = 30
#: Said in such a capacity warning: by its usable space the pool may be fuller than that.
_RAW_DETAIL = "Counted from the raw size of the disks, as the usable space could not be read"


def _mk_event(event_type: str, priority: Any, payload: dict[str, Any], org_id: UUID) -> Any:
    from app.core.events import Event, EventCategory

    return Event(
        event_type=event_type,
        category=EventCategory.DEVICE,
        priority=priority,
        payload=payload,
        organization_id=str(org_id),
        source="storage",
    )


def _transitions(
    prev: dict[str, Any],
    summary: dict[str, Any] | None,
    reachable: bool,
    ctrl: Controller,
    org_id: UUID,
) -> list[Any]:
    """Diff the previous snapshot against the current reading → bus events."""
    from app.core.events import EventPriority

    # The vendor rides on every storage event. These are now emitted for more
    # than one kind of appliance, and "storage.appliance.unreachable" without
    # it makes an operator open the UI to find out which box and what it is.
    base = {
        "controller_id": str(ctrl.id),
        "controller_name": ctrl.name,
        "vendor": ctrl.controller_type,
    }
    events: list[Any] = []
    prev_reachable = bool(prev.get("reachable", True))

    if not reachable:
        if prev_reachable:
            events.append(
                _mk_event(
                    "storage.appliance.unreachable",
                    EventPriority.HIGH,
                    {**base, "detail": f"{ctrl.controller_type} storage is unreachable"},
                    org_id,
                )
            )
        return events

    if not prev_reachable:
        events.append(
            _mk_event("storage.appliance.online", EventPriority.NORMAL, dict(base), org_id)
        )

    summary = summary or {}
    prev_degraded = set(prev.get("degraded_pools") or [])
    now_degraded = set(summary.get("degraded_pools") or [])
    word_by_pool = {p.get("name"): p.get("status") for p in summary.get("pools") or []}
    for pool in sorted(now_degraded - prev_degraded):
        events.append(
            _mk_event(
                "storage.pool.degraded",
                EventPriority.HIGH,
                {**base, "pool": pool, "pool_status": word_by_pool.get(pool)},
                org_id,
            )
        )
    for pool in sorted(prev_degraded - now_degraded):
        events.append(
            _mk_event("storage.pool.healthy", EventPriority.NORMAL, {**base, "pool": pool}, org_id)
        )

    prev_overcap = set(prev.get("over_capacity_pools") or [])
    if not summary.get("raw_rounds"):
        # Announced by its usable space, and cleared since by the raw size only: not new. An
        # appliance that gives the usable space now and then was announced each time (E979).
        prev_overcap |= set(prev.get("full_by_usable") or [])
    now_overcap = set(summary.get("over_capacity_pools") or [])
    cap_by_pool = {p.get("name"): p.get("capacity_pct") for p in summary.get("pools") or []}
    for pool in sorted(now_overcap - prev_overcap):
        events.append(
            _mk_event(
                "storage.capacity.warning",
                EventPriority.HIGH,
                {
                    **base,
                    "pool": pool,
                    "capacity_pct": cap_by_pool.get(pool),
                    **({"detail": _RAW_DETAIL} if summary.get("raw_rounds") else {}),
                },
                org_id,
            )
        )

    prev_crit = int(prev.get("critical_alerts") or 0)
    now_crit = int(summary.get("critical_alerts") or 0)
    new_alerts = now_crit - prev_crit
    if "critical_alert_ids" in prev and "critical_alert_ids" in summary:
        # Which alerts, not how many: one that cleared as another was raised left the
        # count as it was, and the new one was never announced (E279).
        raised = Counter(summary["critical_alert_ids"]) - Counter(prev["critical_alert_ids"])
        new_alerts = raised.total()
    if new_alerts > 0:
        events.append(
            _mk_event(
                "storage.alert.critical",
                EventPriority.HIGH,
                {**base, "critical_alerts": now_crit, "new_alerts": new_alerts},
                org_id,
            )
        )
    return events


def _pool_was_read(pool: str, read: set[str]) -> bool:
    """Whether this reading says anything about ``pool``. ``node/*`` stands for a Proxmox
    node whose storage was not listed: any storage of that node answers for it."""
    if pool.endswith("/*"):
        return any(name.startswith(pool[:-1]) and name != pool for name in read)
    return pool in read


def _with_what_was_known(
    prev: dict[str, Any], summary: dict[str, Any], *, raw_capacity: bool = False
) -> dict[str, Any]:
    """The reading, completed with the previous one where it says nothing.

    A degraded pool that was only missing from the answer was announced as healthy again
    (E266), and an alert read that failed counted as no alerts, so every alert still
    active was announced as new at the next good read (E279). A pool that is unhealthy
    only while it is rebuilt is not announced as degraded; one that was before still is."""
    read = {str(p.get("name")) for p in summary.get("pools") or [] if p.get("status")}
    known = prev.get("degraded_pools") or []
    rebuilding = set(summary.get("rebuilding_pools") or []) - set(known)
    full = {
        **summary,
        "degraded_pools": [p for p in summary.get("degraded_pools") or [] if p not in rebuilding],
    }
    # Full by its usable space, and that was not read this time: it was announced again at
    # the next good read (E979). But an appliance may never give it in time: such a pool
    # stayed full for good, and was not announced when it filled up again (E1018).
    full["raw_rounds"] = int(prev.get("raw_rounds") or 0) + 1 if raw_capacity else 0
    if raw_capacity:  # what the next good reading is compared with
        last = prev.get("over_capacity_pools") or []
        full["full_by_usable"] = prev.get("full_by_usable", last)
    unsure = {"over_capacity_pools"} if 0 < full["raw_rounds"] <= _RAW_ROUNDS else set()
    for key in ("degraded_pools", "over_capacity_pools"):
        now = list(full.get(key) or [])
        full[key] = now + [
            pool
            for pool in prev.get(key) or []
            if pool not in now and not (_pool_was_read(pool, read) and key not in unsure)
        ]
    if "critical_alert_ids" not in summary:
        full["critical_alerts"] = int(prev.get("critical_alerts") or 0)
        if "critical_alert_ids" in prev:
            full["critical_alert_ids"] = prev["critical_alert_ids"]
    return full


def _snapshot(
    prev: dict[str, Any], reachable: bool, summary: dict[str, Any] | None
) -> dict[str, Any]:
    """What the next poll compares with; an appliance that does not answer keeps what
    was last known of its pools and alerts."""
    snap: dict[str, Any] = {**({} if reachable else prev), "reachable": reachable}
    if reachable and summary:
        snap.update(
            {
                "status": summary.get("status"),
                "degraded_pools": summary.get("degraded_pools") or [],
                "over_capacity_pools": summary.get("over_capacity_pools") or [],
                "critical_alerts": int(summary.get("critical_alerts") or 0),
            }
        )
        if "critical_alert_ids" in summary:
            snap["critical_alert_ids"] = summary["critical_alert_ids"]
        if summary.get("raw_rounds"):
            snap["raw_rounds"] = summary["raw_rounds"]
            snap["full_by_usable"] = summary.get("full_by_usable") or []
    return snap


async def _org_for_controller(session: Any, ctrl: Controller) -> UUID | None:
    if ctrl.site_id is None:
        return None
    return (
        await session.execute(select(Site.organization_id).where(Site.id == ctrl.site_id))
    ).scalar_one_or_none()


async def _poll_storage_health() -> dict[str, Any]:
    # Every registered storage vendor, not just TrueNAS. This task and the
    # ``storage.health`` Fabric read are the same idea in two places, and when
    # the Fabric side was generalised this one was left naming a vendor -- so
    # Proxmox datastores appeared in an on-demand health read and were never
    # monitored, never snapshotted, and never emitted a transition event. The
    # two now share modules/storage/providers.py.
    from app.adapters.truenas.client import TrueNASLoginLimitError
    from app.core.device_breaker import controller_breaker, controller_key
    from app.core.device_poll import CONTROLLER_TURN_WAIT_S, device_poll, found_silent
    from app.core.device_slot import controller_slot_key
    from app.modules.poll_gate import orgs_with_module_disabled, site_not_deleted
    from app.modules.storage.providers import (
        read_controller_storage,
        storage_controller_types,
    )

    polled = skipped = 0
    emitted = 0
    pending_events: list[Any] = []

    async with CelerySessionLocal() as session:
        controllers = list(
            (
                await session.execute(
                    select(Controller).where(
                        Controller.controller_type.in_(storage_controller_types()),
                        Controller.deleted_at.is_(None),
                        Controller.is_active.is_(True),
                        Controller.sync_enabled.is_(True),
                        site_not_deleted(Controller.site_id),
                    )
                )
            )
            .scalars()
            .all()
        )

        orgs = {ctrl.id: await _org_for_controller(session, ctrl) for ctrl in controllers}
        # An organization that switched the Storage module off is not polled.
        disabled = await orgs_with_module_disabled(session, "storage", orgs.values())
    # Leaving the block ends the read transaction before the first byte goes to
    # a device: no database transaction or connection is held while one answers.

    snapshots: dict[UUID, dict[str, Any]] = {}

    for ctrl in controllers:
        org_id = orgs.get(ctrl.id)
        if org_id is None:
            # No resolvable org → cannot org-scope the event. Skip (fail-closed).
            continue
        if org_id in disabled:
            continue

        cfg = ctrl.config or {}
        prev = cfg.get(_SNAP_KEY) or {}
        warn_pct = float(cfg.get("_fabric_storage_capacity_warn_pct", _DEFAULT_CAPACITY_WARN_PCT))

        summary: dict[str, Any] | None = None
        # The provider owns connecting, reading and disconnecting, and
        # returns None rather than raising -- one bad appliance must not
        # abort the sweep for every other one.
        # Shared breaker + the appliance's device slot (see device_poll).
        # The provider swallows errors and returns None, so a None reading
        # is counted as the appliance not answering.
        async with device_poll(
            slot_key=controller_slot_key(ctrl),
            breaker=controller_breaker,
            breaker_key=controller_key(ctrl.id),
            holder="storage monitor",
            wait=CONTROLLER_TURN_WAIT_S,
            may_probe=False,
        ) as turn:
            if turn.skipped:
                skipped += 1
                logger.info("Storage poll: %s skipped: %s", ctrl.name, turn.reason)
                if found_silent(turn, ctrl.status) and prev.get("reachable", True):
                    pending_events.extend(_transitions(prev, None, False, ctrl, org_id))
                    snapshots[ctrl.id] = _snapshot(prev, False, None)
                continue
            polled += 1
            try:
                reading = await read_controller_storage(ctrl)
            except TrueNASLoginLimitError:
                # It answered, and said nothing about its pools: no event, and what was
                # known stays (E1877).
                turn.no_verdict()
                skipped += 1
                logger.info("Storage poll: %s takes no more logins this minute", ctrl.name)
                continue
            if reading is None:
                turn.unreachable("no storage reading")
        reachable = reading is not None
        if reading is not None:
            summary = _with_what_was_known(
                prev,
                summarize_health(
                    reading.pools,
                    reading.alerts,
                    reading.disk_temps,
                    capacity_warn_pct=warn_pct,
                ),
                raw_capacity=reading.raw_capacity,
            )
        else:
            logger.warning("Storage poll: %s (%s) unreachable or unclaimed", ctrl.name, ctrl.host)

        # Collect transition events (published after commit so a steady
        # state never re-fires, and a publish failure can't roll back).
        pending_events.extend(_transitions(prev, summary, reachable, ctrl, org_id))

        snapshots[ctrl.id] = _snapshot(prev, reachable, summary)

    # One short transaction for the new snapshots, merged into each row's
    # CURRENT config, so a setting an operator saved during the poll is kept.
    if snapshots:
        async with CelerySessionLocal() as session:
            rows = (
                await session.execute(
                    select(Controller)
                    .where(Controller.id.in_(list(snapshots)))
                    .order_by(Controller.id)  # as every job that takes several
                    .with_for_update(key_share=True)
                )
            ).scalars()
            for row in rows:
                row.config = {**(row.config or {}), _SNAP_KEY: snapshots[row.id]}
                flag_modified(row, "config")
            await session.commit()

    # Publish AFTER the snapshot is durably committed.
    for ev in pending_events:
        try:
            from app.core.events import get_event_bus

            await get_event_bus().publish(ev)
            emitted += 1
        except Exception:
            logger.debug("storage event publish skipped", exc_info=True)

    return {"success": True, "polled": polled, "skipped": skipped, "events_emitted": emitted}


@celery_app.task(bind=True, name="storage.poll_health", soft_time_limit=240, time_limit=300)
def poll_health(self) -> dict[str, Any]:
    """Periodic storage health poll → storage.* transition events."""
    lock_token = acquire_solo_lock("storage.poll_health", ttl_seconds=300)
    if not lock_token:
        return {"success": True, "skipped": True, "reason": "already_running"}
    try:
        return asyncio.run(_poll_storage_health())
    finally:
        release_solo_lock("storage.poll_health", lock_token)
