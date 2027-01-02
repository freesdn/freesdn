# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN — Omada controller health/alert monitor (Celery).

Polls every active Omada controller and emits ``omada.event.*`` Fabric events
ONLY on transitions — a NEW controller alert (normalized to a canonical class:
device offline, rogue AP, PoE overload, firmware available, …), or the controller
becoming unreachable / coming back. This makes Omada a Fabric *source*: "something
happens on the Omada network → trigger X" (e.g. ``omada.event.device_offline →
fabric.notify`` or ``omada.event.rogue_ap → firewall.block_ip``).

Mirrors the firewall monitor (app/tasks/firewall_monitor.py): transition-only
emission, per-controller fault isolation, solo-locked, org-scoped fail-closed,
best-effort publish. The one difference: the ``Controller`` model has no
``fabric_health`` column (unlike ``GatewayConnection``), so the last-seen state is
persisted in **Redis** (per-controller key), avoiding a migration on the shared
prod table. A Redis miss degrades to "first poll" (re-surface current alerts
once), never a crash.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.adapters.omada.event_types import (
    ROGUE_AP,
    event_type_for,
    normalize_alert,
    priority_for_level,
)
from app.core.celery_app import acquire_solo_lock, celery_app, release_solo_lock
from app.core.url_secrets import reply_text
from app.db.session import CelerySessionLocal
from app.models.core import Controller

logger = logging.getLogger(__name__)

_READ_TIMEOUT = 15.0
#: What one controller may take of a cycle: its login (and logout), and the reads of its
#: sites. Many silent sites took the whole run's time from the others. A site has the whole
#: _READ_TIMEOUT; none is begun after _SITES_READ_TIMEOUT, and the next cycle begins with
#: the first one left out.
_CONNECT_TIMEOUT = 30.0
_SITES_READ_TIMEOUT = 60.0
#: Cap NEW alerts emitted per controller per cycle so a controller that suddenly
#: has hundreds of active alerts (or a first-ever poll) can't flood the bus.
_MAX_NEW_ALERTS = 25
# The alerts one read asks for (the newest page). A page this full may not be the whole
# log: an alert known before and not on it stays known, with the time this monitor last
# saw it, for _KNOWN_ALERT_SECONDS and up to _KNOWN_ALERTS_MAX ids, the least recently
# seen dropped first. Only an id says an alert was read before: the controller's alert
# times are neither unique nor in order.
_ALERT_READ_LIMIT = 100
_KNOWN_ALERTS_MAX = 5000
_KNOWN_ALERT_SECONDS = 30 * 24 * 3600
#: The new alerts past a cycle's _MAX_NEW_ALERTS wait in a backlog kept with the
#: snapshot, in the order they were held, each id once, and the next cycles announce
#: them before any newer one: held only while still on the newest page, one that fell
#: off it was never announced (OM-3). Past
#: _PENDING_MAX the oldest are dropped, with a warning.
_PENDING_MAX = 2000
_PENDING_FIELDS = ("id", "category", "message", "level", "device_mac", "device_name", "client_mac")
#: Events made and not yet delivered, in their order, saved with the snapshot BEFORE
#: they are published and sent again until they go out, under their own id and time
#: (OM-4 rounds 2 and 3): a publish that raised may still have
#: reached the API, and a new id made the automations and Fabric take the retry for
#: another event. Past _EVENTS_MAX the oldest are dropped, with a warning.
_EVENTS_MAX = 2000
#: How long a queued event is sent again: as long as the automations admit an event
#: (``RUN_ADMIT_EVENTS_FOR``), and well inside Fabric's claim on it (a day), so a
#: redelivery never runs a connection twice (OM-4). An older one is dropped,
#: with a warning: it would start no automation run.
_RESEND_FOR = timedelta(hours=12)
#: The namespace of an alert's event id: its controller's and its own (the controller's
#: alert id), so an alert announced again after the snapshot was lost (first-poll
#: behavior) is the same event to the automations and Fabric. A reachability change has
#: a random id, kept with the queue from before its first publish.
_EVENT_ID_NS = uuid.UUID("6f0a3a52-3a39-4d2c-9d0e-6b5a9c1f7e41")

#: The state has no expiry: Valkey runs ``volatile-lru`` with an append-only file, so a
#: key without one is never evicted and outlives a restart. An evicted or expired
#: snapshot made the next poll a first poll, and a controller still down was announced
#: again under a new id: a second automation run (OM-4). The key of a
#: controller whose row is gone is deleted by the poll (:func:`_forget_removed`).
_STATE_KEY = "omada:fabric_health:{cid}"


def _decrypt(value: str | None) -> str:
    from app.core.crypto import decrypt_credential, is_encrypted

    if not value:
        return ""
    return decrypt_credential(value) if is_encrypted(value) else value


def _state_get(cid: str) -> dict[str, Any] | None:
    """Last-seen snapshot from Redis; {} on a miss (first-poll behavior), and None when
    it could not be read: the controller is left for the next cycle, as a snapshot made
    without the last one would be saved over it, its queued events with it (OM-4 round
    3). A value that is not a snapshot is a miss, with a warning: it would never
    be read."""
    try:
        from app.core.celery_app import _get_solo_redis

        raw = _get_solo_redis().get(_STATE_KEY.format(cid=cid))
    except Exception:  # noqa: BLE001 — a state-store error must never break the poll
        logger.warning("Omada monitor: the state of controller %s was not read", cid)
        return None
    if not raw:
        return {}
    try:
        snapshot = json.loads(raw)
    except ValueError:
        snapshot = None
    if not isinstance(snapshot, dict):
        logger.warning("Omada monitor: the state of controller %s was unreadable", cid)
        return {}
    return snapshot


def _state_set(cid: str, snapshot: dict[str, Any]) -> bool:
    """Save the snapshot; False, with a warning, when it could not be saved (the last
    saved one stays: :func:`_deliver`)."""
    try:
        from app.core.celery_app import _get_solo_redis

        _get_solo_redis().set(_STATE_KEY.format(cid=cid), json.dumps(snapshot))
    except Exception:  # noqa: BLE001 - the poll goes on; the next cycle works from the last
        logger.warning(
            "Omada monitor: the state of controller %s was not saved", cid, exc_info=True
        )
        return False
    return True


def _forget_removed(kept: set[str]) -> None:
    """Delete the state of every controller not in ``kept``: the state has no expiry.
    ``kept`` is every controller row, deleted to the trash, inactive or not syncing
    included: each can come back, and its state with it (OM-4 a
    controller whose sync was paused for one poll lost its queued events, and one still
    down was announced again under a new id)."""
    try:
        from app.core.celery_app import _get_solo_redis

        redis = _get_solo_redis()
        prefix = _STATE_KEY.format(cid="")
        for key in redis.scan_iter(match=prefix + "*", count=500):
            name = key.decode() if isinstance(key, bytes) else str(key)
            if name.startswith(prefix) and name[len(prefix) :] not in kept:
                redis.delete(key)
    except Exception:  # noqa: BLE001 - the next poll tries again
        logger.warning("Omada monitor: the state of removed controllers was not deleted")


def _alert_event_id(cid: str, alert_id: Any) -> str:
    """An alert's event id, the same each time it is announced (``_EVENT_ID_NS``)."""
    return str(uuid.uuid5(_EVENT_ID_NS, f"omada:{cid}:alert:{alert_id}"))


def _omada_event(
    event_type: str,
    priority_value: str,
    payload: dict[str, Any],
    org_id: str,
    event_id: str | None = None,
) -> Any:
    from app.core.events import Event, EventCategory, EventPriority

    priority = EventPriority.HIGH if priority_value == "high" else EventPriority.NORMAL
    if event_type == event_type_for(ROGUE_AP):
        category = EventCategory.SECURITY
    elif event_type.endswith((".device_offline", ".device_online")):
        category = EventCategory.DEVICE
    else:
        category = EventCategory.NETWORK
    event = Event(
        event_type=event_type,
        category=category,
        priority=priority,
        payload=payload,
        organization_id=org_id,
        source="omada",
    )
    if event_id:
        event.id = event_id
    return event


def _omada_transitions(
    prev: dict[str, Any], cur: dict[str, Any] | None, reachable: bool, ctrl: Any, org_id: str
) -> list[Any]:
    prev = prev or {}
    base = {
        "controller_id": str(ctrl.id),
        "controller_name": ctrl.name,
        "vendor": "omada",
        "host": ctrl.host,
    }
    events: list[Any] = []
    prev_reachable = bool(prev.get("reachable", True))

    if not reachable:
        if prev_reachable:
            events.append(
                _omada_event(
                    "omada.event.controller_unreachable",
                    "high",
                    {**base, "detail": "controller unreachable"},
                    org_id,
                )
            )
        return events

    if not prev_reachable:
        events.append(_omada_event("omada.event.controller_online", "normal", dict(base), org_id))

    alerts = (cur or {}).get("alerts")
    # Only after a read: the snapshot moves the backlog on only then.
    queue = _alert_queue(prev, alerts) if alerts is not None else []
    for alert in queue[:_MAX_NEW_ALERTS]:
        canonical = normalize_alert(alert.get("category"), alert.get("message"))
        events.append(
            _omada_event(
                event_type_for(canonical),
                priority_for_level(alert.get("level")),
                {
                    **base,
                    "alert_id": str(alert.get("id")),
                    "category": canonical,
                    "raw_category": alert.get("category"),
                    # The controller's own words: hidden when they may hold a credential.
                    "message": reply_text(alert.get("message")),
                    "level": alert.get("level"),
                    "device_mac": alert.get("device_mac"),
                    "device_name": alert.get("device_name"),
                    "client_mac": alert.get("client_mac"),
                },
                org_id,
                _alert_event_id(str(ctrl.id), alert["id"]),
            )
        )
    return events


def _new_alerts(prev: dict[str, Any], alerts: list[Any]) -> list[Any]:
    """The alerts on a read not known before, in the read's order, each id once."""
    known = set(prev.get("alert_ids") or [])
    new = []
    for a in alerts:
        if a.get("id") is None or str(a.get("id")) in known:
            continue
        known.add(str(a.get("id")))  # one announcement per id, however often listed
        new.append(a)
    return new


def _pending(prev: dict[str, Any]) -> list[dict[str, Any]]:
    """The backlog of held alerts the last snapshot kept, in its order."""
    rows = prev.get("alert_pending")
    if not isinstance(rows, list):
        return []
    return [r for r in rows if isinstance(r, dict) and r.get("id") is not None]


def _alert_queue(prev: dict[str, Any], alerts: list[Any]) -> list[dict[str, Any]]:
    """The alerts to announce, in order: the backlog first, then the read's new ones
    (neither known nor waiting), each id once."""
    pending = _pending(prev)
    waiting = [str(a["id"]) for a in pending]
    fresh = _new_alerts({"alert_ids": [*(prev.get("alert_ids") or []), *waiting]}, alerts)
    return [*pending, *fresh]


def _last_seen(prev: dict[str, Any], now: int) -> dict[str, int]:
    """When this monitor last saw each known alert (an id from before these times were
    kept counts as seen now)."""
    times = prev.get("alert_seen")
    times = times if isinstance(times, dict) else {}
    out: dict[str, int] = {}
    for alert_id in prev.get("alert_ids") or []:
        at = times.get(alert_id)
        out[str(alert_id)] = at if isinstance(at, int) and not isinstance(at, bool) else now
    return out


def _omada_snapshot(
    reachable: bool,
    cur: dict[str, Any] | None,
    prev: dict[str, Any] | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    snap: dict[str, Any] = {"reachable": reachable}
    prev = prev or {}
    alerts = (cur or {}).get("alerts") if reachable else None
    sites = _sites_read(prev, cur) if alerts is not None else prev.get("alert_sites")
    if sites is not None:
        snap["alert_sites"] = sites
    turn = prev.get("alert_next") if cur is None else cur.get("next_site")
    if turn is not None:
        snap["alert_next"] = turn
    if alerts is not None:
        seen = list(dict.fromkeys(str(a["id"]) for a in alerts if a.get("id") is not None))
        # The alerts past the _MAX_NEW_ALERTS a cycle announces wait in the backlog and
        # stay unknown; known, they never ran their automation (OM-3).
        # One announced from the backlog is known from now, on the page or not.
        queue = _alert_queue(prev, alerts)
        announced = [str(a["id"]) for a in queue[:_MAX_NEW_ALERTS]]
        backlog = queue[_MAX_NEW_ALERTS:]
        if len(backlog) > _PENDING_MAX:
            logger.warning(
                "Omada alert backlog over %d: the %d oldest are dropped unannounced",
                _PENDING_MAX,
                len(backlog) - _PENDING_MAX,
            )
            backlog = backlog[-_PENDING_MAX:]
        held = {str(a["id"]) for a in backlog}
        seen = [i for i in seen if i not in held]
        seen += [i for i in announced if i not in seen and i not in held]
        if backlog:
            snap["alert_pending"] = [{k: a.get(k) for k in _PENDING_FIELDS} for a in backlog]
        if len(alerts) >= _ALERT_READ_LIMIT or (cur or {}).get("partial"):
            # A full page may not be the whole log, and a read one of the sites did not
            # answer is not: an alert known before and not on this page stays known, or
            # it was announced again when it came back to the page, and each
            # announcement can run an automation. The page's alerts first, then the older
            # ones by when this monitor last saw them, for a month and to a bound.
            at = int(time.time()) if now is None else now
            last = _last_seen(prev, at)
            on_page = set(seen)
            older = sorted(
                (i for i in last if i not in on_page and at - last[i] <= _KNOWN_ALERT_SECONDS),
                key=lambda i: -last[i],
            )
            kept = (seen + older)[:_KNOWN_ALERTS_MAX]
            snap["alert_ids"] = kept
            snap["alert_seen"] = {i: at if i in on_page else last[i] for i in kept}
        else:
            snap["alert_ids"] = sorted(seen)
    elif prev.get("alert_ids") is not None:
        # The alert log was not read this time (controller down, read failed):
        # what was known stays known, or the next read announces every alert again.
        snap["alert_ids"] = list(prev["alert_ids"])
        if isinstance(prev.get("alert_seen"), dict):
            snap["alert_seen"] = dict(prev["alert_seen"])
    if alerts is None and _pending(prev):
        # Not read: the backlog waits as it was (nothing was announced from it).
        snap["alert_pending"] = _pending(prev)
    return snap


def _sites_read(prev: dict[str, Any], cur: dict[str, Any] | None) -> list[str] | None:
    """The sites of this read whose alert log was read before or is now, for the next
    snapshot. A snapshot from before they were kept is of the controller's first site.
    One that is no longer read is left out: read again, it is new. None without sites."""
    sites = (cur or {}).get("sites")
    if not sites:
        return prev.get("alert_sites")
    before = prev.get("alert_sites") or list(sites)[:1]
    return [site for site, ids in sites.items() if ids is not None or site in before]


def _with_first_reads(prev: dict[str, Any], cur: dict[str, Any] | None) -> dict[str, Any]:
    """``prev`` with the alerts of a further site that is read for the first time known,
    so that they are recorded and not announced: its log goes back a month, and every one
    of them could run an automation. The controller's own first poll (its first site)
    announces what there is, as before."""
    sites = (cur or {}).get("sites") or {}
    before = prev.get("alert_sites") or list(sites)[:1]
    ids = [i for site, its in sites.items() if site not in before for i in its or []]
    return {**prev, "alert_ids": [*(prev.get("alert_ids") or []), *ids]} if ids else prev


async def _read_current(adapter: Any, ctrl: Any = None, first: str | None = None) -> dict[str, Any]:
    """Guarded read of the controller's active alert log (``None``: not read).

    Omada keeps one log per site, so each of the controller's sites is read
    (``upstream_sites``): the first site's alerts were the only ones announced. When
    one of them does not answer the others' alerts go on, marked ``partial``. ``sites``
    has the alert ids of each site, None for one that did not answer or was not asked.
    The sites are asked in turns, from ``first`` on: ``next_site`` is the one the time did
    not reach (a share of the time for each was too short for all of many sites)."""
    from app.services.adapter_factory import upstream_sites

    cur: dict[str, Any] = {"alerts": None}
    if not hasattr(adapter, "get_alerts"):
        return cur
    sites: list[str | None] = [None]
    try:
        mapped = await asyncio.wait_for(upstream_sites(adapter, ctrl), timeout=_READ_TIMEOUT)
        sites = [site_id for site_id, _ in mapped] or [None]
    except Exception:  # noqa: BLE001 - the first site is read, as without a mapping
        cur["partial"] = True
    read: dict[str, list[str] | None] = {site_id: None for site_id in sites if site_id is not None}
    turn = sites.index(first) if first in sites else 0
    until = time.monotonic() + _SITES_READ_TIMEOUT
    for site_id in [*sites[turn:], *sites[:turn]]:
        if time.monotonic() >= until:
            cur["partial"] = True
            cur["next_site"] = site_id
            break
        counted: list[int] = []
        try:
            if site_id is not None:
                adapter.set_active_site(site_id)
            rows = await asyncio.wait_for(
                adapter.get_alerts(limit=_ALERT_READ_LIMIT, strict=True, counted=counted),
                timeout=_READ_TIMEOUT,
            )
        except Exception:  # noqa: BLE001 - the other sites are read
            cur["partial"] = True
            continue
        alerts = [r for r in (rows or []) if isinstance(r, dict)]
        if counted and len(alerts) < counted[-1]:
            # A page shorter than asked for, of a log that holds more: not the whole log.
            cur["partial"] = True
        cur["alerts"] = [*(cur["alerts"] or []), *alerts]
        if site_id is not None:
            read[site_id] = [str(a["id"]) for a in alerts if a.get("id") is not None]
    if read:
        cur["sites"] = read
    return cur


def _build_omada_adapter(controller: Any) -> Any:
    from app.services.adapter_factory import get_adapter

    kwargs: dict[str, Any] = {
        "port": controller.port,
        "use_ssl": controller.use_ssl,
        "verify_ssl": controller.verify_ssl,
        "mode": controller.connection_mode,
    }
    if controller.connection_mode == "cloud":
        kwargs["client_id"] = controller.client_id or ""
        kwargs["client_secret"] = _decrypt(controller.client_secret)
        kwargs["omada_id"] = controller.omada_id or ""
        kwargs["cloud_region"] = controller.cloud_region or ""
    return get_adapter(
        controller.type,
        host=controller.host,
        username=controller.username or "",
        password=_decrypt(controller.password),
        **kwargs,
    )


def _queued_events(prev: dict[str, Any]) -> list[Any]:
    """The events the last snapshot kept undelivered, in order, as they were made."""
    from app.core.events import Event

    rows = prev.get("event_pending")
    if not isinstance(rows, list):
        return []
    events: list[Any] = []
    oldest = datetime.now(UTC) - _RESEND_FOR
    for row in rows:
        try:
            event = Event.from_dict(row)
            at = event.timestamp if event.timestamp.tzinfo else event.timestamp.replace(tzinfo=UTC)
        except Exception:  # noqa: BLE001 - one unreadable row must not stop the rest
            logger.warning("Omada monitor: an unreadable queued event was dropped")
            continue
        if at < oldest:
            logger.warning(
                "Omada monitor: queued event %s (%s) is over %s old and was dropped",
                event.id,
                event.event_type,
                _RESEND_FOR,
            )
            continue
        events.append(event)
    return events


def _without_queue(snapshot: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in snapshot.items() if k != "event_pending"}


async def _deliver(cid: str, snapshot: dict[str, Any], events: list[Any]) -> int | None:
    """Save a controller's snapshot with its events queued, publish them in order, then
    save it with those that did not go out; how many went out (None: the snapshot was
    not saved, and nothing went out).

    Saved first (OM-4): a snapshot that cannot be saved
    publishes nothing, and the cycle is as if it had not run (the next works from the
    last saved snapshot; a change that lasted only that cycle goes unseen, as one
    between two polls). Once an event has been published it is in the saved queue, so it
    goes out again only as it was made (id and time), and the automations and Fabric
    take it for the event they already handled. Each must reach a process that handles
    it (the API's subscribers: the worker's own publish dropped a failed send);
    the first that does not stops the rest, so none overtakes
    another. A save after the publish that fails leaves the queue saved before it: the
    events that went out go out again, as they were made."""
    from app.core.events import get_event_bus

    if len(events) > _EVENTS_MAX:
        logger.warning(
            "Omada monitor: over %d events of controller %s wait; the %d oldest are dropped",
            _EVENTS_MAX,
            cid,
            len(events) - _EVENTS_MAX,
        )
        events = events[-_EVENTS_MAX:]
    snapshot = _without_queue(snapshot)
    queued = [ev.to_dict() for ev in events]
    if not _state_set(cid, {**snapshot, "event_pending": queued} if queued else snapshot):
        return None
    sent = 0
    for ev in events:
        try:
            await get_event_bus().publish(ev, fanout_required=True)
        except Exception:  # noqa: BLE001 - the rest wait for the next cycle
            logger.warning(
                "Omada monitor: %d of %d events of controller %s did not go out; "
                "they wait for the next cycle",
                len(events) - sent,
                len(events),
                cid,
                exc_info=True,
            )
            break
        sent += 1
    if sent:
        rest = queued[sent:]
        _state_set(cid, {**snapshot, "event_pending": rest} if rest else snapshot)
    return sent


async def _poll_omada_health() -> dict[str, Any]:
    from app.core.device_breaker import controller_breaker, controller_key
    from app.core.device_poll import CONTROLLER_TURN_WAIT_S, device_poll, found_silent
    from app.core.device_slot import controller_slot_key
    from app.modules.poll_gate import orgs_with_module_disabled, site_not_deleted

    polled = skipped = unsaved = emitted = 0

    async def _settle(cid: str, snapshot: dict[str, Any], events: list[Any]) -> None:
        """Save and announce one controller's cycle at once: kept until every controller
        had been read, a run that was stopped for its time lost all of them."""
        nonlocal unsaved, emitted
        sent = await _deliver(cid, snapshot, events)
        if sent is None:
            unsaved += 1
        else:
            emitted += sent

    async with CelerySessionLocal() as session:
        controllers = list(
            (
                await session.execute(
                    select(Controller)
                    .options(selectinload(Controller.site))
                    .where(
                        Controller.controller_type == "omada",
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
        _forget_removed(
            {
                str(cid)
                for cid in (
                    await session.execute(
                        # Every row, deleted to the trash included: _forget_removed.
                        select(Controller.id).execution_options(include_deleted=True)
                    )
                )
                .scalars()
                .all()
            }
        )
        # An organization that switched the Network module off is not polled.
        disabled = {
            str(org)
            for org in await orgs_with_module_disabled(
                session, "network", {c.site.organization_id for c in controllers if c.site}
            )
        }

        for ctrl in controllers:
            # Org-scoped fail-closed: no site → no org → can't route an event.
            if ctrl.site is None:
                continue
            org_id = str(ctrl.site.organization_id)
            if str(ctrl.site.organization_id) in disabled:
                continue
            prev = _state_get(str(ctrl.id))
            if prev is None:
                skipped += 1
                continue
            reachable = True
            cur: dict[str, Any] | None = None
            adapter = None
            # The shared controller breaker and the controller's device slot:
            # an Omada the health check found unreachable is not contacted,
            # and one that discovery or the status sync is talking to is left
            # for the next cycle. Neither counts as a transition.
            async with device_poll(
                slot_key=controller_slot_key(ctrl),
                breaker=controller_breaker,
                breaker_key=controller_key(ctrl.id),
                holder="Omada monitor",
                wait=CONTROLLER_TURN_WAIT_S,
                may_probe=False,
            ) as turn:
                if turn.skipped:
                    skipped += 1
                    logger.info("Omada poll: %s skipped: %s", ctrl.name, turn.reason)
                    # Its queued events need no device: they go out all the same
                    # (OM-4), and those past _RESEND_FOR are dropped
                    # from the state, not read again on every skipped poll.
                    if found_silent(turn, ctrl.status) and prev.get("reachable", True):
                        gone = _omada_transitions(prev, None, False, ctrl, org_id)
                        await _settle(
                            str(ctrl.id),
                            _omada_snapshot(False, None, prev),
                            [*_queued_events(prev), *gone],
                        )
                    elif prev.get("event_pending"):
                        await _settle(str(ctrl.id), prev, _queued_events(prev))
                    continue
                polled += 1
                try:
                    adapter = _build_omada_adapter(ctrl)
                    await asyncio.wait_for(adapter.connect(), timeout=_CONNECT_TIMEOUT)
                    cur = await _read_current(adapter, ctrl, prev.get("alert_next"))
                except Exception as exc:  # noqa: BLE001 — one bad controller must not abort the rest
                    reachable = False
                    turn.failed(exc)
                    logger.warning("Omada poll: %s (%s) unreachable: %s", ctrl.name, ctrl.host, exc)
                finally:
                    if adapter is not None:
                        with contextlib.suppress(Exception):
                            await asyncio.wait_for(adapter.disconnect(), timeout=_READ_TIMEOUT)

            prev = _with_first_reads(prev, cur)
            # What the last cycles did not deliver goes first, then this cycle's.
            events = [
                *_queued_events(prev),
                *_omada_transitions(prev, cur, reachable, ctrl, org_id),
            ]
            await _settle(str(ctrl.id), _omada_snapshot(reachable, cur, prev), events)

    # A controller whose state could not be saved had its cycle undone (OM-4):
    # not a success.
    return {
        "success": not unsaved,
        "polled": polled,
        "skipped": skipped,
        "unsaved": unsaved,
        "events_emitted": emitted,
    }


@celery_app.task(bind=True, name="omada.poll_health", soft_time_limit=240, time_limit=300)
def poll_health(self) -> dict[str, Any]:
    """Periodic Omada controller poll → omada.event.* transitions."""
    lock_token = acquire_solo_lock("omada.poll_health", ttl_seconds=300)
    if not lock_token:
        return {"success": True, "skipped": True, "reason": "already_running"}
    try:
        return asyncio.run(_poll_omada_health())
    finally:
        release_solo_lock("omada.poll_health", lock_token)
