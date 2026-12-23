# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - OPNsense changes that are saved and wait for their load
==================================================================

A staged rule, alias, NAT or traffic shaper change is saved on the OPNsense when it is
applied, and starts with a load of its own (``adapter_opnsense_firewall``). While one
waits, changes that would load it without a way back are refused. What the operator needs
then, on the pages:

* **The load itself** (:func:`stage_the_load`): no page stages one, so FreeSDN does, once
  for a firewall, and says in its note what it would put into effect.
* **What a load that cut FreeSDN off left behind** (:func:`load_cut_off`): changes that
  are saved and must not run (the firewall's next restart starts them), marked so in the
  staging table, and a critical alert. The mark is the record: the next load takes its way
  back from it. Both are taken back when the changes are gone, or a load of them was kept
  (:func:`settle`). A person who resolves the alert (:func:`resolved_by_a_person`) lifts the
  refusals of other changes, not the question before a restart. Where to go back to stays
  until a load is kept: nothing newer is known to let FreeSDN in. When it was, or can have
  been, somebody else's change that did it, no mark says when that is gone: the alert is the
  record then, resolved or not, until a person who may settle it resolves it or a load of
  all that is saved is kept.

Each works in a transaction of its own and never fails its caller: the device write it
follows is made, and the refusal it goes with stands. No device is contacted here but for
reads over the caller's connection.
"""

from __future__ import annotations

import contextlib
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import Text, func, literal, select, update
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import NoResultFound

from app.adapters.base import OUTCOME_UNKNOWN
from app.adapters.opnsense.client import (
    LOAD_NEWER_NOT_SAVED,
    LOAD_NOT_PUT_BACK,
    LOAD_ROLLS_BACK,
    LOAD_RUNS_PREVIOUS,
    ConfigHistoryEntry,
    ConfigRestorePoint,
    _holds_item,
)
from app.core.url_secrets import reply_text

if TYPE_CHECKING:
    from app.services.adapter_opnsense_firewall import LoadHistory

logger = logging.getLogger(__name__)

# In the payload of a load FreeSDN staged itself: it may change its note, and discard it.
OWN_LOAD_KEY = "staged_by_freesdn"
# ... and the newest save of somebody else's its note knows of.
NOTED_KEY = "newest_save_noted"
# In a staged write's applied response: the note that says it is saved and does not run.
NOT_RUNNING_KEY = "not_running"
NOT_RUNNING = "Saved, not running: loading it would cut FreeSDN off from the firewall."
# The same when FreeSDN could not save the newest configuration again: this change is back
# with the history entry the alert says to restore.
NOT_SAVED = "Not running: loading it would cut FreeSDN off from the firewall."
# The same when FreeSDN could put nothing back: the change may run, until a person restores
# the firewall.
NOT_PUT_BACK = "Loading it cut FreeSDN off from the firewall, and FreeSDN could not put that back."
# The note after each outcome; NOT_RUNNING after any other.
_NOTES = {LOAD_NEWER_NOT_SAVED: NOT_SAVED, LOAD_NOT_PUT_BACK: NOT_PUT_BACK}
# In the payload of a change made at once (a gateway page, a distribution) whose load cut
# FreeSDN off: what the next load has to know of it. Not in its applied response, which
# the staging service writes when the change ends.
CUT_OFF_KEY = "cut_off"
# In that record, what settled it: others' saves since are no reason to refuse a change any
# more. The change is off the firewall: the record only says where to go back to.
SETTLED_KEY = "settled"
GONE = "gone"
# ... or a person resolved its alert: it may still be there, for a restart to start.
RESOLVED = "resolved"
# What a person needs at the site to settle it, as applying the load does
# (``_required_apply_permission``).
MAY_SETTLE = "firewall:write"
# In a staged write's applied response: the firewall no longer held it before the next load.
GONE_KEY = "gone_before_the_load"
# In the payload of a staged restart: which changes its note said the restart would start,
# and when.
TOLD_KEY = "told_what_starts"
# In the payload of a change that was sent: how many of its writes went to which path, as
# the firewall's history names its saves, and when the last was over (``_freesdn_wrote``).
SENT_TO_KEY = "sent_to"
# What only FreeSDN itself writes into a payload: from anybody else it is dropped when a
# change is staged (``AdapterStagingService.stage_change``).
OWN_KEYS = frozenset({OWN_LOAD_KEY, NOTED_KEY, CUT_OFF_KEY, TOLD_KEY, SENT_TO_KEY})
ALERT_SOURCE = "opnsense_load"
# What only an alert records (``what_is_held``), where a refusal names the changes, and in its
# answer: what ends it.
_UNKNOWN = "a saved change FreeSDN does not know,"
_ENDS_KEY = "ends"
# ... and the configuration FreeSDN got in with after that load (``UNRECORDED_CHANGE_KEY``).
RUNS_KEY = "runs"
# The outcomes after which OPNsense's timer puts the rules back (``left_to_the_timer``), and
# those after which FreeSDN is not known to get in with what was put back.
_BY_THE_TIMER = (LOAD_ROLLS_BACK, OUTCOME_UNKNOWN)
_STAYED_OUT = (LOAD_NOT_PUT_BACK, *_BY_THE_TIMER)
_ALERT_RULE = "OPNsense: loading saved changes cuts FreeSDN off"
_OPEN = ("firing", "acknowledged")
# How many saves a load's note names.
_NAMED = 3
# What reads one item of a write's kind: whether the firewall still holds it.
_RULE = ("get_firewall_rule", "rule")
_ALIAS = ("get_alias", "alias")
_SOURCE_NAT = ("get_source_nat_rule", "rule")
_PORT_FORWARD = ("get_port_forward_rule", "rule")
_ITEMS = {
    "opnsense.firewall.rule": _RULE,
    "opnsense.firewall.alias": _ALIAS,
    "opnsense.nat.source_rule": _SOURCE_NAT,
    "opnsense.nat.port_forward": _PORT_FORWARD,
    "direct.gateway.firewall_rule": _RULE,
    "direct.gateway.firewall_rule.bulk": _RULE,
    "direct.gateway.alias": _ALIAS,
    "direct.gateway.nat.source": _SOURCE_NAT,
    "direct.gateway.nat.port_forward": _PORT_FORWARD,
    "direct.gateway.distribution.create_alias": _ALIAS,
}


@dataclass(frozen=True)
class PageChange:
    """A change made at once whose load cut FreeSDN off: its row in the staging table, as
    what it is recorded, when it was saved, the configuration from before it (or from
    before the first staged one that waited) and the item it saved."""

    change_id: UUID
    feature: str
    saved_at: datetime
    runs: ConfigRestorePoint | None
    item: str | None


async def goes_to_an_opnsense(db: Any, row: Any) -> bool:
    """Whether a recorded change is one to an OPNsense: staged for it, or made at once on its
    gateway's pages or through its controller."""
    from app.models.core import Controller
    from app.modules.firewall.models import GatewayConnection

    if row.feature.startswith("opnsense."):
        return True
    if row.controller_id is not None:
        # freesdn:include-deleted -- only what kind of box it is.
        controller = await db.get(Controller, row.controller_id)
        return controller is not None and controller.controller_type == "opnsense"
    if not (gateway_id := (row.payload or {}).get("gateway_id")):
        return False
    # freesdn:include-deleted -- as above.
    gateway = await db.get(GatewayConnection, UUID(str(gateway_id)))
    return gateway is not None and gateway.vendor == "opnsense"


def is_cut_off(write: Any) -> bool:
    """Whether a waiting write is one whose load cut FreeSDN off."""
    answer = write.applied_response or {}
    return NOT_RUNNING_KEY in answer or CUT_OFF_KEY in answer


def is_unknown(write: Any) -> bool:
    """Whether a held change (:func:`what_is_held`) is one that only its alert records."""
    return _ENDS_KEY in (write.applied_response or {})


def stayed_out(write: Any) -> bool:
    """Whether FreeSDN is not known to get in again after the load that such a change is
    about: what was put back can hold it too."""
    return is_unknown(write) and write.applied_response[CUT_OFF_KEY] in _STAYED_OUT


def by_the_timer(write: Any) -> bool:
    """Whether OPNsense's timer put the rules back after that load."""
    return write.applied_response[CUT_OFF_KEY] in _BY_THE_TIMER


def still_to_settle(alert: Any) -> bool:
    """Whether an alert, also a resolved one, is the record of something that only a person
    or a kept load ends (:func:`what_is_held`)."""
    from app.models.alert_rules import UNRECORDED_CHANGE_KEY

    return UNRECORDED_CHANGE_KEY in (alert.extra_metadata or {})


def is_settled(write: Any) -> bool:
    """Whether a waiting write is a change from a gateway page that cut FreeSDN off and is
    gone, or whose alert a person resolved."""
    return bool((write.applied_response or {}).get(SETTLED_KEY))


def is_gone(write: Any) -> bool:
    """Whether such a change is known to be off the firewall: the newest configuration does
    not hold it."""
    return (write.applied_response or {}).get(SETTLED_KEY) == GONE


def _item(write: Any) -> str | None:
    """The item on the firewall that shows whether ``write`` is off it; None for a deletion,
    and where the item is not known."""
    if write.operation == "delete" or write.feature not in _ITEMS:
        return None
    item: str | None = (write.applied_response or {}).get("uuid") or write.target_id
    return item


def what_ends_them(waiting: list[Any], *, load: bool = True) -> str:
    """For the changes that cut FreeSDN off and that the firewall cannot show to be undone
    (:func:`_item`), what ends their record; empty without one. ``load``: a load is staged."""
    unknown = [write for write in waiting if is_unknown(write)]
    cut_off = [write for write in waiting if is_cut_off(write) and write not in unknown]
    said = [write.applied_response[_ENDS_KEY] for write in unknown]
    if not all(_item(write) for write in cut_off):
        said.append(
            "FreeSDN cannot see when a deletion, or a change whose item it does not know, is "
            f"undone: {what_ends(cut_off, load=load)} ends that"
        )
    return "; ".join(said)


def what_ends(cut_off: list[Any], *, load: bool) -> str:
    """What ends the record of changes that cut FreeSDN off, but for removing them. A restart
    does it for the traffic shaper only: the packet filter may have been switched off after it
    to let FreeSDN in (E823). ``load``: one is staged; a gateway without a site has none."""
    kept = "a staged load that is kept"
    if all(".shaper." in write.feature for write in cut_off):
        restart = "a restart from the gateway's own page, which asks first,"
        return f"{kept}, or {restart}" if load else restart
    # The load of a rule leaves the alias tables as they are (``LoadHistory.tables``).
    what = "an alias" if any("alias" in write.feature for write in cut_off) else "a rule"
    page = f"a change of {what} on the gateway's own page that is kept"
    return f"{kept}, or {page}" if load else f"{kept} (a gateway needs a site for one), or {page}"


def where_to_load(history: LoadHistory, staged: bool, waiting: list[Any]) -> str:
    """For a refusal's "load the staged changes first": the change that does it, when one
    is pending (:func:`stage_the_load`), and what has to go before it when the last load
    cut FreeSDN off. No gateway page can take that out: each loads what waits."""
    said = [f"{history.loads[0]} under Pending changes"] if staged else []
    if any(is_cut_off(write) for write in waiting):
        said.append(
            "the last load cut FreeSDN off, so delete what did that before you load: on the "
            "firewall itself or with a staged delete, as the gateway pages cannot"
        )
    if ends := what_ends_them(waiting, load=staged):
        said.append(ends)
    return f" ({'; '.join(said)})" if said else ""


def _load_note(history: LoadHistory, others: list[ConfigHistoryEntry], cut_off: bool) -> str:
    """What the load FreeSDN staged would put into effect."""
    note = (
        f"Staged by FreeSDN: loads the {history.what} changes applied on this firewall and "
        "not running yet. They are taken back if they cut FreeSDN off."
    )
    if others:
        named = "; ".join(
            f"{entry.username or 'unknown user'}: {entry.description or 'no description'}"[:120]
            for entry in others[:_NAMED]
        )
        more = f" and {len(others) - _NAMED} more" if len(others) > _NAMED else ""
        note += f" It also loads what was saved outside FreeSDN since ({named}{more})."
    if cut_off:
        note += (
            " The last load cut FreeSDN off: change or remove what does that on the "
            "firewall before you apply this."
        )
    return note


async def stage_the_load(db: Any, record_id: UUID, history: LoadHistory, client: Any) -> bool:
    """Stage the load of ``history`` for this firewall, unless one is pending; a pending one
    FreeSDN staged gets its note as things are now. Whether one is pending after this.

    No page can stage it, and an applied change stayed saved and not running, with every
    IPsec, WireGuard, DHCP and tunnel change refused, until the firewall restarted."""
    from app.adapters.exceptions import AdapterError
    from app.models.core import Controller
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_opnsense_firewall import (
        _records_of_the_box,
        _waiting_writes,
        others_since,
    )
    from app.services.adapter_staging import AdapterStagingService
    from app.services.device_writes import ledger_session, request_actor_id

    try:
        async with ledger_session(db) as ledger:
            records = await _records_of_the_box(ledger, record_id)
            waiting = await _waiting_writes(ledger, records, history)
            others: list[ConfigHistoryEntry] = []
            with contextlib.suppress(AdapterError):
                others = await others_since(ledger, records, waiting, history, client)
            cut_off = any(is_cut_off(write) for write in waiting) or bool(
                await _unrecorded(ledger, records, history, False)
            )
            note = reply_text(_load_note(history, others, cut_off))
            payload = {OWN_LOAD_KEY: True, NOTED_KEY: others[0].backup_id if others else None}
            # A staged change names a controller: this record's, or another of the box's.
            found = await ledger.execute(
                select(Controller).where(
                    Controller.id.in_(records), Controller.deleted_at.is_(None)
                )
            )
            controllers = {row.id: row for row in found.scalars()}
            controller = controllers.get(record_id) or next(iter(controllers.values()), None)
            controller = controller or await _pair_one(ledger, records)
            if controller is None:
                return False
            controllers[controller.id] = controller
            pending = (
                (
                    await ledger.execute(
                        select(AdapterPendingChange)
                        .where(
                            AdapterPendingChange.controller_id.in_(controllers),
                            AdapterPendingChange.feature == history.loads[0],
                            AdapterPendingChange.status == "pending",
                        )
                        .order_by(AdapterPendingChange.created_at)
                        .limit(1)
                    )
                )
                .scalars()
                .first()
            )
            if pending is not None:
                known = pending.payload or {}
                if known.get(OWN_LOAD_KEY) and (pending.notes, known) != (note, payload):
                    pending.notes, pending.payload = note, payload
                    await ledger.commit()
                return True
            org_id, site_id, _name = await _owner(ledger, controller.id)
            await AdapterStagingService(ledger).stage_change(
                organization_id=org_id,
                controller_id=controller.id,
                site_id=site_id,
                feature=history.loads[0],
                operation="create",
                payload={},
                notes=note,
                actor_id=request_actor_id(),
                _own=payload,
            )
            return True
    except Exception:  # noqa: BLE001 - see the module's docstring
        logger.warning("OPNsense: the load of the staged changes was not staged", exc_info=True)
        return False


async def way_on(
    db: Any, record_id: UUID, history: LoadHistory, client: Any, waiting: list[Any]
) -> str:
    """For a change refused because of what waits: :func:`where_to_load`, with the way on
    there. The load is staged, and the alert about a page's change that cut FreeSDN off is
    open: a gateway without a site has no such load, and a person who resolves that alert
    lets changes through (:func:`resolved_by_a_person`)."""
    staged = await stage_the_load(db, record_id, history, client)
    await _open_again(db, record_id, history, waiting)
    return where_to_load(history, staged, waiting)


async def _open_again(db: Any, record_id: UUID, history: LoadHistory, waiting: list[Any]) -> None:
    """Open the alert about a page's change that still waits and that nobody settled, when a
    rule, a plugin or somebody who may not settle it resolved it: with what it said."""
    from app.models.alert_rules import Alert
    from app.services.adapter_opnsense_firewall import _records_of_the_box
    from app.services.device_writes import ledger_session

    answers = [write.applied_response or {} for write in waiting if not is_settled(write)]
    codes = {answer[CUT_OFF_KEY] for answer in answers if CUT_OFF_KEY in answer}
    if not codes:
        return
    try:
        async with ledger_session(db) as ledger:
            records = await _records_of_the_box(ledger, record_id)
            for not_saved in {code == LOAD_NEWER_NOT_SAVED for code in codes}:
                if await _open_alerts(ledger, records, history, not_saved=not_saved):
                    continue
                last = await ledger.scalar(
                    select(Alert)
                    .where(
                        Alert.source == ALERT_SOURCE,
                        Alert.fingerprint.in_(
                            [_fingerprint(record, history, not_saved) for record in records]
                        ),
                    )
                    .order_by(Alert.fired_at.desc())
                    .limit(1)
                )
                code = next(c for c in codes if (c == LOAD_NEWER_NOT_SAVED) == not_saved)
                text = last.message if last is not None else _NOTES.get(code, NOT_RUNNING)
                await _alert(ledger, records, record_id, history, code, text, not_saved)
            await ledger.commit()
    except Exception:  # noqa: BLE001 - see the module's docstring
        logger.warning("OPNsense: what a load left behind has no open alert", exc_info=True)


async def _pair_one(db: Any, records: list[UUID]) -> Any:
    """A controller for a gateway that has none yet: only a staged change paired one, so
    what a page's change left behind had no load to clear it. None without a site."""
    from app.modules.firewall.models import GatewayConnection
    from app.modules.firewall.paired_controller import paired_controller

    for record in records:
        gateway = await db.get(GatewayConnection, record)
        if gateway is None or gateway.deleted_at is not None:
            continue
        if (controller := await paired_controller(db, gateway)) is not None:
            return controller
    return None


async def _owner(db: Any, record_id: UUID) -> tuple[UUID, UUID | None, str]:
    """The organization, site and name of a gateway or controller record."""
    from app.models.core import Controller, Site
    from app.modules.firewall.models import GatewayConnection

    gateway = await db.get(GatewayConnection, record_id)
    if gateway is not None and gateway.deleted_at is None:
        return gateway.org_id, gateway.site_id, gateway.name
    row = (
        await db.execute(
            # freesdn:include-deleted -- one removed while its load ran still says whose
            # firewall the alert is about.
            select(Site.organization_id, Site.id, Controller.name)
            .join(Controller, Controller.site_id == Site.id)
            .where(Controller.id == record_id)
            .execution_options(include_deleted=True)
        )
    ).one()
    return row[0], row[1], row[2]


async def newer_than_its_note(
    db: Any, change: Any, history: LoadHistory, client: Any
) -> str | None:
    """Why the load FreeSDN staged itself (``change``) is not run unasked: somebody saved
    changes since its note was written, and it loads those too. The note names them after
    this, so the same Apply again is an answer. None for any other load."""
    from app.adapters.exceptions import AdapterError
    from app.services.adapter_opnsense_firewall import (
        _records_of_the_box,
        _waiting_writes,
        others_since,
    )

    payload = change.payload or {}
    if not payload.get(OWN_LOAD_KEY):
        return None
    records = await _records_of_the_box(db, change.controller_id)
    waiting = await _waiting_writes(db, records, history)
    others: list[ConfigHistoryEntry] = []
    with contextlib.suppress(AdapterError):
        others = await others_since(db, records, waiting, history, client)
    if not others or others[0].backup_id == payload.get(NOTED_KEY):
        return None
    await stage_the_load(db, change.controller_id, history, client)
    return (
        "Changes were saved on this firewall outside FreeSDN since this load was staged, and "
        "it would load them too. Nothing was loaded. Its note under Pending changes names "
        "them now: read it, then apply the load again."
    )


async def _hold(db: Any, change_ids: list[UUID]) -> None:
    """Lock these changes until the commit, always in the same order, and after the alert
    about them: a person who resolves it and a load that ends meanwhile each wrote back
    what they had read, and what the other one had noted was gone."""
    from app.models.staging import AdapterPendingChange

    await db.execute(
        select(AdapterPendingChange.id)
        .where(AdapterPendingChange.id.in_(change_ids))
        .order_by(AdapterPendingChange.id)
        .with_for_update()
    )


async def _left_behind(db: Any, records: list[UUID], history: LoadHistory) -> list[tuple[Any, Any]]:
    """What a load of ``history`` left behind: each row, and it as a waiting write."""
    staged = [(row, row) for row in await _marked(db, records, history)]
    return staged + [(row, _as_waiting(row)) for row in await _page_changes(db, records, history)]


async def _marked(db: Any, records: list[UUID], history: LoadHistory) -> list[Any]:
    """The staged writes of ``history`` marked as not running."""
    from app.models.staging import AdapterPendingChange

    found = await db.execute(
        select(AdapterPendingChange)
        .where(
            AdapterPendingChange.controller_id.in_(records),
            AdapterPendingChange.feature.in_(history.writes),
            AdapterPendingChange.applied_response[NOT_RUNNING_KEY].astext.is_not(None),
        )
        .execution_options(populate_existing=True)
    )
    return list(found.scalars())


async def _page_changes(db: Any, records: list[UUID], history: LoadHistory) -> list[Any]:
    """The changes made at once whose load cut FreeSDN off, whatever became of their rows
    since: an operator who settles one changes nothing on the firewall. Only of the pages'
    own rows, which name this gateway and belong to its organization."""
    from app.models.staging import AdapterPendingChange
    from app.modules.firewall.models import GatewayConnection
    from app.services.adapter_opnsense_firewall import _made_on_gateway

    record = AdapterPendingChange.payload[CUT_OFF_KEY]
    # freesdn:include-deleted -- whose gateway it is stays true once it is removed.
    owners = select(GatewayConnection.org_id).where(GatewayConnection.id.in_(records))
    found = await db.execute(
        select(AdapterPendingChange)
        .where(
            _made_on_gateway(records),
            AdapterPendingChange.organization_id.in_(owners),
            record["gateway_id"].astext == AdapterPendingChange.payload["gateway_id"].astext,
            record["load"].astext == history.loads[0],
        )
        .execution_options(populate_existing=True, include_deleted=True)
    )
    return list(found.scalars())


def _saved_at(row: Any, record: dict[str, Any]) -> datetime:
    """When the change was saved; when it was recorded, right before, for a record that
    does not say."""
    with contextlib.suppress(KeyError, TypeError, ValueError):
        at = datetime.fromisoformat(record["saved_at"])
        if at.tzinfo is not None:
            return at
    recorded: datetime = row.created_at
    return recorded


def _as_waiting(row: Any) -> Any:
    """Such a change as one waiting write, as ``_waiting_writes`` lists the staged ones."""
    from app.services.adapter_opnsense_firewall import RESTORE_POINT_KEY

    record = row.payload[CUT_OFF_KEY]
    outcome = record.get("outcome")
    answer = {RESTORE_POINT_KEY: record.get("restore_point"), "uuid": record.get("uuid")}
    if settled := record.get(SETTLED_KEY):
        answer[SETTLED_KEY] = settled
    if settled != GONE:
        answer[CUT_OFF_KEY] = outcome
        # Also when nothing was put back (E822): the next load of the rules cuts FreeSDN off
        # again, once somebody let it in at the console.
        answer[NOT_RUNNING_KEY] = _NOTES.get(outcome, NOT_RUNNING)
    return SimpleNamespace(
        id=row.id,
        feature=record.get("feature") or "",
        operation=row.operation,
        target_id=None,
        applied_at=_saved_at(row, record),
        applied_response=answer,
    )


async def page_changes_waiting(db: Any, records: list[UUID], history: LoadHistory) -> list[Any]:
    """The changes made on the gateway pages that cut FreeSDN off, as waiting writes. The
    next load took the newest history entry, which holds them, as what to put back."""
    return [_as_waiting(row) for row in await _page_changes(db, records, history)]


def _mark(row: Any, note: str) -> None:
    row.applied_response = {**(row.applied_response or {}), NOT_RUNNING_KEY: note}
    if note not in (row.notes or ""):
        row.notes = f"{row.notes or ''} {note}".strip()


def _is_page_change(row: Any) -> bool:
    return CUT_OFF_KEY in (row.payload or {})


def _settled(row: Any, by: str) -> None:
    row.payload = {**row.payload, CUT_OFF_KEY: {**row.payload[CUT_OFF_KEY], SETTLED_KEY: by}}


def _only_the_way_back(row: Any) -> None:
    """Take the mark back, but for where to go back to until a load is kept: a staged
    write's applied response says that anyway."""
    if _is_page_change(row):
        _settled(row, GONE)
        return
    _unmark(row)
    row.applied_response = {**(row.applied_response or {}), GONE_KEY: True}


def _unmark(row: Any) -> None:
    if _is_page_change(row):
        row.payload = {key: value for key, value in row.payload.items() if key != CUT_OFF_KEY}
        return
    answer = dict(row.applied_response or {})
    note = str(answer.pop(NOT_RUNNING_KEY, "") or "")
    row.applied_response = answer
    if note:
        row.notes = (row.notes or "").replace(note, "").strip() or None


async def _open_alerts(
    db: Any,
    records: list[UUID],
    history: LoadHistory,
    *,
    not_saved: bool = False,
    hold: bool = False,
    fresh: bool = False,
) -> list[Any]:
    """The open alerts of one kind; ``hold``: locked until the commit (before ``_hold``);
    ``fresh``: as they are after a statement that changed them."""
    from app.models.alert_rules import Alert

    found = select(Alert).where(
        Alert.source == ALERT_SOURCE,
        Alert.status.in_(_OPEN),
        Alert.fingerprint.in_([_fingerprint(r, history, not_saved) for r in records]),
    )
    if hold:
        found = found.with_for_update()
    if fresh:
        found = found.execution_options(populate_existing=True)
    return list((await db.execute(found.order_by(Alert.fired_at))).scalars())


def _fingerprint(record_id: UUID, history: LoadHistory, not_saved: bool) -> str:
    """One alert for what the firewall holds and does not run, and one for others' changes
    FreeSDN could not save again: no later load ends that one, or writes over which entry
    to restore."""
    kind = ":not_saved" if not_saved else ""
    return f"{ALERT_SOURCE}:{history.loads[0]}:{record_id}{kind}"


async def what_is_held(
    db: Any, record_id: UUID, records: list[UUID], history: LoadHistory, waiting: list[Any]
) -> list[Any]:
    """What is saved on this firewall and cut FreeSDN off when it was loaded: the one answer
    for all that starts it without a way back (a restart, a halt, an update, an apply of
    another service), from every page. Of the ``waiting`` writes those marked so. And what
    only an alert records (``UNRECORDED_CHANGE_KEY``), as a waiting write of its own:
    somebody's saved rule cut FreeSDN off with a load that nothing of FreeSDN's waited for,
    so nothing was marked, and a restart started it unasked (E869). Or one of FreeSDN's was
    marked, and that one gone from the firewall ended it (E873). That alert is opened
    again when it was resolved without settling this (:func:`resolved_by_a_person`): a person
    ends it there, also for a gateway without a site, which has no staged load."""
    from app.services.adapter_opnsense_firewall import RESTORE_POINT_KEY

    marked = [write for write in waiting if NOT_RUNNING_KEY in (write.applied_response or {})]
    held = list(marked)
    back_to = (waiting[0].applied_response or {}).get(RESTORE_POINT_KEY) if waiting else None
    for not_saved in (False, True):
        if not (found := await _unrecorded(db, records, history, not_saved)):
            continue
        codes = [(alert.details or {}).get("outcome") for alert in found]
        # The box can be there under two records, each with an alert of its own.
        code = next((code for code in codes if code in _STAYED_OUT), codes[-1])
        runs = {alert.runs for alert in found if alert.runs}
        unknown = SimpleNamespace(
            # The same for as long as this is asked about (``TOLD_KEY``).
            id=found[0].id,
            # It can also have been FreeSDN's own, unless that load had none.
            feature=_UNKNOWN if code == LOAD_NOT_PUT_BACK and not marked else f"perhaps {_UNKNOWN}",
            operation="found by the load",
            target_id=None,
            applied_at=found[-1].last_occurrence_at,
            applied_response={
                NOT_RUNNING_KEY: _NOTES.get(code or "", NOT_RUNNING),
                CUT_OFF_KEY: code,
                _ENDS_KEY: _ends_unknown(history, code, load=back_to in runs),
                RUNS_KEY: runs,
            },
        )
        await _open_again(db, record_id, history, [unknown])
        held.append(unknown)
    return held


async def _unrecorded(
    db: Any, records: list[UUID], history: LoadHistory, not_saved: bool
) -> list[Any]:
    """The alerts of one kind, open or not, that are the only record of a change. ``runs``:
    the configuration FreeSDN got in with after that load, None when it is not known."""
    from app.models.alert_rules import UNRECORDED_CHANGE_KEY, Alert

    runs = func.nullif(Alert.extra_metadata[UNRECORDED_CHANGE_KEY].astext, "true").label("runs")
    found = await db.execute(
        select(Alert.id, Alert.details, Alert.last_occurrence_at, runs)
        .where(
            Alert.source == ALERT_SOURCE,
            Alert.fingerprint.in_([_fingerprint(r, history, not_saved) for r in records]),
            Alert.extra_metadata.has_key(UNRECORDED_CHANGE_KEY),
        )
        .order_by(Alert.fired_at)
    )
    return list(found.all())


async def _settle_unrecorded(
    db: Any, records: list[UUID], history: LoadHistory, not_saved: bool
) -> None:
    """Nothing is held for the sake of these alerts any more."""
    from app.models.alert_rules import UNRECORDED_CHANGE_KEY, Alert

    without = Alert.extra_metadata.op("-", return_type=JSONB)(literal(UNRECORDED_CHANGE_KEY, Text))
    await db.execute(
        update(Alert)
        .where(
            Alert.source == ALERT_SOURCE,
            Alert.fingerprint.in_([_fingerprint(r, history, not_saved) for r in records]),
            Alert.extra_metadata.has_key(UNRECORDED_CHANGE_KEY),
        )
        .values(extra_metadata=without)
        .execution_options(synchronize_session=False)
    )


def _ends_unknown(history: LoadHistory, code: str | None, *, load: bool = False) -> str:
    """What ends such an alert (``code``: its outcome). A ``load`` does where one is made then
    (``refuse_after_a_lockout``), but not one of the rules alone: it can be about an alias,
    whose table only a load of the aliases or a restart fills. Nor does any load end the one
    that says which entry to restore."""
    said = (
        "once that is gone, which FreeSDN cannot see, a person who may change the firewall "
        "resolves the alert about it on the Alerts page"
    )
    if code in _BY_THE_TIMER:
        return (
            f"{said}; OPNsense puts the previous rules back by itself, so when FreeSDN is in "
            "again without anybody's help, nothing else is wrong and the alert can be resolved"
        )
    if code != LOAD_RUNS_PREVIOUS:
        return said
    said += (
        "; it can be a change made outside FreeSDN, so removing FreeSDN's own does not have to "
        "be enough"
    )
    if not load:
        return said
    what = "an alias" if history.tables else f"a {history.what}"
    return (
        f"{said}; a load of all that is saved ends it too, once it is kept "
        f"({what} change on the gateway's own page makes one)"
    )


async def firewalls_with_an_alert(db: Any) -> bool:
    """Whether an alert about what a load left behind is open that can end by itself
    (:func:`settle_from_poll`)."""
    from app.models.alert_rules import Alert

    found = await db.execute(
        select(Alert.id)
        .where(
            Alert.source == ALERT_SOURCE,
            Alert.status.in_(_OPEN),
            Alert.fingerprint.not_like("%:not_saved"),
        )
        .limit(1)
    )
    return found.first() is not None


async def settle_from_poll(db: Any, record_id: UUID, client: Any) -> None:
    """End what a load left behind when the firewall, which just answered the health poll,
    shows that nothing of it waits: nobody has to make another change for that. Only the
    open alerts are looked for, so a firewall without one is not asked anything."""
    from app.services.adapter_opnsense_firewall import (
        FILTER_HISTORY,
        SHAPER_HISTORY,
        _records_of_the_box,
        _settle_loaded,
    )

    try:
        records = await _records_of_the_box(db, record_id)
        for history in (FILTER_HISTORY, SHAPER_HISTORY):
            if await _open_alerts(db, records, history):
                left = await _settle_loaded(db, records, history, client)
                await settle(db, record_id, history, left=left, client=client)
    except Exception:  # noqa: BLE001 - see the module's docstring
        logger.warning("OPNsense: what a load left behind was not looked at", exc_info=True)


async def resolved_by_a_person(db: Any, alert: Any, user: Any) -> None:
    """A person resolved the alert about what a load left behind: they say it is dealt with,
    so what others saved since is no reason to refuse a change any more (a gateway without a
    site has no staged load to clear it with, and every change was refused for good). Not so
    for a rule or a plugin that resolves alerts, nor for somebody who could not apply that
    load (``MAY_SETTLE``): the alert is resolved then, and nothing else. A restart is still
    asked about until the change is gone or a load was kept, as is where to go back to: it
    may not be dealt with. The staged writes stay as they are; their load settles them. A
    change that only the alert records is over with it (:func:`what_is_held`). In
    the caller's transaction, with an audit entry of its own."""
    from app.services.adapter_opnsense_firewall import (
        FILTER_HISTORY,
        SHAPER_HISTORY,
        _records_of_the_box,
    )
    from app.services.audit import AuditAction, AuditService, ResourceType

    kinds = {kind.loads[0]: kind for kind in (FILTER_HISTORY, SHAPER_HISTORY)}
    source, _, rest = str(alert.fingerprint or "").partition(":")
    load, _, about = rest.partition(":")
    if alert.source != ALERT_SOURCE or source != ALERT_SOURCE or load not in kinds:
        return
    record, _, not_saved = about.partition(":")
    history, record_id = kinds[load], UUID(record)
    records = await _records_of_the_box(db, record_id)
    site_id = alert.site_id
    with contextlib.suppress(NoResultFound):
        # Where the firewall is now.
        _org_id, site_id, _name = await _owner(db, record_id)
    may = user.has_permission(MAY_SETTLE) and user.site_level_allows(MAY_SETTLE, site_id)
    settled, rows = [], []
    if may:
        await _settle_unrecorded(db, records, history, bool(not_saved))
        await _hold(db, [row.id for row in await _page_changes(db, records, history)])
        rows = await _page_changes(db, records, history)
    for row in rows:
        cut_off = row.payload[CUT_OFF_KEY]
        # Each of the two alerts is about its own changes (``_fingerprint``).
        about_this = (cut_off.get("outcome") == LOAD_NEWER_NOT_SAVED) == bool(not_saved)
        if about_this and not cut_off.get(SETTLED_KEY):
            settled.append(row)
            _settled(row, RESOLVED)
    await AuditService(db).log(
        action=AuditAction.UPDATE,
        resource_type=ResourceType.ALERT,
        resource_id=alert.id,
        resource_name=alert.title,
        organization_id=alert.organization_id,
        site_id=alert.site_id,
        actor_id=user.id,
        actor_email=getattr(user, "email", None),
        extra_metadata={
            "gateway_id": str(record_id),
            "settled": "saved changes whose load cut FreeSDN off"
            if may
            else f"nothing: that needs {MAY_SETTLE} at the firewall's site",
            "changes": [str(row.id) for row in settled],
        },
        tags=["opnsense", "load", "alert_resolved"],
        strict=True,
    )


async def load_cut_off(
    db: Any,
    record_id: UUID,
    history: LoadHistory,
    code: str | None,
    text: str,
    started: list[Any],
    page: PageChange | None = None,
) -> None:
    """After a load that cut FreeSDN off and was not simply put back (``code``, the guard's
    outcome): the waiting writes it ``started``, and the change made at once it was for
    (``page``), are marked with what holds for them now, and a critical alert says it until
    they run or are gone (:func:`settle`). They read "applied", and the firewall's next
    restart starts them with nobody looking. Each state is written whole: nothing of the
    one before it stays. The alert itself is the record too (:func:`what_is_held`): somebody
    else's saved change can be what does it, and which one is not known: also when it is only
    in the entry to restore, which brings it back (E935)."""
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_opnsense_firewall import RESTORE_POINT_KEY, _records_of_the_box
    from app.services.alert_rules import AlertRuleService
    from app.services.device_writes import ledger_session

    not_saved = code == LOAD_NEWER_NOT_SAVED
    try:
        async with ledger_session(db) as ledger:
            records = await _records_of_the_box(ledger, record_id)
            for kind in (False, True):
                await _open_alerts(ledger, records, history, not_saved=kind, hold=True)
            await _hold(ledger, [write.id for write in started])
            for write in started:
                row = await ledger.get(AdapterPendingChange, write.id)
                if row is None:
                    continue
                # Not in the configuration this load read (``NOT_SAVED``), or perhaps not
                # (``NOT_PUT_BACK``): something else cuts off, and this stands for it, so its
                # own absence ends nothing.
                before = (write.applied_response or {}).get(NOT_RUNNING_KEY)
                absent = (before == NOT_SAVED and not not_saved) or (
                    before == NOT_PUT_BACK and code not in (LOAD_NEWER_NOT_SAVED, LOAD_NOT_PUT_BACK)
                )
                if _is_page_change(row):
                    record = {**row.payload[CUT_OFF_KEY], "outcome": code}
                    if record.pop(SETTLED_KEY, None) == GONE or absent:
                        record["uuid"] = None
                    row.payload = {**row.payload, CUT_OFF_KEY: record}
                    continue
                _unmark(row)
                if absent:
                    row.applied_response = {**(row.applied_response or {}), GONE_KEY: True}
                _mark(row, _NOTES.get(code or "", NOT_RUNNING))
            row = await ledger.get(AdapterPendingChange, page.change_id) if page else None
            if page is not None and row is not None:
                row.payload = {
                    **(row.payload or {}),
                    CUT_OFF_KEY: {
                        "gateway_id": str(record_id),
                        "load": history.loads[0],
                        "feature": page.feature,
                        "saved_at": page.saved_at.isoformat(),
                        "restore_point": page.runs.backup_id if page.runs else None,
                        "uuid": page.item,
                        "outcome": code,
                    },
                }
            # What that load went back to, where it is known and let FreeSDN in.
            runs = page.runs.backup_id if page and page.runs else None
            if runs is None and started:
                runs = (started[0].applied_response or {}).get(RESTORE_POINT_KEY)
            key: str | bool = True if code in _STAYED_OUT else runs or True
            alerts = AlertRuleService(ledger)
            if not_saved:
                # It is in the entry to restore, not in what is saved now.
                await _settle_unrecorded(ledger, records, history, False)
                for alert in await _open_alerts(ledger, records, history):
                    await alerts.resolve_alert(
                        alert.id, None, note="A later load ended otherwise: see its own alert."
                    )
            await _alert(ledger, records, record_id, history, code, text, not_saved, key)
            await ledger.commit()
            await alerts.deliver_resolutions()
    except Exception:  # noqa: BLE001 - see the module's docstring
        logger.error("OPNsense: the alert about a load that cut FreeSDN off failed", exc_info=True)


async def _alert(
    ledger: Any,
    records: list[UUID],
    record_id: UUID,
    history: LoadHistory,
    code: str | None,
    text: str,
    not_saved: bool,
    unrecorded: str | bool = False,
) -> None:
    from app.models.alert_rules import UNRECORDED_CHANGE_KEY, Alert, AlertRule
    from app.services.alert_rules import _fired_owed
    from app.services.automation import _system_alert_rule_id

    now = datetime.now(UTC)
    details = {"record_id": str(record_id), "outcome": code}
    # Also what an earlier one recorded and nobody settled: this one is where a person can.
    if not unrecorded and (known := await _unrecorded(ledger, records, history, not_saved)):
        unrecorded = known[-1].runs or True
    # Not the load: once it has no way back it is refused, and this text stays.
    ends = _ends_unknown(history, code)
    ends = f"{ends[:1].upper()}{ends[1:]}."
    if unrecorded and ends not in text:
        text = f"{text} {ends}"
    mark = {UNRECORDED_CHANGE_KEY: unrecorded} if unrecorded else {}
    if alerts := await _open_alerts(ledger, records, history, not_saved=not_saved):
        alerts[0].message = text
        if mark:
            alerts[0].extra_metadata = {**(alerts[0].extra_metadata or {}), **mark}
        alerts[0].details = details
        alerts[0].last_occurrence_at = now
        alerts[0].occurrence_count = (alerts[0].occurrence_count or 1) + 1
        return
    org_id, site_id, name = await _owner(ledger, record_id)
    rule_id = await _system_alert_rule_id(
        ledger,
        org_id,
        name=_ALERT_RULE,
        description="System rule owning the alerts about OPNsense changes that "
        "are saved and would cut FreeSDN off.",
    )
    # freesdn:include-deleted -- the rule just found or made, which is there.
    rule = await ledger.get(AlertRule, rule_id)
    ledger.add(
        Alert(
            organization_id=org_id,
            site_id=site_id,
            rule_id=rule_id,
            severity="critical",
            title=f"{name}: changes made outside FreeSDN are no longer saved"
            if not_saved
            else f"{name}: loading its saved changes cuts FreeSDN off",
            message=text,
            details=details,
            fingerprint=_fingerprint(record_id, history, not_saved),
            source=ALERT_SOURCE,
            fired_at=now,
            last_occurrence_at=now,
            # Announced by the alert sweep.
            extra_metadata={**_fired_owed(rule), **mark},
        )
    )


async def _gone(write: Any, client: Any) -> bool:
    """Whether the firewall no longer holds what ``write`` made or changed. Not known (a
    deletion, a read that failed) is no, and so is a change that comes back with the
    history entry the operator was told to restore (``NOT_SAVED``), or that is off the
    firewall while FreeSDN stayed out (``NOT_PUT_BACK``: the entry from before it holds a
    change of somebody else's), until they say that is dealt with, or one that was gone
    before the last load (``GONE_KEY``): something else cut FreeSDN off."""
    from app.adapters.exceptions import AdapterError

    answer = write.applied_response or {}
    item_id = _item(write)
    if client is None or not item_id:
        return False
    reader, key = _ITEMS[write.feature]
    stays_out = answer.get(NOT_RUNNING_KEY) in (NOT_SAVED, NOT_PUT_BACK)
    if answer.get(GONE_KEY) or (stays_out and not is_settled(write)):
        return False
    try:
        return not _holds_item(await getattr(client, reader)(str(item_id)), key)
    except AdapterError:
        return False


async def settle(
    db: Any,
    record_id: UUID,
    history: LoadHistory,
    *,
    left: list[Any] | None = None,
    client: Any = None,
    kept: bool = False,
    all_runs: bool = False,
) -> None:
    """Take back what no longer holds. ``left``: the writes that still wait after a load was
    kept, or put everything it started back; not given, those the records say. ``kept``: a
    load was, so what was gone before it has nothing to say any more: its way back is older
    than that load. One still there that the load did not start (an alias waits past a load
    of the rules) goes on waiting, also when a person resolved its alert. A mark goes
    with a change that does not wait any more or that the firewall no longer holds (where to
    go back to stays then: ``_only_the_way_back``), and the alert with the last mark, but for
    the one about others' changes FreeSDN could not save again: no load brings those back. A
    load FreeSDN staged itself is discarded when it has nothing left to load. ``all_runs``:
    the whole saved configuration was loaded and FreeSDN got in (``LoadHistory.loads_all``).
    Only that ends here what an alert alone records (:func:`what_is_held`): that nothing of
    FreeSDN's own waits says nothing about it, and the load that can end it stays."""
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_opnsense_firewall import _records_of_the_box, _waiting_writes
    from app.services.adapter_staging import AdapterStagingService
    from app.services.alert_rules import AlertRuleService
    from app.services.device_writes import ledger_session

    try:
        async with ledger_session(db) as ledger:
            records = await _records_of_the_box(ledger, record_id)
            if left is None:
                left = await _waiting_writes(ledger, records, history)
            waiting = {write.id for write in left}
            marked = await _left_behind(ledger, records, history)
            # The firewall is asked before anything is held.
            gone = {
                row.id: write.applied_response
                for row, write in marked
                if row.id in waiting and not is_gone(write) and await _gone(write, client)
            }
            still_open = await _open_alerts(ledger, records, history, hold=True)
            if all_runs and await _unrecorded(ledger, records, history, False):
                await _settle_unrecorded(ledger, records, history, False)
                still_open = await _open_alerts(ledger, records, history, fresh=True)
            if marked:
                await _hold(ledger, [row.id for row, _ in marked])
                marked = await _left_behind(ledger, records, history)
            standing = by_hand = False
            for row, write in marked:
                if row.id not in waiting or (kept and is_gone(write)):
                    _unmark(row)
                    waiting.discard(row.id)
                elif is_gone(write):
                    waiting.discard(row.id)
                elif row.id in gone and gone[row.id] == write.applied_response:
                    _only_the_way_back(row)
                    if _is_page_change(row):
                        # Nothing but its record said it waits.
                        waiting.discard(row.id)
                elif is_settled(write):
                    by_hand = True
                else:
                    standing = True
            alerts = AlertRuleService(ledger)
            if not waiting or (marked and not standing):
                note = "The changes run, or are gone from the firewall."
                if by_hand:
                    note = (
                        "The changes run or are gone from the firewall, but for those whose "
                        "alert a person resolved."
                    )
                for alert in still_open:
                    if not still_to_settle(alert):
                        await alerts.resolve_alert(alert.id, None, note=note)
            await ledger.commit()
            await alerts.deliver_resolutions()
            if waiting or await _unrecorded(ledger, records, history, False):
                return
            own = await ledger.execute(
                select(AdapterPendingChange.id, AdapterPendingChange.organization_id).where(
                    AdapterPendingChange.controller_id.in_(records),
                    AdapterPendingChange.feature == history.loads[0],
                    AdapterPendingChange.status == "pending",
                    AdapterPendingChange.payload[OWN_LOAD_KEY].astext == "true",
                )
            )
            for change_id, org_id in own.all():
                await AdapterStagingService(ledger).discard(change_id, organization_id=org_id)
    except Exception:  # noqa: BLE001 - see the module's docstring
        logger.warning("OPNsense: what a load left behind was not settled", exc_info=True)
