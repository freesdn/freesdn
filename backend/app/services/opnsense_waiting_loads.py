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
import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import Text, and_, func, literal, or_, select, update
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import DBAPIError, NoResultFound

from app.adapters.apply_context import open_write_ledger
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
from app.services.opnsense_not_loaded import LOADED_UP_TO_KEY

if TYPE_CHECKING:
    from app.services.adapter_opnsense_firewall import LoadHistory

logger = logging.getLogger(__name__)

# In the payload of a load FreeSDN staged itself: it may change its note, and discard it.
OWN_LOAD_KEY = "staged_by_freesdn"
# ... and the newest save of somebody else's its note knows of.
NOTED_KEY = "newest_save_noted"
# In a staged write's applied response: the note that says its load cut FreeSDN off.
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
# ... and in the record of a page's change: what its item was when it cut FreeSDN off
# (``_form``). An older form of the item can come back with a history entry, and is another.
FORM_KEY = "cut_off_form"
# In the payload of a staged restart: which changes its note said the restart would start,
# and when.
TOLD_KEY = "told_what_starts"
# In the payload of a change that was sent: how many of its writes went to which path, as
# the firewall's history names its saves, and when the last was over (``_freesdn_wrote``).
SENT_TO_KEY = "sent_to"
# In the payload of a change whose load goes out: on which firewall, of which kind, and the
# entry it goes back to. It is there until FreeSDN has on record how that load ended
# (``load_goes_out``, ``loads_not_seen``).
LOAD_SENT_KEY = "load_sent"
# What only FreeSDN itself writes into a payload: from anybody else it is dropped when a
# change is staged (``AdapterStagingService.stage_change``).
OWN_KEYS = frozenset(
    {
        OWN_LOAD_KEY,
        NOTED_KEY,
        CUT_OFF_KEY,
        TOLD_KEY,
        SENT_TO_KEY,
        LOAD_SENT_KEY,
        LOADED_UP_TO_KEY,
    }
)
ALERT_SOURCE = "opnsense_load"
# What only an alert records (``what_is_held``), where a refusal names the changes, and in its
# answer: what ends it.
_UNKNOWN = "a saved change FreeSDN does not know,"
_ENDS_KEY = "ends"
# ... and the configuration FreeSDN got in with after that load (``UNRECORDED_CHANGE_KEY``).
RUNS_KEY = "runs"
# ... and whether a load is made before that ends (``refuse_after_a_lockout``).
_LOADS_KEY = "loads"
# The outcomes after which OPNsense's timer puts the rules back (``left_to_the_timer``), and
# those after which FreeSDN is not known to get in with what was put back.
_BY_THE_TIMER = (LOAD_ROLLS_BACK, OUTCOME_UNKNOWN)
_STAYED_OUT = (LOAD_NOT_PUT_BACK, *_BY_THE_TIMER)
# The outcome of a load whose end is not on record.
LOAD_NOT_SEEN = "LOAD_NOT_SEEN"
_ALERT_RULE = "OPNsense: loading saved changes cuts FreeSDN off"
_NOT_SEEN = (
    "FreeSDN loaded {what} changes on this firewall ({at}) and was stopped meanwhile, or could "
    "not write to its database: how that load ended is not known. What is saved on the firewall "
    "may cut FreeSDN off, and a restart of the firewall starts all of it, so FreeSDN asks before "
    "one. Look at the last changes in the OPNsense GUI."
)
_NOT_NOTED = (
    "FreeSDN could not write to its database that this load goes out, so it would not know "
    "later whether the load cut FreeSDN off. Nothing was loaded. Try it again."
)
_OPEN = ("firing", "acknowledged")
# How many saves a load's note names.
_NAMED = 3
# What reads one item of a write's kind: whether the firewall still holds it.
_RULE = ("get_firewall_rule", "rule")
_ALIAS = ("get_alias", "alias")
_SOURCE_NAT = ("get_source_nat_rule", "rule")
_PORT_FORWARD = ("get_port_forward_rule", "rule")
# What OPNsense adds to an item when it is read, and works out anew each time (26.7).
_NOT_SAVED_WITH_IT = ("sort_order", "prio_group", "current_items", "last_updated")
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


def _settled_first(write: Any) -> bool:
    """Whether no load is made before the alert that records such a change is resolved."""
    return is_unknown(write) and not write.applied_response[_LOADS_KEY]


def may_have(held: list[Any]) -> str:
    """For a text that such changes cut FreeSDN off when they were loaded: "may have ", where
    all FreeSDN knows is that it did not see how that load ended."""
    codes = {(write.applied_response or {}).get(CUT_OFF_KEY) for write in held}
    return "may have " if codes == {LOAD_NOT_SEEN} else ""


def by_the_timer(write: Any) -> bool:
    """Whether OPNsense's timer put the rules back after that load."""
    return write.applied_response[CUT_OFF_KEY] in _BY_THE_TIMER


def still_to_settle(alert: Any) -> bool:
    """Whether an alert, also a resolved one, is the record of something that only a person
    or a kept load ends (:func:`what_is_held`). ``Alert.still_to_settle`` is this for a
    resolved one."""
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


def was_gone(write: Any) -> bool:
    """Whether what cut FreeSDN off, a page's change or a staged one, was off the firewall
    when FreeSDN last looked. A history entry somebody restores brings it back (E716)."""
    answer = write.applied_response or {}
    return is_gone(write) or (GONE_KEY in answer and NOT_RUNNING_KEY not in answer)


def _item(write: Any) -> str | None:
    """The item on the firewall that shows whether ``write`` is off it; None for a deletion,
    and where the item is not known."""
    if write.operation == "delete" or write.feature not in _ITEMS:
        return None
    item: str | None = (write.applied_response or {}).get("uuid") or write.target_id
    return item


def _seen_when_gone(write: Any) -> bool:
    """Whether the firewall shows that this change was taken off it: not a change whose item
    is not known, nor one that is off it already (``NOT_SAVED``) or may be while something
    else cuts FreeSDN off (``NOT_PUT_BACK``, until a person resolved its alert)."""
    note = (write.applied_response or {}).get(NOT_RUNNING_KEY)
    may_be_off = note == NOT_SAVED or (note == NOT_PUT_BACK and not is_settled(write))
    return bool(_item(write)) and not may_be_off


def _ends_with_its_alert(write: Any) -> bool:
    """Whether FreeSDN sees that this change is off the firewall once a person resolved the
    alert about it: one from a page that could not be put back (E846)."""
    answer = write.applied_response or {}
    not_put_back = answer.get(NOT_RUNNING_KEY) == NOT_PUT_BACK and not is_settled(write)
    return bool(_item(write)) and not_put_back and CUT_OFF_KEY in answer


def _what_ends(waiting: list[Any], load: bool, refused: str | None = None) -> str:
    """What ends the record of changes that cut FreeSDN off and are not removed. A restart
    does it for the traffic shaper only: the packet filter may have been switched off after it
    to let FreeSDN in (E823). ``load``: one is staged; only a gateway with a site has one.
    ``refused``: the page's own change this is said about, when a person can confirm it."""
    kept = "a staged load that is kept"
    if all(".shaper." in write.feature for write in waiting):
        restart = "a restart from the gateway's own page, which asks first,"
        return f"{kept}, or {restart}" if load else restart
    if load:
        return kept
    # The load of a rule leaves the alias tables as they are (``LoadHistory.tables``).
    what = "an alias" if any("alias" in write.feature for write in waiting) else "a rule"
    page = (
        f"a change of {what} on the gateway's own page that is kept (resolve the alert about it "
        "first)"
    )
    if refused and (what == "a rule" or "alias" in refused):
        page = "this change, once the alert about them is resolved and it is kept,"
    return f"{kept} (a gateway needs a site for one), or {page}"


def what_ends_them(waiting: list[Any], *, load: bool = True, refused: str | None = None) -> str:
    """For the changes that cut FreeSDN off and that the firewall cannot show to be dealt
    with (:func:`_seen_when_gone`), what ends their record; empty without one. ``load``: a
    load can. What only an alert records says itself what ends it, and comes first: no load
    is made before that (``refuse_after_a_lockout``)."""
    said = [write.applied_response[_ENDS_KEY] for write in waiting if is_unknown(write)]
    cut_off = [write for write in waiting if is_cut_off(write) and not is_unknown(write)]
    if not all(_seen_when_gone(write) or _ends_with_its_alert(write) for write in cut_off):
        said.append(
            "FreeSDN cannot see when a deletion, a change whose item it does not know, one it "
            "could not put back or one that is no longer saved is dealt with: "
            f"{_what_ends(cut_off, load, refused)} ends that"
        )
    return "; ".join(said)


def what_to_do_first(held: list[Any], *, load: bool, refused: str | None = None) -> str:
    """For a change refused because it would start ``held``, which cut FreeSDN off: what an
    operator can do that ends the refusal (E763). FreeSDN sees a removal, but not always a
    correction. ``load``: this firewall can have staged changes, a load among them. Short, as
    a tunnel keeps 500 characters of why it was refused, and a way on may follow this."""
    ends = what_ends_them(held, load=load, refused=refused)
    staged = " or with a staged delete" if load else ""
    first = f"remove them first, on the firewall itself{staged}"
    if any(_ends_with_its_alert(write) for write in held):
        # Not "them": what cuts FreeSDN off can be a change somebody else saved (E846).
        first = (
            f"first remove what cuts FreeSDN off, on the firewall itself{staged}, and resolve "
            "the alert about it"
        )
    elif not any(_seen_when_gone(write) for write in held):
        return f"deal with them first ({ends})"
    if ends:
        return f"{first} ({ends})"
    if load:
        return f"{first}; once corrected, load them under Pending changes"
    return f"{first}; once they are corrected, {_what_ends(held, load, refused)} ends this"


def where_to_load(
    history: LoadHistory, staged: bool, waiting: list[Any], refused: str | None = None
) -> str:
    """For a refusal because of what waits, what comes first: the staged load, when one is
    pending (:func:`stage_the_load`), and what has to go before it when the last load cut
    FreeSDN off. No gateway page can take that out: each loads what waits. Without a load
    none is named: a person who resolves the alert lets the change through (E850).
    ``refused``: see :func:`_what_ends`."""
    cut_off = [write for write in waiting if is_cut_off(write)]
    ends = what_ends_them(waiting, load=staged, refused=refused)
    if staged and any(_settled_first(write) for write in cut_off):
        return (
            f"first remove what cuts FreeSDN off, on the firewall itself: {ends}. Then load the "
            f"staged changes ({history.loads[0]} under Pending changes)"
        )
    if staged:
        said = [f"{history.loads[0]} under Pending changes"]
        if cut_off:
            said.append(
                f"the last load {may_have(cut_off)}cut FreeSDN off, so delete or correct what did "
                "that before you load: on the firewall itself or with a staged delete, as the "
                "gateway pages cannot"
            )
        return f"load the staged changes first ({'; '.join([*said, *([ends] if ends else [])])})"
    none = "FreeSDN has no staged load for this gateway: a gateway needs a site for one"
    in_the_gui = (
        "apply the staged changes in the OPNsense GUI, and if this is still refused then, restart "
        "the firewall from the gateway's own page"
    )
    if not cut_off:
        return f"first {in_the_gui} ({none})"
    steps = [
        "first delete or correct what cut FreeSDN off when it was loaded, on the firewall itself, "
        "as the gateway pages cannot"
    ]
    if len(cut_off) < len(waiting):
        steps.append(in_the_gui)
    if all(is_settled(write) for write in cut_off):
        # Resolved already, and that did not let this change through (E848).
        return f"{', then '.join(steps)}; {_what_ends(cut_off, staged)} ends this"
    steps.append("resolve the alert about it, which lets this change through")
    return f"{', then '.join(steps)} ({none}{'; ' if ends else ''}{ends})"


def _load_note(
    history: LoadHistory,
    others: list[ConfigHistoryEntry],
    waiting: list[Any],
    way_back: bool,
    cut_off: bool,
    settle_first: bool,
    may: str = "",
) -> str:
    """What the load FreeSDN staged would put into effect. ``way_back``: whether FreeSDN
    knows the configuration from before it (E761). ``cut_off``: whether the last load cut
    FreeSDN off (``may``: :func:`may_have`). ``settle_first``: a load did, and what FreeSDN
    would go back to can hold what did that: nothing is promised then (E936)."""
    notes = [(write.applied_response or {}).get(NOT_RUNNING_KEY) for write in waiting]
    # What could not be put back may well run (E848).
    state = "that no load was kept with yet" if NOT_PUT_BACK in notes else "and not running yet"
    note = f"Staged by FreeSDN: loads the {history.what} changes applied on this firewall {state}."
    if way_back and not settle_first:
        note += " They are taken back if they cut FreeSDN off."
    elif not way_back:
        note += (
            " FreeSDN does not know the configuration from before them, so it cannot take them "
            "back if they cut FreeSDN off."
        )
    if others:
        named = "; ".join(
            # Who after what: "user@host: path" twice reads as a login in a URL, and hid the note.
            f"{entry.description or 'no description'} by {entry.username or 'unknown user'}"[:120]
            for entry in others[:_NAMED]
        )
        more = f" and {len(others) - _NAMED} more" if len(others) > _NAMED else ""
        note += f" It also loads what was saved outside FreeSDN since ({named}{more})."
    if settle_first:
        note += (
            f" A load {may}cut FreeSDN off: change or remove what does that on the firewall, and "
            "resolve the alert about it on the Alerts page, before you apply this."
        )
    elif cut_off:
        note += (
            f" The last load {may}cut FreeSDN off: change or remove what does that on the "
            "firewall before you apply this."
        )
    return note


async def stage_the_load(
    db: Any, record_id: UUID, history: LoadHistory, client: Any, *, noted: bool = True
) -> bool:
    """Stage the load of ``history`` for this firewall, unless one is pending; a pending one
    FreeSDN staged gets its note as things are now. Whether one is pending after this.
    ``noted``: whether the write being made now, not recorded yet, noted its history entry.

    No page can stage it, and an applied change stayed saved and not running, with every
    IPsec, WireGuard, DHCP and tunnel change refused, until the firewall restarted."""
    from app.adapters.exceptions import AdapterError
    from app.models.core import Controller
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_opnsense_firewall import (
        RESTORE_POINT_KEY,
        _records_of_the_box,
        _waiting_writes,
        others_since,
        way_back_known,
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
            way_back = noted
            if waiting:
                with contextlib.suppress(AdapterError):
                    way_back = await way_back_known(waiting, history, client)
            alerts = await _unrecorded(ledger, records, history, False)
            cut_off = any(is_cut_off(write) for write in waiting) or bool(alerts)
            alerts += await _unrecorded(ledger, records, history, True)
            answer = waiting[0].applied_response if waiting else None
            back_to = (answer or {}).get(RESTORE_POINT_KEY)
            settle_first = any(alert.runs is None or alert.runs != back_to for alert in alerts)
            unseen = {(alert.details or {}).get("outcome") for alert in alerts} == {LOAD_NOT_SEEN}
            may = "may have " if unseen and not any(is_cut_off(write) for write in waiting) else ""
            note = _load_note(history, others, waiting, way_back, cut_off, settle_first, may)
            note = reply_text(note)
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
    there (:func:`load_or_alert`)."""
    staged = await load_or_alert(db, record_id, history, client, waiting)
    return where_to_load(history, staged, waiting)


async def load_or_alert(
    db: Any, record_id: UUID, history: LoadHistory, client: Any, waiting: list[Any]
) -> bool:
    """See to it that what a refusal names is there: the load is staged (:func:`stage_the_load`,
    whose answer this is), and the alert about a page's change that cut FreeSDN off is open. A
    gateway without a site has no such load, and a person who resolves that alert lets changes
    through (:func:`resolved_by_a_person`)."""
    # With nothing but an alert that has to be resolved first there is none to name.
    only_the_alert = all(_settled_first(write) for write in waiting)
    staged = not only_the_alert and await stage_the_load(db, record_id, history, client)
    await _open_again(db, record_id, history, waiting)
    return staged


async def _open_again(db: Any, record_id: UUID, history: LoadHistory, waiting: list[Any]) -> None:
    """Open the alert about a page's change that still waits and that nobody settled, when a
    rule, a plugin or somebody who may not settle it resolved it. The same one while it is the
    record of a lockout (:func:`what_is_held`): that was announced, and a new alert with each
    refused try announced it again each time (E889). Else a new one, with what the last said.
    None for a record a person settled since it was read (E1013).

    An outside service that was told "resolved" is not told that the alert is open again: it
    knows an alert by its id, and takes a second "fired" for a repeat of the first (E1011).
    FreeSDN's own Alerts page shows it."""
    from app.models.alert_rules import UNRECORDED_CHANGE_KEY, Alert
    from app.services.adapter_opnsense_firewall import _records_of_the_box
    from app.services.alert_rules import RESOLVED as RESOLUTION
    from app.services.device_writes import ledger_session

    standing = [
        write
        for write in waiting
        if CUT_OFF_KEY in (write.applied_response or {}) and not is_settled(write)
    ]
    codes = {write.applied_response[CUT_OFF_KEY] for write in standing}
    # What has a record besides its alert.
    of_its_own = {w.applied_response[CUT_OFF_KEY] for w in standing if not is_unknown(w)}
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
                    .order_by(
                        Alert.extra_metadata.has_key(UNRECORDED_CHANGE_KEY).desc(),
                        Alert.fired_at.desc(),
                    )
                    .limit(1)
                    .with_for_update()
                )
                if last is not None and last.still_to_settle:
                    # As it was before; what its resolution still had to announce goes too.
                    last.status = "acknowledged" if last.acknowledged_at else "firing"
                    last.resolved_at = last.resolved_by = None
                    of_it = (*RESOLUTION.marks, "resolution_note")
                    kept = {k: v for k, v in last.extra_metadata.items() if k not in of_it}
                    last.extra_metadata = kept
                    continue
                if not any((c == LOAD_NEWER_NOT_SAVED) == not_saved for c in of_its_own):
                    continue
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


async def marks_now(db: Any, records: list[UUID], history: LoadHistory) -> dict[UUID, str | None]:
    """What the rows say now that a load of ``history`` left behind, by id. To be read before
    the writes that wait (:func:`settle`)."""
    left = await _left_behind(db, records, history)
    return {row.id: _mark_of(write) for row, write in left}


def _mark_of(write: Any) -> str | None:
    """The note of a mark that nobody dealt with yet."""
    note: str | None = (write.applied_response or {}).get(NOT_RUNNING_KEY)
    return None if is_settled(write) else note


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
    if form := record.get("form"):
        answer[FORM_KEY] = form
    if settled != GONE:
        answer[CUT_OFF_KEY] = outcome
        # Also when nothing was put back (E822): it may run, and with the packet filter
        # switched off at the console to let FreeSDN in, the next reload starts it again.
        answer[NOT_RUNNING_KEY] = _NOTES.get(outcome, NOT_RUNNING)
    return SimpleNamespace(
        id=row.id,
        feature=record.get("feature") or "",
        operation=row.operation,
        target_id=None,
        applied_at=_saved_at(row, record),
        applied_response=answer,
        sent_to=(row.payload.get(SENT_TO_KEY) or {}).get("paths"),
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


def _waits_again(row: Any) -> None:
    """Such a change is on the firewall again: saved, not running, and nobody has dealt with
    that (E716)."""
    if _is_page_change(row):
        record = {k: v for k, v in row.payload[CUT_OFF_KEY].items() if k != SETTLED_KEY}
        row.payload = {**row.payload, CUT_OFF_KEY: {**record, "outcome": LOAD_RUNS_PREVIOUS}}
        return
    answer = row.applied_response or {}
    row.applied_response = {k: v for k, v in answer.items() if k != GONE_KEY}
    _mark(row, NOT_RUNNING)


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
    ends it there, also for a gateway without a site, which has no staged load. So is a load
    whose end FreeSDN did not see (:func:`loads_not_seen`)."""
    from app.services.adapter_opnsense_firewall import RESTORE_POINT_KEY

    await loads_not_seen(db, record_id, records)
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
            # Which kind of load (``LoadHistory.has``).
            target_id=history.loads[0],
            applied_at=found[-1].last_occurrence_at,
            applied_response={
                NOT_RUNNING_KEY: _NOTES.get(code or "", NOT_RUNNING),
                CUT_OFF_KEY: code,
                _ENDS_KEY: _ends_unknown(history, code, load=back_to in runs),
                RUNS_KEY: runs,
                _LOADS_KEY: code not in _STAYED_OUT and back_to in runs,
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
    resolves = "a person who may change the firewall resolves the alert about it on the Alerts page"
    said = f"once that is gone, which FreeSDN cannot see, {resolves}"
    if code == LOAD_NOT_SEEN:
        said = f"once nothing that is saved on the firewall cuts FreeSDN off, {resolves}"
    if code in _BY_THE_TIMER:
        return (
            f"{said}; OPNsense puts the previous rules back by itself, so when FreeSDN is in "
            "again without anybody's help, nothing else is wrong and the alert can be resolved"
        )
    if code not in (LOAD_RUNS_PREVIOUS, LOAD_NOT_SEEN):
        return said
    said += (
        "; it can be a change made outside FreeSDN, so removing FreeSDN's own does not have to "
        "be enough"
    )
    if not load:
        return said
    # The staged load first: while a staged change waits, such a page change can be refused
    # for what others saved since (E886).
    what = "an alias" if history.tables else f"a {history.what}"
    return (
        f"{said}; a load of all that is saved ends it too, once it is kept: "
        f"{history.loads[0]} under Pending changes, or on a gateway without a site, which has "
        f"none, {what} change on its own page"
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
    from app.models.alert_rules import UNRECORDED_CHANGE_KEY
    from app.services.adapter_opnsense_firewall import (
        FILTER_HISTORY,
        RESTORE_POINT_KEY,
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
    elif not still_to_settle(alert):
        # An alert that was opened again for a change of FreeSDN's own ends when that is gone,
        # and nothing said that this person ended nothing (E881). It is a record now as well.
        left = [write for _, write in await _left_behind(db, records, history)]
        notes = [(_mark_of(write), write) for write in left]
        its = [w for note, w in notes if note and (note == NOT_SAVED) == bool(not_saved)]
        if its:
            runs = its[0].applied_response.get(RESTORE_POINT_KEY) or True
            alert.extra_metadata = {**(alert.extra_metadata or {}), UNRECORDED_CHANGE_KEY: runs}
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


async def stopped_too(
    db: Any,
    record_id: UUID,
    history: LoadHistory,
    code: str | None,
    started: list[Any],
    waiting: list[Any],
) -> str:
    """For the error and the alert of a load that made the rules from before the first change
    it ``started`` run again, with the newer configuration saved or not: how many of
    FreeSDN's changes had been loaded since then and run no more (E802). They read "applied",
    and a rule that blocks somebody can be among them. Empty without one."""
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_opnsense_firewall import _made_on_gateway, _records_of_the_box
    from app.services.device_writes import ledger_session

    if code not in (LOAD_RUNS_PREVIOUS, LOAD_NEWER_NOT_SAVED) or not started:
        return ""
    try:
        async with ledger_session(db) as ledger:
            records = await _records_of_the_box(ledger, record_id)
            staged = and_(
                AdapterPendingChange.controller_id.in_(records),
                AdapterPendingChange.feature.in_(history.writes),
            )
            at_once = and_(
                AdapterPendingChange.feature.in_(history.direct), _made_on_gateway(records)
            )
            found = await ledger.execute(
                select(AdapterPendingChange.id).where(
                    or_(staged, at_once),
                    AdapterPendingChange.status == "applied",
                    AdapterPendingChange.applied_at >= started[0].applied_at,
                )
            )
            count = len(set(found.scalars()) - {write.id for write in waiting})
    except Exception:  # noqa: BLE001 - see the module's docstring
        logger.error("OPNsense: what a load stopped was not counted", exc_info=True)
        return ""
    said = "Other changes FreeSDN made and loaded since that entry do not run now either"
    return f" {said} ({count})." if count else ""


async def _kept_with_a_load(db: Any, records: list[UUID], history: LoadHistory) -> list[UUID]:
    """The waiting changes a load of the rules was kept with (``KEPT_IN_THE_RULES_KEY``)."""
    from app.services.adapter_opnsense_firewall import KEPT_IN_THE_RULES_KEY, _waiting_writes

    waiting = await _waiting_writes(db, records, history)
    return [w.id for w in waiting if KEPT_IN_THE_RULES_KEY in (w.applied_response or {})]


async def _not_kept(ledger: Any, change_ids: list[UUID]) -> None:
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_opnsense_firewall import KEPT_IN_THE_RULES_KEY

    for change_id in change_ids:
        if row := await ledger.get(AdapterPendingChange, change_id):
            answer = row.applied_response or {}
            row.applied_response = {k: v for k, v in answer.items() if k != KEPT_IN_THE_RULES_KEY}


async def forget_kept_loads(db: Any, record_id: UUID, history: LoadHistory) -> None:
    """After a load OPNsense's timer (up to 26.1) takes back, or that may have cut FreeSDN
    off: no waiting change counts as kept with a load any more. What the timer goes back to
    can hold somebody's change saved and not applied, which cuts FreeSDN off as well, and
    the next load went back to the same (E802). See ``load_cut_off`` for the others."""
    from app.services.adapter_opnsense_firewall import _records_of_the_box
    from app.services.device_writes import ledger_session

    try:
        async with ledger_session(db) as ledger:
            records = await _records_of_the_box(ledger, record_id)
            if kept := await _kept_with_a_load(ledger, records, history):
                await _hold(ledger, kept)
                await _not_kept(ledger, kept)
                await ledger.commit()
    except Exception:  # noqa: BLE001 - see the module's docstring
        logger.error("OPNsense: what a load cut off was not noted", exc_info=True)


async def load_goes_out(
    db: Any, record_id: UUID, history: LoadHistory, back_to: ConfigRestorePoint | None
) -> None:
    """Right before a load that can cut FreeSDN off (``back_to``: what it goes back to): note
    with the change it is sent for that how it ended is not known. The staging service takes
    that back once the change has ended and what a load left behind is on record
    (``_note_sent_to``). FreeSDN stopped in between, or its database gone, a lockout was
    recorded nowhere, and the firewall's next restart started what did it unasked (E877). Not
    an alert before every load: people and services are told of those. Refused (503, nothing
    was sent) when it cannot be written: the end of that load could not be either."""
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_staging import claimed_change_id
    from app.services.device_writes import ledger_session

    if (change_id := claimed_change_id()) is None:
        return
    entry = back_to.backup_id if back_to is not None and not back_to.by_hand else ""
    try:
        async with ledger_session(db) as ledger:
            row = await ledger.get(AdapterPendingChange, change_id, with_for_update=True)
            if row is not None:
                sent = {
                    "record_id": str(record_id),
                    "load": history.loads[0],
                    "restore_point": entry or None,
                    "at": datetime.now(UTC).isoformat(),
                }
                row.payload = {**(row.payload or {}), LOAD_SENT_KEY: sent}
                await ledger.commit()
    except Exception as exc:
        logger.error("OPNsense: that a load goes out was not noted", exc_info=True)
        raise HTTPException(503, detail=_NOT_NOTED) from exc


async def note_loaded(db: Any, back_to: Any) -> None:
    """After a load that was kept: note with the change made at once that it was for what was
    the newest saved configuration before it (``LOADED_UP_TO_KEY``). Without that note FreeSDN
    goes by when the change was made."""
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_staging import claimed_change_id
    from app.services.device_writes import ledger_session

    entry = getattr(back_to, "newest", None) or getattr(back_to, "backup_id", None)
    if (change_id := claimed_change_id()) is None or not isinstance(entry, str) or not entry:
        return
    try:
        async with ledger_session(db) as ledger:
            row = await ledger.get(AdapterPendingChange, change_id, with_for_update=True)
            if row is not None:
                row.payload = {**(row.payload or {}), LOADED_UP_TO_KEY: entry}
                await ledger.commit()
    except Exception:  # noqa: BLE001 - see the module's docstring
        logger.warning("OPNsense: up to where a load went was not noted", exc_info=True)


async def loads_not_seen(
    db: Any, record_id: UUID | None = None, records: list[UUID] | None = None
) -> None:
    """An alert for each load that went out and whose end is on no record
    (:func:`load_goes_out`): the record that a restart is asked about by
    (:func:`what_is_held`), until a person who may settle it resolves it or a load of all that
    is saved is kept. That FreeSDN gets in says nothing: the packet filter may have been
    switched off to let it in, or the earlier rules run with that change still saved.
    ``records``: only those of this box (``record_id``), before a question.

    A load still under way is left alone: its change is ``applying`` until it ends, or until
    the sweep finds nobody at work on it any more. Asked by who holds this box's turn, no
    other is under way. One whose change ended as applied was kept: only its note could not be
    taken back."""
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_opnsense_firewall import FILTER_HISTORY, SHAPER_HISTORY
    from app.services.adapter_staging import claimed_change_id

    sent = AdapterPendingChange.payload[LOAD_SENT_KEY]
    about = sent["record_id"].astext
    found = select(AdapterPendingChange.id, AdapterPendingChange.status, sent).where(
        about.is_not(None) if records is None else about.in_([str(record) for record in records]),
        AdapterPendingChange.status != "applied",
    )
    try:
        rows = (await db.execute(found.order_by(AdapterPendingChange.created_at))).all()
        if any(status == "applying" for _, status, _ in rows):
            alone = record_id is not None and await _in_its_turn(db, record_id)
            own = claimed_change_id()
            rows = [row for row in rows if row[1] != "applying" or (alone and row[0] != own)]
        for change_id, _, load in rows:
            kinds = (FILTER_HISTORY, SHAPER_HISTORY)
            history = next(kind for kind in kinds if kind.loads[0] == load["load"])
            at = datetime.fromisoformat(load["at"]).astimezone(UTC)
            await load_cut_off(
                db,
                UUID(load["record_id"]),
                history,
                LOAD_NOT_SEEN,
                _NOT_SEEN.format(what=history.what, at=f"{at:%Y-%m-%d %H:%M} UTC"),
                [],
                went_back_to=ConfigRestorePoint.from_backup_id(load["restore_point"]),
                sent=change_id,
            )
    except Exception:  # noqa: BLE001 - see the module's docstring
        logger.error("OPNsense: loads with no known end were not looked at", exc_info=True)


async def _in_its_turn(db: Any, record_id: UUID) -> bool:
    """Whether this task holds the turn of the firewall with this record."""
    from app.core.device_slot import gateway_slot_key, holds_here
    from app.modules.firewall.models import GatewayConnection
    from app.services.adapter_staging import controller_slot_key_for

    # freesdn:include-deleted -- only the device's address is read, to name its slot.
    gateway = await db.get(GatewayConnection, record_id)
    if gateway is not None:
        return holds_here(gateway_slot_key(gateway))
    key = await controller_slot_key_for(db, record_id)
    return key is not None and holds_here(key)


async def _load_ended(ledger: Any, change_id: UUID | None) -> bool:
    """How the load of this change ended is on record with this commit; whether it was not
    before. (Its row is held.)"""
    from app.models.staging import AdapterPendingChange

    row = change_id and await ledger.get(AdapterPendingChange, change_id, populate_existing=True)
    if not row or LOAD_SENT_KEY not in (row.payload or {}):
        return False
    row.payload = {key: value for key, value in row.payload.items() if key != LOAD_SENT_KEY}
    return True


async def load_cut_off(
    db: Any,
    record_id: UUID,
    history: LoadHistory,
    code: str | None,
    text: str,
    started: list[Any],
    page: PageChange | None = None,
    *,
    went_back_to: ConfigRestorePoint | None = None,
    sent: UUID | None = None,
    client: Any = None,
    again: bool = False,
) -> None:
    """After a load that cut FreeSDN off and was not simply put back (``code``, the guard's
    outcome): the waiting writes it ``started``, and the change made at once it was for
    (``page``), are marked with what holds for them now, and a critical alert says it until
    they run or are gone (:func:`settle`). They read "applied", and the firewall's next
    restart starts them with nobody looking. Each state is written whole: nothing of the
    one before it stays. The alert itself is the record too (:func:`what_is_held`): somebody
    else's saved change can be what does it, and which one is not known.

    What it started no longer counts as kept with a load (``KEPT_IN_THE_RULES_KEY``): what
    cuts FreeSDN off can be a change somebody else saved since, which the newest history
    entry holds. The next load went back to that one, and FreeSDN stayed out (E801). It goes
    back to before the first that waits, until a load is kept again. When nothing was put
    back, that goes for each waiting change: the entry this load went back to cuts FreeSDN
    off too. So it does when no record says where this load went back to.

    ``sent``: the change whose load this is about, when it is not the one being made now
    (:func:`loads_not_seen`). ``client``: the firewall is asked what cut FreeSDN off while it
    holds that and lets FreeSDN in (``FORM_KEY``)."""
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_opnsense_firewall import RESTORE_POINT_KEY, _records_of_the_box
    from app.services.adapter_staging import claimed_change_id
    from app.services.alert_rules import AlertRuleService
    from app.services.device_writes import ledger_session

    not_saved = code == LOAD_NEWER_NOT_SAVED
    sent_for = sent or claimed_change_id()
    forms: dict[UUID, str] = {}
    if client is not None and code == LOAD_RUNS_PREVIOUS:
        made = {write.id: write for write in started}
        if page is not None:
            answer = {"uuid": page.item}
            made[page.change_id] = SimpleNamespace(
                feature=page.feature, operation="", target_id=None, applied_response=answer
            )
        for change_id, write in made.items():
            if item := await _read(write, client):
                forms[change_id] = _form(item)
    try:
        async with ledger_session(db) as ledger:
            records = await _records_of_the_box(ledger, record_id)
            for kind in (False, True):
                await _open_alerts(ledger, records, history, not_saved=kind, hold=True)
            # One alert at a time is the record, this load's (``_alert``): who resolves an older
            # one says nothing about this. Resolved ones are taken before the records too, as
            # who resolves an alert does: the other way round each could wait for the other.
            await _settle_unrecorded(ledger, records, history, False)
            if not_saved:
                await _settle_unrecorded(ledger, records, history, True)
            recorded = [write.id for write in started]
            kept = await _kept_with_a_load(ledger, records, history)
            if code != LOAD_NOT_PUT_BACK and (started or page):
                kept = [change_id for change_id in kept if change_id in recorded]
            await _hold(ledger, [*recorded, *kept, *([sent_for] if sent_for else [])])
            if not await _load_ended(ledger, sent_for) and sent:
                return  # on record since it was looked for
            await _not_kept(ledger, kept)
            for write in started:
                row = await ledger.get(AdapterPendingChange, write.id)
                if row is None:
                    continue
                # Not in the configuration this load read (``NOT_SAVED``), or perhaps not
                # (``NOT_PUT_BACK``, E846): something else cuts off, and this stands for it, so
                # its own absence ends nothing.
                before = (write.applied_response or {}).get(NOT_RUNNING_KEY)
                absent = (before == NOT_SAVED and not not_saved) or (
                    before == NOT_PUT_BACK and code not in (LOAD_NEWER_NOT_SAVED, LOAD_NOT_PUT_BACK)
                )
                if _is_page_change(row):
                    record = {**row.payload[CUT_OFF_KEY], "outcome": code}
                    if record.pop(SETTLED_KEY, None) == GONE or absent:
                        record["uuid"] = None
                    record["form"] = forms.get(row.id)
                    row.payload = {**row.payload, CUT_OFF_KEY: record}
                    continue
                _unmark(row)
                answer = {k: v for k, v in (row.applied_response or {}).items() if k != FORM_KEY}
                form = {FORM_KEY: forms[row.id]} if row.id in forms else {}
                row.applied_response = {**answer, **form}
                if absent:
                    row.applied_response = {**row.applied_response, GONE_KEY: True}
                # Also when nothing was put back: with no mark nobody was asked (E822).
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
                        "form": forms.get(page.change_id),
                    },
                }
            alerts = AlertRuleService(ledger)
            if not_saved or code in _STAYED_OUT:
                # After ``not_saved`` it is in the entry to restore, not in what is saved now.
                # And an alert is announced once: when FreeSDN got in again after the load of
                # the open one and not after this, nobody was told so (E887).
                for alert in await _open_alerts(ledger, records, history, fresh=True):
                    if not_saved or (alert.details or {}).get("outcome") not in _STAYED_OUT:
                        await alerts.resolve_alert(
                            alert.id, None, note="A later load ended otherwise: see its own alert."
                        )
            # What that load went back to, where it is known and let FreeSDN in. It can have
            # started nothing of FreeSDN's own (E992).
            runs = went_back_to.backup_id if went_back_to else None
            if runs is None and started:
                runs = (started[0].applied_response or {}).get(RESTORE_POINT_KEY)
            key: str | bool = True if code in _STAYED_OUT else runs or True
            await _alert(ledger, records, record_id, history, code, text, not_saved, lockout=key)
            # The alert sweep announces this one, and only then that the older one is over: the
            # other way round nothing seemed wrong until it ran (E938).
            await ledger.commit()
    except Exception as exc:  # noqa: BLE001 - see the module's docstring
        if isinstance(exc, DBAPIError) and not again:
            # A person who resolved another alert of this kind meanwhile and this waited for
            # each other, and the database ended this one: nothing was recorded (E937).
            about = (db, record_id, history, code, text, started, page)
            more = {"went_back_to": went_back_to, "sent": sent, "client": client}
            await load_cut_off(*about, **more, again=True)
            return
        if (writes := open_write_ledger()) is not None:
            writes.load_unsettled = True  # asked about all the same (``loads_not_seen``)
        logger.error("OPNsense: the alert about a load that cut FreeSDN off failed", exc_info=True)


async def _alert(
    ledger: Any,
    records: list[UUID],
    record_id: UUID,
    history: LoadHistory,
    code: str | None,
    text: str,
    not_saved: bool,
    *,
    lockout: str | bool = False,
) -> None:
    from app.models.alert_rules import UNRECORDED_CHANGE_KEY, Alert, AlertRule
    from app.services.alert_rules import _fired_owed
    from app.services.automation import _system_alert_rule_id

    now = datetime.now(UTC)
    details = {"record_id": str(record_id), "outcome": code}
    # Until a person or a kept load settles it (``what_is_held``). After others' changes
    # could not be saved again too: the entry to restore brings back what cuts off (E853).
    # Also what an earlier alert recorded and nobody settled: this one is where a person can.
    # Not an alert opened again for a change of FreeSDN's own, which ends when that is gone.
    if not lockout and (known := await _unrecorded(ledger, records, history, not_saved)):
        lockout = known[-1].runs or True
    # Not the load: once it has no way back it is refused, and this text stays.
    ends = _ends_unknown(history, code)
    ends = f"{ends[:1].upper()}{ends[1:]}."
    if lockout and ends not in text:
        text = f"{text} {ends}"
    mark = {UNRECORDED_CHANGE_KEY: lockout} if lockout else {}
    if alerts := await _open_alerts(ledger, records, history, not_saved=not_saved, fresh=True):
        alerts[0].message = text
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
            else f"{name}: how its last load ended is not known"
            if code == LOAD_NOT_SEEN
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
    change of somebody else's, E846), until they say that is dealt with, or one that was gone
    before the last load (``GONE_KEY``): something else cut FreeSDN off."""
    answer = write.applied_response or {}
    stays_out = answer.get(NOT_RUNNING_KEY) in (NOT_SAVED, NOT_PUT_BACK)
    if answer.get(GONE_KEY) or (stays_out and not is_settled(write)):
        return False
    return await _holds(write, client) is False


async def _holds(write: Any, client: Any) -> bool | None:
    """Whether the firewall holds what ``write`` made or changed; None when not known."""
    item = await _read(write, client)
    return None if item is None else bool(item)


async def _read(write: Any, client: Any) -> dict[str, Any] | None:
    """The item ``write`` made or changed as the firewall holds it, empty when it does not;
    None when not known."""
    item_id = _item(write)
    if client is None or not item_id:
        return None
    reader, key = _ITEMS[write.feature]
    try:
        held = await getattr(client, reader)(str(item_id))
        return dict(held[key]) if _holds_item(held, key) else {}
    except Exception:  # noqa: BLE001 - not known: nothing is said about it
        return None


def _form(item: dict[str, Any]) -> str:
    """A short name for what an item is: the value of each field, of a list to choose from
    what is chosen. Equal for the same item saved again."""
    fields = {
        field: sorted(
            str(option)
            for option, about in value.items()
            if isinstance(about, dict) and str(about.get("selected")) in ("1", "True")
        )
        if isinstance(value, dict)
        else str(value)
        for field, value in item.items()
        if field not in _NOT_SAVED_WITH_IT
    }
    return hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()


async def _is_back(write: Any, client: Any) -> bool:
    """Whether a change that was gone is on the firewall again (E716): its item, as it was
    when it cut FreeSDN off where that is known. An entry from before that change brings the
    item back as it was then, harmless, and it was asked about as the one that cut off
    (E766)."""
    item = await _read(write, client) if was_gone(write) else None
    was = (write.applied_response or {}).get(FORM_KEY)
    return bool(item) and was in (None, _form(item or {}))


async def settle(
    db: Any,
    record_id: UUID,
    history: LoadHistory,
    *,
    left: list[Any] | None = None,
    marks: dict[UUID, str | None] | None = None,
    client: Any = None,
    kept: bool = False,
    all_runs: bool = False,
) -> None:
    """Take back what no longer holds. ``left``: the writes that still wait after a load was
    kept, or put everything it started back; not given, those the records say. ``marks``:
    :func:`marks_now` from before ``left`` was read, when the firewall was asked since. A
    mark that is not in it is about a load that cut FreeSDN off meanwhile, which ``left``
    knows nothing of: it stays (E878). ``kept``: a
    load was, so what was gone before it has nothing to say any more: its way back is older
    than that load. One still there that the load did not start (an alias waits past a load
    of the rules) goes on waiting, also when a person resolved its alert. A mark goes
    with a change that does not wait any more or that the firewall no longer holds (where to
    go back to stays then: ``_only_the_way_back``), and the alert with the last mark, but for
    the one about others' changes FreeSDN could not save again: no load brings those back. A
    load FreeSDN staged itself is discarded when it has nothing left to load. A change that
    was gone and is on the firewall again is marked again (E716). ``all_runs``: the whole
    saved configuration was loaded and FreeSDN got in (``LoadHistory.loads_all``). Only that
    ends here what an alert alone records (:func:`what_is_held`): that nothing of FreeSDN's
    own waits says nothing about it, and the load that can end it stays while it has a write
    whose entry it goes back to: without one it would be refused (E936)."""
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_opnsense_firewall import _records_of_the_box, _waiting_writes
    from app.services.adapter_staging import AdapterStagingService
    from app.services.alert_rules import AlertRuleService
    from app.services.device_writes import ledger_session

    try:
        async with ledger_session(db) as ledger:
            records = await _records_of_the_box(ledger, record_id)
            if marks is None:
                marks = await marks_now(ledger, records, history)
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
            # Not what a load that was kept started: that runs.
            back = [write.id for write in left if not kept and await _is_back(write, client)]
            still_open = await _open_alerts(ledger, records, history, hold=True)
            if all_runs and await _unrecorded(ledger, records, history, False):
                await _settle_unrecorded(ledger, records, history, False)
                still_open = await _open_alerts(ledger, records, history, fresh=True)
            if marked or back:
                await _hold(ledger, [*back, *(row.id for row, _ in marked)])
                for change_id in back:
                    row = await ledger.get(AdapterPendingChange, change_id, populate_existing=True)
                    if row and was_gone(_as_waiting(row) if _is_page_change(row) else row):
                        _waits_again(row)
                await ledger.flush()
                marked = await _left_behind(ledger, records, history)
            standing = by_hand = False
            for row, write in marked:
                if (mark := _mark_of(write)) and marks.get(row.id) != mark:
                    standing = True
                    waiting.add(row.id)
                elif row.id not in waiting or (kept and is_gone(write)):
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
            if waiting or (left and await _unrecorded(ledger, records, history, False)):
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
                # It commits before it writes the audit entry, and this session ends here.
                await ledger.commit()
    except Exception:  # noqa: BLE001 - see the module's docstring
        logger.warning("OPNsense: what a load left behind was not settled", exc_info=True)
