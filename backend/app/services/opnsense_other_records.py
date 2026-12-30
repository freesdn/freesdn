# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The same OPNsense in FreeSDN under another address (E879).

FreeSDN knows a firewall by its address. One that was removed and added again by its name, or
that is there a second time by the address of another of its interfaces, was another firewall
to it: what waited or cut FreeSDN off under the first record was not known under the second,
and a change made there started it unasked.

The firewall itself says which one it is: its configuration history holds the entries that were
noted with the changes made through the other record. Two firewalls of which one was copied from
the other, or both from one image, begin with the same history, however many such entries are in
that. So the last change made through the other record has to be there too: the history of a copy
goes another way from the moment it was made."""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import func, or_, select, update

from app.adapters.opnsense.client import ConfigHistoryEntry
from app.services.opnsense_not_loaded import LOADED_UP_TO_KEY
from app.services.opnsense_waiting_loads import (
    CUT_OFF_KEY,
    NOT_RUNNING_KEY,
    _holds,
    _item,
    _unrecorded,
)

if TYPE_CHECKING:
    from app.services.adapter_opnsense_firewall import RulesWait

logger = logging.getLogger(__name__)

_IS_THERE_TWICE = (
    'this firewall is in FreeSDN a second time, as "{name}" ({host}), and changes saved through '
    "that one cut FreeSDN off when they were loaded"
)
_SETTLE_IT_THERE = 'settle that with "{name}", or remove one of the two from FreeSDN'
# How far the time of a save, by FreeSDN's clock, may be from the time of the change it is of.
_ABOUT_THEN_SECONDS = 300.0
# How many of the entries noted last are looked at. (A history holds the last 100 saves or so.)
_NOTED_MAX = 200


@dataclass
class _Other:
    """Another box FreeSDN knows, by its address: its records, and one in use if there is."""

    records: list[UUID] = field(default_factory=list)
    name: str = ""
    host: str = ""


async def _others(db: Any, records: list[UUID]) -> list[_Other]:
    """Those of the same organization."""
    from app.services.adapter_opnsense_firewall import _all_records

    known = await _all_records(db)
    orgs = {known[record].org_id for record in records if record in known}
    boxes: dict[str, _Other] = {}
    for record_id, record in known.items():
        if record.identity is None or record_id in records or record.org_id not in orgs:
            continue
        box = boxes.setdefault(f"{record.org_id} {record.identity}", _Other())
        box.records.append(record_id)
        if not record.removed:
            box.name, box.host = record.name, record.host
    return list(boxes.values())


async def _known_there(db: Any, other: _Other) -> tuple[list[Any], list[str], bool]:
    """What waits on that box, the history entries its alerts name, and whether anything of
    that cut FreeSDN off."""
    from app.services.adapter_opnsense_firewall import (
        FILTER_HISTORY,
        SHAPER_HISTORY,
        _answer_of,
        _waiting_writes,
    )

    waiting: list[Any] = []
    alerts: list[Any] = []
    for history in (FILTER_HISTORY, SHAPER_HISTORY):
        waiting += await _waiting_writes(db, other.records, history)
        for not_saved in (False, True):
            alerts += await _unrecorded(db, other.records, history, not_saved)
    held = bool(alerts) or any(NOT_RUNNING_KEY in _answer_of(write) for write in waiting)
    return waiting, [alert.runs for alert in alerts if alert.runs], held


async def _is_this_one(
    db: Any,
    other: _Other,
    waiting: list[Any],
    named: Iterable[str],
    entries: list[ConfigHistoryEntry],
    client: Any,
) -> bool:
    """Whether that box is the one with these history ``entries``: some that were noted with
    its changes are among them, and so is the save of the last change known of it."""
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_opnsense_firewall import RESTORE_POINT_KEY, _made_on_gateway

    ids = {entry.backup_id for entry in entries}
    answer, payload = AdapterPendingChange.applied_response, AdapterPendingChange.payload
    noted = func.coalesce(
        answer[RESTORE_POINT_KEY].astext,
        payload[CUT_OFF_KEY]["restore_point"].astext,
        answer[LOADED_UP_TO_KEY].astext,
        payload[LOADED_UP_TO_KEY].astext,
    )
    found = await db.scalars(
        select(noted)
        .where(
            or_(
                AdapterPendingChange.controller_id.in_(other.records),
                _made_on_gateway(other.records),
            ),
            noted.is_not(None),
        )
        .order_by(AdapterPendingChange.created_at.desc())
        .limit(_NOTED_MAX)
    )
    known = {*found, *named}
    if not (both := known & ids):
        return False
    for write in sorted(waiting, key=lambda one: one.applied_at, reverse=True):
        if (saved := await _was_saved_here(write, entries, client)) is not None:
            return saved
    # Nothing waits, or its save is too long ago: the entry noted last is here, or is older than
    # all there are.
    at = {backup_id: ConfigHistoryEntry(backup_id, "", "").saved_at or 0.0 for backup_id in known}
    newest = max(at, key=lambda backup_id: at[backup_id])
    if newest not in ids and at[newest] > (entries[-1].saved_at or 0.0):
        return False
    return len(both) > 1 or not any(_item(write) for write in waiting)


async def _was_saved_here(
    write: Any, entries: list[ConfigHistoryEntry], client: Any
) -> bool | None:
    """Whether these ``entries`` hold the save of a waiting ``write``: what it made is on the
    firewall, or somebody saved to where it went, at its time and after the entry it noted.
    None when that entry is not there."""
    from app.services.adapter_opnsense_firewall import (
        RESTORE_POINT_KEY,
        _answer_of,
        _clock_ahead,
        made_by_freesdn,
        own_save,
    )

    # What it only changed is on a copy too.
    made = str(_item(write) or "") if write.operation == "create" else ""
    if made and (
        any(made in entry.description for entry in entries) or await _holds(write, client)
    ):
        return True
    before, ids = _answer_of(write).get(RESTORE_POINT_KEY), [entry.backup_id for entry in entries]
    if before not in ids:
        return None
    later = entries[: ids.index(before)]
    if own_save(later, write.sent_to) is None:
        return False
    if (ahead := await _clock_ahead(client, entries)) is None:
        return not made
    at, sent_to = write.applied_at.timestamp(), write.sent_to
    then = (at - _ABOUT_THEN_SECONDS, at + _ABOUT_THEN_SECONDS)
    wrote = [(*then, None if sent_to is None else Counter(sent_to))]
    return any(made_by_freesdn(entry, wrote, ahead) for entry in later)


async def _join(db: Any, other: _Other, record_id: UUID) -> None:
    """Give the removed records of that box the address of this one, so FreeSDN knows them for
    one. In a transaction of its own: what a load leaves behind is written in others."""
    from app.models.core import Controller
    from app.modules.firewall.models import GatewayConnection
    from app.services.adapter_opnsense_firewall import _all_records
    from app.services.device_writes import ledger_session

    async with ledger_session(db) as ledger:
        this = (await _all_records(ledger))[record_id]
        for model in (GatewayConnection, Controller):
            await ledger.execute(
                # freesdn:include-deleted -- only removed records are changed here.
                update(model)
                .where(model.id.in_(other.records), model.deleted_at.is_not(None))
                .values(host=this.host, port=this.port)
                .execution_options(include_deleted=True, synchronize_session=False)
            )
        await ledger.commit()
    logger.info("OPNsense %s: %d removed records are the same box", record_id, len(other.records))


async def records_there(
    db: Any, record_id: UUID, client: Any
) -> tuple[list[UUID], RulesWait | None]:
    """The records of this box (``_records_of_the_box``), with those removed that the firewall
    shows to be the same one, and why no change is made through this record now (a
    ``RulesWait``), None without a reason: the box is in use under another record too, and
    something there cut FreeSDN off. What only waits there is asked about here as what
    somebody else saved (``not_loaded``). ``client`` None: the firewall is not asked."""
    from app.services.adapter_opnsense_firewall import (
        RulesWait,
        _history_entries,
        _records_of_the_box,
    )

    records = await _records_of_the_box(db, record_id)
    if client is None:
        return records, None
    entries: list[ConfigHistoryEntry] | None = None
    joined = False
    for other in await _others(db, records):
        waiting, named, held = await _known_there(db, other)
        if not (held or (waiting and not other.name)):
            continue
        if entries is None:
            entries = await _history_entries(client)
        if not await _is_this_one(db, other, waiting, named, entries, client):
            continue
        if other.name:
            return records, RulesWait(
                _IS_THERE_TWICE.format(name=other.name, host=other.host),
                _SETTLE_IT_THERE.format(name=other.name),
                cut_off=True,
            )
        await _join(db, other, record_id)
        joined = True
    return (await _records_of_the_box(db, record_id) if joined else records), None
