# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What somebody else saved in OPNsense and nobody loaded (E1277, E1030, E1037).

Every load of OPNsense's rules starts whatever is saved: also a rule a person saved there and
did not apply. When that cuts FreeSDN off, going back does not help, as the configuration from
before FreeSDN's change holds it too. So a load is asked about while there is such a change in
what it would go back to, and one that nothing puts back while there is any.

What tells a loaded change from one that waits:

- OPNsense's own log says when it last loaded its rules and its aliases (``last_loads``), and
  its history when each change was saved.
- Without the right to read that log: what was saved before the last load FreeSDN made and
  kept, or before the firewall last started, is loaded. For what came after that FreeSDN
  cannot tell, and the question says so, and which right would.
- An alias is compared with its table besides (``saved_and_not_loaded``), and what the rules
  hold of it (its ports, its name) with the configuration that was loaded last
  (``in_the_rules``).
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from itertools import takewhile
from typing import Any
from uuid import UUID

from sqlalchemy import func, or_, select

from app.adapters.opnsense.client import (
    LOG_RIGHT,
    TABLES_RIGHT,
    ConfigHistoryEntry,
    LastLoads,
    OPNsenseAPIError,
    box_time,
    saved_after_a_load,
    saves_by_people,
)
from app.adapters.opnsense.saved_aliases import (
    AliasScan,
    in_the_rules,
    is_restore,
    may_change_an_alias,
    may_change_the_rules,
    saved_and_not_loaded,
)

logger = logging.getLogger(__name__)

# In the applied response of a staged load, and in the payload of a change made at once: the
# newest history entry before a load that was kept. What was saved up to there runs.
LOADED_UP_TO_KEY = "loaded_up_to"
# How long before its end a staged load that did not note that may have begun.
_LOAD_SECONDS = 300.0
# Where a rule, a NAT rule or an interface group is saved, by OPNsense's API and by the pages it
# has besides (``ConfigHistoryEntry.action``). Its aliases are compared (``NotLoaded``).
_RULES = ("/api/firewall/", "/firewall_")
_NOT_RULES = ("/api/firewall/alias/", "/api/firewall/category/")
# How many changes a question names, and an answer nobody is asked for.
_NAMED = 3
_IN_SHORT = 1

_NOT_IN_TIME = "OPNsense's log did not say when"
_NO_LOG = f"FreeSDN sees that with {LOG_RIGHT} only, which its API key lacks"
_NO_LINE = "OPNsense's log shows no load of them at all"
_NO_TABLES = f"its API key lacks {TABLES_RIGHT}"
_NO_LIST = "OPNsense did not list its aliases"
_TOO_MANY = "FreeSDN looks at no more than {count} alias tables before a load"
_NOT_READ = "OPNsense did not show their tables"
_NOT_COMPARED = "FreeSDN could not compare them with the configuration that was loaded last"


@dataclass(frozen=True)
class NotLoaded:
    """``waits``: what is saved and not loaded. ``perhaps``: what FreeSDN cannot tell that of,
    and ``why``. ``rules``: more than aliases are among them. ``with_rules``: something of it
    starts with the rules, and not only with the alias tables."""

    waits: tuple[str, ...] = ()
    perhaps: tuple[str, ...] = ()
    why: tuple[str, ...] = ()
    rules: bool = False
    with_rules: bool = False

    def __bool__(self) -> bool:
        return bool(self.waits or self.perhaps)

    @property
    def said(self) -> str:
        """All of it in a sentence or two, without the last full stop."""
        said = []
        if self.waits:
            said.append(f"Saved in OPNsense and not loaded yet: {'; '.join(self.waits)}")
        if self.perhaps:
            said.append(
                "FreeSDN cannot tell whether this was loaded since it was saved in OPNsense: "
                f"{'; '.join(self.perhaps)} ({'; '.join(self.why)})"
            )
        return ". ".join(said)

    @property
    def where(self) -> str:
        return "Firewall" if self.rules else "Firewall > Aliases"


@dataclass(frozen=True)
class _Loaded:
    """How many of the newest history entries may hold what was not loaded, None when nothing
    says that. ``sure``: whether a change to the rules among them was not loaded, as OPNsense's
    log says; else ``why`` FreeSDN cannot tell."""

    rules: int | None
    aliases: int | None
    sure: bool
    why: str


def changes_rules(entry: ConfigHistoryEntry) -> bool:
    """Whether this save can have changed what a load of the rules puts into effect, but for
    an alias (``may_change_the_rules``)."""
    action = entry.action
    return (action.startswith(_RULES) and not action.startswith(_NOT_RULES)) or is_restore(entry)


def since_entry(
    entries: Sequence[ConfigHistoryEntry], backup_id: str | None
) -> list[ConfigHistoryEntry]:
    """The ``entries`` (newest first) that are newer than that one."""
    return list(takewhile(lambda entry: entry.backup_id != backup_id, entries))


async def _last_loads(client: Any) -> tuple[LastLoads | None, str]:
    """What OPNsense's log says, and without it why it does not."""
    try:
        loads = await client.last_loads()
    except OPNsenseAPIError as exc:
        logger.info("OPNsense: its log could not be read (%s)", exc.status_code)
        return None, _NO_LOG if exc.status_code == 403 else _NOT_IN_TIME
    return (loads, "") if isinstance(loads, LastLoads) else (None, _NOT_IN_TIME)


async def _known_loaded(
    db: Any,
    records: list[UUID],
    entries: list[ConfigHistoryEntry],
    client: Any,
    changed: list[ConfigHistoryEntry],
    tables: bool,
) -> tuple[_Loaded, float | None]:
    """How far back everything was loaded (:class:`_Loaded`), and how many seconds the box's
    clock is ahead of FreeSDN's. ``changed``: the changes to the rules this is about, and
    ``tables``: to its aliases too. When the log settles those nothing else is read."""
    from app.services.adapter_opnsense_firewall import FILTER_HISTORY, _unless_refused, clock_ahead

    said, why = await _last_loads(client)
    if said is not None and entries[0].local is None:
        why = _NOT_IN_TIME
    logged = [saved_after_a_load(entries, at) for at in (said.rules, said.aliases)] if said else []
    after_rules, after_aliases = logged or (None, None)
    if (not changed or (after_rules is not None and changed[0] not in after_rules)) and (
        not tables or after_aliases is not None
    ):
        counts = [None if after is None else len(after) for after in (after_rules, after_aliases)]
        return _Loaded(counts[0], counts[1], True, ""), None
    clock = await _unless_refused(client.get_system_time())
    ahead = clock_ahead(clock, entries)
    started: float | None = None
    if ahead is not None:
        # Both times in the box's zone, whatever that is.
        now, boot = box_time(clock.get("datetime")), box_time(clock.get("boottime"))
        if now is not None and boot is not None:
            started = datetime.now(UTC).timestamp() + ahead - (now - boot).total_seconds()

    async def _from(
        by_log: list[ConfigHistoryEntry] | None, among: tuple[str, ...]
    ) -> tuple[int | None, bool]:
        known = [] if by_log is None else [len(by_log)]
        if (kept := await _kept_from(db, records, among, entries, ahead)) is not None:
            known.append(kept)
        if started is not None:
            known.append(_after(entries, started))
        return min(known, default=None), by_log is not None

    every = (*FILTER_HISTORY.loads, *FILTER_HISTORY.direct)
    rules, sure = await _from(after_rules, every)
    aliases, _ = await _from(after_aliases, FILTER_HISTORY.tables)
    return _Loaded(rules, aliases, sure, why or _NO_LINE), ahead


def _after(entries: list[ConfigHistoryEntry], at: float) -> int:
    """How many of the newest ``entries`` were saved from ``at`` on, by the box's clock."""
    return len(list(takewhile(lambda e: e.saved_at is None or e.saved_at >= at, entries)))


async def _kept_from(
    db: Any,
    records: list[UUID],
    among: tuple[str, ...],
    entries: list[ConfigHistoryEntry],
    ahead: float | None,
) -> int | None:
    """How many of the newest ``entries`` came after the last load ``among`` these that FreeSDN
    made and kept, None when there was none or it is not known where that was. It noted the
    newest entry it knew, and a change made at once saved one more before it loaded. One from
    before FreeSDN noted that: a change made at once was recorded before it began."""
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_opnsense_firewall import FILTER_HISTORY, kept_loads

    of_a_load = AdapterPendingChange.applied_response[LOADED_UP_TO_KEY].astext
    found = await db.execute(
        select(
            AdapterPendingChange.feature,
            AdapterPendingChange.created_at,
            AdapterPendingChange.applied_at,
            func.coalesce(of_a_load, AdapterPendingChange.payload[LOADED_UP_TO_KEY].astext),
        )
        .where(*kept_loads(records, FILTER_HISTORY, among))
        .order_by(AdapterPendingChange.applied_at.desc())
        .limit(1)
    )
    if (last := found.first()) is None:
        return None
    feature, recorded, applied, noted = last
    at_once = bool(feature.startswith("direct."))
    if noted and noted in (ids := [entry.backup_id for entry in entries]):
        return max(ids.index(noted) - at_once, 0)
    if ahead is None:
        return None
    began = recorded if at_once else applied - timedelta(seconds=_LOAD_SECONDS)
    return _after(entries, began.timestamp() + ahead)


async def not_loaded(
    db: Any,
    records: list[UUID],
    waiting: list[Any],
    entries: Sequence[ConfigHistoryEntry] | None,
    client: Any,
    *,
    tables: bool,
    back_to: str | None = None,
    held: bool = False,
    in_short: bool = False,
) -> NotLoaded:
    """What others saved on this box and nobody loaded, for a load that starts it. ``back_to``:
    the history entry that load goes back to: of the rules only what that holds counts, as a
    change saved since is not put back with it. ``tables``: the load fills the alias tables
    too. ``waiting``: FreeSDN's own changes that wait, which are known. ``entries``: the
    history, None when it was not read yet; without the right to read it only the aliases are
    compared. ``held``: this is asked about already for what cut FreeSDN off, so what FreeSDN
    saved again after that is not named besides. ``in_short``: where the answer is not shown to
    who can say yes."""
    from app.services.adapter_opnsense_firewall import _history_entries

    history = list(await _history_entries(client) if entries is None else entries)
    newer = len(since_entry(history, back_to)) if back_to else 0
    newer = 0 if newer == len(history) else newer
    in_it = [
        entry
        for entry in saves_by_people(history[newer:])
        if changes_rules(entry) or may_change_the_rules(entry)
    ]
    if not in_it and not tables:
        return NotLoaded()
    loaded: _Loaded | None = None
    ahead: float | None = None
    if history:
        loaded, ahead = await _known_loaded(db, records, history, client, in_it, tables)
    waits: list[str] = []
    perhaps: list[str] = []
    why: list[str] = []
    rules = False
    if loaded is not None and in_it:
        may_wait = [entry for entry in history[newer : loaded.rules] if entry in in_it]
        others = await _by_others(db, records, may_wait, history, ahead, held) if may_wait else []
        most = _IN_SHORT if in_short else _NAMED
        found_in_rules: list[str] = []
        if to_rules := [entry for entry in others if changes_rules(entry)]:
            rules = True
            found_in_rules.append(f"rule changes ({_named(_by_whom_each(to_rules), most)})")
        if to_aliases := [entry for entry in others if not changes_rules(entry)]:
            differ = await _aliases_in_the_rules(
                client, to_aliases, history, newer, loaded.rules, _own_items(waiting)
            )
            if differ is None:
                perhaps.append(f"alias changes ({_named(_by_whom_each(to_aliases), most)})")
                why.append(_NOT_COMPARED)
            elif differ:
                found_in_rules.append(_named(differ, _NAMED))
        (waits if loaded.sure else perhaps).extend(found_in_rules)
        if found_in_rules and not loaded.sure:
            why.append(loaded.why)
    with_rules = bool(waits or perhaps)
    if tables:
        found = await _aliases(waiting, history, newer, back_to, loaded, client)
        waits = [*found.waits, *waits]
        perhaps += found.perhaps
        why += found.why
    return NotLoaded(tuple(waits), tuple(perhaps), tuple(dict.fromkeys(why)), rules, with_rules)


def _own_items(waiting: list[Any]) -> set[str]:
    """What FreeSDN's own ``waiting`` changes are about, by id."""
    from app.services.adapter_opnsense_firewall import _answer_of

    return {str(_answer_of(write).get("uuid") or write.target_id) for write in waiting}


async def _aliases_in_the_rules(
    client: Any,
    saves: list[ConfigHistoryEntry],
    history: list[ConfigHistoryEntry],
    newer: int,
    until: int | None,
    own: set[str],
) -> list[str] | None:
    """What of the aliases that others changed with these ``saves`` starts with the rules, the
    alias tables filled or not (``in_the_rules``); None when that cannot be compared. The load
    starts ``history[newer]``, and what ``until`` says was loaded last is compared with it:
    without that the oldest configuration there is, as no older change is seen either."""
    from app.services.adapter_opnsense_firewall import _unless_refused

    last = history[-1 if until is None or until >= len(history) else until]
    if last in saves:
        return None
    ran = await _unless_refused(client.aliases_in_entry(last.backup_id))
    if ran is None:
        return None
    saved = await _unless_refused(client.aliases_in_entry(history[newer].backup_id))
    # An older configuration is from before FreeSDN's own.
    return None if saved is None else in_the_rules(ran, saved, saves, set() if newer else own)


async def _by_others(
    db: Any,
    records: list[UUID],
    entries: list[ConfigHistoryEntry],
    history: list[ConfigHistoryEntry],
    ahead: float | None,
    held: bool,
) -> list[ConfigHistoryEntry]:
    """Those of ``entries`` FreeSDN did not save itself. A configuration that was made the
    saved one again counts whoever did that: a person on FreeSDN's page, which loads nothing,
    or FreeSDN after a load that cut it off, to keep what others had saved since (not while
    that is ``held``)."""
    from app.services.adapter_opnsense_firewall import _freesdn_wrote, made_by_freesdn

    own, noted_ahead = await _own_saves(db, records, history)
    oldest = min((entry.saved_at for entry in entries if entry.saved_at is not None), default=None)
    if oldest is None:
        return entries
    ahead = noted_ahead if ahead is None else ahead
    began = [own[entry.backup_id] for entry in entries if entry.backup_id in own]
    since = min([datetime.fromtimestamp(oldest - ahead, UTC), *began]) - timedelta(hours=1)
    wrote = await _freesdn_wrote(db, records, since)
    latest = sorted(wrote, key=lambda one: one[:2], reverse=True)
    made = {entry.backup_id for entry in history if made_by_freesdn(entry, latest, ahead)}
    # An own save outside its time (one of the clocks was set) is FreeSDN's all the same, as long
    # as FreeSDN sent more there than was found: somebody else can save there in between.
    not_counted = any(sent_to is None for *_, sent_to in latest)
    left = sum((sent_to for *_, sent_to in latest if sent_to), Counter[str]())
    others = []
    for entry in entries:
        if is_restore(entry) and not held:
            others.append(entry)
        elif entry.backup_id in made:
            continue
        elif entry.backup_id in own and (not_counted or left[entry.path] > 0):
            left[entry.path] -= 1
        else:
            others.append(entry)
    return others


async def _own_saves(
    db: Any, records: list[UUID], history: list[ConfigHistoryEntry]
) -> tuple[dict[str, datetime], float]:
    """The saves of FreeSDN's staged writes, and of the changes on its pages that cut it off,
    and when each was over: each noted the entry from right before its own (``own_save``). And
    how far the box's clock is ahead by the last of them, where the box does not say it."""
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_opnsense_firewall import (
        RESTORE_POINT_KEY,
        _made_on_gateway,
        own_save,
    )
    from app.services.opnsense_waiting_loads import CUT_OFF_KEY, SENT_TO_KEY

    ids = [entry.backup_id for entry in history]
    staged = AdapterPendingChange.applied_response[RESTORE_POINT_KEY].astext
    on_a_page = AdapterPendingChange.payload[CUT_OFF_KEY]["restore_point"].astext
    noted, applied_at = func.coalesce(staged, on_a_page), AdapterPendingChange.applied_at
    ended = func.coalesce(applied_at, AdapterPendingChange.updated_at)
    sent_to = AdapterPendingChange.payload[SENT_TO_KEY]["paths"]
    found = await db.execute(
        select(noted, applied_at, ended, sent_to)
        .where(
            or_(AdapterPendingChange.controller_id.in_(records), _made_on_gateway(records)),
            noted.in_(ids),
        )
        .order_by(applied_at)
    )
    own: dict[str, datetime] = {}
    ahead = 0.0
    for before, at, over, paths in found:
        later = [entry for entry in history[: ids.index(before)] if entry.backup_id not in own]
        if (saved := own_save(later, paths)) is None:
            continue
        own[saved.backup_id] = over
        if at is not None and saved.saved_at is not None:
            ahead = saved.saved_at - at.timestamp()
    return own, ahead


async def _aliases(
    waiting: list[Any],
    history: list[ConfigHistoryEntry],
    newer: int,
    back_to: str | None,
    loaded: _Loaded | None,
    client: Any,
) -> NotLoaded:
    """The aliases among them: of the saved configuration, and of the one the load goes back
    to when that is an older one. An alias saved, never applied and undone since is only in
    that one, and going back fills it (E1030)."""
    from app.services.adapter_opnsense_firewall import _unless_refused

    until = loaded.aliases if loaded is not None else None
    since = history[:until] if until is not None else history
    own = _own_items(waiting)
    scan = await _unless_refused(
        saved_and_not_loaded(client, since, own, since_a_load=until is not None)
    )
    names: list[str] = list(scan or ())
    unread: list[str] = []
    others: list[str] = []
    why: list[str] = []
    if scan is not None:
        unread += scan.unread
        why += _why_not_read(scan)
    elif until is None or any(may_change_an_alias(entry) for entry in since):
        others.append("its aliases")
        why.append(_NO_LIST)
    before = [entry for entry in history[newer:until] if may_change_an_alias(entry)]
    if newer and back_to and before:
        rows = await _unless_refused(client.aliases_in_entry(back_to))
        then = None
        if rows is not None:
            then = await _unless_refused(
                saved_and_not_loaded(client, before, set(), rows=rows, since_a_load=True)
            )
        if then is None:
            others.append(f"the aliases in history entry {back_to}")
            why.append(_NO_LIST)
        else:
            names += [name for name in then if name not in names]
            unread += [name for name in then.unread if name not in unread]
            why += _why_not_read(then)
    unread = [name for name in unread if name not in names]
    return NotLoaded(
        (f"alias {_named(names, _NAMED)}",) if names else (),
        (*((f"alias {_named(unread, _NAMED)}",) if unread else ()), *others),
        tuple(why),
    )


def _why_not_read(scan: AliasScan) -> list[str]:
    if not scan.unread:
        return []
    if scan.refused:
        return [_NO_TABLES]
    return [_NOT_READ if scan.most is None else _TOO_MANY.format(count=scan.most)]


def _named(names: Sequence[str], most: int) -> str:
    more = f" and {len(names) - most} more" if len(names) > most else ""
    return f"{', '.join(names[:most])}{more}"


def _by_whom_each(entries: Sequence[ConfigHistoryEntry]) -> list[str]:
    return [_by_whom(entry) for entry in entries]


def _by_whom(entry: ConfigHistoryEntry) -> str:
    """Not "user@host" beside a time and a path: that reads as a login in a URL, and the whole
    text was hidden for it."""
    what = entry.description.removesuffix(" made changes") or "no description"
    if is_restore(entry):
        what = "an earlier configuration, restored"
    user, _, host = entry.username[:80].partition("@")
    where = f" from {host}" if host else ""
    at = f" at {entry.local:%Y-%m-%d %H:%M}" if entry.local else ""
    return f"{what[:90]} by {user or 'unknown user'}{where}{at}"
