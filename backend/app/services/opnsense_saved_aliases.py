# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Aliases somebody saved in OPNsense and nobody loaded (E990).

FreeSDN's next load of the aliases fills their tables as well. When one of them cuts FreeSDN
off, going back does not help: the configuration from before FreeSDN's change holds it too. So
that load is asked about first.

OPNsense does not say that an alias waits. What is saved is compared with the table that pf
uses, and only where the two must be equal: an enabled alias of plain addresses, networks and
ranges, and one that is switched off, whose table a load empties. Left out are host names,
lists, GeoIP, ports, exclusions, aliases of aliases and those OPNsense or a rule fills, as their
tables differ from what is saved or change by themselves. What cannot be read is not asked
about.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from collections.abc import Sequence
from typing import Any

from app.adapters.opnsense.client import ConfigHistoryEntry, OPNsenseAPIError, api_action

logger = logging.getLogger(__name__)

# As 26.7 names them, and as older versions show them.
_OF_ADDRESSES = frozenset({"host", "network", "Host(s)", "Network(s)"})
# What others fill, switched off or not.
_NOT_FROM_WHAT_IS_SAVED = ("external", "internal")
_NAME = re.compile(r"[A-Za-z0-9_]{1,64}")
# Saves in OPNsense's history that can have changed an alias (``ConfigHistoryEntry.action``):
# this one, or any of them (an import, a restored configuration). A new one has no table yet.
_CHANGED_ONE = re.compile(
    api_action("/api/firewall/alias/") + r"(?:setitem|toggleitem)/([0-9a-fA-F-]{36})(?:/.*)?"
)
_ADDED_ONE = api_action("/api/firewall/alias/add_item")
_CHANGED_ANY = (
    api_action("/api/firewall/alias/import"),
    api_action("/api/core/backup/revert_backup/"),
    "/diag_backup.php",
)
# That page describes most of what it restores in words of its own (26.7).
_RESTORED = ("Restored sections (", "System restore flushed local history")
# A table is a request of its own: no more than this for one load, one after another.
_TABLES_MAX = 20
# What ``alias_entries`` lists at most.
_ENTRIES_MAX = 9999


async def saved_and_not_loaded(
    client: Any, entries: Sequence[ConfigHistoryEntry], own: set[str]
) -> list[str]:
    """The names of the aliases whose table lacks an address that is saved, or has one that
    the saved alias has no more. The second only where the history (``entries``) shows a save
    of it, or more was loaded than is saved: an address can be put into a table alone.
    ``own``: the ids of FreeSDN's own changes that wait, which the load goes back to before.

    26.7 lists with each alias how many entries were loaded last. pf can hold fewer, as it
    merges two spellings of one address: that number only says whose table to read, and the
    table decides. Read are those where it differs from what is saved, and those saved
    lately, as one address can take another's place. The history holds the last saves only
    (100, or fewer as set), and a restore can leave no entry: the number tells then too."""
    listed = await client.get_aliases()
    rows = listed.get("rows") if isinstance(listed, dict) else None
    # OPNsense's own page adds one at ``add_item/``.
    actions = [entry.action.rstrip("/") for entry in entries]
    changed = {found[1].lower() for made in actions if (found := _CHANGED_ONE.fullmatch(made))}
    any_of_them = any(made.startswith(_CHANGED_ANY) for made in actions) or any(
        entry.description.startswith(_RESTORED) for entry in entries
    )
    differs: list[tuple[str, set[Any], bool]] = []
    perhaps: list[tuple[str, set[Any], bool]] = []
    for row in rows or []:
        if not isinstance(row, dict) or str(row.get("uuid")) in own:
            continue
        lately = any_of_them or str(row.get("uuid")).lower() in changed
        name, saved = str(row.get("name") or ""), _saved(row)
        if saved is None or len(saved) >= _ENTRIES_MAX or not _NAME.fullmatch(name):
            continue
        size = _number(row.get("current_items"))
        # Whether what only the table has is a change that waits.
        gone = lately or (size is not None and size > len(saved))
        if not saved and (size == 0 or not gone):
            continue  # nothing in the table, and nothing to come
        if size is not None and size != len(saved):
            differs.append((name, saved, gone))
        elif lately or (size is None and _ADDED_ONE in actions):
            perhaps.append((name, saved, gone))
    waits = []
    for name, saved, gone in [*differs, *perhaps][:_TABLES_MAX]:
        try:
            table = await client.alias_entries(name)
        except OPNsenseAPIError as exc:
            # The others are named all the same.
            logger.info("OPNsense: the table of an alias was not read (%s)", exc.status_code)
            if exc.status_code == 403:
                break  # this key may read none of them
            continue
        if not saved:
            # Switched off, or with no address left.
            if table:
                waits.append(name)
            continue
        runs = _networks(table) if len(table) < _ENTRIES_MAX else None
        if runs is None:
            continue
        if not _within(saved, runs) or (gone and not _within(runs, saved)):
            waits.append(name)
    return waits


def _number(listed: Any) -> int | None:
    """How many entries were loaded last, from the list; None when it does not say (up to
    26.1)."""
    if listed is None:
        return None
    text = str(listed or 0)
    return int(text) if text.isdecimal() else None


def _saved(row: dict[str, Any]) -> set[Any] | None:
    """What an alias must have in its table once it is loaded; None when that is not certain.
    Nothing when it is switched off, whatever its type: an allowed address is out with the
    next load (E1031)."""
    kind = str(row.get("type") or "")
    if str(row.get("enabled")) == "0":
        return None if kind.lower().startswith(_NOT_FROM_WHAT_IS_SAVED) else set()
    if str(row.get("enabled")) != "1" or kind not in _OF_ADDRESSES:
        return None
    content = row.get("content")
    return _networks(re.split(r"[\s,]+", content)) if isinstance(content, str) else None


def _networks(texts: list[str]) -> set[Any] | None:
    """The networks ``texts`` name, a single address as a network of its own; None when one of
    them is something else (a name, an exclusion, a wildcard mask, a zone), or every address,
    which pf may hold in another form."""
    networks: set[Any] = set()
    for text in filter(None, texts):
        first, is_range, last = text.partition("-")
        prefix = text.partition("/")[2]
        try:
            if is_range:
                ends: Any = [ipaddress.ip_address(end) for end in (first, last)]
                networks.update(ipaddress.summarize_address_range(*ends))
            elif "%" in text or not (prefix or "0").isdigit():
                return None
            else:
                networks.add(ipaddress.ip_network(text, strict=False))
        except (ValueError, TypeError):
            return None
    return networks if all(network.prefixlen for network in networks) else None


def _whole(networks: set[Any]) -> set[Any]:
    """``networks`` in as few as say the same."""
    return {
        network
        for version in (4, 6)
        for network in ipaddress.collapse_addresses(n for n in networks if n.version == version)
    }


def _within(some: set[Any], others: set[Any]) -> bool:
    """Whether every address of ``some`` is one of ``others``."""
    whole = _whole(others)
    return all(
        any(network.supernet(new_prefix=length) in whole for length in range(network.prefixlen))
        for network in _whole(some) - whole
    )
