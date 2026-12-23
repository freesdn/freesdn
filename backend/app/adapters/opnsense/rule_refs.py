# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which OPNsense firewall rules and port forwards FreeSDN can change.

Checked on the lab OPNsense 26.7 (2026-12-07). Its rule search
(``filter/searchRule``) always adds the rules OPNsense makes itself and any rule
still kept by its old rules page (configd ``filter list non_mvc_rules``): 26 of the
lab box's 30 rows, from "Default deny / state violation rule" on. Those rows are
marked ``is_automatic`` and ``legacy`` and carry a 32-hex id, not a UUID. The port
forward search (``d_nat/search_rule``) adds the anti-lockout rules (``lockout_0``,
``lockout_1``..., ``is_automatic``); the lab box has three and no other.

The alias search lists OPNsense's built-in aliases among the box's own: the four
static ones (bogons, bogonsv6, sshlockout, virusprot: ``external``), one per interface
network (``__lan_network``: ``internal``) and one per captive portal zone
(``__captiveportal_zone_<n>``). Their id is their name, and they live only in the
model's memory (``DynamicAliases``; never written to config.xml), so a write to one
cannot take effect. A user alias's name cannot start with ``__`` (``AliasNameField``).

OPNsense's rules API changes only the rules of its own model, whose ids are UUIDs:
``getRule`` of an automatic rule's id answers an empty list, and ``setRule`` /
``delRule`` answer ``failed`` / ``not found``. FreeSDN listed these rows as ordinary
rules, and editing one failed with a bare "ValueError" on the gateway page (staged:
OPNsense's "not found" at apply time).
"""

from __future__ import annotations

import re
from typing import Any

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
# An automatic or old-page rule (32-hex), an anti-lockout port forward, or a rule
# FreeSDN read from config.xml on a box without the rules API (``legacy-<n>``).
_NOT_THE_APIS = re.compile(r"^(?:[0-9a-f]{32}|lockout_\d+|legacy-\d+)$", re.I)


def _flag(value: Any) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes")


def marks(row: dict[str, Any]) -> dict[str, bool]:
    """``automatic``: OPNsense made the rule itself. ``editable``: OPNsense's API can
    change it (a rule of its own model: not automatic, not an old-page rule, a UUID)."""
    automatic = _flag(row.get("is_automatic"))
    legacy = _flag(row.get("legacy"))
    uuid = str(row.get("uuid") or "")
    return {
        "automatic": automatic,
        "editable": not automatic and not legacy and bool(UUID_RE.match(uuid)),
    }


def lists_old_page_rules(rows: list[dict[str, Any]]) -> bool:
    """This rule search also lists the rules outside OPNsense's own model (26.x: the
    automatic ones are always among them). One without any (up to 25.x, or an answer
    without rules) says nothing about the old rules page."""
    return any(_flag(row.get("legacy")) or _flag(row.get("is_automatic")) for row in rows)


# The static built-in aliases of a stock 26.7 (``static_aliases/*.json``).
_STATIC_ALIASES = frozenset({"bogons", "bogonsv6", "sshlockout", "virusprot"})


def alias_marks(row: dict[str, Any]) -> dict[str, bool]:
    """``automatic``: a built-in alias (its id is its name, not a UUID).
    ``editable``: an alias of the box's own model (a UUID)."""
    uuid = str(row.get("uuid") or "")
    own = bool(UUID_RE.match(uuid))
    return {"automatic": bool(uuid) and not own, "editable": own}


def builtin_alias_reason(ref: Any) -> str | None:
    """Why FreeSDN cannot change alias ``ref`` (an id or a name), or None."""
    text = str(ref or "").strip()
    if not (text.startswith("__") or text in _STATIC_ALIASES):
        return None
    return (
        f"Alias {text} is one OPNsense makes itself (a built-in alias), and OPNsense's "
        "API cannot change it, so nothing was written."
    )


def unchangeable_reason(ref: Any, kind: str) -> str | None:
    """Why FreeSDN cannot change rule ``ref``, or None (a UUID, or an id of another
    shape, which the caller's own check refuses)."""
    text = str(ref or "").strip()
    if UUID_RE.match(text) or not _NOT_THE_APIS.match(text):
        return None
    return (
        f"{kind} {text} is one OPNsense makes itself (an automatic rule) or keeps on "
        "its old rules page, and OPNsense's API cannot change it, so nothing was "
        "written. Change it in OPNsense itself."
    )
