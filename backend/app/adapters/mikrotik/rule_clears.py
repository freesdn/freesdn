# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Clearing what a RouterOS firewall rule matches: one PATCH for what an edit sets and clears.

Checked on the lab CHR with throwaway rules on TEST-NET addresses, deleted after: RouterOS
7.25.2 on 2026-12-10, and 7.25.3 on 2026-12-22 for the PATCH.

- ``"!name": ""`` in a PATCH clears the property ``name``: every match, ``to-addresses``
  and ``to-ports``, one or more, beside new values too. One the rule never had changes
  nothing, and an unknown name is refused.
- ``!comment``, ``!log-prefix``, ``!log``, ``!chain``, ``!action``, ``!disabled``,
  ``!reject-with``, ``!address-list``, ``!address-list-timeout`` and ``!passthrough`` are
  answered 200 and change nothing.
- An empty value clears a ``comment`` and a ``log-prefix``, and of the matches only
  ``connection-nat-state``, ``connection-mark``, ``packet-mark`` and the address types. It
  is refused for an address, a protocol and ``log`` (yes or no), and stays on the rule for
  a port.
- A PATCH is made whole or not at all: with a mistyped address or protocol in it nothing of
  the rule changed.
- A port match (``src-port``, ``dst-port``, ``port``) needs protocol tcp, udp, udp-lite,
  dccp or sctp, and a NAT ``to-ports`` tcp, udp, sctp or dccp: a PATCH that leaves one
  without is refused.
- A destination NAT rule keeps ``to-addresses`` or ``to-ports`` ("to-addresses or
  to-ports must be specified").

So an edit is one request, and the rule is the old one or the new one. In several requests
it was in between one for every port of its old protocol: a drop of tcp port 23 on its way
to icmp dropped all of tcp, FreeSDN's own connection too (E529), and an accept let all of
it in, for good when a later request was refused (E753). A rule without what the list above
says it needs is refused before the edit is sent, in FreeSDN's words.

The client sends a PATCH as ``POST .../set``, which RouterOS answers with an empty list
whatever it did. After an edit that clears something the rule is read once
(``apply_rule_edit``).
"""

from __future__ import annotations

import asyncio
from typing import Any

from app.adapters.exceptions import AdapterPartlyDoneError

PORT_MATCHES = ("src-port", "dst-port", "port")
# Names and numbers: RouterOS shows names, an API client may send the number.
_PORT_PROTOCOLS = frozenset(
    {"tcp", "udp", "udp-lite", "dccp", "sctp", "6", "17", "136", "33", "132"}
)
_TO_PORT_PROTOCOLS = frozenset({"tcp", "udp", "dccp", "sctp", "6", "17", "33", "132"})
# Required by RouterOS, so never cleared.
NOT_CLEARABLE = ("chain", "action", "disabled")
# Not cleared by "!name": the value RouterOS takes for an emptied one.
_EMPTIED = {"comment": "", "log-prefix": "", "log": "no"}
# How long the look at a rule after its edit may take.
_LOOK_SECONDS = 10.0
# Actions that need a translation target (dst-nat checked on the router).
_TRANSLATING_ACTIONS = frozenset({"dst-nat", "src-nat"})


def _held(row: dict[str, Any], key: str) -> bool:
    return row.get(key) not in (None, "")


def split_edit(payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """An edit's values and the properties it clears.

    An emptied comment, log prefix or ``log`` is a value (``_EMPTIED``). The keys are plain
    names: one with a ``!`` is refused before (``refuse_odd_names``).
    """
    sets: dict[str, Any] = {}
    clears: list[str] = []
    for key, value in payload.items():
        if value is not None and value != "":
            sets[key] = value
        elif key in _EMPTIED:
            sets[key] = _EMPTIED[key]
        else:
            clears.append(key)
    return sets, sorted(clears)


def edit_problem(current: dict[str, Any], sets: dict[str, Any], clears: list[str]) -> str | None:
    """Why RouterOS would refuse the rule this edit leaves, or None.

    ``current`` is the rule as the router reports it. Checked before anything is
    written, so a refused edit changes nothing.
    """
    fixed = [key for key in clears if key in NOT_CLEARABLE]
    if fixed:
        return (
            f"RouterOS requires {' and '.join(fixed)} on a firewall rule, so it cannot be "
            "cleared; nothing was written"
        )
    final = {k: v for k, v in {**current, **sets}.items() if k not in clears}
    protocol = str(final.get("protocol") or "").strip().lower()
    ports = [key for key in PORT_MATCHES if _held(final, key)]
    if ports and protocol not in _PORT_PROTOCOLS:
        return (
            f"RouterOS matches {' and '.join(ports)} only with protocol tcp, udp, "
            "udp-lite, dccp or sctp: clear the port too, or keep the protocol; nothing "
            "was written"
        )
    if _held(final, "to-ports") and protocol not in _TO_PORT_PROTOCOLS:
        return (
            "RouterOS translates to-ports only with protocol tcp, udp, sctp or dccp: "
            "clear to-ports too, or keep the protocol; nothing was written"
        )
    if (
        str(final.get("action") or "") in _TRANSLATING_ACTIONS
        and any(key in clears for key in ("to-addresses", "to-ports"))
        and not (_held(final, "to-addresses") or _held(final, "to-ports"))
    ):
        return f"A {final['action']} rule needs to-addresses or to-ports; nothing was written"
    return None


def check_cleared(rule: dict[str, Any], emptied: list[str]) -> None:
    """An error when the rule, as read after the edit, still has a property the edit
    clears: RouterOS answers 200 for some it leaves as they were. A cleared log prefix is
    there too, with an empty value.
    """
    kept = [key for key in emptied if _held(rule, key)]
    if kept:
        raise AdapterPartlyDoneError(
            f"The router accepted this edit and did not clear {' and '.join(kept)}: the rule "
            "still has it. Anything else in the edit may have been made. Check the rule, and "
            "clear it on the router itself",
            adapter_id="mikrotik",
        )


async def apply_rule_edit(
    client: Any,
    menu: str,
    rid: str,
    sets: dict[str, Any],
    clears: list[str],
    *,
    force: bool = False,
) -> tuple[Any, str]:
    """Set and clear in one PATCH of the rule, which RouterOS makes whole or not at all,
    and look at the rule afterwards.

    Returns the router's answer, and a note when the rule could not be read or is gone.
    The router has accepted the edit then, so it is made: nothing is sent again.
    """
    path = f"/ip/firewall/{menu}/{rid}"
    body = {**sets, **{f"!{name}": "" for name in clears}}
    answer = await client.patch(path, body, force=force)
    try:
        async with asyncio.timeout(_LOOK_SECONDS):
            rule = await client.get(path)
    except Exception:  # noqa: BLE001 - whatever becomes of the read, the edit is made
        rule = None
    if isinstance(rule, list):
        rule = rule[0] if rule else None
    emptied = sorted([*clears, *(key for key, value in sets.items() if value == "")])
    if not isinstance(rule, dict) or not rule.get(".id"):
        return answer, (
            "FreeSDN could not look at the rule afterwards: check on the router that "
            f"{' and '.join(emptied)} {'is' if len(emptied) == 1 else 'are'} cleared"
        )
    check_cleared(rule, emptied)
    return answer, ""
