# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Clearing what a RouterOS firewall rule matches: what an edit sets, what it unsets, in order.

A rule edit is a PATCH of the fields that changed, and a PATCH cannot clear a match.
Checked on RouterOS 7.25.2 (the lab CHR, 2026-12-10, throwaway rules on TEST-NET
addresses, deleted after):

- An empty value is refused ("value of range expects range of ip addresses"), and a
  property the body leaves out stays. ``POST /ip/firewall/<menu>/unset`` with ``.id``
  and ``value-name`` clears one property (a comma list is refused); a property that was
  never set unsets as a no-op; ``chain``, ``action`` and ``disabled`` cannot be unset,
  nor can ``comment``, which clears with an empty PATCH value instead.
- A port match (``src-port``, ``dst-port``, ``port``) needs protocol tcp, udp, udp-lite,
  dccp or sctp, and a NAT ``to-ports`` tcp, udp, sctp or dccp: unsetting the protocol
  while one remains is refused, and so is a PATCH to a protocol without ports.
- A destination NAT rule keeps ``to-addresses`` or ``to-ports`` ("to-addresses or
  to-ports must be specified").

So an edit whose result the router would refuse is refused before anything is written,
cleared ports go before a change to a protocol without ports, and the protocol is
cleared last. Without its port and with its old protocol a rule matches more than before
and after the edit (a drop of tcp port 23 on its way to icmp dropped all of tcp for a
moment, FreeSDN's own connection too, E529), so a rule that is on is switched off for
that. A step the router refuses after an earlier one went through is reported
with what was done: RouterOS has no transaction across calls.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

PORT_MATCHES = ("src-port", "dst-port", "port")
# Names and numbers: RouterOS shows names, an API client may send the number.
_PORT_PROTOCOLS = frozenset(
    {"tcp", "udp", "udp-lite", "dccp", "sctp", "6", "17", "136", "33", "132"}
)
_TO_PORT_PROTOCOLS = frozenset({"tcp", "udp", "dccp", "sctp", "6", "17", "33", "132"})
# Required by RouterOS, so never cleared.
NOT_CLEARABLE = ("chain", "action", "disabled")
# Actions that need a translation target (dst-nat checked on the router).
_TRANSLATING_ACTIONS = frozenset({"dst-nat", "src-nat"})


class PartialRuleEdit(RuntimeError):
    """The router took part of an edit and refused a later step."""


def _held(row: dict[str, Any], key: str) -> bool:
    return row.get(key) not in (None, "")


def split_edit(payload: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """An edit's values to PATCH and the properties it empties (to unset).

    An emptied comment stays in the PATCH: RouterOS clears a comment with an empty
    value and refuses to unset it.
    """
    sets: dict[str, Any] = {}
    clears: list[str] = []
    for key, value in payload.items():
        if value is None or value == "":
            if key == "comment":
                sets[key] = ""
            else:
                clears.append(key)
        else:
            sets[key] = value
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


def _ports_go_first(sets: dict[str, Any], clears: list[str]) -> bool:
    protocol = str(sets.get("protocol") or "").strip().lower()
    return (
        "protocol" in sets
        and protocol not in _PORT_PROTOCOLS
        and any(key in clears for key in (*PORT_MATCHES, "to-ports"))
    )


def matches_more_midway(current: dict[str, Any], sets: dict[str, Any], clears: list[str]) -> bool:
    """Whether the rule ``current`` is on, and matches more than before and after this edit
    between its steps (``off_first`` of :func:`apply_rule_edit`)."""
    off = str(current.get("disabled") or "").strip().lower() in ("true", "yes")
    return not off and _ports_go_first(sets, clears)


async def apply_rule_edit(
    client: Any,
    menu: str,
    rid: str,
    sets: dict[str, Any],
    clears: list[str],
    *,
    off_first: bool = False,
    force: bool = False,
) -> Any:
    """PATCH what the edit sets and unset what it clears, in an order RouterOS takes.

    The PATCH goes first (a mistyped value is refused before anything changes), unless
    it moves the rule to a protocol without ports: then the cleared ports go first, and
    with ``off_first`` the rule is off until the PATCH, which switches it on again.
    The protocol is cleared last. Returns the PATCH's answer, or what was cleared.
    """
    port_clears = [key for key in clears if key in PORT_MATCHES or key == "to-ports"]
    later = [key for key in clears if key not in port_clears and key != "protocol"]
    if "protocol" in clears:
        later.append("protocol")
    ports_first = _ports_go_first(sets, clears)
    if off_first:
        sets = {"disabled": "false", **sets}

    def unset(name: str) -> tuple[str, str, Callable[[], Awaitable[Any]]]:
        return (
            f"clearing {name}",
            f"cleared {name}",
            lambda: client.unset_firewall_rule_property(menu, rid, name, force=force),
        )

    patch = (
        f"setting {', '.join(sets)}",
        f"set {', '.join(sets)}",
        lambda: client.patch(f"/ip/firewall/{menu}/{rid}", sets, force=force),
    )
    steps = [unset(name) for name in port_clears]
    if sets:
        steps = [*steps, patch] if ports_first else [patch, *steps]
    steps += [unset(name) for name in later]
    if off_first:
        steps.insert(
            0,
            (
                "switching the rule off",
                "switched the rule off, to be on again at the end",
                lambda: client.patch(
                    f"/ip/firewall/{menu}/{rid}", {"disabled": "true"}, force=force
                ),
            ),
        )

    done: list[str] = []
    answer: Any = None
    for doing, did, call in steps:
        try:
            result = await call()
        except Exception as exc:
            if not done:
                raise
            raise PartialRuleEdit(
                f"The router took part of this edit ({'; '.join(done)}), then refused "
                f"{doing}: {exc}. Check the rule on the router"
            ) from exc
        done.append(did)
        if call is patch[2]:
            answer = result
    return answer if answer is not None else {"cleared": clears}
