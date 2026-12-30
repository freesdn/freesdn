# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a distribution's DHCP step says about a scope that was on the router before it.

Such a scope is not the distribution's to remove: the step answers ``already_existed`` and
an undo leaves it. That alone read "done" and "was there before" when the step had changed
the scope, when it had left other DNS servers, another domain or another lease time in it,
or when the router's server could not be given them (E213, E527). The adapters say it in
``left_in_place``, which the step keeps as its ``reason``.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping

ROUTER_ITSELF = "the router itself"
ROUTERS_OWN = "the router's own"

#: The lease time of a VLAN nobody set one for, a day: asked for, it clears the one there.
NEW_SCOPE_LEASE = 86400


def dns_text(servers: Collection[str], own: Collection[str]) -> str:
    """The DNS servers a scope names. None, or only the router's ``own`` address, is the
    same answer to a client."""
    named = [s for s in servers if s]
    return ",".join(named) if set(named) - set(own) else ROUTER_ITSELF


def asked_for(
    range_start: str,
    range_end: str,
    *,
    dns_servers: list[str] | None,
    domain_name: str | None,
    lease_time: int | None,
    own: Collection[str],
) -> dict[str, str]:
    """What a caller wants a scope to hand out, by what each part is called. What is not
    given (None) is not asked for, and stays as somebody may have set it by hand. Empty
    asks for the router's own: its answer for DNS servers, its domain for the domain."""
    asked = {"range": f"{range_start}-{range_end}"}
    if lease_time:
        asked["lease time"] = f"{lease_time} s"
    if dns_servers is not None:
        asked["DNS servers"] = dns_text(dns_servers, own)
    if domain_name is not None:
        asked["domain"] = domain_name or ROUTERS_OWN
    return asked


def differing(held: Mapping[str, str], asked: Mapping[str, str]) -> list[str]:
    """The parts the scope on the router has otherwise; one it does not name is not
    compared."""
    return [part for part in asked if part in held and held[part] != asked[part]]


def changes_text(held: Mapping[str, str], asked: Mapping[str, str], parts: list[str]) -> str:
    return ", ".join(f"{part} now {asked[part]} (before: {held[part]})" for part in parts)


def changed_note(where: str, changes: str) -> str:
    """For a scope of FreeSDN's own that this step changed."""
    return (
        f"FreeSDN's DHCP scope on {where} was there before and was changed: {changes}. "
        "Undoing this distribution leaves it as it is now"
    )


def otherwise_text(held: Mapping[str, str], asked: Mapping[str, str], parts: list[str]) -> str:
    """For what a scope that is not FreeSDN's hands out otherwise, and was left."""
    return ", ".join(f"{part} {held[part]} (asked for: {asked[part]})" for part in parts)


def cleared(
    held: Mapping[str, str],
    asked: Mapping[str, str],
    *,
    dns_servers: list[str] | None,
    domain_name: str | None,
    lease_time: int | None,
) -> dict[str, list[str]]:
    """``cleared_of`` for a scope that has ``held`` now, by what each part is called. A lease
    time is gone when it is the default one, a day, or the router's own."""

    def _gone(part: str) -> bool:
        return part in asked and held.get(part) in (asked[part], ROUTERS_OWN)

    return cleared_of(
        dns_servers=(dns_servers, _gone("DNS servers")),
        domain_name=(domain_name, _gone("domain")),
        lease_time=(lease_time, _gone("lease time")),
    )


def cleared_of(
    *,
    dns_servers: tuple[list[str] | None, bool],
    domain_name: tuple[str | None, bool],
    lease_time: tuple[int | None, bool],
) -> dict[str, list[str]]:
    """The answer's ``cleared`` field, when something was to be cleared: which of these the
    scope does not have any more, or never had. Each with what was asked for (empty clears
    it, and a lease time has no empty value: the one a new scope gets does) and whether it
    is gone. The distribution sends one that is not named again."""
    asked = {
        "dns_servers": (dns_servers[0] == [], dns_servers[1]),
        "domain_name": (domain_name[0] == "", domain_name[1]),
        "lease_time": (lease_time[0] == NEW_SCOPE_LEASE, lease_time[1]),
    }
    gone = {name: done for name, (clears, done) in asked.items() if clears}
    return {"cleared": [name for name, done in gone.items() if done]} if gone else {}


def ranges_set(made: str) -> list[str]:
    """The ranges ("first-last") an undo names for a scope FreeSDN set: one, or several joined
    by " or " where a later run stopped half way and may have set its own."""
    return made.split(" or ")


def another_vlan(vlan_id: object, names: Collection[str]) -> dict[str, str | bool]:
    """For the undo of a VLAN that is gone while the router has its tag again under another
    id (E1641): a later distribution of the same VLAN, or somebody, made that one, so this
    undo leaves it. It read as done, and the VLAN was still there. ``not_its_own``: nothing
    of the undone distribution is left there, so it is rolled back all the same."""
    if not names:
        return {}
    note = noted(
        [
            "what this distribution made was gone already. The router has VLAN "
            f"{vlan_id} again ({', '.join(names)}), which this distribution did not make: "
            "it was left. If a later distribution made it, roll that one back"
        ]
    )
    return {**note, "not_its_own": True}


def noted(notes: list[str]) -> dict[str, str]:
    """The answer's ``left_in_place`` field, when there is something to say."""
    return {"left_in_place": ". ".join(notes)} if notes else {}
