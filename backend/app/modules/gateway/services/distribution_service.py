# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Distribution Engine Service
==========================================

Translates canonical resource models into device-specific adapter
calls, executes them in tiered order, and records results.

Uses the Saga pattern: each tier has a compensating rollback action.
Only one distribution runs per site at a time (DistributionLock).
"""

from __future__ import annotations

import ipaddress
import logging
import re
import time
from collections.abc import AsyncIterator, Callable, Collection, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4, uuid5

from sqlalchemy import cast, delete, func, null, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.base import MADE_KINDS, AdapterResult, already_existed, made_kind
from app.core.events import Event, EventCategory, get_event_bus
from app.core.task_time_limit import time_limit_in
from app.core.tls_errors import failure_name
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.adapter_helpers import build_adapter, limb_refusal, removal_refusal
from app.modules.gateway.managed_marker import managed_marker
from app.modules.gateway.models import (
    CanonicalDHCPScope,
    CanonicalVLAN,
    DistributionLock,
    DistributionRecord,
    DistributionStatus,
    NetworkRole,
    SiteRoleAssignment,
    SiteRoleMap,
)
from app.modules.gateway.schemas import dhcp_domain, dhcp_servers
from app.modules.gateway.services.canonical_service import in_subnet

logger = logging.getLogger(__name__)

LOCK_TTL_SECONDS = 300  # 5 minutes

#: A run's lifecycle event keeps one id: the end of one run, published again until a
#: publish reaches another process, is that one event to every subscriber (SORT row
#: 144, G10-3-M13).
LIFECYCLE_EVENT_NAMESPACE = UUID("6c1f0d0e-5b8a-4f3e-9a2d-1b7c4e8f2a60")
#: How long one attempt to publish an owed event holds it before the sweep may.
LIFECYCLE_ANNOUNCE_CLAIM = timedelta(minutes=2)
#: An event still owed this long after the run ended is given up (and logged):
#: automation starts no run for an event that old (``RUN_ADMIT_EVENTS_FOR``).
LIFECYCLE_ANNOUNCE_GIVE_UP = timedelta(hours=12)
#: How many owed events one sweep publishes.
LIFECYCLE_ANNOUNCE_BATCH = 50

# Actions that _execute_step is allowed to dispatch via getattr.
# Prevents arbitrary method calls if plan data were ever tampered with.
_ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {
        "verify_reachable",
        "verify_all",
        "create_vlan_interface",
        "create_dhcp_scope",
        "create_alias",
        "create_vlan",
        "suppress_dhcp",
        "delete_vlan_interface",
        "delete_dhcp_scope",
        "delete_alias",
        "delete_vlan",
    }
)
#: Steps with which an OPNsense can reload its firewall rules (E503: where Dnsmasq serves
#: DHCP).
_DHCP_STEPS = frozenset({"create_dhcp_scope", "delete_dhcp_scope", "suppress_dhcp"})
#: ... and those that load them themselves.
_ALIAS_STEPS = frozenset({"create_alias", "delete_alias"})
#: The undo's steps that take a VLAN off a gateway.
_VLAN_REMOVALS = frozenset({"delete_vlan", "delete_vlan_interface"})


#: A create a distribution runs, and the delete that undoes it with the one parameter
#: that delete addresses by (every adapter's delete takes it alone).
_UNDO: dict[str, tuple[str, str]] = {
    "create_vlan": ("delete_vlan", "vlan_id"),
    "create_alias": ("delete_alias", "name"),
    "create_dhcp_scope": ("delete_dhcp_scope", "interface"),
    "create_vlan_interface": ("delete_vlan_interface", "vlan_id"),
}
#: An undo runs by dependency: what rides on a VLAN (the alias, the DHCP scope) before
#: any VLAN, then the limbs' VLANs, then the brain's L3 interface. A gateway can be a
#: limb in one run of a retry chain and the brain in the next, and its VLAN, removed
#: first, was refused while its DHCP scope was on (pfSense), which stopped the undo
#: before the scope.
_UNDO_TIER = {
    "delete_alias": 1,
    "delete_dhcp_scope": 2,
    "delete_vlan": 3,
    "delete_vlan_interface": 4,
}

UNDO_UNRECORDED = (
    "This distribution ran before FreeSDN recorded what each step created, so it cannot "
    "tell what it made from what was there before. Nothing was removed. Remove the VLAN "
    "on the devices themselves"
)
RETRY_ALREADY_RETRIED = (
    "This distribution was already retried; retry or roll back the newer run. Nothing was written"
)
RETRY_AFTER_ROLLBACK = (
    "This distribution was rolled back; retry the removal from its own record, or "
    "distribute the VLAN again. Nothing was written"
)
#: How many failed runs one retry chain may hold (each retry names the run it retries).
_MAX_RETRY_CHAIN = 50
#: A rollback reads a retry chain up to :data:`_MAX_RETRY_CHAIN` runs: a retry that would
#: make it longer is refused, and a chain longer than that (made before the limit held)
#: is not rolled back from what could be read (gate 10).
RETRY_CHAIN_FULL = (
    "This distribution was retried as often as one rollback can undo; roll it back, then "
    "distribute the VLAN again. Nothing was written"
)
RETRY_CHAIN_UNREAD = (
    "This distribution was retried more often than one rollback can read back, so FreeSDN "
    "cannot tell everything its runs created; remove the VLAN from each device by hand. "
    "Nothing was removed"
)


def _device_identity(gw: GatewayConnection | None) -> str | None:
    """The device a step wrote to: vendor, host and port. A gateway edited since to
    point at other hardware has another identity, and an undo never follows it."""
    if gw is None:
        return None
    vendor = getattr(gw.vendor, "value", gw.vendor)
    return f"{vendor}|{gw.host}|{gw.port}"


class DistributionError(Exception):
    """Error during distribution execution."""


class DistributionUnconfirmedError(DistributionError):
    """A step may cut FreeSDN off from its router: run once the operator confirms it."""


class DistributionLockError(DistributionError):
    """Could not acquire distribution lock."""


#: A staged row whose write is in flight, or whose outcome is unknown.
_UNSETTLED_ROW_STATUSES = ("pending", "applying", "reconciliation_required")


#: Where a RouterOS limb create's answer names what it made: its id on the router, and
#: the bridge a bridge VLAN entry is on or the parent of an L3 VLAN interface.
_MADE_AT = {"bridge_vlan": ("entry_id", "bridge"), "vlan_interface": ("interface_id", "parent")}
#: The creates whose RouterOS answer says what they made: a limb's VLAN, and a brain's
#: VLAN interface (its undo took the tag alone, and removed a replacement carrying it).
_MADE_BY = ("create_vlan", "create_vlan_interface")


def _routeros_undo(made: Any, entry: Any) -> tuple[str | None, dict[str, Any]]:
    """How a RouterOS create is undone, by what its answer said it made: an L3 VLAN
    interface by ``delete_vlan_interface`` with its id and parent, a bridge VLAN entry
    by the create's own delete with its id and bridge (``bridge_only``). The delete is
    None for the create's own; the arguments are empty where the answer did not name
    the thing, and that step stays the operator's. Shared by the undo plan and the plan
    a failed run keeps, which named the tag's delete instead (gate 10, tracked Medium)."""
    entry = entry if isinstance(entry, dict) else None
    if made == "vlan_interface":
        if entry and entry.get("id") and entry.get("parent"):
            return "delete_vlan_interface", {
                "iface_id": str(entry["id"]),
                "parent": str(entry["parent"]),
            }
        return "delete_vlan_interface", {}
    if made == "bridge_vlan" and entry:
        return None, {
            "bridge_only": True,
            "bridge": str(entry.get("bridge")),
            "entry_id": str(entry.get("id")),
        }
    return None, {}


def _router_writes(gateway_id: UUID, action: str, params: dict[str, Any]) -> list[Any]:
    """What a step writes to a MikroTik gateway that may cut FreeSDN off from it, as the
    lockout check knows it (``adapter_mikrotik_reach``); [] for a step that cannot."""
    from app.services.adapter_mikrotik_reach import DirectWrite

    entry = "mikrotik.firewall.address_list"
    if action == "create_alias":
        return [
            DirectWrite(
                gateway_id, entry, "create", None, {"list": params["name"], "address": member}
            )
            for member in params["members"]
        ]
    if action == "delete_alias":
        return [DirectWrite(gateway_id, entry, "delete", None, {"list": params["name"]})]
    if action == "create_vlan_interface" and params["subnet"] and params["gateway_ip"]:
        # The router reaches the network of an address by the interface that has it.
        prefix = params["subnet"].partition("/")[2] or "24"
        network = ipaddress.ip_interface(f"{params['gateway_ip']}/{prefix}").network
        route = {"dst-address": str(network), "gateway": params["name"], "distance": "0"}
        return [DirectWrite(gateway_id, "mikrotik.routing.static_route", "create", None, route)]
    if action == "delete_vlan_interface":
        return [
            DirectWrite(gateway_id, "mikrotik.interfaces.vlan", "delete", params.get("iface_id"))
        ]
    if action == "delete_vlan" and params.get("bridge"):
        # Refused when FreeSDN surely comes in by it, which only the entry's id tells.
        row = {"bridge": params["bridge"], "vlan-ids": str(params["vlan_id"])}
        kind = "mikrotik.interfaces.bridge_vlan"
        return [DirectWrite(gateway_id, kind, "delete", params.get("entry_id"), row)]
    return []


def _not_loaded(result: Any) -> list[str] | None:
    """What a write saved on the gateway that the gateway did not load (an OpenWrt
    reload it refused): the step is done and its undo removes it, but it is not running
    until the next reload. The step said success with nothing more, and the distribution
    completed with the VLAN not up."""
    data = getattr(result, "data", None)
    if not isinstance(data, dict) or data.get("loaded") is not False:
        return None
    notes = data.get("not_loaded")
    if not isinstance(notes, list) or not notes:
        return ["the gateway did not load the change"]
    return [str(note) for note in notes]


def _openwrt_usual_range(subnet: str) -> str:
    """What OpenWrt hands out where the VLAN has no range (its adapter's
    ``_ip_range_to_offset``: start 100, limit 150), for the step to say."""
    said = "the VLAN has no DHCP range, so the router's usual one is used: "
    network = ipaddress.ip_network(subnet, strict=False)
    if network.num_addresses < 256:
        return said + "150 addresses from the 100th on, as far as the subnet goes"
    first = network.network_address + 100
    return said + f"{first} to {first + 149}"


def _left_in_place(result: Any) -> str | None:
    """What a removal left on the device on purpose, and why (a MikroTik scope removal
    that kept another segment's DHCP networks of the same tag), from the adapter's
    ``left_in_place``: said in the step's ``reason``. It was in the adapter's message
    only, which a step does not keep, so the removal read done with those networks
    kept and named nowhere."""
    data = getattr(result, "data", None)
    note = data.get("left_in_place") if isinstance(data, dict) else None
    return note if isinstance(note, str) and note.strip() else None


def _left_is_not_its_own(result: Any) -> bool:
    """Whether what a removal left was made by another run, or by somebody, and nothing of
    the removal's own run is there (the adapter's ``not_its_own``)."""
    data = getattr(result, "data", None)
    return isinstance(data, dict) and data.get("not_its_own") is True


#: A note a retry carries from the run it retries: that run saved
#: the change and the gateway did not load it; the retry found it there and did not load it
#: either (a create that meets it answers ``already_existed``, a removal skips a delete that
#: ran), so the retry completed clean while the VLAN stayed down, or up.
_CARRIED = "from the run this retries: "


def _carried_notes(run: DistributionRecord) -> dict[tuple[str, str], list[str]]:
    """What ``run`` left saved on a device and not loaded, by device and action, marked as
    carried (once). What it carried itself (its plan's ``carried_not_loaded``) stays, unless
    the step ran again and its device loaded it: a retry of a retry keeps it either way."""
    out: dict[tuple[str, str], list[str]] = {}
    plan = run.plan if isinstance(run.plan, dict) else {}
    entries = [
        (entry.get("device_id"), entry.get("action"), entry.get("not_loaded"))
        for entry in plan.get("carried_not_loaded") or []
        if isinstance(entry, dict)
    ] + [
        (result.get("device_id"), result.get("action"), result.get("not_loaded"))
        for result in run.step_results or []
        if isinstance(result, dict) and result.get("status") == "success"
    ]
    for device_id, action, notes in entries:
        if not device_id or not action:
            continue
        key = (str(device_id), str(action))
        if isinstance(notes, list) and notes:
            out[key] = [n if n.startswith(_CARRIED) else f"{_CARRIED}{n}" for n in map(str, notes)]
        else:
            out.pop(key, None)
    return out


def _carried_entries(carried: dict[tuple[str, str], list[str]]) -> list[dict[str, Any]]:
    """``carried`` as the plan stores it."""
    return [
        {"device_id": device_id, "action": action, "not_loaded": notes}
        for (device_id, action), notes in sorted(carried.items())
    ]


def _carried_left(run: DistributionRecord) -> list[dict[str, Any]]:
    """What a removal ``run`` left on a device on purpose, and why (its steps that
    succeeded with a ``reason``), with what the removals it retried left. A retry skips
    the deletes that ran, so it ran none of those steps itself: the distribution read
    rolled back with the network the earlier attempt kept still on the router."""
    plan = run.plan if isinstance(run.plan, dict) else {}
    out = [
        dict(entry)
        for entry in plan.get("carried_left_in_place") or []
        if isinstance(entry, dict) and entry.get("reason")
    ]
    out += [
        {"device_id": r.get("device_id"), "action": r.get("action"), "reason": r["reason"]}
        for r in run.step_results or []
        if isinstance(r, dict)
        and r.get("status") == "success"
        and r.get("reason")
        and not r.get("not_its_own")
    ]
    return out


def _undo_progress(result: Any) -> str | None:
    """The assignment a pfSense VLAN undo removed before its VLAN delete failed (the
    adapter's ``assignment_removed``). Its retry passes it back, so the VLAN is
    expected unassigned: without it the retry refused the VLAN the first attempt
    left unassigned as a replacement, and the operator finished by hand (SORT row 44)."""
    data = getattr(result, "data", None)
    done = data.get("assignment_removed") if isinstance(data, dict) else None
    return done if isinstance(done, str) and done and done == done.strip() else None


def _carried_progress(run: DistributionRecord) -> dict[str, str]:
    """What a failed removal ``run`` had done of a step that did not finish, by the
    step's undo key: the assignment a pfSense VLAN delete removed. From its own failed
    steps, and from its plan's steps, which carry what the removals it retried had
    done (a retry whose step never ran still holds it)."""
    out: dict[str, str] = {}
    plan = run.plan if isinstance(run.plan, dict) else {}
    for step in plan.get("steps") or []:
        if not isinstance(step, dict):
            continue
        params = step.get("params") if isinstance(step.get("params"), dict) else {}
        done = params.get("assignment_removed")
        if step.get("undo_key") and isinstance(done, str) and done:
            out[str(step["undo_key"])] = done
    for result in run.step_results or []:
        if (
            isinstance(result, dict)
            and result.get("status") == "failed"
            and result.get("undo_key")
            and isinstance(result.get("assignment_removed"), str)
            and result["assignment_removed"]
        ):
            out[str(result["undo_key"])] = result["assignment_removed"]
    return out


def _with_progress(steps: list[dict[str, Any]], progress: dict[str, str]) -> None:
    """Each planned step an earlier attempt part-did gets what it did, while the step
    still names the same assignment (its create's): a pfSense VLAN delete is then
    asked for the VLAN only, unassigned."""
    for step in steps:
        done = progress.get(str(step.get("undo_key")))
        params = step.get("params")
        if done and isinstance(params, dict) and params.get("assigned_as") == done:
            step["params"] = {**params, "assignment_removed": done}


def _made_item(result: Any) -> dict[str, str] | None:
    """What a VLAN create on a gateway that names its VLANs by an id answered (OPNsense:
    the VLAN item's ``uuid`` and the ``parent`` it was made on). Its undo deletes that
    item only, while it still has the tag on that parent: by the tag, resolved against
    the parent the gateway was set to by then, it deleted a VLAN that was there before
    and left the one it made."""
    data = getattr(result, "data", None)
    if not isinstance(data, dict) or data.get("made") is not None:
        return None
    uuid, parent = data.get("uuid"), data.get("parent")
    if uuid is None and isinstance(parent, str) and parent and parent == parent.strip():
        # pfSense names a VLAN by its parent and tag; its description and the interface
        # it assigned tell the one it made from a replacement there.
        # Each is needed: without one an undo would skip its check.
        # The create always assigns the VLAN: an answer without the
        # assignment's id leaves it unknown, not absent, and kept.
        vlan_descr, assigned = data.get("vlan_descr"), data.get("interface_id")
        if not isinstance(vlan_descr, str):
            return None
        if not (isinstance(assigned, str) and assigned and assigned == assigned.strip()):
            return None
        return {"parent": parent, "descr": vlan_descr, "interface_id": assigned}
    if not all(isinstance(v, str) and v and v == v.strip() for v in (uuid, parent)):
        return None
    return {"uuid": str(uuid), "parent": str(parent)}


def _made_scope(result: Any) -> dict[str, str] | None:
    """What a DHCP scope create answered (pfSense: the server, the interface id it
    resolved ``vlanN`` to, and the range it set). Its undo switches off that server
    only, while it hands out that range: by ``vlanN`` it resolved the tag again.
    """
    data = getattr(result, "data", None)
    if not isinstance(data, dict):
        return None
    server, made_range, real_if = data.get("interface"), data.get("range"), data.get("real_if")
    if not all(isinstance(v, str) and v and v == v.strip() for v in (server, real_if)):
        return None
    if not isinstance(made_range, str) or not _RANGE.fullmatch(made_range):
        return None
    # The VLAN's own description: a replacement on the same parent, given the same id
    # and range, is not the one it set.
    vlan_descr = data.get("vlan_descr")
    if not isinstance(vlan_descr, str):
        return None
    return {
        "server": str(server),
        "range": made_range,
        "real_if": str(real_if),
        "vlan_descr": vlan_descr,
    }


_DAY = 86400
#: What clears each value of a DHCP scope a VLAN may set (``_dhcp_answers``).
_SCOPE_CLEARS: dict[str, Any] = {"dns_servers": [], "domain_name": "", "lease_time": _DAY}


def _scope_written(steps: list[dict[str, Any]]) -> dict[str, Any]:
    """What a VLAN's distributions wrote in its DHCP scope (``_scope_steps``), each value as
    the newest one to send it did (empty: cleared); {} when no record tells."""
    written: dict[str, Any] = {}
    for step in steps:
        for name in _SCOPE_CLEARS:
            value = (step.get("params") or {}).get(name)
            if value is not None:
                written.setdefault(name, value)
    return written


def _own_range(steps: list[dict[str, Any]]) -> str | None:
    """The range ("first-last") a DHCP scope that FreeSDN made had after the newest of the
    ``steps`` (``_scope_steps``): each that ran left it with the one it asked for. Nothing on
    either side of the dash: the gateway's usual one. None: FreeSDN made no scope there."""
    if not any(step.get("created") is True for step in steps):
        return None
    return _range_text(steps[0].get("params") or {})


def _sendable(check: Callable[[Any], Any], value: Any) -> bool:
    """Whether a value stored for a DHCP scope passes the ``check`` a new one has to."""
    try:
        check(value)
    except ValueError:
        return False
    return True


def _scope_as_set(params: dict[str, Any], result: Any) -> dict[str, Any]:
    """The ``params`` of a DHCP step as its result keeps them: without a value it was to
    clear and that the gateway did not say it cleared (``cleared`` in its answer: the names
    of those the scope does not have any more). The record said "sent" where the adapter had
    dropped it, so it was never sent again and the scope kept the old one."""
    data = getattr(result, "data", None)
    cleared = data.get("cleared") if isinstance(data, dict) else None
    done = cleared if isinstance(cleared, list) else []
    return {
        name: value
        for name, value in params.items()
        if name in done or name not in _SCOPE_CLEARS or value != _SCOPE_CLEARS[name]
    }


#: A DHCP range as a create answers it: "first-last", no spaces
#: (a range with inner spaces was kept, and never matched pfSense's).
_RANGE = re.compile(r"[^\s-]+-[^\s-]+")


#: What an undo leaves on purpose: what a device had before the distribution, and DHCP
#: it does not know it served. Any other step it keeps is left behind on a device, and
#: the run it rolls back is not marked rolled back (gate 10, tracked Medium).
_KEPT_ALREADY_THERE = "it was there before this distribution"
_KEPT_DHCP_AS_IS = (
    "DHCP stays as it is there: FreeSDN does not know whether it served this VLAN before"
)
#: What a run made was gone when a later one made the same thing again (``_as_left``):
#: nothing of the run's is left there.
_KEPT_MADE_AGAIN = (
    "what this distribution made was gone already, and a later distribution made it again: "
    "it was left. Roll that one back to remove it"
)
_KEPT_ON_PURPOSE = frozenset({_KEPT_ALREADY_THERE, _KEPT_DHCP_AS_IS, _KEPT_MADE_AGAIN})
#: A create whose outcome was left unknown: it may have made the thing.
_KEPT_UNKNOWN = (
    "its outcome was left unknown, so it may be there: check the gateway and remove it there"
)
#: How a step result whose outcome was left unknown begins its error.
_UNKNOWN_OUTCOME = "outcome unknown: "


#: The creates of a distribution and their deletes, by the parameter that names the thing.
_MAKES = {make: key for make, (_take, key) in _UNDO.items()}
_TAKES = dict(_UNDO.values())


def _range_text(params: dict[str, Any]) -> str:
    """The range of a DHCP step ("first-last"); "-" for the gateway's usual one."""
    return f"{params.get('range_start') or ''}-{params.get('range_end') or ''}"


def _told_apart_by(step: dict[str, Any]) -> str | None:
    """What tells the thing a create made from another of its name on the same device: the
    id or parent its answer gave. None: its name is all there is."""
    item, entry, scope = (step.get(k) or {} for k in ("item", "entry", "scope"))
    made = item.get("uuid") or item.get("parent") or entry.get("id") or scope.get("server")
    return f"{step.get('made')}:{made}" if made else None


def _as_left(
    result: dict[str, Any],
    run_id: UUID,
    runs: Sequence[tuple[UUID, list[dict[str, Any]]]],
    own: Collection[UUID],
) -> dict[str, Any]:
    """The ``result`` of a step of run ``run_id`` as the later ones of the VLAN's ``runs``
    (newest first) left what it made, for its undo.

    An undo finds a DHCP scope or an alias by its name. One that a later run made was not
    there at that time (removed or switched off by hand), so it is that run's: unless that
    is one of the ``own`` runs, which are undone together, it is marked ``made_again`` and
    left. The undo of the first run switched off the DHCP server of a later distribution.
    A scope that is the run's has the range the newest run gave it: its undo takes it only
    while it hands out the range FreeSDN set last (E1603). A run after that one whose step
    failed may have set its own before it did: ``or_ranges``, each in its own subnet
    (``or_subnets``; review of 12-29)."""
    key = _MAKES.get(str(result.get("action")))
    if key is None or result.get("created") is not True:
        return result
    name = (result.get("params") or {}).get(key)
    here = {k: result.get(k) for k in ("status", "device_id", "device_identity")}
    found: dict[str, Any] | None = None
    maybe: list[tuple[str, str]] = []
    for later_id, steps in runs:
        if later_id == run_id:
            break
        for step in steps:
            action = str(step.get("action"))
            params = step.get("params") or {}
            if key not in (_MAKES.get(action), _TAKES.get(action)) or params.get(key) != name:
                continue
            if (
                found is None
                and action == result["action"] == "create_dhcp_scope"
                and step.get("status") == "failed"
                and step.get("device_id") == here["device_id"]
            ):
                maybe.append((_range_text(params), str(params.get("subnet") or "")))
            if not here.items() <= step.items():
                continue
            if action in _TAKES:
                return result  # taken away since, and no run made it again
            if step.get("created") is not True:
                found = found or step
                continue
            one, other = _told_apart_by(result), _told_apart_by(step)
            if one and other and one != other:
                found = None  # another VLAN or server of that name, and what is said of it
                continue
            return result if later_id in own else {**result, "made_again": True}
    if result.get("action") != "create_dhcp_scope":
        return result
    if maybe:
        ranges, nets = ([pair[i] for pair in maybe] for i in (0, 1))
        result = {**result, "or_ranges": ranges, "or_subnets": nets}
    if found is None:
        return result
    set_last = found.get("params") or {}
    params = {k: set_last.get(k) or None for k in ("range_start", "range_end")}
    if set_last.get("subnet"):
        params["subnet"] = set_last["subnet"]  # OpenWrt keeps a range as an offset in it
    scope = result.get("scope")
    return {
        **result,
        "params": {**(result.get("params") or {}), **params},
        **({"scope": {**scope, "range": _range_text(params)}} if isinstance(scope, dict) else {}),
    }


def _made_entry(result: Any) -> dict[str, str] | None:
    """What a RouterOS limb create made, as its answer named it: a bridge VLAN entry's
    id and bridge, or an L3 VLAN interface's id and parent. Its undo removes that one
    only, never another carrying the tag (another bridge's, or one made after it was
    removed or replaced)."""
    data = getattr(result, "data", None)
    at = _MADE_AT.get(data.get("made")) if isinstance(data, dict) else None
    if data is None or at is None:
        return None
    row_id, where = data.get(at[0]), data.get(at[1])
    if not all(isinstance(v, str) and v.strip() for v in (row_id, where)):
        return None
    if row_id != row_id.strip():
        # An id with space around it names no row of the router's listing: its undo
        # took the entry for gone. Kept for the operator.
        return None
    from app.services.adapter_staging import storable_text

    if any(storable_text(v) != v for v in (row_id, where)):
        # An id PostgreSQL cannot store is one the undo could not name either: the
        # step is kept for the operator.
        return None
    return {"id": str(row_id), at[1]: str(where)}


def _takes(method: Any, name: str) -> bool:
    """Whether ``method`` takes the keyword argument ``name``."""
    import inspect

    try:
        return name in inspect.signature(method).parameters
    except (TypeError, ValueError):
        return False


def _member_notes(record: DistributionRecord) -> str:
    """The notes on a distribution's staged rows. They name the distribution a
    removal rolls back and the run a retry retries: those rows commit with their
    change group, so they are found from the earlier run even when the later run's
    own record was lost with the request that ran it."""
    plan = record.plan if isinstance(record.plan, dict) else {}
    tail = ""
    if rolls_back := plan.get("rolls_back"):
        tail += f"; rolls back {rolls_back}"
    for key in ("retry_of", "retries"):
        if earlier := plan.get(key):
            tail += f"; retries {earlier}"
    return f"distribution {record.id} ({record.action} {record.resource_type}{tail})"


def _rows_of_runs(records: Sequence[DistributionRecord]) -> tuple[Any, ...]:
    """The staged rows distributions of these records' organizations wrote. The notes that
    name a run are a staged change's free text, and nobody stages this feature from outside
    (``DIRECT_FEATURE_PREFIX``): a change with such a note was taken for a run's own, and
    its rollback deleted what no run had made."""
    from app.models.staging import AdapterPendingChange

    return (
        AdapterPendingChange.feature.startswith("direct.gateway.distribution."),
        AdapterPendingChange.organization_id.in_({r.organization_id for r in records}),
    )


def _run_of(notes: str | None) -> UUID | None:
    """The distribution a staged row's notes name first (``distribution <id> (``)."""
    parts = (notes or "").split(" ", 2)
    try:
        return UUID(parts[1]) if len(parts) > 2 and parts[0] == "distribution" else None
    except ValueError:
        return None


#: What an operator does about a write whose outcome is unknown.
UNRESOLVED_HINT = (
    "check the device, then discard its pending change (marked reconciliation required) "
    "before retrying or rolling back"
)


class RepeatedDistributionError(Exception):
    """The task carrying this distribution already ran it (a redelivery or a retry):
    not a failure, and no distribution is recorded for it. ``record_id`` names the
    record committed for this run before it found that (``_committed_record``): its
    caller rolls back, then removes it (``discard_unrun``)."""

    def __init__(self, message: str, record_id: UUID | None = None) -> None:
        super().__init__(message)
        self.record_id = record_id


#: A run's record before the run recorded how it ended: committed before any device is
#: written, and held by its request until that commits (``_committed_record``).
_UNFINISHED = (DistributionStatus.PENDING, DistributionStatus.EXECUTING)
#: What a ledger row's status says of its member; any other status: not applied.
_MEMBER_STATES = ("applied", "failed", "reconciliation_required", "compensated")
#: Before the failure of a run whose results were rebuilt from its ledger rows.
_STOPPED = (
    "The run's request stopped before it recorded its results; they were rebuilt "
    "from its change ledger"
)


class DistributionService:
    """
    Plans and executes tiered distribution of canonical resources
    to brain and limb devices.
    """

    def __init__(self, db: AsyncSession):
        self.db = db
        #: Set by a caller that can run the same distribution again (the Celery task):
        #: the change group refuses a second run of it.
        self.operation_key: str | None = None
        #: The runs ``recover_interrupted`` finished, announced once committed: each
        #: record's id, the owed mark its recovery set, and its event.
        self._recovered_events: list[tuple[UUID, datetime, Event]] = []
        #: The hardware each MikroTik was on when its steps were checked for what may cut
        #: FreeSDN off, and whether the operator accepted that (``_refuse_cutting_off``).
        self._checked_on: dict[str, str | None] = {}
        self._cut_off_confirmed = False

    # ─── Lock Management ────────────────────────────────────────────────

    @asynccontextmanager
    async def _site_lock(self, site_id: UUID, distribution_id: UUID) -> AsyncIterator[None]:
        """Acquire and release a per-site distribution lock.

        Uses atomic INSERT to avoid TOCTOU race conditions:
        the DistributionLock table has a unique constraint on site_id,
        so concurrent INSERTs will fail with IntegrityError.
        """
        from sqlalchemy.exc import IntegrityError

        now = datetime.now(UTC)
        # Clean expired locks first
        await self.db.execute(delete(DistributionLock).where(DistributionLock.expires_at < now))
        await self.db.flush()

        # Atomic lock acquisition — unique constraint on site_id prevents
        # two concurrent distributions from both succeeding.
        lock = DistributionLock(
            site_id=site_id,
            locked_by=f"worker-{uuid4().hex[:8]}",
            locked_at=now,
            expires_at=now + timedelta(seconds=LOCK_TTL_SECONDS),
            distribution_id=distribution_id,
        )
        self.db.add(lock)
        try:
            await self.db.flush()
        except IntegrityError:
            await self.db.rollback()
            raise DistributionLockError(f"Site {site_id} is locked by another distribution")

        try:
            yield
        finally:
            await self.db.execute(
                delete(DistributionLock).where(DistributionLock.site_id == site_id)
            )
            await self.db.flush()

    # ─── VLAN Distribution ──────────────────────────────────────────────

    @staticmethod
    def _reject_unroutable_vlan(vlan: CanonicalVLAN, brain: SiteRoleAssignment | None) -> None:
        """Refuse, before any write, a VLAN the brain cannot route.

        The brain gives the VLAN its gateway address and serves its subnet. A VLAN
        made from a template whose subnet held the page's suggested placeholder
        (``10.{site}.78.0/24``) reached the OpenWrt brain: it took an interface with no
        address and a DHCP scope, and the run failed at the address set, after the
        writes (lab, 2026-12-09).
        """
        if brain is None:
            return
        try:
            network = ipaddress.ip_network(str(vlan.subnet or ""), strict=False)
            # 0.0.0.0/0 is what an import up to 26.12 stored for "not read".
            inside = ipaddress.ip_address(str(vlan.gateway_ip or "")) in network
            inside = inside and network.prefixlen > 0
        except ValueError:
            inside = False
        if not inside:
            raise DistributionError(
                f"VLAN {vlan.vlan_id} needs a subnet in CIDR form and a gateway address in "
                f"it for the brain to route it (subnet {vlan.subnet!r}, gateway "
                f"{vlan.gateway_ip!r}): delete the VLAN and create it again with both, or "
                "change them through the API (PATCH /api/v1/firewall/vlans/<id>), then "
                "distribute it again. Nothing was written"
            )

    async def _dhcp_answers(
        self, vlan: CanonicalVLAN, brain: SiteRoleAssignment | None
    ) -> dict[str, Any]:
        """What the brain's DHCP scope for ``vlan`` hands out, as ``create_dhcp_scope``
        takes it, and ``note``: what to say of it. {} when the brain gets no scope.

        Refuses, before any write, what the brain refuses after its VLAN interface was made,
        which left the VLAN half made (E115): no address range (a template may turn DHCP on
        without one), or one outside the VLAN's subnet. A range may be in a DHCP scope
        record of the VLAN's own. OpenWrt needs none: its adapter then sets dnsmasq's usual
        start and limit. A stored DNS server or domain that no scope can hand out (older
        versions took any text, and never sent it) is left out, and ``note`` says so: it
        stopped the whole distribution, for a value that had never mattered.

        ``dns_servers``, ``domain_name`` and ``lease_time`` each stand for themselves, for
        every vendor. None: nobody set it, so a scope that is there keeps its own and a new
        one gets the gateway's default. FreeSDN never sent these before 27.01, so an
        operator may have set them on the gateway (review of E121). ``[]`` or ``""`` clears
        it, sent only to take back what a distribution of this VLAN had written. A lease
        time has no empty value: the column's default, a day, counts as not set, and is
        sent only to take another one back. A new scope gets a day from every vendor.
        """
        if brain is None or not vlan.dhcp_enabled:
            return {}
        start, end = vlan.dhcp_range_start, vlan.dhcp_range_end
        servers, domain = vlan.dhcp_dns_servers or [], vlan.dhcp_domain or ""
        lease, note = vlan.dhcp_lease_time, ""
        gateway = await self.db.scalar(
            select(GatewayConnection).where(
                GatewayConnection.id == brain.gateway_id, GatewayConnection.deleted_at.is_(None)
            )
        )
        change = (
            "through the API (PATCH /api/v1/firewall/vlans/<id>), then distribute it again. "
            "Nothing was written"
        )
        if not (start and end):
            scope = await self.db.scalar(
                select(CanonicalDHCPScope)
                .where(CanonicalDHCPScope.vlan_id == vlan.id)
                .order_by(CanonicalDHCPScope.created_at.desc())
                .limit(1)
            )
            if scope is not None:
                start, end, lease = scope.range_start, scope.range_end, scope.lease_time
                servers, domain = scope.dns_servers or servers, scope.domain_name or domain
            elif gateway is not None and gateway.vendor == "openwrt":
                start = end = None
                note = _openwrt_usual_range(vlan.subnet)
            else:
                raise DistributionError(
                    f"VLAN {vlan.vlan_id} has DHCP on and no address range to hand out, and "
                    "its gateway needs one: delete the VLAN and create it again with a range "
                    f"or with DHCP off, or set its range {change}"
                )
        if start and end and not in_subnet(vlan.subnet, [start, end]):
            # An edit is held to it (E605); a DHCP scope record and what an older version
            # stored are not.
            raise DistributionError(
                f"VLAN {vlan.vlan_id} would hand out {start} to {end}, which is not in its "
                f"subnet {vlan.subnet}: set its range or its subnet {change}"
            )
        bad_servers = [s for s in servers if not _sendable(dhcp_servers, [s])]
        bad_domain = not _sendable(dhcp_domain, domain)
        if bad := [f"DNS server {s!r}" for s in bad_servers] + [f"domain {domain!r}"] * bad_domain:
            warning = (
                f"{', '.join(bad)} not sent: no DHCP scope can hand that out. Set it again "
                "through the API (PATCH /api/v1/firewall/vlans/<id>)"
            )
            note = "; ".join(filter(None, (note, warning)))
        domain = "" if bad_domain else dhcp_domain(domain) or ""
        # The VLAN's own DHCP answers: they were asked for and stored and never sent, so
        # every scope had the defaults (E121). A DHCPv4 scope can only name DNS servers by
        # an IPv4 address.
        if v6 := [s for s in servers if s not in bad_servers and ":" in s]:
            unsent = f"{', '.join(v6)} not sent: a DHCPv4 scope names DNS servers by IPv4 only"
            note = "; ".join(filter(None, (note, unsent)))
        servers = [s for s in servers if s not in bad_servers and s not in v6]
        lease = lease or _DAY
        steps = await self._scope_steps(vlan.site_id, vlan.id, gateway)
        written = _scope_written(steps)
        # These two do not mark a scope as FreeSDN's, so one that is there with another
        # range was refused, and a range edited here never got to it (E1603). The others
        # know their own and change it.
        vendor = str(getattr(gateway.vendor, "value", gateway.vendor)) if gateway else ""
        own = _own_range(steps) if vendor in ("pfsense", "openwrt") else None
        # OpenWrt keeps a range as an offset in its subnet, which may have been edited too.
        net = (steps[0].get("params") or {}).get("subnet") if own and vendor == "openwrt" else None
        return {
            "range_start": start,
            "range_end": end,
            "dns_servers": servers
            or ([] if written.get("dns_servers") and not bad_servers else None),
            "domain_name": domain
            or ("" if written.get("domain_name") and not bad_domain else None),
            "lease_time": lease
            if lease != _DAY or written.get("lease_time", lease) != lease
            else None,
            **({"own_range": own} if own is not None else {}),
            **({"own_subnet": net} if net else {}),
            "note": note,
        }

    async def _scope_steps(
        self, site_id: UUID | None, vlan_id: UUID | None, gateway: GatewayConnection | None
    ) -> list[dict[str, Any]]:
        """The steps of a VLAN's distributions that made, changed or found the DHCP scope
        ``gateway`` has for it now, newest first; none when no record tells, or when the
        gateway points at another box now.

        Read back to the removal that took the scope away. That a run was rolled back does
        not say it is gone: ``rollback_executed`` is set when the removal failed too, and a
        rollback leaves a scope an earlier run had made, with what this one wrote in it."""
        if gateway is None:
            return []
        here = {
            "status": "success",
            "device_id": str(gateway.id),
            "device_identity": _device_identity(gateway),
        }
        made = {"action": "create_dhcp_scope", **here}
        gone = {"action": "delete_dhcp_scope", **here}
        runs = await self.db.scalars(
            select(DistributionRecord.step_results)
            .where(
                DistributionRecord.site_id == site_id,
                DistributionRecord.resource_type == "vlan",
                DistributionRecord.resource_id == vlan_id,
                or_(
                    DistributionRecord.step_results.contains([made]),
                    DistributionRecord.step_results.contains([gone]),
                ),
            )
            .order_by(DistributionRecord.started_at.desc().nulls_last())
        )
        found: list[dict[str, Any]] = []
        for steps in runs:
            for step in steps:
                if made.items() <= step.items():
                    found.append(step)
                elif gone.items() <= step.items() and not step.get("reason"):
                    # With a ``reason`` it left part of the scope there (RouterOS's network
                    # row, which holds these values).
                    return found
        return found

    async def _results_to_undo(self, chain: list[DistributionRecord]) -> list[dict[str, Any]]:
        """The step results of a retry ``chain`` for its undo, each as the VLAN's later runs
        left what it made (``_as_left``). Refused while one of those has not recorded what it
        made: it may be what the undo would remove."""
        results = [
            (run.id, r) for run in chain for r in (run.step_results or []) if isinstance(r, dict)
        ]
        if not any(result.get("created") is True for _, result in results):
            return [result for _, result in results]
        begun = func.coalesce(DistributionRecord.started_at, DistributionRecord.created_at)
        rows = await self.db.execute(
            select(
                DistributionRecord.id, DistributionRecord.status, DistributionRecord.step_results
            )
            .where(
                DistributionRecord.site_id == chain[0].site_id,
                DistributionRecord.resource_type == "vlan",
                DistributionRecord.resource_id == chain[0].resource_id,
                DistributionRecord.created_at >= chain[-1].created_at,
            )
            .order_by(begun.desc())
        )
        own = {run.id for run in chain}
        runs = rows.tuples().all()
        if waiting := [str(i) for i, status, _ in runs if status in _UNFINISHED and i not in own]:
            raise DistributionError(
                f"A later run for this VLAN ({', '.join(waiting)}) has not recorded yet what it "
                "made, and this rollback could remove that. If it is running, wait for it; if it "
                "stopped, FreeSDN rebuilds its results within about half an hour. Try again "
                "then. Nothing was removed"
            )
        since = [(run_id, steps or []) for run_id, _, steps in runs]
        return [_as_left(result, run_id, since, own) for run_id, result in results]

    @staticmethod
    def _reject_unsupported_limbs(limbs: list[SiteRoleAssignment]) -> None:
        """
        Fail honestly on a role map this engine cannot execute.

        A SiteRoleAssignment is polymorphic: exactly one of ``gateway_id`` or
        ``controller_id`` is set, and ``device_id`` returns whichever it is. The
        plan builders below only ever read ``gateway_id``, and the executor is
        gateway-shaped throughout -- it resolves every step through the
        GatewayConnection cache and calls ``build_adapter(gw)``. There is no
        controller path in it at all.

        So for a controller limb the builders emitted ``str(None) == "None"`` as
        the device_id and the executor then did ``UUID("None")``, raising
        ValueError. ``_execute_plan`` catches only DistributionError, so it
        escaped as an unhandled 500 -- and because the session rolls back on an
        exception, the DistributionRecord was never committed either, leaving the
        operator with a red toast, an empty Distribution Log, and nothing to
        retry. That is the worst possible shape for a failure.

        This is a genuine capability gap, not an oversight to paper over:
        ``GatewayConnection.vendor`` is limited to opnsense/pfsense/mikrotik/
        openwrt, so a UniFi or Omada device can ONLY be represented as a
        controller assignment. Until the executor grows a controller lane, say so
        clearly and point at the path that does work -- ReconciliationService's
        distribute-to-limbs handles controller limbs today.
        """
        controller_limbs = [limb for limb in limbs if limb.device_type == "controller"]
        if not controller_limbs:
            return
        ids = ", ".join(str(limb.controller_id) for limb in controller_limbs)
        raise DistributionError(
            "This site's role map assigns controller(s) as limbs "
            f"({ids}), which the distribution engine cannot push to: its "
            "execution lane resolves every step against gateway connections. "
            "Use Reconciliation -> Distribute to Limbs for controller-backed "
            "limbs, or assign a supported gateway (opnsense/pfsense/mikrotik/"
            "openwrt) as the limb."
        )

    async def refuse_unpushable(
        self, vlan: CanonicalVLAN, role_map: SiteRoleMap, *, confirmed: bool = False
    ) -> dict[str, Any]:
        """Raise ``DistributionError`` for what no run could push, before anything is
        written or claimed. "Reapply" on a drift event asks this first: its run is a
        background task, whose refusal nobody would see (E114). So does a run that may
        cut FreeSDN off from a router, unless ``confirmed``. Answers the brain's DHCP
        scope for the plan (``_dhcp_answers``)."""
        brain = next((a for a in role_map.assignments if a.role == NetworkRole.BRAIN), None)
        self._reject_unroutable_vlan(vlan, brain)
        dhcp = await self._dhcp_answers(vlan, brain)
        limbs = [a for a in role_map.assignments if a.role == NetworkRole.LIMB]
        self._reject_unsupported_limbs(limbs)
        steps = self._build_vlan_plan(vlan, brain, limbs, dhcp)["steps"]
        await self._refuse_cutting_off(steps, vlan.organization_id, confirmed=confirmed)
        return dhcp

    async def _refuse_cutting_off(
        self, steps: list[dict[str, Any]], org_id: UUID | None, *, confirmed: bool
    ) -> None:
        """Raise ``DistributionError`` when a step surely cuts FreeSDN off from the MikroTik
        it is for, and ``DistributionUnconfirmedError`` when it may and nobody confirmed
        it, with all there is to confirm: the check a staged change of such a router passes,
        before anything is recorded. A gateway that does not answer is the preflight's to
        report. Each step is checked again right before it is written (``_plan_members``):
        nothing keeps the router, or the gateway's address, as they are now."""
        from fastapi import HTTPException

        from app.core.url_secrets import JudgedText, reply_text
        from app.services.adapter_mikrotik_reach import in_one_text
        from app.services.adapter_staging import AdapterStagingService

        self._cut_off_confirmed = confirmed

        if await AdapterStagingService(self.db).read_only_now():
            return  # refused for that, and nothing is written
        gateways = await self._preload_gateways(steps, org_id=org_id)
        asked: list[str] = []
        for gw in gateways.values():
            if str(getattr(gw.vendor, "value", gw.vendor)) != "mikrotik":
                continue
            self._checked_on[str(gw.id)] = _device_identity(gw)
            mine = [
                (step["action"], step.get("params") or {})
                for step in steps
                if step.get("device_id") == str(gw.id)
            ]
            if not any(_router_writes(gw.id, action, params) for action, params in mine):
                continue
            doubts: list[str] = []
            try:
                async with build_adapter(gw) as adapter:
                    for action, params in mine:
                        found = await self._may_cut_off(
                            adapter._api, gw, action, params, confirmed=confirmed
                        )
                        doubts += [doubt for doubt in found if doubt not in doubts]
            except HTTPException as exc:
                raise DistributionError(f"{gw.name}: {exc.detail}") from None
            except Exception as exc:  # noqa: BLE001 - not reached: every step refuses for that
                logger.warning(
                    "Gateway %s not read before a distribution (%s)", gw.id, failure_name(exc)
                )
            if doubts:
                asked.append(
                    "This could cut FreeSDN off from the router "
                    f"{reply_text(gw.name)}: {in_one_text(doubts)}"
                )
        if asked:
            raise DistributionUnconfirmedError(JudgedText(". ".join(asked)))

    async def _may_cut_off(
        self,
        client: Any,
        gw: GatewayConnection,
        action: str,
        params: dict[str, Any],
        *,
        confirmed: bool,
    ) -> list[str]:
        """What a step may do to FreeSDN's own connection to its MikroTik, over ``client``;
        an ``HTTPException`` when it surely ends it."""
        from app.services.adapter_mikrotik_reach import what_writing_could_cut

        writes = _router_writes(gw.id, action, params)
        if not writes or await self._is_there_already(client, action, params):
            return []
        return await what_writing_could_cut(self.db, client, writes, confirmed=confirmed)

    async def _cut_off_now(
        self, client: Any, gw: GatewayConnection, action: str, params: dict[str, Any]
    ) -> str | None:
        """:meth:`_may_cut_off` for a step about to be written: why it is not, or None."""
        from fastapi import HTTPException

        from app.core.url_secrets import JudgedText
        from app.services.adapter_mikrotik_reach import in_one_text

        try:
            doubts = await self._may_cut_off(
                client, gw, action, params, confirmed=self._cut_off_confirmed
            )
        except HTTPException as exc:
            return str(exc.detail)
        if not doubts:
            return None
        return JudgedText(
            f"this could cut FreeSDN off from the router: {in_one_text(doubts)}. That was not "
            "so when the distribution was checked; nothing was sent to it for this step"
        )

    @staticmethod
    async def _is_there_already(client: Any, action: str, params: dict[str, Any]) -> bool:
        """Whether a step writes no VLAN interface and no address, as the router has one with
        the tag, and an address on it: another than the VLAN's refuses the step. One without
        an address gets it (E1481), and is judged as one that is made."""
        if action != "create_vlan_interface":
            return False
        try:
            rows = await client.get_vlan_interfaces()
            tag = str(params["vlan_id"])
            tagged = {str(row.get("name")) for row in rows if str(row.get("vlan-id")) == tag}
            if not tagged:
                return False
            return tagged <= {str(row.get("interface")) for row in await client.get_ip_addresses()}
        except Exception as exc:  # noqa: BLE001 - then it is judged as one that is made
            logger.warning("VLAN interfaces not read before a distribution (%s)", failure_name(exc))
            return False

    async def distribute_vlan(
        self,
        vlan: CanonicalVLAN,
        role_map: SiteRoleMap,
        *,
        triggered_by: UUID | None = None,
        retries: DistributionRecord | None = None,
        confirmed: bool = False,
    ) -> DistributionRecord:
        """Distribute a canonical VLAN across all devices in the site.

        ``confirmed``: the operator's answer to ``DistributionUnconfirmedError``.

        ``retries`` is the failed distribution this run retries. The retry takes over
        what that run created: the devices now report those things as already there,
        and the retry's rollback removes them with its own (``_retry_chain``), while
        the failed run is neither rolled back nor retried on its own again. Before this
        a rollback of the retry kept them as "there before this distribution", so the
        VLAN stayed on the boxes the failed run had reached.
        """
        brain = next(
            (a for a in role_map.assignments if a.role == NetworkRole.BRAIN),
            None,
        )
        limbs = [a for a in role_map.assignments if a.role == NetworkRole.LIMB]
        as_checked = await self._as_stored(vlan)
        dhcp = await self.refuse_unpushable(vlan, role_map, confirmed=confirmed)

        earlier = await self._claim_for_retry(retries) if retries is not None else None

        plan = self._build_vlan_plan(vlan, brain, limbs, dhcp)
        carried = _carried_notes(earlier) if earlier is not None else {}
        if earlier is not None:
            plan = {**plan, "retry_of": str(earlier.id)}
        if carried:
            plan = {**plan, "carried_not_loaded": _carried_entries(carried)}
        record_id = uuid4()
        if earlier is not None:
            earlier.plan = {**(earlier.plan or {}), "retried_by": str(record_id)}
            await self.db.flush()

        async with self._site_lock(vlan.site_id, record_id):
            # Another run of the site held the lock meanwhile, for minutes maybe: what was
            # read and checked above may be no more what is stored (E1338).
            if await self._as_stored(vlan) != as_checked:
                raise DistributionError(
                    "The VLAN or the roles of this site were changed while another "
                    "distribution of the site was running. Nothing was sent; start it again."
                )
            record = await self._committed_record(
                record_id,
                organization_id=vlan.organization_id,
                site_id=vlan.site_id,
                resource_type="vlan",
                resource_id=vlan.id,
                action="create",
                plan=plan,
                status=DistributionStatus.PENDING,
                triggered_by=triggered_by,
            )
            await self._execute_plan(record, brain, limbs, vlan, carried=carried)

        await self._publish_lifecycle(record)
        return record

    async def _as_stored(self, vlan: CanonicalVLAN) -> list[Any]:
        """When the VLAN, its DHCP scope and each role of its site were last changed, as the
        database has it now and not as this session read it."""
        stored = await self.db.execute(
            select(CanonicalVLAN.id, CanonicalVLAN.updated_at, CanonicalVLAN.deleted_at)
            .where(CanonicalVLAN.id == vlan.id)
            .union_all(
                select(
                    CanonicalDHCPScope.id,
                    CanonicalDHCPScope.updated_at,
                    cast(null(), CanonicalVLAN.deleted_at.type),
                ).where(CanonicalDHCPScope.vlan_id == vlan.id),
                select(
                    SiteRoleAssignment.id,
                    SiteRoleAssignment.updated_at,
                    cast(null(), CanonicalVLAN.deleted_at.type),
                )
                .join(SiteRoleMap, SiteRoleMap.id == SiteRoleAssignment.role_map_id)
                .where(SiteRoleMap.site_id == vlan.site_id),
            )
        )
        return sorted(stored.tuples().all(), key=lambda row: str(row[0]))

    def _build_vlan_plan(
        self,
        vlan: CanonicalVLAN,
        brain: SiteRoleAssignment | None,
        limbs: list[SiteRoleAssignment],
        dhcp: dict[str, Any],
    ) -> dict[str, Any]:
        """Build tiered execution plan for a VLAN distribution. ``dhcp``: the brain's
        scope (``_dhcp_answers``), {} for none."""
        steps: list[dict[str, Any]] = []

        # Tier 0 — prerequisites
        if brain:
            steps.append(
                {
                    "tier": 0,
                    "device_id": str(brain.device_id),
                    "action": "verify_reachable",
                    "params": {},
                }
            )
        for limb in limbs:
            steps.append(
                {
                    "tier": 0,
                    "device_id": str(limb.device_id),
                    "action": "verify_reachable",
                    "params": {},
                }
            )

        # Tier 1 — brain L3
        if brain:
            steps.append(
                {
                    "tier": 1,
                    "device_id": str(brain.device_id),
                    "action": "create_vlan_interface",
                    "params": {
                        "vlan_id": vlan.vlan_id,
                        "name": vlan.name,
                        "subnet": vlan.subnet,
                        "gateway_ip": vlan.gateway_ip,
                        "description": managed_marker(vlan.name),
                    },
                }
            )

        # Tier 2 — brain services
        if brain and dhcp:
            note = dhcp["note"]
            steps.append(
                {
                    "tier": 2,
                    "device_id": str(brain.device_id),
                    "action": "create_dhcp_scope",
                    "params": {
                        "interface": f"vlan{vlan.vlan_id}",
                        "gateway": vlan.gateway_ip,
                        "subnet": vlan.subnet,
                        **{key: value for key, value in dhcp.items() if key != "note"},
                    },
                    # Said with the step's result, before the gateway's own words.
                    **({"reason": note} if note else {}),
                }
            )
        if brain:
            steps.append(
                {
                    "tier": 2,
                    "device_id": str(brain.device_id),
                    "action": "create_alias",
                    "params": {
                        "name": f"FreeSdn_VLAN{vlan.vlan_id}_net",
                        "type": "network",
                        "members": [vlan.subnet],
                        "description": managed_marker(f"{vlan.name} subnet"),
                    },
                }
            )

        # Tier 3 — limbs L2
        for limb in limbs:
            steps.append(
                {
                    "tier": 3,
                    "device_id": str(limb.device_id),
                    "action": "create_vlan",
                    "params": {"vlan_id": vlan.vlan_id, "name": vlan.name},
                }
            )
            if limb.suppress_dhcp:
                steps.append(
                    {
                        "tier": 3,
                        "device_id": str(limb.device_id),
                        "action": "suppress_dhcp",
                        "params": {"vlan_id": vlan.vlan_id},
                    }
                )

        # Tier 5 — verification
        steps.append({"tier": 5, "action": "verify_all", "params": {}})

        return {"steps": steps}

    async def _preload_gateways(
        self,
        steps: list[dict[str, Any]],
        *,
        org_id: UUID | None = None,
    ) -> dict[UUID, GatewayConnection]:
        """Batch-load all GatewayConnections referenced in a plan.

        Returns a dict keyed by gateway UUID.  Eliminates per-step N+1
        queries when the same device appears in multiple tiers.
        Scoped to organization to prevent cross-org device access.
        """
        raw_ids: set[str] = set()
        for s in steps:
            did = s.get("device_id")
            if did:
                raw_ids.add(did)
        if not raw_ids:
            return {}

        uuids = [UUID(rid) for rid in raw_ids]
        # A soft-deleted gateway is never written to: it is left out, so its
        # steps refuse in the preflight ("not found") and nothing runs.
        q = select(GatewayConnection).where(
            GatewayConnection.id.in_(uuids), GatewayConnection.deleted_at.is_(None)
        )
        if org_id is not None:
            q = q.where(GatewayConnection.org_id == org_id)
        result = await self.db.execute(q)
        return {gw.id: gw for gw in result.scalars().all()}

    async def _execute_plan(
        self,
        record: DistributionRecord,
        brain: SiteRoleAssignment | None,
        limbs: list[SiteRoleAssignment],
        vlan: CanonicalVLAN | None,
        *,
        carried: dict[tuple[str, str], list[str]] | None = None,
        carried_all: list[str] | None = None,
    ) -> None:
        """Execute the distribution plan as ONE staged change group.

        ``carried`` (a retry of a create) is what the retried run left saved and not
        loaded, by device and action: a step that finds it there says so again.
        ``carried_all`` (a retry of a removal) is the same for the deletes the retry skips
        because they ran: the closing ``verify_all`` lists them.

        Every write step is a member (a ``direct.gateway.distribution.*``
        ledger row, in tier order) and every device is preflighted before any
        step runs: it must be a known, not deleted, gateway of this
        organization, its adapter must offer the step, and it must answer (the
        plan's ``verify_reachable`` steps). A refused preflight runs nothing.
        The first step that fails stops the rest.

        On mid-plan failure, we **build
        and persist a rollback plan** from the steps that already
        succeeded. The plan is NOT auto-executed — destructively
        compensating committed writes is risky (a "rollback" of a
        VLAN create is a VLAN delete that destroys real config). We
        instead surface the rollback plan in
        ``record.rollback_plan`` and ``record.rollback_executed=False``
        so the operator can inspect + execute it via the
        ``/distribution/{id}/rollback`` endpoint.
        """
        from fastapi import HTTPException

        from app.services.adapter_staging import (
            RepeatedOperationError,
            storable_json,
        )
        from app.services.device_writes import apply_group_through_staging

        record.status = DistributionStatus.EXECUTING
        record.started_at = datetime.now(UTC)
        step_results: list[dict[str, Any]] = []
        succeeded_steps: list[dict[str, Any]] = []
        gw_cache: dict[UUID, GatewayConnection] = {}

        try:
            steps = record.plan.get("steps", [])

            # Pre-load all referenced gateways in one query (avoid N+1)
            # Scoped to organization to prevent cross-org device access
            gw_cache = await self._preload_gateways(
                steps,
                org_id=record.organization_id,
            )
            ordered = sorted(steps, key=lambda step: step["tier"])
            reach: dict[str, str | None] = {}
            members, by_key, durations = self._plan_members(ordered, gw_cache, reach, record)

            try:
                outcome = await apply_group_through_staging(
                    self.db,
                    members,
                    # The distribution routes have never taken a force flag.
                    force=True,
                    actor_id=record.triggered_by,
                    notes=_member_notes(record),
                    operation_key=self.operation_key,
                )
            except RepeatedOperationError as exc:
                # A redelivered or retried task whose first run made its change group:
                # not a failed distribution, and nothing to retry by hand.
                raise RepeatedDistributionError(str(exc.detail), record.id) from None
            except HTTPException as exc:
                # Read-only mode: refused before any device was contacted.
                raise DistributionError(str(exc.detail)) from None

            self._take_outcome(
                ordered,
                outcome,
                by_key,
                durations,
                reach,
                gw_cache,
                step_results,
                succeeded_steps,
                has_members=bool(members),
                carried=carried,
                carried_all=carried_all,
            )
            record.status = DistributionStatus.COMPLETED
        except DistributionError as exc:
            self._record_failure(record, exc, succeeded_steps, gw_cache)
        finally:
            # A step's error and the entry a create named come from the device.
            record.step_results = storable_json(step_results)
            record.completed_at = datetime.now(UTC)
            await self.db.flush()

    def _take_outcome(
        self,
        ordered: list[dict[str, Any]],
        outcome: Any,
        by_key: dict[int, str],
        durations: dict[str, int],
        reach: dict[str, str | None],
        gw_cache: dict[UUID, GatewayConnection],
        step_results: list[dict[str, Any]],
        succeeded_steps: list[dict[str, Any]],
        *,
        has_members: bool,
        carried: dict[tuple[str, str], list[str]] | None,
        carried_all: list[str] | None,
        identities: dict[str, str | None] | None = None,
    ) -> None:
        """Each step's result from its change group's outcome, into ``step_results``,
        and each step that succeeded, for a compensation plan, into
        ``succeeded_steps``. Raises DistributionError when the run did not complete. A
        run reads its outcome as it ends; a run whose request stopped first has it read
        from its ledger rows (``_recover``). ``identities``: the hardware each member
        was written to, as its row recorded it (a rebuild's: the gateway may point
        elsewhere since); otherwise the gateway as the run read it."""
        status_of = {m.key: m for m in outcome.members}
        failure: str | None = None
        unloaded_all: list[str] = []
        for step in ordered:
            action = step.get("action", "")
            if action == "verify_reachable":
                device_id = step.get("device_id")
                if device_id not in reach:
                    continue
                reason = reach[device_id]
                step_results.append(
                    {
                        **step,
                        "status": "failed" if reason else "success",
                        "duration_ms": 0,
                        **({"error": reason} if reason else {}),
                    }
                )
                if reason and failure is None:
                    failure = f"Tier {step['tier']} failed on verify_reachable: {reason}"
                continue
            if action == "verify_all":
                if outcome.applied:
                    step_results.append({**step, "status": "success", "duration_ms": 0})
                continue
            key = by_key.get(id(step))
            member = status_of.get(key) if key else None
            if member is None or member.status == "not_applied":
                continue
            if member.status == "applied":
                existed = already_existed(member.result)
                kind = made_kind(member.result) if action in _MADE_BY else None
                entry = _made_entry(member.result) if kind else None
                item = (
                    _made_item(member.result)
                    if action in _MADE_BY and not kind and not existed
                    else None
                )
                scope = (
                    _made_scope(member.result)
                    if action == "create_dhcp_scope" and not existed
                    else None
                )
                unloaded = _not_loaded(member.result)
                left = _left_in_place(member.result)
                if not unloaded and existed and carried:
                    unloaded = carried.get((str(step.get("device_id")), action))
                if unloaded:
                    unloaded_all.extend(n for n in unloaded if n not in unloaded_all)
                # The plan's own words are for the result, not for the undo.
                undone = {k: v for k, v in step.items() if k != "reason"}
                if existed:
                    # The device had it before this distribution: undoing the
                    # step must not delete it.
                    succeeded_steps.append({**undone, "already_existed": True})
                else:
                    # A RouterOS create's answer, so the kept plan removes what it made.
                    succeeded_steps.append(
                        {
                            **undone,
                            **({"made": kind} if kind else {}),
                            **({"entry": entry} if entry else {}),
                        }
                    )
                if action == "create_dhcp_scope":
                    asked = step.get("params") or {}
                    step = {**step, "params": _scope_as_set(asked, member.result)}
                step_results.append(
                    {
                        **step,
                        "status": "success",
                        "duration_ms": durations.get(key, 0),
                        # What an undo may remove (``_build_undo_plan``): only a
                        # create that made the thing, only on this same device.
                        **({"created": not existed} if action in _UNDO else {}),
                        **({"already_existed": True} if existed else {}),
                        # A RouterOS limb VLAN is a bridge entry or an L3
                        # interface: its undo removes that kind only, by the id
                        # (and bridge or parent) its create answered.
                        **({"made": kind} if kind else {}),
                        **({"entry": entry} if entry else {}),
                        # An OPNsense VLAN: undone by its uuid, on its parent.
                        **({"item": item} if item else {}),
                        # A pfSense DHCP scope: undone on the server it set.
                        **({"scope": scope} if scope else {}),
                        # Saved on the device, not loaded by it yet.
                        **({"not_loaded": unloaded} if unloaded else {}),
                        # Left on the device on purpose, and why; or what a create did
                        # not set, in the gateway's words, after the plan's own.
                        **(
                            {"reason": "; ".join(filter(None, (step.get("reason"), left)))}
                            if left
                            else {}
                        ),
                        **({"not_its_own": True} if _left_is_not_its_own(member.result) else {}),
                        "device_identity": (
                            identities.get(key)
                            if identities is not None
                            else _device_identity(gw_cache.get(UUID(str(step.get("device_id")))))
                        ),
                    }
                )
                continue
            step_results.append(
                {
                    **step,
                    "status": "failed",
                    "duration_ms": durations.get(key, 0),
                    # Reason text only: adapter exceptions are reported by
                    # their type name, never their message.
                    "error": (
                        f"{_UNKNOWN_OUTCOME}{member.reason}; {UNRESOLVED_HINT}"
                        if member.status == "reconciliation_required"
                        else member.reason or member.status
                    ),
                    # What a removal that failed part way left in place on purpose, and
                    # why: said for an applied step only, so a scope partly removed hid
                    # the other segment's networks it kept (SORT F75).
                    **(
                        {"reason": left_failed}
                        if (left_failed := _left_in_place(member.result))
                        else {}
                    ),
                    # What a pfSense VLAN undo removed before its VLAN delete failed:
                    # its retry asks for the VLAN only (SORT row 44).
                    **(
                        {"assignment_removed": done}
                        if (done := _undo_progress(member.result))
                        else {}
                    ),
                }
            )
            if failure is None:
                failure = f"Tier {step['tier']} failed on {action}: {member.reason}"
        if outcome.preflight_refused and failure is None:
            # The one that refused, not one left out because of it.
            refused = min(
                (m for m in outcome.members if m.reason),
                key=lambda m: m.reason.startswith("not applied: "),
                default=None,
            )
            failure = f"Preflight refused: {refused.reason if refused else 'not applied'}"
        if not outcome.applied and has_members:
            raise DistributionError(failure or "the distribution did not complete")
        unloaded_all.extend(n for n in carried_all or [] if n not in unloaded_all)
        if unloaded_all:
            # The closing check says it too: every step is saved, not all of it runs.
            for entry in step_results:
                if entry.get("action") == "verify_all":
                    entry["not_loaded"] = list(unloaded_all)

    def _record_failure(
        self,
        record: DistributionRecord,
        exc: DistributionError,
        succeeded_steps: list[dict[str, Any]],
        gw_cache: dict[UUID, GatewayConnection],
    ) -> None:
        """A run that did not complete: failed, with a compensation plan from the steps
        that did."""
        from app.services.adapter_staging import storable_text

        record.status = DistributionStatus.FAILED
        record.error_message = storable_text(str(exc))[:1000]
        # Build a compensating plan from steps that DID succeed.
        # Operator inspects + executes manually via the rollback
        # endpoint — auto-rollback would risk destroying live
        # config the user may want to keep (e.g., the brain
        # already had the VLAN, we shouldn't delete it just
        # because a limb push failed).
        # A removal's deletes have no inverse to plan: what it removed is listed
        # in its step results, and a retry removes only what is left.
        if succeeded_steps and record.action == "create":
            record.rollback_plan = self._build_compensation_plan(
                succeeded_steps,
                gw_cache,
            )
            record.rollback_executed = False
            logger.error(
                "Distribution %s failed mid-plan; %d step(s) "
                "succeeded and need compensation — rollback plan "
                "persisted to record.rollback_plan",
                record.id,
                len(succeeded_steps),
            )
        else:
            logger.error("Distribution %s failed: %s", record.id, exc)

    def _plan_members(
        self,
        ordered: list[dict[str, Any]],
        gw_cache: dict[UUID, GatewayConnection],
        reach: dict[str, str | None],
        record: DistributionRecord,
    ) -> tuple[list[Any], dict[int, str], dict[str, int]]:
        """A change-group member per write step of the plan, in tier order."""
        from app.core.device_slot import gateway_slot_key
        from app.services.adapter_staging import GroupMember
        from app.services.device_writes import yes_answers

        members: list[Any] = []
        by_key: dict[int, str] = {}
        durations: dict[str, int] = {}
        # Where each limb's ``create_vlan`` answered it put the VLAN (its bridge, or
        # the VLAN interface of a router without one): that limb's DHCP suppression
        # turns off the server there.
        placed: dict[str, dict[str, str]] = {}
        for index, step in enumerate(ordered):
            action = step.get("action", "")
            if action in ("verify_reachable", "verify_all"):
                continue
            # Security: reject unknown actions before anything is dispatched.
            if action not in _ALLOWED_ACTIONS:
                raise DistributionError(f"Disallowed distribution action: {action}")
            device_id = step.get("device_id")
            if not device_id:
                continue
            gw = gw_cache.get(UUID(device_id))
            key = f"{index}:{action}:{device_id}"
            by_key[id(step)] = key
            params = dict(step.get("params", {}))
            # The hardware this step is for: an undo's is the device its create ran
            # on, any other step's the gateway as planned. Committed with the plan,
            # so a write that stopped can be looked for there.
            # A MikroTik's is the one its steps were checked on: pointed elsewhere between
            # the check and this read, the gateway was written unchecked (E529).
            planned = (
                step.get("device_identity")
                or self._checked_on.get(str(device_id))
                or _device_identity(gw)
            )
            # And the site it was planned at: the distribution's own. The staged write
            # checks the operator's permissions there, and a gateway at another site (a
            # move leaves its old site's role map in place) is not written, whoever
            # started it: a reapply from the worker has no operator to check.
            planned_site = record.site_id

            async def _preflight(
                device_id: str = device_id,
                gw: Any = gw,
                action: str = action,
                identity: str | None = step.get("device_identity"),
                planned: str | None = planned,
                planned_site: Any = planned_site,
                params: dict[str, Any] = params,
                alias_steps: tuple[dict[str, Any], ...] = tuple(
                    earlier
                    for earlier in ordered[:index]
                    if earlier.get("device_id") == device_id
                    and earlier.get("action") in _ALIAS_STEPS
                ),
            ) -> str | None:
                if gw is None:
                    return f"Gateway {device_id} not found"
                if gw.site_id != planned_site:
                    # Before any step is written; checked again, held, right before
                    # this one is (_gateway_as_planned).
                    return (
                        f"Gateway {device_id} is at another site than the distribution; "
                        "nothing was sent to it"
                    )
                if identity is not None and _device_identity(gw) != identity:
                    # An undo step names the device its create ran on.
                    return (
                        f"Gateway {device_id} now points at other hardware than the "
                        "distribution wrote to"
                    )
                if _device_identity(gw) != planned:
                    return (
                        f"Gateway {device_id} was pointed at other hardware after the "
                        "distribution was checked; nothing was sent to it"
                    )
                if device_id not in reach:
                    reach[device_id] = await self._reachability(gw)
                if reach[device_id]:
                    return reach[device_id]
                if not hasattr(build_adapter(gw), action):
                    return f"Adapter missing method: {action}"
                if action == "create_vlan":
                    return await limb_refusal(build_adapter(gw), gw.name, params["vlan_id"])
                if action in _VLAN_REMOVALS:
                    return await removal_refusal(build_adapter(gw), gw.name, params)
                if action in _DHCP_STEPS | _ALIAS_STEPS:
                    return await self._rules_wait(gw, action, params, alias_steps)
                return None

            async def _perform(
                device_id: str = device_id,
                planned: str | None = planned,
                planned_site: Any = planned_site,
                action: str = action,
                params: dict[str, Any] = params,
                key: str = key,
                placed: dict[str, dict[str, str]] = placed,
            ) -> Any:
                t0 = time.monotonic()
                hold: Any = None
                try:
                    # How the gateway is reached is held from its read below to the end
                    # of the send: the claim's commit lets its row go before the adapter
                    # is built, and a save could point it elsewhere meanwhile (US-2 for
                    # gateways).
                    from app.core.controller_reach import hold_for_write

                    hold = await hold_for_write(
                        UUID(str(device_id)), self.db.bind, self.db, switch=False
                    )
                    # Every gateway is preflighted before the first step runs: another
                    # session may delete this one, or point it elsewhere, meanwhile.
                    gw = await self._gateway_as_planned(
                        device_id, record.organization_id, planned, planned_site
                    )
                    if gw is None:
                        return AdapterResult.fail(
                            f"Gateway {device_id} was deleted, moved to another site or "
                            "pointed at other hardware after the distribution was planned; "
                            "nothing was sent to it"
                        )
                    # That read can wait on another transaction's lock: recovery took
                    # the step's claim over meanwhile, and the step still wrote its
                    # VLAN, scope or alias. Raises, and
                    # nothing is sent, when the claim is no longer this request's.
                    from app.services.adapter_staging import claim_renewed

                    await claim_renewed()
                    adapter = build_adapter(gw)
                    from app.adapters.mikrotik.adapter import MikroTikAdapter
                    from app.services.adapter_opnsense_firewall import (
                        a_direct_load_goes_out,
                        hand_down_restore_point,
                        settle_direct_load,
                    )

                    feature = f"distribution.{action}"
                    async with adapter:
                        if getattr(gw.vendor, "value", gw.vendor) == "opnsense":
                            # As a gateway page's write: an alias step loads the staged
                            # rules waiting there too, and a DHCP step may (E208, E503).
                            if not await self._removes_no_scope(adapter, action, params):
                                await hand_down_restore_point(self.db, gw.id, feature, adapter)
                                await a_direct_load_goes_out(self.db, gw.id, feature, adapter)
                        if isinstance(adapter, MikroTikAdapter):
                            # With the router's turn and the gateway held, over the very
                            # connection the step is written by.
                            cut = await self._cut_off_now(adapter._api, gw, action, params)
                            if cut:
                                return AdapterResult.fail(cut)
                        if action in _VLAN_REMOVALS:
                            stays = await removal_refusal(adapter, gw.name, params, connected=True)
                            if stays:
                                return AdapterResult.fail(stays, error_code="CONFLICT")
                        if action == "create_vlan_interface":
                            return await adapter.create_vlan_interface(**params)
                        if action == "create_dhcp_scope":
                            return await adapter.create_dhcp_scope(**params)
                        if action == "create_alias":
                            return await settle_direct_load(
                                self.db,
                                gw.id,
                                feature,
                                adapter,
                                await adapter.create_alias(**params),
                            )
                        if action == "create_vlan":
                            made = await adapter.create_vlan(**params)
                            answer = made.data if made.success else None
                            if isinstance(answer, dict):
                                placed[device_id] = {
                                    k: str(answer[k])
                                    for k in ("bridge", "interface_id")
                                    if answer.get(k)
                                }
                            return made
                        if action == "suppress_dhcp":
                            where = {
                                k: v
                                for k, v in placed.get(device_id, {}).items()
                                if _takes(adapter.suppress_dhcp, k)
                            }
                            return await adapter.suppress_dhcp(**params, **where)
                        if action == "delete_vlan_interface":
                            return await adapter.delete_vlan_interface(**params)
                        if action == "delete_dhcp_scope":
                            return await adapter.delete_dhcp_scope(**params)
                        if action == "delete_alias":
                            return await settle_direct_load(
                                self.db,
                                gw.id,
                                feature,
                                adapter,
                                await adapter.delete_alias(**params),
                            )
                        if action == "delete_vlan":
                            return await adapter.delete_vlan(**params)
                        raise DistributionError(f"Disallowed distribution action: {action}")
                finally:
                    if hold is not None:
                        await hold.release()
                    durations[key] = int((time.monotonic() - t0) * 1000)

            members.append(
                GroupMember(
                    key=key,
                    organization_id=record.organization_id,
                    controller_id=None,
                    site_id=record.site_id,
                    feature=f"gateway.distribution.{action}",
                    operation=(
                        "delete"
                        if action.startswith("delete_")
                        else "update"
                        if action == "suppress_dhcp"
                        else "create"
                    ),
                    target_id=device_id,
                    payload={
                        "distribution_id": str(record.id),
                        "tier": step.get("tier"),
                        "gateway_id": device_id,
                        "destination": planned,
                        "destination_site": str(planned_site) if planned_site else None,
                        **params,
                    },
                    # The step it is: a run whose request stopped has its results
                    # rebuilt by it, never by the order of its rows (review of G10-3).
                    own_payload={
                        "distribution_step": key,
                        **yes_answers(confirmed=self._cut_off_confirmed),
                    },
                    perform=_perform,
                    preflight=_preflight,
                    slot_key=gateway_slot_key(gw) if gw is not None else None,
                )
            )
        return members, by_key, durations

    async def _gateway_as_planned(
        self, device_id: str, org_id: UUID | None, planned: str | None, site_id: Any = None
    ) -> GatewayConnection | None:
        """The gateway read again right before a step writes to it, and held
        (``FOR SHARE``) until the distribution commits, so a delete, a move or an
        address change waits: None once it is deleted, at another site than
        ``site_id`` or on other hardware than planned."""
        q = (
            select(GatewayConnection)
            .where(GatewayConnection.id == UUID(device_id), GatewayConnection.deleted_at.is_(None))
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        if org_id is not None:
            q = q.where(GatewayConnection.org_id == org_id)
        gw = (await self.db.execute(q)).scalar_one_or_none()
        if gw is None or planned is None or _device_identity(gw) != planned:
            return None
        if gw.site_id != site_id:
            return None
        return gw

    @staticmethod
    async def _removes_no_scope(adapter: Any, action: str, params: dict[str, Any]) -> bool:
        """Whether this step takes a DHCP scope of FreeSDN's off an OPNsense whose Dnsmasq has
        none, as on most limbs: nothing is deleted, so no rules are reloaded, and the run was
        refused for them (E716)."""
        if action not in ("suppress_dhcp", "delete_dhcp_scope"):
            return False
        interface = params.get("interface") or f"vlan{params.get('vlan_id')}"
        return not await adapter.has_dnsmasq_scope(interface)

    @staticmethod
    async def _one_loads(adapter: Any, alias_steps: tuple[dict[str, Any], ...]) -> bool:
        """Whether one of these steps loads what waits on an OPNsense: not one that finds the
        alias it makes, or none to delete, as it sends nothing (E766)."""
        for step in alias_steps:
            there = await adapter.has_alias(str(dict(step.get("params") or {}).get("name") or ""))
            if there is None or there is (step.get("action") == "delete_alias"):
                return True
        return False

    async def _rules_wait(
        self,
        gw: GatewayConnection,
        action: str,
        params: dict[str, Any],
        alias_steps: tuple[dict[str, Any], ...],
    ) -> str | None:
        """Why this DHCP or alias step may not make an OPNsense reload its firewall rules
        (E503, E714, E764), asked before the first step runs: refused at its own turn, it left
        the run half done. ``alias_steps``: those before it. One that changes something loads
        the changes that wait, with a way back; not so those that cut FreeSDN off."""
        from fastapi import HTTPException

        from app.services.adapter_opnsense_firewall import (
            hand_down_restore_point,
            why_no_alias_step,
            why_rules_wait,
        )

        if getattr(gw.vendor, "value", gw.vendor) != "opnsense":
            return None
        async with build_adapter(gw) as adapter:
            if await self._removes_no_scope(adapter, action, params):
                return None
            client = getattr(adapter, "client", None)
            if action in _ALIAS_STEPS:
                waits = await why_no_alias_step(self.db, gw.id, client)
                if waits is None:
                    try:
                        # What the step asks at its own turn (``_perform``).
                        await hand_down_restore_point(
                            self.db, gw.id, f"distribution.{action}", adapter
                        )
                    except HTTPException as refused:
                        return str(refused.detail)
            else:
                waits = await why_rules_wait(self.db, gw.id, f"distribution.{action}", client)
            if waits is None or (not waits.cut_off and await self._one_loads(adapter, alias_steps)):
                return None
        return f"{waits.reason}; {waits.way_on}; nothing was sent"

    @staticmethod
    async def _reachability(gw: GatewayConnection) -> str | None:
        """None when the gateway answers; otherwise why it did not."""
        try:
            adapter = build_adapter(gw)
            async with adapter:
                pass  # successful connect/disconnect proves reachability
        except Exception as exc:  # noqa: BLE001 - the reason is the answer
            return f"Gateway {gw.id} is unreachable ({failure_name(exc)})"
        return None

    @staticmethod
    def _build_compensation_plan(
        succeeded_steps: list[dict[str, Any]],
        gw_cache: dict[UUID, GatewayConnection] | None = None,
    ) -> dict[str, Any]:
        """Build a reverse-order compensation plan from the steps
        that already committed before the failure. Inverts each
        action: ``create_vlan`` → ``delete_vlan``, ``set_alias`` →
        ``delete_alias``, etc. Unsupported actions are flagged for
        manual review rather than guessed.
        """
        from app.services.device_writes import adapter_implements

        # The brain's steps. Their deletes take only the alias name, VLAN id
        # or scope interface (the create's subnet, members, range and so on
        # are not delete arguments: every adapter's delete_dhcp_scope takes
        # the interface alone), and are offered only when the gateway's
        # adapter really has them; otherwise the step stays manual, with why.
        named_inverse = {
            "create_alias": ("delete_alias", "name"),
            "create_vlan_interface": ("delete_vlan_interface", "vlan_id"),
            "create_dhcp_scope": ("delete_dhcp_scope", "interface"),
        }

        def _why_manual(step: dict[str, Any], inverse: str, key: str) -> str | None:
            if (step.get("params") or {}).get(key) in (None, ""):
                return f"the step has no {key} to address {inverse} with"
            try:
                gw = (gw_cache or {}).get(UUID(str(step.get("device_id"))))
            except ValueError:
                gw = None
            if gw is None:
                return "the gateway is no longer known, so its adapter cannot be checked"
            try:
                adapter = build_adapter(gw)
            except Exception as exc:  # noqa: BLE001 - the reason is the answer
                return f"the gateway's adapter could not be built ({failure_name(exc)})"
            if not adapter_implements(adapter, inverse):
                return f"the gateway's adapter has no {inverse}"
            return None

        _INVERSE = {
            "create_vlan": "delete_vlan",
            "create_l3_vlan": "delete_l3_vlan",
            "add_alias": "delete_alias",
            "set_alias": "delete_alias",
            "create_dhcp_scope": "delete_dhcp_scope",
            "set_dhcp_scope": "delete_dhcp_scope",
            "verify_reachable": None,  # nothing to undo
            "verify_all": None,
        }
        comp_steps: list[dict[str, Any]] = []
        # Reverse the order — undo most-recent-first.
        for step in reversed(succeeded_steps):
            if step.get("already_existed"):
                comp_steps.append(
                    {
                        **step,
                        "action": "manual_review",
                        "original_action": step.get("action"),
                        "reason": "it existed before this distribution, so undoing the "
                        "step leaves it in place",
                    }
                )
                continue
            if step.get("action") in _MADE_BY and step.get("made") in _MADE_AT:
                # Removed as what the router said it made, by its id, as an undo runs it.
                made_as, extra = _routeros_undo(step.get("made"), step.get("entry"))
                own, key = _UNDO[step["action"]]
                value = (step.get("params") or {}).get(key)
                if extra and value not in (None, ""):
                    comp_steps.append(
                        {**step, "action": made_as or own, "params": {key: value, **extra}}
                    )
                else:
                    comp_steps.append(
                        {
                            **step,
                            "action": "manual_review",
                            "original_action": step.get("action"),
                            "reason": "the router's answer did not name what it made, "
                            "so remove it there",
                        }
                    )
                continue
            if step.get("action") in named_inverse:
                named, key = named_inverse[step["action"]]
                reason = _why_manual(step, named, key)
                if reason is None:
                    comp_steps.append(
                        {**step, "action": named, "params": {key: step["params"][key]}}
                    )
                else:
                    comp_steps.append(
                        {
                            **step,
                            "action": "manual_review",
                            "original_action": step.get("action"),
                            "reason": reason,
                        }
                    )
                continue
            inverse = _INVERSE.get(step.get("action", ""))
            if inverse is None:
                if step.get("action", "").startswith("verify"):
                    continue
                # Unknown action — annotate but don't skip silently,
                # so the operator sees an explicit "manual review".
                comp_steps.append(
                    {
                        **step,
                        "action": "manual_review",
                        "original_action": step.get("action"),
                    }
                )
                continue
            comp_steps.append({**step, "action": inverse})
        return {"steps": comp_steps, "compensates_failed": True}

    # ─── Undo (rollback) ────────────────────────────────────────────────

    @staticmethod
    def _build_undo_plan(
        results: list[dict[str, Any]],
        gw_cache: dict[UUID, GatewayConnection],
        removed: frozenset[str] = frozenset(),
    ) -> dict[str, Any]:
        """The deletes that undo a distribution's own creates, from its step results.

        A create is undone only when it ran (``success``) and says it made the thing
        (``created``), by the delete that takes the one parameter the create named, on
        the same gateway, and only while that gateway is still the device the create
        ran on. Everything else is listed under ``kept``, with why: a create the device
        already had, a DHCP suppression (FreeSDN does not know whether DHCP served the
        VLAN before), a thing a later distribution made again (``_as_left``), a gateway
        removed or pointed at other hardware since. ``removed``
        holds the undo keys an earlier, failed undo already removed. A record from
        before 27.01 does not say what each create made, so nothing is undone from it.
        """
        from app.services.device_writes import adapter_implements

        steps: list[dict[str, Any]] = []
        kept: list[dict[str, Any]] = []

        def _key(result: dict[str, Any]) -> tuple[str, str, Any]:
            inverse, key = _UNDO[str(result.get("action"))]
            value = (result.get("params") or {}).get(key)
            return inverse, key, value

        def _thing(result: dict[str, Any]) -> tuple[str, str, Any, Any]:
            inverse, _name, value = _key(result)
            return str(result.get("device_id")), inverse, value, result.get("device_identity")

        # What a run of the same retry chain made: a later run found it there, and
        # the run that made it removes it (once).
        made = {
            _thing(r)
            for r in results
            if r.get("status") == "success" and r.get("action") in _UNDO and r.get("created")
        }
        planned: set[str] = set()
        for result in results:
            action = result.get("action")
            if (
                result.get("status") == "failed"
                and action in _UNDO
                and str(result.get("error") or "").startswith(_UNKNOWN_OUTCOME)
            ):
                # A create whose outcome was left unknown may have made the thing. Once
                # its change was checked and discarded the undo skipped it, and the run
                # read rolled back while the VLAN stayed (12-17 evening logic review,
                # Medium). It is kept for the operator, and the run does not read so.
                kept.append(
                    {
                        "tier": result.get("tier"),
                        "device_id": result.get("device_id"),
                        "action": action,
                        "reason": _KEPT_UNKNOWN,
                    }
                )
                continue
            if result.get("status") != "success" or (
                action not in _UNDO and action != "suppress_dhcp"
            ):
                continue
            where = {
                "tier": result.get("tier"),
                "device_id": result.get("device_id"),
                "action": action,
            }
            if action == "suppress_dhcp":
                kept.append({**where, "reason": _KEPT_DHCP_AS_IS})
                continue
            if "created" not in result:
                raise DistributionError(UNDO_UNRECORDED)
            inverse, key, value = _key(result)
            if result["created"] is not True:
                if _thing(result) not in made:
                    kept.append({**where, "reason": _KEPT_ALREADY_THERE})
                continue
            try:
                gw = gw_cache.get(UUID(str(result.get("device_id"))))
            except ValueError:
                gw = None
            # A RouterOS limb VLAN is undone by what it was made as: a bridge entry
            # (that entry, by its id and bridge; never another entry with the tag nor
            # an L3 interface) or an L3 interface (that interface, by its id and
            # parent; never a replacement with the tag, nor its addresses). One
            # recorded before that was kept is not guessed at.
            step_action, extra = inverse, {}
            routeros = (
                action in _MADE_BY
                and gw is not None
                and str(getattr(gw.vendor, "value", gw.vendor)) == "mikrotik"
            )
            if routeros:
                made_as, extra = _routeros_undo(result.get("made"), result.get("entry"))
                step_action = made_as or inverse
            # An OPNsense VLAN is undone as the item its create made (its uuid, while
            # it still has the tag on the parent it was made on), never by the tag on
            # the parent the gateway is set to now.
            opnsense = (
                action in _MADE_BY
                and gw is not None
                and str(getattr(gw.vendor, "value", gw.vendor)) == "opnsense"
            )
            item = result.get("item") if isinstance(result.get("item"), dict) else None
            if opnsense and item and item.get("uuid") and item.get("parent"):
                extra = {"uuid": str(item["uuid"]), "parent_if": str(item["parent"])}
            # A pfSense VLAN is undone on the parent its create made it on, never by
            # the tag on whichever parent still has one.
            pfsense = (
                action in _MADE_BY
                and gw is not None
                and str(getattr(gw.vendor, "value", gw.vendor)) == "pfsense"
            )
            if (
                pfsense
                and item
                and item.get("parent")
                and isinstance(item.get("descr"), str)
                # Not "" (an assignment it did not know): kept, whatever recorded it.
                and isinstance(item.get("interface_id"), str)
                and item["interface_id"]
            ):
                extra = {
                    "parent_if": str(item["parent"]),
                    "descr": str(item["descr"]),
                    "assigned_as": str(item["interface_id"]),
                }
            pf_scope = (
                action == "create_dhcp_scope"
                and gw is not None
                and str(getattr(gw.vendor, "value", gw.vendor)) == "pfsense"
            )
            scope = result.get("scope") if isinstance(result.get("scope"), dict) else None
            if (
                pf_scope
                and scope
                and scope.get("server")
                and scope.get("range")
                and scope.get("real_if")
                and isinstance(scope.get("vlan_descr"), str)
            ):
                extra = {
                    "server": str(scope["server"]),
                    "range": str(scope["range"]),
                    "real_if": str(scope["real_if"]),
                    "vlan_descr": str(scope["vlan_descr"]),
                }
            # A scope is undone while it still hands out the range its create set: one
            # changed by hand on the gateway was removed and nothing said (E1608). The usual
            # range, which a VLAN without one gets on OpenWrt, is named too ("-"). A record
            # without a range names none elsewhere: only what has FreeSDN's name or mark goes.
            asked = result.get("params") or {}
            serves = (
                str(getattr(gw.vendor, "value", gw.vendor))
                if action == "create_dhcp_scope" and gw is not None
                else ""
            )
            if serves == "openwrt":
                extra = {"range": _range_text(asked), "subnet": str(asked.get("subnet") or "")}
            elif serves in ("mikrotik", "opnsense") and _RANGE.fullmatch(_range_text(asked)):
                extra = {"range": _range_text(asked)}
            if extra.get("range") and (more := result.get("or_ranges")):
                net = extra.get("subnet", "")
                nets = [net, *(result.get("or_subnets") or [net] * len(more))]
                if serves != "openwrt":  # the others keep the addresses, not an offset
                    nets = [""] * len(nets)
                sets = list(dict.fromkeys(zip([extra["range"], *more], nets, strict=True)))
                extra["range"] = " or ".join(one for one, _ in sets)
                if len({of for _, of in sets}) > 1:
                    extra["subnet"] = " or ".join(of for _, of in sets)
            # What is removed: a bridge entry and an L3 interface with the same tag are
            # two things (two runs of a retry chain may have made one each), and so are
            # two bridge entries or two interfaces.
            made_id = (
                extra.get("entry_id")
                or extra.get("iface_id")
                or extra.get("uuid")
                or extra.get("parent_if")
                or extra.get("server")
            )
            undo_key = f"{result.get('device_id')}:{step_action}:{value}" + (
                f":{made_id}" if made_id else ""
            )
            if undo_key in removed or undo_key in planned:
                continue
            reason: str | None = None
            if value in (None, ""):
                reason = f"the step has no {key} to remove it by"
            elif gw is None:
                reason = "the gateway is no longer in FreeSDN"
            elif result.get("device_identity") is None or _device_identity(gw) != result.get(
                "device_identity"
            ):
                reason = "the gateway now points at other hardware"
            elif result.get("made_again"):
                reason = _KEPT_MADE_AGAIN
            elif routeros and result.get("made") not in MADE_KINDS:
                reason = (
                    "it ran before FreeSDN recorded which VLAN interface it made on this "
                    "router: remove it there"
                    if action == "create_vlan_interface"
                    else "it ran before FreeSDN recorded whether it made a bridge VLAN or a "
                    "VLAN interface on this router: remove it there"
                )
            # ``made`` and ``entry`` were first recorded together: a run that has the one
            # and not the other is one whose answer named no id FreeSDN can use (dropped
            # by ``_made_entry``), not an older run (gate 10, tracked Medium).
            elif routeros and result.get("made") == "bridge_vlan" and "entry_id" not in extra:
                reason = (
                    "the router's answer did not name the bridge VLAN entry it made by an "
                    "id FreeSDN can use: remove it there"
                )
            elif routeros and result.get("made") == "vlan_interface" and "iface_id" not in extra:
                reason = (
                    "the router's answer did not name the VLAN interface it made by an id "
                    "FreeSDN can use: remove it there"
                )
            elif opnsense and "uuid" not in extra:
                reason = (
                    "it ran before FreeSDN recorded which VLAN it made on this firewall: "
                    "remove it there"
                )
            elif pfsense and "parent_if" not in extra:
                reason = (
                    "it ran before FreeSDN recorded which parent interface it made this "
                    "VLAN on: remove it there"
                )
            elif pf_scope and "server" not in extra:
                reason = (
                    "it ran before FreeSDN recorded which DHCP server it set on this "
                    "firewall: switch it off there"
                )
            else:
                try:
                    if not adapter_implements(build_adapter(gw), step_action):
                        reason = f"the gateway's adapter has no {step_action}"
                except Exception as exc:  # noqa: BLE001 - the reason is the answer
                    reason = f"the gateway's adapter could not be built ({failure_name(exc)})"
            if reason is not None:
                kept.append({**where, "reason": reason})
                continue
            planned.add(undo_key)
            steps.append(
                {
                    "tier": _UNDO_TIER[step_action],
                    "device_id": str(result.get("device_id")),
                    "action": step_action,
                    "params": {key: value, **extra},
                    "undoes": action,
                    "undo_key": undo_key,
                    "device_identity": result.get("device_identity"),
                }
            )
        devices = sorted({str(step["device_id"]) for step in steps})
        reach = [
            {"tier": 0, "device_id": device, "action": "verify_reachable", "params": {}}
            for device in devices
        ]
        tail = [{"tier": 5, "action": "verify_all", "params": {}}] if steps else []
        return {"steps": [*reach, *steps, *tail], "kept": kept}

    async def _committed_record(self, record_id: UUID, **fields: Any) -> DistributionRecord:
        """A run's record, committed in a transaction of its own before any device is
        written (as a tunnel's record and the staging ledger's rows are), then held
        (``FOR UPDATE``) by this request until it commits. Flushed with the request
        only, it went with a request that stopped after a device took a step, and the
        rollback with it, while the devices kept what the run made
        (G10-3). A record no request holds that never recorded how its
        run ended is finished from the run's ledger rows (``recover_interrupted``)."""
        from app.services.device_writes import ledger_session

        async with ledger_session(self.db) as own:
            own.add(DistributionRecord(id=record_id, **fields))
            await own.commit()
        return await self._lock_record(record_id)

    async def record_refused(
        self, vlan: CanonicalVLAN, reason: str, *, triggered_by: UUID | None
    ) -> DistributionRecord:
        """The failed record of a run in the background that was refused before anything was
        recorded or written: nobody is there to read the refusal, and a drift event said it
        was fixed (E529). A retry of the record asks what the run could not."""
        from app.services.adapter_staging import storable_text

        now = datetime.now(UTC)
        record = await self._committed_record(
            uuid4(),
            organization_id=vlan.organization_id,
            site_id=vlan.site_id,
            resource_type="vlan",
            resource_id=vlan.id,
            action="create",
            plan={"steps": []},
            step_results=[],
            status=DistributionStatus.FAILED,
            started_at=now,
            completed_at=now,
            error_message=storable_text(reason)[:1000],
            triggered_by=triggered_by,
        )
        await self._publish_lifecycle(record)
        return record

    async def _lock_record(self, record_id: UUID) -> DistributionRecord:
        """The record, re-read under a row lock: a second undo of the same
        distribution waits for the first and then sees it done."""
        return (
            await self.db.execute(
                select(DistributionRecord)
                .where(DistributionRecord.id == record_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one()

    async def _claim_for_retry(self, record: DistributionRecord) -> DistributionRecord:
        """The failed distribution a retry takes over, under its row lock (taken before
        the site lock, as a rollback takes it): retried once, never after its rollback."""
        earlier = await self._lock_record(record.id)
        plan = earlier.plan if isinstance(earlier.plan, dict) else {}
        if plan.get("retried_by"):
            raise DistributionError(RETRY_ALREADY_RETRIED)
        if earlier.rollback_executed:
            raise DistributionError(RETRY_AFTER_ROLLBACK)
        if earlier.action != "create" or earlier.status != DistributionStatus.FAILED:
            raise DistributionError(
                "Only a failed distribution can be retried. Nothing was written"
            )
        if len(await self._retry_chain(earlier)) >= _MAX_RETRY_CHAIN:
            raise DistributionError(RETRY_CHAIN_FULL)
        await self._refuse_unresolved([earlier])
        return earlier

    async def _refuse_unresolved(self, records: list[DistributionRecord]) -> None:
        """Refuse while a write of these distributions, or of a removal that rolls
        one of them back, is in flight or has an unknown outcome.

        A row stays ``applying`` when its outcome could not be recorded (until the
        sweep marks it), and ``reconciliation_required`` until an operator checks the
        device and discards it: a retry would repeat a write that may have been made,
        and a rollback would leave one that may be there. A removal's rows name what
        they roll back, so a removal whose own record was lost with its request is
        still found.
        """
        from sqlalchemy import or_, select

        from app.models.staging import AdapterPendingChange

        rows = (
            await self.db.execute(
                select(AdapterPendingChange.notes, AdapterPendingChange.status).where(
                    *_rows_of_runs(records),
                    or_(
                        *(
                            AdapterPendingChange.notes.startswith(f"distribution {r.id} (")
                            for r in records
                        ),
                        *(
                            AdapterPendingChange.notes.contains(f"; rolls back {r.id}")
                            for r in records
                        ),
                        *(
                            AdapterPendingChange.notes.contains(f"; retries {r.id}")
                            for r in records
                        ),
                    ),
                )
            )
        ).all()
        unresolved = sum(1 for row in rows if row.status in _UNSETTLED_ROW_STATUSES)
        # A later run (a retry, a removal) whose own record was lost with its
        # request: what it changed is known only from its rows.
        changed_by = {_run_of(row.notes) for row in rows if row.status == "applied"} - {None}
        # Every run that wrote rows, whatever their outcome: a removal whose first
        # delete failed and whose request stopped has none applied, and still holds
        # its distribution until its results are rebuilt.
        ran = {_run_of(row.notes) for row in rows} - {None}
        rows_of_runs = await self.db.execute(
            select(DistributionRecord.id, DistributionRecord.status).where(
                DistributionRecord.id.in_(ran)
            )
        )
        known: dict[UUID, str] = dict(rows_of_runs.tuples().all())
        if lost := changed_by - set(known):
            raise DistributionError(
                f"An earlier run of this distribution ({', '.join(sorted(map(str, lost)))}) "
                "changed devices and stopped before its record was saved, so FreeSDN cannot "
                "tell what it left; check the devices and finish by hand. Nothing was written"
            )
        if unresolved:
            raise DistributionError(
                f"{unresolved} write(s) of this distribution are in flight or have an "
                f"unknown outcome; {UNRESOLVED_HINT}. Nothing was written"
            )
        # A run whose request stopped before it recorded its results (G10-3): what it
        # left is known once they are rebuilt from its rows (``recover_interrupted``).
        if stopped := {run for run, status in known.items() if status in _UNFINISHED}:
            raise DistributionError(
                f"An earlier run of this distribution ({', '.join(sorted(map(str, stopped)))}) "
                "stopped before it recorded its results; FreeSDN rebuilds them from the "
                "change ledger once its writes are settled, within about half an hour. "
                "Try again then. Nothing was written"
            )

    async def _retry_chain(self, record: DistributionRecord) -> list[DistributionRecord]:
        """The distribution and each failed run it retried (``retry_of``), newest first:
        a rollback removes what any of them created."""
        chain = [record]
        current = record
        while len(chain) < _MAX_RETRY_CHAIN:
            plan = current.plan if isinstance(current.plan, dict) else {}
            try:
                earlier_id = UUID(str(plan["retry_of"]))
            except (KeyError, ValueError):
                break
            earlier = (
                await self.db.execute(
                    select(DistributionRecord)
                    .where(
                        DistributionRecord.id == earlier_id,
                        DistributionRecord.site_id == record.site_id,
                        DistributionRecord.action == "create",
                    )
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            ).scalar_one_or_none()
            if (
                earlier is None
                or earlier.organization_id != record.organization_id
                or any(r.id == earlier.id for r in chain)
            ):
                break
            chain.append(earlier)
            current = earlier
        return chain

    async def _whole_retry_chain(self, record: DistributionRecord) -> list[DistributionRecord]:
        """:meth:`_retry_chain` for a rollback, refused when it is longer than one read:
        its oldest run read still names a run it retried, whose creations a rollback
        built from the rest left behind (gate 10)."""
        chain = await self._retry_chain(record)
        oldest = chain[-1].plan if isinstance(chain[-1].plan, dict) else {}
        if len(chain) >= _MAX_RETRY_CHAIN and oldest.get("retry_of"):
            raise DistributionError(RETRY_CHAIN_UNREAD)
        return chain

    async def _retried(self, original: DistributionRecord, removal: DistributionRecord) -> bool:
        """Whether a later removal of ``original`` already retried ``removal``: each
        retry names the one it retries, so a failed removal is retried once."""
        q = (
            select(DistributionRecord.id)
            .where(
                DistributionRecord.site_id == original.site_id,
                DistributionRecord.action == "delete",
                DistributionRecord.plan.contains(
                    {"rolls_back": str(original.id), "retries": str(removal.id)}
                ),
            )
            .limit(1)
        )
        return (await self.db.execute(q)).first() is not None

    async def _run_undo(
        self,
        original: DistributionRecord,
        removed: frozenset[str],
        triggered_by: UUID | None,
        retries: DistributionRecord | None = None,
        *,
        confirmed: bool = False,
    ) -> DistributionRecord:
        chain = await self._whole_retry_chain(original)
        results = await self._results_to_undo(chain)
        gw_cache = await self._preload_gateways(results, org_id=original.organization_id)
        plan = self._build_undo_plan(results, gw_cache, removed)
        if retries is not None:
            # A step the removal it retries part-did (a pfSense VLAN whose assignment it
            # removed) continues from there (SORT row 44).
            _with_progress(plan["steps"], _carried_progress(retries))
        # The deletes a retried removal ran are skipped now; what they left not loaded is
        # still so.
        skipped = _carried_notes(retries) if retries is not None else {}
        # And what they left on a device on purpose: kept by a delete this retry skips,
        # the distribution's network is still there.
        left_before = _carried_left(retries) if retries is not None else []
        if not any(step["action"] in _UNDO_TIER for step in plan["steps"]):
            reasons = "; ".join(sorted({k["reason"] for k in plan["kept"]}))
            raise DistributionError(
                "Nothing this distribution created is left for FreeSDN to remove"
                + (f" ({reasons})" if reasons else "")
                + ". Nothing was removed"
            )
        await self._refuse_cutting_off(plan["steps"], original.organization_id, confirmed=confirmed)
        undo_id = uuid4()
        async with self._site_lock(original.site_id, undo_id):
            # A run that ended between the reading above and the lock can have made it again.
            if await self._results_to_undo(chain) != results:
                raise DistributionError(
                    "Another distribution of this VLAN ended in the meantime. Nothing was "
                    "removed: try again"
                )
            undo = await self._committed_record(
                undo_id,
                organization_id=original.organization_id,
                site_id=original.site_id,
                resource_type=original.resource_type,
                resource_id=original.resource_id,
                action="delete",
                plan={
                    **plan,
                    "rolls_back": str(original.id),
                    "removed": sorted(removed),
                    **({"retries": str(retries.id)} if retries is not None else {}),
                    **({"carried_not_loaded": _carried_entries(skipped)} if skipped else {}),
                    **({"carried_left_in_place": left_before} if left_before else {}),
                },
                status=DistributionStatus.PENDING,
                triggered_by=triggered_by,
            )
            await self._execute_plan(
                undo,
                None,
                [],
                None,
                carried_all=[n for notes in skipped.values() for n in notes],
            )
        self._close_removal(undo, chain)
        await self.db.flush()
        await self._publish_lifecycle(undo)
        return undo

    @staticmethod
    def _close_removal(undo: DistributionRecord, chain: list[DistributionRecord]) -> None:
        """A removal's results with what it left in place, and why, beside what ran;
        and the runs it rolls back marked: rolled back once it completed and left
        nothing of theirs behind. A step it kept for the operator (a create whose
        answer named no id FreeSDN can use, a gateway gone) is still on a device: such
        a run read rolled back, as if all of it had gone (gate 10, tracked Medium)."""
        plan = undo.plan if isinstance(undo.plan, dict) else {}
        kept = [k for k in plan.get("kept") or [] if isinstance(k, dict)]
        # A removal step that left something on the device, and said why (its ``reason``,
        # from the adapter's ``left_in_place``; an undo's own steps carry none): a
        # MikroTik scope whose address was disabled since, with another interface on the
        # same tag, keeps networks it cannot tell from another segment's, the run's own
        # among them. The run read rolled back with its network still there.
        # A retry counts what the removals it retries left too: it skips their deletes
        # What another run made in the meantime is not left of this one: it read
        # as distributed for good, and the VLAN could not be deleted (review of 12-29).
        left_by_steps = [
            r
            for r in undo.step_results or []
            if isinstance(r, dict)
            and r.get("status") == "success"
            and r.get("reason")
            and not r.get("not_its_own")
        ] + [
            k
            for k in plan.get("carried_left_in_place") or []
            if isinstance(k, dict) and k.get("reason")
        ]
        undo.step_results = [
            *(undo.step_results or []),
            *({**k, "status": "kept"} for k in kept),
        ]
        left = [k for k in kept if k.get("reason") not in _KEPT_ON_PURPOSE]
        for run in chain:
            run.rollback_executed = True
            if undo.status == DistributionStatus.COMPLETED and not left and not left_by_steps:
                run.status = DistributionStatus.ROLLED_BACK

    async def distributed_to(self, vlan: CanonicalVLAN) -> list[str]:
        """The names of the gateways that can still have ``vlan`` from a distribution: a run
        made something of it there, or left unknown whether it did, and was not wholly
        rolled back; or a run is still going on. Not a gateway that had it before, nor one
        that is no longer in FreeSDN."""
        runs = await self.db.scalars(
            select(DistributionRecord).where(
                DistributionRecord.resource_type == "vlan",
                DistributionRecord.resource_id == vlan.id,
                DistributionRecord.action == "create",
                DistributionRecord.status != DistributionStatus.ROLLED_BACK,
            )
        )
        there: list[dict[str, Any]] = []
        for run in runs:
            if run.status in _UNFINISHED:
                there += (run.plan or {}).get("steps") or []
                continue
            there += [
                result
                for result in run.step_results or []
                # Before 27.01 a step did not say whether it had made the thing.
                if (result.get("status") == "success" and result.get("created") is not False)
                or str(result.get("error") or "").startswith(_UNKNOWN_OUTCOME)
            ]
        there = [step for step in there if step.get("action") in _UNDO]
        gateways = await self._preload_gateways(there, org_id=vlan.organization_id)
        return sorted(gateway.name for gateway in gateways.values())

    async def rollback_distribution(
        self,
        record: DistributionRecord,
        *,
        triggered_by: UUID | None = None,
        confirmed: bool = False,
    ) -> DistributionRecord:
        """Undo a VLAN distribution: delete what its own steps created, nothing else.

        Rebuilt for 27.01 (paused in 26.12.0: the old rollback removed the VLAN by
        its number and name on the site's current role map). The undo is built from
        the distribution's step results (``_build_undo_plan``) and runs as a new
        removal record through the staged-write chokepoint, so read-only mode and
        the per-device turn apply. One undo per distribution; a failed one is
        retried with ``retry_removal``, which removes only what is still left.
        """
        if record.resource_type != "vlan" or record.action != "create":
            raise DistributionError(
                "Only a VLAN distribution can be rolled back. Nothing was removed"
            )
        original = await self._lock_record(record.id)
        plan = original.plan if isinstance(original.plan, dict) else {}
        if retried_by := plan.get("retried_by"):
            raise DistributionError(
                f"This distribution was retried (record {retried_by}); roll back that "
                "run, which removes what both created. Nothing was removed"
            )
        if original.rollback_executed or original.status == DistributionStatus.ROLLED_BACK:
            raise DistributionError(
                "This distribution was already rolled back. If that removal failed, "
                "retry it from its own record. Nothing was removed"
            )
        if original.status not in (DistributionStatus.COMPLETED, DistributionStatus.FAILED):
            raise DistributionError(
                "Only a finished distribution can be rolled back. Nothing was removed"
            )
        await self._refuse_unresolved(await self._whole_retry_chain(original))
        return await self._run_undo(original, frozenset(), triggered_by, confirmed=confirmed)

    async def retry_removal(
        self,
        record: DistributionRecord,
        *,
        triggered_by: UUID | None = None,
        confirmed: bool = False,
    ) -> DistributionRecord:
        """Retry a failed rollback: remove what its distribution created and no undo
        of it has removed yet. Each failed removal is retried once (the retry names it),
        under the distribution's row lock."""
        plan = record.plan if isinstance(record.plan, dict) else {}
        rolls_back = plan.get("rolls_back")
        if record.action != "delete" or not rolls_back:
            raise DistributionError(
                "Only a failed rollback can be retried as a removal; this removal did not "
                "record what it removes. Nothing was written"
            )
        if record.status != DistributionStatus.FAILED:
            raise DistributionError(
                "Only a failed distribution can be retried. Nothing was written"
            )
        try:
            original_id = UUID(str(rolls_back))
        except ValueError:
            raise DistributionError(
                "This removal names no distribution it rolls back. Nothing was written"
            ) from None
        original = await self._lock_record(original_id)
        if original.organization_id != record.organization_id:
            raise DistributionError("Distribution not found")
        if await self._retried(original, record):
            raise DistributionError(
                "This removal was already retried; retry the newer removal. Nothing was written"
            )
        removed = frozenset(str(k) for k in plan.get("removed") or []) | frozenset(
            str(r["undo_key"])
            for r in (record.step_results or [])
            if isinstance(r, dict) and r.get("status") == "success" and r.get("undo_key")
        )
        await self._refuse_unresolved([record, *await self._whole_retry_chain(original)])
        return await self._run_undo(
            original, removed, triggered_by, retries=record, confirmed=confirmed
        )

    # ─── Fabric orchestration plane (lifecycle events) ──────────────────

    async def _publish_lifecycle(self, record: DistributionRecord) -> None:
        """Surface a finished distribution on the event bus as a first-class
        Fabric trigger (``gateway.distribution.completed`` / ``.failed``).

        A publish failure never fails or rolls back the distribution itself: it is
        logged. This is
        observability/orchestration only — it grants no new write authority and
        does not touch the staged-write path. ``organization_id`` is lifted onto
        the Event so the fail-closed bus router scopes it to the owning tenant.

        Owed until delivered (SORT row 144, G10-3-M13): the record holds the event as
        owed (``lifecycle_announce_after``) in the caller's transaction, the one that
        records the run's end, and a publish that reached another process clears
        the mark there. A publish that reached none, or a worker that stopped before
        it, leaves the mark, and the lock cleanup publishes the event again under
        its own id (``announce_owed``). It was fire-and-forget: such an event was
        lost, and an automation waiting for the run's end never ran. Published
        before the caller commits, as before; a commit that fails leaves the run to
        ``recover_interrupted``, whose event for the same end has the same id.
        """
        event = self._lifecycle_event(record)
        if event is None:
            return
        record.lifecycle_announce_after = datetime.now(UTC) + LIFECYCLE_ANNOUNCE_CLAIM
        record.lifecycle_announce_status = event.payload["status"]
        if await self._announce(event):
            record.lifecycle_announce_after = None

    @staticmethod
    def _lifecycle_event(record: DistributionRecord, ended_as: str | None = None) -> Event | None:
        """The lifecycle event of a finished distribution, as it stands now, or for the
        end ``ended_as`` it was owed for (None when it cannot be built). A run rolled
        back before the sweep published its owed end read rolled back: the sweep
        published .failed for a run that had completed, and .completed never went out
        (12-19 review)."""
        try:
            steps = record.step_results or []
            succeeded = sum(1 for s in steps if s.get("status") == "success")
            org_id = record.organization_id
            status = ended_as or getattr(record.status, "value", str(record.status))
            completed = status == DistributionStatus.COMPLETED.value
            ended = getattr(record, "completed_at", None)
            payload = {
                "distribution_id": str(record.id),
                "resource_type": record.resource_type,
                "resource_id": str(record.resource_id) if record.resource_id else None,
                "site_id": str(record.site_id) if record.site_id else None,
                "organization_id": str(org_id) if org_id else None,
                "action": record.action,
                "status": status,
                "steps_total": len(steps),
                "steps_succeeded": succeeded,
                "rollback_required": bool(getattr(record, "rollback_plan", None)),
            }
            return Event(
                # One id for one run's end, however often it is published.
                id=str(uuid5(LIFECYCLE_EVENT_NAMESPACE, f"{record.id}:{status}")),
                event_type=(
                    "gateway.distribution.completed" if completed else "gateway.distribution.failed"
                ),
                category=EventCategory.SYSTEM,
                source="gateway",
                organization_id=str(org_id) if org_id else None,
                payload=payload,
                # Published again later: automation reads when the run ended.
                metadata={"occurred_at": ended.isoformat()} if ended else {},
            )
        except Exception:
            logger.debug("Failed to build distribution lifecycle event", exc_info=True)
            return None

    @staticmethod
    async def _announce(event: Event) -> bool:
        """Publish ``event``; whether it reached another process (the API's
        automation, when a worker publishes). Never raises, apart from a worker's
        time limit."""
        try:
            await get_event_bus().publish(event, fanout_required=True)
        except Exception as exc:
            if time_limit_in(exc):
                raise
            logger.warning(
                "Distribution lifecycle event %s %s did not go out; it is sent again",
                event.event_type,
                event.payload.get("distribution_id"),
                exc_info=True,
            )
            return False
        return True

    async def _clear_owed(self, record_id: UUID, owed_at: datetime) -> None:
        """Mark ``record_id``'s event published, after the caller committed: only
        while the mark is still the one this attempt set (a sweep that took it over
        meanwhile owns it now). A failure leaves the mark: the event goes out again
        under its id, which its subscribers already saw."""
        try:
            await self.db.execute(
                update(DistributionRecord)
                .where(
                    DistributionRecord.id == record_id,
                    DistributionRecord.lifecycle_announce_after == owed_at,
                )
                .values(lifecycle_announce_after=None)
                .execution_options(synchronize_session=False)
            )
            await self.db.commit()
        except Exception as exc:
            if time_limit_in(exc):
                raise
            logger.warning(
                "Distribution %s: its lifecycle event went out but is still marked owed",
                record_id,
                exc_info=True,
            )
            await self.db.rollback()

    async def publish_recovered(self) -> None:
        """Announce the runs ``recover_interrupted`` finished, once the caller has
                committed them: an event for a rebuild whose commit failed told a trigger of
                an end the record does not have, and the next sweep announced it again.
        Each stays owed until a publish reached another
                process (``announce_owed``)."""
        owed, self._recovered_events = self._recovered_events, []
        for record_id, owed_at, event in owed:
            if await self._announce(event):
                await self._clear_owed(record_id, owed_at)

    async def announce_owed(self, *, limit: int = LIFECYCLE_ANNOUNCE_BATCH) -> int:
        """Publish the lifecycle events still owed (SORT row 144): a run whose publish
        reached no other process, or whose worker stopped before it. Each is held
        for :data:`LIFECYCLE_ANNOUNCE_CLAIM` (committed here, before any publish) and
        published under its own id; one still owed
        :data:`LIFECYCLE_ANNOUNCE_GIVE_UP` after its run ended is given up and logged.
        The first publish that fails stops the rest until the next sweep. From the
        scheduled lock cleanup; returns how many went out."""
        now = datetime.now(UTC)
        records = (
            (
                await self.db.execute(
                    select(DistributionRecord)
                    .where(DistributionRecord.lifecycle_announce_after <= now)
                    .order_by(DistributionRecord.lifecycle_announce_after)
                    .limit(limit)
                    .with_for_update(skip_locked=True)
                )
            )
            .scalars()
            .all()
        )
        claimed: list[tuple[UUID, datetime, Event]] = []
        for record in records:
            ended = record.completed_at or record.created_at
            # The end it is owed for; a row owed before 076 has none: as it stands.
            event = self._lifecycle_event(
                record, getattr(record, "lifecycle_announce_status", None)
            )
            if event is None or (ended is not None and ended < now - LIFECYCLE_ANNOUNCE_GIVE_UP):
                logger.warning(
                    "Distribution %s: its lifecycle event was not delivered within %d "
                    "hours of its end; given up",
                    record.id,
                    LIFECYCLE_ANNOUNCE_GIVE_UP // timedelta(hours=1),
                )
                record.lifecycle_announce_after = None
                continue
            owed_at = now + LIFECYCLE_ANNOUNCE_CLAIM
            record.lifecycle_announce_after = owed_at
            claimed.append((record.id, owed_at, event))
        await self.db.commit()
        sent = 0
        for record_id, owed_at, event in claimed:
            if not await self._announce(event):
                break
            await self._clear_owed(record_id, owed_at)
            sent += 1
        return sent

    # ─── Queries ────────────────────────────────────────────────────────

    async def list_distributions(
        self,
        org_id: UUID,
        *,
        site_id: UUID | None = None,
        status: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[DistributionRecord], int]:
        from sqlalchemy import func as sqlfunc

        from app.core.site_access import current_user_var, site_scope_filter

        # Per-user site grant: fold the request-scoped caller's
        # granted-site set into the SQL so a site-limited operator never sees
        # sibling-site distributions — and the ``total`` reflects only granted
        # rows (a Python post-filter at the route would corrupt pagination).
        # No-op for super/org admins and grant-less users; fail-closed (empty
        # IN) for a site-limited user with zero grants. ``current_user_var`` is
        # unset in Celery/background context, so this no-ops there.
        grant_filter = site_scope_filter(current_user_var.get(), DistributionRecord.site_id)

        q = (
            select(DistributionRecord)
            .where(
                DistributionRecord.organization_id == org_id,
                grant_filter,
            )
            .order_by(DistributionRecord.created_at.desc())
        )
        cq = (
            select(sqlfunc.count())
            .select_from(DistributionRecord)
            .where(
                DistributionRecord.organization_id == org_id,
                grant_filter,
            )
        )
        if site_id:
            q = q.where(DistributionRecord.site_id == site_id)
            cq = cq.where(DistributionRecord.site_id == site_id)
        if status:
            q = q.where(DistributionRecord.status == status)
            cq = cq.where(DistributionRecord.status == status)
        total = (await self.db.execute(cq)).scalar() or 0
        items = list((await self.db.execute(q.limit(limit).offset(offset))).scalars().all())
        return items, total

    async def get_distribution(
        self,
        dist_id: UUID,
        *,
        org_id: UUID | None = None,
    ) -> DistributionRecord | None:
        q = select(DistributionRecord).where(DistributionRecord.id == dist_id)
        if org_id is not None:
            q = q.where(DistributionRecord.organization_id == org_id)
        result = await self.db.execute(q)
        record = result.scalar_one_or_none()
        if record is not None:
            # Defense in depth: enforce the request-scoped
            # per-user site grant even if a future non-route caller skips the
            # API-layer ``assert_can_access_site``. 404 shape (no existence
            # oracle); no-op for super/org admins and background context.
            from app.core.site_access import assert_site_access_for_request

            assert_site_access_for_request(record.site_id, detail="Distribution not found")
        return record

    # ─── Lock Cleanup ───────────────────────────────────────────────────

    async def cleanup_expired_locks(self) -> int:
        """Remove expired distribution locks.  Returns count of locks removed."""
        now = datetime.now(UTC)
        result = await self.db.execute(
            delete(DistributionLock).where(DistributionLock.expires_at < now)
        )
        await self.db.flush()
        return result.rowcount  # type: ignore[return-value]

    # ─── Runs whose request stopped (G10-3) ─────────────────────────────

    async def recover_interrupted(
        self, *, older_than: float = LOCK_TTL_SECONDS, limit: int = 20
    ) -> int:
        """Finish the record of each run whose request stopped before recording how it
        ended: one no request holds that is still pending or executing ``older_than``
        seconds after it was committed (``_committed_record``). Its results are read
        from its change group's ledger rows as the run would have read them, so its
        rollback and retry work as for any run. A run that stopped before its group was
        written reached no device: its record is removed. A run with a row still
        ``pending`` or ``applying`` waits for the staging sweeps to settle it. From the
        scheduled lock cleanup; returns how many records were finished or removed.
        The caller commits, then announces them (``publish_recovered``)."""
        cutoff = datetime.now(UTC) - timedelta(seconds=older_than)
        records = (
            (
                await self.db.execute(
                    select(DistributionRecord)
                    .where(
                        DistributionRecord.status.in_(_UNFINISHED),
                        DistributionRecord.created_at < cutoff,
                    )
                    .order_by(DistributionRecord.created_at)
                    .limit(limit)
                    .with_for_update(skip_locked=True)
                )
            )
            .scalars()
            .all()
        )
        finished = 0
        for record in records:
            finished += await self._recover(record)
        return finished

    async def discard_unrun(self, record_id: UUID) -> bool:
        """Remove the record committed for a run that wrote nothing (its task had run
        already: ``RepeatedDistributionError``), unless a request holds it or the run
        has ledger rows."""
        record = (
            await self.db.execute(
                select(DistributionRecord)
                .where(
                    DistributionRecord.id == record_id,
                    DistributionRecord.status.in_(_UNFINISHED),
                )
                .with_for_update(skip_locked=True)
            )
        ).scalar_one_or_none()
        if record is None or await self._run_rows(record):
            return False
        await self.db.delete(record)
        await self.db.flush()
        return True

    async def _run_rows(self, record: DistributionRecord) -> list[Any]:
        """The ledger rows a run's change group wrote: their notes name the run."""
        from app.models.staging import AdapterPendingChange

        return list(
            (
                await self.db.execute(
                    select(AdapterPendingChange)
                    .where(
                        *_rows_of_runs([record]),
                        AdapterPendingChange.notes.startswith(f"distribution {record.id} ("),
                    )
                    .order_by(AdapterPendingChange.created_at, AdapterPendingChange.id)
                )
            )
            .scalars()
            .all()
        )

    async def _recover(self, record: DistributionRecord) -> int:
        """Finish one stopped run's record (``recover_interrupted``): 1 when it was
        finished or removed, 0 while its rows are still settling."""
        from app.services.adapter_staging import GroupOutcome, storable_json

        rows = await self._run_rows(record)
        if not rows:
            # Stopped before its change group was written: no device was contacted.
            logger.warning(
                "Distribution %s stopped before it wrote anything; its record is removed",
                record.id,
            )
            await self.db.delete(record)
            await self.db.flush()
            return 1
        if any(row.status in ("pending", "applying") for row in rows):
            return 0
        plan = record.plan if isinstance(record.plan, dict) else {}
        ordered = sorted(plan.get("steps", []), key=lambda step: step["tier"])
        gw_cache = await self._preload_gateways(ordered, org_id=record.organization_id)
        by_key, members, identities, refused = self._members_from_rows(ordered, rows)
        earlier = await self._earlier_run(record)
        carried = _carried_notes(earlier) if earlier is not None else {}
        step_results: list[dict[str, Any]] = []
        succeeded_steps: list[dict[str, Any]] = []
        record.started_at = record.started_at or record.created_at
        try:
            self._take_outcome(
                ordered,
                GroupOutcome(group_id=rows[0].group_id, members=members, preflight_refused=refused),
                by_key,
                {},
                {},
                gw_cache,
                step_results,
                succeeded_steps,
                has_members=True,
                carried=carried if record.action == "create" else None,
                carried_all=(
                    [n for notes in carried.values() for n in notes]
                    if record.action == "delete"
                    else None
                ),
                identities=identities,
            )
            record.status = DistributionStatus.COMPLETED
        except DistributionError as exc:
            self._record_failure(
                record, DistributionError(f"{_STOPPED}. {exc}"[:1000]), succeeded_steps, gw_cache
            )
        record.step_results = storable_json(step_results)
        record.completed_at = datetime.now(UTC)
        if record.action == "delete":
            # As the removal would have marked them.
            original = await self._run_named(record, plan.get("rolls_back"), action="create")
            self._close_removal(record, await self._retry_chain(original) if original else [])
        elif earlier is not None and not (earlier.plan or {}).get("retried_by"):
            # The retry's mark on the run it retried went with the request.
            earlier.plan = {**(earlier.plan or {}), "retried_by": str(record.id)}
        await self.db.flush()
        logger.warning(
            "Distribution %s: its request stopped before it recorded its results; "
            "rebuilt from %d ledger row(s), %s",
            record.id,
            len(rows),
            record.status,
        )
        # Announced once committed (``publish_recovered``), and owed until then.
        event = self._lifecycle_event(record)
        if event is not None:
            owed_at = datetime.now(UTC) + LIFECYCLE_ANNOUNCE_CLAIM
            record.lifecycle_announce_after = owed_at
            record.lifecycle_announce_status = event.payload["status"]
            self._recovered_events.append((record.id, owed_at, event))
        return 1

    @staticmethod
    def _members_from_rows(
        ordered: list[dict[str, Any]], rows: list[Any]
    ) -> tuple[dict[int, str], list[Any], dict[str, str | None], bool]:
        """Each write step's key, as ``_plan_members`` names it; its member's outcome
        as the run's ledger rows record it; the hardware each member was written to
        (the destination committed with its row, never the gateway as it is now: one
        pointed elsewhere since is not where the run wrote); and whether the run's
        preflight refused.

        A row names its step (``distribution_step``): two steps with one action,
        gateway and tier (two entries of a retry chain on one router) are told apart by
        it, never by the order of rows one transaction wrote. A row written before rows
        named their step is a step's by its action, gateway, tier and parameters. A
        member the group closed unattempted (``not applied: ...``, or refused by its
        preflight) is rebuilt as one, not as a write the device failed."""
        from types import SimpleNamespace

        from app.services.adapter_staging import MemberOutcome

        by_key: dict[int, str] = {}
        waiting: dict[tuple[str, str, Any], list[str]] = {}
        params_of: dict[str, dict[str, Any]] = {}
        for index, step in enumerate(ordered):
            action = step.get("action", "")
            device_id = step.get("device_id")
            if action in ("verify_reachable", "verify_all") or not device_id:
                continue
            key = f"{index}:{action}:{device_id}"
            by_key[id(step)] = key
            params_of[key] = dict(step.get("params") or {})
            waiting.setdefault((action, str(device_id), step.get("tier")), []).append(key)
        open_keys = set(by_key.values())
        members: list[Any] = []
        identities: dict[str, str | None] = {}
        refused = False
        for row in rows:
            payload = row.payload if isinstance(row.payload, dict) else {}
            action = str(row.feature).rsplit(".", 1)[-1]
            named = payload.get("distribution_step")
            if named is not None:
                key = str(named) if str(named) in open_keys else None
            else:
                # Its step is the one whose parameters it carries (its entry, its
                # name): never the first of two like steps by the order of rows one
                # transaction wrote. Steps with the same
                # parameters are the same write.
                keys = waiting.get((action, str(payload.get("gateway_id")), payload.get("tier")))
                key = next(
                    (
                        k
                        for k in keys or []
                        if k in open_keys
                        and all(payload.get(name) == value for name, value in params_of[k].items())
                    ),
                    None,
                )
            if key is None:
                continue
            open_keys.discard(key)
            status = row.status if row.status in _MEMBER_STATES else "not_applied"
            reason = row.failure_reason
            if status == "failed" and isinstance(reason, str):
                if reason.startswith("preflight refused: "):
                    status, reason, refused = (
                        "not_applied",
                        reason.removeprefix("preflight refused: "),
                        True,
                    )
                elif reason.startswith("not applied: "):
                    status = "not_applied"
            identities[key] = payload.get("destination")
            answer = row.applied_response if isinstance(row.applied_response, dict) else {}
            members.append(
                MemberOutcome(
                    key,
                    row.id,
                    status,
                    reason=reason,
                    # As the run read its answer: what the device said it made.
                    result=SimpleNamespace(data=answer.get("data"))
                    if status == "applied"
                    else None,
                )
            )
        return by_key, members, identities, refused

    async def _earlier_run(self, record: DistributionRecord) -> DistributionRecord | None:
        """The run a stopped run retried: a create's ``retry_of``, a removal's
        ``retries``."""
        plan = record.plan if isinstance(record.plan, dict) else {}
        key = "retries" if record.action == "delete" else "retry_of"
        return await self._run_named(record, plan.get(key), action=record.action)

    async def _run_named(
        self, record: DistributionRecord, run_id: Any, *, action: str
    ) -> DistributionRecord | None:
        """The run of ``record``'s site and organization that ``run_id`` names, or None."""
        try:
            wanted = UUID(str(run_id)) if run_id else None
        except ValueError:
            return None
        if wanted is None:
            return None
        run = (
            await self.db.execute(
                select(DistributionRecord)
                .where(
                    DistributionRecord.id == wanted,
                    DistributionRecord.site_id == record.site_id,
                    DistributionRecord.action == action,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if run is None or run.organization_id != record.organization_id:
            return None
        return run
