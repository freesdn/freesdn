# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Gateway OPNsense Firewall service
=============================================

Read-and-stage for OPNsense firewall rules and aliases. Mirrors the
shape of ``gateway_firewall.py`` (Omada) so the same Pending Changes
UX works for both vendors. The contract for both:

- Reads run live against the controller.
- Writes are STAGED in ``core.adapter_pending_changes`` (table is
  vendor-agnostic despite the historical name).
- Apply uses the existing dispatcher in ``gateway_vpn.apply_change``
  and the dual-gate (``ADAPTER_READ_ONLY=false`` AND ``force=true``).

Supported features::

    opnsense.firewall.rule       create | update | delete
    opnsense.firewall.alias      create | update | delete
    opnsense.firewall.apply      create  (commit staged config)

The applier passes ``force=True`` to the OPNsense client so the
write actually reaches the controller — every write outside the
applier is refused at the client layer by the
``ADAPTER_READ_ONLY`` gate.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, ClassVar
from uuid import UUID

from fastapi import HTTPException

from app.adapters.opnsense.client import (
    ConfigRestorePoint,
    FirewallKeepUnknown,
    FirewallLockoutReverted,
    FirewallRestoreFailed,
    FirewallRollbackPending,
    FirewallSavepointError,
    OPNsenseAPIError,
)
from app.adapters.opnsense.rule_refs import builtin_alias_reason, unchangeable_reason
from app.core.url_secrets import reply_text
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_redaction import redact_secrets

# In-memory TTL cache for live reads. Firewall rule/alias listings
# are called from the UI on every page-render and the OPNsense
# ``searchRule`` endpoint is one of the slowest in the API
# (it iterates over the entire pf table on the box). A 10-second
# cache keyed by ``(controller_id, method)`` collapses that to one
# fetch per page-load even when 6 panels mount in parallel.
#
# The cache is invalidated whenever a ``firewall.apply`` runs (the
# applier closure clears the keys for that controller) so a fresh
# write is always visible immediately after apply, not after the
# TTL expires.
_TTL = 10.0
_LIST_CACHE: dict[str, tuple[float, Any]] = {}

logger = logging.getLogger(__name__)

# Staged writes that change what a load puts into pf. Each records the
# configuration history entry from just before it (RESTORE_POINT_KEY in its
# applied response); the load takes the one of the FIRST write since the last
# load, so a lockout puts back the rules that were running.
_FIREWALL_WRITES = ("opnsense.firewall.rule", "opnsense.firewall.alias")
# Every OPNsense rule load is the same ``filter reload`` of the whole ruleset
# (filter rules, source NAT and port forwards), so the NAT writes share the
# history, and a successful load of any kind made every saved write active.
LOADED_WRITES = (*_FIREWALL_WRITES, "opnsense.nat.source_rule", "opnsense.nat.port_forward")
LOADS = ("opnsense.firewall.apply", "opnsense.nat.source_apply", "opnsense.nat.port_forward_apply")
RESTORE_POINT_KEY = "restore_point"


@dataclass(frozen=True)
class LoadHistory:
    """Staged writes that one kind of load puts into effect, those loads, and the
    words for what a put-back undid."""

    writes: tuple[str, ...]
    loads: tuple[str, ...]
    what: str
    loading: str


# Rules, aliases, source NAT and port forwards: one ``filter reload``.
FILTER_HISTORY = LoadHistory(LOADED_WRITES, LOADS, "rule, alias and NAT", "loading the rules")
# The traffic shaper's load is an ipfw reload, not a filter reload: a shaper load
# makes only staged shaper writes active, and a rule load none of them.
SHAPER_HISTORY = LoadHistory(
    ("opnsense.shaper.pipe", "opnsense.shaper.queue", "opnsense.shaper.rule"),
    ("opnsense.shaper.apply",),
    "traffic shaper",
    "loading the traffic shaper",
)
# A put-back on 26.7 restores the whole config.xml, so it also takes out every other
# configuration change saved after the restore point, whatever loads it (the other
# history, DNS, DHCP, VPN, VLANs, routes, cron, IDS). These staged OPNsense features
# change no configuration: the loads (they ran), actions on the running box, and the
# backup files kept beside config.xml. Every other ``opnsense.*`` feature is a
# configuration write (a test pins the split for every feature the appliers know).
NOT_IN_CONFIG = frozenset(
    {
        "opnsense.firewall.apply",
        "opnsense.nat.source_apply",
        "opnsense.nat.port_forward_apply",
        "opnsense.shaper.apply",
        "opnsense.cron.apply",
        "opnsense.dhcp.apply",
        "opnsense.dhcp.kea_apply",
        "opnsense.dns.apply",
        "opnsense.ids.apply",
        "opnsense.interfaces.vlan_apply",
        "opnsense.routing.apply",
        "opnsense.vpn.wireguard.apply",
        "opnsense.vpn.openvpn.apply",
        "opnsense.vpn.ipsec.apply",
        "opnsense.vpn.ipsec.connect",
        "opnsense.vpn.ipsec.disconnect",
        "opnsense.services.start",
        "opnsense.services.stop",
        "opnsense.services.restart",
        "opnsense.ids.alert_drop",
        "opnsense.system.reboot",
        "opnsense.system.halt",
        "opnsense.system.firmware_check",
        "opnsense.system.firmware_update",
        "opnsense.system.backup_create",
        "opnsense.system.backup_delete",
    }
)
# FreeSDN's own texts (no device output): shown to the operator as they are.
_GUARD_ERRORS = (
    FirewallSavepointError,
    FirewallRollbackPending,
    FirewallLockoutReverted,
    FirewallRestoreFailed,
)
# 26.7: FreeSDN restored the whole config.xml from before the first staged
# write since the last load.
_EARLIER_WRITES_UNDONE = (
    "That also undid the staged {what} changes applied since the last load "
    "({count}); they are marked failed. Stage again the ones to keep, without the change "
    "that cuts FreeSDN off."
)
# Up to 26.1: OPNsense's timer puts back the Filter model only (filter rules and
# source NAT, not aliases or port forwards).
_EARLIER_RULES_ROLL_BACK = (
    "The rules it puts back are those from before the first staged change since the last "
    "load, so staged rule and source NAT changes applied since then are undone too; staged "
    "alias changes and port forwards stay saved and loaded."
)
# The cancel got no clear answer: whether the rules come back is not known.
_EARLIER_RULES_MAY_ROLL_BACK = (
    "If they come back, they are those from before the first staged change since the last "
    "load, so staged rule and source NAT changes applied since then are undone too; staged "
    "alias changes and port forwards stay saved and loaded."
)
_UNDONE_REASON = (
    "Undone: {loading} would have cut FreeSDN off, so FreeSDN put back the "
    "configuration from before the first staged change since the last load (history "
    "entry {backup_id}). This change is no longer on the firewall; stage it again to make it."
)
# 26.7: the same put-back took out the other configuration changes saved since.
_OTHERS_UNDONE = (
    "It also took out {count} other staged OPNsense changes saved since then, marked "
    "failed too (a service that already loaded one runs it until its next reload)."
)
_ALSO_UNDONE_REASON = (
    "Undone: {loading} would have cut FreeSDN off, so FreeSDN put back the whole "
    "configuration from before the first staged change since the last load (history "
    "entry {backup_id}), saved before this change. This change is no longer in the "
    "firewall's configuration (a service that loaded it runs it until its next reload); "
    "stage it again to keep it."
)


async def _restore_point_before_write(client: Any) -> str | None:
    """The configuration history entry from just before a staged write, or None
    when this OPNsense keeps no readable history (the write goes ahead; a load
    on OPNsense 26.7 then refuses, as it has nothing to put back). Any other
    error stops the write before it is made, as on the direct path."""
    try:
        point = await client.config_restore_point()
    except FirewallSavepointError:
        logger.warning("OPNsense: no configuration history entry before a staged write")
        return None
    except OPNsenseAPIError as exc:
        if exc.status_code not in (403, 404):
            raise
        logger.warning("OPNsense: configuration history not readable (%s)", exc.status_code)
        return None
    return point.backup_id if isinstance(point, ConfigRestorePoint) else None


def _with_restore_point(result: Any, backup_id: str | None) -> Any:
    if backup_id is None or not isinstance(result, dict):
        return result
    return {**result, RESTORE_POINT_KEY: backup_id}


async def write_with_restore_point(client: Any, write: Callable[[], Awaitable[Any]]) -> Any:
    """Make a staged write that a guarded load puts into effect (rule, alias,
    NAT, traffic shaper), noting the configuration history entry from just
    before it in the applied response."""
    before = await _restore_point_before_write(client)
    return _with_restore_point(await write(), before)


def _writes_since_last_load(
    controller_id: UUID, history: LoadHistory = FILTER_HISTORY
) -> list[Any]:
    """Where-clauses for the writes of ``history`` applied on this controller
    since its last successful load of that history (for the filter: rule, alias
    and NAT writes since a load of any of the three kinds)."""
    from sqlalchemy import func, or_, select

    from app.models.staging import AdapterPendingChange

    last_load = (
        select(func.max(AdapterPendingChange.applied_at))
        .where(
            AdapterPendingChange.controller_id == controller_id,
            AdapterPendingChange.feature.in_(history.loads),
            AdapterPendingChange.status == "applied",
        )
        .scalar_subquery()
    )
    return [
        AdapterPendingChange.controller_id == controller_id,
        AdapterPendingChange.feature.in_(history.writes),
        AdapterPendingChange.status == "applied",
        AdapterPendingChange.applied_at.is_not(None),
        or_(last_load.is_(None), AdapterPendingChange.applied_at > last_load),
    ]


async def _restore_point_for_load(
    db: Any, controller_id: UUID, history: LoadHistory = FILTER_HISTORY
) -> ConfigRestorePoint | None:
    """The configuration to put back if a staged load locks FreeSDN out: the
    history entry recorded by the first write applied since this controller's
    last successful load. None when there is none (nothing staged since, or the
    write found no history)."""
    from sqlalchemy import select

    from app.models.staging import AdapterPendingChange

    first_write = (
        select(AdapterPendingChange.applied_response)
        .where(*_writes_since_last_load(controller_id, history))
        .order_by(AdapterPendingChange.applied_at.asc())
        .limit(1)
    )
    response = (await db.execute(first_write)).scalar_one_or_none()
    if not isinstance(response, dict):
        return None
    return ConfigRestorePoint.from_backup_id(response.get(RESTORE_POINT_KEY))


async def _mark_undone(
    db: Any,
    controller_id: UUID,
    restore_to: ConfigRestorePoint,
    history: LoadHistory = FILTER_HISTORY,
) -> int:
    """After FreeSDN put ``restore_to`` back (OPNsense 26.7: the whole config.xml),
    the writes applied since the last load are no longer on the firewall: mark
    them failed (the device does not have them) with what happened, so FreeSDN
    and the box agree. Committed with the load's own failure."""
    from sqlalchemy import update

    from app.models.staging import AdapterPendingChange

    result = await db.execute(
        update(AdapterPendingChange)
        .where(*_writes_since_last_load(controller_id, history))
        .values(
            status="failed",
            failure_reason=_UNDONE_REASON.format(
                loading=history.loading, backup_id=restore_to.backup_id
            ),
        )
        .execution_options(synchronize_session=False)
    )
    count = int(getattr(result, "rowcount", 0) or 0)
    logger.warning(
        "OPNsense controller %s: a lockout was put back; %d staged firewall changes undone",
        controller_id,
        count,
    )
    return count


async def _mark_also_undone(
    db: Any,
    controller_id: UUID,
    restore_to: ConfigRestorePoint,
    history: LoadHistory = FILTER_HISTORY,
) -> int:
    """The other staged configuration writes the same put-back took out: OPNsense
    26.7 restores the whole config.xml from before the first write of ``history``
    since its last load, so every ``opnsense.*`` configuration write applied on this
    controller from that write on (the other load history's, DNS, DHCP, VPN, ...) is
    gone from it too. Mark them failed. Runs before ``_mark_undone``, whose writes
    say when that first write was."""
    from sqlalchemy import func, select, update

    from app.models.staging import AdapterPendingChange

    first_write_at = (
        await db.execute(
            select(func.min(AdapterPendingChange.applied_at)).where(
                *_writes_since_last_load(controller_id, history)
            )
        )
    ).scalar_one_or_none()
    if first_write_at is None:
        return 0
    result = await db.execute(
        update(AdapterPendingChange)
        .where(
            AdapterPendingChange.controller_id == controller_id,
            AdapterPendingChange.feature.startswith("opnsense."),
            AdapterPendingChange.feature.not_in((*history.writes, *NOT_IN_CONFIG)),
            AdapterPendingChange.status == "applied",
            AdapterPendingChange.applied_at >= first_write_at,
        )
        .values(
            status="failed",
            failure_reason=_ALSO_UNDONE_REASON.format(
                loading=history.loading, backup_id=restore_to.backup_id
            ),
        )
        .execution_options(synchronize_session=False)
    )
    count = int(getattr(result, "rowcount", 0) or 0)
    if count:
        logger.warning(
            "OPNsense controller %s: the put-back also undid %d other staged changes",
            controller_id,
            count,
        )
    return count


def _cache_key(controller_id: UUID, method: str) -> str:
    return f"{controller_id}:{method}"


def _cache_get(controller_id: UUID, method: str) -> Any | None:
    entry = _LIST_CACHE.get(_cache_key(controller_id, method))
    if entry is None:
        return None
    expires_at, value = entry
    if expires_at < time.monotonic():
        # Expired — drop the stale entry so the cache doesn't grow
        # unbounded over the process lifetime.
        _LIST_CACHE.pop(_cache_key(controller_id, method), None)
        return None
    return value


def _cache_put(controller_id: UUID, method: str, value: Any) -> None:
    _LIST_CACHE[_cache_key(controller_id, method)] = (
        time.monotonic() + _TTL,
        value,
    )


def _cache_invalidate(controller_id: UUID) -> None:
    """Drop every cached entry for ``controller_id``.

    Called from the applier closure after a successful
    ``firewall.apply`` so the next read sees the freshly-applied
    ruleset, not the pre-apply snapshot.
    """
    prefix = f"{controller_id}:"
    stale = [k for k in _LIST_CACHE if k.startswith(prefix)]
    for k in stale:
        _LIST_CACHE.pop(k, None)


def search_rows(answer: Any) -> Any:
    """What a staged-route read lists: an OPNsense search answer's ``rows``
    (``{"rows": [...], "total": N, ...}``), each with its secrets masked.

    The client hands OPNsense's search answer on as that dict, and these reads
    took only a list: on the lab 26.7 the rule read's ``items`` was the raw
    answer, never paged (``limit`` and ``offset`` did nothing) and never passed
    through ``redact_secrets``. Any other shape is masked whole."""
    if isinstance(answer, dict) and isinstance(answer.get("rows"), list):
        answer = answer["rows"]
    if isinstance(answer, list):
        return [redact_secrets(row) for row in answer]
    return redact_secrets(answer)


def _paginate(payload: dict[str, Any], *, limit: int, offset: int) -> dict[str, Any]:
    """Slice ``payload['items']`` to a window and surface counts.

    Returns a NEW dict so the cached payload stays intact for the
    next caller. The shape mirrors the un-paginated response with
    extra ``total``/``limit``/``offset`` fields for the UI.
    """
    items = payload.get("items") or []
    if not isinstance(items, list):
        # Some OPNsense endpoints return a dict keyed by uuid; punt
        # on slicing that shape to avoid silently dropping records.
        return payload
    total = len(items)
    sliced = items[offset : offset + limit]
    return {
        **payload,
        "items": sliced,
        "total": total,
        "limit": limit,
        "offset": offset,
    }


# (feature, operation) → bound client method name. The applier
# uses this to dispatch — same pattern Omada services use.
_APPLY: dict[tuple[str, str], str] = {
    # OPNsense low-level client uses ``add_*`` for create.
    ("opnsense.firewall.rule", "create"): "add_firewall_rule",
    ("opnsense.firewall.rule", "update"): "update_firewall_rule",
    ("opnsense.firewall.rule", "delete"): "delete_firewall_rule",
    ("opnsense.firewall.alias", "create"): "add_alias",
    ("opnsense.firewall.alias", "update"): "update_alias",
    ("opnsense.firewall.alias", "delete"): "delete_alias",
    # ``apply`` commits the staged OPNsense config (filter+aliases)
    # to the running pf ruleset. Without this the rule/alias edits
    # sit unapplied on the controller. Exposed as a feature so the
    # operator decides when the active ruleset switches.
    ("opnsense.firewall.apply", "create"): "apply_firewall_changes",
}


# Fields of OPNsense's MVC filter rule (``OPNsense/Firewall/Filter.xml``) a
# staged rule may carry. The filter API ignores any other name without an
# error: a rule staged with ``disabled`` went live, and a restriction sent
# under FreeSDN's names (``source_address``) was lost, so the rule matched
# every source. To be widened only from the lab box's model.
_OPNSENSE_RULE_FIELDS = frozenset(
    {
        "enabled",
        "sequence",
        "action",
        "quick",
        "interface",
        "interfacenot",
        "direction",
        "ipprotocol",
        "protocol",
        "icmptype",
        "source_net",
        "source_not",
        "source_port",
        "destination_net",
        "destination_not",
        "destination_port",
        "gateway",
        "log",
        "description",
        "categories",
        "statetype",
        "sched",
        "tag",
        "tagged",
    }
)


_RULE_ACTIONS = frozenset({"pass", "block", "reject"})


def _refuse_actionless_rule(operation: str, payload: dict[str, Any]) -> None:
    """A new rule must say pass, block or reject; an edit may leave it out.

    OPNsense creates a rule without an action as pass. A "Block a source IP"
    change staged before 26.12.0 has none: applying it let the source in.
    """
    if operation != "create" and "action" not in payload:
        return
    action = str(payload.get("action") or "").strip().lower()
    if action not in _RULE_ACTIONS:
        raise HTTPException(
            400,
            detail=(
                "This OPNsense rule names no action (pass, block or reject), and "
                "OPNsense would create it as pass; nothing was written. Discard it "
                "and stage it again"
            ),
        )


def _refuse_unknown_rule_fields(payload: dict[str, Any]) -> None:
    unknown = sorted(set(payload) - _OPNSENSE_RULE_FIELDS)
    if not unknown:
        return
    hint = ' (a rule is switched off with "enabled": "0")' if "disabled" in unknown else ""
    raise HTTPException(
        400,
        detail=(
            f"OPNsense firewall rules have no field {', '.join(unknown)}{hint}; nothing was written"
        ),
    )


class OpnsenseLoadHistory(GatewayServiceBase):
    """The history a kind of staged OPNsense load keeps (``HISTORY``: the rule
    loads share one for filter rules, aliases, source NAT and port forwards; the
    traffic shaper has its own): what to put back if a load locks FreeSDN out."""

    SUPPORTED_CONTROLLER_TYPE = "opnsense"
    HISTORY: ClassVar[LoadHistory] = FILTER_HISTORY

    async def _restore_point_for_load(self, controller_id: UUID) -> ConfigRestorePoint | None:
        return await _restore_point_for_load(self.db, controller_id, self.HISTORY)

    async def _mark_undone(self, controller_id: UUID, restore_to: ConfigRestorePoint) -> int:
        return await _mark_undone(self.db, controller_id, restore_to, self.HISTORY)

    async def _mark_also_undone(self, controller_id: UUID, restore_to: ConfigRestorePoint) -> int:
        return await _mark_also_undone(self.db, controller_id, restore_to, self.HISTORY)

    async def _guarded_load(
        self,
        controller_id: UUID,
        load: Callable[[ConfigRestorePoint | None], Awaitable[Any]],
    ) -> Any:
        """Run a staged load (filter, NAT or traffic shaper) with the configuration
        to put back: the entry of the first write of ``HISTORY`` applied since its
        last load. A guard failure becomes a 502 with FreeSDN's own text; after a
        put-back the writes it undid are marked failed, committed with the load's
        own failure. The put-back restores the whole config.xml, so the other staged
        configuration writes saved since are marked failed too."""
        restore_to = await self._restore_point_for_load(controller_id)
        try:
            return await load(restore_to)
        except _GUARD_ERRORS as exc:
            detail = str(exc)
            if restore_to is not None and isinstance(exc, FirewallLockoutReverted):
                others = await self._mark_also_undone(controller_id, restore_to)
                undone = await self._mark_undone(controller_id, restore_to)
                earlier = _EARLIER_WRITES_UNDONE.format(what=self.HISTORY.what, count=undone)
                detail = f"{detail} {earlier}"
                if others:
                    detail = f"{detail} {_OTHERS_UNDONE.format(count=others)}"
            elif restore_to is not None and isinstance(exc, FirewallKeepUnknown):
                detail = f"{detail} {_EARLIER_RULES_MAY_ROLL_BACK}"
            elif restore_to is not None and isinstance(exc, FirewallRollbackPending):
                detail = f"{detail} {_EARLIER_RULES_ROLL_BACK}"
            raise HTTPException(502, detail=reply_text(detail)) from exc


class GatewayOpnsenseFirewallService(OpnsenseLoadHistory):
    """Live reads + staged writes for OPNsense firewall config."""

    SUPPORTED_CONTROLLER_TYPE = "opnsense"
    # A change the applier has no entry for is refused when staged, not left pending
    # for an apply that can only fail (lab sweep 2026-12-10).
    STAGED_WRITES = _APPLY

    # ── Live reads ───────────────────────────────────────────────────

    async def list_rules(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        limit: int = 500,
        offset: int = 0,
    ) -> dict[str, Any]:
        # Serve from the 10s TTL cache when available; the OPNsense
        # ``searchRule`` endpoint is expensive on large rule sets.
        # Cache the FULL result, slice per-call so the cache stays
        # warm across paginated UI scrolls.
        cached = _cache_get(controller_id, "list_rules")
        if cached is None:
            ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
            client = await self._get_client(ctrl)
            # deterministically close the httpx session.
            try:
                rules = await client.get_firewall_rules()
            finally:
                await client.close()
            cached = {
                "controller_id": controller_id,
                "items": search_rows(rules),
                "fetched_at": datetime.now(UTC),
            }
            _cache_put(controller_id, "list_rules", cached)
        return _paginate(cached, limit=limit, offset=offset)

    async def list_aliases(
        self,
        controller_id: UUID,
        organization_id: UUID,
        *,
        limit: int = 500,
        offset: int = 0,
    ) -> dict[str, Any]:
        cached = _cache_get(controller_id, "list_aliases")
        if cached is None:
            ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
            client = await self._get_client(ctrl)
            try:
                aliases = await client.get_aliases()
            finally:
                await client.close()
            cached = {
                "controller_id": controller_id,
                "items": search_rows(aliases),
                "fetched_at": datetime.now(UTC),
            }
            _cache_put(controller_id, "list_aliases", cached)
        return _paginate(cached, limit=limit, offset=offset)

    # ── Apply path ───────────────────────────────────────────────────

    def build_applier(self, change: Any) -> Any:
        """Return an awaitable that pushes ``change`` to the controller.

        Every call passes ``force=True`` to the OPNsense client so it
        satisfies the client-layer read-only check — that gate
        is the bottom-of-stack safety; this applier is the top of the
        sanctioned write path. The dispatcher
        (``gateway_vpn.apply_change``) is what actually opens the
        gate via ``AdapterStagingService.apply_change``'s dual-gate
        check.
        """

        async def _apply(c: Any) -> Any:
            ctrl = await self._resolve_controller_or_gateway(c.controller_id, c.organization_id)
            client = await self._get_client(ctrl)
            try:
                payload = c.payload or {}
                target_id = c.target_id

                method_name = _APPLY.get((c.feature, c.operation))
                if method_name is None:
                    raise HTTPException(
                        400,
                        detail=(f"no applier for feature={c.feature!r} operation={c.operation!r}"),
                    )
                method = getattr(client, method_name, None)
                if method is None:
                    raise HTTPException(
                        501,
                        detail=(
                            f"OPNsense adapter has no method {method_name!r}; "
                            "missing implementation"
                        ),
                    )

                # Dispatch by feature/operation. Each call gets force=True
                # so the read-only gate lets the write through — the
                # operator already passed force=true at the apply
                # endpoint, which is the high-level dual-gate.
                #
                # target_id is REQUIRED for update/delete; without it
                # the OPNsense client would interpolate ``None`` into
                # the URL path. — pfSense
                # already enforced this, OPNsense didn't.
                if (
                    c.operation in ("update", "delete")
                    and c.feature
                    in (
                        "opnsense.firewall.rule",
                        "opnsense.firewall.alias",
                    )
                    and not target_id
                ):
                    raise HTTPException(
                        400,
                        detail=(f"{c.operation} on {c.feature} requires target_id"),
                    )
                if c.feature == "opnsense.firewall.rule" and c.operation in (
                    "update",
                    "delete",
                ):
                    # An automatic or old-page rule: its API cannot change it
                    # (OPNsense answers "failed" / "not found"); refused first.
                    reason = unchangeable_reason(target_id, "Rule")
                    if reason:
                        raise HTTPException(409, detail=reason)
                if c.feature == "opnsense.firewall.alias" and c.operation in (
                    "update",
                    "delete",
                ):
                    # A built-in alias lives only in OPNsense's memory: a write
                    # to it cannot take effect; refused first.
                    reason = builtin_alias_reason(target_id)
                    if reason:
                        raise HTTPException(409, detail=reason)
                if c.feature == "opnsense.firewall.rule" and c.operation in (
                    "create",
                    "update",
                ):
                    _refuse_unknown_rule_fields(payload)
                    _refuse_actionless_rule(c.operation, payload)
                if c.feature in _FIREWALL_WRITES and c.operation in (
                    "create",
                    "update",
                    "delete",
                ):
                    if c.operation == "create":
                        return await write_with_restore_point(
                            client, lambda: method(payload, force=True)
                        )
                    if c.operation == "update":
                        return await write_with_restore_point(
                            client, lambda: method(target_id, payload, force=True)
                        )
                    return await write_with_restore_point(
                        client, lambda: method(target_id, force=True)
                    )
                if c.feature == "opnsense.firewall.apply":
                    # No payload, no target — just commit. Aliases first:
                    # filter/apply loads the rules but not the alias tables,
                    # so a staged alias edit never reached pf (the direct
                    # path reconfigures after each alias change), and a new
                    # rule may name a new alias. Drop every cached rule/alias
                    # listing for this controller so the next read sees the
                    # freshly-applied ruleset.
                    async def _load(restore_to: ConfigRestorePoint | None) -> Any:
                        await client.apply_alias_changes(force=True)
                        return await method(force=True, restore_to=restore_to)

                    try:
                        return await self._guarded_load(c.controller_id, _load)
                    finally:
                        _cache_invalidate(c.controller_id)
                raise HTTPException(400, detail=f"unhandled feature={c.feature!r}")
            finally:
                # close the httpx pool deterministically.
                await client.close()

        return _apply
