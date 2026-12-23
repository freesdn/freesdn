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
from collections import Counter
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from itertools import dropwhile
from typing import Any, ClassVar
from uuid import UUID

from fastapi import HTTPException

from app.adapters.base import OUTCOME_UNKNOWN
from app.adapters.exceptions import AdapterConfirmationRequiredError, AdapterError
from app.adapters.opnsense.client import (
    LOAD_MAY_ROLL_BACK,
    LOAD_NEWER_NOT_SAVED,
    LOAD_NOT_PUT_BACK,
    LOAD_PUT_BACK,
    LOAD_ROLLS_BACK,
    LOAD_RUNS_PREVIOUS,
    ConfigHistoryEntry,
    ConfigRestorePoint,
    FirewallKeepUnknown,
    FirewallLoadStopped,
    FirewallLoadUnclear,
    FirewallLockoutReverted,
    FirewallRestoreFailed,
    FirewallRollbackPending,
    FirewallRunsPreviousRules,
    FirewallSavepointError,
    OPNsenseAPIError,
    box_time,
    load_guard_code,
    saves_by_people,
)
from app.adapters.opnsense.rule_refs import builtin_alias_reason, unchangeable_reason
from app.core.url_secrets import reply_text
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_redaction import redact_secrets
from app.services.box_row import RestartHeldError
from app.services.opnsense_waiting_loads import (
    CUT_OFF_KEY,
    RUNS_KEY,
    SENT_TO_KEY,
    PageChange,
    by_the_timer,
    is_cut_off,
    is_gone,
    is_settled,
    is_unknown,
    load_cut_off,
    newer_than_its_note,
    page_changes_waiting,
    settle,
    stage_the_load,
    stayed_out,
    way_on,
    what_ends,
    what_ends_them,
    what_is_held,
)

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
# What makes an entry of OPNsense's history the saved configuration again, by a save of its own.
_PUT_BACK = "/api/core/backup/revert_backup"
# In a write's applied response: a load FreeSDN did not make put it into effect.
LOADED_KEY = "loaded"
# The writes OPNsense's rollback timer (up to 26.1) does not take back: it restores the Filter
# section only. A load that starts one needs FreeSDN's own guard (``own_guard``, E742).
_NOT_TAKEN_BACK_BY_THE_TIMER = frozenset(
    {
        "opnsense.firewall.alias",
        "opnsense.nat.port_forward",
        "direct.gateway.alias",
        "direct.gateway.nat.port_forward",
        "direct.gateway.distribution.create_alias",
        "direct.gateway.distribution.delete_alias",
    }
)


@dataclass(frozen=True)
class LoadHistory:
    """Staged writes that one kind of load puts into effect, those loads, the words
    for what a put-back undid, the writes made at once (gateway pages, distributions)
    that load too, and how OPNsense's history names a save of these writes. ``tables``:
    the changes to aliases, and the loads that fill their tables. The other loads leave the
    contents of the tables as they are, so such a change goes on waiting after them, but
    they start the rest of it: OPNsense writes port aliases and the names of the others into
    the rules with every load. So any load can cut FreeSDN off with a waiting alias, and
    goes back to before it."""

    writes: tuple[str, ...]
    loads: tuple[str, ...]
    what: str
    loading: str
    direct: tuple[str, ...]
    saved_as: str
    tables: tuple[str, ...] = ()

    def started_by(self, load: str, waiting: list[Any]) -> list[Any]:
        """Those of the ``waiting`` writes that wait no more once ``load`` (a load, or a
        change made at once) was kept. Not what to ask about or to go back to before it:
        that is all of them (``tables``)."""
        if load in self.tables:
            return waiting
        return [write for write in waiting if write.feature not in self.tables]

    def loads_all(self, load: str) -> bool:
        """Whether nothing that is saved waits any more once ``load`` was kept, whoever saved
        it: it fills the alias tables too, where there are any."""
        return not self.tables or load in self.tables


_BULK_RULES = "direct.gateway.firewall_rule.bulk"
# Rules, aliases, source NAT and port forwards: one ``filter reload``.
FILTER_HISTORY = LoadHistory(
    LOADED_WRITES,
    LOADS,
    "rule, alias and NAT",
    "loading the rules",
    (
        "direct.gateway.firewall_rule",
        _BULK_RULES,
        # OPNsense loads the rules with its aliases (``apply_alias_changes``).
        "direct.gateway.alias",
        "direct.gateway.nat.source",
        "direct.gateway.nat.port_forward",
        "direct.gateway.distribution.create_alias",
        "direct.gateway.distribution.delete_alias",
    ),
    "/api/firewall/",
    # ``filter/apply`` loads the rules alone (26.7): the alias reconfigure fills the tables.
    (
        "opnsense.firewall.alias",
        "opnsense.firewall.apply",
        "direct.gateway.alias",
        "direct.gateway.distribution.create_alias",
        "direct.gateway.distribution.delete_alias",
    ),
)
# The traffic shaper's load is an ipfw reload, not a filter reload: a shaper load
# makes only staged shaper writes active, and a rule load none of them.
SHAPER_HISTORY = LoadHistory(
    ("opnsense.shaper.pipe", "opnsense.shaper.queue", "opnsense.shaper.rule"),
    ("opnsense.shaper.apply",),
    "traffic shaper",
    "loading the traffic shaper",
    (
        "direct.gateway.shaper.pipe",
        "direct.gateway.shaper.queue",
        "direct.gateway.shaper.rule",
    ),
    "/api/trafficshaper/",
)
# Changes to other services that OPNsense follows with a reload of the firewall rules
# (E503, 26.7: ``invokeFirewallReload`` after a reconfigure of IPsec and Dnsmasq,
# ``wg-service-control.php``, and ``rc.routing_configure`` after one of the static routes,
# also on 26.1), so with every saved rule, and without the lockout guard:
# as recorded for the gateway pages and distributions (``direct.gateway.`` left out),
# and as staged. The DHCP ones reload them only where Dnsmasq serves DHCP. OpenVPN does it
# when an instance on an assigned interface comes up again (``rc.newwanip``), and with each
# of its older servers and clients; which it is, is not read (E709).
_RELOADS_THE_RULES = frozenset(
    {
        "ipsec.apply",
        "openvpn.instance",
        "wireguard.peer",
        "wireguard.server",
        "route.static",
        "opnsense.routing.apply",
        "opnsense.vpn.ipsec.apply",
        "opnsense.vpn.openvpn.apply",
        "opnsense.vpn.wireguard.apply",
        # Starting the service, and a site-to-site tunnel's push or removal.
        "openvpn.start",
        "openvpn.tunnel",
        "wireguard.start",
        "wireguard.tunnel",
        # The packet filter itself, on the Services page.
        "pf.start",
    }
)
_RELOADS_THE_RULES_WITH_DNSMASQ = frozenset(
    {
        "dhcp.static_mapping",
        "distribution.create_dhcp_scope",
        "distribution.delete_dhcp_scope",
        "distribution.suppress_dhcp",
        "opnsense.dhcp.apply",
    }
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
# The same for the gateway pages' own writes (``direct.gateway.*``): a backup file, a
# firmware action, an IPsec reload and a rule set download are not in config.xml.
DIRECT_NOT_IN_CONFIG = frozenset(
    {
        "direct.gateway.backup",
        "direct.gateway.firmware",
        "direct.gateway.ipsec.apply",
        "direct.gateway.ids.rules_update",
    }
)
# FreeSDN's own texts (no device output): shown to the operator as they are.
_GUARD_ERRORS = (
    FirewallSavepointError,
    FirewallRollbackPending,
    FirewallLockoutReverted,
    FirewallRestoreFailed,
    FirewallRunsPreviousRules,
    FirewallLoadUnclear,
)
# 26.7: FreeSDN restored the whole config.xml from before the first staged
# write since the last load.
_EARLIER_WRITES_UNDONE = (
    "That also undid the staged {what} changes applied since the last load "
    "({count}); they are marked failed. Stage again the ones to keep, without the change "
    "that cuts FreeSDN off."
)
# Up to 26.1: OPNsense's timer puts back the Filter model only (filter rules and
# source NAT). It is not used with an alias or a port forward waiting (``own_guard``).
_EARLIER_RULES_ROLL_BACK = (
    "The rules it puts back are those from before the first staged change since the last "
    "load, so staged rule and source NAT changes applied since then are undone too."
)
# The cancel got no clear answer: whether the rules come back is not known.
_EARLIER_RULES_MAY_ROLL_BACK = (
    "If they come back, they are those from before the first staged change since the last "
    "load, so staged rule and source NAT changes applied since then are undone too."
)
_UNDONE_REASON = (
    "Undone: {loading} would have cut FreeSDN off, so FreeSDN put back the "
    "configuration from before the first staged change since the last load (history "
    "entry {backup_id}). This change is no longer on the firewall; stage it again to make it."
)
# 26.7: the same put-back took out the other configuration changes saved since.
_OTHERS_UNDONE = (
    "It also took out {count} other OPNsense changes saved since then (staged, or made on "
    "the gateway pages), marked failed too (a service that already loaded one runs it "
    "until its next reload)."
)
_ALSO_UNDONE_REASON = (
    "Undone: {loading} would have cut FreeSDN off, so FreeSDN put back the whole "
    "configuration from before the first staged change since the last load (history "
    "entry {backup_id}), saved before this change. This change is no longer in the "
    "firewall's configuration (a service that loaded it runs it until its next reload); "
    "stage or make it again to keep it."
)
# A change made on the gateway pages loads at once, and every staged change saved
# before it with it: without the configuration from before those, a load that cuts
# FreeSDN off cannot be put back.
_STAGED_WAITING = (
    "Staged {what} changes were applied on this firewall and are waiting to be loaded; "
    "this change would load them too. FreeSDN {why}, so it could not put the firewall "
    "back if they cut it off. Nothing was written. Load the staged changes first{where}, "
    "then make this change again."
)
# The same with somebody else's changes saved since: a put-back would drop those.
_OTHERS_SAVED_SINCE = (
    "Staged {what} changes were applied on this firewall and are waiting to be loaded; "
    "this change would load them too. If they cut FreeSDN off, it would put the firewall "
    "back to the configuration from before them, and {count} changes made outside FreeSDN "
    "were saved since. Nothing was written. Load the staged changes first{where}; that load "
    "keeps the others' changes. Then make this change again."
)
# After a load that cut FreeSDN off, without a way back (``refuse_after_a_lockout``).
_STAYED_OUT = (
    "A load of {what} changes cut FreeSDN off from this firewall, or may have, and what FreeSDN "
    "would put back now can hold what did that: another load can cut it off again. "
    "Nothing was written or loaded. Remove what cuts FreeSDN off in the OPNsense GUI, or "
    "make sure there that FreeSDN may get in. Then a person who may change the firewall resolves "
    "the alert about it on the Alerts page.{timer} {then}"
)
_BY_ITSELF = (
    " If FreeSDN was in again without anybody's help, nothing else is wrong: resolve the alert."
)
_THEN_AGAIN = "After that, make this change again."
_THEN_THE_LOAD = "After that, apply the load under Pending changes again."
# E503: the other service's load would start them with nothing to go back to.
RULES_WAIT = (
    "staged rule, alias and NAT changes were applied on this firewall and are waiting to "
    "be loaded; OPNsense reloads its firewall rules with this change, so it would start "
    "them too, without the check that FreeSDN still gets in"
)
# The outcomes after which the changes stay saved and do not run, or the firewall is not
# as it was: an alert says so until they run or are gone (``load_cut_off``).
LEFT_BEHIND = (LOAD_RUNS_PREVIOUS, LOAD_NOT_PUT_BACK, LOAD_NEWER_NOT_SAVED)
# After these a batch of changes stops: the newest configuration, what the next one would go
# back to, holds the change that cuts FreeSDN off, or OPNsense's timer is about to take it out,
# and every change after it.
STOPS_A_BATCH = (*LEFT_BEHIND, LOAD_ROLLS_BACK, LOAD_MAY_ROLL_BACK, OUTCOME_UNKNOWN)
# A staged load without it: it runs only when the operator says so.
_NO_WAY_BACK = (
    "FreeSDN does not find the configuration from before these changes (history entry "
    "{backup_id}) in the firewall's history, so it could not put the firewall back if they cut "
    "it off. Nothing was loaded. Load them only when you can reach the firewall another way, "
    "at its console for example."
)
# A staged load that starts what OPNsense's timer leaves, with no entry to go back to (E742).
_NO_ENTRY_KNOWN = (
    "FreeSDN does not know the configuration from before the alias and port forward changes "
    "that wait on this firewall, so it could not put the firewall back if they cut FreeSDN "
    "off, and it loaded nothing. The changes are saved but not active; apply them in the "
    "OPNsense GUI."
)
_HISTORY_UNREADABLE = "cannot read the firewall's configuration history"
_HISTORY_ENTRY_GONE = (
    "no longer finds the configuration from before them (history entry {backup_id}) in the "
    "firewall's history"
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


async def _records_of_the_box(db: Any, record_id: UUID) -> list[UUID]:
    """The ids FreeSDN keeps this OPNsense under: the gateway and its paired controller
    share one, and the same box can be there a second time (E532). A staged write
    applied through any of them waits on the one box, a removed record's too."""
    from sqlalchemy import select

    from app.models.core import Controller, Site
    from app.modules.firewall.models import GatewayConnection
    from app.services.vpn_orchestration import gateway_identity, side_identity

    boxes: dict[UUID, tuple[UUID, str | None]] = {}
    controllers = await db.execute(
        # freesdn:include-deleted -- only which box a record points at is read: what was
        # saved through a removed record is still on the box.
        select(Controller, Site.organization_id)
        .join(Site, Site.id == Controller.site_id)
        .where(Controller.controller_type == "opnsense")
        .execution_options(include_deleted=True)
    )
    for controller, org_id in controllers:
        boxes[controller.id] = (org_id, side_identity(controller))
    gateways = await db.execute(
        # freesdn:include-deleted -- as above.
        select(GatewayConnection)
        .where(GatewayConnection.vendor == "opnsense")
        .execution_options(include_deleted=True)
    )
    for gateway in gateways.scalars():
        boxes[gateway.id] = (gateway.org_id, gateway_identity(gateway))
    this = boxes.get(record_id)
    if this is None or this[1] is None:
        return [record_id]
    return [record for record, box in boxes.items() if box == this]


def _made_on_gateway(records: list[UUID]) -> Any:
    """The gateway pages' own writes on this gateway. Their rows have no controller
    (``GatewayService._gateway_write``) and name the gateway in the payload; staged
    writes on a gateway carry its id as the controller's, and a ``gateway_id`` in their
    payload is whatever the caller put there."""
    from sqlalchemy import and_

    from app.models.staging import AdapterPendingChange

    return and_(
        AdapterPendingChange.feature.startswith("direct.gateway."),
        AdapterPendingChange.payload["gateway_id"].astext.in_([str(r) for r in records]),
    )


def _writes_since_last_load(
    records: list[UUID], history: LoadHistory = FILTER_HISTORY
) -> list[Any]:
    """Where-clauses for the writes of ``history`` applied on this box (``records``:
    ``_records_of_the_box``) since its last successful load of that history (for the
    filter: rule, alias and NAT writes since a load of any of the three kinds). A change
    made on the gateway pages loads at once, and the staged writes saved before it with
    it, so one that was applied is such a load too (E208); an alias step that found the
    alias as asked loaded nothing, and one that cut FreeSDN off says so itself
    (``CUT_OFF_KEY``), whatever its row reads. An alias waits for a load that fills its
    table (``LoadHistory.tables``). A write known to be loaded otherwise is left out
    (``_settle_loaded``)."""
    from sqlalchemy import and_, or_

    from app.models.staging import AdapterPendingChange

    feature, applied_at = AdapterPendingChange.feature, AdapterPendingChange.applied_at
    last_load = _last_load(records, history, (*history.loads, *history.direct))
    last_fill = _last_load(records, history, history.tables)
    return [
        AdapterPendingChange.controller_id.in_(records),
        feature.in_(history.writes),
        AdapterPendingChange.status == "applied",
        applied_at.is_not(None),
        or_(
            and_(feature.not_in(history.tables), or_(last_load.is_(None), applied_at > last_load)),
            and_(feature.in_(history.tables), or_(last_fill.is_(None), applied_at > last_fill)),
        ),
        AdapterPendingChange.applied_response[LOADED_KEY].astext.is_(None),
    ]


def _last_load(records: list[UUID], history: LoadHistory, among: tuple[str, ...]) -> Any:
    """When the last successful load of ``history`` ``among`` these was, as a subquery."""
    from sqlalchemy import and_, func, or_, select

    from app.models.staging import AdapterPendingChange

    answer = AdapterPendingChange.applied_response
    return (
        select(func.max(AdapterPendingChange.applied_at))
        .where(
            or_(
                and_(
                    AdapterPendingChange.controller_id.in_(records),
                    AdapterPendingChange.feature.in_([f for f in history.loads if f in among]),
                ),
                and_(
                    AdapterPendingChange.feature.in_([f for f in history.direct if f in among]),
                    _made_on_gateway(records),
                    AdapterPendingChange.payload[CUT_OFF_KEY].astext.is_(None),
                    func.coalesce(answer["data"]["already_existed"].astext, "") != "true",
                    func.coalesce(answer["data"]["already_absent"].astext, "") != "true",
                    # A bulk change is recorded as applied whatever became of its
                    # rules: a load only when one of them, or its last load, took.
                    or_(
                        AdapterPendingChange.feature != _BULK_RULES,
                        answer["succeeded"].astext != "0",
                        answer["applied"].astext == "true",
                    ),
                ),
            ),
            AdapterPendingChange.status == "applied",
        )
        .scalar_subquery()
    )


async def _waiting_writes(db: Any, records: list[UUID], history: LoadHistory) -> list[Any]:
    """The writes of ``history`` that wait to be loaded, first one first: the staged ones,
    and those made on the gateway pages that cut FreeSDN off and were not put back."""
    from sqlalchemy import select

    from app.models.staging import AdapterPendingChange

    found = await db.execute(
        select(
            AdapterPendingChange.id,
            AdapterPendingChange.feature,
            AdapterPendingChange.operation,
            AdapterPendingChange.target_id,
            AdapterPendingChange.applied_at,
            AdapterPendingChange.applied_response,
        )
        .where(*_writes_since_last_load(records, history))
        .order_by(AdapterPendingChange.applied_at.asc())
    )
    waiting = [*found.all(), *await page_changes_waiting(db, records, history)]
    return sorted(waiting, key=lambda write: write.applied_at)


def _answer_of(write: Any) -> dict[str, Any]:
    return write.applied_response if isinstance(write.applied_response, dict) else {}


def _seconds_up(clock: Any) -> float | None:
    """How long the box has been up, from its own clock and boot time (``system_time``:
    ``Tue Dec 22 05:00:00 UTC 2026``, both in the same zone); None when unreadable."""
    if not isinstance(clock, dict):
        return None
    now, started = box_time(clock.get("datetime")), box_time(clock.get("boottime"))
    return (now - started).total_seconds() if now and started else None


async def _settle_loaded(
    db: Any, records: list[UUID], history: LoadHistory, client: Any
) -> list[Any]:
    """The writes of ``history`` that still wait, after the ones OPNsense in fact runs
    were marked so. A staged write waits for FreeSDN's own load, and a restart of the
    firewall or Apply in OPNsense loads it as well: counted as waiting for weeks, it
    sent a put-back to a configuration as old.

    Loaded is what was saved before the firewall last started, and what was saved up to
    a new rule that runs now (pf names a rule made through the API by its uuid), but for
    the alias tables. A box that does not say leaves them waiting, for the staged load to
    settle.

    None of that settles a change to the rules whose load cut FreeSDN off (E823). Switched
    off at the console to let FreeSDN in, the packet filter goes on listing its rules, and
    OPNsense's API does not say that it is off: such a rule counted as running safely, and
    the next reload, which switches the filter on again, was not asked about. It waits until
    it is gone, or until a load that starts it is kept (``settle``)."""
    waiting = await _waiting_writes(db, records, history)
    if not waiting:
        return []
    up: float | None = None
    running: set[str] = set()
    try:
        up = _seconds_up(await client.get_system_time())
        if history is FILTER_HISTORY:
            running = await client.running_rule_ids()
    except AdapterError as exc:
        logger.info("OPNsense: what runs could not be read (%s)", type(exc).__name__)
    now = datetime.now(UTC)
    rules_to = max(
        (
            write.applied_at
            for write in waiting
            if write.operation == "create" and _answer_of(write).get("uuid") in running
        ),
        default=None,
    )

    def _runs(write: Any) -> bool:
        if history is FILTER_HISTORY and is_cut_off(write):
            return False
        # A minute for the two clocks' own steps.
        if up is not None and (now - write.applied_at).total_seconds() > up + 60:
            return True
        return (
            rules_to is not None
            and write.applied_at <= rules_to
            and write.feature not in history.tables
        )

    loaded = [write for write in waiting if _runs(write)]
    if loaded:
        await _mark_loaded(db, loaded)
        left = [write for write in waiting if write not in loaded]
        await settle(db, records[0], history, left=left, client=client)
    elif any(is_cut_off(write) for write in waiting):
        await settle(db, records[0], history, client=client)
    else:
        return waiting
    return await _waiting_writes(db, records, history)


async def _mark_loaded(db: Any, writes: list[Any]) -> None:
    """Note on the staged ones of ``writes`` that they run, in a transaction of its own:
    true whatever becomes of the request's change. (The record of a change made at once
    goes with ``settle``.)"""
    from app.models.staging import AdapterPendingChange
    from app.services.device_writes import ledger_session

    async with ledger_session(db) as ledger:
        for write in writes:
            row = await ledger.get(AdapterPendingChange, write.id)
            if row is not None and CUT_OFF_KEY not in (row.payload or {}):
                row.applied_response = {**(row.applied_response or {}), LOADED_KEY: True}
        await ledger.commit()


async def _history_entries(client: Any) -> list[ConfigHistoryEntry]:
    """OPNsense's configuration history, newest first; [] when it cannot be read (the
    API key may not, or OPNsense answered with an error)."""
    try:
        return list(await client.config_history())
    except OPNsenseAPIError as exc:
        logger.warning("OPNsense: configuration history not readable (%s)", exc.status_code)
        return []


# How far a save's time in OPNsense's history may be from the time FreeSDN recorded the
# write that made it: the box answers right after it saves, and has its own clock.
_SAME_SAVE_SECONDS = 120.0


def _saved_before(
    write: Any, history: LoadHistory, entries: list[ConfigHistoryEntry]
) -> ConfigRestorePoint | None:
    """The history entry from just before ``write``, which recorded none (made before
    FreeSDN recorded them, or while the history was not readable; E532): the one older
    than the save of this kind about that time. With more than one, which of them it was is
    not known: the one older than the oldest of them, as a newer one can hold the write.
    None without such a save."""
    at = write.applied_at.timestamp()
    near = [
        index
        for index, entry in enumerate(entries)
        if entry.saved_at is not None
        and abs(entry.saved_at - at) <= _SAME_SAVE_SECONDS
        and entry.description.startswith(history.saved_as)
    ]
    if not near or near[-1] + 1 >= len(entries):
        return None
    return ConfigRestorePoint.from_backup_id(entries[near[-1] + 1].backup_id)


# How long before a write is recorded as applied it may have saved the configuration (it
# can make several saves, and a load follows some of them), and how far the two clocks,
# once set by the first staged write's own save, may still be apart.
_WRITE_SECONDS = 300.0
_CLOCK_SECONDS = 60.0


async def _freesdn_wrote(
    db: Any, records: list[UUID], since: datetime
) -> list[tuple[float, float, Counter[str] | None]]:
    """From when to when each write FreeSDN made on this box since ``since`` may have saved
    its configuration, by FreeSDN's clock, and how often where (None: made before FreeSDN
    noted that); whatever became of it, as one that failed may have saved. Not so the parts
    of a change to several devices that were closed before their turn."""
    from sqlalchemy import func, or_, select

    from app.adapters.apply_context import open_write_ledger
    from app.models.staging import AdapterPendingChange
    from app.services.adapter_staging import NEVER_SENT

    now_writing = open_write_ledger()
    open_id = now_writing.change_id if now_writing is not None else None
    ended = func.coalesce(AdapterPendingChange.applied_at, AdapterPendingChange.updated_at)
    noted = AdapterPendingChange.payload[SENT_TO_KEY]
    why_failed = func.coalesce(AdapterPendingChange.failure_reason, "")
    found = await db.execute(
        select(
            AdapterPendingChange.id,
            AdapterPendingChange.feature,
            AdapterPendingChange.created_at,
            ended,
            noted,
        ).where(
            or_(AdapterPendingChange.controller_id.in_(records), _made_on_gateway(records)),
            AdapterPendingChange.status.not_in(("pending", "discarded")),
            *(why_failed.not_like(f"{closed}%") for closed in NEVER_SENT),
            or_(
                ended >= since,
                AdapterPendingChange.id == open_id,
                noted["until"].astext >= since.astimezone(UTC).isoformat(),
            ),
        )
    )
    wrote = []
    for change_id, feature, started, recorded, sent_to in found.all():
        end = datetime.fromisoformat(sent_to["until"]) if sent_to else recorded
        paths = Counter(sent_to["paths"]) if sent_to else None
        if now_writing is not None and change_id == open_id:
            end, paths = datetime.now(UTC), Counter(now_writing.sent_to)
        # A write made at once is recorded when it begins.
        at_once = feature.startswith("direct.")
        start = started.timestamp() if at_once else end.timestamp() - _WRITE_SECONDS
        wrote.append((start, end.timestamp(), paths))
    return wrote


async def _others_changes_since(
    db: Any,
    records: list[UUID],
    first: Any,
    point: ConfigRestorePoint,
    entries: list[ConfigHistoryEntry],
) -> list[ConfigHistoryEntry]:
    """The saves since ``point`` FreeSDN did not make, newest first. ``point`` is the entry
    from before ``first``, so the save after it is that write's own: its user
    (``<user>@<address>``) is FreeSDN's, and its time tells the box's clock from FreeSDN's.
    A save as that user is FreeSDN's when it came through the API while FreeSDN was making
    a write, to where that write went and no more often: an admin can use the API key's
    user, from the same address."""
    later: list[ConfigHistoryEntry] = []
    for entry in entries:
        if entry.backup_id == point.backup_id:
            break
        later.append(entry)
    if not later:
        return []
    own = later[-1]
    ahead = (own.saved_at or 0.0) - first.applied_at.timestamp()
    wrote = sorted(await _freesdn_wrote(db, records, first.applied_at), key=lambda w: w[:2])
    latest = wrote[::-1]

    def _freesdns(entry: ConfigHistoryEntry, wrote: list[Any]) -> bool:
        if "@" not in own.username or entry.username != own.username or entry.saved_at is None:
            return False
        at = entry.saved_at - ahead
        if not entry.description.startswith("/api/"):
            return False
        path = entry.description.split(" ", 1)[0].split("?", 1)[0]
        then = [
            sent_to
            for start, end, sent_to in wrote
            if start - _CLOCK_SECONDS <= at <= end + _CLOCK_SECONDS
        ]
        for sent_to in then:
            if sent_to is not None and sent_to[path] > 0:
                sent_to[path] -= 1
                return True
        return None in then

    # The first save is the first write's. The others, newest first, go to the latest write
    # that can have made each: an earlier save may be an earlier write's only.
    _freesdns(own, wrote)
    return [
        entry
        for entry in saves_by_people(later)
        if entry is not own and not _freesdns(entry, latest)
    ]


async def others_since(
    db: Any, records: list[UUID], waiting: list[Any], history: LoadHistory, client: Any
) -> list[ConfigHistoryEntry]:
    """The saves others made since the first of the ``waiting`` staged writes: a load puts
    them into effect too. None when the history does not say."""
    if not waiting or client is None:
        return []
    entries = await _history_entries(client)
    point = ConfigRestorePoint.from_backup_id(_answer_of(waiting[0]).get(RESTORE_POINT_KEY))
    point = point or _saved_before(waiting[0], history, entries)
    if point is None or point.backup_id not in {entry.backup_id for entry in entries}:
        return []
    return await _others_changes_since(db, records, waiting[0], point, entries)


async def _first_waiting_at(db: Any, records: list[UUID], history: LoadHistory) -> datetime | None:
    waiting = await _waiting_writes(db, records, history)
    return waiting[0].applied_at if waiting else None


async def _mark_undone(
    db: Any,
    controller_id: UUID,
    restore_to: ConfigRestorePoint,
    history: LoadHistory = FILTER_HISTORY,
    since: datetime | None = None,
) -> int:
    """After FreeSDN put ``restore_to`` back (OPNsense 26.7: the whole config.xml),
    the staged writes of ``history`` applied from ``since`` on are no longer on the
    firewall, the ones a load started meanwhile included: mark them failed (the device
    does not have them) with what happened, so FreeSDN and the box agree. Committed with
    the load's own failure. ``since``: when the first write that waited was applied, which
    ``restore_to`` is from before."""
    from sqlalchemy import update

    from app.models.staging import AdapterPendingChange

    records = await _records_of_the_box(db, controller_id)
    since = since or await _first_waiting_at(db, records, history)
    if since is None:
        return 0
    result = await db.execute(
        update(AdapterPendingChange)
        .where(
            AdapterPendingChange.controller_id.in_(records),
            AdapterPendingChange.feature.in_(history.writes),
            AdapterPendingChange.status == "applied",
            AdapterPendingChange.applied_at >= since,
        )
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
    since: datetime | None = None,
) -> int:
    """The other staged configuration writes the same put-back took out: OPNsense
    26.7 restores the whole config.xml from before the first write of ``history``
    that waited (applied at ``since``), so every ``opnsense.*`` configuration write
    applied on this controller from that write on (the other load history's, DNS, DHCP,
    VPN, ...) is gone from it too, and every one made on the gateway pages since (E212).
    Mark them failed. Without ``since`` it runs before ``_mark_undone``, whose writes say
    when that first write was."""
    from sqlalchemy import and_, or_, update

    from app.models.staging import AdapterPendingChange

    records = await _records_of_the_box(db, controller_id)
    since = since or await _first_waiting_at(db, records, history)
    if since is None:
        return 0
    result = await db.execute(
        update(AdapterPendingChange)
        .where(
            or_(
                and_(
                    AdapterPendingChange.controller_id.in_(records),
                    AdapterPendingChange.feature.startswith("opnsense."),
                    AdapterPendingChange.feature.not_in((*history.writes, *NOT_IN_CONFIG)),
                ),
                and_(
                    AdapterPendingChange.feature.startswith("direct.gateway."),
                    AdapterPendingChange.feature.not_in(DIRECT_NOT_IN_CONFIG),
                    _made_on_gateway(records),
                ),
            ),
            AdapterPendingChange.status == "applied",
            AdapterPendingChange.applied_at >= since,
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
            "OPNsense controller %s: the put-back also undid %d other changes",
            controller_id,
            count,
        )
    return count


def _undone_text(history: LoadHistory, undone: int, others: int) -> str:
    """What a put-back took out besides the change that was loaded."""
    text = _EARLIER_WRITES_UNDONE.format(what=history.what, count=undone)
    return f"{text} {_OTHERS_UNDONE.format(count=others)}" if others else text


def _direct_history(feature: str) -> LoadHistory | None:
    """The history a gateway page's write (``GatewayService``'s ``feature``) loads."""
    recorded = f"direct.gateway.{feature}"
    return next((h for h in (FILTER_HISTORY, SHAPER_HISTORY) if recorded in h.direct), None)


def _needs_own_guard(waiting: list[Any]) -> bool:
    return any(write.feature in _NOT_TAKEN_BACK_BY_THE_TIMER for write in waiting)


async def hand_down_restore_point(
    db: Any, gateway_id: UUID, feature: str, adapter: Any, *, confirmed: bool | None = None
) -> None:
    """Before a change made on the gateway pages: give ``adapter`` the configuration
    from before the staged writes its load puts into effect too (E208).

    The change saves and loads at once, and took the newest history entry as what to
    put back. With staged writes applied and not loaded yet, that entry holds them: a
    staged rule that cuts FreeSDN off was put back with it, and FreeSDN stayed out.
    A staged load puts back the entry of the first of them; so does this one, also when
    that is an alias whose table it does not fill (``LoadHistory.tables``).

    Refused (409, nothing written) while such writes wait and OPNsense's history
    cannot be read, no longer holds that entry, or holds later changes FreeSDN did not
    make: a put-back would drop those. A first write whose entry is not known (none
    recorded, and none found: ``_saved_before``) leaves the newest entry as before: on
    OPNsense 26.7 a staged load refuses it for good, so a refusal here would have no way
    out. Others' changes are no reason to refuse for what a load left behind once that is
    settled (gone, or its alert resolved by a person): a put-back keeps them. Without its
    entry only what is known to be gone lets the change go back to the newest one.

    Nor is it made after a load that cut FreeSDN off, without a configuration to go back to
    that is known to let it in (:func:`refuse_after_a_lockout`).

    A change to another service that reloads the rules without the guard (E503) is
    refused while they wait, or asked about (``confirmed``: ``refuse_while_rules_wait``)."""
    history = _direct_history(feature)
    client = getattr(adapter, "client", None)
    if history is None:
        return await refuse_while_rules_wait(db, gateway_id, feature, client, confirmed)
    records = await _records_of_the_box(db, gateway_id)
    await refuse_after_a_lockout(db, gateway_id, records, history, client)
    waiting = await _settle_loaded(db, records, history, client)
    if not waiting:
        return
    point = ConfigRestorePoint.from_backup_id(_answer_of(waiting[0]).get(RESTORE_POINT_KEY))
    entries = await _history_entries(client)
    if point is None:
        point = _saved_before(waiting[0], history, entries)
        if point is None:
            return
    settled = all(is_settled(write) for write in waiting)
    others: list[ConfigHistoryEntry] = []
    if not entries:
        why = _HISTORY_UNREADABLE
    elif point.backup_id not in {entry.backup_id for entry in entries}:
        why = _HISTORY_ENTRY_GONE.format(backup_id=point.backup_id)
    elif (
        others := await _others_changes_since(db, records, waiting[0], point, entries)
    ) and not settled:
        where = await way_on(db, gateway_id, history, client, waiting)
        raise HTTPException(
            409,
            detail=_OTHERS_SAVED_SINCE.format(what=history.what, count=len(others), where=where),
        )
    else:
        newest = entries[0].backup_id
        adapter.staged_restore_to = replace(
            point,
            newest=newest,
            saved_since=newest if others else None,
            own_guard=_needs_own_guard(waiting),
        )
        return
    if all(is_gone(write) for write in waiting):
        return
    where = await way_on(db, gateway_id, history, client, waiting)
    raise HTTPException(409, detail=_STAGED_WAITING.format(what=history.what, why=why, where=where))


def started_service_feature(service: Any) -> str:
    """``why_rules_wait``'s name for a start or restart of ``service`` (an instance is
    listed as ``wireguard/<id>``)."""
    return f"{str(service or '').split('/', 1)[0].strip().lower()}.start"


@dataclass(frozen=True)
class RulesWait:
    """Why a change to another service is not made now (:func:`why_rules_wait`), and what to
    do first. ``held``: it would start changes FreeSDN found to cut it off, which a person on
    the gateway's page can say yes to. ``cut_off``: such changes are among those that wait,
    so a load of them is no way on. ``ends``: what ends that but for removing them. It comes
    last: the error of a VPN tunnel keeps 500 characters, and the way on has to be in them."""

    reason: str
    first: str
    held: bool = False
    cut_off: bool = False
    ends: str = ""

    @property
    def way_on(self) -> str:
        """What to do where nobody can be asked."""
        page = "make a change of this kind on the gateway's own page, where that can be confirmed"
        return f"{self.first}, or {page}{self.ends}" if self.held else self.first


async def why_rules_wait(db: Any, record_id: UUID, feature: str, client: Any) -> RulesWait | None:
    """Why a change to another service that makes OPNsense reload its firewall rules is
    not made now, and what clears it (E503): staged ones wait for their own load, and went
    live with it, without the lockout guard and still counted as waiting. None for any other
    change and with none waiting. ``client`` None: the box is not asked what runs already.

    Only for writes FreeSDN staged, and only while the staged load can clear them: 26.7
    refuses to load one whose restore point is not known, so there the change goes on as
    before. Not so when it would start one that cut FreeSDN off (``held``), as a restart
    does: also once a person resolved its alert, for as long as it is saved. A change to an
    alias counts for each of them, also where the reload leaves the contents of the tables as
    they are (``skip_alias``): port aliases and names are in the rules it loads."""
    if feature not in _RELOADS_THE_RULES | _RELOADS_THE_RULES_WITH_DNSMASQ:
        return None
    records = await _records_of_the_box(db, record_id)
    starts = await _waiting_writes(db, records, FILTER_HISTORY)
    held = await what_is_held(db, record_id, records, FILTER_HISTORY, starts)
    if (starts or held) and feature in _RELOADS_THE_RULES_WITH_DNSMASQ:
        if client is None or not (await client.dhcp_servers_26())["dnsmasq_on"]:
            return None
    if starts and client is not None:
        starts = await _settle_loaded(db, records, FILTER_HISTORY, client)
        held = await what_is_held(db, record_id, records, FILTER_HISTORY, starts)
    if not all(is_settled(write) for write in starts) and (
        _answer_of(starts[0]).get(RESTORE_POINT_KEY) is not None
        or (
            client is not None
            and _saved_before(starts[0], FILTER_HISTORY, await _history_entries(client)) is not None
        )
    ):
        unknown = [write for write in held if is_unknown(write)]
        where = await way_on(db, record_id, FILTER_HISTORY, client, [*starts, *unknown])
        first = f"load the staged changes first{where}"
        return RulesWait(RULES_WAIT, first, cut_off=bool(held))
    if not held:
        return None
    # FreeSDN stages none after a load that it could not put back. With nothing of its own
    # that waits there is none to stage.
    load = bool(starts) and await stage_the_load(db, record_id, FILTER_HISTORY, client)
    ends = what_ends_them(held, load=load) or (
        f"once they are corrected instead, {what_ends(held, load=load)} ends this"
    )
    return RulesWait(
        "OPNsense reloads its firewall rules with this change, so it would start saved changes "
        f"that cut FreeSDN off when they were loaded: {_named_held(held)}",
        "remove them first, on the firewall itself or with a staged delete",
        held=True,
        cut_off=True,
        ends=f" ({ends})",
    )


# What an action does with saved changes that do not run.
_STARTS_THEM = {
    "reboot": "A restart starts them",
    "halt": "Switched on again, the firewall starts with them",
    "firmware_update": "An update can restart the firewall, which starts them",
}


# How many of them a refusal names.
_NAMED_HELD = 3


async def held_back(db: Any, record_id: UUID, client: Any) -> list[Any]:
    """The saved changes on this firewall that FreeSDN found to cut it off, whether they run
    now (nothing was put back) or not: its next start puts them into effect."""
    records = await _records_of_the_box(db, record_id)
    held: list[Any] = []
    for history in (FILTER_HISTORY, SHAPER_HISTORY):
        waiting = await _settle_loaded(db, records, history, client)
        held += await what_is_held(db, record_id, records, history, waiting)
    return held


def _named_held(held: list[Any]) -> str:
    named = ", ".join(
        f"{write.feature} {write.operation} of {write.applied_at:%Y-%m-%d %H:%M} UTC"
        for write in held[:_NAMED_HELD]
    )
    more = f" and {len(held) - _NAMED_HELD} more" if len(held) > _NAMED_HELD else ""
    return f"{named}{more}"


def why_no_restart(held: list[Any], how: str, action: str = "reboot") -> str:
    """Why a firewall that holds these is not restarted (``action``), and ``how`` to go on."""
    ends = what_ends_them([write for write in held if is_unknown(write)])
    return (
        f"Loading saved changes on this firewall cut FreeSDN off: {_named_held(held)}. "
        f"{_STARTS_THEM[action]}, and FreeSDN would lose the firewall. "
        "Nothing was sent. Remove or change them first, on the firewall itself or with a staged "
        f"delete, {how}.{f' {_sentence(ends)}.' if ends else ''}"
    )


async def refuse_a_restart(
    db: Any, record_id: UUID, client: Any, confirmed: bool, action: str = "reboot"
) -> None:
    """Refuse (409 confirmation_required, nothing sent) to restart a firewall that holds
    changes FreeSDN found to cut it off (:func:`held_back`): it starts with them, also after
    a halt or an update (``action``). ``confirmed``: the operator read that and goes on all
    the same."""
    if not confirmed and (held := await held_back(db, record_id, client)):
        raise AdapterConfirmationRequiredError(
            why_no_restart(held, "or confirm that it may start them", action),
            adapter_id="opnsense",
        )


async def refuse_a_held_restart(db: Any, record_id: Any, adapter: Any) -> None:
    """Before the Devices page or a bulk job restarts the device behind the connected
    ``adapter``: an OPNsense that holds changes back is refused there
    (:class:`RestartHeldError`, nothing sent), as only the gateway's page can ask. They
    restarted it unasked, and it came up with the rule that cuts FreeSDN off.
    ``record_id``: its gateway or controller."""
    from app.adapters.opnsense.adapter import OPNsenseAdapter

    if isinstance(adapter, OPNsenseAdapter):
        if held := await held_back(db, UUID(str(record_id)), adapter.client):
            raise RestartHeldError(
                why_no_restart(
                    held, "or restart it from the gateway's own page, where that can be confirmed"
                )
            )


async def refuse_while_rules_wait(
    db: Any, record_id: UUID, feature: str, client: Any, confirmed: bool | None = None
) -> None:
    """Refuse (409, nothing sent) such a change (``why_rules_wait``). ``confirmed``: on the
    gateway's page, whether the operator accepts that it starts saved changes that cut
    FreeSDN off (asked there with 409 confirmation_required, as before a restart); None
    where nobody can be asked."""
    waits = await why_rules_wait(db, record_id, feature, client)
    if waits is None or (waits.held and confirmed):
        return
    if waits.held and confirmed is not None:
        raise AdapterConfirmationRequiredError(
            f"Nothing was sent: {waits.reason}. {_sentence(waits.first)}, or confirm that this "
            f"change may start them{waits.ends}.",
            adapter_id="opnsense",
        )
    again = "" if waits.held else ", then make this change again"
    raise HTTPException(
        409, detail=f"Nothing was sent: {waits.reason}. {_sentence(waits.way_on)}{again}."
    )


async def _goes_back_to_what_ran(
    db: Any, records: list[UUID], history: LoadHistory, client: Any, runs: set[str]
) -> bool:
    """Whether the next load goes back to a configuration FreeSDN got in with after a lockout
    (``runs``): to that entry, from before the first write that still waits, or to the save
    that made it the saved one again, when nobody saved anything since."""
    waiting = await _settle_loaded(db, records, history, client)
    entries = await _history_entries(client)
    if waiting:
        back_to = _answer_of(waiting[0]).get(RESTORE_POINT_KEY)
        entries = list(dropwhile(lambda entry: entry.backup_id != back_to, entries))
    if entries and entries[0].backup_id in runs:
        return True
    put_back = {f"{_PUT_BACK}/{backup_id}" for backup_id in runs}
    last = next(iter(saves_by_people(entries)), None)
    return last is not None and last.description.split(" ", 1)[0] in put_back


async def refuse_after_a_lockout(
    db: Any,
    record_id: UUID,
    records: list[UUID],
    history: LoadHistory,
    client: Any,
    then: str = _THEN_AGAIN,
) -> bool:
    """Refuse (409) a change or a load that goes through the guard after one from which
    FreeSDN did not get in again, or does not know whether it did (E876). The guard would put
    back the same configuration, with the saved change in it that cuts FreeSDN off: let in at
    the console, FreeSDN put itself out again, unasked. So it would after one that FreeSDN got
    in from, once it no longer goes back to what let it in then (E935): not asked without a
    ``client``. Until a person who may settle it resolves the alert; what they say is gone may
    be loaded then. Whether such an alert is there, when it is not refused."""
    held = await what_is_held(db, record_id, records, history, [])
    out = [write for write in held if stayed_out(write)]
    if held and not out and client is not None:
        runs = {backup_id for write in held for backup_id in write.applied_response[RUNS_KEY]}
        if not await _goes_back_to_what_ran(db, records, history, client, runs):
            out = held
    if out:
        timer = _BY_ITSELF if any(by_the_timer(write) for write in out) else ""
        raise HTTPException(
            409, detail=_STAYED_OUT.format(what=history.what, timer=timer, then=then)
        )
    return bool(held)


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:]


async def settle_direct_load(
    db: Any, gateway_id: UUID, feature: str, adapter: Any, result: Any
) -> Any:
    """After a change made on the gateway pages with staged writes waiting
    (``hand_down_restore_point``): ``result`` with what became of them.

    Loaded: they count as loaded, and the next change of the same request goes back
    to the newest entry. Put back: they are gone from the firewall, and so is every
    configuration write saved since: marked failed, in a transaction of its own (the
    request's is rolled back with the change's failure). Neither: the change's row keeps
    what the firewall holds and does not run, for the next load's way back, and an alert
    says so (``load_cut_off``)."""
    from app.services.device_writes import ledger_session

    history = _direct_history(feature)
    if history is None or not hasattr(adapter, "staged_restore_to"):
        return result
    code = getattr(result, "error_code", None)
    loaded = getattr(result, "success", None) is True
    point = getattr(adapter, "staged_restore_to", None)
    recorded = f"direct.gateway.{feature}"
    if loaded:
        answer = result.data if isinstance(result.data, dict) else {}
        if answer.get("already_existed") or answer.get("already_absent"):
            return result
    elif _left_to_the_timer(getattr(adapter, "client", None)):
        await load_cut_off(db, gateway_id, history, code, reply_text(result.error), [])
    elif code not in (LOAD_PUT_BACK, *LEFT_BEHIND) and not isinstance(point, ConfigRestorePoint):
        return result
    records = await _records_of_the_box(db, gateway_id)
    waiting = await _waiting_writes(db, records, history)
    if loaded:
        started = history.started_by(recorded, waiting)
        adapter.staged_restore_to = None
        if started:
            await _mark_loaded(db, started)
        left = [write for write in waiting if write not in started]
        every = history.loads_all(recorded)
        await settle(db, gateway_id, history, left=left, kept=True, all_runs=every)
        return result
    if code in LEFT_BEHIND:
        page = _page_change(recorded, adapter)
        text = reply_text(result.error)
        await load_cut_off(db, gateway_id, history, code, text, waiting, page)
        if code != LOAD_NOT_PUT_BACK:
            # What is saved needs a load of its own, once what cuts FreeSDN off is gone.
            await stage_the_load(db, gateway_id, history, getattr(adapter, "client", None))
        return result
    if not isinstance(point, ConfigRestorePoint):
        return result
    if code == LOAD_PUT_BACK:
        adapter.staged_restore_to = None
        since = waiting[0].applied_at if waiting else None
        async with ledger_session(db) as ledger:
            others = await _mark_also_undone(ledger, gateway_id, point, history, since)
            undone = await _mark_undone(ledger, gateway_id, point, history, since)
            await ledger.commit()
        await settle(db, gateway_id, history, left=[])
        said = _undone_text(history, undone, others)
    elif code == LOAD_MAY_ROLL_BACK:
        said = _EARLIER_RULES_MAY_ROLL_BACK
    elif code == LOAD_ROLLS_BACK:
        said = _EARLIER_RULES_ROLL_BACK
    else:
        return result
    return replace(result, error=f"{reply_text(result.error)} {said}")


def _left_to_the_timer(client: Any) -> bool:
    """Whether FreeSDN was out after the load, or got no answer to it, and OPNsense up to 26.1
    puts the rules back by itself (E875). That takes FreeSDN's own changes out again, so none
    is marked, and leaves in what others saved before them. Said once for each load: a later
    change over the same connection can fail before its own."""
    if getattr(client, "left_to_the_timer", False) is not True:
        return False
    client.left_to_the_timer = False
    return True


def _page_change(recorded: str, adapter: Any) -> PageChange | None:
    """The change this request is making at once, for the record of what its load left
    behind. None outside a recorded write (its row is what keeps the record)."""
    from app.services.adapter_staging import claimed_change_id

    change_id = claimed_change_id()
    if change_id is None:
        return None
    item = getattr(getattr(adapter, "client", None), "last_saved", None)
    return PageChange(
        change_id=change_id,
        feature=recorded,
        saved_at=getattr(adapter, "restore_point_at", None) or datetime.now(UTC),
        runs=getattr(adapter, "restore_point_used", None),
        item=item if isinstance(item, str) else None,
    )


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
    # Which of them wait no more after this service's loads (``LoadHistory.started_by``).
    LOAD: ClassVar[str] = "opnsense.firewall.apply"
    # The writes that waited before the load under way.
    _waiting: tuple[Any, ...] = ()

    async def _restore_point_for_load(
        self, controller_id: UUID, client: Any = None
    ) -> ConfigRestorePoint | None:
        """The configuration to put back if a staged load locks FreeSDN out: the
        history entry from before the first write applied since this box's last
        successful load. None when there is none (nothing waits, or the entry is not
        known). With ``client`` the box is asked first which writes run already, and
        whether others saved changes since that entry (``saved_since``), and there is no
        load after a lockout without a way back that is known to let FreeSDN in."""
        records = await _records_of_the_box(self.db, controller_id)
        if client is not None:
            await refuse_after_a_lockout(
                self.db, controller_id, records, self.HISTORY, client, _THEN_THE_LOAD
            )
        waiting = (
            await _waiting_writes(self.db, records, self.HISTORY)
            if client is None
            else await _settle_loaded(self.db, records, self.HISTORY, client)
        )
        self._waiting = tuple(waiting)
        if not waiting:
            return None
        point = ConfigRestorePoint.from_backup_id(_answer_of(waiting[0]).get(RESTORE_POINT_KEY))
        if client is None:
            return point
        entries = await _history_entries(client)
        point = point or _saved_before(waiting[0], self.HISTORY, entries)
        if point is None:
            return None
        point = replace(point, own_guard=_needs_own_guard(waiting))
        if point.backup_id not in {entry.backup_id for entry in entries}:
            return point
        others = await _others_changes_since(self.db, records, waiting[0], point, entries)
        newest = entries[0].backup_id
        return replace(point, saved_since=newest if others else None, newest=newest)

    async def _newest_with_none_waiting(
        self, controller_id: UUID, client: Any
    ) -> ConfigRestorePoint | None:
        """The configuration as it is now, when no staged write of ``HISTORY`` waits to be
        loaded: then it is also what runs. None with one waiting (it holds that write
        already), or without a readable history."""
        records = await _records_of_the_box(self.db, controller_id)
        if await _waiting_writes(self.db, records, self.HISTORY):
            return None
        return ConfigRestorePoint.from_backup_id(await _restore_point_before_write(client))

    async def _mark_undone(self, controller_id: UUID, restore_to: ConfigRestorePoint) -> int:
        since = self._waiting[0].applied_at if self._waiting else None
        return await _mark_undone(self.db, controller_id, restore_to, self.HISTORY, since)

    async def _mark_also_undone(self, controller_id: UUID, restore_to: ConfigRestorePoint) -> int:
        since = self._waiting[0].applied_at if self._waiting else None
        return await _mark_also_undone(self.db, controller_id, restore_to, self.HISTORY, since)

    async def ask_first(self, change: Any, confirmed: bool) -> None:
        """Before a staged load is applied: refused once (409 confirmation_required), still
        pending, when somebody saved changes it loads too after its note was written, or when
        the firewall no longer has the configuration to put back. Refused also ``confirmed``
        after a lockout without a way back that is known to let FreeSDN in."""
        if change.status != "pending" or change.feature not in self.HISTORY.loads:
            return
        records = await _records_of_the_box(self.db, change.controller_id)
        # First without the firewall, which FreeSDN may not reach.
        about_one = await refuse_after_a_lockout(
            self.db, change.controller_id, records, self.HISTORY, None, _THEN_THE_LOAD
        )
        if confirmed and not about_one:
            return
        ctrl = await self._resolve_controller_or_gateway(
            change.controller_id, change.organization_id
        )
        client = await self._get_client(ctrl)
        await refuse_after_a_lockout(
            self.db, change.controller_id, records, self.HISTORY, client, _THEN_THE_LOAD
        )
        if confirmed:
            return
        why = await newer_than_its_note(self.db, change, self.HISTORY, client)
        if why is None:
            point = await self._restore_point_for_load(change.controller_id, client)
            if point is not None and point.newest is None:
                why = _NO_WAY_BACK.format(backup_id=point.backup_id)
        if why:
            raise AdapterConfirmationRequiredError(why, adapter_id="opnsense")

    async def _save(self, change: Any, client: Any, write: Callable[[], Awaitable[Any]]) -> Any:
        """Make a staged write of ``HISTORY`` (``write_with_restore_point``). It is saved and
        does not run yet: the load that starts it is staged with it."""
        saved = await write_with_restore_point(client, write)
        if change.operation == "delete":
            # It may have taken out the change that cuts FreeSDN off.
            await settle(self.db, change.controller_id, self.HISTORY, client=client)
        await stage_the_load(self.db, change.controller_id, self.HISTORY, client)
        return saved

    async def _guarded_load(
        self,
        controller_id: UUID,
        load: Callable[[ConfigRestorePoint | None], Awaitable[Any]],
        client: Any = None,
    ) -> Any:
        """Run a staged load (filter, NAT or traffic shaper) with the configuration
        to put back: the entry of the first write of ``HISTORY`` applied since its
        last load. A guard failure becomes a 502 with FreeSDN's own text; after a
        put-back the writes it undid are marked failed, committed with the load's
        own failure. The put-back restores the whole config.xml, so the other staged
        configuration writes saved since are marked failed too. With changes FreeSDN did
        not make saved since, the client keeps the configuration and puts back only what
        runs (``saved_since``): the staged writes stay applied, and wait, marked so."""
        restore_to = await self._restore_point_for_load(controller_id, client)
        waiting = list(self._waiting)
        try:
            if restore_to is None and _needs_own_guard(waiting):
                # As on 26.7: up to 26.1 only the timer was left, which leaves these in.
                raise FirewallSavepointError(_NO_ENTRY_KNOWN)
            loaded = await load(restore_to)
            started = self.HISTORY.started_by(self.LOAD, waiting)
            left = [write for write in waiting if write not in started]
            every = self.HISTORY.loads_all(self.LOAD)
            await settle(self.db, controller_id, self.HISTORY, left=left, kept=True, all_runs=every)
            return loaded
        except _GUARD_ERRORS as exc:
            detail = str(exc)
            code = load_guard_code(exc)
            if code in LEFT_BEHIND or _left_to_the_timer(client):
                text = reply_text(detail)
                left = waiting if code in LEFT_BEHIND else []
                await load_cut_off(self.db, controller_id, self.HISTORY, code, text, left)
            if code in LEFT_BEHIND and code != LOAD_NOT_PUT_BACK:
                # They still need a load, once what cuts FreeSDN off is gone.
                await stage_the_load(self.db, controller_id, self.HISTORY, client)
            if restore_to is not None and isinstance(exc, FirewallLockoutReverted):
                # In a transaction of its own: before the rows are marked in this one.
                await settle(self.db, controller_id, self.HISTORY, left=[])
                others = await self._mark_also_undone(controller_id, restore_to)
                undone = await self._mark_undone(controller_id, restore_to)
                detail = f"{detail} {_undone_text(self.HISTORY, undone, others)}"
            elif restore_to is not None and isinstance(
                exc, (FirewallKeepUnknown, FirewallLoadStopped)
            ):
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
        # warm across paginated UI scrolls. The controller is resolved
        # first: that is the organization and site-grant check (E260).
        ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
        cached = _cache_get(controller_id, "list_rules")
        if cached is None:
            client = await self._get_client(ctrl)
            rules = await client.get_firewall_rules()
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
        ctrl = await self._resolve_controller_or_gateway(controller_id, organization_id)
        cached = _cache_get(controller_id, "list_aliases")
        if cached is None:
            client = await self._get_client(ctrl)
            aliases = await client.get_aliases()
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
                        f"OPNsense adapter has no method {method_name!r}; missing implementation"
                    ),
                )

            # Dispatch by feature/operation. Each call gets force=True
            # so the read-only gate lets the write through: the
            # operator already passed force=true at the apply
            # endpoint, which is the high-level dual-gate.
            #
            # target_id is REQUIRED for update/delete; without it
            # the OPNsense client would interpolate ``None`` into
            # the URL path. pfSense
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
                    return await self._save(c, client, lambda: method(payload, force=True))
                if c.operation == "update":
                    return await self._save(
                        c, client, lambda: method(target_id, payload, force=True)
                    )
                return await self._save(c, client, lambda: method(target_id, force=True))
            if c.feature == "opnsense.firewall.apply":
                # No payload, no target: just commit, the rules and the alias
                # tables: filter/apply does not fill the tables, and the alias
                # reconfigure loads the rules too, so it ran first and loaded
                # them with no way back (E208). The client loads both, the rules
                # under OPNsense's own timer where it has one (up to 26.1), as that
                # also works when FreeSDN stops in between, unless an alias or a port
                # forward waits, which it leaves (``own_guard``). Drop every cached
                # rule/alias listing for this controller so the next read sees the
                # freshly-applied ruleset.
                async def _load(restore_to: ConfigRestorePoint | None) -> Any:
                    if restore_to is None:
                        # An alias a NAT load counted as loaded still has its old table.
                        restore_to = await self._newest_with_none_waiting(c.controller_id, client)
                    return await method(force=True, restore_to=restore_to, aliases=True)

                try:
                    return await self._guarded_load(c.controller_id, _load, client)
                finally:
                    _cache_invalidate(c.controller_id)
            raise HTTPException(400, detail=f"unhandled feature={c.feature!r}")

        return _apply
