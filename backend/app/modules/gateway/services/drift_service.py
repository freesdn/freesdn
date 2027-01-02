# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Drift Detection Service
=======================================

Periodic comparison of canonical resource models against live
device state.  Creates DriftEvent records for mismatches.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from functools import partial
from typing import Any, TypeIs
from uuid import UUID

from sqlalchemy import ColumnElement, Select, and_, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters import io_policy
from app.adapters.openwrt.dhcp_scopes import usual_range
from app.adapters.vlan_tag import vlan_tag
from app.modules.firewall.gateway_tables import table_rows
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.adapter_helpers import build_adapter
from app.modules.gateway.models import (
    CanonicalDHCPScope,
    CanonicalDNSRecord,
    CanonicalVLAN,
    DistributionRecord,
    DistributionStatus,
    DriftEvent,
    DriftResolution,
    DriftSeverity,
    DriftType,
    ManagementState,
    NetworkRole,
    SiteRoleAssignment,
    SiteRoleMap,
    SuppressionRule,
)

logger = logging.getLogger(__name__)


_DriftKey = tuple[str, str, str, str]


def _drift_key(event: Any) -> _DriftKey:
    """What makes two drift events the same drift: the device, the kind and the
    resource, by its id, or by the message for a drift with no canonical resource
    (DHCP left on where a rule suppresses it names its interface there). For a DHCP range
    by both: the message names the two ranges, and another range by hand is news."""
    resource = str(event.resource_id) if event.resource_id else str(event.message)
    if _is_other_range(event) and event.resource_id:
        resource += f" {event.message}"
    return (str(event.device_id), str(event.drift_type), str(event.resource_type), resource)


def _missing_key(device_id: Any, resource_type: str, resource_id: Any) -> _DriftKey:
    """The key of "this resource is missing on the device" (``_drift_key``)."""
    return (str(device_id), str(DriftType.RESOURCE_MISSING), resource_type, str(resource_id))


def _still_there_key(device_id: Any, resource_type: str, resource_id: Any) -> _DriftKey:
    """The key of "the device still has what FreeSDN switched off" (``_drift_key``)."""
    return (str(device_id), str(DriftType.RESOURCE_ADDED), resource_type, str(resource_id))


def _switched_off_key(device_id: Any, resource_id: Any) -> _DriftKey:
    """The key of "this VLAN is there, switched off" (``_drift_key``)."""
    return (str(device_id), str(DriftType.RESOURCE_MODIFIED), "vlan", str(resource_id))


def _is_other_range(event: Any) -> bool:
    """Whether an event says that a DHCP scope hands out another range than the VLAN's."""
    return (
        str(event.drift_type) == str(DriftType.RESOURCE_MODIFIED)
        and event.resource_type == "dhcp_scope"
    )


class DriftEventNotFoundError(ValueError):
    """No such drift event. Every other ``ValueError`` of ``resolve_event`` refuses an
    event that is there."""


def _suppression_message(scope: dict[str, Any]) -> str:
    return f"DHCP still active on {scope.get('interface', '?')} despite suppression rule"


def _may_contact(gw: GatewayConnection | None) -> TypeIs[GatewayConnection]:
    """May a drift check open a connection to this gateway?

    Only a live, sync-enabled gateway whose shared reachability breaker is
    closed. The drift check used to load the brain by id alone, so a gateway
    whose polling an operator had PAUSED (sync_enabled=false, as on the
    2026-11 soak after the OPNsense incident), a soft-deleted one, or one the
    health poll had just found unreachable, was still contacted every 15
    minutes by up to four separate adapter sessions.
    """
    if gw is None or gw.deleted_at is not None or not gw.sync_enabled:
        return False
    from app.core.device_breaker import CLOSED, gateway_breaker, gateway_key

    if gateway_breaker.peek(gateway_key(gw.id)) != CLOSED:
        logger.info("Drift check skipped for gateway %s: polling paused by its breaker", gw.id)
        return False
    return True


_NO_BRAIN = "No gateway of this site has the brain role"
_BUSY = "FreeSDN is already talking to this gateway: try again in a minute"
_NOT_READABLE = "FreeSDN cannot read this from this type of gateway"
_NO_GATEWAY = "This is a network controller: FreeSDN compares VLANs on gateways only"
_NO_ANSWER = "The gateway did not answer"
#: How many VLANs one line of ``not_checked`` names.
_NAMED = 10


def _why_not_contacted(gw: GatewayConnection | None) -> str:
    """Why :func:`_may_contact` refused this gateway, for the operator (E446)."""
    if gw is None or gw.deleted_at is not None:
        return "The gateway was removed from FreeSDN"
    if not gw.sync_enabled:
        return "Sync is switched off for this gateway"
    return "The gateway did not answer lately: FreeSDN waits before it tries again"


def _why_unread(result: Any) -> str:
    """Why a read of the device failed, for the operator; its own words are in the log."""
    if getattr(result, "error_code", None) == "NOT_SUPPORTED":
        return _NOT_READABLE
    if io_policy.is_device_failure_text(getattr(result, "error", None)):
        return _NO_ANSWER
    return "The gateway refused the read"


def _why_failed(exc: Exception) -> str:
    if io_policy.is_device_failure(exc):
        return _NO_ANSWER
    return "The check failed: the server log has the reason"


def _scope_names(scope: dict[str, Any]) -> set[str]:
    """What a device's DHCP scope's interface goes by: its ``interface`` and, where
    the adapter lists them, its ``names``. On OPNsense 26.x a scope sits on an
    assigned interface (``opt1``) while the distribution engine and a suppression
    rule may call it ``vlan<tag>``; the adapter lists both."""
    names = {str(name) for name in scope.get("names") or [] if name}
    if scope.get("interface"):
        names.add(str(scope["interface"]))
    return names


_Span = tuple[ipaddress.IPv4Address, ipaddress.IPv4Address]


def _addresses(start: Any, end: Any) -> _Span | None:
    """A DHCP range's first and last address; None where it cannot be read."""
    try:
        return ipaddress.IPv4Address(start or ""), ipaddress.IPv4Address(end or "")
    except ValueError:
        return None


def _other_ranges(
    there: list[dict[str, Any]],
    start: str,
    end: str,
    *,
    records: Sequence[tuple[str, str]] = (),
    openwrt_net: str | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """The ranges the scopes ``there`` hand out on a VLAN's interface beside ``start`` to
    ``end``, and whether every range could be read. One that could not is not known: it was
    taken for the VLAN's, and closed the event of a range changed by hand. So did any other
    range beside the VLAN's own. ``records``: the ranges of all the VLAN's scope records,
    which may be there together. ``openwrt_net``: the VLAN's network on OpenWrt, whose
    adapter leaves its first address to the router."""

    def as_sent(first: str, last: str) -> set[_Span]:
        span = _addresses(first, last)
        if span is None:
            return set()
        with contextlib.suppress(ValueError):
            if openwrt_net and span[0] in (net := ipaddress.IPv4Network(openwrt_net, strict=False)):
                return {span, (max(span[0], net.network_address + 2), span[1])}
        return {span}

    wanted = as_sent(start, end)
    if not wanted:
        return [], False
    handed = [
        (scope.get("interface"), _addresses(*span))
        for scope in there
        for span in (
            (scope.get("range_start"), scope.get("range_end")),
            *(scope.get("more_ranges") or []),
        )
    ]
    # The same tag on another interface of the device can be another segment's.
    if own := {interface for interface, has in handed if has in wanted}:
        handed = [(interface, has) for interface, has in handed if interface in own]
        wanted = wanted.union(*(as_sent(*span) for span in records))
    others = {has: interface for interface, has in handed if has and has not in wanted}
    return [
        {"interface": others[has], "range_start": str(has[0]), "range_end": str(has[1])}
        for has in sorted(others)
    ], all(has for _, has in handed)


def _answers_dhcp(scope: dict[str, Any]) -> bool:
    """Whether a DHCP server runs on a device scope's interface at all, which a
    suppression rule keeps off: the row's ``answers`` where the adapter tells it apart
    from ``enabled`` (OpenWrt: a section serving static hosts only hands out no range
    but still answers them), else ``enabled``. Read as off, a limb's static-only server
    hid a suppression breach."""
    answers = scope.get("answers")
    return bool(scope.get("enabled") if answers is None else answers)


@asynccontextmanager
async def _contact(
    gw: GatewayConnection,
    adapter: Any,
    holder: str,
    *,
    by_user: bool = False,
    limit: float | None = None,
) -> AsyncIterator[Any]:
    """``adapter`` connected, or ``None`` while another poller holds the device.

    Takes the device's slot first (one request group per device across every
    poller), so a drift read never lands on a firewall that the full sync, the
    health poll, a config backup or a UI read is already talking to. A busy
    device is simply checked on the next 15-minute run.

    ``by_user``: a step an operator started has no next run, so it waits for its turn as
    a page's read does (E1490). ``limit``: the seconds the device gets, once connected to.
    """
    from app.core.config import settings
    from app.core.device_slot import API_TTL_SECONDS, SHARED, device_slots, gateway_slot_key

    key = gateway_slot_key(gw)
    if by_user:
        wait = float(settings.DEVICE_UI_READ_MAX_WAIT_SECONDS)
        lease = await device_slots.acquire(key, holder, mode=SHARED, wait=wait, ttl=API_TTL_SECONDS)
    else:
        lease = await device_slots.acquire(key, holder)
    if lease is None:
        logger.info(
            "%s skipped for gateway %s: %s", holder, gw.id, await device_slots.abusy_reason(key)
        )
        yield None
        return
    try:
        async with asyncio.timeout(limit), adapter:
            yield adapter
    finally:
        await device_slots.arelease(lease)


async def _end_read_transaction(db: AsyncSession) -> None:
    """Close the read transaction before a gateway is contacted.

    Each check reads the database, then the device, then builds events that
    are written at the end of the run. A slow firewall used to hold the
    transaction from the first read open across every device read (and,
    behind PgBouncer, a server connection). Nothing is pending at this point
    in a drift run; a session with unflushed changes is left alone.
    """
    in_transaction = getattr(db, "in_transaction", None)
    if in_transaction is None or not in_transaction():
        return
    if db.new or db.dirty or db.deleted:
        return
    await db.commit()


def _site_vlans(role_map: SiteRoleMap, *states: ManagementState) -> Select[CanonicalVLAN]:
    """The VLANs of the map's site in one of these states (org-scoped)."""
    return select(CanonicalVLAN).where(
        CanonicalVLAN.organization_id == role_map.organization_id,
        CanonicalVLAN.site_id == role_map.site_id,
        CanonicalVLAN.deleted_at.is_(None),
        CanonicalVLAN.management_state.in_(states),
    )


def _managed_vlans(role_map: SiteRoleMap) -> Select[CanonicalVLAN]:
    """The VLANs FreeSDN keeps in line. One an import took over from the brain is one of
    them: it is distributed like any other, and no check ever looked at it (E1488)."""
    return _site_vlans(role_map, ManagementState.MANAGED, ManagementState.ADOPTED)


def _named(vlans: Sequence[CanonicalVLAN]) -> str:
    named = ", ".join(f"{v.vlan_id} ({v.name})" for v in vlans[:_NAMED])
    return named + (f" and {len(vlans) - _NAMED} more" if len(vlans) > _NAMED else "")


def _only_monitored(vlans: Sequence[CanonicalVLAN]) -> str:
    """Why these VLANs were not compared, for the operator."""
    return f"FreeSDN only monitors VLAN {_named(vlans)} and does not compare it with the gateway"


class DriftService:
    """Detects and manages configuration drift."""

    def __init__(self, db: AsyncSession):
        self.db = db
        # The drifts this run looked for and did not find: the device has the resource.
        self._cleared: set[_DriftKey] = set()
        # The devices whose DHCP servers this run read: a server a rule keeps off that
        # is not among its events is off, or gone.
        self._dhcp_read: set[str] = set()
        # The DHCP scopes, by device and record, whose ranges this run read, all of them: one
        # that is not among its events with another range hands out the VLAN's, or none.
        self._ranges_read: set[tuple[str, str]] = set()
        # What the last ``check_site`` could not compare, and why: no events meant "no
        # drift" just the same when nothing had been read at all (E446).
        self.not_checked: list[dict[str, Any]] = []

    def _skipped(
        self, kind: str, reason: str, *, device_id: UUID | None = None, gw: Any = None
    ) -> list[DriftEvent]:
        """Note that ``kind`` (a drift event's ``resource_type``) was not compared on a
        device, and why. Answers the check's events: none."""
        self.not_checked.append(
            {
                "device_id": device_id,
                "device": getattr(gw, "name", None),
                "kind": kind,
                "reason": reason,
            }
        )
        return []

    async def _end_read_transaction(self) -> None:
        await _end_read_transaction(self.db)

    # ── Check ────────────────────────────────────────────────────────────

    async def check_site(
        self,
        site_id: UUID,
        *,
        org_id: UUID | None = None,
    ) -> list[DriftEvent]:
        """Run a drift check for *site_id*.

        Compares canonical models against device state and
        stores any resulting DriftEvent rows. ``not_checked`` says what this run
        could not compare.
        """
        from sqlalchemy.orm import selectinload

        # Before the role map: a site whose role map was removed keeps its open events.
        await self.close_obsolete_events(site_id=site_id)

        q = (
            select(SiteRoleMap)
            .options(selectinload(SiteRoleMap.assignments))
            .where(SiteRoleMap.site_id == site_id)
        )
        if org_id is not None:
            q = q.where(SiteRoleMap.organization_id == org_id)
        result = await self.db.execute(q)
        role_map = result.scalar_one_or_none()
        self.not_checked = []
        if not role_map:
            for kind in ("vlan", "dhcp_scope", "dns_record", "dhcp"):
                self._skipped(kind, "This site has no role map: no gateway has a role in it")
            return []

        events: list[DriftEvent] = []
        self._cleared = set()
        self._dhcp_read = set()
        self._ranges_read = set()
        events.extend(await self._check_brain_vlans(role_map))
        events.extend(await self._check_limb_vlans(role_map))
        events.extend(await self._check_brain_dhcp(role_map))
        events.extend(await self._check_brain_dns(role_map))
        events.extend(await self._check_suppressions(role_map))

        # The same drift seen again stays one event: every run of the 15-minute beat
        # used to add another copy of a resource that was still missing. That holds for
        # one the operator ignored or accepted too: it came back as a new event on the
        # next run (E114). Once a run finds the resource on the device again that
        # answer is used up, and the next time it is missing is news. One nobody answered
        # is over then too: it stayed open for good, and the page went on calling a VLAN
        # missing that was back (E1489).
        found = {_drift_key(ev) for ev in events}
        self._cleared -= found
        if events or self._cleared or self._dhcp_read:
            standing = await self.db.execute(
                select(
                    DriftEvent.id,
                    DriftEvent.device_id,
                    DriftEvent.drift_type,
                    DriftEvent.resource_type,
                    DriftEvent.resource_id,
                    DriftEvent.message,
                    DriftEvent.resolution,
                ).where(
                    DriftEvent.site_id == role_map.site_id,
                    DriftEvent.resolution.in_(
                        (
                            DriftResolution.PENDING,
                            DriftResolution.IGNORED,
                            DriftResolution.ACCEPTED,
                        )
                    ),
                )
            )
            rows = standing.all()
            over = [
                row.id
                for row in rows
                if _drift_key(row) in self._cleared
                or (
                    row.drift_type == DriftType.SUPPRESSION_VIOLATED
                    and str(row.device_id) in self._dhcp_read
                    and _drift_key(row) not in found
                )
                or (
                    _is_other_range(row)
                    and (str(row.device_id), str(row.resource_id)) in self._ranges_read
                    and _drift_key(row) not in found
                )
            ]
            if over:
                await self.db.execute(
                    update(DriftEvent)
                    .where(DriftEvent.id.in_(over))
                    .values(
                        resolution=DriftResolution.AUTO_FIXED,
                        # An answered one keeps the time of its answer.
                        resolved_at=func.coalesce(DriftEvent.resolved_at, datetime.now(UTC)),
                    )
                    .execution_options(synchronize_session=False)
                )
            seen = {_drift_key(row) for row in rows}
            fresh: list[DriftEvent] = []
            for ev in events:
                key = _drift_key(ev)
                if key not in seen:
                    seen.add(key)
                    fresh.append(ev)
            events = fresh

        # Persist
        for ev in events:
            self.db.add(ev)
        if events:
            await self.db.flush()

        return events

    async def close_obsolete_events(self, *, site_id: UUID | None = None) -> int:
        """Close the open events about a canonical resource that is gone: a deleted
        VLAN, a DHCP scope that was removed or whose VLAN was deleted, a DNS record
        that was removed. They stayed open for good (the lab FreeSDN held 13 for two
        deleted VLANs): no check sees them again and nothing can fix them. So do those
        about a gateway that was deleted (E120), and about a scope once DHCP was switched:
        it is missing only with DHCP on, and left over only with it off (E647). Returns how
        many were closed;
        ``site_id`` limits it to one site."""
        live_vlans = select(CanonicalVLAN.id).where(CanonicalVLAN.deleted_at.is_(None))

        def of_no_vlan_with_dhcp(on: bool) -> ColumnElement[bool]:
            """A DHCP event names a scope record or, for a range on the VLAN itself, the
            VLAN (``_check_brain_dhcp``)."""
            vlans = live_vlans.where(CanonicalVLAN.dhcp_enabled.is_(on))
            scopes = select(CanonicalDHCPScope.id).where(CanonicalDHCPScope.vlan_id.in_(vlans))
            return and_(DriftEvent.resource_id.not_in(vlans), DriftEvent.resource_id.not_in(scopes))

        left_over = DriftEvent.drift_type == DriftType.RESOURCE_ADDED
        live_records = select(CanonicalDNSRecord.id)
        deleted_gateways = select(GatewayConnection.id).where(
            GatewayConnection.deleted_at.is_not(None)
        )
        gone = or_(
            and_(DriftEvent.resource_type == "vlan", DriftEvent.resource_id.not_in(live_vlans)),
            and_(
                DriftEvent.resource_type == "dhcp_scope",
                or_(
                    and_(left_over, of_no_vlan_with_dhcp(on=False)),
                    and_(~left_over, of_no_vlan_with_dhcp(on=True)),
                ),
            ),
            and_(
                DriftEvent.resource_type == "dns_record",
                DriftEvent.resource_id.not_in(live_records),
            ),
        )
        stmt = (
            update(DriftEvent)
            .where(
                DriftEvent.resolution == DriftResolution.PENDING,
                or_(
                    and_(DriftEvent.resource_id.is_not(None), gone),
                    DriftEvent.device_id.in_(deleted_gateways),
                ),
            )
            .values(resolution=DriftResolution.OBSOLETE, resolved_at=datetime.now(UTC))
            .execution_options(synchronize_session=False)
        )
        if site_id is not None:
            stmt = stmt.where(DriftEvent.site_id == site_id)
        result = await self.db.execute(stmt)
        closed = int(getattr(result, "rowcount", 0) or 0)
        if closed:
            logger.info("Closed %d drift event(s) about resources that are gone", closed)
        return closed

    async def _check_brain_vlans(self, role_map: SiteRoleMap) -> list[DriftEvent]:
        """Compare canonical VLANs against what the brain device reports."""
        brain, gw = await self._get_brain_gw(role_map)
        if not brain:
            return self._skipped("vlan", _NO_BRAIN)

        # Load canonical VLANs for this site (org-scoped for defense-in-depth)
        cv_result = await self.db.execute(_managed_vlans(role_map))
        canonical_vlans = list(cv_result.scalars().all())
        skipped = partial(self._skipped, "vlan", device_id=brain.gateway_id, gw=gw)
        monitored = await self.db.execute(
            _site_vlans(role_map, ManagementState.MONITORED).order_by(CanonicalVLAN.vlan_id)
        )
        if left_out := list(monitored.scalars().all()):
            skipped(_only_monitored(left_out))
        if not canonical_vlans:
            return []
        if not _may_contact(gw):
            return skipped(_why_not_contacted(gw))

        return await self._compare_vlans(gw, canonical_vlans, "brain")

    async def _check_limb_vlans(self, role_map: SiteRoleMap) -> list[DriftEvent]:
        """Compare the VLANs FreeSDN put on the site's other gateways with what these have.

        Only the brain was read: a VLAN taken off a second firewall by hand made no event,
        and the check answered that there is no drift (E1538). A limb is asked for the VLANs
        whose last distribution ended well and had a step there. One that failed, or was
        undone, says so itself on the distribution page."""
        limbs = [a for a in role_map.assignments if a.role == NetworkRole.LIMB]
        if not limbs:
            return []
        vlans = (await self.db.execute(_managed_vlans(role_map))).scalars().all()
        runs = await self.db.execute(
            select(
                DistributionRecord.resource_id,
                DistributionRecord.status,
                DistributionRecord.step_results,
            )
            .where(
                DistributionRecord.site_id == role_map.site_id,
                DistributionRecord.resource_type == "vlan",
                DistributionRecord.resource_id.in_([v.id for v in vlans]),
            )
            .distinct(DistributionRecord.resource_id)
            .order_by(DistributionRecord.resource_id, DistributionRecord.created_at.desc())
        )
        put_on: dict[str, set[UUID]] = {}
        for vlan_id, status, steps in runs.all():
            if status != DistributionStatus.COMPLETED:
                continue
            for step in steps or []:
                if step.get("action") == "create_vlan" and step.get("status") == "success":
                    put_on.setdefault(str(step.get("device_id")), set()).add(vlan_id)

        events: list[DriftEvent] = []
        for limb in limbs:
            device_id = limb.gateway_id or limb.controller_id
            wanted = [v for v in vlans if v.id in put_on.get(str(device_id), ())]
            if not wanted:
                continue
            if limb.gateway_id is None:
                self._skipped("vlan", _NO_GATEWAY, device_id=device_id)
                continue
            # freesdn:include-deleted: a removed one is named as such, and not contacted.
            gw = await self.db.get(GatewayConnection, limb.gateway_id, populate_existing=True)
            if _may_contact(gw):
                events.extend(await self._compare_vlans(gw, wanted, "limb"))
            else:
                self._skipped("vlan", _why_not_contacted(gw), device_id=device_id, gw=gw)
        return events

    async def _compare_vlans(
        self, gw: GatewayConnection, canonical_vlans: Sequence[CanonicalVLAN], role: str
    ) -> list[DriftEvent]:
        """An event for each of these VLANs that the gateway does not have, or has
        switched off."""
        skipped = partial(self._skipped, "vlan", device_id=gw.id, gw=gw)
        events: list[DriftEvent] = []
        await self._end_read_transaction()
        adapter = build_adapter(gw)
        try:
            async with _contact(gw, adapter, "drift check (VLANs)") as adapter:
                if adapter is None:
                    return skipped(_BUSY)
                vlan_result = await adapter.get_vlan_devices()
                if not vlan_result.success:
                    logger.warning(
                        "Could not probe VLANs on %s %s: %s",
                        role,
                        gw.id,
                        vlan_result.error,
                    )
                    return skipped(_why_unread(vlan_result))
                # OPNsense answers {"vlans": [{"tag": ...}]}; MikroTik and OpenWrt
                # a list of rows with "vlan_id". Read as OPNsense's alone, a
                # MikroTik or OpenWrt brain raised "'list' object has no attribute
                # 'get'", which was logged and answered with no events at all
                # (lab, 2026-12-09): a VLAN removed by hand went unseen.
                # By tag, whether one of its interfaces is on. Only RouterOS tells.
                device_tags: dict[int, bool] = {}
                for v in table_rows(vlan_result.data, "vlans"):
                    tag = vlan_tag(v.get("tag")) or vlan_tag(v.get("vlan_id"))
                    if tag is not None:
                        on = v.get("disabled") is not True
                        device_tags[tag] = device_tags.get(tag, False) or on

                for cv in canonical_vlans:
                    if (on_device := device_tags.get(cv.vlan_id)) is not None:
                        self._cleared.add(_missing_key(gw.id, "vlan", cv.id))
                    if on_device:
                        self._cleared.add(_switched_off_key(gw.id, cv.id))
                        continue
                    common = {
                        "organization_id": cv.organization_id,
                        "site_id": cv.site_id,
                        "device_id": gw.id,
                        "resource_type": "vlan",
                        "resource_id": cv.id,
                        "severity": DriftSeverity.CRITICAL,
                        "expected_value": {
                            "vlan_id": cv.vlan_id,
                            "name": cv.name,
                            "subnet": cv.subnet,
                        },
                    }
                    if on_device is None:
                        events.append(
                            DriftEvent(
                                **common,
                                drift_type=DriftType.RESOURCE_MISSING,
                                actual_value=None,
                                message=f"VLAN {cv.vlan_id} ({cv.name}) missing on {role} device",
                            )
                        )
                    else:
                        events.append(
                            DriftEvent(
                                **common,
                                drift_type=DriftType.RESOURCE_MODIFIED,
                                actual_value={"vlan_id": cv.vlan_id, "disabled": True},
                                message=(
                                    f"VLAN {cv.vlan_id} ({cv.name}) is switched off on the "
                                    f"{role} device: switch it on there"
                                ),
                            )
                        )
        except Exception as exc:
            logger.warning("Drift check failed for %s %s: %s", role, gw.id, exc)
            skipped(_why_failed(exc))

        return events

    async def _get_brain_gw(
        self,
        role_map: SiteRoleMap,
    ) -> tuple[SiteRoleAssignment | None, GatewayConnection | None]:
        """Helper: find the brain assignment and its GatewayConnection. The caller asks
        ``_may_contact`` before it opens a connection to it."""
        brain = next(
            (a for a in role_map.assignments if a.role == NetworkRole.BRAIN),
            None,
        )
        if not brain:
            return None, None
        gw_result = await self.db.execute(
            select(GatewayConnection).where(GatewayConnection.id == brain.gateway_id)
        )
        return brain, gw_result.scalar_one_or_none()

    async def _check_brain_dhcp(self, role_map: SiteRoleMap) -> list[DriftEvent]:
        """Compare canonical DHCP scopes against brain device state."""
        brain, gw = await self._get_brain_gw(role_map)
        if not brain:
            return self._skipped("dhcp_scope", _NO_BRAIN)

        # Load canonical DHCP scopes for this site (org-scoped)
        scope_result = await self.db.execute(
            select(CanonicalDHCPScope).where(
                CanonicalDHCPScope.organization_id == role_map.organization_id,
                CanonicalDHCPScope.site_id == role_map.site_id,
            )
        )
        canonical_scopes = list(scope_result.scalars().all())
        # Their VLANs in one query (avoid N+1), and the VLANs with a range and no scope: one
        # made with a range has a scope record, one given its range later (PATCH) or by a
        # template has it on the VLAN alone. Those were not looked at, and nothing said so.
        # With DHCP off, a VLAN that has neither is the gateway's own business (an import
        # does not know its DHCP). With DHCP on, OpenWrt gives it its usual range, once it is
        # distributed there: an import before 27.01 stored DHCP as on for VLANs whose DHCP it
        # had not read. To any other gateway such a VLAN is not distributed (``_dhcp_answers``).
        scoped = {cs.vlan_id for cs in canonical_scopes}
        compared = [
            CanonicalVLAN.id.in_(scoped),
            and_(CanonicalVLAN.dhcp_range_start != "", CanonicalVLAN.dhcp_range_end != ""),
        ]
        if gw is not None and gw.vendor == "openwrt":
            step = {"action": "create_dhcp_scope", "status": "success", "device_id": str(gw.id)}
            distributed = select(DistributionRecord.resource_id).where(
                DistributionRecord.site_id == role_map.site_id,
                DistributionRecord.resource_type == "vlan",
                DistributionRecord.step_results.contains([step]),
            )
            compared.append(
                and_(CanonicalVLAN.dhcp_enabled.is_(True), CanonicalVLAN.id.in_(distributed))
            )
        vlan_result = await self.db.execute(_managed_vlans(role_map).where(or_(*compared)))
        vlans = list(vlan_result.scalars().all())
        if not canonical_scopes and not vlans:
            return []
        skipped = partial(self._skipped, "dhcp_scope", device_id=brain.gateway_id, gw=gw)
        if not _may_contact(gw):
            return skipped(_why_not_contacted(gw))
        vlan_map: dict[UUID, CanonicalVLAN] = {v.id: v for v in vlans}

        events: list[DriftEvent] = []
        await self._end_read_transaction()
        adapter = build_adapter(gw)
        try:
            async with _contact(gw, adapter, "drift check (DHCP)") as adapter:
                if adapter is None:
                    return skipped(_BUSY)
                if not hasattr(adapter, "get_dhcp_leases"):
                    return skipped(_NOT_READABLE)
                leases_result = await adapter.get_dhcp_leases()
                if not leases_result.success:
                    logger.warning(
                        "Could not probe DHCP on brain %s: %s",
                        gw.id,
                        leases_result.error,
                    )
                    return skipped(_why_unread(leases_result))

                # The brain's DHCP scopes. Every adapter "has" get_dhcp_scopes (the
                # base adapter answers NOT_SUPPORTED), so only a read that succeeded
                # is compared. It used to compare only when some scope was listed: a
                # brain whose one scope was deleted listed none and went unseen.
                scopes_result = await adapter.get_dhcp_scopes()
                if not scopes_result.success:
                    return skipped(_why_unread(scopes_result))
                serving: dict[str, list[dict[str, Any]]] = {}
                # A server that runs for its static hosts only was "missing" (OpenWrt), or
                # one whose range could not be read, on every check (MikroTik).
                static_only: dict[str, list[dict[str, Any]]] = {}
                for s in table_rows(scopes_result.data or {}, "scopes"):
                    if _answers_dhcp(s):
                        for name in _scope_names(s):
                            by_name = serving if s.get("enabled") else static_only
                            by_name.setdefault(name, []).append(s)

                # Each canonical scope has a matching device scope, or none with DHCP off:
                # that one was reported as missing (E647).
                wanted: list[tuple[Any, CanonicalVLAN, str, str]] = [
                    (cs, vlan_map[cs.vlan_id], cs.range_start, cs.range_end)
                    for cs in canonical_scopes
                    if cs.vlan_id in vlan_map
                ]
                usual: set[UUID] = set()  # the VLANs that get OpenWrt's usual range
                for v in vlans:
                    if v.id in scoped:
                        continue
                    first, last = v.dhcp_range_start, v.dhcp_range_end
                    if not (first and last):
                        first, last = usual_range(v.subnet)
                        usual.add(v.id)
                    wanted.append((v, v, first or "", last or ""))
                unread: list[CanonicalVLAN] = []
                for cs, vlan, range_start, range_end in wanted:
                    expected_iface = f"vlan{vlan.vlan_id}"
                    there = serving.get(expected_iface)
                    static = None if there else static_only.get(expected_iface)
                    others, read = (
                        _other_ranges(
                            there,
                            range_start,
                            range_end,
                            records=[(s, e) for _, v, s, e in wanted if v.id == vlan.id],
                            openwrt_net=vlan.subnet if gw.vendor == "openwrt" else None,
                        )
                        if there and vlan.dhcp_enabled
                        else ([], True)
                    )
                    if read:
                        self._ranges_read.add((str(brain.gateway_id), str(cs.id)))
                    else:
                        unread.append(vlan)
                    # What was answered to either drift is used up, but for the one this run
                    # finds (``check_site``).
                    self._cleared |= {
                        _missing_key(brain.gateway_id, "dhcp_scope", cs.id),
                        _still_there_key(brain.gateway_id, "dhcp_scope", cs.id),
                    }
                    common = {
                        "organization_id": cs.organization_id,
                        "site_id": cs.site_id,
                        "device_id": brain.gateway_id,
                        "resource_type": "dhcp_scope",
                        "resource_id": cs.id,
                        "severity": DriftSeverity.WARNING,
                    }
                    its_range = (
                        "the router's usual range, which a VLAN without one gets"
                        if vlan.id in usual
                        else "the VLAN's range"
                    ) + f", {range_start}-{range_end}"
                    if vlan.dhcp_enabled and there is None and static is None:
                        events.append(
                            DriftEvent(
                                **common,
                                drift_type=DriftType.RESOURCE_MISSING,
                                expected_value={
                                    "interface": expected_iface,
                                    "range_start": range_start,
                                    "range_end": range_end,
                                },
                                actual_value=None,
                                message=(
                                    f"DHCP scope for {expected_iface} "
                                    f"({range_start}-{range_end}) "
                                    f"missing on brain device"
                                ),
                            )
                        )
                    elif not vlan.dhcp_enabled and (on := there or static):
                        events.append(
                            DriftEvent(
                                **common,
                                drift_type=DriftType.RESOURCE_ADDED,
                                expected_value={"interface": expected_iface, "dhcp_enabled": False},
                                actual_value={
                                    key: on[0].get(key)
                                    for key in ("interface", "range_start", "range_end")
                                },
                                message=(
                                    f"DHCP is off for VLAN {vlan.vlan_id} ({vlan.name}), and the "
                                    f"brain device still hands out addresses on {expected_iface}: "
                                    "switch it off there"
                                ),
                            )
                        )
                    # Only that a scope is there was looked at: one whose range was changed on
                    # the device by hand was no drift (E1603). Each range is an event of its
                    # own, which stays as long as that range does.
                    changed = [
                        (
                            other,
                            f"The brain device hands out {other['range_start']}-"
                            f"{other['range_end']} on {expected_iface}, which is not {its_range}. "
                            "If you changed the VLAN, distribute it; if the device was "
                            "changed, set the range back or remove it there, or take it "
                            "over in the VLAN",
                        )
                        for other in others
                    ]
                    if vlan.dhcp_enabled and static:
                        changed.append(
                            (
                                {
                                    "interface": static[0].get("interface"),
                                    "range_start": None,
                                    "range_end": None,
                                },
                                f"The brain device hands out addresses on {expected_iface} to "
                                f"its static hosts only, and not {its_range}. Set the range "
                                "back there, or accept the event if that is meant",
                            )
                        )
                    for actual, message in changed:
                        events.append(
                            DriftEvent(
                                **common,
                                drift_type=DriftType.RESOURCE_MODIFIED,
                                expected_value={
                                    "interface": expected_iface,
                                    "range_start": range_start,
                                    "range_end": range_end,
                                },
                                actual_value=actual,
                                message=message,
                            )
                        )
                if unread:
                    skipped(
                        f"Not every DHCP range the gateway has for VLAN {_named(unread)} could "
                        "be read, so they were not all compared"
                    )
        except Exception as exc:
            logger.warning("DHCP drift check failed for brain %s: %s", gw.id, exc)
            skipped(_why_failed(exc))

        return events

    async def _check_brain_dns(self, role_map: SiteRoleMap) -> list[DriftEvent]:
        """Compare canonical DNS records against brain device host overrides."""
        brain, gw = await self._get_brain_gw(role_map)
        if not brain:
            return self._skipped("dns_record", _NO_BRAIN)

        # Load canonical DNS records for this site (org-scoped, only MANAGED)
        dns_result = await self.db.execute(
            select(CanonicalDNSRecord).where(
                CanonicalDNSRecord.organization_id == role_map.organization_id,
                CanonicalDNSRecord.site_id == role_map.site_id,
                CanonicalDNSRecord.management_state == ManagementState.MANAGED,
            )
        )
        canonical_dns = list(dns_result.scalars().all())
        if not canonical_dns:
            return []
        skipped = partial(self._skipped, "dns_record", device_id=brain.gateway_id, gw=gw)
        if not _may_contact(gw):
            return skipped(_why_not_contacted(gw))

        events: list[DriftEvent] = []
        await self._end_read_transaction()
        adapter = build_adapter(gw)
        try:
            async with _contact(gw, adapter, "drift check (DNS)") as adapter:
                if adapter is None:
                    return skipped(_BUSY)
                if not hasattr(adapter, "get_dns_overrides"):
                    return skipped(_NOT_READABLE)
                dns_data = await adapter.get_dns_overrides()
                if not dns_data.success:
                    logger.warning(
                        "Could not probe DNS on brain %s: %s",
                        gw.id,
                        dns_data.error,
                    )
                    return skipped(_why_unread(dns_data))

                # The device's DNS entries by name: OPNsense rows carry host and
                # domain, OpenWrt's a hostname, MikroTik's static entries a
                # whole name, in a bare list (read as a dict, it raised).
                device_hostnames: set[str] = set()
                # The hosts of the entries with a domain of their own: a record with a
                # short name is there under the domain it was given on the gateway, and
                # was called missing on every check (E1494).
                short_names: set[str] = set()
                for entry in table_rows(dns_data.data, "overrides"):
                    host = str(
                        entry.get("host") or entry.get("hostname") or entry.get("name") or ""
                    ).lower()
                    domain = str(entry.get("domain") or "").lower()
                    if host and domain:
                        device_hostnames.add(f"{host}.{domain}")
                        short_names.add(host)
                    elif host:
                        device_hostnames.add(host)

                for cr in canonical_dns:
                    # Canonical hostname may be FQDN or short name
                    canonical_name = cr.hostname.lower()
                    if canonical_name in device_hostnames or (
                        "." not in canonical_name and canonical_name in short_names
                    ):
                        self._cleared.add(_missing_key(brain.gateway_id, "dns_record", cr.id))
                    else:
                        events.append(
                            DriftEvent(
                                organization_id=cr.organization_id,
                                site_id=cr.site_id,
                                device_id=brain.gateway_id,
                                drift_type=DriftType.RESOURCE_MISSING,
                                resource_type="dns_record",
                                resource_id=cr.id,
                                expected_value={
                                    "hostname": cr.hostname,
                                    "value": cr.value,
                                    "record_type": cr.record_type,
                                },
                                actual_value=None,
                                severity=DriftSeverity.INFO,
                                message=(
                                    f"DNS record {cr.hostname} "
                                    f"({cr.record_type} → {cr.value}) "
                                    f"missing on brain device"
                                ),
                            )
                        )
        except Exception as exc:
            logger.warning("DNS drift check failed for brain %s: %s", gw.id, exc)
            skipped(_why_failed(exc))

        return events

    async def _check_suppressions(self, role_map: SiteRoleMap) -> list[DriftEvent]:
        """Verify that suppression rules are still enforced on devices."""
        events: list[DriftEvent] = []
        result = await self.db.execute(
            select(SuppressionRule).where(
                SuppressionRule.site_id == role_map.site_id,
                SuppressionRule.is_active.is_(True),
            )
        )
        suppressions = list(result.scalars().all())
        if not suppressions:
            return events

        # Filter to DHCP suppression rules only
        dhcp_rules = [r for r in suppressions if r.resource_type == "dhcp"]
        if not dhcp_rules:
            return events

        # Batch-load all referenced gateways in one query (avoid N+1)
        device_ids = list({r.device_id for r in dhcp_rules})
        gw_result = await self.db.execute(
            select(GatewayConnection).where(GatewayConnection.id.in_(device_ids))
        )
        gw_map: dict[UUID, GatewayConnection] = {gw.id: gw for gw in gw_result.scalars().all()}

        # Group rules by device so we open one adapter connection per device
        from collections import defaultdict

        rules_by_device: dict[UUID, list[SuppressionRule]] = defaultdict(list)
        for rule in dhcp_rules:
            rules_by_device[rule.device_id].append(rule)

        for dev_id, rules in rules_by_device.items():
            gw = gw_map.get(dev_id)
            skipped = partial(self._skipped, "dhcp", device_id=dev_id, gw=gw)
            if not _may_contact(gw):
                skipped(_why_not_contacted(gw))
                continue

            await self._end_read_transaction()
            adapter = build_adapter(gw)
            try:
                async with _contact(gw, adapter, "drift check (suppressions)") as adapter:
                    if adapter is None or not hasattr(adapter, "get_dhcp_scopes"):
                        skipped(_BUSY if adapter is None else _NOT_READABLE)
                        continue
                    scope_result = await adapter.get_dhcp_scopes()
                    if not scope_result.success:
                        skipped(_why_unread(scope_result))
                        continue
                    # A DHCP server that was removed is in no row: an answer the operator
                    # gave for it stood for good, so one switched on again there later
                    # was never reported.
                    self._dhcp_read.add(str(dev_id))
                    scopes = (scope_result.data or {}).get("scopes", [])
                    for rule in rules:
                        for scope in scopes:
                            if rule.scope != "*" and rule.scope not in _scope_names(scope):
                                continue
                            if _answers_dhcp(scope):
                                events.append(
                                    DriftEvent(
                                        organization_id=rule.organization_id,
                                        site_id=rule.site_id,
                                        device_id=rule.device_id,
                                        drift_type=DriftType.SUPPRESSION_VIOLATED,
                                        resource_type="dhcp",
                                        severity=DriftSeverity.WARNING,
                                        message=_suppression_message(scope),
                                    )
                                )
            except Exception as exc:
                logger.warning(
                    "Suppression check failed for device %s: %s",
                    dev_id,
                    exc,
                )
                skipped(_why_failed(exc))

        return events

    # ── Queries ──────────────────────────────────────────────────────────

    async def list_events(
        self,
        org_id: UUID,
        *,
        site_id: UUID | None = None,
        severity: str | None = None,
        resolution: str | None = None,
        exclude_resolution: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[DriftEvent], int]:
        from app.core.site_access import current_user_var, site_scope_filter

        # Per-user site grant: fold the request-scoped caller's
        # granted-site set into the SQL so a site-limited operator never sees
        # sibling-site drift events and ``total`` reflects only granted rows.
        # No-op for super/org admins, grant-less users, and background context
        # (``current_user_var`` unset); fail-closed for a grant-less site-limited
        # user.
        grant_filter = site_scope_filter(current_user_var.get(), DriftEvent.site_id)

        q = (
            select(DriftEvent)
            .where(
                DriftEvent.organization_id == org_id,
                grant_filter,
            )
            .order_by(DriftEvent.created_at.desc())
        )
        cq = (
            select(func.count())
            .select_from(DriftEvent)
            .where(
                DriftEvent.organization_id == org_id,
                grant_filter,
            )
        )
        if site_id:
            q = q.where(DriftEvent.site_id == site_id)
            cq = cq.where(DriftEvent.site_id == site_id)
        if severity:
            q = q.where(DriftEvent.severity == severity)
            cq = cq.where(DriftEvent.severity == severity)
        if resolution:
            q = q.where(DriftEvent.resolution == resolution)
            cq = cq.where(DriftEvent.resolution == resolution)
        if exclude_resolution:
            q = q.where(DriftEvent.resolution != exclude_resolution)
            cq = cq.where(DriftEvent.resolution != exclude_resolution)

        total = (await self.db.execute(cq)).scalar() or 0
        items = list((await self.db.execute(q.limit(limit).offset(offset))).scalars().all())
        return items, total

    async def get_summary(
        self,
        org_id: UUID,
        *,
        site_id: UUID | None = None,
    ) -> dict[str, int]:
        """Return counts of drift events by severity/resolution.

        Optimised: uses two GROUP BY queries instead of 5+ individual COUNTs.
        """

        from app.core.site_access import current_user_var, site_scope_filter

        # Per-user site grant: a site-limited caller must not get
        # an org-wide aggregate. Fold the granted-site set into every GROUP BY /
        # COUNT below so the summary sums only over sites the caller can see.
        # No-op for super/org admins, grant-less users, and background context.
        filters = [
            DriftEvent.organization_id == org_id,
            site_scope_filter(current_user_var.get(), DriftEvent.site_id),
        ]
        if site_id:
            filters.append(DriftEvent.site_id == site_id)

        # Single query for severity breakdown + total
        sev_q = (
            select(
                DriftEvent.severity,
                func.count().label("cnt"),
            )
            .where(*filters)
            .group_by(DriftEvent.severity)
        )
        sev_rows = (await self.db.execute(sev_q)).all()

        counts: dict[str, int] = {
            "total": 0,
            DriftSeverity.CRITICAL: 0,
            DriftSeverity.WARNING: 0,
            DriftSeverity.INFO: 0,
        }
        for sev, cnt in sev_rows:
            counts[sev] = cnt
            counts["total"] += cnt

        # Single query for pending count
        pending_q = (
            select(func.count())
            .select_from(DriftEvent)
            .where(*filters, DriftEvent.resolution == DriftResolution.PENDING)
        )
        counts["pending"] = (await self.db.execute(pending_q)).scalar() or 0
        counts["resolved"] = counts["total"] - counts["pending"]
        return counts

    # ── Resolution ───────────────────────────────────────────────────────

    async def _vlan_to_reapply(self, event: DriftEvent) -> CanonicalVLAN | None:
        """The live VLAN whose distribution puts back what ``event`` misses: the VLAN
        itself, or the VLAN a DHCP scope belongs to. None for other resources, and for
        a scope or VLAN that is gone or belongs to another site. None too for DHCP that is
        still there: a distribution takes no scope away (E647). Nor does it switch on a
        VLAN that is there, or take back a range that was changed on the device."""
        if event.drift_type in (DriftType.RESOURCE_ADDED, DriftType.RESOURCE_MODIFIED):
            return None
        vlan_id = event.resource_id
        if event.resource_type == "dhcp_scope":
            scope = (
                await self.db.execute(
                    select(CanonicalDHCPScope).where(CanonicalDHCPScope.id == event.resource_id)
                )
            ).scalar_one_or_none()
            if scope is not None:
                if scope.site_id != event.site_id:
                    return None
                vlan_id = scope.vlan_id
            # Otherwise it names the VLAN, whose range is on itself; no VLAN has the id of a
            # scope that is gone.
        elif event.resource_type != "vlan":
            return None
        cv = (
            await self.db.execute(
                select(CanonicalVLAN).where(
                    CanonicalVLAN.id == vlan_id,
                    CanonicalVLAN.deleted_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if cv is None or cv.site_id != event.site_id:
            return None
        return cv

    async def _refuse_unpushable(self, cv: CanonicalVLAN, *, confirmed: bool) -> None:
        """Say here why a VLAN's distribution would be refused: the run is a background
        task, and the event would be marked fixed with nothing sent (E114). One that may
        cut FreeSDN off from a router raises ``DistributionUnconfirmedError`` for the
        caller to ask, as nobody can in the background."""
        from app.modules.gateway.services.distribution_service import (
            DistributionError,
            DistributionService,
            DistributionUnconfirmedError,
        )
        from app.modules.gateway.services.role_map_service import RoleMapService

        role_map = await RoleMapService(self.db).get_role_map(cv.site_id)
        if role_map is None:
            raise ValueError(
                "This site has no role map, so FreeSDN has no gateway to send the VLAN to. "
                "Nothing was sent and the event stays open."
            )
        try:
            await DistributionService(self.db).refuse_unpushable(cv, role_map, confirmed=confirmed)
        except DistributionUnconfirmedError:
            raise
        except DistributionError as exc:
            raise ValueError(f"{str(exc).rstrip('.')}. The event stays open.") from None

    async def reopen_event(self, event_id: UUID) -> bool:
        """Open an event again whose "reapply" put nothing back: the run failed or was
        refused in the background, and the event said "fixed" until the next check found the
        same thing, up to 15 minutes later (E1806). False where it was answered in another
        way, or where a check has found it again already, answered since or not."""
        # Locked by its id alone: a run that ends before the request that asked for it has
        # committed waits for that answer. Asked for "fixed" here, it found no row (E1808).
        event = (
            await self.db.execute(
                select(DriftEvent)
                .where(DriftEvent.id == event_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if event is None or event.resolution != DriftResolution.MANUALLY_FIXED:
            return False
        found_again = await self.db.scalar(
            select(DriftEvent.id)
            .where(
                DriftEvent.device_id == event.device_id,
                DriftEvent.drift_type == event.drift_type,
                DriftEvent.resource_type == event.resource_type,
                DriftEvent.resource_id == event.resource_id,
                DriftEvent.resolution.in_(
                    (DriftResolution.PENDING, DriftResolution.IGNORED, DriftResolution.ACCEPTED)
                ),
            )
            .limit(1)
        )
        if found_again is not None:
            return False
        event.resolution = DriftResolution.PENDING
        event.resolved_at = None
        event.resolved_by = None
        await self.db.flush()
        return True

    async def resolve_event(
        self,
        event_id: UUID,
        action: str,
        user_id: UUID | None = None,
        *,
        org_id: UUID | None = None,
        confirmed: bool = False,
    ) -> DriftEvent:
        """Resolve a drift event.

        Actions:
          reapply  – push FreeSdn canonical state back to device; refused, and the
                     event stays open, where there is nothing FreeSDN can push, and
                     asked about where that may cut FreeSDN off from a router and it is
                     not ``confirmed`` (``DistributionUnconfirmedError``)
          accept   – update canonical state to match device
          ignore   – dismiss: the same drift is not reported again until the device
                     had the resource in between
        """
        q = select(DriftEvent).where(DriftEvent.id == event_id)
        if org_id is not None:
            q = q.where(DriftEvent.organization_id == org_id)
        # Two people on the same event: the second waits, then reads how it ended.
        q = q.with_for_update().execution_options(populate_existing=True)
        result = await self.db.execute(q)
        event = result.scalar_one_or_none()
        if event is None:
            raise DriftEventNotFoundError(f"Drift event not found: {event_id}")

        # Defense in depth: a site-limited caller must not
        # resolve a drift event in a sibling site even if a future non-route
        # caller skips the API-layer guard. No-op for super/org admins and
        # background context (contextvar unset).
        from app.core.site_access import assert_site_access_for_request

        assert_site_access_for_request(event.site_id, detail="Drift event not found")

        if event.resolved_at is not None:
            # A second "reapply" queued a second distribution under a key of its own (E1340).
            raise ValueError("This event is already resolved. Reload the page to see how.")

        if action == "reapply":
            # Schedule the VLAN's re-distribution via Celery: it puts back a missing
            # VLAN, and a brain's missing DHCP scope too (the engine makes the scope
            # with the VLAN). Anything else (a DNS record, DHCP a rule keeps off, a
            # VLAN that is gone) FreeSDN cannot push: it was marked fixed with nothing
            # sent (E114).
            cv = await self._vlan_to_reapply(event) if event.resource_id else None
            if cv is None and event.drift_type == DriftType.RESOURCE_MODIFIED:
                raise ValueError(
                    "FreeSDN cannot put this back: it can send again what is missing on the "
                    "device, and this is there but was changed. Nothing was sent and the event "
                    "stays open. Change it back on the device, or accept or ignore the event."
                )
            if cv is None:
                raise ValueError(
                    "FreeSDN cannot put this back: only a VLAN it still has, or the DHCP "
                    "scope of one, can be sent again. Nothing was sent and the event stays "
                    "open. Fix it on the device, or accept or ignore the event."
                )
            await self._refuse_unpushable(cv, confirmed=confirmed)
            try:
                from app.modules.gateway.tasks.distribution_tasks import execute_distribution

                execute_distribution.delay(
                    str(cv.id),
                    str(cv.site_id),
                    triggered_by=str(user_id) if user_id else None,
                    drift_event_id=str(event.id),
                    **({"confirmed": True} if confirmed else {}),
                )
            except Exception as exc:
                logger.warning(
                    "Failed to schedule re-distribution for VLAN %s",
                    event.resource_id,
                    exc_info=True,
                )
                raise ValueError(
                    "The distribution could not be started: nothing was sent and the "
                    "event stays open. Try again."
                ) from exc
            event.resolution = DriftResolution.MANUALLY_FIXED
        elif action == "accept":
            event.resolution = DriftResolution.ACCEPTED
            # For a VLAN missing on the brain, downgrade canonical to MONITORED so
            # the distribution engine no longer tries to push it. One missing on a limb
            # goes on being compared on the site's other gateways.
            on_a_limb = await self.db.scalar(
                select(SiteRoleAssignment.id)
                .join(SiteRoleMap, SiteRoleMap.id == SiteRoleAssignment.role_map_id)
                .where(
                    SiteRoleMap.site_id == event.site_id,
                    SiteRoleAssignment.role == NetworkRole.LIMB,
                    SiteRoleAssignment.gateway_id == event.device_id,
                )
                .limit(1)
            )
            if event.resource_type == "vlan" and event.resource_id and on_a_limb is None:
                cv_result = await self.db.execute(
                    select(CanonicalVLAN).where(
                        CanonicalVLAN.id == event.resource_id,
                        CanonicalVLAN.deleted_at.is_(None),
                    )
                )
                cv = cv_result.scalar_one_or_none()
                if cv and event.drift_type == DriftType.RESOURCE_MISSING:
                    cv.management_state = ManagementState.MONITORED
        elif action == "ignore":
            event.resolution = DriftResolution.IGNORED
        else:
            raise ValueError(f"Unknown drift resolution action: {action}")

        event.resolved_at = datetime.now(UTC)
        event.resolved_by = user_id
        await self.db.flush()
        await self.db.refresh(event)
        return event
