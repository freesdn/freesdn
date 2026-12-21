# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Drift Detection Service
=======================================

Periodic comparison of canonical resource models against live
device state.  Creates DriftEvent records for mismatches.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any, TypeIs
from uuid import UUID

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.vlan_tag import vlan_tag
from app.modules.firewall.gateway_tables import table_rows
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.adapter_helpers import build_adapter
from app.modules.gateway.models import (
    CanonicalDHCPScope,
    CanonicalDNSRecord,
    CanonicalVLAN,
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


def _drift_key(event: Any) -> tuple[str, str, str, str]:
    """What makes two drift events the same drift: the device, the kind and the
    resource, by its id, or by the message for a drift with no canonical resource
    (DHCP left on where a rule suppresses it names its interface there)."""
    resource = str(event.resource_id) if event.resource_id else str(event.message)
    return (str(event.device_id), str(event.drift_type), str(event.resource_type), resource)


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


def _scope_names(scope: dict[str, Any]) -> set[str]:
    """What a device's DHCP scope's interface goes by: its ``interface`` and, where
    the adapter lists them, its ``names``. On OPNsense 26.x a scope sits on an
    assigned interface (``opt1``) while the distribution engine and a suppression
    rule may call it ``vlan<tag>``; the adapter lists both."""
    names = {str(name) for name in scope.get("names") or [] if name}
    if scope.get("interface"):
        names.add(str(scope["interface"]))
    return names


def _answers_dhcp(scope: dict[str, Any]) -> bool:
    """Whether a DHCP server runs on a device scope's interface at all, which a
    suppression rule keeps off: the row's ``answers`` where the adapter tells it apart
    from ``enabled`` (OpenWrt: a section serving static hosts only hands out no range
    but still answers them), else ``enabled``. Read as off, a limb's static-only server
    hid a suppression breach."""
    answers = scope.get("answers")
    return bool(scope.get("enabled") if answers is None else answers)


@asynccontextmanager
async def _contact(gw: GatewayConnection, adapter: Any, holder: str) -> AsyncIterator[Any]:
    """``adapter`` connected, or ``None`` while another poller holds the device.

    Takes the device's slot first (one request group per device across every
    poller), so a drift read never lands on a firewall that the full sync, the
    health poll, a config backup or a UI read is already talking to. A busy
    device is simply checked on the next 15-minute run.
    """
    from app.core.device_slot import device_slots, gateway_slot_key

    key = gateway_slot_key(gw)
    lease = await device_slots.acquire(key, holder)
    if lease is None:
        logger.info(
            "Drift check skipped for gateway %s: %s", gw.id, await device_slots.abusy_reason(key)
        )
        yield None
        return
    try:
        async with adapter:
            yield adapter
    finally:
        await device_slots.arelease(lease)


class DriftService:
    """Detects and manages configuration drift."""

    def __init__(self, db: AsyncSession):
        self.db = db

    async def _end_read_transaction(self) -> None:
        """Close the read transaction before a gateway is contacted.

        Each check reads the database, then the device, then builds events that
        are written at the end of the run. A slow firewall used to hold the
        transaction from the first read open across every device read (and,
        behind PgBouncer, a server connection). Nothing is pending at this point
        in a drift run; a session with unflushed changes is left alone.
        """
        in_transaction = getattr(self.db, "in_transaction", None)
        if in_transaction is None or not in_transaction():
            return
        if self.db.new or self.db.dirty or self.db.deleted:
            return
        await self.db.commit()

    # ── Check ────────────────────────────────────────────────────────────

    async def check_site(
        self,
        site_id: UUID,
        *,
        org_id: UUID | None = None,
    ) -> list[DriftEvent]:
        """Run a drift check for *site_id*.

        Compares canonical models against device state and
        stores any resulting DriftEvent rows.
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
        if not role_map:
            return []

        events: list[DriftEvent] = []
        events.extend(await self._check_brain_vlans(role_map))
        events.extend(await self._check_brain_dhcp(role_map))
        events.extend(await self._check_brain_dns(role_map))
        events.extend(await self._check_suppressions(role_map))

        # The same drift seen again stays one open event. Every run of the 15-minute
        # beat used to add another copy of a resource that was still missing.
        if events:
            open_rows = await self.db.execute(
                select(
                    DriftEvent.device_id,
                    DriftEvent.drift_type,
                    DriftEvent.resource_type,
                    DriftEvent.resource_id,
                    DriftEvent.message,
                ).where(
                    DriftEvent.site_id == role_map.site_id,
                    DriftEvent.resolution == DriftResolution.PENDING,
                )
            )
            seen = {_drift_key(row) for row in open_rows.all()}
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
        deleted VLANs): no check sees them again and nothing can fix them. Returns
        how many were closed; ``site_id`` limits it to one site."""
        live_vlans = select(CanonicalVLAN.id).where(CanonicalVLAN.deleted_at.is_(None))
        live_scopes = (
            select(CanonicalDHCPScope.id)
            .join(CanonicalVLAN, CanonicalVLAN.id == CanonicalDHCPScope.vlan_id)
            .where(CanonicalVLAN.deleted_at.is_(None))
        )
        live_records = select(CanonicalDNSRecord.id)
        gone = or_(
            and_(DriftEvent.resource_type == "vlan", DriftEvent.resource_id.not_in(live_vlans)),
            and_(
                DriftEvent.resource_type == "dhcp_scope",
                DriftEvent.resource_id.not_in(live_scopes),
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
                DriftEvent.resource_id.is_not(None),
                gone,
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
        brain = next(
            (a for a in role_map.assignments if a.role == NetworkRole.BRAIN),
            None,
        )
        if not brain:
            return []

        # Load the brain gateway
        gw_result = await self.db.execute(
            select(GatewayConnection).where(GatewayConnection.id == brain.gateway_id)
        )
        gw = gw_result.scalar_one_or_none()
        if not _may_contact(gw):
            return []

        # Load canonical VLANs for this site (org-scoped for defense-in-depth)
        cv_result = await self.db.execute(
            select(CanonicalVLAN).where(
                CanonicalVLAN.organization_id == role_map.organization_id,
                CanonicalVLAN.site_id == role_map.site_id,
                CanonicalVLAN.deleted_at.is_(None),
                CanonicalVLAN.management_state == ManagementState.MANAGED,
            )
        )
        canonical_vlans = list(cv_result.scalars().all())
        if not canonical_vlans:
            return []

        events: list[DriftEvent] = []
        await self._end_read_transaction()
        adapter = build_adapter(gw)
        try:
            async with _contact(gw, adapter, "drift check (VLANs)") as adapter:
                if adapter is None:
                    return []
                vlan_result = await adapter.get_vlan_devices()
                if not vlan_result.success:
                    logger.warning(
                        "Could not probe VLANs on brain %s: %s",
                        gw.id,
                        vlan_result.error,
                    )
                    return []
                # OPNsense answers {"vlans": [{"tag": ...}]}; MikroTik and OpenWrt
                # a list of rows with "vlan_id". Read as OPNsense's alone, a
                # MikroTik or OpenWrt brain raised "'list' object has no attribute
                # 'get'", which was logged and answered with no events at all
                # (fsdn-lab, 2026-12-09): a VLAN removed by hand went unseen.
                device_tags: set[int] = set()
                for v in table_rows(vlan_result.data, "vlans"):
                    tag = vlan_tag(v.get("tag")) or vlan_tag(v.get("vlan_id"))
                    if tag is not None:
                        device_tags.add(tag)

                for cv in canonical_vlans:
                    if cv.vlan_id not in device_tags:
                        events.append(
                            DriftEvent(
                                organization_id=cv.organization_id,
                                site_id=cv.site_id,
                                device_id=brain.gateway_id,
                                drift_type=DriftType.RESOURCE_MISSING,
                                resource_type="vlan",
                                resource_id=cv.id,
                                expected_value={
                                    "vlan_id": cv.vlan_id,
                                    "name": cv.name,
                                    "subnet": cv.subnet,
                                },
                                actual_value=None,
                                severity=DriftSeverity.CRITICAL,
                                message=f"VLAN {cv.vlan_id} ({cv.name}) missing on brain device",
                            )
                        )
        except Exception as exc:
            logger.warning("Drift check failed for brain %s: %s", gw.id, exc)

        return events

    async def _get_brain_gw(
        self,
        role_map: SiteRoleMap,
    ) -> tuple[SiteRoleAssignment | None, GatewayConnection | None]:
        """Helper: find the brain assignment and its GatewayConnection."""
        brain = next(
            (a for a in role_map.assignments if a.role == NetworkRole.BRAIN),
            None,
        )
        if not brain:
            return None, None
        gw_result = await self.db.execute(
            select(GatewayConnection).where(GatewayConnection.id == brain.gateway_id)
        )
        gw = gw_result.scalar_one_or_none()
        return brain, (gw if _may_contact(gw) else None)

    async def _check_brain_dhcp(self, role_map: SiteRoleMap) -> list[DriftEvent]:
        """Compare canonical DHCP scopes against brain device state."""
        brain, gw = await self._get_brain_gw(role_map)
        if not brain or gw is None:
            return []

        # Load canonical DHCP scopes for this site (org-scoped)
        scope_result = await self.db.execute(
            select(CanonicalDHCPScope).where(
                CanonicalDHCPScope.organization_id == role_map.organization_id,
                CanonicalDHCPScope.site_id == role_map.site_id,
            )
        )
        canonical_scopes = list(scope_result.scalars().all())
        if not canonical_scopes:
            return []

        # Batch-load parent VLANs for all scopes (avoid N+1 queries)
        vlan_ids = list({cs.vlan_id for cs in canonical_scopes})
        vlan_result = await self.db.execute(
            select(CanonicalVLAN).where(
                CanonicalVLAN.id.in_(vlan_ids),
                CanonicalVLAN.deleted_at.is_(None),
                CanonicalVLAN.management_state == ManagementState.MANAGED,
            )
        )
        vlan_map: dict[UUID, CanonicalVLAN] = {v.id: v for v in vlan_result.scalars().all()}

        events: list[DriftEvent] = []
        await self._end_read_transaction()
        adapter = build_adapter(gw)
        try:
            async with _contact(gw, adapter, "drift check (DHCP)") as adapter:
                if adapter is None or not hasattr(adapter, "get_dhcp_leases"):
                    return []
                leases_result = await adapter.get_dhcp_leases()
                if not leases_result.success:
                    logger.warning(
                        "Could not probe DHCP on brain %s: %s",
                        gw.id,
                        leases_result.error,
                    )
                    return []

                # The brain's DHCP scopes. Every adapter "has" get_dhcp_scopes (the
                # base adapter answers NOT_SUPPORTED), so only a read that succeeded
                # is compared. It used to compare only when some scope was listed: a
                # brain whose one scope was deleted listed none and went unseen.
                device_interfaces: set[str] = set()
                scopes_result = await adapter.get_dhcp_scopes()
                scopes_read = bool(scopes_result.success)
                if scopes_read:
                    for s in table_rows(scopes_result.data or {}, "scopes"):
                        if s.get("enabled"):
                            device_interfaces |= _scope_names(s)

                # Check each canonical scope has a matching device scope
                for cs in canonical_scopes:
                    vlan = vlan_map.get(cs.vlan_id)
                    if not vlan:
                        continue

                    expected_iface = f"vlan{vlan.vlan_id}"
                    if scopes_read and expected_iface not in device_interfaces:
                        events.append(
                            DriftEvent(
                                organization_id=cs.organization_id,
                                site_id=cs.site_id,
                                device_id=brain.gateway_id,
                                drift_type=DriftType.RESOURCE_MISSING,
                                resource_type="dhcp_scope",
                                resource_id=cs.id,
                                expected_value={
                                    "interface": expected_iface,
                                    "range_start": cs.range_start,
                                    "range_end": cs.range_end,
                                },
                                actual_value=None,
                                severity=DriftSeverity.WARNING,
                                message=(
                                    f"DHCP scope for {expected_iface} "
                                    f"({cs.range_start}-{cs.range_end}) "
                                    f"missing on brain device"
                                ),
                            )
                        )
        except Exception as exc:
            logger.warning("DHCP drift check failed for brain %s: %s", gw.id, exc)

        return events

    async def _check_brain_dns(self, role_map: SiteRoleMap) -> list[DriftEvent]:
        """Compare canonical DNS records against brain device host overrides."""
        brain, gw = await self._get_brain_gw(role_map)
        if not brain or gw is None:
            return []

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

        events: list[DriftEvent] = []
        await self._end_read_transaction()
        adapter = build_adapter(gw)
        try:
            async with _contact(gw, adapter, "drift check (DNS)") as adapter:
                if adapter is None or not hasattr(adapter, "get_dns_overrides"):
                    return []
                dns_data = await adapter.get_dns_overrides()
                if not dns_data.success:
                    logger.warning(
                        "Could not probe DNS on brain %s: %s",
                        gw.id,
                        dns_data.error,
                    )
                    return []

                # The device's DNS entries by name: OPNsense rows carry host and
                # domain, OpenWrt's a hostname, MikroTik's static entries a
                # whole name, in a bare list (read as a dict, it raised).
                device_hostnames: set[str] = set()
                for entry in table_rows(dns_data.data, "overrides"):
                    host = str(
                        entry.get("host") or entry.get("hostname") or entry.get("name") or ""
                    ).lower()
                    domain = str(entry.get("domain") or "").lower()
                    if host and domain:
                        device_hostnames.add(f"{host}.{domain}")
                    elif host:
                        device_hostnames.add(host)

                for cr in canonical_dns:
                    # Canonical hostname may be FQDN or short name
                    canonical_name = cr.hostname.lower()
                    if canonical_name not in device_hostnames:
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
            if not _may_contact(gw):
                continue

            await self._end_read_transaction()
            adapter = build_adapter(gw)
            try:
                async with _contact(gw, adapter, "drift check (suppressions)") as adapter:
                    if adapter is None or not hasattr(adapter, "get_dhcp_scopes"):
                        continue
                    scope_result = await adapter.get_dhcp_scopes()
                    if not (scope_result.success and scope_result.data):
                        continue
                    scopes = scope_result.data.get("scopes", [])
                    for rule in rules:
                        for scope in scopes:
                            if _answers_dhcp(scope) and (
                                rule.scope == "*" or rule.scope in _scope_names(scope)
                            ):
                                events.append(
                                    DriftEvent(
                                        organization_id=rule.organization_id,
                                        site_id=rule.site_id,
                                        device_id=rule.device_id,
                                        drift_type=DriftType.SUPPRESSION_VIOLATED,
                                        resource_type="dhcp",
                                        severity=DriftSeverity.WARNING,
                                        message=(
                                            f"DHCP still active on {scope.get('interface', '?')} "
                                            f"despite suppression rule"
                                        ),
                                    )
                                )
            except Exception as exc:
                logger.warning(
                    "Suppression check failed for device %s: %s",
                    dev_id,
                    exc,
                )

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
        a scope or VLAN that is gone or belongs to another site."""
        vlan_id = event.resource_id
        if event.resource_type == "dhcp_scope":
            scope = (
                await self.db.execute(
                    select(CanonicalDHCPScope).where(CanonicalDHCPScope.id == event.resource_id)
                )
            ).scalar_one_or_none()
            if scope is None or scope.site_id != event.site_id:
                return None
            vlan_id = scope.vlan_id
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

    async def resolve_event(
        self,
        event_id: UUID,
        action: str,
        user_id: UUID | None = None,
        *,
        org_id: UUID | None = None,
    ) -> DriftEvent:
        """Resolve a drift event.

        Actions:
          reapply  – push FreeSdn canonical state back to device
          accept   – update canonical state to match device
          ignore   – mark resource as 'monitored' and dismiss
        """
        q = select(DriftEvent).where(DriftEvent.id == event_id)
        if org_id is not None:
            q = q.where(DriftEvent.organization_id == org_id)
        result = await self.db.execute(q)
        event = result.scalar_one_or_none()
        if event is None:
            raise ValueError(f"Drift event not found: {event_id}")

        # Defense in depth: a site-limited caller must not
        # resolve a drift event in a sibling site even if a future non-route
        # caller skips the API-layer guard. No-op for super/org admins and
        # background context (contextvar unset).
        from app.core.site_access import assert_site_access_for_request

        assert_site_access_for_request(event.site_id, detail="Drift event not found")

        if action == "reapply":
            event.resolution = DriftResolution.MANUALLY_FIXED
            # Schedule the VLAN's re-distribution via Celery: it puts back a missing
            # VLAN, and a brain's missing DHCP scope too (the engine makes the scope
            # with the VLAN). A DHCP scope event used to schedule nothing, so
            # "reapply" marked it fixed and the router stayed without its scope.
            if event.resource_id:
                cv = await self._vlan_to_reapply(event)
                if cv:
                    try:
                        from app.modules.gateway.tasks.distribution_tasks import (
                            execute_distribution,
                        )

                        execute_distribution.delay(
                            str(cv.id),
                            str(cv.site_id),
                            triggered_by=str(user_id) if user_id else None,
                        )
                    except Exception:
                        logger.warning(
                            "Failed to schedule re-distribution for VLAN %s",
                            event.resource_id,
                            exc_info=True,
                        )
        elif action == "accept":
            event.resolution = DriftResolution.ACCEPTED
            # For missing resources, downgrade canonical to MONITORED so
            # the distribution engine no longer tries to push it
            if event.resource_type == "vlan" and event.resource_id:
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
