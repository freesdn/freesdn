# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Reconciliation Service
====================================

Bridges Layer 0 (controller-direct) and Layer 2 (gateway orchestration).

Three core operations:
  1. **import_from_brain** — Read VLAN interfaces from the brain device
     and upsert CanonicalVLAN records.
  2. **check_alignment** — Compare canonical state against actual device
     state across all role-assigned devices.
  3. **distribute_to_limbs** — Push L2 VLAN config to limb devices
     (Omada, UniFi controllers).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.tls_errors import failure_name
from app.core.url_secrets import exception_text, reply_text
from app.modules.gateway.adapter_helpers import limb_refusal
from app.modules.gateway.managed_marker import managed_name, whole_name
from app.modules.gateway.models import (
    CanonicalVLAN,
    ManagementState,
    NetworkRole,
    SiteRoleAssignment,
    SiteRoleMap,
    VLANPurpose,
)
from app.modules.gateway.services.canonical_service import CanonicalService, in_subnet
from app.modules.gateway.services.drift_service import (
    _BUSY,
    _contact,
    _end_read_transaction,
    _may_contact,
    _why_not_contacted,
)
from app.modules.gateway.services.import_service import (
    _known_as,
    _one_per_port,
    _one_per_tag,
    _wizard_vlans,
)
from app.modules.gateway.services.sync_service import _as_int, _first, _rows
from app.services import vlan_records
from app.services.device_writes import controller_scope, ledger_session, request_actor_id

logger = logging.getLogger(__name__)

# Concurrency bound for parallel device queries
_DEVICE_SEMAPHORE = asyncio.Semaphore(5)
_DEVICE_TIMEOUT = 15.0  # seconds
#: For reading a controller's own id of a VLAN it just made: the VLAN stands without it.
_LISTED_TIMEOUT = 10.0
_GATEWAY_CHANGED = (
    "The gateway was removed, or pointed at other hardware, while earlier parts of this "
    "change ran; nothing was sent to it"
)


# ═══════════════════════════════════════════════════════════════════════════════
# Result dataclasses
# ═══════════════════════════════════════════════════════════════════════════════


@dataclass
class ImportResult:
    """Result of importing VLANs from the brain device.

    ``orphaned``: canonical VLANs that
    exist in FreeSDN but were NOT found on the brain during this
    import run. Without flagging these, a second ``import_from_brain``
    silently leaves them in canonical state — and a subsequent
    ``distribute_to_limbs()`` will push their (now possibly stale)
    config to limbs, causing conflicts with whatever the brain has.
    Operators see this list in the import response and decide:
    delete the orphan, mark it ignored, or update the brain to
    match it.
    """

    created: int = 0
    updated: int = 0
    unchanged: int = 0
    errors: list[str] = field(default_factory=list)
    vlans: list[dict[str, Any]] = field(default_factory=list)
    orphaned: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class AlignmentItem:
    """Alignment status for a single VLAN on a single device."""

    vlan_id: int
    vlan_name: str
    canonical_vlan_uuid: UUID | None = None
    device_id: UUID | None = None
    device_type: str = ""
    device_role: str = ""
    # ``error``: the device was
    # unreachable / adapter raised. Previously every device-level
    # exception was reported as a single ``status="missing"`` row with
    # ``vlan_id=0`` — operators saw "Site has 1 missing VLAN" when in
    # truth a switch was offline.
    status: str = "aligned"  # aligned | missing | modified | extra | error
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class AlignmentReport:
    """Result of checking alignment across all devices at a site."""

    site_id: UUID | None = None
    total_vlans: int = 0
    aligned: int = 0
    missing: int = 0
    modified: int = 0
    extra: int = 0
    errored: int = 0
    items: list[AlignmentItem] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    score: float = 100.0  # percentage


@dataclass
class DistributeResult:
    """Result of distributing VLANs to limb devices.

    ``partial_failure`` + ``failed_devices``
    surface the across-limb consistency status. A multi-limb push is
    not transactional — by the time we discover limb #3 rejects the
    write, limbs #1-#2 already have the new VLAN. Operators MUST be
    able to see that state is incomplete (``partial_failure=True``)
    AND target just the broken limbs on retry via
    ``failed_devices`` rather than re-running the full distribute
    against the already-correct limbs.
    """

    distributed: int = 0
    skipped: int = 0
    failed: int = 0
    details: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    partial_failure: bool = False
    failed_devices: list[str] = field(default_factory=list)


# ═══════════════════════════════════════════════════════════════════════════════
# Service
# ═══════════════════════════════════════════════════════════════════════════════


class ReconciliationError(Exception):
    """Base error for reconciliation operations."""


class ReconciliationService:
    """
    Orchestrates VLAN reconciliation between brain and limb devices.
    """

    def __init__(self, db: AsyncSession):
        self.db = db
        #: The controller's own id of each VLAN a distribution just made, by member key.
        self._listed_ids: dict[str, str | None] = {}

    # ── 1. Import from Brain ─────────────────────────────────────────────

    async def import_from_brain(
        self,
        role_map: SiteRoleMap,
        *,
        org_id: UUID,
        dry_run: bool = False,
    ) -> ImportResult:
        """
        Read VLAN interfaces from the brain device and create/update
        CanonicalVLAN records.

        If *dry_run* is True, returns what would be imported without persisting.
        """
        result = ImportResult()

        # Find brain assignment
        brain = next(
            (a for a in role_map.assignments if a.role == NetworkRole.BRAIN),
            None,
        )
        if brain is None:
            result.errors.append("No brain device assigned to this site")
            return result

        if brain.device_type != "gateway" or not brain.gateway_id:
            result.errors.append("Brain must be a gateway device")
            return result

        # Get the adapter for the brain device
        try:
            gw, adapter = await self._reach(brain.gateway_id)
        except Exception as exc:
            result.errors.append(f"Cannot connect to brain: {exception_text(exc)}")
            return result
        # Up to half a minute of a slow brain, and the transaction was open for all of it
        # (E1490).
        await _end_read_transaction(self.db)

        # Fetch VLAN interfaces from brain, and the interfaces: on pfSense and OPNsense
        # a VLAN's address is on the interface, not on the VLAN row.
        try:
            async with self._ask(gw, adapter, "VLAN import", limit=2 * _DEVICE_TIMEOUT):
                adapter_result = await adapter.get_vlan_devices()
                iface_result = await adapter.get_interfaces()
            if not adapter_result.success:
                result.errors.append(f"Brain returned error: {adapter_result.error or 'unknown'}")
                return result
            if not iface_result.success:
                result.errors.append(
                    "The brain's interfaces could not be read: a VLAN whose address was "
                    "not read keeps the one it has"
                )
            interfaces = _rows(iface_result.data, "interfaces") if iface_result.success else []
            on_brain = _wizard_vlans(adapter_result.data, interfaces)
            # What the operator called each VLAN on the brain. A device's own name for
            # the interface (``vlan30``) names a new VLAN, never renames one, and nor does
            # the marker of a VLAN FreeSDN distributed: it was taken for the operator's
            # label, and the next distribution put a marker before the marker.
            labels = {
                (
                    _as_int(_first(row, "tag", "vlan_id", "vlan-id", "vlan")),
                    str(_first(row, "device", "vlanif", "name") or "").strip(),
                ): str(_first(row, "description", "descr", "comment") or "")
                for row in _rows(adapter_result.data, "vlans", "rows")
            }
        except TimeoutError:
            result.errors.append("Timeout reading VLANs from brain")
            return result
        except Exception as exc:
            result.errors.append(f"Error reading brain VLANs: {exception_text(exc)}")
            return result

        # Load existing canonical VLANs for this site
        existing_stmt = select(CanonicalVLAN).where(
            CanonicalVLAN.site_id == role_map.site_id,
            CanonicalVLAN.organization_id == org_id,
            CanonicalVLAN.deleted_at.is_(None),
        )
        existing_rows = (await self.db.execute(existing_stmt)).scalars().all()
        existing_map = {v.vlan_id: v for v in existing_rows}
        brain_vlans, twice = _one_per_tag(
            on_brain, {v.vlan_id: _known_as(v, brain.gateway_id) for v in existing_rows}
        )
        result.errors.extend(twice.values())
        for tag in sorted(twice.keys() - {bv["tag"] for bv in brain_vlans}):
            # On the brain, and nothing tells which of them it is: nothing is changed.
            left = existing_map[tag]
            result.unchanged += 1
            result.vlans.append(
                {
                    "vlan_id": tag,
                    "name": left.name,
                    "subnet": left.subnet,
                    "gateway_ip": left.gateway_ip,
                    "external_id": (left.external_ids or {}).get(str(brain.gateway_id), ""),
                }
            )

        # A value the brain did not give (a VLAN with no address, no description) is
        # not a change: it used to blank the subnet, gateway and name of every VLAN
        # already here, on a pfSense or MikroTik brain (E112).
        for bv in brain_vlans:
            vlan_id = bv["tag"]
            existing = existing_map.get(vlan_id)
            label = labels.get((vlan_id, bv["device"])) or ""
            if existing:
                # A name an earlier import took from a marker is put right.
                name = label if managed_name(label) is None else whole_name(existing.name, label)
            else:
                name = bv["description"]
            vlan_data = {
                "vlan_id": vlan_id,
                "name": (name or "")[:64] or (existing.name if existing else f"VLAN {vlan_id}"),
                "subnet": bv["subnet"] or (existing.subnet if existing else ""),
                "gateway_ip": bv["gateway_ip"] or (existing.gateway_ip if existing else ""),
                "external_id": bv["device"] or bv["parent"],
            }

            if existing is not None:
                ends = [e for e in (existing.dhcp_range_start, existing.dhcp_range_end) if e]
                if (
                    existing.dhcp_enabled
                    and ends
                    and vlan_data["subnet"] != existing.subnet
                    and not in_subnet(vlan_data["subnet"], ends)
                ):
                    # The subnet and the range stay a pair: half of it was taken over, and the
                    # next distribution sent the old range into the new subnet.
                    result.errors.append(
                        f"VLAN {vlan_id} is {vlan_data['subnet']} on the brain, and its DHCP "
                        f"range in FreeSDN ({' to '.join(ends)}) is not in that: it keeps the "
                        f"subnet {existing.subnet or '(none)'} and its gateway address. Set its "
                        "subnet, gateway address and range together through the API (PATCH "
                        "/api/v1/firewall/vlans/<id>), then import again"
                    )
                    vlan_data["subnet"] = existing.subnet
                    vlan_data["gateway_ip"] = existing.gateway_ip
                # Check if anything changed
                changed = (
                    existing.name != vlan_data["name"]
                    or existing.subnet != vlan_data["subnet"]
                    or existing.gateway_ip != vlan_data["gateway_ip"]
                )
                if changed:
                    if not dry_run:
                        # Its DHCP scope and address group go along, as with an edit (E648).
                        await CanonicalService(self.db).change_vlan(
                            existing,
                            {key: vlan_data[key] for key in ("name", "subnet", "gateway_ip")},
                        )
                    result.updated += 1
                else:
                    result.unchanged += 1
                # The port it is on now, also when that is all that moved.
                port = {str(brain.gateway_id): vlan_data["external_id"]}
                if not dry_run and vlan_data["external_id"]:
                    existing.external_ids = {**(existing.external_ids or {}), **port}
            else:
                if not dry_run:
                    # As the import wizard makes one: with no address on the brain the
                    # subnet stays empty, which a distribution refuses (0.0.0.0/0 went
                    # out to the devices), and the DHCP range is not known.
                    new_vlan = CanonicalVLAN(
                        organization_id=org_id,
                        site_id=role_map.site_id,
                        vlan_id=vlan_id,
                        name=vlan_data["name"],
                        subnet=vlan_data["subnet"],
                        gateway_ip=vlan_data["gateway_ip"],
                        dhcp_enabled=False,
                        source_device_id=brain.gateway_id,
                        management_state=ManagementState.ADOPTED,
                        purpose=VLANPurpose.GENERAL,
                        external_ids={str(brain.gateway_id): vlan_data["external_id"]},
                    )
                    self.db.add(new_vlan)
                result.created += 1

            result.vlans.append(vlan_data)

        # Orphan detection: any canonical VLAN that DIDN'T appear in
        # brain_vlans this run is now flagged. Subsequent
        # ``distribute_to_limbs()`` will otherwise push these to
        # limbs with stale config (e.g., custom DHCP range that no
        # longer reflects brain). Surface them so the operator can
        # delete / re-import / mark ignored.
        brain_vlan_ids = {v["vlan_id"] for v in result.vlans}
        for vid, existing in existing_map.items():
            if vid in brain_vlan_ids:
                continue
            result.orphaned.append(
                {
                    "canonical_vlan_uuid": str(existing.id),
                    "vlan_id": vid,
                    "name": existing.name,
                    "subnet": existing.subnet,
                    "reason": "exists in canonical state but not on brain",
                }
            )

        if not dry_run:
            # Update last_reconciled_at timestamp
            role_map.last_reconciled_at = datetime.now(UTC)
            await self.db.flush()

        return result

    # ── 2. Check Alignment ───────────────────────────────────────────────

    async def check_alignment(
        self,
        role_map: SiteRoleMap,
        *,
        org_id: UUID,
    ) -> AlignmentReport:
        """
        Compare canonical VLANs against actual device state on all
        role-assigned devices.
        """
        report = AlignmentReport(site_id=role_map.site_id)

        # Load canonical VLANs
        canon_stmt = select(CanonicalVLAN).where(
            CanonicalVLAN.site_id == role_map.site_id,
            CanonicalVLAN.organization_id == org_id,
            CanonicalVLAN.deleted_at.is_(None),
        )
        canon_vlans = (await self.db.execute(canon_stmt)).scalars().all()
        report.total_vlans = len(canon_vlans)
        canon_by_id = {v.vlan_id: v for v in canon_vlans}

        if not canon_vlans:
            report.score = 100.0
            return report

        # What the database has on each device is read first and the transaction closed:
        # the devices are then asked in parallel, for as long as the slowest takes (E1490).
        sources: list[tuple[SiteRoleAssignment, Any]] = []
        for assign in role_map.assignments:
            if assign.role in (NetworkRole.BRAIN, NetworkRole.LIMB):
                try:
                    sources.append((assign, await self._source(assign)))
                except Exception as exc:  # noqa: BLE001 - the device's row says it
                    sources.append((assign, exc))

        if not sources:
            report.errors.append("No brain or limb devices to check")
            return report
        await _end_read_transaction(self.db)

        results = await asyncio.gather(
            *(
                self._check_device_alignment(assign, canon_by_id, report.errors, source)
                for assign, source in sources
            ),
            return_exceptions=True,
        )

        for r in results:
            if isinstance(r, Exception):
                report.errors.append(exception_text(r))
                continue
            for item in r:
                report.items.append(item)
                if item.status == "aligned":
                    report.aligned += 1
                elif item.status == "missing":
                    report.missing += 1
                elif item.status == "modified":
                    report.modified += 1
                elif item.status == "extra":
                    report.extra += 1
                elif item.status == "error":
                    report.errored += 1

        # Previously the denominator was ``aligned + missing + modified``
        # so a site with 5 aligned + 50 extra VLANs reported **100 %**
        # aligned. ``extra`` IS drift (canonical and actual disagree)
        # so include it. ``errored`` devices we can't measure — exclude
        # them from the score and surface separately so operators can
        # tell "Device offline" apart from "VLAN drift".
        total_checks = report.aligned + report.missing + report.modified + report.extra
        if total_checks > 0:
            report.score = round((report.aligned / total_checks) * 100, 1)
        elif report.errored or report.errors:
            # Nothing was measured: 100 % aligned was shown for a site whose every
            # device failed to answer (E113).
            report.score = 0.0

        return report

    async def _not_told_apart(
        self,
        brain: SiteRoleAssignment,
        adapter: Any,
        vlans: Any,
        canon_by_id: dict[int, CanonicalVLAN],
    ) -> list[str]:
        """What to say of each FreeSDN VLAN whose tag the brain has more than once, where
        nothing tells which of them it is. The interfaces are read only for such a tag."""
        read = _wizard_vlans(vlans.data, [])
        twice = {
            tag
            for tag in canon_by_id
            if len(_one_per_port([v for v in read if v["tag"] == tag])) > 1
        }
        if not twice:
            return []
        interfaces = await adapter.get_interfaces()
        if not interfaces.success:
            return []
        rows = _wizard_vlans(vlans.data, _rows(interfaces.data, "interfaces"))
        chosen, said = _one_per_tag(
            [row for row in rows if row["tag"] in twice],
            {tag: _known_as(canon_by_id[tag], brain.gateway_id) for tag in twice},
        )
        return [said[tag] for tag in sorted(twice - {vlan["tag"] for vlan in chosen})]

    async def _source(self, assign: SiteRoleAssignment) -> Any:
        """What the database has to compare a device: the gateway and its adapter, or the
        VLANs the network module holds of a controller."""
        if assign.device_type == "gateway":
            return await self._reach(assign.gateway_id)
        return await self._get_controller_vlans(assign.controller_id)

    async def _check_device_alignment(
        self,
        assign: SiteRoleAssignment,
        canon_by_id: dict[int, CanonicalVLAN],
        said: list[str],
        source: Any = None,
    ) -> list[AlignmentItem]:
        """Check a single device's VLANs against canonical state. ``said``: the report's
        ``errors``, for a brain's VLAN an import leaves alone (the page shows them, and reads
        the report again after each import, whose own reply it does not show). ``source``:
        its ``_source``, or why there is none."""
        items: list[AlignmentItem] = []

        try:
            if source is None:
                source = await self._source(assign)
            if isinstance(source, Exception):
                raise source
            if assign.device_type == "gateway":
                gw, adapter = source
                brain = assign.role == NetworkRole.BRAIN
                # A brain with a tag twice is read twice, as in the import.
                limit = (2 if brain else 1) * _DEVICE_TIMEOUT
                async with self._ask(gw, adapter, "VLAN alignment check", limit=limit):
                    ar = await adapter.get_vlan_devices()
                    if ar.success and brain:
                        said.extend(await self._not_told_apart(assign, adapter, ar, canon_by_id))
                if not ar.success:
                    # An error row, not "every VLAN is missing" (E113).
                    raise ReconciliationError(ar.error or "The VLANs could not be read")
                # OPNsense answers {"vlans": [...]}, the others a list.
                device_vlans = _rows(ar.data, "vlans", "rows")
            else:
                # Controller: its VLANs as the network module has them
                device_vlans = source
        except Exception as exc:
            # Was ``status="missing"`` with ``vlan_id=0`` — inflated the
            # ``missing`` counter for every offline device and hid the
            # real cause (unreachable adapter) behind a confusing "VLAN
            # 0 is missing" row. Surface a distinct ``error`` status so
            # the FE can render "Device unreachable" separately.
            items.append(
                AlignmentItem(
                    vlan_id=0,
                    vlan_name="",
                    device_id=assign.device_id,
                    device_type=assign.device_type,
                    device_role=assign.role,
                    status="error",
                    details={
                        "error": reply_text(failure_name(exc)),
                        "message": reply_text(exc)[:200],
                    },
                )
            )
            return items

        # Normalize VLAN id across vendor response shapes — adapters
        # variously surface the field as ``vlan_id``, ``tag``,
        # ``vlan``, or embed it in the name (e.g., "vlan10"). Skip
        # entries with no numeric id but log them so a vendor that
        # adds a new key doesn't silently disappear from alignment
        # checks.
        device_vlan_ids = set()
        skipped_no_vlan_id: list[Any] = []
        for dv in device_vlans:
            vid_raw = (
                dv.get("vlan_id")
                or dv.get("tag")
                or dv.get("vlan")
                or dv.get("vid")  # MikroTik / OPNsense surface
                or dv.get("VlanID")  # UniFi camelCase
            )
            if vid_raw is None:
                # Last resort: extract digits from the name field
                # (covers "vlan10" / "VLAN 20" / "vlan_30" styles).
                name = str(dv.get("name", "")) or str(dv.get("description", ""))
                import re

                m = re.search(r"\d+", name)
                if m:
                    vid_raw = m.group(0)
            if vid_raw is None:
                skipped_no_vlan_id.append(dv)
                continue
            try:
                device_vlan_ids.add(int(vid_raw))
            except (TypeError, ValueError):
                skipped_no_vlan_id.append(dv)
        if skipped_no_vlan_id:
            logger.warning(
                "Drift check for device %s skipped %d VLAN row(s) with no "
                "parseable id — vendor response shape may have drifted",
                assign.device_id,
                len(skipped_no_vlan_id),
            )

        # Check canonical VLANs exist on device
        for vid, canon in canon_by_id.items():
            if vid in device_vlan_ids:
                items.append(
                    AlignmentItem(
                        vlan_id=vid,
                        vlan_name=canon.name,
                        canonical_vlan_uuid=canon.id,
                        device_id=assign.device_id,
                        device_type=assign.device_type,
                        device_role=assign.role,
                        status="aligned",
                    )
                )
            else:
                items.append(
                    AlignmentItem(
                        vlan_id=vid,
                        vlan_name=canon.name,
                        canonical_vlan_uuid=canon.id,
                        device_id=assign.device_id,
                        device_type=assign.device_type,
                        device_role=assign.role,
                        status="missing",
                    )
                )

        # Check for extra VLANs on device (not in canonical)
        for vid in device_vlan_ids:
            if vid not in canon_by_id:
                items.append(
                    AlignmentItem(
                        vlan_id=vid,
                        vlan_name=f"VLAN {vid}",
                        device_id=assign.device_id,
                        device_type=assign.device_type,
                        device_role=assign.role,
                        status="extra",
                    )
                )

        return items

    # ── 3. Distribute to Limbs ───────────────────────────────────────────

    async def distribute_to_limbs(
        self,
        role_map: SiteRoleMap,
        *,
        org_id: UUID,
        vlan_ids: list[int] | None = None,
        device_ids: list[UUID] | None = None,
        dry_run: bool = False,
    ) -> DistributeResult:
        """
        Push canonical VLAN L2 configuration to all limb devices.

        Only pushes L2 config (VLAN ID + name + tagged ports).
        L3 config (subnet, gateway, DHCP) stays on the brain.

        If *vlan_ids* is provided, only distribute those specific VLANs.

        If *device_ids* is provided, only distribute to those specific
        limb devices — used to retry a partial failure against just
        the previously-failed limbs without re-running the full
        distribution against limbs that already accepted the change.

        """
        result = DistributeResult()

        # Load canonical VLANs
        canon_stmt = select(CanonicalVLAN).where(
            CanonicalVLAN.site_id == role_map.site_id,
            CanonicalVLAN.organization_id == org_id,
            CanonicalVLAN.deleted_at.is_(None),
        )
        if vlan_ids is not None:
            canon_stmt = canon_stmt.where(CanonicalVLAN.vlan_id.in_(vlan_ids))
        canon_vlans = (await self.db.execute(canon_stmt)).scalars().all()

        if not canon_vlans:
            result.errors.append("No canonical VLANs to distribute")
            return result

        # Get limb assignments
        limbs = [a for a in role_map.assignments if a.role == NetworkRole.LIMB]

        # Targeted retry — only push to the operator-supplied subset.
        # Used to re-run against previously-failed limbs without
        # re-touching the already-correct ones.
        if device_ids:
            allowed = {str(d) for d in device_ids}
            limbs = [a for a in limbs if str(a.device_id) in allowed]

        if not limbs:
            result.errors.append("No limb devices assigned")
            return result

        if dry_run:
            for limb in limbs:
                for vlan in canon_vlans:
                    result.details.append(
                        {
                            "device_id": str(limb.device_id),
                            "device_type": limb.device_type,
                            "vlan_id": vlan.vlan_id,
                            "vlan_name": vlan.name,
                            "action": "would_create",
                        }
                    )
                    result.distributed += 1
            return result

        # One staged change group for the whole distribution: a ledger row per
        # limb and VLAN, every limb preflighted (registered, not deleted, its
        # adapter can create the VLAN, it answers) before any VLAN is created,
        # and the first refusal stops the rest. VLANs already created are NOT
        # removed again: a limb may have had the VLAN before, and deleting it
        # there would destroy configuration the operator kept. They are reported
        # as created, and ``failed_devices`` names the limbs to retry.
        from fastapi import HTTPException

        from app.services.device_writes import apply_group_through_staging

        members = []
        details: dict[str, dict[str, Any]] = {}
        limb_of: dict[str, str] = {}
        limb_vlans: dict[str, tuple[Any, CanonicalVLAN]] = {}
        #: What a controller took: its id here, the VLAN, and its own id for that.
        made: list[tuple[UUID, CanonicalVLAN, str]] = []
        self._listed_ids = {}
        for limb in limbs:
            for vlan in canon_vlans:
                key = f"{limb.device_id}:{vlan.vlan_id}"
                details[key] = {
                    "device_id": str(limb.device_id),
                    "device_type": limb.device_type,
                    "vlan_id": vlan.vlan_id,
                    "vlan_name": vlan.name,
                }
                limb_of[key] = str(limb.device_id)
                limb_vlans[key] = (limb, vlan)
                members.append(await self._limb_member(key, limb, vlan, org_id=org_id))

        failed_device_ids: set[str] = set()
        unresolved_device_ids: set[str] = set()
        try:
            outcome = await apply_group_through_staging(
                self.db,
                members,
                # Distribute to limbs has never taken a force flag; unchanged.
                force=True,
                actor_id=request_actor_id(),
                notes=f"distribute {len(canon_vlans)} VLAN(s) to {len(limbs)} limb(s)",
            )
        except HTTPException as exc:
            # Read-only mode: refused before any limb was contacted.
            for key, detail in details.items():
                detail["action"] = "not_applied"
                detail["error"] = str(exc.detail)
                result.skipped += 1
                result.details.append(detail)
                failed_device_ids.add(limb_of[key])
            result.errors.append(str(exc.detail))
        else:
            for member in outcome.members:
                detail = details[member.key]
                if member.status == "applied":
                    detail["action"] = "created"
                    result.distributed += 1
                    if listed := self._listed_ids.get(member.key):
                        limb, vlan = limb_vlans[member.key]
                        made.append((limb.controller_id, vlan, listed))
                elif member.status == "not_applied":
                    detail["action"] = "not_applied"
                    detail["error"] = member.reason or "not applied"
                    result.skipped += 1
                    failed_device_ids.add(limb_of[member.key])
                elif member.status == "reconciliation_required":
                    # It may be on the limb: not offered for a targeted retry.
                    detail["action"] = "failed"
                    detail["error"] = (
                        f"outcome unknown: {member.reason}; check the device, then discard "
                        "its pending change (marked reconciliation required) before retrying"
                    )
                    result.failed += 1
                    unresolved_device_ids.add(limb_of[member.key])
                else:
                    detail["action"] = "failed"
                    detail["error"] = member.reason or member.status
                    result.failed += 1
                    failed_device_ids.add(limb_of[member.key])
                    logger.warning(
                        "Failed to push VLAN %s to device %s: %s",
                        detail["vlan_id"],
                        detail["device_id"],
                        member.reason,
                    )
                result.details.append(detail)
            if outcome.preflight_refused:
                result.errors.append("A limb refused the preflight, so no VLAN was created")

        # Cross-limb consistency status: if ANY limb saw a failure,
        # the site is in an incomplete state. ``partial_failure``
        # tells the UI to render a warning banner; ``failed_devices``
        # gives the operator the exact device IDs to feed back into
        # ``device_ids=`` for a targeted retry.
        if unresolved_device_ids:
            result.partial_failure = True
            result.errors.append(
                f"{len(unresolved_device_ids)} limb(s) may have the VLAN: check them and "
                "discard their pending changes before retrying them"
            )
        if failed_device_ids:
            result.partial_failure = True
            result.failed_devices = sorted(failed_device_ids - unresolved_device_ids)
            logger.error(
                "Limb distribution partial failure on site %s — %d device(s) need retry: %s",
                role_map.site_id,
                len(failed_device_ids),
                result.failed_devices,
            )

        role_map.last_reconciled_at = datetime.now(UTC)
        await self._keep_controller_vlans(made)
        return result

    # ── Adapter helpers ──────────────────────────────────────────────────

    async def _gateway(self, gateway_id: UUID) -> Any:
        """The gateway's row."""
        from app.modules.firewall.models import GatewayConnection

        gw = (
            await self.db.execute(
                select(GatewayConnection).where(
                    GatewayConnection.id == gateway_id,
                    GatewayConnection.deleted_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if gw is None:
            # A soft-deleted gateway is never written to: it used to be loaded
            # with db.get, which ignores deleted_at, so a distribution pushed to
            # a gateway the operator had removed.
            raise ReconciliationError(f"Gateway {gateway_id} not found")
        return gw

    async def _get_gateway_adapter(self, gateway_id: UUID):
        """Load the appropriate adapter for a gateway device."""
        from app.modules.firewall.gateway_service import GatewayService

        return GatewayService(self.db)._build_adapter(await self._gateway(gateway_id))

    async def _reach(self, gateway_id: UUID) -> tuple[Any, Any]:
        """A gateway to read and its adapter. One whose sync is switched off, or that did
        not answer lately, is left alone as by every other check: it was contacted all the
        same (E1490)."""
        gw = await self._gateway(gateway_id)
        if not _may_contact(gw):
            raise ReconciliationError(_why_not_contacted(gw))
        return gw, await self._get_gateway_adapter(gateway_id)

    @asynccontextmanager
    async def _ask(self, gw: Any, adapter: Any, holder: str, *, limit: float) -> AsyncIterator[Any]:
        """``adapter`` connected for ``limit`` seconds at most, once it is its turn at the
        device: these reads landed on a gateway a poll was talking to (E1490)."""
        async with (
            _DEVICE_SEMAPHORE,
            _contact(gw, adapter, holder, by_user=True, limit=limit) as connected,
        ):
            if connected is None:
                raise ReconciliationError(_BUSY)
            yield connected

    async def _get_controller_vlans(self, controller_id: UUID) -> list[dict]:
        """Get VLANs from a controller via the network module."""
        from app.models.core import Controller

        # ``app.models.network`` has never existed -- the network module's VLAN
        # model is ``Network`` in app/modules/network/models.py (table
        # network.vlans). The old import raised ModuleNotFoundError on the
        # first line of this method, and the caller at :399 catches Exception
        # and records status="error", so every CONTROLLER limb in a
        # reconciliation preview reported an adapter error instead of its
        # VLANs. Only device limbs (which take the branch above) ever worked.
        from app.modules.network.models import Network as VLAN

        ctrl = await self.db.get(Controller, controller_id)
        if ctrl is None:
            raise ReconciliationError(f"Controller {controller_id} not found")

        # Query Layer 0 VLANs for this controller
        vlan_stmt = select(VLAN).where(
            VLAN.controller_id == controller_id,
            VLAN.deleted_at.is_(None),
        )
        vlans = (await self.db.execute(vlan_stmt)).scalars().all()
        return [
            {
                "vlan_id": v.vlan_id,
                "name": v.name,
                "subnet": getattr(v, "subnet", ""),
            }
            for v in vlans
        ]

    async def _limb_member(self, key: str, limb: Any, vlan: CanonicalVLAN, *, org_id: UUID) -> Any:
        """One limb's part of a distribution: its ledger row, preflight and write."""
        if limb.device_type == "controller":
            return await self._controller_limb_member(key, limb.controller_id, vlan, org_id)
        return await self._gateway_limb_member(key, limb.gateway_id, vlan, org_id)

    async def _controller_limb_member(
        self, key: str, controller_id: UUID, vlan: CanonicalVLAN, org_id: UUID
    ) -> Any:
        """A controller limb (Omada, UniFi)."""
        from fastapi import HTTPException

        from app.models.core import Controller
        from app.services.adapter_factory import (
            build_adapter_for_controller,
            enter_record_site,
            sites_of_records,
        )
        from app.services.adapter_staging import GroupMember
        from app.services.device_writes import adapter_implements

        body = {"vlan_id": vlan.vlan_id, "name": vlan.name, "purpose": vlan.purpose}
        ctrl = await self.db.get(Controller, controller_id)
        refusal: str | None = None
        adapter: Any = None
        organization_id, site_id = org_id, None
        read_from: set[str] = set()
        if ctrl is None or ctrl.deleted_at is not None:
            # A soft-deleted controller is never written to.
            refusal = "the controller is no longer registered"
        else:
            organization_id, site_id = await controller_scope(self.db, ctrl.id)
            read_from = await sites_of_records(self.db, ctrl)
            try:
                # Was `await get_adapter(ctrl, self.db)`. get_adapter is
                # synchronous and takes (controller_type, host, username,
                # password), so that call raised TypeError before a single
                # packet reached the device.
                adapter = build_adapter_for_controller(ctrl)
            except Exception as exc:  # noqa: BLE001 - the preflight reports it
                refusal = f"its adapter could not be built ({failure_name(exc)})"
            else:
                if not adapter_implements(adapter, "create_vlan"):
                    refusal = "this controller's adapter cannot create a VLAN"

        async def _preflight(adapter: Any = adapter, refusal: str | None = refusal) -> Any:
            if refusal:
                return refusal
            try:
                async with adapter:
                    # The adapter keeps the site for ``_create``.
                    await enter_record_site(adapter, ctrl, vlan.site_id, read_from=read_from)
                    return await limb_refusal(adapter, ctrl.name, vlan.vlan_id, connected=True)
            except HTTPException as exc:
                return reply_text(str(exc.detail))
            except Exception as exc:  # noqa: BLE001 - the reason is the answer
                return f"the controller did not answer ({failure_name(exc)})"

        # Only Omada's create_vlan takes the network as a dict; every other
        # controller's takes (vlan_id, name), the BaseAdapter contract. Handing
        # UniFi the dict made the dict its VLAN id. /network/vlans/distribute
        # calls them the same way.
        as_dict = ctrl is not None and (ctrl.controller_type or "").lower() == "omada"

        async def _create(adapter: Any = adapter, as_dict: bool = as_dict) -> Any:
            async def _write() -> Any:
                async with adapter:
                    if as_dict:
                        made = await adapter.create_vlan(body)
                    else:
                        made = await adapter.create_vlan(vlan.vlan_id, vlan.name)
                    with suppress(TimeoutError):
                        self._listed_ids[key] = await asyncio.wait_for(
                            vlan_records.listed_vlan_id(adapter, vlan.vlan_id, made),
                            timeout=_LISTED_TIMEOUT,
                        )
                    return made

            return await asyncio.wait_for(_write(), timeout=_DEVICE_TIMEOUT + _LISTED_TIMEOUT)

        return GroupMember(
            key=key,
            organization_id=organization_id,
            controller_id=ctrl.id if ctrl is not None and refusal is None else None,
            site_id=site_id,
            feature="network.vlan.limb",
            operation="create",
            target_id=str(vlan.vlan_id),
            payload={**body, "controller_id": str(controller_id)},
            perform=_create,
            preflight=_preflight,
        )

    async def _keep_controller_vlans(self, made: list[tuple[UUID, CanonicalVLAN, str]]) -> None:
        """Keep the VLANs that controllers just took as the network module keeps one, under the
        controller's own id for it. The alignment check reads those records: it went on calling
        the VLAN missing until the next sync, and a second distribution was refused by the
        controller as a duplicate (E1693).

        The VLANs are on the controllers by now, so an error here is logged and is not the
        distribution's: the next sync makes the record. Controllers in one order, so two
        distributions never wait on each other; committed before the answer, after which the
        page reads the alignment again."""
        try:
            for controller_id, vlan, listed in sorted(made, key=lambda m: (str(m[0]), m[2])):
                await self._record_controller_vlan(controller_id, vlan, listed)
            await self.db.commit()
        except Exception:
            logger.exception("The VLANs were made on the controllers, but not recorded here")
            await self.db.rollback()

    async def _record_controller_vlan(
        self, controller_id: UUID, vlan: CanonicalVLAN, listed: str
    ) -> None:
        from app.models.core import Controller
        from app.modules.network.models import Network

        # A sync that read the VLAN meanwhile has its record already.
        await vlan_records.lock_controller(self.db, controller_id)
        known = await self.db.scalar(
            select(Network.id)
            .where(
                Network.controller_id == controller_id,
                Network.external_id == listed,
                Network.deleted_at.is_(None),
            )
            .limit(1)
        )
        ctrl = await self.db.get(Controller, controller_id)
        if known is not None or ctrl is None:
            return
        # The site a sync would give it: a role map can name a controller of another site,
        # whose VLANs belong there unless a site of its own is mapped to this one.
        mapped = {str(site).lower() for site in (ctrl.site_mappings or {}).values()}
        record = Network(
            controller_id=controller_id,
            site_id=vlan.site_id if str(vlan.site_id) in mapped else ctrl.site_id,
            external_id=listed,
            name=vlan.name,
            vlan_id=vlan.vlan_id,
            description=vlan.description,
            dhcp_enabled=False,
        )
        self.db.add(record)
        await self.db.flush()
        # One record changes a VLAN (D4).
        other = await vlan_records.writer_elsewhere(self.db, record, ctrl, listed)
        vlan_records.mark(record, vlan_records.NOT_CREATED if other else vlan_records.CREATED)

    async def _gateway_limb_member(
        self, key: str, gateway_id: UUID, vlan: CanonicalVLAN, org_id: UUID
    ) -> Any:
        """A gateway limb (L2 only: a tagged interface).

        Written with the gateway adapter's own limb entrypoint, ``create_vlan``, as the
        distribution engine writes a gateway limb; each adapter picks the parent
        interface from its gateway settings. This lane called ``create_vlan_device``,
        which no adapter implements, so every gateway limb was refused at the
        preflight (gate 10 follow-up).
        """
        from app.core.device_slot import gateway_address, gateway_slot_key
        from app.modules.firewall.gateway_service import GatewayService
        from app.modules.firewall.models import GatewayConnection
        from app.services.adapter_staging import GroupMember
        from app.services.device_writes import adapter_implements

        body = {"vlan_id": vlan.vlan_id, "name": vlan.name}
        gw = await self.db.get(GatewayConnection, gateway_id)
        refusal: str | None = None
        adapter: Any = None
        if gw is None or gw.deleted_at is not None:
            # A soft-deleted gateway is never written to.
            refusal = "the gateway is no longer registered"
        elif gw.site_id != vlan.site_id:
            # Moved to another site before this plan, its old site's role map left: the
            # VLAN is its old site's (12-18 review, High).
            refusal = "the gateway is at another site than the VLAN"
        else:
            try:
                adapter = await self._get_gateway_adapter(gateway_id)
            except Exception as exc:  # noqa: BLE001 - the preflight reports it
                refusal = f"its adapter could not be built ({failure_name(exc)})"
            else:
                if not adapter_implements(adapter, "create_vlan"):
                    refusal = "this gateway's adapter cannot create a VLAN"

        async def _preflight(adapter: Any = adapter, refusal: str | None = refusal) -> Any:
            if refusal:
                return refusal
            try:
                async with adapter:
                    return await limb_refusal(adapter, gw.name, vlan.vlan_id, connected=True)
            except Exception as exc:  # noqa: BLE001 - the reason is the answer
                return f"the gateway did not answer ({failure_name(exc)})"

        def _where(row: Any) -> tuple[Any, ...]:
            # Its site too: a gateway moved to another site of the organization is no
            # longer this site's limb (12-17 late review, High).
            return (gateway_address(row), row.vendor, row.org_id, row.site_id)

        planned = _where(gw) if gw is not None else None

        async def _create() -> Any:
            # The adapter is built again for the write, from the gateway as it is now:
            # the preflight's was built before the group ran, and the gateway may have
            # been removed or pointed at other hardware while earlier limbs ran; the
            # create then reached the old box (12-17 evening logic review, High).
            # Nothing is sent then. The row is held (FOR SHARE) from this check to the
            # end of the send, so a save that moves or removes the gateway waits for the
            # write; a gateway has no reach lock, and a move between the check and the
            # send still reached the old box (12-17 late review, High). The hold is taken
            # in a session of its own, closed once the send ends: on the request's, it
            # lasted until the request ended, and a save of the gateway waited through
            # every later limb (12-18 review, Medium).
            async with ledger_session(self.db) as held:
                now = (
                    await held.execute(
                        select(GatewayConnection)
                        .where(
                            GatewayConnection.id == gateway_id,
                            GatewayConnection.deleted_at.is_(None),
                        )
                        .with_for_update(read=True)
                        .execution_options(populate_existing=True)
                    )
                ).scalar_one_or_none()
                if now is None or _where(now) != planned or now.site_id != vlan.site_id:
                    # A refusal the group reports in words: any other exception reaches
                    # the reply as its class name only.
                    from fastapi import HTTPException

                    raise HTTPException(status_code=409, detail=_GATEWAY_CHANGED)
                fresh = GatewayService(self.db)._build_adapter(now)

                async def _write() -> Any:
                    async with fresh:
                        return await fresh.create_vlan(vlan_id=vlan.vlan_id, name=vlan.name)

                return await asyncio.wait_for(_write(), timeout=_DEVICE_TIMEOUT)

        live = gw is not None and refusal is None
        return GroupMember(
            key=key,
            organization_id=gw.org_id if gw is not None else org_id,
            controller_id=None,
            site_id=gw.site_id if gw is not None else None,
            feature="network.vlan.limb_gateway",
            operation="create",
            target_id=str(gateway_id),
            payload={**body, "gateway_id": str(gateway_id)},
            perform=_create,
            preflight=_preflight,
            slot_key=gateway_slot_key(gw) if live else None,
        )
