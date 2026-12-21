# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Import Wizard Service
====================================

6-step brownfield import and reconciliation workflow.

Steps:
  1. Discover  – scan connected devices at the site
  2. Assign    – user picks brain / limb roles
  3. Scan      – full config pull from brain + limbs
  4. Reconcile – user resolves conflicts
  5. Apply     – execute reconciliation via Distribution Engine
  6. Verify    – re-scan and confirm
"""

from __future__ import annotations

import ipaddress
import logging
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.url_secrets import reply_text
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.adapter_helpers import build_adapter
from app.modules.gateway.models import (
    ImportSession,
    ImportStatus,
)
from app.modules.gateway.services.sync_service import _as_int, _first, _rows

logger = logging.getLogger(__name__)


class ImportWizardError(Exception):
    """Base import wizard error."""


class ImportSessionNotFoundError(ImportWizardError):
    def __init__(self, session_id: UUID):
        super().__init__(f"Import session not found: {session_id}")


# The reconcile choices the wizard page offers. "import" and "adopt_brain" make the
# brain's VLAN a FreeSDN VLAN and distribute it to the limbs; the others leave the
# devices as they are. The API used to allow adopt/skip/merge/ignore only, so the
# page's own choices were refused and the wizard could not finish (fsdn-lab,
# 2026-12-10), while the apply step acted on "import" alone.
WIZARD_DECISIONS = frozenset({"import", "adopt_brain", "adopt_limb", "keep_both", "ignore"})
_IMPORT_DECISIONS = frozenset({"import", "adopt_brain"})
WIZARD_ROLES = frozenset({"brain", "limb"})


def _l3(address: Any, prefix: Any) -> tuple[str, str]:
    """(address, subnet in CIDR form) of an interface address, or ("", "").

    ``address`` may carry its prefix ("10.0.10.1/24", RouterOS); otherwise
    ``prefix`` is a length ("24": OPNsense, pfSense, OpenWrt) or a mask.
    """
    text = str(address or "").strip()
    if not text:
        return "", ""
    if "/" not in text:
        bits = str(prefix or "").strip()
        if not bits:
            return "", ""
        text = f"{text}/{bits}"
    try:
        found = ipaddress.ip_interface(text)
    except ValueError:
        return "", ""
    return str(found.ip), str(found.network)


def _interface_l3(interfaces: list[dict[str, Any]]) -> dict[str, tuple[str, str]]:
    """Each interface device's address and subnet, by every name the row gives it."""
    found: dict[str, tuple[str, str]] = {}
    for row in interfaces:
        l3 = _l3(
            _first(row, "ipv4_address", "ipaddr", "addr4"),
            _first(row, "ipv4_subnet", "subnet", "mask"),
        )
        if not l3[0]:
            continue
        for key in ("device", "if", "name"):
            name = str(row.get(key) or "").strip()
            if name:
                found.setdefault(name, l3)
    return found


def _wizard_vlans(data: Any, interfaces: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A VLAN read in the wizard's shape: tag, description, parent, device, subnet and
    gateway_ip (the page shows these; the apply step makes the FreeSDN VLAN from them).

    OPNsense answers ``{"vlans": [...]}`` with ``tag``; RouterOS, OpenWrt and pfSense
    answer a list with ``vlan_id`` or ``tag`` (the scan read ``data.get("vlans")`` only,
    so a list failed the device's scan). A VLAN row carries no subnet on OPNsense or
    pfSense: it comes from the interface on the VLAN's device.
    """
    by_device = _interface_l3(interfaces)
    vlans: list[dict[str, Any]] = []
    for row in _rows(data, "vlans", "rows"):
        tag = _as_int(_first(row, "tag", "vlan_id", "vlan-id", "vlan"))
        if not tag:
            continue
        device = str(_first(row, "device", "vlanif", "name") or "").strip()
        address, subnet = _l3(
            _first(row, "address", "ipv4_address"), _first(row, "ipv4_subnet", "subnet")
        )
        if not address and device:
            address, subnet = by_device.get(device, ("", ""))
        vlans.append(
            {
                "tag": tag,
                "description": str(_first(row, "description", "descr", "comment", "name") or ""),
                "parent": str(_first(row, "parent", "if", "interface") or ""),
                "device": device,
                "subnet": subnet,
                "gateway_ip": address,
            }
        )
    return vlans


def _decision_tag(key: str) -> int | None:
    """The VLAN tag of a decision key ("vlan:<tag>"), or None."""
    kind, _, tag = str(key).partition(":")
    return _as_int(tag) if kind == "vlan" else None


class ImportService:
    """6-step brownfield import wizard."""

    def __init__(self, db: AsyncSession):
        self.db = db

    # ── Session CRUD ─────────────────────────────────────────────────────

    async def _get_session(
        self,
        session_id: UUID,
        *,
        org_id: UUID | None = None,
    ) -> ImportSession:
        q = select(ImportSession).where(ImportSession.id == session_id)
        if org_id is not None:
            q = q.where(ImportSession.organization_id == org_id)
        result = await self.db.execute(q)
        sess = result.scalar_one_or_none()
        if sess is None:
            raise ImportSessionNotFoundError(session_id)
        return sess

    async def get_session(
        self,
        session_id: UUID,
        *,
        org_id: UUID | None = None,
    ) -> ImportSession:
        return await self._get_session(session_id, org_id=org_id)

    # ── Step 1: Discover ─────────────────────────────────────────────────

    async def start_session(
        self,
        org_id: UUID,
        site_id: UUID,
        *,
        initiated_by: UUID | None = None,
    ) -> ImportSession:
        """Start a new import session — runs Step 1 (Discover)."""
        session = ImportSession(
            organization_id=org_id,
            site_id=site_id,
            current_step=1,
            status=ImportStatus.IN_PROGRESS,
            initiated_by=initiated_by,
        )
        self.db.add(session)
        await self.db.flush()

        # Auto-discover devices at the site (scoped to org)
        devices = await self._discover_devices(site_id, org_id=org_id)
        session.discovered_devices = devices
        session.current_step = 2
        await self.db.flush()
        await self.db.refresh(session)
        return session

    async def _discover_devices(
        self,
        site_id: UUID,
        *,
        org_id: UUID | None = None,
    ) -> dict[str, Any]:
        """Scan for gateway-capable devices at the site (org-scoped)."""
        from app.modules.firewall.models import GatewayConnection

        q = select(GatewayConnection).where(
            GatewayConnection.site_id == site_id,
            GatewayConnection.deleted_at.is_(None),
        )
        if org_id is not None:
            q = q.where(GatewayConnection.org_id == org_id)
        result = await self.db.execute(q)
        gateways = result.scalars().all()

        devices: dict[str, Any] = {}
        for gw in gateways:
            devices[str(gw.id)] = {
                "name": gw.name,
                "vendor": gw.vendor,
                "host": gw.host,
                "is_online": gw.is_online,
                "detected_version": gw.detected_version,
            }
        return devices

    # ── Step 2→3: Assign Roles & Scan ────────────────────────────────────

    async def submit_roles(
        self,
        session_id: UUID,
        assignments: list[dict[str, Any]],
        *,
        org_id: UUID | None = None,
    ) -> ImportSession:
        """Save the roles as the site's role map and scan the devices (Step 3).

        The roles were kept on the session only: the apply step distributes with the
        site's role map, so a site without one (the lab's sites, 2026-12-10) had nothing
        distributed while the session still ended "completed, verified".
        """
        session = await self._get_session(session_id, org_id=org_id)
        if session.current_step != 2:
            raise ImportWizardError(f"Expected step 2, got step {session.current_step}")

        found = {str(k) for k in (session.discovered_devices or {})}
        for a in assignments:
            if str(a.get("gateway_id")) not in found:
                raise ImportWizardError(
                    f"Gateway {a.get('gateway_id')} was not discovered at this site"
                )
            if a.get("role") not in WIZARD_ROLES:
                raise ImportWizardError(f"Role must be brain or limb, not {a.get('role')!r}")
        if sum(1 for a in assignments if a.get("role") == "brain") != 1:
            raise ImportWizardError("Assign exactly one device as the brain")

        session.role_assignments = {
            "assignments": assignments,
        }
        await self._write_role_map(session, assignments)

        # Step 3 — scan devices
        scan = await self._scan_devices(session)
        session.scan_results = scan["results"]
        session.conflicts = scan["conflicts"]
        session.current_step = 4
        await self.db.flush()
        await self.db.refresh(session)
        return session

    async def _write_role_map(
        self, session: ImportSession, assignments: list[dict[str, Any]]
    ) -> None:
        """Set the site's role map from the wizard's roles.

        The site's other assignments (controllers, gateways the wizard did not
        discover) are kept, except a brain: the wizard names the brain. A gateway
        already in the map keeps its priority, DHCP suppression and capabilities.
        """
        from app.modules.gateway.models import NetworkRole
        from app.modules.gateway.services.role_map_service import (
            RoleMapError,
            RoleMapService,
        )

        service = RoleMapService(self.db)
        existing = await service.get_role_map(session.site_id, org_id=session.organization_id)
        chosen = {str(a["gateway_id"]): str(a["role"]) for a in assignments}
        before = {
            str(old.gateway_id): old
            for old in (existing.assignments if existing else [])
            if old.gateway_id is not None
        }
        merged: list[dict[str, Any]] = []
        for old in existing.assignments if existing else []:
            if old.gateway_id is not None and str(old.gateway_id) in chosen:
                continue
            if str(old.role) == NetworkRole.BRAIN:
                continue
            merged.append(
                {
                    "gateway_id": str(old.gateway_id) if old.gateway_id else None,
                    "controller_id": str(old.controller_id) if old.controller_id else None,
                    "device_type": old.device_type,
                    "role": str(old.role),
                    "priority": old.priority,
                    "suppress_dhcp": old.suppress_dhcp,
                    "capabilities": old.capabilities or {},
                }
            )
        for gateway_id, role in chosen.items():
            old = before.get(gateway_id)
            merged.append(
                {
                    "gateway_id": gateway_id,
                    "device_type": "gateway",
                    "role": role,
                    "priority": old.priority if old else 0,
                    "suppress_dhcp": old.suppress_dhcp if old else False,
                    "capabilities": (old.capabilities or {}) if old else {},
                }
            )
        try:
            await service.upsert_role_map(session.organization_id, session.site_id, merged)
        except RoleMapError as exc:
            raise ImportWizardError(str(exc)) from exc

    async def _scan_devices(self, session: ImportSession) -> dict[str, Any]:
        """Pull full config from all devices and identify conflicts."""
        results: dict[str, Any] = {
            "brain_vlans": [],
            "limb_vlans": {},
            "brain_dhcp": [],
            "brain_dns": [],
            "brain_interfaces": [],
        }
        conflicts: list[dict[str, Any]] = []
        assignments = (session.role_assignments or {}).get("assignments", [])

        # Batch-load all referenced gateways in one query (avoid N+1)
        # Scoped to organization to prevent cross-org device access
        gw_ids = [a.get("gateway_id") for a in assignments if a.get("gateway_id")]
        gw_map: dict[str, GatewayConnection] = {}
        if gw_ids:
            gw_result = await self.db.execute(
                select(GatewayConnection).where(
                    GatewayConnection.id.in_(gw_ids),
                    GatewayConnection.org_id == session.organization_id,
                    GatewayConnection.deleted_at.is_(None),
                )
            )
            gw_map = {str(gw.id): gw for gw in gw_result.scalars().all()}

        def unread(gw_id: Any, what: str) -> None:
            conflicts.append(
                {
                    "type": "scan_error",
                    "device_id": str(gw_id),
                    "error": f"{what} could not be read",
                }
            )

        for assignment in assignments:
            gw_id = assignment.get("gateway_id")
            role = assignment.get("role", "limb")
            if not gw_id:
                continue

            gw = gw_map.get(str(gw_id))
            if gw is None:
                continue

            adapter = build_adapter(gw)
            try:
                async with adapter:
                    if role == "brain":
                        iface_res = await adapter.get_interfaces()
                        interfaces = (
                            _rows(iface_res.data, "interfaces") if iface_res.success else []
                        )
                        results["brain_interfaces"] = interfaces
                        if not iface_res.success:
                            unread(gw_id, "Interfaces")

                        vlan_res = await adapter.get_vlan_devices()
                        if vlan_res.success:
                            results["brain_vlans"] = _wizard_vlans(vlan_res.data, interfaces)
                        else:
                            unread(gw_id, "VLANs")

                        dhcp_res = await adapter.get_dhcp_leases()
                        if dhcp_res.success:
                            results["brain_dhcp"] = _rows(dhcp_res.data, "leases")
                        else:
                            unread(gw_id, "DHCP leases")

                        # Optional: an adapter without DNS overrides answers not-supported.
                        dns_res = await adapter.get_dns_overrides()
                        if dns_res.success:
                            results["brain_dns"] = _rows(
                                dns_res.data, "records", "overrides", "hosts", "rows"
                            )

                    elif role == "limb":
                        # A limb here is a gateway: its VLANs are its VLAN devices. The
                        # switch call get_vlans() answers a bare list, and reading
                        # .success on it failed every gateway limb's scan (OpenWrt).
                        vlan_res = await adapter.get_vlan_devices()
                        if vlan_res.success:
                            results["limb_vlans"][str(gw_id)] = _wizard_vlans(vlan_res.data, [])
                        else:
                            unread(gw_id, "VLANs")
            except Exception as exc:
                logger.warning("Scan failed for device %s: %s", gw_id, exc)
                conflicts.append(
                    {
                        "type": "scan_error",
                        "device_id": str(gw_id),
                        "error": reply_text(f"Device scan failed ({type(exc).__name__})"),
                    }
                )

        # A limb carrying a VLAN the brain serves DHCP on (its leases name the VLAN's
        # device, or vlan<tag>).
        dhcp_ifaces = {
            str(_first(lease, "interface", "if", "iface") or "")
            for lease in results.get("brain_dhcp", [])
        } - {""}
        served = {
            v["tag"]
            for v in results.get("brain_vlans", [])
            if v.get("device") in dhcp_ifaces or f"vlan{v['tag']}" in dhcp_ifaces
        }
        for limb_id, limb_vlans in results.get("limb_vlans", {}).items():
            for lv in limb_vlans:
                vlan_tag = lv.get("tag")
                if vlan_tag in served:
                    conflicts.append(
                        {
                            "type": "double_dhcp",
                            "vlan_id": vlan_tag,
                            "vlan_tag": vlan_tag,  # the page matches conflicts on this
                            "brain": "brain",
                            "limb": limb_id,
                            "message": f"VLAN {vlan_tag} has DHCP on both brain and limb",
                        }
                    )

        return {"results": results, "conflicts": conflicts}

    # ── Step 4→5: Reconcile & Apply ──────────────────────────────────────

    async def submit_reconciliation(
        self,
        session_id: UUID,
        decisions: dict[str, str],
        *,
        org_id: UUID | None = None,
    ) -> ImportSession:
        """Apply reconciliation decisions (Step 5)."""
        session = await self._get_session(session_id, org_id=org_id)
        if session.current_step != 4:
            raise ImportWizardError(f"Expected step 4, got step {session.current_step}")

        session.reconciliation_decisions = decisions

        # Step 5 — apply via Distribution Engine
        distributions, issues, imported = await self._apply_decisions(session, decisions)
        session.distribution_ids = [str(d) for d in distributions]

        # Step 6 — verify
        verification = await self._verify(session, imported, issues)
        session.verification_report = verification
        session.current_step = 6
        session.status = ImportStatus.COMPLETED
        await self.db.flush()
        await self.db.refresh(session)
        return session

    async def _apply_decisions(
        self, session: ImportSession, decisions: dict[str, str]
    ) -> tuple[list[UUID], list[dict[str, Any]], list[int]]:
        """Make the chosen brain VLANs FreeSDN VLANs and distribute each to the limbs.

        Returns the distribution ids, the issues (shown on the page as mismatches:
        ``vlan_tag`` and ``issue``) and the tags imported. A VLAN the engine refuses
        (one with no address on the brain cannot be routed) stays a FreeSDN VLAN with
        the engine's reason; the run used to stop at the first refusal or, with no role
        map, distribute nothing and report the import verified.
        """
        from app.modules.gateway.models import CanonicalVLAN
        from app.modules.gateway.services.distribution_service import (
            DistributionError,
            DistributionService,
        )
        from app.modules.gateway.services.role_map_service import RoleMapService

        distribution_ids: list[UUID] = []
        issues: list[dict[str, Any]] = []
        imported: list[int] = []
        dist_svc = DistributionService(self.db)
        role_map = await RoleMapService(self.db).get_role_map(
            session.site_id, org_id=session.organization_id
        )
        brain_vlans = {v.get("tag"): v for v in (session.scan_results or {}).get("brain_vlans", [])}

        def issue(tag: int, kind: str, text: str) -> None:
            issues.append({"vlan_tag": tag, "type": kind, "issue": text})

        for key, action in decisions.items():
            tag = _decision_tag(key)
            if tag is None:
                continue
            if action == "adopt_limb":
                issue(
                    tag,
                    "not_applied",
                    "Not applied: FreeSDN takes a VLAN's definition from the brain. The "
                    "devices were left as they are.",
                )
                continue
            if action not in _IMPORT_DECISIONS:
                continue
            match = brain_vlans.get(tag)
            if match is None:
                issue(tag, "not_found", "The scan did not find this VLAN on the brain.")
                continue
            managed = await self.db.scalar(
                select(CanonicalVLAN.id).where(
                    CanonicalVLAN.organization_id == session.organization_id,
                    CanonicalVLAN.site_id == session.site_id,
                    CanonicalVLAN.vlan_id == tag,
                    CanonicalVLAN.deleted_at.is_(None),
                )
            )
            if managed is not None:
                issue(
                    tag,
                    "already_managed",
                    "Already a FreeSDN VLAN at this site: distribute it from the VLAN page.",
                )
                continue

            vlan = CanonicalVLAN(
                organization_id=session.organization_id,
                site_id=session.site_id,
                vlan_id=tag,
                name=(match.get("description") or f"VLAN {tag}")[:255],
                subnet=match.get("subnet") or "",
                gateway_ip=match.get("gateway_ip") or "",
                dhcp_enabled=False,
                management_state="adopted",
            )
            self.db.add(vlan)
            await self.db.flush()
            imported.append(tag)

            if role_map is None:
                issue(tag, "not_distributed", "This site has no role map: nothing distributed.")
                continue
            try:
                record = await dist_svc.distribute_vlan(
                    vlan, role_map, triggered_by=session.initiated_by
                )
            except DistributionError as exc:
                issue(tag, "not_distributed", f"Not distributed: {exc}")
                continue
            distribution_ids.append(record.id)
            if str(record.status) != "completed":
                issue(
                    tag,
                    "distribution_failed",
                    f"Distribution {record.status}: {record.error_message or 'see the VLAN page'}",
                )

        logger.info(
            "Applied %d distributions for import session %s",
            len(distribution_ids),
            session.id,
        )
        return distribution_ids, issues, imported

    async def _verify(
        self, session: ImportSession, imported: list[int], issues: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Re-read the brain and confirm each imported VLAN is still there."""
        mismatches: list[dict[str, Any]] = list(issues)

        assignments = (session.role_assignments or {}).get("assignments", [])
        brain_assignment = next(
            (a for a in assignments if a.get("role") == "brain"),
            None,
        )
        gw = None
        if brain_assignment and brain_assignment.get("gateway_id") and imported:
            gw_result = await self.db.execute(
                select(GatewayConnection).where(
                    GatewayConnection.id == brain_assignment["gateway_id"],
                    GatewayConnection.org_id == session.organization_id,
                    GatewayConnection.deleted_at.is_(None),
                )
            )
            gw = gw_result.scalar_one_or_none()
        if gw is not None:
            live: set[int] | None = None
            try:
                async with build_adapter(gw) as adapter:
                    vlan_res = await adapter.get_vlan_devices()
                    if vlan_res.success:
                        live = {v["tag"] for v in _wizard_vlans(vlan_res.data, [])}
            except Exception as exc:
                logger.warning("Verification scan failed: %s", exc)
            if live is None:
                mismatches.append(
                    {
                        "vlan_tag": None,
                        "type": "verify_failed",
                        "issue": "The brain's VLANs could not be read back.",
                    }
                )
            else:
                for tag in imported:
                    if tag not in live:
                        mismatches.append(
                            {
                                "vlan_tag": tag,
                                "type": "vlan_missing_on_device",
                                "issue": "Not on the brain when read back.",
                            }
                        )

        return {
            "status": "verified" if not mismatches else "mismatches_found",
            "timestamp": datetime.now(UTC).isoformat(),
            "imported": imported,
            "mismatches": mismatches,
        }

    # ── Cancel ───────────────────────────────────────────────────────────

    async def cancel_session(
        self,
        session_id: UUID,
        *,
        org_id: UUID | None = None,
    ) -> ImportSession:
        session = await self._get_session(session_id, org_id=org_id)
        session.status = ImportStatus.CANCELLED
        await self.db.flush()
        await self.db.refresh(session)
        return session
