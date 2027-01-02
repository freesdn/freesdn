# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Data Import/Export Service
==========================================

Service for full system import/export with:
- Unified export format (JSON/YAML)
- Full system or selective export
- Import with conflict resolution (skip/overwrite/merge)
- Import from UniFi/Meraki/generic formats
- Validation/preview before import
- Rollback mechanism for failed imports
"""

from __future__ import annotations

import io
import json
import logging
import re
import secrets
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import Uuid, column, func, select, table, text

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.models.import_export import ExportJob, ImportJob

from app.core.controller_diagnostics import NOTHING_CONTACTED
from app.core.private_files import read_private, write_private
from app.core.redaction import redact_secrets
from app.core.security_utils import MAX_CONFIG_IMPORT_BYTES, validate_target_host
from app.core.url_secrets import exception_text, reply_text
from app.models.core import ControllerType
from app.models.devices import device_mac, normalize_device_type

logger = logging.getLogger(__name__)

# Directory for temporary import/export files
DATA_DIR = Path("/tmp/freesdn_data")


# Maximum rows exported per entity type to prevent OOM on large databases. A list that
# is cut says so among the warnings of the file, which an import shows.
EXPORT_ROW_LIMIT = 10_000
# 500 switches have more ports than that; read as plain columns, not as whole records.
EXPORT_PORT_LIMIT = 100_000

# The file of an export limited to some sites starts with this. Until 27.01.0-beta.2 such
# a file held the whole organization and was named like any other, so a file without it is
# not shown to a user limited to those sites (``exported_file_is_limited``).
_LIMITED_FILE_PREFIX = "export_sites_"

#: Foreign keys on one of the tables an import fills. Asked of the database and not of
#: the models: a disabled plugin's table takes part in a delete too.
_REFERENCES = text(
    """
    SELECT cn.nspname AS schema_name, c.relname AS table_name, a.attname AS column_name
    FROM pg_constraint k
    JOIN pg_class c ON c.oid = k.conrelid
    JOIN pg_namespace cn ON cn.oid = c.relnamespace
    JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = k.conkey[1]
    WHERE k.contype = 'f' AND k.conparentid = 0 AND cardinality(k.conkey) = 1
      AND k.confrelid = to_regclass(:parent)
    ORDER BY 1, 2, 3
    """
)

#: The tables FreeSDN fills by itself, by polling, scoring and logging. Their rows do not
#: hold an import back: they go with the device, the controller or the site, or lose the
#: reference to it. A table that is not named here (a plugin's, for one) holds.
_SYSTEM_ROWS = frozenset(
    {
        "core.device_firmware_status",
        "devices.device_clients",
        "devices.device_health",
        "devices.device_lifecycle_log",
        "devices.device_ports",
        "devices.discovered_hosts",
        "devices.topology_edges",
        "enterprise.health_daily_snapshots",
        "events.alerts",
        "events.incidents",
        "network.client_roaming_events",
        "network.dot1x_auth_events",
        "network.link_aggregation_groups",
        "network.topology_links",
        "vpn.vpn_events",
    }
)

_SLUG_STRIP = re.compile(r"[^a-z0-9-]+")

# Every device belongs to a site, and an import takes no target site, so the
# vendor formats (UniFi, Meraki, generic JSON or CSV) had nowhere to put a device:
# each insert failed on site_id and took the whole job down with it.
NO_TARGET_SITE = (
    "Importing {fmt} devices is not available yet: every device belongs to a site and "
    "this import takes no target site. Export and import in FreeSDN format instead."
)

YAML_NOT_READ = (
    "A YAML file cannot be imported. Make the export again as JSON and import that file instead."
)


#: The import waited for another save of the same sites, and the database ended the wait.
SITES_BUSY = (
    "The sites of this file were being changed at the same time, so nothing was imported. "
    "Try again: import the file once more in a moment."
)


def _why_not_stored(kind: str, row: dict[str, Any], error: Exception) -> str | Exception:
    """Why a row of the file was not imported, for the job's list of errors. The database's
    own text is its statement, which is hidden as one that may hold a credential: what is
    already there, or what the row lacks, is said here, with the row's own value."""
    from sqlalchemy.exc import DBAPIError

    from app.core.controller_reach import lock_wait_lost

    if not isinstance(error, DBAPIError):
        return error
    logger.warning("A %s of an import could not be stored", kind, exc_info=error)
    if lock_wait_lost(error):
        return f"Another change held this {kind} at the same time, so it was not stored"
    code = getattr(error.orig, "sqlstate", None)
    if code == "23505" and kind == "device":
        return f"Another device already has the MAC address {row.get('mac_address')}"
    if code == "23505" and kind == "site":
        return f"Another site already has the name {row.get('name')}, or one like it"
    column = getattr(getattr(error.orig, "__cause__", None), "column_name", None)
    if code == "23502" and column:
        return f"This {kind} has no {column} in the file"
    return f"The database could not store this {kind}; check the values of its row"


def _never_imported(preview: dict[str, Any], source_format: str) -> dict[str, Any]:
    """The preview of a file that ``run_import`` refuses whatever it holds. It said "valid",
    and the import that followed always failed (E1193)."""
    reason = YAML_NOT_READ if source_format == "yaml" else NO_TARGET_SITE.format(fmt=source_format)
    return {
        **preview,
        "valid": False,
        "source_format": source_format,
        "errors": [*preview.get("errors", []), reason],
    }


def _site_slug_base(name: str) -> str:
    slug = _SLUG_STRIP.sub("-", name.strip().lower()).strip("-")
    return slug[:80] or "site"


def exported_file_is_limited(job: Any) -> bool:
    """Whether the file of an export that names sites holds only those sites. True while
    there is no file yet."""
    return not job.file_path or Path(job.file_path).name.startswith(_LIMITED_FILE_PREFIX)


class DataImportExportService:
    """
    Service for full system data import/export.
    """

    # =========================================================================
    # Export Jobs
    # =========================================================================

    @staticmethod
    async def create_export_job(
        session: AsyncSession,
        *,
        export_format: str = "json",
        scope: str = "full",
        entity_types: list[str] | None = None,
        entity_filters: dict[str, Any] | None = None,
        organization_id: UUID | None = None,
        site_ids: list[UUID] | None = None,
        created_by: UUID | None = None,
    ) -> ExportJob:
        """Create a new export job record."""
        from app.models.import_export import ExportJob, JobStatus

        job = ExportJob(
            status=JobStatus.PENDING,
            export_format=export_format,
            scope=scope,
            entity_types=entity_types or [],
            entity_filters=entity_filters or {},
            organization_id=organization_id,
            site_ids=[str(s) for s in site_ids] if site_ids else [],
            created_by=created_by,
        )
        session.add(job)
        await session.flush()
        return job

    @staticmethod
    async def get_export_job(
        session: AsyncSession,
        job_id: UUID,
    ) -> ExportJob | None:
        from app.models.import_export import ExportJob

        result = await session.execute(select(ExportJob).where(ExportJob.id == job_id))
        return result.scalar_one_or_none()

    @staticmethod
    async def list_export_jobs(
        session: AsyncSession,
        created_by: UUID | None = None,
        limit: int = 20,
    ) -> tuple[list[ExportJob], int]:
        from app.models.import_export import ExportJob

        base = select(ExportJob)
        count_base = select(func.count(ExportJob.id))

        if created_by:
            base = base.where(ExportJob.created_by == created_by)
            count_base = count_base.where(ExportJob.created_by == created_by)

        total = (await session.execute(count_base)).scalar_one()
        result = await session.execute(base.order_by(ExportJob.created_at.desc()).limit(limit))
        return list(result.scalars().all()), total

    @staticmethod
    async def run_export(
        session: AsyncSession,
        job_id: UUID,
    ) -> dict[str, Any]:
        """
        Execute an export job. Collects entities and writes to file.
        Called by Celery task.
        """
        from app.models.import_export import ExportJob, JobStatus

        # Held until the caller's commit: the sweep of abandoned jobs leaves it alone.
        job = (
            await session.execute(select(ExportJob).where(ExportJob.id == job_id).with_for_update())
        ).scalar_one_or_none()
        if not job:
            return {"error": "Job not found"}

        job.status = JobStatus.IN_PROGRESS
        await session.flush()

        try:
            data = await DataImportExportService._collect_export_data(session, job)
            job.total_entities = data.get("total_entities", 0)
            job.exported_entities = job.total_entities

            # Serialize
            if job.export_format == "yaml":
                try:
                    import yaml

                    content = yaml.dump(data, default_flow_style=False, allow_unicode=True)
                except ImportError:
                    content = json.dumps(data, indent=2, default=str)
            else:
                content = json.dumps(data, indent=2, default=str)

            content_bytes = content.encode("utf-8")

            # Write file
            prefix = _LIMITED_FILE_PREFIX if job.site_ids else "export_"
            filename = f"{prefix}{job.id}_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}"
            ext = "yaml" if job.export_format == "yaml" else "json"
            filepath = DATA_DIR / f"{filename}.{ext}"
            write_private(filepath, content_bytes)

            job.file_path = str(filepath)
            job.file_size_bytes = len(content_bytes)
            job.download_url = f"/api/v1/data/exports/{job.id}/download"
            job.progress_pct = 100.0
            job.status = JobStatus.COMPLETED
            job.completed_at = datetime.now(UTC)
            await session.flush()

            return {
                "status": "completed",
                "entities": job.exported_entities,
                "file_size": job.file_size_bytes,
            }

        except Exception as e:
            job.status = JobStatus.FAILED
            job.error_message = reply_text(e)
            await session.flush()
            logger.error("Export job %s failed: %s", job_id, e)
            raise

    @staticmethod
    async def _capped(
        session: AsyncSession,
        data: dict[str, Any],
        what: str,
        stmt: Any,
        limit: int | None = None,
    ) -> list[Any]:
        """The rows of ``stmt``, at most ``limit``. A cut list was written like a whole
        one, and an import of it left the rest out without a word (E1895)."""
        limit = EXPORT_ROW_LIMIT if limit is None else limit
        found = (await session.execute(stmt.limit(limit + 1))).all()
        rows = [row[0] if len(row) == 1 else row for row in found]
        if len(rows) > limit:
            there = await session.scalar(select(func.count()).select_from(stmt.subquery()))
            data.setdefault("warnings", []).insert(
                0, f"Only {limit} of {there} {what} are in this file"
            )
        return rows[:limit]

    @staticmethod
    async def _collect_export_data(
        session: AsyncSession,
        job: ExportJob,
    ) -> dict[str, Any]:
        """Collect all entities for export based on scope."""
        from app.models.core import Controller, Organization, Site, User
        from app.models.devices import Device, DevicePort

        data: dict[str, Any] = {
            "format_version": "2.0",
            "exported_at": datetime.now(UTC).isoformat(),
            "scope": job.scope,
            "entities": {},
            "total_entities": 0,
        }

        scope = job.scope
        entity_types = job.entity_types or []

        total = 0

        # SECURITY (tenant isolation): every query below is constrained to the
        # job's organization. Sites/Users/Agents/VPN carry organization_id
        # directly; Controllers and Devices link to the org only through their
        # Site; DevicePorts only through their Device. Without these predicates
        # the export returned EVERY tenant's data to any org_admin (cross-tenant
        # data breach). org_id is always set by the endpoint (_org_id(user)
        # raises if absent), so unconditional scoping is correct.
        org_id = job.organization_id
        # An export limited to some sites holds those sites' records only: it is shown to
        # a user granted these sites and no other (``_export_visible_to``). Deleted rows
        # stay out: an import made them live again.
        only_sites = [UUID(str(s)) for s in job.site_ids or [] if s]
        in_scope = [Site.organization_id == org_id, Site.deleted_at.is_(None)]
        if job.site_ids:
            in_scope.append(Site.id.in_(only_sites))
        org_sites_subq = select(Site.id).where(*in_scope).scalar_subquery()
        org_devices_subq = (
            select(Device.id)
            .where(Device.site_id.in_(org_sites_subq), Device.deleted_at.is_(None))
            .scalar_subquery()
        )

        # --- Organizations ---
        if scope in ("full", "custom") and (scope == "full" or "organizations" in entity_types):
            orgs = (
                (
                    await session.execute(
                        select(Organization)
                        .where(Organization.id == org_id)
                        .limit(EXPORT_ROW_LIMIT)
                    )
                )
                .scalars()
                .all()
            )
            data["entities"]["organizations"] = [
                {
                    "id": str(o.id),
                    "name": o.name,
                    "slug": getattr(o, "slug", None),
                    "description": getattr(o, "description", None),
                }
                for o in orgs
            ]
            total += len(data["entities"]["organizations"])

        # --- Sites ---
        if scope in ("full", "sites", "custom") and (scope != "custom" or "sites" in entity_types):
            sites = await DataImportExportService._capped(
                session, data, "sites", select(Site).where(*in_scope).order_by(Site.id)
            )
            data["entities"]["sites"] = [
                {
                    "id": str(s.id),
                    "name": s.name,
                    "organization_id": str(s.organization_id) if s.organization_id else None,
                    "address": getattr(s, "address", None),
                    "timezone": getattr(s, "timezone", None),
                }
                for s in sites
            ]
            total += len(data["entities"]["sites"])

        # --- Controllers ---
        if scope in ("full", "controllers", "custom") and (
            scope != "custom" or "controllers" in entity_types
        ):
            controllers = await DataImportExportService._capped(
                session,
                data,
                "controllers",
                select(Controller)
                .where(Controller.site_id.in_(org_sites_subq), Controller.deleted_at.is_(None))
                .order_by(Controller.id),
            )
            data["entities"]["controllers"] = [
                {
                    "id": str(c.id),
                    "name": c.name,
                    "controller_type": str(c.controller_type),
                    "host": getattr(c, "host", None),
                    "port": getattr(c, "port", None),
                    "site_id": str(c.site_id) if c.site_id else None,
                    "status": str(c.status) if c.status else None,
                }
                for c in controllers
            ]
            total += len(data["entities"]["controllers"])

        # --- Devices ---
        if scope in ("full", "devices", "custom") and (
            scope != "custom" or "devices" in entity_types
        ):
            devices = await DataImportExportService._capped(
                session,
                data,
                "devices",
                select(Device)
                .where(Device.site_id.in_(org_sites_subq), Device.deleted_at.is_(None))
                .order_by(Device.id),
            )
            data["entities"]["devices"] = [
                {
                    "id": str(d.id),
                    "name": d.name,
                    "device_type": str(d.device_type) if d.device_type else None,
                    "mac_address": getattr(d, "mac_address", None),
                    "ip_address": getattr(d, "ip_address", None),
                    "model": getattr(d, "model", None),
                    "firmware_version": getattr(d, "firmware_version", None),
                    "site_id": str(d.site_id) if getattr(d, "site_id", None) else None,
                    "controller_id": str(d.controller_id)
                    if getattr(d, "controller_id", None)
                    else None,
                    "status": str(d.status) if d.status else None,
                    "config": getattr(d, "config", None),
                    "metadata": redact_secrets(d.device_metadata or {}),
                }
                for d in devices
            ]
            total += len(data["entities"]["devices"])
            if job.site_ids:
                left_behind = await DataImportExportService._controllers_of_other_sites(
                    session, job, in_scope[0], [d.controller_id for d in devices], only_sites
                )
                if left_behind:
                    data.setdefault("warnings", []).extend(left_behind)

            # Ports
            ports = await DataImportExportService._capped(
                session,
                data,
                "ports",
                select(
                    DevicePort.id,
                    DevicePort.device_id,
                    DevicePort.port_number,
                    DevicePort.name,
                    DevicePort.port_type,
                    DevicePort.status,
                    DevicePort.speed_mbps,
                    DevicePort.vlan_id,
                )
                .where(DevicePort.device_id.in_(org_devices_subq))
                .order_by(DevicePort.device_id, DevicePort.id),
                EXPORT_PORT_LIMIT,
            )
            data["entities"]["device_ports"] = [
                {
                    "id": str(p.id),
                    "device_id": str(p.device_id),
                    "port_number": getattr(p, "port_number", None),
                    "name": getattr(p, "name", None),
                    "port_type": str(p.port_type) if getattr(p, "port_type", None) else None,
                    "status": str(p.status) if p.status else None,
                    "speed": p.speed_mbps,
                    "vlan_id": getattr(p, "vlan_id", None),
                }
                for p in ports
            ]
            total += len(data["entities"]["device_ports"])

        # --- Users (sanitized, no passwords) ---
        if scope in ("full", "users", "custom") and (scope != "custom" or "users" in entity_types):
            from app.models.core import UserSiteAccess

            org_users = [User.organization_id == org_id, User.deleted_at.is_(None)]
            if job.site_ids:
                # The accounts granted one of these sites; the others belong to the
                # organization, not to a site.
                org_users.append(
                    User.id.in_(
                        select(UserSiteAccess.user_id).where(UserSiteAccess.site_id.in_(only_sites))
                    )
                )
            users = await DataImportExportService._capped(
                session, data, "users", select(User).where(*org_users).order_by(User.id)
            )
            data["entities"]["users"] = [
                {
                    "id": str(u.id),
                    "email": u.email,
                    "full_name": getattr(u, "full_name", None),
                    "role": str(u.role) if u.role else None,
                    "organization_id": str(u.organization_id)
                    if getattr(u, "organization_id", None)
                    else None,
                    "is_active": getattr(u, "is_active", True),
                }
                for u in users
            ]
            total += len(data["entities"]["users"])

        # --- Agents ---
        if scope in ("full", "agents", "custom") and (
            scope != "custom" or "agents" in entity_types
        ):
            from app.models.agents import RemoteAgent

            org_agents = [RemoteAgent.organization_id == org_id, RemoteAgent.deleted_at.is_(None)]
            if job.site_ids:
                org_agents.append(RemoteAgent.site_id.in_(only_sites))
            agents = await DataImportExportService._capped(
                session,
                data,
                "agents",
                select(RemoteAgent).where(*org_agents).order_by(RemoteAgent.id),
            )
            data["entities"]["agents"] = [
                {
                    "id": str(a.id),
                    "name": a.name,
                    "agent_type": str(a.agent_type) if a.agent_type else None,
                    "status": str(a.status) if a.status else None,
                    "site_id": str(a.site_id) if getattr(a, "site_id", None) else None,
                    "host": getattr(a, "host", None),
                    "version": getattr(a, "version", None),
                }
                for a in agents
            ]
            total += len(data["entities"]["agents"])

        # --- VPN ---
        if scope in ("full", "vpn", "custom") and (scope != "custom" or "vpn" in entity_types):
            from app.models.vpn import VPNConnectionRecord

            # A VPN connection belongs to the organization, not to a site.
            vpns = (
                []
                if job.site_ids
                else await DataImportExportService._capped(
                    session,
                    data,
                    "VPN connections",
                    select(VPNConnectionRecord)
                    .where(VPNConnectionRecord.organization_id == org_id)
                    .order_by(VPNConnectionRecord.id),
                )
            )
            data["entities"]["vpn_connections"] = [
                {
                    "id": str(v.id),
                    "name": v.name,
                    "vpn_type": str(v.vpn_type) if v.vpn_type else None,
                    "status": str(v.status) if v.status else None,
                    "endpoint": getattr(v, "endpoint", None),
                    "metadata": redact_secrets(v.extra_data or {}),
                }
                for v in vpns
            ]
            total += len(data["entities"]["vpn_connections"])

        data["total_entities"] = total
        return data

    @staticmethod
    async def _controllers_of_other_sites(
        session: AsyncSession,
        job: ExportJob,
        own_site: Any,
        used: list[UUID | None],
        only_sites: list[UUID],
    ) -> list[str]:
        """A warning for each controller that manages exported devices but belongs to a
        site the export leaves out: an import adds these devices without a controller.
        Its record stays out, because the file is shown to a user of these sites, and its
        name when whoever asked for the export may not see its site."""
        from app.core.site_access import resolve_actor_site_grants
        from app.models.core import Controller, Site

        seen: set[UUID] | None = set()
        if job.created_by is not None:
            with suppress(PermissionError):
                seen = await resolve_actor_site_grants(session, job.created_by)
        rows = await session.execute(
            select(Controller.id, Controller.name, Controller.site_id)
            .join(Site, Controller.site_id == Site.id)
            .where(
                Controller.id.in_({c for c in used if c is not None}),
                Controller.site_id.not_in(only_sites),
                Controller.deleted_at.is_(None),
                own_site,
            )
            .order_by(Controller.name)
        )
        return [
            (
                f'Controller "{row.name}"'
                if seen is None or row.site_id in seen
                else "A controller of another site"
            )
            + f" manages {used.count(row.id)} of these devices but belongs "
            "to a site that is not part of this export: an import adds them without a controller"
            for row in rows
        ]

    # =========================================================================
    # Import Jobs
    # =========================================================================

    @staticmethod
    async def create_import_job(
        session: AsyncSession,
        *,
        source_format: str = "freesdn",
        conflict_resolution: str = "skip",
        organization_id: UUID | None = None,
        original_filename: str | None = None,
        file_path: str | None = None,
        file_size_bytes: int | None = None,
        created_by: UUID | None = None,
    ) -> ImportJob:
        """Create a new import job record."""
        from app.models.import_export import ImportJob, JobStatus

        job = ImportJob(
            status=JobStatus.PENDING,
            source_format=source_format,
            conflict_resolution=conflict_resolution,
            organization_id=organization_id,
            original_filename=original_filename,
            file_path=file_path,
            file_size_bytes=file_size_bytes,
            created_by=created_by,
        )
        session.add(job)
        await session.flush()
        return job

    @staticmethod
    async def get_import_job(
        session: AsyncSession,
        job_id: UUID,
    ) -> ImportJob | None:
        from app.models.import_export import ImportJob

        result = await session.execute(select(ImportJob).where(ImportJob.id == job_id))
        return result.scalar_one_or_none()

    @staticmethod
    async def list_import_jobs(
        session: AsyncSession,
        created_by: UUID | None = None,
        limit: int = 20,
    ) -> tuple[list[ImportJob], int]:
        from app.models.import_export import ImportJob

        base = select(ImportJob)
        count_base = select(func.count(ImportJob.id))

        if created_by:
            base = base.where(ImportJob.created_by == created_by)
            count_base = count_base.where(ImportJob.created_by == created_by)

        total = (await session.execute(count_base)).scalar_one()
        result = await session.execute(base.order_by(ImportJob.created_at.desc()).limit(limit))
        return list(result.scalars().all()), total

    @staticmethod
    async def validate_import_file(
        file_path: str,
        source_format: str = "freesdn",
    ) -> dict[str, Any]:
        """
        Validate an import file and return a preview.
        Does NOT require a DB session – purely file-based.
        """
        filepath = Path(file_path)
        if not filepath.exists():
            return {"valid": False, "errors": ["File not found"]}

        try:
            content = read_private(filepath, MAX_CONFIG_IMPORT_BYTES).decode("utf-8")
        except (OSError, UnicodeError):
            return {"valid": False, "errors": ["Import file is unavailable, unsafe or too large"]}

        try:
            if source_format in ("freesdn", "generic_json"):
                data = json.loads(content)
            elif source_format == "yaml":
                # Not even read: no YAML file is ever imported, and a few lines of nested
                # aliases became gigabytes in the preview (E1330).
                return _never_imported({"valid": True, "errors": [], "warnings": []}, "yaml")
            elif source_format == "generic_csv":
                return _never_imported(
                    DataImportExportService._validate_csv(content), source_format
                )
            elif source_format == "unifi":
                data = json.loads(content)
                return _never_imported(DataImportExportService._validate_unifi(data), source_format)
            elif source_format == "meraki":
                data = json.loads(content)
                return _never_imported(
                    DataImportExportService._validate_meraki(data), source_format
                )
            else:
                return {"valid": False, "errors": [f"Unknown format: {source_format}"]}
        except (json.JSONDecodeError, Exception) as e:
            return {"valid": False, "errors": [f"Parse error: {str(e)}"]}

        preview = DataImportExportService._validate_freesdn(data)
        return preview if source_format == "freesdn" else _never_imported(preview, source_format)

    @staticmethod
    def _validate_freesdn(data: Any) -> dict[str, Any]:
        """Validate FreeSDN native export format."""
        errors: list[str] = []
        warnings: list[str] = []

        if not isinstance(data, dict):
            # A list, a number or an empty file read as JSON or YAML: a 500 (E962).
            return {"valid": False, "errors": ["This is not a FreeSDN export"]}
        if "format_version" not in data:
            warnings.append("No format_version found; assuming v2.0")
        # What the export said about itself (``_controllers_of_other_sites``).
        told = data.get("warnings")
        if isinstance(told, list):
            warnings += [str(w)[:500] for w in told[:20]]
        if "entities" not in data:
            errors.append("Missing 'entities' key")
            return {"valid": False, "errors": errors, "warnings": warnings}

        entities = data["entities"]
        if not isinstance(entities, dict):
            errors.append("'entities' is not an object")
            return {"valid": False, "errors": errors, "warnings": warnings}
        entity_summary = {}
        total = 0
        preview = []

        for entity_type, items in entities.items():
            if not isinstance(items, list):
                warnings.append(f"Entity '{entity_type}' is not a list, skipping")
                continue
            entity_summary[entity_type] = len(items)
            total += len(items)
            if any(not isinstance(item, dict) for item in items):
                errors.append(f"Entity '{entity_type}' holds something that is not an object")
                continue

            # Preview first 3 items
            for item in items[:3]:
                preview.append(
                    {
                        "type": entity_type,
                        "name": item.get("name", item.get("email", item.get("id", "?"))),
                        "id": item.get("id"),
                    }
                )

        return {
            "valid": len(errors) == 0,
            "source_format": "freesdn",
            "total_entities": total,
            "entity_summary": entity_summary,
            "conflicts": [],
            "warnings": warnings,
            "errors": errors,
            "preview_entities": preview,
        }

    @staticmethod
    def _validate_csv(content: str) -> dict[str, Any]:
        """Validate a generic CSV import."""
        import csv as csv_mod

        reader = csv_mod.DictReader(io.StringIO(content))
        rows = list(reader)
        if not rows:
            return {"valid": False, "errors": ["CSV is empty"]}

        fields = reader.fieldnames or []
        return {
            "valid": True,
            "source_format": "generic_csv",
            "total_entities": len(rows),
            "entity_summary": {"rows": len(rows)},
            "conflicts": [],
            "warnings": [f"CSV fields: {', '.join(fields)}"],
            "errors": [],
            "preview_entities": [
                {
                    "type": "row",
                    "name": r.get("name", r.get("hostname", f"row-{i}")),
                    "id": r.get("id"),
                }
                for i, r in enumerate(rows[:5])
            ],
        }

    @staticmethod
    def _validate_unifi(data: dict[str, Any]) -> dict[str, Any]:
        """Validate a UniFi controller export."""
        warnings = []
        entities = {}
        total = 0

        # UniFi exports typically have data[].
        items = data if isinstance(data, list) else data.get("data", [])
        if not items:
            # Could be a site export with devices under "devices"
            for key in ("devices", "clients", "networks", "wlans"):
                if key in data:
                    count = len(data[key]) if isinstance(data[key], list) else 0
                    entities[key] = count
                    total += count
        else:
            entities["devices"] = len(items)
            total = len(items)

        if total == 0:
            warnings.append("No recognizable UniFi entities found")

        return {
            "valid": total > 0,
            "source_format": "unifi",
            "total_entities": total,
            "entity_summary": entities,
            "conflicts": [],
            "warnings": warnings,
            "errors": [] if total > 0 else ["No entities found in UniFi export"],
            "preview_entities": [],
        }

    @staticmethod
    def _validate_meraki(data: dict[str, Any]) -> dict[str, Any]:
        """Validate a Meraki dashboard export."""
        warnings = []
        entities = {}
        total = 0

        # Meraki exports can be a list of devices or an org export
        if isinstance(data, list):
            entities["devices"] = len(data)
            total = len(data)
        else:
            for key in ("networks", "devices", "ssids", "vlans", "clients"):
                if key in data:
                    count = len(data[key]) if isinstance(data[key], list) else 0
                    entities[key] = count
                    total += count

        if total == 0:
            warnings.append("No recognizable Meraki entities found")

        return {
            "valid": total > 0,
            "source_format": "meraki",
            "total_entities": total,
            "entity_summary": entities,
            "conflicts": [],
            "warnings": warnings,
            "errors": [] if total > 0 else ["No entities found in Meraki export"],
            "preview_entities": [],
        }

    # =========================================================================
    # Import Execution
    # =========================================================================

    @staticmethod
    async def run_import(
        session: AsyncSession,
        job_id: UUID,
    ) -> dict[str, Any]:
        """
        Execute an import job.
        Called by Celery task.
        """
        from app.models.import_export import ImportJob, JobStatus

        # Held until the caller's commit: the sweep of abandoned jobs leaves it alone.
        job = (
            await session.execute(select(ImportJob).where(ImportJob.id == job_id).with_for_update())
        ).scalar_one_or_none()
        if not job:
            return {"error": "Job not found"}

        # Validate first
        job.status = JobStatus.VALIDATING
        await session.flush()

        if job.source_format != "freesdn":
            job.status = JobStatus.FAILED
            job.error_message = NO_TARGET_SITE.format(fmt=job.source_format)
            await session.flush()
            return {"error": job.error_message}

        if not job.file_path or not Path(job.file_path).exists():
            job.status = JobStatus.FAILED
            job.error_message = "Import file not found"
            await session.flush()
            return {"error": "File not found"}

        validation = await DataImportExportService.validate_import_file(
            job.file_path, job.source_format
        )
        job.validation_result = validation

        if not validation.get("valid", False):
            job.status = JobStatus.FAILED
            job.error_message = "; ".join(validation.get("errors", ["Validation failed"]))
            await session.flush()
            return {"error": job.error_message}

        # Parse file
        content = read_private(Path(job.file_path), MAX_CONFIG_IMPORT_BYTES).decode("utf-8")
        if job.source_format in ("freesdn", "generic_json"):
            data = json.loads(content)
        elif job.source_format == "generic_csv":
            import csv as csv_mod

            reader = csv_mod.DictReader(io.StringIO(content))
            data = {"entities": {"csv_rows": list(reader)}}
        else:
            data = json.loads(content)

        # Execute import
        job.status = JobStatus.IN_PROGRESS
        job.total_entities = validation.get("total_entities", 0)
        await session.flush()

        rollback_data: dict[str, list[str]] = {}
        imported = 0
        skipped = 0
        failed = 0
        errors: list[dict[str, Any]] = []

        try:
            if job.source_format == "freesdn":
                result = await DataImportExportService._import_freesdn(
                    session, data, job.conflict_resolution, job.organization_id
                )
            elif job.source_format == "unifi":
                result = await DataImportExportService._import_unifi(
                    session, data, job.conflict_resolution, job.organization_id
                )
            elif job.source_format == "meraki":
                result = await DataImportExportService._import_meraki(
                    session, data, job.conflict_resolution, job.organization_id
                )
            else:
                result = await DataImportExportService._import_generic(
                    session, data, job.conflict_resolution, job.organization_id
                )

            imported = result.get("imported", 0)
            skipped = result.get("skipped", 0)
            failed = result.get("failed", 0)
            errors = result.get("errors", [])
            rollback_data = result.get("rollback_data", {})

            job.imported_entities = imported
            job.skipped_entities = skipped
            job.failed_entities = failed
            job.errors = errors
            job.rollback_data = rollback_data
            job.result_summary = result.get("summary", {})
            job.progress_pct = 100.0
            job.status = JobStatus.COMPLETED
            job.completed_at = datetime.now(UTC)
            await session.flush()

            return {
                "status": "completed",
                "imported": imported,
                "skipped": skipped,
                "failed": failed,
            }

        except Exception as e:
            job.status = JobStatus.FAILED
            job.error_message = reply_text(e)
            job.rollback_data = rollback_data
            await session.flush()
            logger.error("Import job %s failed: %s", job_id, e)
            raise

    @staticmethod
    async def _import_freesdn(
        session: AsyncSession,
        data: dict[str, Any],
        conflict_resolution: str,
        organization_id: UUID | None = None,
    ) -> dict[str, Any]:
        """Import FreeSDN native format."""
        from sqlalchemy.exc import DBAPIError

        from app.models.core import Controller, Site
        from app.models.devices import Device
        from app.services.organization import OrganizationService
        from app.services.site_contents import hold_live_sites

        async def has_room(kind: str) -> bool:
            return organization_id is None or await OrganizationService(session).check_quota(
                organization_id, kind
            )

        async def refuse_over_quota(kind: str) -> None:
            """Before each new row; the refusal is that row's error (E1248)."""
            if not await has_room(kind):
                raise ValueError(f"The organization has as many {kind} as its quota allows")

        entities = data.get("entities", {})
        imported = 0
        skipped = 0
        failed = 0
        errors = []
        rollback_data: dict[str, list[str]] = {}
        # Remap exported (old) FK ids -> the ids that actually exist in THIS org
        # after import, so controllers/devices re-link to the right site /
        # controller instead of being created orphaned (site_id is NOT NULL, so
        # the previous code silently failed every controller/device). Resolving
        # FKs ONLY through these maps also preserves tenant isolation: an exported
        # site_id that isn't part of this import (e.g. a raw cross-tenant UUID) is
        # unmappable, so the child is rejected — never attached to an arbitrary site.
        site_id_map: dict[str, UUID] = {}
        controller_id_map: dict[str, UUID] = {}
        # Each entity is written in its own SAVEPOINT. A failed insert used to
        # leave the session in a failed transaction, so every later statement,
        # the job's own status included, raised "This Session's transaction has
        # been rolled back" and the whole import failed (lab, 2026-12-11).
        org_sites = [
            row
            for row in (
                await session.execute(
                    select(Site.id, Site.slug, Site.deleted_at).where(
                        Site.organization_id == organization_id
                    )
                )
            ).all()
            if row.deleted_at is None
        ]
        # The sites of the file that are here already are held until the import is saved,
        # all before the first row (``hold_live_sites``). One that was being deleted is gone
        # by now and is imported as a new one, as after the delete.
        named: set[UUID] = set()
        for site_data in entities.get("sites", []):
            try:
                named.add(UUID(str(site_data.get("id"))))
            except ValueError:
                continue  # without an id: a new site
        named &= {row.id for row in org_sites}
        try:
            async with session.begin_nested():
                # A quota locks the organization. Here already, as a discovery does it before
                # its sites: later, each of the two could wait for the other.
                await has_room("sites")
                held = await hold_live_sites(session, named, changes=conflict_resolution != "skip")
        except DBAPIError as exc:
            if getattr(exc.orig, "sqlstate", None) not in ("55P03", "40P01"):
                raise
            raise RuntimeError(SITES_BUSY) from exc
        org_sites = [row for row in org_sites if row.id in held or row.id not in named]
        org_site_ids = {row.id for row in org_sites}
        taken_slugs = {row.slug for row in org_sites}

        # Import sites
        for site_data in entities.get("sites", []):
            try:
                existing = None
                if site_data.get("id"):
                    from uuid import UUID as _UUID

                    try:
                        sid = _UUID(site_data["id"])
                        # SECURITY (tenant isolation): scope the conflict lookup
                        # to the importing org so an attacker-supplied UUID for
                        # another tenant's site cannot be matched and overwritten
                        # (IDOR). A non-matching id falls through to the insert
                        # path, which mints a brand-new site (new id) in the
                        # caller's org — no PK collision, no cross-tenant write.
                        if sid in org_site_ids:
                            existing = await session.get(Site, sid)
                    except (ValueError, Exception):
                        pass

                if existing:
                    if site_data.get("id"):
                        site_id_map[str(site_data["id"])] = existing.id
                    if conflict_resolution == "skip":
                        skipped += 1
                        continue
                    elif conflict_resolution == "overwrite":
                        async with session.begin_nested():
                            # Everything of a site that an export holds: the address
                            # and the timezone stayed as they were (E961).
                            existing.name = site_data.get("name", existing.name)
                            existing.address = site_data.get("address", existing.address)
                            existing.timezone = site_data.get("timezone") or existing.timezone
                            await session.flush()
                        imported += 1
                    elif conflict_resolution == "merge":
                        async with session.begin_nested():
                            for field in ("name", "address", "timezone"):
                                if site_data.get(field):
                                    setattr(existing, field, site_data[field])
                            await session.flush()
                        imported += 1
                else:
                    await refuse_over_quota("sites")
                    # slug is required and unique per organization; the import
                    # never set one, so every new site failed.
                    slug = _site_slug_base(str(site_data["name"]))
                    while slug in taken_slugs:
                        slug = (
                            f"{_site_slug_base(str(site_data['name']))[:73]}-{secrets.token_hex(3)}"
                        )
                    site = Site(
                        name=site_data["name"],
                        slug=slug,
                        organization_id=organization_id,
                        address=site_data.get("address"),
                        timezone=site_data.get("timezone") or "UTC",
                    )
                    async with session.begin_nested():
                        session.add(site)
                        await session.flush()
                    taken_slugs.add(slug)
                    if site_data.get("id"):
                        site_id_map[str(site_data["id"])] = site.id
                    rollback_data.setdefault("sites", []).append(str(site.id))
                    imported += 1
            except Exception as e:
                failed += 1
                errors.append(
                    {
                        "entity": "site",
                        "name": site_data.get("name"),
                        "error": reply_text(_why_not_stored("site", site_data, e)),
                    }
                )

        # Import controllers
        for ctrl_data in entities.get("controllers", []):
            try:
                # Re-link to the imported site (org-scoped via site_id_map). A
                # controller whose site isn't part of this import can't be placed.
                old_site = ctrl_data.get("site_id")
                new_site_id = site_id_map.get(str(old_site)) if old_site else None
                if new_site_id is None:
                    failed += 1
                    errors.append(
                        {
                            "entity": "controller",
                            "name": ctrl_data.get("name"),
                            "error": "unresolved site_id (site not part of this import / not in your org)",
                        }
                    )
                    continue
                existing_ctrl = await DataImportExportService._existing_in_sites(
                    session, Controller, ctrl_data.get("id"), org_site_ids
                )
                if existing_ctrl is not None:
                    controller_id_map[str(ctrl_data["id"])] = existing_ctrl
                    skipped += 1
                    continue
                if ctrl_data.get("controller_type") == ControllerType.GRANDSTREAM:
                    raise ValueError(NOTHING_CONTACTED)
                # One box, one spelling of its address (G10-19); a refusal is this
                # row's error.
                from app.services.public_host import look_up
                from app.services.same_box import refuse_another_spelling

                host = ctrl_data.get("host")
                if isinstance(host, str):
                    host = host.strip()
                # As when it is added on its page: never this server itself, or a
                # cloud's metadata address (E1328).
                addresses = await look_up(host)
                validate_target_host(host or "", addresses=addresses)
                await refuse_another_spelling(
                    session, host, org_id=organization_id, addresses=addresses
                )
                await refuse_over_quota("controllers")
                ctrl = Controller(
                    name=ctrl_data["name"],
                    controller_type=ctrl_data.get("controller_type", "generic"),
                    host=host,
                    port=ctrl_data.get("port"),
                    site_id=new_site_id,
                )
                async with session.begin_nested():
                    session.add(ctrl)
                    await session.flush()
                if ctrl_data.get("id"):
                    controller_id_map[str(ctrl_data["id"])] = ctrl.id
                rollback_data.setdefault("controllers", []).append(str(ctrl.id))
                imported += 1
            except Exception as e:
                failed += 1
                errors.append(
                    {
                        "entity": "controller",
                        "name": ctrl_data.get("name"),
                        "error": reply_text(_why_not_stored("controller", ctrl_data, e)),
                    }
                )

        # Import devices
        for dev_data in entities.get("devices", []):
            try:
                old_site = dev_data.get("site_id")
                new_site_id = site_id_map.get(str(old_site)) if old_site else None
                if new_site_id is None:
                    failed += 1
                    errors.append(
                        {
                            "entity": "device",
                            "name": dev_data.get("name"),
                            "error": "unresolved site_id (site not part of this import / not in your org)",
                        }
                    )
                    continue
                # controller_id is nullable: link if the controller came along in
                # this import, otherwise import the device unlinked rather than fail.
                old_ctrl = dev_data.get("controller_id")
                new_controller_id = controller_id_map.get(str(old_ctrl)) if old_ctrl else None
                if (
                    await DataImportExportService._existing_in_sites(
                        session, Device, dev_data.get("id"), org_site_ids
                    )
                    is not None
                ):
                    skipped += 1
                    continue
                await refuse_over_quota("devices")
                device = Device(
                    name=dev_data["name"],
                    device_type=normalize_device_type(dev_data.get("device_type")),
                    mac_address=device_mac(dev_data.get("mac_address")),
                    ip_address=dev_data.get("ip_address"),
                    model=dev_data.get("model"),
                    site_id=new_site_id,
                    controller_id=new_controller_id,
                )
                async with session.begin_nested():
                    session.add(device)
                    await session.flush()
                rollback_data.setdefault("devices", []).append(str(device.id))
                imported += 1
            except Exception as e:
                failed += 1
                errors.append(
                    {
                        "entity": "device",
                        "name": dev_data.get("name"),
                        "error": reply_text(_why_not_stored("device", dev_data, e)),
                    }
                )

        return {
            "imported": imported,
            "skipped": skipped,
            "failed": failed,
            "errors": errors,
            "rollback_data": rollback_data,
            "summary": {
                "sites": len(entities.get("sites", [])),
                "controllers": len(entities.get("controllers", [])),
                "devices": len(entities.get("devices", [])),
            },
        }

    @staticmethod
    async def _existing_in_sites(
        session: AsyncSession,
        model: Any,
        raw_id: Any,
        site_ids: set[UUID],
    ) -> UUID | None:
        """The id of a live controller or device that already exists on one of these sites.
        A deleted one does not count: the row was skipped as existing, and a new device
        was linked to the deleted controller."""
        if raw_id is None or not site_ids:
            return None
        try:
            wanted = UUID(str(raw_id))
        except ValueError:
            return None
        return (
            await session.execute(
                select(model.id).where(
                    model.id == wanted,
                    model.site_id.in_(site_ids),
                    model.deleted_at.is_(None),
                )
            )
        ).scalar_one_or_none()

    @staticmethod
    async def _import_unifi(
        session: AsyncSession,
        data: dict[str, Any],
        conflict_resolution: str,
        organization_id: UUID | None = None,
    ) -> dict[str, Any]:
        """Import UniFi controller export."""
        from app.models.devices import Device

        items = data if isinstance(data, list) else data.get("data", data.get("devices", []))
        imported = 0
        skipped = 0
        failed = 0
        errors = []
        rollback_data: dict[str, list[str]] = {}

        for item in items:
            try:
                name = item.get("name") or item.get("hostname") or item.get("mac", "unknown")
                device = Device(
                    name=name,
                    device_type=normalize_device_type(item.get("type")),
                    mac_address=item.get("mac"),
                    ip_address=item.get("ip"),
                    model=item.get("model"),
                    firmware_version=item.get("version"),
                )
                session.add(device)
                await session.flush()
                rollback_data.setdefault("devices", []).append(str(device.id))
                imported += 1
            except Exception as e:
                failed += 1
                errors.append(
                    {"entity": "device", "name": item.get("name"), "error": reply_text(e)}
                )

        return {
            "imported": imported,
            "skipped": skipped,
            "failed": failed,
            "errors": errors,
            "rollback_data": rollback_data,
            "summary": {"unifi_devices": len(items)},
        }

    @staticmethod
    async def _import_meraki(
        session: AsyncSession,
        data: dict[str, Any],
        conflict_resolution: str,
        organization_id: UUID | None = None,
    ) -> dict[str, Any]:
        """Import Meraki dashboard export."""
        from app.models.devices import Device

        items = data if isinstance(data, list) else data.get("devices", [])
        imported = 0
        skipped = 0
        failed = 0
        errors = []
        rollback_data: dict[str, list[str]] = {}

        for item in items:
            try:
                name = item.get("name") or item.get("serial", "unknown")
                device = Device(
                    name=name,
                    device_type=normalize_device_type(item.get("productType") or item.get("model")),
                    mac_address=item.get("mac"),
                    ip_address=item.get("lanIp") or item.get("wan1Ip"),
                    model=item.get("model"),
                    firmware_version=item.get("firmware"),
                )
                session.add(device)
                await session.flush()
                rollback_data.setdefault("devices", []).append(str(device.id))
                imported += 1
            except Exception as e:
                failed += 1
                errors.append(
                    {"entity": "device", "name": item.get("name"), "error": reply_text(e)}
                )

        return {
            "imported": imported,
            "skipped": skipped,
            "failed": failed,
            "errors": errors,
            "rollback_data": rollback_data,
            "summary": {"meraki_devices": len(items)},
        }

    @staticmethod
    async def _import_generic(
        session: AsyncSession,
        data: dict[str, Any],
        conflict_resolution: str,
        organization_id: UUID | None = None,
    ) -> dict[str, Any]:
        """Import generic JSON/CSV data as devices."""
        from app.models.devices import Device

        entities = data.get("entities", {})
        rows = entities.get("csv_rows", [])
        if not rows and isinstance(data, list):
            rows = data

        imported = 0
        failed = 0
        errors = []
        rollback_data: dict[str, list[str]] = {}

        for row in rows:
            try:
                name = row.get("name") or row.get("hostname") or row.get("device_name", "unknown")
                device = Device(
                    name=name,
                    device_type=normalize_device_type(row.get("type") or row.get("device_type")),
                    mac_address=row.get("mac") or row.get("mac_address"),
                    ip_address=row.get("ip") or row.get("ip_address"),
                    model=row.get("model"),
                )
                session.add(device)
                await session.flush()
                rollback_data.setdefault("devices", []).append(str(device.id))
                imported += 1
            except Exception as e:
                failed += 1
                errors.append({"entity": "device", "name": row.get("name"), "error": reply_text(e)})

        return {
            "imported": imported,
            "skipped": 0,
            "failed": failed,
            "errors": errors,
            "rollback_data": rollback_data,
            "summary": {"generic_rows": len(rows)},
        }

    # =========================================================================
    # Rollback
    # =========================================================================

    @staticmethod
    async def rollback_import(
        session: AsyncSession,
        job_id: UUID,
    ) -> dict[str, Any]:
        """Rollback a completed import by deleting created entities.

        Refused (``conflict``) when one of them now holds a row the import did not make:
        the delete reaches everything below a site, a controller or a device, and it is
        not a soft delete, so it removed devices added to an imported site since. What
        FreeSDN writes by itself (``_SYSTEM_ROWS``) holds nothing: the first firmware
        check or health score ended every rollback of an import with devices.
        """
        from sqlalchemy import delete

        from app.models.core import Controller, Site
        from app.models.devices import Device
        from app.models.enterprise import HealthDailySnapshot
        from app.models.import_export import ImportJob, JobStatus

        job = (
            await session.execute(select(ImportJob).where(ImportJob.id == job_id))
        ).scalar_one_or_none()
        if not job:
            return {"error": "Job not found"}

        if not job.can_rollback:
            return {"error": "Job cannot be rolled back"}

        if job.status not in (JobStatus.COMPLETED, JobStatus.FAILED):
            return {"error": "Job must be completed or failed to rollback"}

        rollback = job.rollback_data or {}
        models = {"sites": Site, "controllers": Controller, "devices": Device}
        created = {kind: [UUID(str(i)) for i in rollback.get(kind, [])] for kind in models}
        held = await DataImportExportService._held_by_others(session, models, created)
        if held:
            return {
                "conflict": (
                    "Nothing was deleted: rows that are not from this import now belong to "
                    f"what it created. {'; '.join(held)}. Remove or move them first, or "
                    "delete the imported sites, controllers or devices themselves."
                )
            }

        job.status = JobStatus.ROLLING_BACK
        await session.flush()

        deleted = {}

        try:
            # Delete in reverse order (devices → controllers → sites)
            model_map = {
                "devices": Device,
                "controllers": Controller,
                "sites": Site,
            }
            # The one reference to a site that neither cascades nor is cleared: the
            # nightly health figures refused the delete.
            await session.execute(
                delete(HealthDailySnapshot).where(HealthDailySnapshot.site_id.in_(created["sites"]))
            )
            for entity_type in ["devices", "controllers", "sites"]:
                ids = rollback.get(entity_type, [])
                if ids and entity_type in model_map:
                    model = model_map[entity_type]
                    from uuid import UUID as _UUID

                    uuids = [_UUID(i) for i in ids]
                    result = await session.execute(delete(model).where(model.id.in_(uuids)))
                    deleted[entity_type] = result.rowcount

            job.status = JobStatus.ROLLED_BACK
            job.rolled_back_at = datetime.now(UTC)
            job.can_rollback = False
            await session.flush()

            return {"status": "rolled_back", "deleted": deleted}

        except Exception as e:
            job.status = JobStatus.FAILED
            job.error_message = reply_text(f"Rollback failed: {exception_text(e)}")
            await session.flush()
            raise

    @staticmethod
    async def _held_by_others(
        session: AsyncSession,
        models: dict[str, Any],
        created: dict[str, list[UUID]],
    ) -> list[str]:
        """What the import's sites, controllers and devices hold that it did not create,
        as ``site "Branch": 2 devices, 1 vlans``, without what FreeSDN writes by itself
        (``_SYSTEM_ROWS``). The created rows stay locked until the
        transaction ends, so nothing is added to them between this and the delete."""
        ours = {models[kind].__table__.fullname: ids for kind, ids in created.items()}
        # In the order of the other jobs that take several of them.
        for kind in ("controllers", "sites", "devices"):
            model = models[kind]
            rows = select(model.id).where(model.id.in_(created[kind])).order_by(model.id)
            await session.execute(rows.with_for_update())
        held: list[str] = []
        for kind, model in models.items():
            ids = created[kind]
            if not ids:
                continue
            names = {
                row.id: row.name
                for row in await session.execute(
                    select(model.id, model.name).where(model.id.in_(ids)).with_for_update()
                )
            }
            found: dict[UUID, dict[str, int]] = {}
            references = await session.execute(
                _REFERENCES, {"parent": models[kind].__table__.fullname}
            )
            for schema_name, table_name, column_name in references.all():
                if f"{schema_name}.{table_name}" in _SYSTEM_ROWS:
                    continue
                child = table(
                    table_name,
                    column(column_name, Uuid),
                    column("id", Uuid),
                    schema=schema_name,
                )
                parent = child.c[column_name]
                stmt = select(parent, func.count()).where(parent.in_(ids)).group_by(parent)
                own = ours.get(f"{schema_name}.{table_name}")
                if own:
                    stmt = stmt.where(child.c.id.not_in(own))
                for parent_id, count in (await session.execute(stmt)).all():
                    counts = found.setdefault(parent_id, {})
                    counts[table_name] = max(count, counts.get(table_name, 0))
            for parent_id, counts in found.items():
                rows = ", ".join(f"{n} {name}" for name, n in sorted(counts.items()))
                held.append(f'{kind[:-1]} "{names.get(parent_id, parent_id)}": {rows}')
        if len(held) > 10:
            held = [*held[:10], f"and {len(held) - 10} more"]
        return held

    # =========================================================================
    # Job Summary
    # =========================================================================

    @staticmethod
    async def get_job_summary(
        session: AsyncSession,
        *,
        organization_id: UUID | None = None,
    ) -> dict[str, Any]:
        """Get summary of import/export activity, scoped to ``organization_id``.

        SECURITY (tenant isolation): EVERY counter below is constrained to
        ``organization_id`` when one is supplied (the REST endpoint always
        supplies it via ``_org_id(user)``). Previously ``active_jobs`` and the
        recent/total rollups counted GLOBALLY across all tenants, so any
        org_admin saw the platform-wide figures (a cross-org count leak).
        ``organization_id is None`` (super_admin / background) keeps
        the unscoped behaviour by simply omitting the predicate — never build
        an unconditional ``== None`` filter.

        ``active_exports`` / ``active_imports`` are returned separately (in
        addition to their sum ``active_jobs``) so a site-limited caller can
        re-derive the export portion under its per-user site grant — the
        ``ExportJob.site_ids`` JSONB column is not a SQL-AND-able predicate.
        """
        from app.models.import_export import ExportJob, ImportJob, JobStatus

        scoped = organization_id is not None

        # Recent exports
        recent_exports_q = select(ExportJob)
        if scoped:
            recent_exports_q = recent_exports_q.where(ExportJob.organization_id == organization_id)
        exports_result = await session.execute(
            recent_exports_q.order_by(ExportJob.created_at.desc()).limit(10)
        )
        recent_exports = list(exports_result.scalars().all())

        # Recent imports
        recent_imports_q = select(ImportJob)
        if scoped:
            recent_imports_q = recent_imports_q.where(ImportJob.organization_id == organization_id)
        imports_result = await session.execute(
            recent_imports_q.order_by(ImportJob.created_at.desc()).limit(10)
        )
        recent_imports = list(imports_result.scalars().all())

        # Active jobs (org-scoped)
        active_exports_q = select(func.count(ExportJob.id)).where(
            ExportJob.status.in_([JobStatus.PENDING, JobStatus.IN_PROGRESS])
        )
        if scoped:
            active_exports_q = active_exports_q.where(ExportJob.organization_id == organization_id)
        active_exports = (await session.execute(active_exports_q)).scalar_one()

        active_imports_q = select(func.count(ImportJob.id)).where(
            ImportJob.status.in_([JobStatus.PENDING, JobStatus.VALIDATING, JobStatus.IN_PROGRESS])
        )
        if scoped:
            active_imports_q = active_imports_q.where(ImportJob.organization_id == organization_id)
        active_imports = (await session.execute(active_imports_q)).scalar_one()

        total_exports_q = select(func.count(ExportJob.id))
        total_imports_q = select(func.count(ImportJob.id))
        if scoped:
            total_exports_q = total_exports_q.where(ExportJob.organization_id == organization_id)
            total_imports_q = total_imports_q.where(ImportJob.organization_id == organization_id)
        total_exports = (await session.execute(total_exports_q)).scalar_one()
        total_imports = (await session.execute(total_imports_q)).scalar_one()

        return {
            "recent_exports": recent_exports,
            "recent_imports": recent_imports,
            "active_exports": active_exports,
            "active_imports": active_imports,
            "active_jobs": active_exports + active_imports,
            "total_exports": total_exports,
            "total_imports": total_imports,
        }
