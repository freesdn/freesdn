# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Unified Device Sync Service
==========================================

Batch-optimized, security-hardened engine that syncs module-managed devices
(NVRs, phones, firewalls, plugin devices) into the core ``devices.devices``
table.  Replaces the 3 hard-coded sync functions previously in firmware.py.

Entry points:
- ``sync_all(session)``   — iterate every loaded module, batch-upsert
- ``upsert_single(...)``  — atomic single-device upsert (for plugin SDK)

Security layers:
- Atomic ``ON CONFLICT`` upsert (no check-then-act race)
- Distributed sync lock (``DeviceSyncLock``)
- Plugin prefix namespacing  (``plugin.{id}:``)
- Input validation (MAC, IP, string lengths, JSONB size/depth)
- SSRF IP blocking for plugin sources
- Per-source device count cap
- Site-ID validation against DB
- Model class type-check
- Device-type whitelist
- Circuit breaker per module
- Audit trail (summary + per-device for plugins)
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import threading
from collections.abc import Collection, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import Text, and_, case, cast, delete, func, or_, select, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.url_secrets import exception_text
from app.models.devices import Device, device_mac
from app.models.sync_lock import DeviceSyncLock
from app.modules.base import DeviceSource
from app.services.device_status_events import TOLD_STATUS

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

LOCK_TTL_SECONDS = 300  # 5 minutes
MAX_CONSECUTIVE_FAILURES = 3
COOLDOWN_SECONDS = 300
MAX_NAME_LENGTH = 255
MAX_STRING_LENGTH = 100
MAX_METADATA_BYTES = 51_200  # 50 KB
MAX_METADATA_DEPTH = 5
MAX_PLUGIN_DEVICES = 1_000

ALLOWED_DEVICE_TYPES = frozenset(
    {
        "switch",
        "router",
        "access_point",
        "gateway",
        "firewall",
        "camera",
        "nvr",
        "dvr",
        "access_control",
        "intercom",
        "voip_phone",
        "pbx",
        "server",
        "hypervisor",
        "iot",
        "sensor",
        "other",
    }
)

BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
]

# Reuse existing validators from schemas
from app.schemas.devices import _IP4_RE, _IP6_RE, _MAC_RE  # noqa: E402

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

# Circuit-breaker state (in-memory, resets on worker restart)
_failure_counts: dict[str, int] = {}
_cooldown_until: dict[str, datetime] = {}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _sanitize_log_safe(value: str) -> str:
    """Strip ANSI escapes and non-printable control chars."""
    value = _ANSI_RE.sub("", value)
    return "".join(c for c in value if c == " " or c.isprintable()).strip()


def _is_safe_ip(ip_str: str) -> bool:
    """Return False if IP is in a blocked (internal/loopback) range."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return not any(addr in net for net in BLOCKED_NETWORKS)
    except ValueError:
        return False


def _validate_metadata(data: Any) -> dict[str, Any] | None:
    """Validate JSONB payload size and nesting depth."""
    if data is None:
        return None
    if not isinstance(data, dict):
        return None
    try:
        serialized = json.dumps(data, default=str)
    except (TypeError, ValueError):
        return None
    if len(serialized) > MAX_METADATA_BYTES:
        logger.warning(
            "Metadata exceeds %d bytes (%d), rejecting", MAX_METADATA_BYTES, len(serialized)
        )
        return None

    def _check_depth(obj: Any, depth: int = 0) -> None:
        if depth > MAX_METADATA_DEPTH:
            raise ValueError("too deep")
        if isinstance(obj, dict):
            for v in obj.values():
                _check_depth(v, depth + 1)
        elif isinstance(obj, list):
            for v in obj:
                _check_depth(v, depth + 1)

    try:
        _check_depth(data)
    except ValueError:
        logger.warning("Metadata exceeds max nesting depth %d", MAX_METADATA_DEPTH)
        return None
    return data


def _sanitize_fields(
    fields: dict[str, Any],
    source: DeviceSource,
    *,
    is_plugin: bool = False,
) -> dict[str, Any]:
    """Validate and sanitize extracted field values."""
    clean: dict[str, Any] = {}
    for key, val in fields.items():
        if val is None:
            clean[key] = None
            continue
        if key == "mac_address" and not _MAC_RE.match(str(val)):
            logger.warning("Source %s: invalid MAC '%s'", source.external_id_prefix, val)
            continue
        if key == "ip_address":
            s = str(val)
            if not (_IP4_RE.match(s) or _IP6_RE.match(s)):
                logger.warning("Source %s: invalid IP '%s'", source.external_id_prefix, val)
                continue
            if is_plugin and not _is_safe_ip(s):
                logger.warning(
                    "Plugin source %s: blocked internal IP '%s'", source.external_id_prefix, val
                )
                continue
        if key == "name":
            val = _sanitize_log_safe(str(val))[:MAX_NAME_LENGTH]
        if key in ("serial_number", "manufacturer", "model"):
            val = _sanitize_log_safe(str(val))[:MAX_STRING_LENGTH]
        clean[key] = val
    return clean


def _extract_fields(row: Any, source: DeviceSource) -> dict[str, Any]:
    return {
        device_field: getattr(row, source_attr, None)
        for device_field, source_attr in source.field_map.items()
    }


def _resolve_status(row: Any, source: DeviceSource) -> str:
    if source.status_is_boolean:
        return "online" if getattr(row, source.status_field, False) else "offline"
    raw = getattr(row, source.status_field, None) or ""
    return source.status_map.get(str(raw), source.default_status)


#: The stale sweep (``app/tasks/sync.py``) marks a device offline once it has not been
#: seen for this long.
DEVICE_STALE_AFTER = timedelta(minutes=30)


def _imported_status(row: Any, source: DeviceSource, stale_cutoff: datetime) -> tuple[str, bool]:
    """The status an import gives a source row, and whether a task reads the row.

    A row no task reads (``DeviceSource.status_read``) has no status once its last
    reading is older than the stale sweep's window: it is imported as "unknown", and
    the sweep leaves its device alone. An NVR no task reads (an ONVIF one, or one with
    no stored login) went offline 30 minutes after its last sync, as if a read had
    failed (R13)."""
    if source.status_read is None or source.status_read(row):
        return _resolve_status(row, source), True
    last_seen = getattr(row, source.field_map.get("last_seen", "last_seen"), None)
    if isinstance(last_seen, datetime) and last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=UTC)
    if not isinstance(last_seen, datetime) or last_seen < stale_cutoff:
        return "unknown", False
    return _resolve_status(row, source), False


#: Fields the operator owns once the device row exists: an import writes them when it
#: makes the row, or brings back one that was deleted, and leaves them afterwards.
_OPERATOR_OWNED = ("is_active", "is_managed", "lifecycle_state")


def _conflict_set(
    stmt: Any,
    values: dict[str, Any],
    *,
    dated_status: bool = False,
    stale_cutoff: datetime | None = None,
) -> dict[str, Any]:
    """What an import writes over a device row that already exists.

    For a source whose ``last_seen`` dates its status (``status_dated_by_last_seen``),
    an older observation does not reverse a newer state: the row keeps its status when
    it was seen later than the source's row, or when it is offline or unknown and the
    source saw its status before the stale sweep's window (the sweep gives a device one of
    the two); and ``last_seen`` never moves back. A Proxmox node gone from its cluster kept
    its stored online, the sweep marked its device offline and every import put online back
    (baseline review B27).

    The operator owns ``is_active``, ``is_managed`` and ``lifecycle_state`` once the row
    exists, and its name once they changed it: ``discovery_data.source_name`` keeps the
    name the source last gave, and a name that differs from it was set here. An import
    wrote the source's values over all four, so a local rename, deactivation or
    decommission came undone at the next import (baseline review B28). A row the source
    shows again after it was deleted starts over with the source's values.

    A row from before 27.01 records no source name, and nothing else on it tells an
    operator's rename from a source rename the last 26.12 import had not seen: a
    device rename writes no audit row, and the firmware record copies the shown name
    at every check. Its first import keeps a name that differs from the source's and
    records the source's; a rename made after the last 26.12 import was overwritten
    once by the first import after the upgrade (R18). The cost: a source rename made
    after that last import, and not yet imported, stays the shown name until the
    operator renames the device (a Proxmox node is still asked for by the recorded
    name)."""
    table = Device.__table__
    new = stmt.excluded
    set_: dict[str, Any] = {k: v for k, v in values.items() if k != "external_id"}
    readopted = table.c.deleted_at.isnot(None)
    for column in _OPERATOR_OWNED:
        if column in set_:
            set_[column] = case((readopted, new[column]), else_=table.c[column])
    if "name" in set_ and "discovery_data" in set_:
        # No recorded name (a row from before 27.01): the source's counts as the last
        # one imported, so a name that differs from it is kept (R18).
        imported = func.coalesce(table.c.discovery_data["source_name"].astext, new.name)
        renamed = and_(~readopted, table.c.name != imported)
        set_["name"] = case((renamed, table.c.name), else_=new.name)
        # One that comes back after it was deleted has no status it was told with.
        kept = case(
            (readopted, table.c.discovery_data.op("-", return_type=JSONB)(cast(TOLD_STATUS, Text))),
            else_=table.c.discovery_data,
        )
        set_["discovery_data"] = kept.op("||", return_type=JSONB)(new.discovery_data)
    if dated_status and "last_seen" in set_ and stale_cutoff is not None:
        newer_here = or_(
            table.c.last_seen > new.last_seen,
            and_(table.c.status.in_(("offline", "unknown")), new.last_seen < stale_cutoff),
        )
        set_["status"] = case((and_(~readopted, newer_here), table.c.status), else_=new.status)
        set_["last_seen"] = func.greatest(table.c.last_seen, new.last_seen)
    return set_


async def _upsert_device(
    session: AsyncSession,
    values: dict[str, Any],
    *,
    within: Collection[UUID] | None = None,
    **dated: Any,
) -> UUID | None:
    """Insert or update one device by its ``external_id``; its id, or None when it is
    already that of a device at a site outside ``within``.

    When another live device holds the row's MAC (``uq_devices_mac_alive``), the device
    is stored without it: one phone a controller had found too stopped the import of
    every phone."""

    def _statement(row: dict[str, Any]) -> Any:
        stmt = pg_insert(Device.__table__).values(**row)
        return stmt.on_conflict_do_update(
            index_elements=["external_id"],
            index_where=text("external_id IS NOT NULL"),
            set_=_conflict_set(stmt, row, **dated),
            where=None if within is None else Device.__table__.c.site_id.in_(list(within)),
        ).returning(Device.__table__.c.id)

    if not values.get("mac_address"):
        return (await session.execute(_statement(values))).scalar_one_or_none()
    try:
        async with session.begin_nested():
            return (await session.execute(_statement(values))).scalar_one_or_none()
    except IntegrityError as exc:
        if "uq_devices_mac_alive" not in str(exc.orig):
            raise
    logger.warning(
        "Device %s is stored without its MAC: another device already has it",
        values["external_id"],
    )
    # Written as NULL, not left out: a deleted row comes back with the MAC it still holds,
    # and met the index a second time.
    without_mac = await session.execute(_statement({**values, "mac_address": None}))
    return without_mac.scalar_one_or_none()


def _last_read_name(device: Any) -> str | None:
    """The name the controller gave ``device`` at the discovery's last read: the
    ``name`` of the raw data merged into ``device_metadata`` (Omada, UniFi). None
    when it holds none."""
    meta = getattr(device, "device_metadata", None)
    name = meta.get("name") if isinstance(meta, dict) else None
    return name if isinstance(name, str) and name else None


def apply_source_name(device: Any, name: str | None) -> None:
    """Give an existing device row the name an ORM import read for it (the controller
    discovery, ``app/tasks/discovery.py``), by :func:`_conflict_set`'s rule for an
    upsert: ``discovery_data.source_name`` keeps the name the source last gave, and a
    shown name that differs from it was set here (an operator's rename, a ZTP name), so
    it stays. A row with no name recorded yet (made before 27.01) is judged by the
    name the controller gave at its last read, kept in the raw data the discovery
    merges into ``device_metadata`` after this; a row with neither takes the source's.

    The controller discovery wrote the controller's name over a local rename at every
    run, every five minutes (R5; B28 fixed the module imports). It writes no
    ``is_active``, ``is_managed`` or ``lifecycle_state``, so those were never undone
    there.

    The first run after the upgrade wrote the controller's name over a rename made
    before it, since such a row recorded no source name (R17)."""
    data = dict(device.discovery_data or {})
    recorded = data.get("source_name")
    imported = recorded if recorded is not None else _last_read_name(device)
    if imported is None or device.name == imported:
        device.name = name
    if name and recorded != name:
        data["source_name"] = name
        # A new dict: the JSONB column sees the change.
        device.discovery_data = data


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------


async def _take_devices(session: AsyncSession, prefixes: Iterable[str]) -> None:
    """Lock the devices of all these sources at once, in the order of their IDs.

    The status pass writes them in that order. Written one by one in the order of a source
    (E1788), or source by source (E1792), two jobs waited for each other's rows, and the
    database ended one of them.
    """
    patterns = [f"{prefix}:%" for prefix in prefixes]
    if patterns:
        await session.execute(
            # freesdn:include-deleted: a deleted one is the row that comes back
            select(Device.id)
            .where(or_(*(Device.external_id.like(pattern) for pattern in patterns)))
            .order_by(Device.id)
            .with_for_update(key_share=True)
        )


class DeviceSyncService:
    """Centralized device sync engine — batch-optimized + security-hardened."""

    # ------------------------------------------------------------------
    # Public: sync all modules
    # ------------------------------------------------------------------

    @staticmethod
    async def sync_all(session: AsyncSession) -> dict[str, Any]:
        """Iterate all loaded modules/plugins, batch-upsert their devices."""
        from app.modules.registry import module_registry
        from app.plugins.sdk import FreeSDNPlugin

        now = datetime.now(UTC)

        # --- Acquire distributed lock (atomic) ---
        await session.execute(delete(DeviceSyncLock).where(DeviceSyncLock.expires_at < now))

        lock = DeviceSyncLock(
            lock_key="device_sync",
            locked_by=f"worker-{uuid4().hex[:8]}",
            locked_at=now,
            expires_at=now + timedelta(seconds=LOCK_TTL_SECONDS),
        )
        session.add(lock)
        try:
            await session.flush()
        except IntegrityError:
            await session.rollback()
            return {"success": False, "reason": "sync already in progress"}

        results: dict[str, int] = {}
        errors: dict[str, str] = {}
        new_count = 0

        # Pre-load valid site IDs for validation, keyed by owning org so that
        # a source row's resolved site can be scoped to the row's own
        # organization (no cross-tenant placement, no cross-tenant fallback).
        from app.models.core import Site

        # Oldest first: a device whose source names no site falls back to its
        # organization's first site, the same one every run (see _sync_source_batch).
        site_org_map: dict[UUID, UUID] = {
            row.id: row.organization_id
            for row in (
                await session.execute(
                    select(Site.id, Site.organization_id)
                    .where(Site.deleted_at.is_(None))
                    .order_by(Site.created_at, Site.id)
                )
            )
        }
        valid_site_ids: set[UUID] = set(site_org_map)
        fallback_site_id = next(iter(site_org_map), None)

        def failed(module_id: str, exc: Exception) -> None:
            errors[module_id] = exception_text(exc)
            logger.exception("Device sync failed for module %s", module_id)
            _failure_counts[module_id] = _failure_counts.get(module_id, 0) + 1
            if _failure_counts[module_id] >= MAX_CONSECUTIVE_FAILURES:
                _cooldown_until[module_id] = now + timedelta(seconds=COOLDOWN_SECONDS)
                logger.warning(
                    "Module %s: %d failures, entering %ds cooldown",
                    module_id,
                    MAX_CONSECUTIVE_FAILURES,
                    COOLDOWN_SECONDS,
                )

        try:
            ready = []
            prefixes: list[str] = []
            for module in module_registry.modules.values():
                module_id = module.id

                # Circuit breaker
                if module_id in _cooldown_until and now < _cooldown_until[module_id]:
                    logger.info("Module %s in cooldown, skipping", module_id)
                    results[module_id] = 0
                    continue
                try:
                    # Allow modules to refresh their data from external
                    # systems (e.g. Proxmox API) before we read the tables.
                    await module.pre_device_sync(session)
                    sources = list(module.get_device_sources())
                    prefixes += [source.external_id_prefix for source in sources]
                    ready.append((module, sources))
                except Exception as exc:
                    failed(module_id, exc)

            await _take_devices(session, prefixes)
            for module, sources in ready:
                module_id = module.id
                is_plugin = isinstance(module, FreeSDNPlugin)
                try:
                    for source in sources:
                        # Validate model class
                        if not isinstance(source.model, type) or not hasattr(
                            source.model, "__tablename__"
                        ):
                            logger.error(
                                "Module %s: model %s is not a SQLAlchemy model — skipped",
                                module_id,
                                source.model,
                            )
                            continue

                        # Validate device type
                        if source.device_type not in ALLOWED_DEVICE_TYPES:
                            logger.error(
                                "Module %s: device_type '%s' not allowed — skipped",
                                module_id,
                                source.device_type,
                            )
                            continue

                        # Enforce plugin prefix namespacing
                        if is_plugin:
                            expected_prefix = f"plugin.{module_id}"
                            if not source.external_id_prefix.startswith(expected_prefix):
                                logger.error(
                                    "Plugin %s: prefix '%s' must start with '%s' — skipped",
                                    module_id,
                                    source.external_id_prefix,
                                    expected_prefix,
                                )
                                continue

                        key = f"{module_id}:{source.external_id_prefix}"
                        # Use a SAVEPOINT so a single source failure doesn't
                        # poison the whole transaction for other modules.
                        async with session.begin_nested():
                            count, created = await DeviceSyncService._sync_source_batch(
                                session,
                                source,
                                valid_site_ids,
                                fallback_site_id,
                                site_org_map,
                                is_plugin=is_plugin,
                            )
                        results[key] = count
                        new_count += created

                    # Success → reset circuit breaker
                    _failure_counts.pop(module_id, None)
                    _cooldown_until.pop(module_id, None)

                except Exception as exc:
                    failed(module_id, exc)

            await session.flush()
        finally:
            # Release lock
            await session.execute(
                delete(DeviceSyncLock).where(DeviceSyncLock.lock_key == "device_sync")
            )

        total = sum(results.values())

        # Audit summary
        try:
            from app.services.audit import AuditAction, AuditService, ResourceType

            audit = AuditService(session)
            await audit.log(
                action=AuditAction.UPDATE,
                resource_type=ResourceType.DEVICE,
                actor_type="system",
                actor_name="device_sync",
                tags=["device_sync", "automated"],
                extra_metadata={
                    "synced_by_source": results,
                    "total": total,
                    "errors": errors,
                    "new_devices_created": new_count,
                },
            )
        except Exception:
            logger.debug("Audit log for device sync failed", exc_info=True)

        return {
            "success": True,
            "synced_by_source": results,
            "total": total,
            "new_devices": new_count,
            "errors": errors,
        }

    # ------------------------------------------------------------------
    # Batch sync for one DeviceSource
    # ------------------------------------------------------------------

    @staticmethod
    async def _sync_source_batch(
        session: AsyncSession,
        source: DeviceSource,
        valid_site_ids: set[UUID],
        fallback_site_id: UUID | None,
        site_org_map: dict[UUID, UUID] | None = None,
        *,
        is_plugin: bool = False,
    ) -> tuple[int, int]:
        """Batch-upsert one source.  Returns (total_synced, new_created)."""
        from app.models.core import Site

        site_org_map = site_org_map or {}

        # 1. Load source rows
        query = select(source.model)
        if source.soft_delete_column:
            col = getattr(source.model, source.soft_delete_column, None)
            if col is not None:
                query = query.where(col.is_(None))
        # In one order: two syncs at a time write the same device rows, and in two orders
        # they would wait for each other.
        source_rows = (await session.execute(query.order_by(source.model.id))).scalars().all()

        if not source_rows:
            return 0, 0

        # 2. Enforce device count cap
        effective_limit = (
            min(source.max_devices, MAX_PLUGIN_DEVICES) if is_plugin else source.max_devices
        )
        if len(source_rows) > effective_limit:
            logger.error(
                "Source %s: %d devices exceeds limit %d — truncating",
                source.external_id_prefix,
                len(source_rows),
                effective_limit,
            )
            source_rows = source_rows[:effective_limit]

        # 3. Load existing shadow devices for this prefix (batch, not N+1)
        # A deleted one is not there, but it is the row that comes back: its site counts.
        # Locked already (_take_devices), in the order of their IDs.
        prefix_pattern = f"{source.external_id_prefix}:%"
        existing_rows = (
            await session.execute(
                select(Device.external_id, Device.site_id, Site.organization_id, Device.deleted_at)
                .join(Site, Device.site_id == Site.id)
                .where(Device.external_id.like(prefix_pattern))
            )
        ).all()
        existing_sites: dict[str, tuple[UUID, UUID]] = {
            ext: (site, org) for ext, site, org, _ in existing_rows
        }
        existing_ext_ids: set[str] = {ext for ext, _, _, gone in existing_rows if gone is None}
        deleted_site_ids = set(
            await session.scalars(select(Site.id).where(Site.deleted_at.is_not(None)))
        )

        # 4. Atomic upsert each row
        created = 0
        stale_cutoff = datetime.now(UTC) - DEVICE_STALE_AFTER
        for row in source_rows:
            ext_id = f"{source.external_id_prefix}:{row.id}"
            raw_fields = _extract_fields(row, source)
            fields = _sanitize_fields(raw_fields, source, is_plugin=is_plugin)
            status, status_read = _imported_status(row, source, stale_cutoff)
            name = (
                source.name_resolver(row) if source.name_resolver else fields.get("name")
            ) or "Unknown"
            name = _sanitize_log_safe(str(name))[:MAX_NAME_LENGTH]
            manufacturer = fields.get("manufacturer") or source.default_manufacturer
            if manufacturer:
                manufacturer = _sanitize_log_safe(str(manufacturer))[:MAX_STRING_LENGTH]

            # Resolve site_id.
            #
            # If the source row carries its own ``organization_id`` (most do),
            # scope BOTH validation and the fallback to that org's sites so a
            # shadow device can never be parented to a foreign tenant's site
            # (and the catch-all fallback never crosses org boundaries). Rows
            # without an org column (e.g. site-anchored models) keep the
            # global behavior.
            # FSDN-SG-002: honor BOTH tenant-column conventions. Most source
            # models name it ``organization_id``, but some (e.g. firewall
            # GatewayConnection) name it ``org_id``. Reading only the former
            # silently dropped those rows into the GLOBAL else-branch below,
            # letting a null-site gateway be parented under an arbitrary
            # (possibly cross-tenant) fallback site. Falling back to ``org_id``
            # keeps the allowed-site set scoped to the row's own org.
            row_org_id = getattr(row, "organization_id", None) or getattr(row, "org_id", None)
            if row_org_id is not None:
                org_sites = [sid for sid, oid in site_org_map.items() if oid == row_org_id]
                allowed_site_ids = set(org_sites)
                row_fallback_site_id = org_sites[0] if org_sites else None
            else:
                allowed_site_ids = valid_site_ids
                row_fallback_site_id = fallback_site_id
            # A row whose source names no site stays in the site it is in. The
            # fallback was the first of a set, so a gateway without a site moved
            # whenever a site was added (the lab OPNsense's row went to the new
            # Lab Branch, 2026-12-09), and a bulk job or a tunnel by site followed it.
            # Also when that site was deleted: it was pushed into the oldest live site,
            # which could then not be deleted either (E488).
            kept_site_id, kept_org_id = existing_sites.get(ext_id, (None, None))
            if kept_site_id is not None and row_org_id in (None, kept_org_id):
                row_fallback_site_id = kept_site_id

            site_id = fields.get("site_id")
            if source.site_id_resolver:
                site_id = source.site_id_resolver(row, row_fallback_site_id)
            if site_id in deleted_site_ids:
                # The source is still in a site that was deleted: its device stays where
                # it is, and none is made in a site the source was never in.
                if ext_id not in existing_ext_ids:
                    continue
                site_id = row_fallback_site_id
            elif site_id and site_id not in allowed_site_ids:
                logger.warning(
                    "Source %s: invalid or out-of-tenant site_id %s, using fallback",
                    source.external_id_prefix,
                    site_id,
                )
                site_id = row_fallback_site_id
            if not site_id:
                site_id = row_fallback_site_id

            if not site_id:
                logger.warning(
                    "Source %s: no valid site_id available, skipping device",
                    source.external_id_prefix,
                )
                continue

            values: dict[str, Any] = {
                "name": name,
                "device_type": source.device_type,
                "manufacturer": manufacturer,
                "status": status,
                "external_id": ext_id,
                "site_id": site_id,
                "is_active": True,
                "is_managed": True,
                "lifecycle_state": "managed",
                # Re-adopt: if a device with this external_id was soft-deleted and
                # reappears in the source, the on_conflict update must clear
                # deleted_at — otherwise it stays hidden forever (the external_id
                # unique index is keyed on external_id, so the same row is reused).
                "deleted_at": None,
                # The name the source gave, kept apart from the name shown: the
                # operator may rename the device (B28).
                "discovery_data": {"source_name": name},
            }
            if source.status_read is not None:
                # Whether a task reads it: the stale sweep leaves a device none reads
                # (R13). Kept in discovery_data, which no reply carries.
                values["discovery_data"]["status_read"] = status_read
            # Add optional fields
            for f in (
                "model",
                "firmware_version",
                "ip_address",
                "mac_address",
                "serial_number",
                "last_seen",
                # Opt-in: a module whose source row knows which controller
                # discovered it can map `controller_id` and have the device
                # attributed to that controller. Without this the value is
                # extracted and then dropped here, so module-owned devices
                # (Proxmox nodes, for one) show up unattached and their
                # controller reports "0 devices" while managing them.
                "controller_id",
            ):
                if f in fields and fields[f] is not None:
                    values[f] = fields[f]
            if "mac_address" in values:
                values["mac_address"] = device_mac(values["mac_address"])

            # Track new devices
            if ext_id not in existing_ext_ids:
                # Its site may have been deleted since the sites were read: the next run
                # looks for a site again. Held no stronger than the insert holds it, as this
                # transaction goes on through the other modules, which contact devices.
                still_there = select(Site.id).where(Site.id == site_id, Site.deleted_at.is_(None))
                if not await session.scalar(still_there.with_for_update(read=True, key_share=True)):
                    continue
                created += 1
                existing_ext_ids.add(ext_id)

            await _upsert_device(
                session,
                values,
                # A row no task reads takes the import's status as it is (R13).
                dated_status=source.status_dated_by_last_seen and status_read,
                stale_cutoff=stale_cutoff,
            )

        return len(source_rows), created

    # ------------------------------------------------------------------
    # Single-device upsert (used by DeviceSDK.register_device)
    # ------------------------------------------------------------------

    @staticmethod
    async def upsert_single(
        session: AsyncSession,
        *,
        external_id: str,
        name: str,
        device_type: str,
        site_id: UUID,
        manufacturer: str | None = None,
        model: str | None = None,
        firmware_version: str | None = None,
        ip_address: str | None = None,
        mac_address: str | None = None,
        serial_number: str | None = None,
        status: str = "unknown",
        within: Collection[UUID],
    ) -> UUID | None:
        """Atomic upsert of a single device row. Returns the device ID, or None when the
        ``external_id`` is already that of a device at a site outside ``within`` (the sites
        the caller may change devices at; values, as a subquery in this place loses its
        schema name).

        Decided in the statement: an external_id is unique over all organizations, so the
        same plugin in a second one took the first one's device over, and a check before
        it would miss a row that is stored in between."""
        values: dict[str, Any] = {
            "name": _sanitize_log_safe(name)[:MAX_NAME_LENGTH],
            "device_type": device_type,
            "manufacturer": _sanitize_log_safe(manufacturer or "Unknown")[:MAX_STRING_LENGTH],
            "status": status,
            "external_id": external_id,
            "site_id": site_id,
            "is_active": True,
            "is_managed": True,
            "lifecycle_state": "managed",
            # A plugin device registered again after it was deleted is shown again, as an
            # imported one is: the row is the same one (unique external_id).
            "deleted_at": None,
        }
        values["discovery_data"] = {"source_name": values["name"]}
        if model:
            values["model"] = _sanitize_log_safe(model)[:MAX_STRING_LENGTH]
        if firmware_version:
            values["firmware_version"] = _sanitize_log_safe(firmware_version)[:50]
        if ip_address:
            values["ip_address"] = ip_address
        if mac_address:
            values["mac_address"] = device_mac(mac_address)
        if serial_number:
            values["serial_number"] = _sanitize_log_safe(serial_number)[:MAX_STRING_LENGTH]

        return await _upsert_device(session, values, within=within)

    # ------------------------------------------------------------------
    # Incremental: sync a single module by ID
    # ------------------------------------------------------------------

    @staticmethod
    async def sync_module(session: AsyncSession, module_id: str) -> dict[str, Any]:
        """
        Sync devices for a single module only.

        Much lighter than ``sync_all`` — no distributed lock needed because
        the debounce key in Redis already prevents overlapping calls for the
        same module.  Called by the event-driven trigger after CRUD ops.
        """
        from app.modules.registry import module_registry

        module = module_registry.modules.get(module_id)
        if module is None:
            return {"success": False, "reason": f"module {module_id} not loaded"}

        from app.models.core import Site

        # Oldest first: a device whose source names no site falls back to its
        # organization's first site, the same one every run (see _sync_source_batch).
        site_org_map: dict[UUID, UUID] = {
            row.id: row.organization_id
            for row in (
                await session.execute(
                    select(Site.id, Site.organization_id)
                    .where(Site.deleted_at.is_(None))
                    .order_by(Site.created_at, Site.id)
                )
            )
        }
        valid_site_ids: set[UUID] = set(site_org_map)
        fallback_site_id = next(iter(site_org_map), None)

        results: dict[str, int] = {}
        new_count = 0

        # Allow module to refresh from external systems first
        await module.pre_device_sync(session)

        sources = list(module.get_device_sources())
        await _take_devices(session, [source.external_id_prefix for source in sources])
        for source in sources:
            if not isinstance(source.model, type) or not hasattr(source.model, "__tablename__"):
                continue
            if source.device_type not in ALLOWED_DEVICE_TYPES:
                continue

            key = f"{module_id}:{source.external_id_prefix}"
            async with session.begin_nested():
                count, created = await DeviceSyncService._sync_source_batch(
                    session,
                    source,
                    valid_site_ids,
                    fallback_site_id,
                    site_org_map,
                )
            results[key] = count
            new_count += created

        await session.flush()

        total = sum(results.values())
        return {
            "success": True,
            "module": module_id,
            "synced_by_source": results,
            "total": total,
            "new_devices": new_count,
        }

    # ------------------------------------------------------------------
    # Remove shadow device when source entity is deleted
    # ------------------------------------------------------------------

    @staticmethod
    async def remove_device(
        session: AsyncSession,
        *,
        external_id_prefix: str,
        source_id: UUID,
    ) -> bool:
        """
        Soft-delete the shadow device in ``devices.devices`` when the source
        entity (NVR, phone, gateway, etc.) is deleted.

        Returns True if a device was found and marked deleted.
        """
        ext_id = f"{external_id_prefix}:{source_id}"
        result = await session.execute(
            select(Device).where(Device.external_id == ext_id, Device.deleted_at.is_(None))
        )
        device = result.scalar_one_or_none()
        if device is None:
            return False

        device.is_active = False
        device.status = "offline"
        device.deleted_at = datetime.now(UTC)
        logger.info("Shadow device removed: %s (%s)", device.name, ext_id)
        return True


# ---------------------------------------------------------------------------
# Event-driven sync trigger (debounced via Redis)
# ---------------------------------------------------------------------------

DEBOUNCE_SECONDS = 5  # Coalesce rapid CRUD ops into one sync


#: As long as the periodic sync of all modules takes to come round.
START_SYNC_SECONDS = 15 * 60


def request_sync_after_start() -> None:
    """Ask a worker for a sync of all modules, once in the time of a periodic one, however
    many processes start. Blocking.

    An API process did it itself when it started. It is replaced every 1,000 requests, so with
    1,000 devices everybody waited seconds for it, again and again (E1898).
    """
    _dispatch_once("after_start", START_SYNC_SECONDS, "sync.sync_module_devices")


def _dispatch_device_registry_sync(module_id: str) -> None:
    """Debounce in Redis and publish the Celery task. Blocking."""
    _dispatch_once(
        module_id,
        DEBOUNCE_SECONDS,
        "sync.sync_module_incremental",
        args=[module_id],
        countdown=DEBOUNCE_SECONDS,
    )


def _dispatch_once(name: str, seconds: int, task: str, **options: Any) -> None:
    from app.core.redis_client import get_sync_redis

    r = get_sync_redis()
    key = f"freesdn:device_sync_pending:{name}"

    try:
        # SET NX: only one task per name within the window
        if r.set(key, "1", nx=True, ex=seconds):
            from app.core.celery_app import celery_app

            celery_app.send_task(task, queue="sync", **options)
            logger.debug("Queued %s for %s (once in %ds)", task, name, seconds)
    finally:
        # ``get_sync_redis`` hands back a fresh client (and pool) per call, so a
        # raise before this ran leaked a connection on every failed dispatch.
        r.close()


def trigger_device_registry_sync(module_id: str) -> None:
    """
    Schedule an incremental device-registry sync for *one* module.

    Uses a Redis SET NX key with TTL as a debounce — if the key already
    exists, the task is already queued and we skip.  This prevents
    hammering the DB when 50 NVRs are bulk-imported in quick succession.

    Callable from sync or async code, but NOT the same way in both, and the
    docstring used to claim otherwise while the body did blocking socket I/O:
    a Redis ``SET NX`` plus a Celery broker publish. Every caller today is an
    ``async def`` FastAPI handler (``create_nvr``, ``create_gateway``,
    ``create_pbx`` and their update twins), so on a slow broker or a Valkey
    failover that froze the worker's whole event loop mid-request.

    * On an event loop: dispatched on a worker thread, best-effort. A failure
      is logged, not raised — the row the caller just committed is already
      saved, and turning a broker hiccup into a 500 told the operator their
      NVR had not been created when it had. The cost of a lost dispatch is
      that this module's ``devices.devices`` rows lag until the next CRUD op
      on it, because nothing else schedules ``sync.sync_module_incremental``.
    * Off an event loop (Celery, scripts): unchanged — runs inline and
      propagates.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        _dispatch_device_registry_sync(module_id)
        return

    def _worker() -> None:
        try:
            _dispatch_device_registry_sync(module_id)
        except Exception as exc:  # noqa: BLE001 - best-effort, see docstring
            logger.warning("Device-registry sync dispatch failed for %s: %s", module_id, exc)

    threading.Thread(target=_worker, name=f"device-sync-dispatch-{module_id}", daemon=True).start()
