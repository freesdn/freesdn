# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Device Discovery Tasks
====================================

Celery tasks for discovering devices from controllers.
"""

import asyncio
import contextvars
import logging
import time
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import selectinload

from app.core.celery_app import celery_app
from app.core.crypto import decrypt_credential, is_encrypted
from app.core.device_slot import controller_slot_key, device_slots
from app.core.events import (
    EventType,
    discovery_event,
    get_event_bus,
    publish_controller_event,
    publish_device_event,
)
from app.core.url_secrets import reply_text
from app.db.models import Controller, ControllerStatus, Device
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.models.core import Organization, Site
from app.models.devices import normalize_device_type
from app.services.adapter_factory import build_adapter_for_controller
from app.services.controller_sync import deep_sync_controller
from app.services.device_sync import apply_source_name

logger = logging.getLogger(__name__)


def _status_text(status: Any) -> str:
    """``DeviceStatus`` or the adapter's plain string, as comparable text."""
    return str(getattr(status, "value", status) or "").lower()


class _DiscoveryDeviceScopeConflict(RuntimeError):
    """Inventory cannot be safely attributed to the captured tenant."""


def _decrypt_if_needed(value: str | None) -> str:
    """Return plaintext for encrypted controller secrets.

    Raises ValueError if decryption fails — callers should handle this
    to avoid connecting with empty/invalid credentials.
    """
    if not value:
        return ""
    if not is_encrypted(value):
        return value
    try:
        return decrypt_credential(value)
    except ValueError:
        logger.error("Failed to decrypt credential — encryption key may have changed")
        raise


def _macless_key(serial: str | None, ip: str | None, name: str | None) -> str:
    """Stable per-controller dedup key for a MAC-less device.

    Adapters that model the controller itself as a single device (firewall /
    gateway "self" device) emit it with an empty MAC, so the MAC dedup can't
    match it. Fall back to the first stable identifier — serial, then IP, then
    name — so the row updates in place across syncs instead of duplicating.
    """
    return (serial or ip or name or "").strip().lower()


# MACs that name no device: OpenWrt's discovery and FreePBX report all zeros when they
# have none. Taken as a MAC, every such box in an organization matched the first one's
# row (a second OpenWrt or a PBX took over its device), and in another organization the
# insert hit uq_devices_mac_alive and failed the whole discovery.
_PLACEHOLDER_MACS = frozenset({"00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"})


def _real_mac(mac: str | None) -> str:
    """The MAC upper-cased, or "" for none or a placeholder."""
    value = (mac or "").strip().upper()
    return "" if value in _PLACEHOLDER_MACS else value


async def _gateway_box_host(session: Any, controller: Any) -> str | None:
    """The controller's address when the row is a firewall gateway's paired controller
    (the row a staged change needs, under the gateway's own id), else None.

    The firewall module keeps that box's device (``gateway:<id>``); discovering the
    paired row made a second device for the same router (the lab OpenWrt and CHR,
    2026-12-09)."""
    from app.modules.firewall.models import GatewayConnection

    paired = await session.scalar(
        select(GatewayConnection.id).where(
            GatewayConnection.id == controller.id,
            GatewayConnection.deleted_at.is_(None),
        )
    )
    return str(controller.host) if paired is not None and controller.host else None


def _resolve_device_site_id(
    device_data: Any,
    controller: Controller,
    site_mappings: dict[str, str],
) -> UUID | None:
    """Resolve the FreeSdn site_id for a discovered device.

    Uses the Omada site mapping stored on the controller to assign
    devices to the correct FreeSdn site.  Falls back to the
    controller's default ``site_id`` when no mapping exists.

    ``device_data`` may be a ``DiscoveredDevice`` (with ``raw_data``),
    an ``AdapterDevice`` (with ``vendor_data``), or a plain dict.
    """
    if site_mappings:
        # Extract the raw / vendor blob from any format
        raw: dict[str, Any] = {}
        if hasattr(device_data, "raw_data"):
            raw = device_data.raw_data or {}
        elif hasattr(device_data, "vendor_data"):
            raw = device_data.vendor_data or {}
        elif isinstance(device_data, dict):
            raw = (
                device_data.get("raw_data")
                or device_data.get("raw_config")
                or device_data.get("vendor_data")
                or {}
            )

        omada_site_id = raw.get("_omada_site_id")
        if omada_site_id and omada_site_id in site_mappings:
            try:
                return UUID(site_mappings[omada_site_id])
            except (ValueError, AttributeError):
                logger.warning(
                    "Invalid UUID in site_mappings for omada_site %s: %s",
                    omada_site_id,
                    site_mappings[omada_site_id],
                )

    return controller.site_id


async def _discover_devices_for_controller(
    controller_id: str, *, slot_wait: float = 0.0
) -> dict[str, Any]:
    """Per-controller solo-locked wrapper around the discovery impl.

    A single Omada sync is slow (minutes), and a user who clicks "Sync Now"
    repeatedly — or a manual sync overlapping the scheduled one — would run two
    discoveries for the SAME controller concurrently. The device dedup uses
    ``with_for_update(skip_locked=True)``, so the second run skips the first's
    in-flight (locked) rows, fails to see them, and INSERTS duplicate device
    records (no DB unique constraint catches it). One discovery per controller
    at a time eliminates the race; an overlapping call returns early.
    """
    from app.core.celery_app import acquire_solo_lock, release_solo_lock

    lock_key = f"discover_devices:{controller_id}"
    lock_token = acquire_solo_lock(lock_key, ttl_seconds=720)
    if not lock_token:
        logger.info("Discovery already running for controller %s; skipping overlap", controller_id)
        return {
            "success": True,
            "skipped": True,
            "reason": "already_running",
            "controller_id": controller_id,
        }
    try:
        state: dict[str, Any] = {}
        token = _discovery_run.set(state)
        try:
            try:
                if slot_wait:
                    result = await _discover_devices_for_controller_impl(
                        controller_id, slot_wait=slot_wait
                    )
                else:
                    result = await _discover_devices_for_controller_impl(controller_id)
            except Exception as exc:
                if state:
                    await _announce(
                        discovery_event(
                            "failed",
                            organization_id=state["org"],
                            controller_id=controller_id,
                            controller_name=state["name"],
                            error=reply_text(type(exc).__name__),
                        )
                    )
                raise
            if state:
                if result.get("success") and not result.get("skipped"):
                    await _announce(
                        discovery_event(
                            "completed",
                            organization_id=state["org"],
                            controller_id=controller_id,
                            controller_name=state["name"],
                            stats={
                                k: v
                                for k, v in result.items()
                                if isinstance(v, int) and not isinstance(v, bool)
                            },
                        )
                    )
                else:
                    await _announce(
                        discovery_event(
                            "failed",
                            organization_id=state["org"],
                            controller_id=controller_id,
                            controller_name=state["name"],
                            # Our own reason code only; never adapter or vendor text.
                            error="DiscoveryFailed",
                        )
                    )
            return result
        finally:
            _discovery_run.reset(token)
    finally:
        release_solo_lock(lock_key, lock_token)


#: Per-run record that discovery.started went out (organization and controller
#: name), so the wrapper announces completed/failed only for a run that really
#: started: a run skipped because the device was busy, or refused before it
#: touched the controller, announces nothing.
_discovery_run: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "_discovery_run", default=None
)


async def _announce_started(organization_id: str, controller_id: str, name: str) -> None:
    """discovery.started, once the run holds the controller's slot."""
    state = _discovery_run.get()
    if state is not None:
        state.update(org=organization_id, name=name)
    await _announce(
        discovery_event(
            "started",
            organization_id=organization_id,
            controller_id=controller_id,
            controller_name=name,
        )
    )


async def _announce(event: Any) -> None:
    """Publish a discovery.* event without ever failing the discovery.

    discovery.started / completed / failed were published only by the Discovery
    page's private copy of the pipeline. When that copy was replaced by this one
    implementation they went silent, while the n8n trigger and the webhook event
    list still offered them. An event without an organization reaches no
    tenant-scoped subscriber, so it is not published at all.
    """
    if not event.organization_id:
        return
    try:
        await get_event_bus().publish(event)
    except Exception:  # noqa: BLE001 - announcements never break discovery
        logger.warning("Could not publish %s", event.event_type, exc_info=True)


async def _discover_devices_for_controller_impl(
    controller_id: str, *, slot_wait: float = 0.0
) -> dict[str, Any]:
    """
    Discover devices from a specific controller.

    Holds the controller's device slot (``app/core/device_slot.py``) for the
    whole request group, discovery and deep sync: while the health check, the
    status sync or a monitor is talking to the controller, a scheduled run
    skips (``slot_wait`` 0) and is due again on the next beat. No database
    transaction is open while the controller is contacted.

    Returns:
        Discovery result with counts and any errors.
    """
    async with AsyncSessionLocal() as session:
        # Get controller with site info
        result = await session.execute(
            select(Controller)
            .options(selectinload(Controller.site))
            .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
        )
        controller = result.scalar_one_or_none()

        if not controller:
            return {
                "success": False,
                "error": f"Controller {controller_id} not found",
            }

        if not controller.is_active:
            return {
                "success": False,
                "error": f"Controller {controller_id} is disabled",
            }

        if (
            controller.site is None
            or controller.site.deleted_at is not None
            or not controller.site.is_active
        ):
            return {"success": False, "error": "discovery_device_scope_conflict"}
        organization_id = controller.site.organization_id
        source_site_id = controller.site_id
        active_org = await session.scalar(
            select(Organization.id).where(
                Organization.id == organization_id,
                Organization.deleted_at.is_(None),
                Organization.is_active.is_(True),
            )
        )
        if active_org is None:
            return {"success": False, "error": "discovery_device_scope_conflict"}

        slot_key = controller_slot_key(controller)
        lease = await device_slots.acquire(slot_key, "controller discovery", wait=slot_wait)
        if lease is None:
            reason = await device_slots.abusy_reason(slot_key)
            logger.info("Discovery of controller %s skipped: %s", controller_id, reason)
            return {
                "success": True,
                "skipped": True,
                "reason": "device_busy",
                "detail": reason,
                "controller_id": controller_id,
            }

        await _announce_started(str(organization_id), controller_id, controller.name)

        # Publish sync started event
        await publish_controller_event(
            EventType.CONTROLLER_SYNC_STARTED,
            controller_id=controller_id,
            data={"controller_name": controller.name},
            controller_type=controller.type,
            site_id=str(controller.site_id),
            organization_id=(str(controller.site.organization_id) if controller.site else None),
        )

        sync_start = time.monotonic()
        try:
            # Build the adapter through the shared helper rather than
            # re-deriving per-vendor credentials here.
            #
            # This block used to assemble its own kwargs with a Proxmox branch
            # and no TrueNAS one, while /controllers/{id}/test passed the
            # TrueNAS API key and build_adapter_for_controller did something
            # third. The same appliance therefore reported "Connection
            # Successful" on its page and "Controller operation failed" with
            # Last Sync "Never" directly underneath -- both true, for different
            # code paths. One assembly point means the next vendor cannot
            # drift the same way.
            adapter = build_adapter_for_controller(controller)
            # End the read transaction before the first byte goes to the
            # controller: a slow discovery (minutes against a large Omada site)
            # used to hold it, and behind PgBouncer a server connection, open
            # the whole time. The authority re-check below starts a new one.
            await session.commit()

            # Connect and discover using async context manager
            async with adapter:
                # Get site mappings for multi-site resolution
                site_mappings: dict[str, str] = controller.site_mappings or {}

                # Discover devices (returns DiscoveredDevice objects)
                discovered_devices = await adapter.discover_devices()

            # Recheck after adapter I/O, then hold shared authority row locks
            # through the inventory transaction. A changed controller/site
            # owner cannot make the captured adapter data belong to a new tenant.
            current_site_id = await session.scalar(
                select(Controller.site_id)
                .where(
                    Controller.id == controller.id,
                    Controller.deleted_at.is_(None),
                    Controller.is_active.is_(True),
                )
                .with_for_update(read=True)
            )
            if current_site_id != source_site_id:
                raise _DiscoveryDeviceScopeConflict
            permitted_sites = set(
                (
                    await session.scalars(
                        select(Site.id)
                        .join(Organization, Site.organization_id == Organization.id)
                        .where(
                            Site.organization_id == organization_id,
                            Site.deleted_at.is_(None),
                            Site.is_active.is_(True),
                            Organization.deleted_at.is_(None),
                            Organization.is_active.is_(True),
                        )
                        .order_by(Site.id)
                        .with_for_update(read=True, of=(Site, Organization))
                    )
                ).all()
            )
            if source_site_id not in permitted_sites:
                raise _DiscoveryDeviceScopeConflict
            # Validate every requested mapping before any inventory changes.
            for discovered in discovered_devices:
                if getattr(discovered, "device_type", None) == "hypervisor":
                    continue
                if (
                    _resolve_device_site_id(discovered, controller, site_mappings)
                    not in permitted_sites
                ):
                    raise _DiscoveryDeviceScopeConflict

            gateway_box_host = await _gateway_box_host(session, controller)

            # Track counts
            created_count = 0
            updated_count = 0

            # Pre-load all live devices by MAC to avoid N+1 queries.
            # MACs are stored uppercase (normalized on create/update) so we
            # can query directly without func.upper(), allowing index usage.
            all_macs = [m for m in (_real_mac(d.mac_address) for d in discovered_devices) if m]
            existing_devices_map: dict[str, Device] = {}
            if all_macs:
                existing_result = await session.execute(
                    select(Device)
                    .where(
                        Device.mac_address.in_(all_macs),
                        Device.site_id.in_(permitted_sites),
                        Device.deleted_at.is_(None),
                    )
                    .with_for_update(skip_locked=True)
                )
                for dev in existing_result.scalars().all():
                    key = dev.mac_address.upper() if dev.mac_address else ""
                    if key and key not in existing_devices_map:
                        existing_devices_map[key] = dev

            # Pre-load this controller's MAC-LESS live devices, keyed by a stable
            # fallback. Adapters that model the controller itself as a single
            # device (firewall/gateway "self" device) emit it every sync with an
            # empty MAC; the MAC dedup above can't match an empty key, so without
            # this each sync INSERTed another copy (e.g. OPNsense → N× "192.168.x.1").
            macless_map: dict[str, Device] = {}
            macless_existing = await session.execute(
                select(Device)
                .where(
                    Device.controller_id == controller.id,
                    Device.site_id.in_(permitted_sites),
                    Device.deleted_at.is_(None),
                    or_(
                        Device.mac_address.is_(None),
                        Device.mac_address == "",
                        Device.mac_address.in_(_PLACEHOLDER_MACS),
                    ),
                )
                .with_for_update(skip_locked=True)
            )
            for dev in macless_existing.scalars().all():
                fkey = _macless_key(dev.serial_number, dev.ip_address, dev.name)
                if fkey and fkey not in macless_map:
                    macless_map[fkey] = dev

            # Status changes, announced after the batch's commit (G05-1): one announced
            # before a commit that failed was stored, and a pattern rule counted a change
            # the device never made.
            status_changes: list[dict[str, Any]] = []

            # Process discovered devices (DiscoveredDevice objects)
            for device_data in discovered_devices:
                # Hypervisor devices are materialized exclusively by the
                # hypervisor module's DeviceSource (ProxmoxNode → Device),
                # which carries the node's rich state AND stamps the
                # management IP. The generic discovery path here only sees
                # a pseudo-MAC ("proxmox-<node>") and no IP, so letting it
                # create the device produced an IP-less DUPLICATE that
                # never correlated with agent discovery. Skip it — the
                # module owns this device type. (See sync.sync_module_*.)
                if getattr(device_data, "device_type", None) == "hypervisor":
                    continue

                # Resolve target FreeSdn site via site mappings
                # DiscoveredDevice stores _omada_site_id in raw_data
                resolved_site_id = _resolve_device_site_id(
                    device_data,
                    controller,
                    site_mappings,
                )
                resolved_site_str = str(resolved_site_id) if resolved_site_id else None

                mac_address = _real_mac(device_data.mac_address)
                mac_upper = mac_address

                # Tenant-scoped dedup: a matching MAC never transfers foreign inventory.
                # MAC-less devices fall back to a per-controller stable key
                # (serial → ip → name) so a controller's "self" device updates in
                # place instead of duplicating on every sync.
                macless_key = ""
                if mac_upper:
                    existing_device = existing_devices_map.get(mac_upper)
                else:
                    macless_key = _macless_key(
                        device_data.serial_number, device_data.ip_address, device_data.name
                    )
                    existing_device = macless_map.get(macless_key) if macless_key else None

                if (
                    existing_device is None
                    and gateway_box_host is not None
                    and device_data.ip_address == gateway_box_host
                ):
                    # The gateway's own device stands for this box. A copy made
                    # before (a tunnel may name it) is still kept up to date above.
                    continue
                if existing_device:
                    previous_status = existing_device.status
                    # Reassign to current controller if it was orphaned
                    if existing_device.controller_id != controller.id:
                        existing_device.controller_id = controller.id
                    # Normalize MAC to uppercase for consistent indexing
                    if mac_upper and existing_device.mac_address != mac_upper:
                        existing_device.mac_address = mac_upper
                    elif not mac_upper and not _real_mac(existing_device.mac_address):
                        existing_device.mac_address = None
                    # Update existing device. Its name only where the operator did not
                    # rename it (R5, B28's rule): the controller's name went over a local
                    # rename at every run.
                    apply_source_name(existing_device, device_data.name)
                    existing_device.ip_address = device_data.ip_address
                    existing_device.model = device_data.model
                    existing_device.firmware_version = device_data.firmware_version
                    existing_device.status = device_data.status
                    # Merge device_metadata so we keep PoE budget, capabilities etc.
                    if device_data.raw_data:
                        old_meta = existing_device.device_metadata or {}
                        old_meta.update(device_data.raw_data)
                        existing_device.device_metadata = old_meta
                        # Populate runtime stats from raw Omada data
                        if device_data.raw_data.get("uptimeLong"):
                            existing_device.uptime_seconds = device_data.raw_data["uptimeLong"]
                        if device_data.raw_data.get("cpuUtil") is not None:
                            existing_device.cpu_usage_percent = device_data.raw_data["cpuUtil"]
                        if device_data.raw_data.get("memUtil") is not None:
                            existing_device.memory_usage_percent = device_data.raw_data["memUtil"]

                    # Update site_id if mapping resolved differently
                    if resolved_site_id and existing_device.site_id != resolved_site_id:
                        existing_device.site_id = resolved_site_id

                    existing_device.last_seen = datetime.now(UTC)
                    updated_count += 1

                    await publish_device_event(
                        EventType.DEVICE_UPDATED,
                        device_id=str(existing_device.id),
                        data={"name": existing_device.name, "status": existing_device.status},
                        device_type=existing_device.device_type,
                        controller_id=str(controller.id),
                        site_id=resolved_site_str,
                        organization_id=str(controller.site.organization_id)
                        if controller.site
                        else None,
                    )
                    # Discovery is where a controller-managed device's status is
                    # refreshed every five minutes, and it published only
                    # device.updated, every run, for every device. A device
                    # going offline or coming back therefore never raised
                    # device.status.changed -- the event alert automations,
                    # webhooks and the n8n trigger default to -- unless the
                    # per-device status sync or the 30-minute stale sweep
                    # happened to notice it first.
                    if _status_text(previous_status) != _status_text(existing_device.status):
                        status_changes.append(
                            {
                                "device_id": str(existing_device.id),
                                "data": {
                                    "name": existing_device.name,
                                    "old_status": _status_text(previous_status),
                                    "new_status": _status_text(existing_device.status),
                                    "reason": "controller_report",
                                },
                                "device_type": existing_device.device_type,
                                "controller_id": str(controller.id),
                                "site_id": resolved_site_str,
                                "organization_id": str(controller.site.organization_id)
                                if controller.site
                                else None,
                            }
                        )
                else:
                    # Create new device from DiscoveredDevice
                    raw = device_data.raw_data or {}
                    new_device = Device(
                        controller_id=controller.id,
                        site_id=resolved_site_id,
                        name=device_data.name,
                        # Adapters report vendor strings ("ap" from UniFi,
                        # "storage" from TrueNAS). device_type is a String(50),
                        # so an unmapped value is written happily and only
                        # explodes later when DeviceResponse tries to serialise
                        # it -- a 500 on /devices that takes out the WHOLE
                        # inventory page because of ONE row. normalize_device_type
                        # never raises and its alias table already covers both.
                        device_type=normalize_device_type(device_data.device_type),
                        model=device_data.model,
                        manufacturer=device_data.vendor,
                        # Normalize an absent MAC to NULL (never "") so the
                        # partial unique index and the MAC-less fallback agree.
                        mac_address=(mac_upper or mac_address) or None,
                        ip_address=device_data.ip_address,
                        firmware_version=device_data.firmware_version,
                        status=device_data.status,
                        serial_number=device_data.serial_number,
                        is_adopted=False,
                        last_seen=datetime.now(UTC),
                        device_metadata=device_data.raw_data,
                        uptime_seconds=raw.get("uptimeLong"),
                        cpu_usage_percent=raw.get("cpuUtil"),
                        memory_usage_percent=raw.get("memUtil"),
                        # The name the controller gave, kept apart from the name shown:
                        # the operator may rename the device (R5).
                        discovery_data=(
                            {"source_name": device_data.name} if device_data.name else {}
                        ),
                    )
                    # Concurrency: up to 5 controllers discover in parallel, each
                    # in its own session. The same physical MAC seen by two
                    # controllers in one wave (roaming / shared uplink) makes both
                    # miss the dedup and both INSERT — the partial unique index
                    # uq_devices_mac_alive then raises IntegrityError on the 2nd
                    # flush. Isolate the flush in a SAVEPOINT so a collision can't
                    # poison the whole controller's batch; on conflict, re-query
                    # the now-visible row and update it instead.
                    try:
                        async with session.begin_nested():
                            session.add(new_device)
                            await session.flush()
                    except IntegrityError:
                        conflict = await session.execute(
                            select(Device)
                            .where(
                                Device.mac_address == (mac_upper or mac_address),
                                Device.site_id.in_(permitted_sites),
                                Device.deleted_at.is_(None),
                            )
                            .with_for_update()
                        )
                        winner = conflict.scalar_one_or_none()
                        if winner is None:
                            # The global unique MAC backstop may belong to a
                            # different tenant. Refuse, never load/rehome it.
                            raise _DiscoveryDeviceScopeConflict from None
                        if winner is not None:
                            winner.controller_id = controller.id
                            apply_source_name(winner, device_data.name)
                            winner.ip_address = device_data.ip_address
                            winner.model = device_data.model
                            winner.firmware_version = device_data.firmware_version
                            winner.status = device_data.status
                            if resolved_site_id and winner.site_id != resolved_site_id:
                                winner.site_id = resolved_site_id
                            winner.last_seen = datetime.now(UTC)
                            updated_count += 1
                        # Skip the create-only DEVICE_DISCOVERED event + ZTP eval —
                        # this MAC was already created (and evaluated) by the
                        # winning controller in this wave.
                        continue
                    created_count += 1
                    # Register a freshly-created MAC-less device so a second
                    # MAC-less entry with the same fallback key in THIS batch
                    # updates it instead of inserting another copy (no unique
                    # index guards the MAC-less path).
                    if not mac_upper and macless_key:
                        macless_map[macless_key] = new_device

                    await publish_device_event(
                        EventType.DEVICE_DISCOVERED,
                        device_id=str(new_device.id),
                        data={
                            "name": new_device.name,
                            "type": new_device.device_type,
                            "mac_address": new_device.mac_address,
                        },
                        device_type=new_device.device_type,
                        controller_id=str(controller.id),
                        site_id=resolved_site_str,
                        organization_id=str(controller.site.organization_id)
                        if controller.site
                        else None,
                    )

                    # ZTP: evaluate new device against adoption rules
                    try:
                        from app.services.ztp import ZTPEngine

                        ztp = ZTPEngine()
                        adoption_job = await ztp.evaluate_device(new_device, session)
                        if adoption_job:
                            logger.info(
                                "ZTP: adoption job %s created for device %s (trigger=%s)",
                                adoption_job.id,
                                new_device.name,
                                adoption_job.triggered_by,
                            )
                    except Exception:
                        logger.debug("ZTP evaluation failed for %s", new_device.name, exc_info=True)

            # Dispatch any pending adoption jobs after commit
            adoption_jobs_to_dispatch: list[str] = []
            try:
                from app.models.ztp import AdoptionJob, AdoptionJobStatus

                aj_result = await session.execute(
                    select(AdoptionJob.id).where(
                        AdoptionJob.status == AdoptionJobStatus.PENDING,
                        AdoptionJob.device_id.in_(
                            select(Device.id).where(Device.controller_id == controller.id)
                        ),
                    )
                )
                adoption_jobs_to_dispatch = [str(jid) for jid in aj_result.scalars().all()]
            except Exception:
                logger.warning(
                    "Failed to query pending adoption jobs for controller %s",
                    controller.id,
                    exc_info=True,
                )

            # Update controller status
            controller.last_sync = datetime.now(UTC)
            controller.status = ControllerStatus.CONNECTED
            controller.last_error = None

            await session.commit()

            for change in status_changes:
                try:
                    await publish_device_event(EventType.DEVICE_STATUS_CHANGED, **change)
                except Exception as exc:  # noqa: BLE001 - committed; the next change is sent
                    logger.warning(
                        "A device status change was not announced (%s)", type(exc).__name__
                    )

            # Dispatch ZTP adoption jobs (after commit so device IDs are stable)
            if adoption_jobs_to_dispatch:
                from app.tasks.adoption import execute_adoption

                for job_id in adoption_jobs_to_dispatch:
                    execute_adoption.delay(job_id)
                logger.info("ZTP: dispatched %d adoption jobs", len(adoption_jobs_to_dispatch))

            # --- Deep sync: import ports, VLANs, SSIDs, LAGs, topology, clients ---
            deep_sync_summary: dict[str, Any] = {}
            try:
                # Same shared assembly as the discovery adapter above: this
                # is the "later deep-sync adapter" the old per-vendor kwargs
                # block was duplicated for, and it needs the identical
                # credentials (TrueNAS api_key, Proxmox token, Omada cloud).
                deep_adapter = build_adapter_for_controller(controller)
                async with deep_adapter:
                    deep_sync_summary = await deep_sync_controller(
                        session,
                        deep_adapter,
                        controller,
                        site_id=str(controller.site_id),
                    )
                await session.commit()
                logger.info(
                    "Deep sync completed for controller %s: %s",
                    controller.name,
                    {
                        k: v
                        for k, v in deep_sync_summary.items()
                        if k not in ("controller_id", "site_id")
                    },
                )
            except Exception:
                logger.exception(
                    "Deep sync failed for controller %s (device discovery still succeeded)",
                    controller.name,
                )
                await session.rollback()

            # Publish sync completed event
            await publish_controller_event(
                EventType.CONTROLLER_SYNC_COMPLETED,
                controller_id=str(controller.id),
                data={
                    "controller_name": controller.name,
                    "devices_discovered": len(discovered_devices),
                    "devices_created": created_count,
                    "devices_updated": updated_count,
                },
                controller_type=controller.type,
                site_id=str(controller.site_id) if controller.site_id else None,
                organization_id=str(controller.site.organization_id) if controller.site else None,
            )

            # Track sync duration
            sync_duration = round(time.monotonic() - sync_start, 2)
            config = dict(controller.config or {})
            config["last_sync_duration_seconds"] = sync_duration
            controller.config = config
            await session.commit()

            return {
                "success": True,
                "controller_id": str(controller.id),
                "controller_name": controller.name,
                "devices_discovered": len(discovered_devices),
                "devices_created": created_count,
                "devices_updated": updated_count,
                "sync_duration_seconds": sync_duration,
                "deep_sync": deep_sync_summary,
            }

        except _DiscoveryDeviceScopeConflict:
            await session.rollback()
            logger.warning("Discovery inventory scope conflict (controller_id=%s)", controller_id)
            return {
                "success": False,
                "controller_id": controller_id,
                "error": "discovery_device_scope_conflict",
            }

        except Exception:
            # Error bookkeeping must never commit a partially failed inventory
            # batch or reuse ORM ownership captured before adapter I/O.
            error = "Discovery failed; verify controller connectivity and configuration."
            # NO traceback here, on purpose: logger.error, never
            # logger.exception. An adapter exception can carry credentials -- a
            # URL with an embedded password, a bearer token, a wireless PSK --
            # and this handler catches whatever any vendor adapter raised. The
            # same reasoning makes the camera codec probe discard ffprobe's
            # native stderr instead of logging it.
            #
            # tests/tasks/test_discovery_failure_transaction.py pins this: it
            # injects RuntimeError(MARKER) and asserts MARKER reaches none of
            # last_error, the history row, the event, or caplog.text. Switching
            # to logger.exception fails the log arm of those four cases.
            #
            # The cause is still diagnosable: controller_diagnostics records it
            # through the redacting path, which is what that table is for.
            logger.error("Controller discovery failed (controller_id=%s)", controller_id)
            failure = {"success": False, "controller_id": controller_id, "error": error}
            try:
                await session.rollback()
                current = await session.scalar(
                    select(Controller)
                    .join(Site, Controller.site_id == Site.id)
                    .join(Organization, Site.organization_id == Organization.id)
                    .where(
                        Controller.id == controller_id,
                        Controller.site_id == source_site_id,
                        Controller.deleted_at.is_(None),
                        Controller.is_active.is_(True),
                        Site.organization_id == organization_id,
                        Site.deleted_at.is_(None),
                        Site.is_active.is_(True),
                        Organization.deleted_at.is_(None),
                        Organization.is_active.is_(True),
                    )
                    .execution_options(populate_existing=True)
                    .with_for_update(of=(Controller, Site, Organization))
                )
                if current is None:
                    await session.rollback()
                    return {
                        "success": False,
                        "controller_id": controller_id,
                        "error": "discovery_device_scope_conflict",
                    }
                current.status = ControllerStatus.ERROR
                current.last_error = error
                config = dict(current.config or {})
                history = config.get("error_history")
                # Legacy exception bodies are not safe diagnostic fields. Keep
                # only bounded, valid timestamps and a fixed historical label.
                prior = []
                for item in history[:9] if isinstance(history, list) else []:
                    stamp = item.get("timestamp") if isinstance(item, dict) else None
                    if not isinstance(stamp, str) or len(stamp) > 40:
                        continue
                    try:
                        datetime.fromisoformat(stamp)
                    except ValueError:
                        continue
                    prior.append({"timestamp": stamp, "error": "Previous discovery failure"})
                config["error_history"] = [
                    {"timestamp": datetime.now(UTC).isoformat(), "error": error},
                    *prior,
                ]
                config["last_sync_duration_seconds"] = round(time.monotonic() - sync_start, 2)
                current.config = config
                # Capture scalar event fields before commit; no expired ORM
                # attributes are read after rollback or transaction completion.
                controller_name, controller_type = current.name, current.type
                await session.commit()
            except Exception:
                # Database failure must not turn a failed discovery into a
                # success or disclose SQL parameters through its result.
                with suppress(Exception):
                    await session.rollback()
                logger.warning("Discovery failure bookkeeping unavailable")
                return failure

            try:
                await publish_controller_event(
                    EventType.CONTROLLER_SYNC_FAILED,
                    controller_id=controller_id,
                    data={"controller_name": controller_name, "error": error},
                    controller_type=controller_type,
                    site_id=str(source_site_id),
                    organization_id=str(organization_id),
                )
            except Exception:
                # Notification transport cannot undo committed inventory or
                # justify automatically rerunning discovery side effects.
                logger.warning("Discovery failure event publication unavailable")
            return failure

        finally:
            await device_slots.arelease(lease)


@celery_app.task(bind=True, max_retries=3, soft_time_limit=600, time_limit=720)
def discover_devices_for_controller(self: Any, controller_id: str) -> dict[str, Any]:
    """
    Celery task to discover devices from a specific controller.

    Args:
        controller_id: UUID of the controller to sync

    Returns:
        Discovery result dictionary
    """
    try:
        # Asked for by an operator ("Sync now"): wait a while for a poll that
        # is talking to the controller to finish, rather than skip.
        return asyncio.run(
            _discover_devices_for_controller(controller_id, slot_wait=_MANUAL_SLOT_WAIT)
        )
    except Exception as e:
        logger.exception("Discovery task failed for controller %s", controller_id)
        raise self.retry(exc=e, countdown=60 * (self.request.retries + 1))


#: Controller types whose DEVICES a module's DeviceSource materializes (not the
#: generic discovery path), mapped to that module. A sync on demand (the
#: controller page's Sync button, the setup wizard's first discovery) also kicks
#: the module's device sync, so the devices appear now instead of at the 15-min
#: periodic safety net. proxmox: the hypervisor module (ProxmoxNode -> Device).
MODULE_OWNED_CONTROLLER_MODULES: dict[str, str] = {"proxmox": "hypervisor"}

_CONTROLLER_CONCURRENCY = 5  # Max controllers synced in parallel
#: How long an operator-requested discovery waits for the controller's slot.
_MANUAL_SLOT_WAIT = 60.0


def _interval_due(last_sync: datetime | None, interval_seconds: int | None, now: datetime) -> bool:
    """Is a controller's own sync interval up?

    Same rule as the gateway sync: a 60 s floor and 30 s of slack for beat
    jitter. The beat itself runs every 5 minutes, so a shorter interval
    effectively means "every run". A controller whose discovery keeps failing
    never sets last_sync and is retried on every run, as before.
    """
    if last_sync is None:
        return True
    interval = max(int(interval_seconds or 300), 60)
    return now - last_sync >= timedelta(seconds=interval - 30)


def _controller_sync_floor() -> int:
    """CONTROLLER_SYNC_MIN_INTERVAL_SECONDS: the gentlest a scheduled discovery
    of one controller may be, whatever the controller's own interval says."""
    from app.core.config import settings

    return max(300, int(settings.CONTROLLER_SYNC_MIN_INTERVAL_SECONDS))


async def _discover_all_devices(
    organization_id: str | None = None,
    site_id: str | None = None,
) -> dict[str, Any]:
    """Discover devices from enabled controllers with bounded concurrency.

    When ``organization_id`` is given (user-triggered run), the controller
    set is scoped to that org via the controller's Site — so a tenant's
    "refresh/discovery" never opens adapters against every other tenant's
    controllers. ``organization_id=None`` is the scheduled all-tenant
    maintenance beat.
    """
    from uuid import UUID as _UUID

    from app.db.models import Site

    async with AsyncSessionLocal() as session:
        # Get enabled, non-deleted controllers (org/site scoped if asked)
        q = select(Controller.id, Controller.last_sync, Controller.sync_interval_seconds).where(
            Controller.is_active,
            Controller.deleted_at.is_(None),
        )
        if organization_id:
            q = q.join(Site, Controller.site_id == Site.id).where(
                Site.organization_id == _UUID(organization_id),
                Site.deleted_at.is_(None),
            )
            if site_id:
                q = q.where(Controller.site_id == _UUID(site_id))
        else:
            # The scheduled beat honours the controller's own "Auto sync" switch
            # and "Sync interval" (Add/Edit Controller). It used to read neither:
            # a controller with auto sync off, or a 3600 s interval set to spare a
            # struggling appliance, was still fully discovered every 5 minutes.
            q = q.where(Controller.sync_enabled.is_(True))
        rows = (await session.execute(q)).all()
        now = datetime.now(UTC)
        floor = _controller_sync_floor()
        controller_ids = [
            str(cid)
            for cid, last_sync, interval in rows
            if organization_id or _interval_due(last_sync, max(int(interval or 0), floor), now)
        ]
        if not organization_id:
            # The scheduled run leaves a controller the health check found
            # unreachable alone (its shared breaker is open); the health check
            # probes it and discovery resumes once it answers. A user's "Sync
            # now" still goes through.
            from app.core.device_breaker import CLOSED, controller_breaker, controller_key

            paused = {
                cid
                for cid in controller_ids
                if controller_breaker.peek(controller_key(cid)) != CLOSED
            }
            if paused:
                logger.info("Discovery skipped for %d unreachable controller(s)", len(paused))
                controller_ids = [cid for cid in controller_ids if cid not in paused]

        if not controller_ids:
            return {
                "success": True,
                "message": "No enabled controllers found",
                "controllers_processed": 0,
            }

    # Bounded concurrency: sync up to N controllers in parallel
    semaphore = asyncio.Semaphore(_CONTROLLER_CONCURRENCY)

    async def _sync_one(cid: str) -> dict[str, Any]:
        async with semaphore:
            return await _discover_devices_for_controller(cid)

    tasks = [asyncio.create_task(_sync_one(cid)) for cid in controller_ids]
    results: list[dict[str, Any] | BaseException] = await asyncio.gather(
        *tasks, return_exceptions=True
    )

    # Separate successes, failures, and exceptions
    successful = [r for r in results if isinstance(r, dict) and r.get("success")]
    failed = [r for r in results if isinstance(r, dict) and not r.get("success")]
    exceptions = [r for r in results if isinstance(r, BaseException)]
    for exc in exceptions:
        logger.error("Controller discovery task raised exception: %s", exc)

    total_discovered = sum(r.get("devices_discovered", 0) for r in successful)
    total_created = sum(r.get("devices_created", 0) for r in successful)
    total_updated = sum(r.get("devices_updated", 0) for r in successful)

    return {
        "success": not failed and not exceptions,
        "controllers_processed": len(controller_ids),
        "controllers_successful": len(successful),
        "controllers_failed": len(failed) + len(exceptions),
        "total_devices_discovered": total_discovered,
        "total_devices_created": total_created,
        "total_devices_updated": total_updated,
        "failures": [
            {"controller_id": r.get("controller_id"), "error": r.get("error")} for r in failed
        ],
    }


_DISCOVERY_LOCK_KEY = "freesdn:discovery:running"
_DISCOVERY_LOCK_TTL = 900  # seconds — auto-expire stuck lock


class _DiscoveryLockUnavailable(RuntimeError):
    """Discovery cannot proceed without a confirmed lease."""


_DISCOVERY_RELEASE_LUA = """
if redis.call('get', KEYS[1]) == ARGV[1] then
    return redis.call('del', KEYS[1])
end
return 0
"""


def _acquire_discovery_lock(lock_key: str = _DISCOVERY_LOCK_KEY) -> str | None:
    """Return this acquisition's token, or None on existing-lease contention."""
    client = None
    try:
        from app.core.redis_client import get_sync_redis

        client = get_sync_redis(socket_timeout=2, socket_connect_timeout=2)
        token = uuid4().hex
        acquired = client.set(lock_key, token, nx=True, ex=_DISCOVERY_LOCK_TTL)
        return token if acquired else None
    except Exception:
        raise _DiscoveryLockUnavailable("Discovery lease store unavailable") from None
    finally:
        if client is not None:
            with suppress(Exception):
                client.close()


def _release_discovery_lock(lock_key: str, token: str) -> None:
    """A late caller may release only its own unexpired acquisition."""
    if not isinstance(token, str) or not token:
        raise ValueError("A discovery lease token is required")
    client = None
    try:
        from app.core.redis_client import get_sync_redis

        client = get_sync_redis(socket_timeout=2, socket_connect_timeout=2)
        client.eval(_DISCOVERY_RELEASE_LUA, 1, lock_key, token)
    except Exception:
        # Effects may already have committed; cleanup failure cannot retry them.
        logger.warning("Discovery lease release unavailable")
    finally:
        if client is not None:
            with suppress(Exception):
                client.close()


@celery_app.task(soft_time_limit=600, time_limit=900)
def discover_all_devices(
    organization_id: str | None = None,
    site_id: str | None = None,
) -> dict[str, Any]:
    """
    Celery task to discover devices from enabled controllers.

    Scheduled (no args) → all-tenant maintenance. User-triggered routes
    pass ``organization_id`` (+ optional ``site_id``) so the run only
    touches that tenant's controllers.

    Uses a Redis-based distributed lock (SET NX EX). The lock key is
    per-org when scoped, so one tenant's discovery doesn't block another's
    (or get skipped by the global beat). Lock auto-expires after
    _DISCOVERY_LOCK_TTL to recover from stuck/crashed workers.
    """
    lock_key = (
        f"{_DISCOVERY_LOCK_KEY}:{organization_id}" if organization_id else _DISCOVERY_LOCK_KEY
    )
    token = _acquire_discovery_lock(lock_key)
    if token is None:
        logger.info("Discovery already running (lock=%s) — skipping", lock_key)
        return {"success": True, "skipped": True, "reason": "already_running"}

    try:
        return asyncio.run(_discover_all_devices(organization_id, site_id))
    finally:
        _release_discovery_lock(lock_key, token)


@celery_app.task(soft_time_limit=120, time_limit=180)
def discovery_health_check() -> dict[str, Any]:
    """Health check task for the discovery system."""
    return {
        "status": "healthy",
        "timestamp": datetime.now(UTC).isoformat(),
        "service": "discovery",
    }
