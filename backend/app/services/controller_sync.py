# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Controller Deep Sync Service
==========================================

After device discovery, this service performs a *deep sync* that imports
the full operational state of a controller into FreeSDN:

  • Switch ports  → DevicePort records
  • VLANs / Networks  → Network records
  • WiFi / SSIDs  → WifiNetwork records
  • Port profiles  → PortProfile records
  • LAG groups  → LinkAggregationGroup records
  • Topology links  → TopologyLink records
  • Clients  → DeviceClient records

Each sync method is idempotent: it upserts by ``external_id`` so
repeated runs converge to the controller's current state.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from collections.abc import Collection
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.base import AdapterResult, BaseAdapter
from app.adapters.exceptions import AdapterPartialListError
from app.models.core import Controller
from app.models.devices import (
    Device,
    DeviceClient,
    DevicePort,
    DeviceStatus,
    DeviceType,
    PortStatus,
    PortType,
)
from app.modules.network.models import (
    LinkAggregationGroup,
    Network,
    PortProfile,
    TopologyLink,
    WifiNetwork,
)

logger = logging.getLogger(__name__)

# deep_sync_controller runs every 5 min (celery beat) and writes
# the FULL device-controlled entity lists straight into DB rows. A compromised/
# brownfield controller could return millions of ports/networks/clients → row
# flood + unbounded JSONB blobs. Cap each list and validate each metadata blob
# the same way the sibling device_sync already guards plugin ingestion. Caps are
# generous vs. real hardware (a stack tops out well under these).
from app.services import vlan_records  # noqa: E402
from app.services.device_sync import _validate_metadata  # noqa: E402

#: In a port's metadata: the profile FreeSDN wrote to it last (E1185).
APPLIED_PROFILE = "freesdn_profile_id"

_MAX_PORTS = 4096
_MAX_NETWORKS = 4096
_MAX_SSIDS = 512
_MAX_PORT_PROFILES = 4096
_MAX_LAGS = 256
_MAX_CLIENTS = 10_000


def _cap(items: list[Any], limit: int, what: str) -> list[Any]:
    """Bound a device-reported list before it becomes DB rows."""
    if items is not None and len(items) > limit:
        logger.warning(
            "controller-sync: %s list of %d exceeds cap %d — truncating", what, len(items), limit
        )
        return items[:limit]
    return items


def _safe_meta(raw: Any) -> dict[str, Any]:
    """Validate a device-reported JSONB blob (size/depth) before persisting,
    nulling to {} on rejection — mirrors device_sync."""
    return _validate_metadata(raw) or {}


def _tagged_in_force(port: dict[str, Any]) -> set[str] | str | None:
    """The networks a port carries tagged, or "all"; None when that is not known. A port
    without any can have an empty list or none, and Omada takes the native one out."""
    mode: str | None = port.get("tagged_mode")
    if mode not in ("list", "none"):
        return mode
    return set(port.get("tagged_network_ids") or []) - {port.get("native_network_id")}


def _changed_there(before: dict[str, Any], now: dict[str, Any]) -> bool:
    """Whether a port has other VLANs, spanning tree or controller profile than FreeSDN's
    record of it. The record holds what FreeSDN wrote, so that was changed on the controller
    (E1258). What one of the two does not say is no difference."""
    names = ("native_network_id", "stp_enabled", "profile_id")
    pairs = [(before.get(name), now.get(name)) for name in names]
    pairs.append((_tagged_in_force(before), _tagged_in_force(now)))
    return any(None not in pair and pair[0] != pair[1] for pair in pairs)


def _unwrap(result: Any, fallback: Any = None) -> Any:
    """Unwrap an AdapterResult to its .data, or return raw non-AdapterResult values."""
    if isinstance(result, AdapterResult):
        return result.data if result.success else fallback
    return result


# =====================================================================
# Main orchestrator
# =====================================================================


async def _mac_index(session: AsyncSession, controller: Controller) -> dict[str, Device]:
    """mac -> Device for this controller (normalised and raw uppercase keys). Read anew: the
    ones loaded before the controller was asked may have been changed since."""
    result = await session.execute(
        select(Device)
        .where(
            Device.controller_id == controller.id,
            Device.deleted_at.is_(None),
        )
        .execution_options(populate_existing=True)
    )
    devices = result.scalars().all()
    mac_to_device: dict[str, Device] = {}
    for d in devices:
        if d.mac_address:
            key = d.mac_address.upper().replace("-", ":").replace(".", ":")
            mac_to_device[key] = d
            # Also store raw uppercase key for exact match
            raw_key = d.mac_address.upper()
            if raw_key != key:
                mac_to_device[raw_key] = d
    return mac_to_device


async def _recorded(session: AsyncSession, controller: Controller) -> set[UUID]:
    """The ids of the controller's VLAN, SSID and port profile records as they are now.

    Only these may be removed after the reads: one that was made while the controller was
    read is not in its answer, and is not gone.
    """
    ids: set[UUID] = set()
    for model in (Network, WifiNetwork, PortProfile):
        rows = await session.execute(
            select(model.id).where(model.controller_id == controller.id, model.deleted_at.is_(None))
        )
        ids.update(rows.scalars().all())
    return ids


async def _site_of_records(session: AsyncSession, controller: Controller) -> str | None:
    """The controller's own site its VLAN records were read from; None before the first
    sync, and for a vendor whose networks do not name one."""
    rows = await session.execute(
        select(Network.network_metadata).where(
            Network.controller_id == controller.id,
            Network.deleted_at.is_(None),
            Network.external_id.is_not(None),
        )
    )
    sites = Counter((meta or {}).get("_omada_site_id") for meta in rows.scalars().all())
    del sites[None]
    return sites.most_common(1)[0][0] if sites else None


#: Every adapter read the deep sync makes. The replay exposes exactly these
#: (when the real adapter has them), so ``hasattr`` checks behave as before.
_DEEP_SYNC_READS = (
    "get_ports",
    "get_vlans",
    "get_ssids",
    "get_port_profiles",
    "get_switch_lag_groups",
    "get_topology_data",
    "get_clients",
    "get_switch_detail",
    "get_ap_detail",
    "get_gateway_detail",
    "get_controller_status",
    "get_system_info",
    "get_firmware_overview",
)

#: The per-device reads ran concurrently before (the adapter rate-limits
#: internally); everything else ran one at a time.
_CONCURRENT_READS = frozenset(
    {"get_ports", "get_switch_detail", "get_ap_detail", "get_gateway_detail"}
)

_ReadKey = tuple[str, tuple[Any, ...]]

#: The reads of a whole site whose answer also says what is gone (an SSID, a client, a
#: link).
_SITE_LISTS = ("get_vlans", "get_ssids", "get_clients", "get_topology_data")
#: Those a site can have none of: an empty answer is one. Omada answers a failed topology
#: read with an empty map, and every site has a network, so an empty one of the others is
#: "not read".
_MAY_BE_EMPTY = frozenset({"get_ssids", "get_clients"})

#: How an adapter says it has no such read, as opposed to one that failed.
_NO_SUCH_READ = frozenset({"NOT_SUPPORTED", "NOT_IMPLEMENTED"})

#: UniFi's radio names, in the band names the clients pages count by.
_UNIFI_RADIO_BANDS = {"ng": "2.4GHz", "na": "5GHz", "6e": "6GHz"}


class _NotReadAhead(LookupError):
    """The write phase asked for a read the read phase did not make."""


class _ReplayAdapter:
    """Serves the deep sync's writes from reads already made, never the device."""

    #: The VLAN, SSID and profile records there were before the reads (``_recorded``).
    recorded: set[UUID] | None = None

    def __init__(self, reads: dict[_ReadKey, tuple[bool, Any]], names: set[str]) -> None:
        self._reads = reads
        self._names = names

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_") or name not in self._names:
            raise AttributeError(name)

        async def _replay(*args: Any, **kwargs: Any) -> Any:
            key = (name, args)
            if kwargs or key not in self._reads:
                raise _NotReadAhead(f"{name}{args} was not read before the write phase")
            ok, value = self._reads[key]
            if not ok:
                raise value
            return value

        return _replay


def _planned_reads(
    adapter: Any,
    mac_to_device: dict[str, Device],
    *,
    sync_ports: bool,
    sync_networks: bool,
    sync_wifi: bool,
    sync_profiles: bool,
    sync_lags: bool,
    sync_topology: bool,
    sync_clients: bool,
) -> list[_ReadKey]:
    """The reads the write phase will ask for, in the order it asks.

    Mirrors each ``_sync_*`` section's own calls, including its ``hasattr``
    guards, so the device receives the same requests it always did.
    """
    has = {name for name in _DEEP_SYNC_READS if hasattr(adapter, name)}
    switches = [d for d in mac_to_device.values() if d.device_type == DeviceType.SWITCH]
    plan: list[_ReadKey] = []
    seen: set[_ReadKey] = set()

    def add(name: str, *args: Any) -> None:
        key = (name, args)
        if name in has and key not in seen:
            seen.add(key)
            plan.append(key)

    if sync_ports:
        for dev in switches:
            add("get_ports", dev.mac_address)
    if sync_networks:
        add("get_vlans")
    if sync_wifi:
        add("get_ssids")
    if sync_profiles:
        add("get_port_profiles")
    if sync_lags:
        for dev in switches:
            add("get_switch_lag_groups", dev.mac_address)
    if sync_topology:
        add("get_topology_data")
    if sync_clients:
        add("get_clients")
    for mac, dev in mac_to_device.items():
        if dev.device_type == DeviceType.SWITCH:
            add("get_switch_detail", mac)
        elif dev.device_type == DeviceType.ACCESS_POINT:
            add("get_ap_detail", mac)
        elif dev.device_type in (DeviceType.ROUTER, DeviceType.GATEWAY):
            add("get_gateway_detail", mac)
    add("get_controller_status")
    add("get_system_info")
    add("get_firmware_overview")
    return plan


async def _read_ahead(adapter: Any, plan: list[_ReadKey]) -> dict[_ReadKey, tuple[bool, Any]]:
    """Make every planned read. Touches no database state."""
    reads: dict[_ReadKey, tuple[bool, Any]] = {}

    async def _one(name: str, args: tuple[Any, ...]) -> None:
        try:
            value = await getattr(adapter, name)(*args)
            if name in _MAY_BE_EMPTY and value == []:
                # BaseAdapter's own answer is no list, which is not an empty one: every
                # SSID record of a controller that lists none would be removed.
                own = getattr(type(adapter), name, None)
                value = None if own is getattr(BaseAdapter, name) else value
            reads[(name, args)] = (True, value)
        except Exception as exc:  # noqa: BLE001 - replayed to the section, which decides
            reads[(name, args)] = (False, exc)

    # In plan order, as the sections asked: a run of per-device reads goes out
    # together (as each section's own gather did), everything else one by one.
    batch: list[_ReadKey] = []
    for name, args in [*plan, ("", ())]:
        if batch and (name != batch[0][0] or name not in _CONCURRENT_READS):
            await asyncio.gather(*(_one(n, a) for n, a in batch))
            batch = []
        if not name:
            break
        if name in _CONCURRENT_READS:
            batch.append((name, args))
        else:
            await _one(name, args)
    return reads


def _was_read(name: str, answer: tuple[bool, Any]) -> bool:
    """Whether a site's list (``_SITE_LISTS``) was read, as far as its answer tells."""
    ok, value = answer
    if ok and isinstance(value, AdapterResult):
        ok, value = value.success, value.data
    if name in _MAY_BE_EMPTY:
        return ok and value is not None
    if ok and name == "get_topology_data" and isinstance(value, dict):
        value = value.get("devices") or value.get("links")
    return ok and bool(value)


def _merged(parts: list[dict[_ReadKey, tuple[bool, Any]]]) -> dict[_ReadKey, tuple[bool, Any]]:
    """The reads of several of the controller's sites as one site's: lists are joined, and
    of a value both give (the controller's own version, its uptime) the first is kept. A
    read that failed in one of them failed; a site's list (``_SITE_LISTS``) that was not
    read, or only in part, leaves the others' (``deep_sync_controller`` keeps that site's
    records)."""

    def _join(first: Any, second: Any) -> Any:
        if isinstance(first, list) and isinstance(second, list):
            return [*first, *second]
        if isinstance(first, dict) and isinstance(second, dict):
            return {**second, **{k: _join(v, second.get(k)) for k, v in first.items()}}
        return first

    reads: dict[_ReadKey, tuple[bool, Any]] = {}
    for part in parts:
        for key, (ok, value) in part.items():
            if len(parts) > 1 and isinstance(value, AdapterPartialListError):
                ok, value = True, value.rows
            if ok and len(parts) > 1 and isinstance(value, AdapterResult):
                ok, value = (
                    (True, value.data)
                    if value.success
                    else (False, RuntimeError(value.error or "the adapter reported a failure"))
                )
            if key not in reads:
                reads[key] = (ok, value)
            elif reads[key][0] and ok:
                reads[key] = (True, _join(reads[key][1], value))
            elif key[0] in _SITE_LISTS:
                reads[key] = (True, value) if ok else reads[key]
            elif reads[key][0]:
                reads[key] = (False, value)
    return reads


async def deep_sync_controller(
    session: AsyncSession,
    adapter: Any,  # BaseAdapter (connected)
    controller: Controller,
    site_id: UUID,
    *,
    upstream_sites: list[str] | None = None,
    sync_ports: bool = True,
    sync_networks: bool = True,
    sync_wifi: bool = True,
    sync_profiles: bool = True,
    sync_lags: bool = True,
    sync_topology: bool = True,
    sync_clients: bool = True,
) -> dict[str, Any]:
    """
    Perform a full deep sync for a controller + site.

    ``adapter`` must already be connected (inside ``async with adapter:``).
    Returns a summary dict.

    ``upstream_sites`` are the controller's own sites that are ``site_id`` here
    (``Controller.site_mappings``): only they are read, each for its own devices, and
    only the records of ``site_id`` are written. Without it the adapter reads the
    controller's first site, which left the ports, SSIDs and clients of every other
    site out.

    Three phases, and NO database transaction is open during the second:

    1. read this controller's devices, then COMMIT;
    2. make every adapter read the sections need (ports, VLANs, SSIDs,
       profiles, LAGs, topology, clients, details, metadata, firmware);
    3. run the sections' writes against those answers (``_ReplayAdapter``),
       never the device.

    The sections used to interleave their reads with their writes inside one
    transaction, so a slow controller (minutes for a large Omada site) held a
    transaction, its row locks and, behind PgBouncer, a server connection the
    whole time.
    """
    recorded = await _recorded(session, controller)
    site = await _site_of_records(session, controller)
    flags = {
        "sync_ports": sync_ports,
        "sync_networks": sync_networks,
        "sync_wifi": sync_wifi,
        "sync_profiles": sync_profiles,
        "sync_lags": sync_lags,
        "sync_topology": sync_topology,
        "sync_clients": sync_clients,
    }
    devices = await _mac_index(session, controller)
    only: set[str] | None = None
    unread: dict[str, set[str]] = {}
    if upstream_sites:
        own: dict[str, dict[str, Device]] = {upstream: {} for upstream in upstream_sites}
        for mac, device in devices.items():
            upstream = (device.device_metadata or {}).get("_omada_site_id")
            if upstream is None and device.site_id == site_id:
                upstream = upstream_sites[0]
            if upstream in own:
                own[upstream][mac] = device
        only = {mac for site_devices in own.values() for mac in site_devices}
        plans = {up: _planned_reads(adapter, own[up], **flags) for up in upstream_sites}
        await session.commit()
        parts = []
        for upstream, plan in plans.items():
            adapter.set_active_site(upstream)
            part = await _read_ahead(adapter, plan)
            parts.append(part)
            for name in _SITE_LISTS:
                if (name, ()) in part and not _was_read(name, part[(name, ())]):
                    unread.setdefault(name, set()).update(own[upstream])
        reads = _merged(parts)
    else:
        plan = _planned_reads(adapter, devices, **flags)
        await session.commit()
        if site and hasattr(adapter, "set_active_site"):
            # An adapter without one reads the first site the controller lists. Another order
            # of the same sites had every VLAN and SSID record removed and made anew.
            if any(listed.get("id") == site for listed in await adapter.get_sites()):
                adapter.set_active_site(site)
        reads = await _read_ahead(adapter, plan)
        parts = [reads]
    replay = _ReplayAdapter(reads, {name for name in _DEEP_SYNC_READS if hasattr(adapter, name)})
    replay.recorded = recorded
    summary = await _write_deep_sync(
        session, replay, controller, site_id, only=only, unread=unread, **flags
    )
    if not_served := _not_served(parts):
        summary["wifi"]["note"] = (
            "The controller does not serve the SSIDs of these WLAN groups, so FreeSDN keeps "
            f"its records of them as they are: {', '.join(not_served)}"
        )
    return summary


def _not_served(parts: list[dict[_ReadKey, tuple[bool, Any]]]) -> list[str]:
    """The WLAN groups that the controller lists and serves no SSIDs of, each named once.
    It can stay so for good, so it is a note and no failure of the sync."""
    answers = [value for part in parts for _, value in part.values()]
    partial = [value for value in answers if isinstance(value, AdapterPartialListError)]
    return list(dict.fromkeys(name for value in partial for name in value.not_served))


async def _move_to_site(
    session: AsyncSession, controller: Controller, site_id: UUID, model: Any, read: Any
) -> None:
    """Put the controller's records of what ``read`` lists in ``site_id``. Those of its
    first site were kept in the controller's site, whatever site that one is mapped to."""
    try:
        rows = _unwrap(await read(), []) or []
    except Exception:  # noqa: BLE001 - its section reports the failed read
        return
    ids = [str(row["id"]) for row in rows if isinstance(row, dict) and row.get("id")]
    if ids:
        await session.execute(
            update(model)
            .where(
                model.controller_id == controller.id,
                model.external_id.in_(ids),
                model.site_id.is_distinct_from(site_id),
                model.deleted_at.is_(None),
            )
            .values(site_id=site_id)
            .execution_options(synchronize_session="fetch")
        )


async def _write_deep_sync(
    session: AsyncSession,
    adapter: Any,
    controller: Controller,
    site_id: UUID,
    *,
    only: set[str] | None = None,
    unread: dict[str, set[str]] | None = None,
    sync_ports: bool,
    sync_networks: bool,
    sync_wifi: bool,
    sync_profiles: bool,
    sync_lags: bool,
    sync_topology: bool,
    sync_clients: bool,
) -> dict[str, Any]:
    """Phase 3 of ``deep_sync_controller``: every section's writes. ``only``: the MACs of
    the devices of ``site_id``, when the controller's sites are read one by one.
    ``unread``: by read (``_SITE_LISTS``) that one of those sites did not answer, the MACs
    of that site's devices. Nothing of that site is removed: another site's answer does
    not say that it is gone."""
    unread = unread or {}
    summary: dict[str, Any] = {
        "controller_id": str(controller.id),
        "site_id": str(site_id),
    }

    # Its row, then those of its devices in the order of their IDs, as a discovery and a
    # restore take them: the last section writes the controller, and a job that held it
    # waited for a device written here (E1797). The lock of its VLANs comes before both, as
    # in the step "manage this VLAN".
    await vlan_records.lock_controller(session, controller.id)
    own_row = select(Controller.id).where(Controller.id == controller.id)
    await session.execute(own_row.with_for_update(key_share=True))  # freesdn:include-deleted
    its_devices = select(Device.id).where(
        Device.controller_id == controller.id, Device.deleted_at.is_(None)
    )
    await session.execute(its_devices.order_by(Device.id).with_for_update(key_share=True))

    # Build device lookup  mac → Device  for this controller
    mac_to_device = await _mac_index(session, controller)
    one_site = only is not None
    if only is not None:
        mac_to_device = {mac: dev for mac, dev in mac_to_device.items() if mac in only}

    # --- Switch Ports -----------------------------------------------
    if sync_ports:
        try:
            async with session.begin_nested():
                summary["ports"] = await _sync_switch_ports(
                    session,
                    adapter,
                    controller,
                    mac_to_device,
                )
        except Exception:
            logger.exception("Deep sync ports failed")
            summary["ports"] = {"error": True}

    # --- VLANs / Networks -------------------------------------------
    if sync_networks:
        try:
            async with session.begin_nested():
                if one_site:
                    await _move_to_site(session, controller, site_id, Network, adapter.get_vlans)
                summary["networks"] = await _sync_networks(
                    session,
                    adapter,
                    controller,
                    site_id,
                    one_site=one_site,
                    # A record does not say which of the sites it is of.
                    partial="get_vlans" in unread,
                )
        except Exception:
            logger.exception("Deep sync networks failed")
            summary["networks"] = {"error": True}

    # --- WiFi / SSIDs -----------------------------------------------
    if sync_wifi:
        try:
            async with session.begin_nested():
                if one_site:
                    await _move_to_site(
                        session, controller, site_id, WifiNetwork, adapter.get_ssids
                    )
                summary["wifi"] = await _sync_wifi_networks(
                    session,
                    adapter,
                    controller,
                    site_id,
                    one_site=one_site,
                    # A record does not say which of the sites it is of.
                    partial="get_ssids" in unread,
                )
        except Exception:
            logger.exception("Deep sync WiFi failed")
            summary["wifi"] = {"error": True}

    # --- Port Profiles ----------------------------------------------
    if sync_profiles:
        try:
            async with session.begin_nested():
                if one_site:
                    await _move_to_site(
                        session, controller, site_id, PortProfile, adapter.get_port_profiles
                    )
                summary["profiles"] = await _sync_port_profiles(
                    session,
                    adapter,
                    controller,
                    site_id,
                    one_site=one_site,
                )
        except Exception:
            logger.exception("Deep sync port profiles failed")
            summary["profiles"] = {"error": True}

    # --- LAG Groups -------------------------------------------------
    if sync_lags:
        try:
            async with session.begin_nested():
                summary["lags"] = await _sync_lag_groups(
                    session,
                    adapter,
                    controller,
                    mac_to_device,
                )
        except Exception:
            logger.exception("Deep sync LAGs failed")
            summary["lags"] = {"error": True}

    # --- Topology ---------------------------------------------------
    if sync_topology:
        try:
            async with session.begin_nested():
                not_read = unread.get("get_topology_data", set())
                summary["topology"] = await _sync_topology(
                    session,
                    adapter,
                    controller,
                    {mac: dev for mac, dev in mac_to_device.items() if mac not in not_read},
                )
        except Exception:
            logger.exception("Deep sync topology failed")
            summary["topology"] = {"error": True}

    # --- Clients ----------------------------------------------------
    if sync_clients:
        try:
            async with session.begin_nested():
                summary["clients"] = await _sync_clients(
                    session,
                    adapter,
                    controller,
                    mac_to_device,
                    unread=unread.get("get_clients", set()),
                )
        except Exception:
            logger.exception("Deep sync clients failed")
            summary["clients"] = {"error": True}

    # --- Device Details (PoE budget, radio config, temperature) -----
    try:
        async with session.begin_nested():
            summary["device_details"] = await _sync_device_details(
                session,
                adapter,
                controller,
                mac_to_device,
            )
    except Exception:
        logger.exception("Deep sync device details failed")
        summary["device_details"] = {"error": True}

    # --- Controller Metadata (CPU, memory, version, counts) ---------
    try:
        # A savepoint, as for the others: a deadlock here took the whole sync with it.
        async with session.begin_nested():
            summary["controller_meta"] = await _sync_controller_metadata(
                session,
                adapter,
                controller,
            )
    except Exception:
        logger.exception("Deep sync controller metadata failed")
        summary["controller_meta"] = {"error": True}

    # --- Firmware Status (per device) --------------------------------
    try:
        async with session.begin_nested():
            summary["firmware"] = await _sync_firmware_status(
                session,
                adapter,
                controller,
                mac_to_device,
            )
    except Exception:
        logger.exception("Deep sync firmware status failed")
        summary["firmware"] = {"error": True}

    await session.commit()
    return summary


# =====================================================================
# Switch Ports
# =====================================================================


async def _sync_switch_ports(
    session: AsyncSession,
    adapter: Any,
    controller: Controller,
    mac_to_device: dict[str, Device],
) -> dict[str, Any]:
    """Sync ports for every switch managed by this controller."""
    total_synced = 0
    devices_synced = 0

    switches = [d for d in mac_to_device.values() if d.device_type == DeviceType.SWITCH]

    # Batch-load all existing ports for all switches (avoid N+1)
    switch_ids = [d.id for d in switches]
    all_ports_map: dict[Any, dict[int, DevicePort]] = {}
    if switch_ids:
        all_ports_result = await session.execute(
            select(DevicePort).where(
                DevicePort.device_id.in_(switch_ids),
            )
        )
        for p in all_ports_result.scalars().all():
            all_ports_map.setdefault(p.device_id, {})[p.port_number] = p

    # Fetch all switch ports concurrently (adapter's internal semaphore
    # controls per-controller rate limiting)
    async def _fetch_ports(dev: Device) -> tuple[Device, list[dict[str, Any]]]:
        try:
            raw = _unwrap(await adapter.get_ports(dev.mac_address), [])
            return (dev, raw or [])
        except Exception:
            logger.warning("Could not fetch ports for %s", dev.name)
            return (dev, [])

    fetch_results = await asyncio.gather(
        *(_fetch_ports(d) for d in switches),
        return_exceptions=True,
    )

    for item in fetch_results:
        if isinstance(item, BaseException):
            logger.error("Port fetch raised exception: %s", item)
            continue
        device: Device = item[0]  # type: ignore[index]
        raw_ports: list[dict[str, Any]] = item[1]  # type: ignore[index]
        if not raw_ports:
            continue

        existing_map = all_ports_map.get(device.id, {})

        for p in _cap(raw_ports, _MAX_PORTS, "ports"):
            port_num = p.get("port") or p.get("port_number") or p.get("index", 0)
            if not port_num:
                continue

            status_str = str(p.get("status", "unknown")).lower()
            port_status = _map_port_status(status_str, p.get("link_up"))

            speed = p.get("speed") or p.get("maxSpeed") or p.get("speed_mbps")
            if isinstance(speed, str):
                try:
                    speed = int(speed.replace("Mbps", "").replace("Gbps", "000").strip())
                except ValueError:
                    speed = None

            if port_num in existing_map:
                dp = existing_map[port_num]
            else:
                dp = DevicePort(device_id=device.id, port_number=port_num)
                session.add(dp)

            dp.name = p.get("name") or p.get("label") or f"Port {port_num}"
            dp.port_type = _map_port_type(p)
            dp.status = port_status
            # What the read does not say (None) stays as recorded; it is not "off" (E571).
            if (enabled := p.get("enabled", True)) is not None:
                dp.is_enabled = bool(enabled)
            if (poe := p.get("poe_enabled", p.get("poeEnabled", False))) is not None:
                dp.is_poe_enabled = bool(poe)
            _vlan = p.get("native_vlan") or p.get("vlan") or p.get("pvid")
            dp.vlan_id = int(_vlan) if _vlan is not None else None
            dp.speed_mbps = speed
            raw_duplex = p.get("duplex", "auto")
            if isinstance(raw_duplex, int):
                dp.duplex = {0: "auto", 1: "half", 2: "full"}.get(raw_duplex, "auto")
            else:
                dp.duplex = str(raw_duplex) if raw_duplex is not None else "auto"
            dp.poe_power_watts = p.get("poe_power") or p.get("poePower")
            _poe_class = p.get("poe_class") or p.get("poeClass")
            dp.poe_class = int(_poe_class) if _poe_class is not None else None
            dp.tx_bytes = int(p.get("tx_bytes") or p.get("txBytes") or 0)
            dp.rx_bytes = int(p.get("rx_bytes") or p.get("rxBytes") or 0)
            dp.tx_packets = int(p.get("tx_packets") or p.get("txPkts") or 0)
            dp.rx_packets = int(p.get("rx_packets") or p.get("rxPkts") or 0)
            # None: the read has no error counters, as Omada's. 0 said "no errors" (E864).
            _errors = [e for e in (p.get("tx_errors"), p.get("rx_errors")) if e is not None]
            dp.errors = sum(int(e) for e in _errors) if _errors else None
            _mac = p.get("neighbor_mac") or p.get("lldpNeighborMac")
            dp.connected_mac = str(_mac) if _mac else None
            # The profile FreeSDN wrote to the port is no part of the controller's answer.
            before = dp.port_metadata or {}
            applied = before.get(APPLIED_PROFILE)
            meta = _safe_meta(p)  # size/depth-validated
            if applied and not _changed_there(before, meta):
                meta = {**meta, APPLIED_PROFILE: applied}
            dp.port_metadata = meta

            total_synced += 1
        devices_synced += 1

    await session.flush()
    return {"devices_synced": devices_synced, "ports_synced": total_synced}


# =====================================================================
# VLANs / Networks
# =====================================================================


async def _sync_networks(
    session: AsyncSession,
    adapter: Any,
    controller: Controller,
    site_id: UUID,
    *,
    one_site: bool = False,
    partial: bool = False,
) -> dict[str, Any]:
    """Import VLANs / networks from the controller. ``one_site``: what was read is
    ``site_id``'s, not all the controller has. ``partial``: not all of them were read, so
    none is taken for gone."""
    raw_vlans = _unwrap(await adapter.get_vlans(), [])
    if not raw_vlans:
        # Nothing is removed either: a controller always has a network of its own.
        return {"synced": 0}

    # Held to this sync's commit: a "manage this VLAN" step does not give a record a
    # VLAN this import is about to give a new record (D4).
    await vlan_records.lock_controller(session, controller.id)
    # Index existing
    existing = await session.execute(
        select(Network).where(
            Network.controller_id == controller.id,
            Network.deleted_at.is_(None),
            *([Network.site_id == site_id] if one_site else []),
        )
    )
    # Of two records with one id (a 26.11.x Distribute kept the id of a VLAN the
    # controller already had), the sync updates the one that may change it (D4).
    ext_map: dict[str, Network] = {}
    listed = {str(v.get("id") or v.get("networkId") or v.get("vlan_id", "")) for v in raw_vlans}
    recorded = getattr(adapter, "recorded", None)
    # With its sites mapped, a controller's records can be of a site that was not read.
    all_read = one_site or not getattr(controller, "site_mappings", None)
    for n in existing.scalars().all():
        # A record without the controller's id was never sent there.
        if not n.external_id:
            continue
        if n.external_id not in listed:
            # Gone on the controller. Not so one it never took from FreeSDN, nor one made
            # while the list was read.
            before = recorded is None or n.id in recorded
            if all_read and before and not partial and not vlan_records.not_created(n):
                n.deleted_at = datetime.now(UTC)
            continue
        held = ext_map.get(n.external_id)
        if held is None or (vlan_records.not_created(held) and not vlan_records.not_created(n)):
            ext_map[n.external_id] = n

    synced = 0
    for v in _cap(raw_vlans, _MAX_NETWORKS, "networks"):
        ext_id = str(v.get("id") or v.get("networkId") or v.get("vlan_id", ""))
        if not ext_id:
            continue

        if ext_id in ext_map:
            net = ext_map[ext_id]
        else:
            net = Network(
                controller_id=controller.id,
                site_id=site_id,
                external_id=ext_id,
            )
            session.add(net)

        net.name = v.get("name") or f"VLAN {v.get('vlan_id', '?')}"
        net.vlan_id = v.get("vlan_id") or v.get("vlan") or v.get("vid") or 0
        # An adapter whose controller has no VLAN description (Omada) sends none: the one
        # the operator wrote in FreeSDN stays.
        if "description" in v or not net.description:
            net.description = v.get("description") or v.get("purpose")
        net.purpose = v.get("purpose")
        # gatewaySubnet can be "ip/mask" string or {"gateway": ..., "mask": ...} dict
        gw_subnet = v.get("gatewaySubnet")
        if isinstance(gw_subnet, str) and "/" in gw_subnet:
            net.gateway = gw_subnet.split("/")[0]
            net.subnet = gw_subnet
            net.cidr = gw_subnet
        elif isinstance(gw_subnet, dict):
            net.gateway = gw_subnet.get("gateway") or v.get("gateway")
            net.subnet = v.get("subnet")
        else:
            net.gateway = v.get("gateway")
            net.subnet = v.get("subnet")
        net.subnet_mask = v.get("subnet_mask") or v.get("mask")
        # Kept only where the adapter says nothing about it: a subnet changed on the
        # controller left the first one it ever had here.
        if "cidr" in v:
            net.cidr = v["cidr"]
        # dhcpSettings can be a dict with "enable" key
        dhcp_settings = v.get("dhcpSettings")
        if isinstance(dhcp_settings, dict):
            net.dhcp_enabled = bool(dhcp_settings.get("enable", False))
            ip_ranges = dhcp_settings.get("ipRangePool", [])
            if ip_ranges and isinstance(ip_ranges, list) and isinstance(ip_ranges[0], dict):
                net.dhcp_start = ip_ranges[0].get("start")
                net.dhcp_end = ip_ranges[0].get("end")
        else:
            net.dhcp_enabled = bool(v.get("dhcp_enabled") or v.get("dhcpEnable"))
            # Omada's adapter names the range dhcp_pool_start and dhcp_pool_end.
            dhcp_range = v["dhcpRange"] if isinstance(v.get("dhcpRange"), dict) else {}
            net.dhcp_start = (
                v.get("dhcp_start") or v.get("dhcp_pool_start") or dhcp_range.get("start")
            )
            net.dhcp_end = v.get("dhcp_end") or v.get("dhcp_pool_end") or dhcp_range.get("end")
        net.domain = v.get("domain")
        # FreeSDN's own keys (whether it created this VLAN there) outlive a sync.
        net.network_metadata = {**_safe_meta(v), **vlan_records.kept(net.network_metadata)}
        synced += 1

    await session.flush()
    return {"synced": synced}


# =====================================================================
# WiFi / SSIDs
# =====================================================================


async def _sync_wifi_networks(
    session: AsyncSession,
    adapter: Any,
    controller: Controller,
    site_id: UUID,
    *,
    one_site: bool = False,
    partial: bool = False,
) -> dict[str, Any]:
    """Import SSIDs from the controller. ``one_site``: what was read is ``site_id``'s,
    so an SSID of another site is not one that is gone. ``partial``: not all of them were
    read, so none is taken for gone."""
    not_read = False
    try:
        raw_ssids = _unwrap(await adapter.get_ssids())
    except AdapterPartialListError as exc:
        raw_ssids, partial, not_read = exc.rows, True, exc.read_failed
        if not_read:
            logger.warning("SSIDs of controller %s not all read: %s", controller.id, exc)
    if raw_ssids is None:
        return {"synced": 0}

    existing = await session.execute(
        select(WifiNetwork).where(
            WifiNetwork.controller_id == controller.id,
            WifiNetwork.deleted_at.is_(None),
            *([WifiNetwork.site_id == site_id] if one_site else []),
        )
    )
    known = list(existing.scalars().all())
    ext_map: dict[str, WifiNetwork] = {w.external_id: w for w in known if w.external_id}
    # SSIDs made in FreeSDN whose id the controller did not say (UniFi), by name.
    without_id = {w.ssid: w for w in known if not w.external_id and w.site_id == site_id}

    # A record made while the controller was read is not in its answer, and is not gone.
    recorded = getattr(adapter, "recorded", None)
    seen_ext_ids: set[str] = {
        ext_id for ext_id, w in ext_map.items() if recorded is not None and w.id not in recorded
    }
    synced = 0
    for s in _cap(raw_ssids, _MAX_SSIDS, "ssids"):
        ext_id = str(s.get("id") or s.get("ssidId") or s.get("wlanId") or "")
        if not ext_id:
            continue
        seen_ext_ids.add(ext_id)

        if ext_id in ext_map:
            wifi = ext_map[ext_id]
        elif made_here := without_id.pop(s.get("name") or s.get("ssid"), None):
            # The same SSID: a second record of it was added beside this one (E382).
            wifi = made_here
            wifi.external_id = ext_id
        else:
            wifi = WifiNetwork(
                controller_id=controller.id,
                site_id=site_id,
                external_id=ext_id,
            )
            session.add(wifi)

        wifi.ssid = s.get("name") or s.get("ssid") or "Unnamed"
        wifi.security = (
            s.get("security")
            if isinstance(s.get("security"), str)
            else _map_security(s.get("security") or s.get("wpaMode") or "")
        )
        wifi.band = (
            s.get("band")
            if isinstance(s.get("band"), str)
            and s.get("band") in ("2.4ghz", "5ghz", "both", "all", "6ghz", "unknown")
            else _map_band(s.get("band") or s.get("radioBand") or "both")
        )
        wifi.vlan_id = s.get("vlan_id") or s.get("vlanId")
        wifi.enabled = (
            s.get("enabled", True) if isinstance(s.get("enabled"), bool) else s.get("enable", True)
        )
        wifi.hidden = s.get("hidden", False) or s.get("broadcast", True) is False
        wifi.client_isolation = bool(s.get("client_isolation") or s.get("clientIsolation"))
        wifi.band_steering = bool(
            s.get("band_steering") or s.get("bandSteering") or s.get("bandSteer")
        )
        wifi.fast_roaming = bool(
            s.get("fast_roaming") or s.get("dot11rEnable") or s.get("enable11r")
        )
        wifi.rate_limit_enabled = bool(s.get("rate_limit_enabled") or s.get("rateLimitEnable"))
        wifi.rate_limit_up = s.get("rate_limit_up")
        wifi.rate_limit_down = s.get("rate_limit_down")

        # Store full metadata including raw Omada data
        meta = dict(s)
        raw_data = meta.pop("_raw", None)
        if raw_data:
            meta["_omada_raw"] = raw_data
        wifi.wifi_metadata = _safe_meta(meta)  # size/depth-validated
        synced += 1

    # Remove stale WiFi networks no longer on the controller
    for ext_id, wifi in ext_map.items():
        if ext_id not in seen_ext_ids and not partial:
            from datetime import datetime

            wifi.deleted_at = datetime.now(UTC)

    await session.flush()
    return {"synced": synced, "error": True} if not_read else {"synced": synced}


# =====================================================================
# Port Profiles
# =====================================================================


async def _sync_port_profiles(
    session: AsyncSession,
    adapter: Any,
    controller: Controller,
    site_id: UUID,
    *,
    one_site: bool = False,
) -> dict[str, Any]:
    """Import port profiles from the controller, and remove those it has no more (E1182).
    ``one_site``: what was read is ``site_id``'s, so a profile of another site is not one
    that is gone."""
    try:
        raw_profiles = _unwrap(await adapter.get_port_profiles())
    except (AttributeError, NotImplementedError):
        # Any other failure is the section's error, not "no profiles".
        logger.debug("Adapter does not support get_port_profiles")
        return {"synced": 0}

    if raw_profiles is None:  # not read, which is not "none"
        return {"synced": 0}

    existing = await session.execute(
        select(PortProfile).where(
            PortProfile.controller_id == controller.id,
            PortProfile.deleted_at.is_(None),
        )
    )
    ext_map: dict[str, PortProfile] = {
        p.external_id: p for p in existing.scalars().all() if p.external_id
    }

    synced = 0
    for p in _cap(raw_profiles, _MAX_PORT_PROFILES, "port_profiles"):
        ext_id = str(p.get("id") or p.get("profileId") or "")
        if not ext_id:
            continue

        if ext_id in ext_map:
            prof = ext_map[ext_id]
        else:
            prof = PortProfile(
                controller_id=controller.id,
                site_id=site_id,
                external_id=ext_id,
            )
            session.add(prof)

        prof.name = p.get("name") or "Unnamed"
        prof.description = p.get("description")
        prof.profile_type = p.get("type") or p.get("profileType") or "custom"
        prof.native_vlan = p.get("native_vlan") or p.get("nativeNetworkId")
        tagged = p.get("tagged_vlans") or p.get("taggedNetworkIds")
        if "tagged_mode" in p:
            # Omada: no ids are all networks, or not known, and an id can have no VLAN here.
            # An empty or a shorter list would take the others off each port the profile is
            # applied to (E571).
            ids = p.get("tagged_network_ids")
            whole = ids is not None and len(ids) == len(tagged or [])
            prof.tagged_vlans = list(tagged or []) if whole else None
        elif isinstance(tagged, list):
            prof.tagged_vlans = [int(v) for v in tagged if str(v).isdigit()]
        prof.voice_vlan = p.get("voice_vlan") or p.get("voiceNetworkId")
        prof.poe_enabled = p.get("poe_enabled") if isinstance(p.get("poe_enabled"), bool) else None
        prof.stp_enabled = p.get("stp_enabled") if isinstance(p.get("stp_enabled"), bool) else None
        prof.profile_metadata = _safe_meta(p)
        synced += 1

    listed = {str(p.get("id") or p.get("profileId") or "") for p in raw_profiles}
    # As a network: one that was made while the controller was read is not gone, nor is one
    # that can be of a site that was not read, or be the row that came without its id.
    recorded = getattr(adapter, "recorded", None)
    all_read = one_site or not getattr(controller, "site_mappings", None)
    for ext_id, prof in ext_map.items():
        if ext_id in listed or "" in listed or not all_read:
            continue
        if (recorded is None or prof.id in recorded) and not (one_site and prof.site_id != site_id):
            prof.deleted_at = datetime.now(UTC)

    await session.flush()
    return {"synced": synced}


# =====================================================================
# LAG Groups
# =====================================================================


def _lag_number(row: dict[str, Any]) -> Any:
    return row.get("lag_id") or row.get("lagId") or row.get("trunkId") or 0


async def _sync_lag_groups(
    session: AsyncSession,
    adapter: Any,
    controller: Controller,
    mac_to_device: dict[str, Device],
) -> dict[str, Any]:
    """Import LAG groups for each switch, and remove those it has no more (E1181)."""
    total_synced = 0

    switches = [d for d in mac_to_device.values() if d.device_type == DeviceType.SWITCH]

    # Batch-load all existing LAGs for all switches (avoid N+1)
    switch_ids = [d.id for d in switches]
    all_lags_map: dict[Any, dict[int, LinkAggregationGroup]] = {}
    if switch_ids:
        all_lags_result = await session.execute(
            select(LinkAggregationGroup).where(
                LinkAggregationGroup.device_id.in_(switch_ids),
            )
        )
        for lag_obj in all_lags_result.scalars().all():
            all_lags_map.setdefault(lag_obj.device_id, {})[lag_obj.lag_id] = lag_obj

    for device in switches:
        try:
            raw_lags = _unwrap(await adapter.get_switch_lag_groups(device.mac_address))
        except Exception:
            continue

        if raw_lags is None:  # not read, which is not "none"
            continue

        ext_map = all_lags_map.get(device.id, {})
        listed = {_lag_number(lg) for lg in raw_lags}
        for lag_id, gone in ext_map.items():
            if lag_id not in listed and 0 not in listed:  # a row without its id may be this one
                await session.delete(gone)

        for lg in _cap(raw_lags, _MAX_LAGS, "lags"):
            lag_id = _lag_number(lg)
            if not lag_id:
                continue

            if lag_id in ext_map:
                lag = ext_map[lag_id]
            else:
                lag = LinkAggregationGroup(
                    device_id=device.id,
                    lag_id=lag_id,
                )
                session.add(lag)

            lag.name = lg.get("name") or f"LAG {lag_id}"
            lag.external_id = str(lg.get("id") or lg.get("trunkId") or lag_id)
            lag.mode = lg.get("mode") or lg.get("type") or "lacp"
            members = lg.get("member_ports") or lg.get("ports") or lg.get("memberPorts") or []
            lag.member_ports = [int(m) for m in members if str(m).isdigit()]
            lag.lacp_mode = lg.get("lacp_mode") or lg.get("lacpMode") or "active"
            # Omada does not tell it: "long" stood here as if it had been read.
            lag.lacp_timeout = lg.get("lacp_timeout") or "unknown"
            lag.status = lg.get("status") or "up"
            lag.active_ports = lg.get("active_ports") or len(lag.member_ports)
            lag.aggregate_speed = lg.get("aggregate_speed") or 0
            lag.lag_metadata = _safe_meta(lg)
            total_synced += 1

    await session.flush()
    return {"synced": total_synced}


# =====================================================================
# Topology
# =====================================================================


async def _sync_topology(
    session: AsyncSession,
    adapter: Any,
    controller: Controller,
    mac_to_device: dict[str, Device],
) -> dict[str, Any]:
    """
    Build topology links from device uplink / downlink / LLDP data.

    Attempts the enriched ``get_topology_data()`` adapter call first, which
    fetches type-specific detail endpoints (switches/{mac}, eaps/{mac},
    gateways/{mac}) containing the real ``uplink``, ``downlink``, and
    ``lldpNeighbors`` arrays.  Falls back to the legacy metadata-based
    approach when the enriched method is not available.
    """
    links_created = 0
    device_ids = [d.id for d in mac_to_device.values()]
    kept = {"links_created": 0, "used_enriched": False, "kept": True}

    # ------------------------------------------------------------------
    # Try enriched topology (Enterprise upgrade) – falls back gracefully
    # when the adapter has none. One that has it and could not read it says
    # nothing about the links: those there are stay.
    # ------------------------------------------------------------------
    enriched_topology: dict[str, Any] | None = None
    if device_ids and hasattr(adapter, "get_topology_data"):
        try:
            answer = await adapter.get_topology_data()
        except Exception:
            logger.warning("Topology of controller %s not read; its links are kept", controller.id)
            return kept
        if not isinstance(answer, AdapterResult):
            enriched_topology = answer
        elif answer.success:
            enriched_topology = answer.data
        elif answer.error_code not in _NO_SUCH_READ:
            logger.warning("Topology of controller %s not read; its links are kept", controller.id)
            return kept
        if isinstance(enriched_topology, dict) and not (
            enriched_topology.get("devices") or enriched_topology.get("links")
        ):
            # No device at all, though it manages some: Omada's answer to a failed read.
            return kept

    # A link is its source device's word. Where that one's detail was not read, its links
    # stay: they were deleted as if they were gone (E894).
    unread = {
        device.id
        for mac in (enriched_topology or {}).get("not_read") or ()
        if (device := mac_to_device.get(str(mac).upper())) is not None
    }
    kept_pairs: set[frozenset[Any]] = set()
    if unread:
        rows = await session.execute(
            select(TopologyLink.source_device_id, TopologyLink.target_device_id).where(
                TopologyLink.source_device_id.in_(unread)
            )
        )
        kept_pairs = {frozenset(row) for row in rows}

    # Clear old topology for this controller's devices, now that there is a new one
    if device_ids:
        await session.execute(
            delete(TopologyLink).where(TopologyLink.source_device_id.in_(set(device_ids) - unread))
        )

    if enriched_topology and enriched_topology.get("links"):
        # Use enriched device-to-device links
        for link_data in enriched_topology["links"]:
            src_mac = (link_data.get("source_mac") or "").upper()
            tgt_mac = (link_data.get("target_mac") or "").upper()
            src_device = mac_to_device.get(src_mac)
            tgt_device = mac_to_device.get(tgt_mac)
            if not src_device or not tgt_device or src_device.id == tgt_device.id:
                continue
            if frozenset((src_device.id, tgt_device.id)) in kept_pairs:
                continue  # there already, from the device that was not read this time

            link = TopologyLink(
                source_device_id=src_device.id,
                target_device_id=tgt_device.id,
                source_port=link_data.get("source_port"),
                target_port=link_data.get("target_port"),
                status=link_data.get("status", "up"),
                link_type=link_data.get("link_type", "ethernet"),
                discovered_via=link_data.get("discovered_via", "controller"),
            )
            session.add(link)
            links_created += 1

        # Its clients are no links: a client has no device row, and stored as a link from
        # its switch to itself it made the switch its own neighbour.

    else:
        # ------------------------------------------------------------------
        # Legacy: derive links from device metadata & LLDP port data
        # ------------------------------------------------------------------
        # Batch-load all ports for LLDP neighbor discovery (avoid N+1)
        all_device_ids = [d.id for d in mac_to_device.values()]
        device_ports_map: dict[Any, list[DevicePort]] = {}
        if all_device_ids:
            _ports_result = await session.execute(
                select(DevicePort).where(
                    DevicePort.device_id.in_(all_device_ids),
                )
            )
            for _p in _ports_result.scalars().all():
                device_ports_map.setdefault(_p.device_id, []).append(_p)

        for device in mac_to_device.values():
            meta = device.device_metadata or {}

            # Common Omada patterns: "uplinkDeviceMac", "downlinkList"
            uplink_mac = (
                meta.get("uplinkDeviceMac")
                or (
                    meta.get("uplink", {}).get("mac")
                    if isinstance(meta.get("uplink"), dict)
                    else None
                )
                or meta.get("uplinkMac")
            )
            uplink_port = meta.get("uplinkPort") or (
                meta.get("uplink", {}).get("port") if isinstance(meta.get("uplink"), dict) else None
            )

            if uplink_mac:
                target = mac_to_device.get(uplink_mac.upper())
                if target and target.id != device.id:
                    link = TopologyLink(
                        source_device_id=device.id,
                        target_device_id=target.id,
                        source_port=str(uplink_port) if uplink_port else None,
                        target_port=None,
                        speed=_guess_speed(meta),
                        status="up" if device.status == DeviceStatus.ONLINE else "down",
                        link_type="trunk" if meta.get("isTrunk") else "ethernet",
                        discovered_via="controller",
                    )
                    session.add(link)
                    links_created += 1

            # Check LLDP neighbour port data stored in port_metadata
            for port in device_ports_map.get(device.id, []):
                nbr_mac = port.connected_mac or (port.port_metadata or {}).get("lldpNeighborMac")
                if nbr_mac:
                    nbr_device = mac_to_device.get(nbr_mac.upper())
                    if nbr_device and nbr_device.id != device.id:
                        # Avoid duplicate (we already created uplink link)
                        if uplink_mac and nbr_mac.upper() == uplink_mac.upper():
                            continue
                        link = TopologyLink(
                            source_device_id=device.id,
                            target_device_id=nbr_device.id,
                            source_port=str(port.port_number),
                            target_port=(port.port_metadata or {}).get("lldpNeighborPort"),
                            status="up",
                            link_type="ethernet",
                            discovered_via="lldp",
                        )
                        session.add(link)
                        links_created += 1

    await session.flush()
    return {
        "links_created": links_created,
        "used_enriched": enriched_topology is not None and bool(enriched_topology.get("links")),
    }


# =====================================================================
# Clients
# =====================================================================


def client_mac_key(mac: Any) -> str:
    """A client's MAC in the one form FreeSDN stores it in: upper case with colons.

    A controller's client list writes it with dashes and a switch's MAC table with
    colons; kept as they came, one client was two records.
    """
    return str(mac or "").upper().replace("-", ":").replace(".", ":")


def _first_seen(client: dict[str, Any]) -> datetime | None:
    """When the controller says it first saw a client: Omada's adapter as ISO text, UniFi
    in seconds since 1970. None when it does not say."""
    value = client.get("first_seen")
    try:
        if isinstance(value, str):
            at = datetime.fromisoformat(value)
            return at if at.tzinfo else at.replace(tzinfo=UTC)
        return datetime.fromtimestamp(value, tz=UTC) if value else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None


async def _sync_clients(
    session: AsyncSession,
    adapter: Any,
    controller: Controller,
    mac_to_device: dict[str, Device],
    *,
    unread: Collection[str] = (),
) -> dict[str, Any]:
    """Import connected clients from the controller.

    A client of these devices that the controller no longer lists is offline: every client
    ever seen was counted online for good. Not after a read that failed, nor one on a
    device in ``unread`` (MACs), whose site was not read."""
    try:
        raw_clients = _unwrap(await adapter.get_clients())
    except Exception:
        logger.warning("Clients of controller %s not read", controller.id, exc_info=True)
        return {"synced": 0}

    if raw_clients is None:
        return {"synced": 0}

    # Index existing clients by MAC
    device_ids = [d.id for d in mac_to_device.values()]
    existing = (
        await session.execute(select(DeviceClient).where(DeviceClient.device_id.in_(device_ids)))
        if device_ids
        else None
    )
    listed = {client_mac_key(c.get("mac") or c.get("mac_address")) for c in raw_clients}
    not_read = {mac_to_device[mac].id for mac in unread if mac in mac_to_device}
    mac_map: dict[str, DeviceClient] = {}
    # Records a switch's refresh made from its MAC table (a sync gives a client's own
    # record its metadata): one of them is never the record of a client elsewhere.
    learned: dict[tuple[UUID, str], DeviceClient] = {}
    for known in existing.scalars().all() if existing else []:
        key = client_mac_key(known.mac_address)
        if known.client_metadata:
            mac_map[key] = known
        else:
            learned[(known.device_id, key)] = known
        if key not in listed and known.device_id not in not_read:
            known.is_online = False

    synced = 0
    for c in _cap(raw_clients, _MAX_CLIENTS, "clients"):
        client_mac = client_mac_key(c.get("mac") or c.get("mac_address"))
        if not client_mac:
            continue

        # Find the device this client is connected to (wireless via AP or wired via switch)
        # Normalized adapter output uses snake_case: ap_mac, switch_mac
        # Raw Omada uses camelCase: apMac, switchMac, connectDevMac; UniFi has sw_mac
        connected_dev_mac = (
            (
                c.get("ap_mac")
                or c.get("apMac")
                or c.get("connectDevMac")
                or c.get("switch_mac")
                or c.get("switchMac")
                or c.get("sw_mac")
                or ""
            )
            .upper()
            .replace("-", ":")
            .replace(".", ":")
        )
        # Normalize for lookup (mac_to_device keys are already uppercase)
        connected_device = mac_to_device.get(connected_dev_mac)
        if not connected_device:
            # Try without separator normalization (exact match)
            raw_mac = (
                c.get("ap_mac")
                or c.get("apMac")
                or c.get("connectDevMac")
                or c.get("switch_mac")
                or c.get("switchMac")
                or c.get("sw_mac")
                or ""
            ).upper()
            connected_device = mac_to_device.get(raw_mac)
        if not connected_device:
            # Skip clients whose connected device is unknown
            continue

        learned_here = learned.pop((connected_device.id, client_mac), None)
        if client_mac in mac_map:
            dc = mac_map[client_mac]
            if learned_here is not None:
                # The same client on the same device under the other spelling.
                await session.delete(learned_here)
        elif learned_here is not None:
            dc = mac_map[client_mac] = learned_here
        else:
            dc = DeviceClient(
                device_id=connected_device.id,
                mac_address=client_mac,
                connected_at=_first_seen(c) or datetime.now(UTC),
            )
            session.add(dc)
            mac_map[client_mac] = dc

        dc.mac_address = client_mac
        dc.device_id = connected_device.id
        # The pages' "first seen". A record from before it was kept has it only when the
        # controller tells.
        dc.connected_at = dc.connected_at or _first_seen(c)
        dc.hostname = c.get("hostname") or c.get("name")
        dc.ip_address = c.get("ip") or c.get("ip_address")
        dc.ssid = c.get("ssid") or c.get("ssidName") or c.get("essid")
        dc.band = c.get("band") or c.get("radioType") or _UNIFI_RADIO_BANDS.get(str(c.get("radio")))
        dc.channel = c.get("channel")
        # The one that is in dBm, so below zero: Omada's rssi, UniFi's signal. Omada's
        # signal is a percentage and UniFi's rssi counts up from the noise floor.
        dc.signal_dbm = _dbm(c.get("rssi"), c.get("signal_dbm"), c.get("signal"))
        dc.noise_dbm = c.get("noise_dbm")
        dc.is_online = c.get("active", True) if isinstance(c.get("active"), bool) else True
        # Traffic — normalized output uses download/upload
        dc.tx_bytes = c.get("upload") or c.get("tx_bytes") or c.get("txBytes", 0)
        dc.rx_bytes = c.get("download") or c.get("rx_bytes") or c.get("rxBytes", 0)
        dc.tx_rate_mbps = _rate_kbps_to_mbps(c.get("tx_rate") or c.get("txRate"))
        dc.rx_rate_mbps = _rate_kbps_to_mbps(c.get("rx_rate") or c.get("rxRate"))
        dc.last_seen = datetime.now(UTC)
        # Merge, do not replace.
        #
        # This was a wholesale ``dc.client_metadata = _safe_meta(c)``, and
        # ``blocked`` is FreeSDN-owned state: ``POST /network/clients/{id}/block``
        # pushes to the controller, checks the AdapterResult, and then records
        # ``client_metadata["blocked"] = True`` here. The controller payload has
        # no such key (only Omada reports one), so the next sync -- minutes
        # later -- overwrote the dict and the flag was gone.
        #
        # The client stayed blocked on the controller, which is the part that
        # matters and always worked. What broke was FreeSDN's memory of it: the
        # Clients page showed the client as normal, the "blocked" filter
        # (``client_metadata["blocked"]`` in modules/network/service.py) matched
        # nothing, and the stats card counted zero blocked clients. An operator
        # looking for who they had blocked found no one.
        incoming = _safe_meta(c)
        merged = dict(dc.client_metadata or {})
        merged.update(incoming)
        # An adapter that genuinely reports block state (Omada does) wins, since
        # the controller is the authority. Otherwise keep what we recorded.
        if "blocked" not in incoming and "blocked" in (dc.client_metadata or {}):
            merged["blocked"] = (dc.client_metadata or {})["blocked"]
        dc.client_metadata = merged
        synced += 1

    await session.flush()
    return {"synced": synced}


# =====================================================================
# Device Details (PoE, radio, temperature, uptime)
# =====================================================================


async def _sync_device_details(
    session: AsyncSession,
    adapter: Any,
    controller: Controller,
    mac_to_device: dict[str, Device],
) -> dict[str, Any]:
    """Fetch per-device details (PoE budget, radio config, etc.) and store in device_metadata."""
    enriched = 0

    # Fetch all device details concurrently (adapter rate-limits internally)
    async def _fetch_detail(mac: str, dev: Device) -> tuple[str, Device, dict[str, Any]]:
        try:
            if dev.device_type == DeviceType.SWITCH:
                return (mac, dev, _unwrap(await adapter.get_switch_detail(mac), {}) or {})
            elif dev.device_type == DeviceType.ACCESS_POINT:
                return (mac, dev, _unwrap(await adapter.get_ap_detail(mac), {}) or {})
            elif dev.device_type in (DeviceType.ROUTER, DeviceType.GATEWAY):
                return (mac, dev, _unwrap(await adapter.get_gateway_detail(mac), {}) or {})
        except Exception:
            logger.debug("Could not fetch detail for %s", dev.name)
        return (mac, dev, {})

    items = [
        (m, d)
        for m, d in mac_to_device.items()
        if d.device_type
        in (DeviceType.SWITCH, DeviceType.ACCESS_POINT, DeviceType.ROUTER, DeviceType.GATEWAY)
    ]
    fetch_results = await asyncio.gather(
        *(_fetch_detail(m, d) for m, d in items),
        return_exceptions=True,
    )

    for item in fetch_results:
        if isinstance(item, BaseException):
            logger.error("Detail fetch raised exception: %s", item)
            continue
        _mac, device, detail = item
        if not detail:
            continue

        # Merge enrichment data into device_metadata
        meta = dict(device.device_metadata or {})

        # Common fields
        for key in (
            "cpu_usage",
            "memory_usage",
            "uptime",
            "firmware_version",
            "hardware_version",
            "serial_number",
            "led_setting",
        ):
            if detail.get(key) is not None:
                meta[key] = detail[key]

        # Switch-specific
        if device.device_type == DeviceType.SWITCH:
            for key in (
                "poe_budget_watts",
                "poe_consumed_watts",
                "poe_remaining_watts",
                "poe_ports",
                "supports_poe",
                "temperature",
                "lldp_enabled",
                "number_of_ports",
                "uplink_device_mac",
                "uplink_device_name",
                "uplink_port",
                "downlinks",
                "ipv6_address",
                "controller_connection_ip",
                "model_version",
                "fan_status",
                "poe_total_power",
                "client_count",
            ):
                if detail.get(key) is not None:
                    meta[key] = detail[key]

        # AP-specific
        elif device.device_type == DeviceType.ACCESS_POINT:
            for key in (
                "radios",
                "mesh_enabled",
                "led_enabled",
                "clients",
                "lan_port_vlan_enabled",
                "lan_port_vlan_id",
                "lan_port_poe_enabled",
            ):
                if detail.get(key) is not None:
                    meta[key] = detail[key]

        # Gateway-specific
        elif device.device_type in (DeviceType.ROUTER, DeviceType.GATEWAY):
            for key in (
                "wan_ports",
                "wan_port_count",
                "lan_port_count",
                "wan_ip",
                "public_ip",
            ):
                if detail.get(key) is not None:
                    meta[key] = detail[key]

        device.device_metadata = meta

        # Also update top-level Device fields from detail data
        if detail.get("uptime") is not None:
            device.uptime_seconds = int(detail["uptime"])
        if detail.get("cpu_usage") is not None:
            device.cpu_usage_percent = float(detail["cpu_usage"])
        if detail.get("memory_usage") is not None:
            device.memory_usage_percent = float(detail["memory_usage"])
        if detail.get("temperature") is not None:
            device.temperature_celsius = float(detail["temperature"])
        if detail.get("firmware_version"):
            device.firmware_version = detail["firmware_version"]
        if detail.get("serial_number"):
            device.serial_number = detail["serial_number"]
        enriched += 1

    await session.flush()
    return {"enriched": enriched}


# =====================================================================
# Controller Metadata (health, version, counts)
# =====================================================================


def _controller_version(sysinfo: dict[str, Any]) -> str | None:
    """The version in a controller's system information. The adapters name it differently,
    and only Omada's names were read (E861); pfSense's is a dict of its own."""
    for key in ("controllerVer", "firmwareVersion", "version", "release_version"):
        said = sysinfo.get(key)
        if isinstance(said, dict):
            said = said.get("version")
        if said and isinstance(said, str):
            return said
    return None


async def _sync_controller_metadata(
    session: AsyncSession,
    adapter: Any,
    controller: Controller,
) -> dict[str, Any]:
    """Fetch controller-level health and store in controller.config."""
    status_data: dict[str, Any] = {}
    sysinfo_data: dict[str, Any] = {}

    # Each on its own: one that failed does not take the other's answer with it.
    if hasattr(adapter, "get_controller_status"):
        try:
            status_data = _unwrap(await adapter.get_controller_status(), {}) or {}
        except Exception as exc:
            logger.warning("Controller status of %s not read: %s", controller.id, exc)
    if hasattr(adapter, "get_system_info"):
        try:
            sysinfo_data = _unwrap(await adapter.get_system_info(), {}) or {}
        except Exception as exc:
            logger.warning("System information of %s not read: %s", controller.id, exc)

    if not status_data and not sysinfo_data:
        return {"skipped": True}

    runtime = {
        "cpu_util": status_data.get("cpuUtil") or status_data.get("cpu"),
        "mem_util": status_data.get("memUtil") or status_data.get("memory"),
        "disk_util": status_data.get("diskUtil") or status_data.get("disk"),
        "uptime": sysinfo_data.get("uptimeLong") or sysinfo_data.get("uptime"),
        "version": _controller_version(sysinfo_data),
        "model": sysinfo_data.get("model"),
        "device_count": sysinfo_data.get("deviceAccount") or sysinfo_data.get("deviceCount"),
        "site_count": sysinfo_data.get("siteNum") or sysinfo_data.get("siteCount"),
        "client_count": sysinfo_data.get("clientNum") or sysinfo_data.get("clientCount"),
    }
    # Remove None values
    runtime = {k: v for k, v in runtime.items() if v is not None}

    # Merged into the config as it is stored now, not into this session's copy: that was
    # read before the controller was contacted, and written back whole it undid the
    # password or mode an operator saved meanwhile (E396). One deleted meanwhile keeps its
    # config the same way (freesdn:include-deleted). The lock holds until the caller
    # commits, which the write phase does soon, and is no stronger than the UPDATE's own:
    # FOR UPDATE also waited for every insert of a device of this controller.
    stored = await session.execute(
        select(Controller.config)
        .where(Controller.id == controller.id)
        .with_for_update(key_share=True)
    )
    controller.config = {**(stored.scalar_one_or_none() or {}), "runtime_status": runtime}
    await session.flush()
    return {"synced": True, **runtime}


# =====================================================================
# Firmware Status
# =====================================================================


async def _sync_firmware_status(
    session: AsyncSession,
    adapter: Any,
    controller: Controller,
    mac_to_device: dict[str, Device],
) -> dict[str, Any]:
    """Fetch firmware overview and store per-device upgrade status."""
    if not hasattr(adapter, "get_firmware_overview"):
        return {"skipped": True}

    try:
        overview = _unwrap(await adapter.get_firmware_overview())
    except Exception:
        logger.debug("Firmware overview not available")
        return {"skipped": True}

    if not overview:
        return {"skipped": True}

    # overview is a dict with device_firmware list
    fw_list = overview.get("device_firmware") or overview.get("devices") or []
    if not fw_list and isinstance(overview, list):
        fw_list = overview

    updated = 0
    for fw in fw_list:
        mac = (fw.get("mac") or "").upper().replace("-", ":")
        device = mac_to_device.get(mac)
        if not device:
            continue

        meta = dict(device.device_metadata or {})
        meta["firmware"] = {
            "current_version": fw.get("current_version") or fw.get("firmwareVersion"),
            "latest_version": fw.get("latest_version") or fw.get("latestFirmwareVersion"),
            "needs_upgrade": fw.get("needs_upgrade", False),
            "release_date": fw.get("release_date"),
        }
        device.device_metadata = meta
        updated += 1

    await session.flush()
    return {"devices_checked": len(fw_list), "updated": updated}


# =====================================================================
# Helpers
# =====================================================================


def _dbm(*values: Any) -> int | None:
    """The first of ``values`` that is a signal level in dBm."""
    for value in values:
        if isinstance(value, int | float) and not isinstance(value, bool) and value < 0:
            return int(value)
    return None


def _rate_kbps_to_mbps(val: float | int | None) -> float | None:
    """Convert a rate from Kbit/s (Omada) to Mbit/s for storage."""
    if val is None:
        return None
    return round(val / 1000.0, 2)


def _map_port_status(raw: str, link_up: bool | None = None) -> PortStatus:
    if link_up is True:
        return PortStatus.UP
    if link_up is False:
        return PortStatus.DOWN
    mapping = {
        "up": PortStatus.UP,
        "down": PortStatus.DOWN,
        "disabled": PortStatus.DISABLED,
        "linkup": PortStatus.UP,
        "linkdown": PortStatus.DOWN,
    }
    return mapping.get(raw, PortStatus.UNKNOWN)


def _map_port_type(p: dict[str, Any]) -> PortType:
    raw = str(p.get("type") or p.get("port_type") or p.get("media") or "").lower()
    raw = raw.replace("-", "").replace(" ", "")
    # Before "sfp", which is a part of it (E1524).
    if "qsfp" in raw:
        return PortType.QSFP
    copper = any(word in raw for word in ("rj45", "baset", "copper"))
    if "sfp+" in raw or ("10g" in raw and ("sfp" in raw or not copper)):
        return PortType.SFP_PLUS
    if "sfp" in raw:
        return PortType.SFP
    return PortType.ETHERNET


def _map_security(raw: str) -> str:
    raw_l = raw.lower().replace("-", "_").replace(" ", "_")
    if "wpa3" in raw_l and "enterprise" in raw_l:
        return "wpa3_enterprise"
    if "wpa3" in raw_l:
        return "wpa3_personal"
    if "wpa2" in raw_l and "wpa3" in raw_l:
        return "wpa2_wpa3_personal"
    if "wpa2" in raw_l and "enterprise" in raw_l:
        return "wpa2_enterprise"
    if "wpa2" in raw_l:
        return "wpa2_personal"
    if "wpa" in raw_l:
        return "wpa_wpa2_personal"
    if "open" in raw_l or "none" in raw_l:
        return "open"
    return raw_l or "wpa2_personal"


def _map_band(raw: str) -> str:
    raw_l = raw.lower().replace(" ", "")
    if "6" in raw_l:
        return "6ghz"
    if "5" in raw_l and "2" in raw_l:
        return "both"
    if "5" in raw_l:
        return "5ghz"
    if "2" in raw_l:
        return "2.4ghz"
    return "both"


def _guess_speed(meta: dict[str, Any]) -> str | None:
    speed = meta.get("uplinkSpeed") or meta.get("linkSpeed")
    if speed:
        return str(speed)
    return None
