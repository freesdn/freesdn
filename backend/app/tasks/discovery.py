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
from collections.abc import Collection
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import and_, case, func, or_, select, update
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.orm import selectinload

from app.core.celery_app import celery_app
from app.core.controller_diagnostics import (
    CONNECTION_FAILED,
    DETAILS_NOT_READ,
    NOTHING_CONTACTED,
)
from app.core.crypto import decrypt_credential, is_encrypted
from app.core.device_slot import controller_slot_key, device_slots
from app.core.events import (
    EventType,
    discovery_event,
    get_event_bus,
    publish_controller_event,
    publish_device_event,
)
from app.core.login_backoff import LOGIN_LIMIT_SENTENCES, login_limit_words_in
from app.core.tls_errors import failure_name
from app.core.url_secrets import reply_text
from app.db.models import Controller, ControllerStatus, Device
from app.db.session import CelerySessionLocal as AsyncSessionLocal
from app.models.core import Organization, Site
from app.models.devices import (
    device_mac,
    device_mac_column,
    device_status_after,
    device_was_seen,
    normalize_device_type,
)
from app.models.enterprise import LifecycleState
from app.services.adapter_factory import (
    DEVICE_ID_KIND,
    build_adapter_for_controller,
    upstream_sites,
)
from app.services.box_row import UNLISTED_BY as _UNLISTED_BY
from app.services.controller_sync import deep_sync_controller
from app.services.device_status_events import note_told
from app.services.device_sync import apply_source_name
from app.services.managed_devices import waits_for_adoption
from app.services.organization import OrganizationService
from app.services.ztp import (
    SITE_ASSIGNED,
    ZTPEngine,
    awaits_adoption,
    being_adopted_there,
    managed_elsewhere,
    says_waiting,
)

logger = logging.getLogger(__name__)


def _said_of(device: Device) -> tuple[str, ...]:
    """What ``device.updated`` is about: the parts of a device's record that a person or an
    automation asks after. Not what every run measures anew (uptime, load, last seen), and
    not the status, which has an event of its own."""
    return tuple(
        str(value or "")
        for value in (
            device.name,
            device.ip_address,
            device.mac_address,
            device.model,
            device.firmware_version,
            device.controller_id,
            device.site_id,
        )
    )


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
    """The MAC as a device holds it (``device_mac``), or "" for none or a placeholder."""
    value = (device_mac(mac) or "").upper()
    return "" if value in _PLACEHOLDER_MACS else value


def _is_recorder_channel(discovered: Any) -> bool:
    """A recorder's channel, which its adapter lists after the recorder with the
    recorder's own MAC and serial. The cameras module keeps the channels; as devices they
    all were the recorder's row, which took the last channel's name, type and status."""
    raw = getattr(discovered, "raw_data", None) or {}
    return "parent_nvr_id" in raw or "parent_nvr_serial" in raw


async def _sites_not_read(adapter: Any, read: set[str]) -> list[str]:
    """The names of the controller's own sites that no deep sync reads: not mapped (only
    the first site needs no mapping), or mapped to a site that is gone. Their devices are
    imported all the same, so the result says what is missing beside them: their ports,
    SSIDs and clients (the alert poll reads the same sites). A controller that does not
    answer this names none: the sync itself is made, or still to be made."""
    if not hasattr(adapter, "set_active_site"):
        return []
    try:
        listed = await adapter.get_sites()
    except Exception as exc:  # noqa: BLE001 - only the note is missing
        logger.warning("The sites a deep sync left out were not read (%s)", type(exc).__name__)
        return []
    if not read:  # without a mapping: the one the sync went into, or the first
        entered = getattr(adapter, "get_active_site_id", lambda: None)()
        read = {str(entered)} if entered else {str(site.get("id")) for site in listed[:1]}
    return [str(s.get("name") or s.get("id")) for s in listed if str(s.get("id")) not in read]


async def _deep_sync(session: Any, controller: Controller, permitted: set[UUID]) -> dict[str, Any]:
    """Deep sync of a controller: once, or once per FreeSDN site its own sites are mapped
    to. A site that fails is logged and the others go on. ``sites_not_read`` names the
    controller's sites that were left out (``_sites_not_read``)."""
    controller_id, name = controller.id, controller.name
    # Same shared assembly as the discovery adapter: the credentials it needs are
    # the same (Proxmox token, Omada cloud).
    deep_adapter = build_adapter_for_controller(controller)
    async with deep_adapter:
        by_site: dict[UUID, list[str]] = {}
        for upstream, site_id in await upstream_sites(deep_adapter, controller):
            if site_id in permitted:
                by_site.setdefault(site_id, []).append(upstream)
        if not by_site:
            summary = await deep_sync_controller(
                session, deep_adapter, controller, site_id=str(controller.site_id)
            )
            await session.commit()
            left_out = await _sites_not_read(deep_adapter, set())
            return {**summary, **({"sites_not_read": left_out} if left_out else {})}
        left_out = await _sites_not_read(
            deep_adapter, {upstream for ids in by_site.values() for upstream in ids}
        )
        extra = {"sites_not_read": left_out} if left_out else {}
        summaries: dict[str, Any] = {}
        for site_id, upstream_ids in by_site.items():
            try:
                summaries[str(site_id)] = await deep_sync_controller(
                    session,
                    deep_adapter,
                    controller,
                    site_id=site_id,
                    upstream_sites=upstream_ids,
                )
                await session.commit()
            except Exception:
                logger.exception("Deep sync of a site of controller %s failed", name)
                await session.rollback()
                controller = await _reloaded(session, controller_id)
                summaries[str(site_id)] = {"error": True}
        return {"sites": summaries, **extra}


async def _reloaded(session: Any, controller_id: Any) -> Controller:
    """The controller and its site read again: a rollback expires both, and an expired
    column cannot be read outside a query. Raises when it was deleted meanwhile: the
    rest of the run has nothing to write to."""
    result = await session.execute(
        select(Controller)
        .options(selectinload(Controller.site))
        .where(Controller.id == controller_id, Controller.deleted_at.is_(None))
        .execution_options(populate_existing=True)
    )
    return result.scalar_one()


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


#: The longest texts the columns of ``devices.devices`` hold.
_LONGEST = {
    "name": 255,
    "model": 100,
    "vendor": 100,
    "firmware_version": 50,
    "serial_number": 100,
    "ip_address": 45,
    "mac_address": 17,
}


def _field_that_does_not_fit(device_data: Any) -> str | None:
    """The first text of a reported device its column refuses: too long, or with a NUL."""
    for field, longest in _LONGEST.items():
        value = getattr(device_data, field, None)
        if field == "mac_address":
            value = _real_mac(value)  # as it is looked for and stored
        if isinstance(value, str) and (len(value) > longest or "\x00" in value):
            return field
    return None


def _left_out(controller_id: str, exc: Exception) -> None:
    """Say that one device was not stored. Never the text of ``exc``: it has the values."""
    logger.warning(
        "Discovery of controller %s left out one device: the database refused it (%s)",
        controller_id,
        type(getattr(exc, "orig", None) or exc).__name__,
    )


def _without_nul(value: Any) -> Any:
    """``value`` as a JSON column can hold it: PostgreSQL refuses a NUL in any of its texts."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {_without_nul(k): _without_nul(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_without_nul(v) for v in value]
    return value


def _names_a_place(location: Any) -> bool:
    """Whether a controller says where a device is. An empty or null ``location`` says
    nothing, nor does one that holds such values only; 0 is a coordinate."""
    if isinstance(location, dict):
        return any(value not in (None, "") for value in location.values())
    return location not in (None, "", [])


def _follow_the_mapping(device: Device, site_id: UUID | None, live_sites: set[UUID]) -> None:
    """Move a device to the site its controller's mapping names, unless zero-touch
    provisioning assigned its site (E413) and that one is still in use. Out of a deleted
    or disabled one it comes back to the mapped site, as any other device does."""
    data = device.discovery_data or {}
    if data.get(SITE_ASSIGNED):
        if device.site_id in live_sites:
            return
        device.discovery_data = {k: v for k, v in data.items() if k != SITE_ASSIGNED}
    if site_id and device.site_id != site_id:
        device.site_id = site_id


#: In ``Device.device_metadata``: since when the site that is stored with a waiting device
#: could not be read. After this long another site that lists the device counts.
_UNREAD_SINCE = "_omada_site_unread_since"
_UNREAD_FOR = timedelta(hours=1)


async def _one_listing_each(
    session: Any,
    found: list[Any],
    controller: Controller,
    own_sites: Any,
    not_read: Collection[str],
) -> tuple[list[Any], dict[str, dict[UUID, dict[str, Any]]]]:
    """``found`` with one listing of each device that waits to be adopted. Several sites of
    an Omada controller can list such a device. Each listing counted, and the last one moved
    the device to its site, away from the one that a rule had been made for (E671).

    The one that counts is of the site that is stored with the device, else of one that is
    its site here, else the first. None does when another site has adopted the device. When
    the stored site is one of ``not_read``, which may still list it, another listing says
    how the device is, and not where, for ``_UNREAD_FOR``: left out, a device whose site can
    never be read had no updates and could not be adopted (E721). But one that is in use
    there, for all anyone knows, is left out for as long as that takes: it read "adopting",
    moved, and a pre-registration adopted it anew (E748).

    Also what each site here is told of a device that several of them list, by its MAC."""
    listings: dict[str, list[Any]] = {}
    for device in found:
        if (device.raw_data or {}).get("_omada_site_id") and (mac := _real_mac(device.mac_address)):
            listings.setdefault(mac, []).append(device)
    waiting = {
        mac: [device for device in rows if says_waiting(device.raw_data)]
        for mac, rows in listings.items()
        if len(rows) > 1 or not_read
    }
    if not any(waiting.values()):
        return found, {}
    known = await session.execute(
        select(Device.mac_address, Device.site_id, Device.is_adopted, Device.device_metadata).where(
            device_mac_column().in_([mac for mac, rows in waiting.items() if rows]),
            Device.site_id.in_(own_sites),
            Device.deleted_at.is_(None),
        )
    )
    stored = {_real_mac(row.mac_address): row for row in known}
    mappings: dict[str, str] = controller.site_mappings or {}
    now = datetime.now(UTC)
    listed_in: dict[str, dict[UUID, dict[str, Any]]] = {}
    left_out: set[int] = set()
    for mac, rows in waiting.items():
        at = stored.get(mac)
        sites = [(_resolve_device_site_id(device, controller, mappings), device) for device in rows]
        counts = rows[0] if rows else None
        if len(rows) < len(listings[mac]):
            counts = None
        elif at and counts:
            was = at.device_metadata or {}
            upstream = was.get("_omada_site_id")
            since = was.get(_UNREAD_SINCE) or now.isoformat()
            if upstream in not_read and (at.is_adopted or not says_waiting(was)):
                counts = None
            elif upstream in not_read and now - datetime.fromisoformat(since) < _UNREAD_FOR:
                counts.raw_data = {
                    **counts.raw_data,
                    "_omada_site_id": upstream,
                    "_omada_site_name": was.get("_omada_site_name"),
                    _UNREAD_SINCE: since,
                }
            else:
                near = [d for d in rows if d.raw_data["_omada_site_id"] == upstream] or [
                    device for site_id, device in sites if site_id == at.site_id
                ]
                counts = next(iter(near), counts)
        elif counts:
            listed_in[mac] = {}
            for site_id, device in sites:
                if site_id:
                    listed_in[mac].setdefault(site_id, device.raw_data)
        left_out.update(id(device) for device in rows if device is not counts)
    return [device for device in found if id(device) not in left_out], listed_in


def _hold_on(status: object, raw: dict[str, Any]) -> int:
    """How much of a device a controller has, by what it says of it: 3 when it sees it, 2 when
    it lists it as waiting and "offline", as UniFi does (E810), 1 when it sees it and another
    controller manages it (E809), 0 when it has lost it."""
    if device_was_seen(status):
        return 1 if managed_elsewhere(raw) else 3
    return 2 if "adopted" in raw and says_waiting(raw) else 0


#: A controller is not read any more when no discovery of it got through for this long, and
#: for two of its own intervals.
_NOT_READ_AFTER = timedelta(minutes=30)


def _is_read(read_at: datetime, interval_seconds: int, others_read_at: datetime | None) -> bool:
    """Whether a controller's discovery still gets through, as it did at ``read_at``. That of
    one that is unreachable, not synced automatically or at a site that is switched off does
    not (E842).

    By ``others_read_at``, when the one that asks was read before this run, and not by the
    clock: after a night with FreeSDN switched off, no controller has been read for hours."""
    from app.schemas.core import sync_interval_that_applies

    if others_read_at is None:
        return True
    interval = timedelta(seconds=sync_interval_that_applies(interval_seconds) or 0)
    return others_read_at - read_at <= max(_NOT_READ_AFTER, 2 * interval)


async def _stays_with_another(
    session: Any, device: Device, controller: Controller, found: Any
) -> bool:
    """Whether a device that this controller lists stays with another one that has more of it.
    A controller goes on listing a device that was moved away from it, and took the record
    back at every run (E794).

    One that was deleted has no devices, and one that has not seen the device for half an
    hour has it no more: the device reads "offline" by then, whether that controller still
    lists it or not (``mark_stale_devices_offline``).

    When neither sees it, or it waits for its adoption at both, it stays where it is: they
    took it from each other at every run (E834). But not with one that is switched off, is
    not read any more, or does not list it any more (:func:`_note_unlisted`)."""
    if device.controller_id in (None, controller.id):
        return False
    stored, says = device.device_metadata or {}, found.raw_data or {}
    there, here = _hold_on(device.status, stored), _hold_on(found.status, says)
    both_wait = (
        there > 1 and says_waiting(stored) and says_waiting(says) and not being_adopted_there(says)
    )
    if there <= here and not (there == here < 3 or both_wait):
        return False
    unsure = there < 3 or both_wait
    unlisted_by = (device.discovery_data or {}).get(_UNLISTED_BY)
    if unsure and unlisted_by == str(device.controller_id):
        return False
    found_other = await session.execute(
        select(
            Controller.is_active,
            func.coalesce(Controller.last_sync, Controller.created_at).label("read_at"),
            Controller.sync_interval_seconds,
        ).where(Controller.id == device.controller_id, Controller.deleted_at.is_(None))
    )
    other = found_other.first()
    if other is None or not unsure:
        return other is not None
    return bool(other.is_active) and _is_read(
        other.read_at, other.sync_interval_seconds, controller.last_sync
    )


def _is_unlisted(device: Device, controller: Controller) -> bool:
    """Whether the last run of this controller did not list the device."""
    return (device.discovery_data or {}).get(_UNLISTED_BY) == str(controller.id)


async def _note_unlisted(
    session: Any,
    controller: Controller,
    listed: Collection[str],
    not_read: Collection[str],
    copies: Collection[Device] = (),
) -> None:
    """Note on a device of this controller that it does not list it any more. "Offline" does
    not say so: a controller goes on listing a device that it lost. One at a site that could
    not be read may still be there, as may one whose site is not known, and one without a MAC
    address is not looked for by it. The next run that lists the device takes the note off.

    ``copies`` are the rows without a MAC address of a controller that is one box itself
    which this run did not take for that box: a reboot is recorded on the row that is kept
    up to date (E1578, ``box_row``)."""
    read: list[Any] = []
    if not_read:  # NULL, no site, is not "not in" either
        read = [Device.device_metadata["_omada_site_id"].astext.not_in({"", *not_read})]
    # One with a NUL is no stored device's, and would fail the statement.
    told = {"", *_PLACEHOLDER_MACS, *(mac for mac in listed if "\x00" not in mac)}
    gone = await session.scalars(
        select(Device)
        .where(
            Device.controller_id == controller.id,
            Device.deleted_at.is_(None),
            device_mac_column().not_in(told),
            Device.discovery_data[_UNLISTED_BY].astext.is_distinct_from(str(controller.id)),
            *read,
        )
        .with_for_update(skip_locked=True)
    )
    for device in [*gone.all(), *(d for d in copies if not _is_unlisted(d, controller))]:
        device.discovery_data = {
            **(device.discovery_data or {}),
            _UNLISTED_BY: str(controller.id),
        }


#: How long one run holds its controller, at most: the hard time limit of its task.
_RUN_LOCK_SECONDS = 720


def _says_no_error(stored: str | None) -> bool:
    """Whether a login limit may be written over this ``last_error``. A real one stays: the
    limit says nothing about the controller, and the next good check took its words away
    and left "Error" without a reason (E1885)."""
    return stored in (None, "", DETAILS_NOT_READ) or login_limit_words_in(stored) is not None


def _not_syncing() -> Any:
    """What a controller is where nobody knows what it was before "syncing". Only a stored
    error says something: a good sync long ago does not make a controller nobody reaches
    connected, and the next status check settles "unknown". One whose devices were read
    was reached, so that note is no such error (E1512); nor is one that takes no more logins
    for now (E1881)."""
    no_error = (DETAILS_NOT_READ, *(f"{CONNECTION_FAILED}. {w}" for w in LOGIN_LIMIT_SENTENCES))
    return case(
        (
            and_(Controller.last_error.is_not(None), Controller.last_error.not_in(no_error)),
            ControllerStatus.ERROR.value,
        ),
        else_=ControllerStatus.UNKNOWN.value,
    )


async def take_back_syncing() -> None:
    """End each "syncing" that no run ends any more; for the scheduled health check.

    A killed worker leaves its lock behind, and the run that is given again in its place
    finds it and does nothing. Older than that lock can be, "syncing" has no run under way:
    each run stamps it when it starts (``_stamp_syncing``), and one that still waits for a
    worker stores its own end. Also with auto sync off, where no scheduled run comes by."""
    try:
        async with AsyncSessionLocal() as session:
            await session.execute(
                update(Controller)
                .where(
                    Controller.alive(),
                    Controller.status == ControllerStatus.SYNCING,
                    Controller.updated_at < func.now() - timedelta(seconds=_RUN_LOCK_SECONDS),
                )
                .values(status=_not_syncing())
                .execution_options(synchronize_session=False)
            )
            await session.commit()
    except Exception:  # noqa: BLE001 - the health check goes on
        logger.warning("Could not look for controllers left on syncing", exc_info=True)


async def take_back_connected() -> None:
    """End each "connected" of an entry that nothing is contacted through; for the scheduled
    health check. The setup wizard offered Grandstream until 27.01.0-beta.8, and its test
    called any address connected (E1790). Told on the page only: nothing went down."""
    try:
        async with AsyncSessionLocal() as session:
            await session.execute(
                update(Controller)
                .where(
                    Controller.alive(),
                    ~Controller.not_for_phones(),
                    or_(
                        Controller.status.is_distinct_from(ControllerStatus.DISCONNECTED),
                        Controller.last_error.is_distinct_from(NOTHING_CONTACTED),
                    ),
                )
                .values(status=ControllerStatus.DISCONNECTED, last_error=NOTHING_CONTACTED)
                .execution_options(synchronize_session=False)
            )
            await session.commit()
    except Exception:  # noqa: BLE001 - the health check goes on
        logger.warning("Could not look for controllers without a device", exc_info=True)


async def _stamp_syncing(controller_id: str) -> None:
    """Date the "syncing" of a run from its start: "Sync now" stored it when it was asked
    for, and the run may have waited for a worker since."""
    try:
        async with AsyncSessionLocal() as session:
            await session.execute(
                update(Controller)
                .where(
                    Controller.id == controller_id,
                    Controller.alive(),
                    Controller.status == ControllerStatus.SYNCING,
                )
                .values(updated_at=func.now())
                .execution_options(synchronize_session=False)
            )
            await session.commit()
    except Exception:  # noqa: BLE001 - at worst the status is taken back early
        logger.warning("Could not date the sync of controller %s", controller_id)


async def _leave_syncing(controller_id: str, status: str | None) -> None:
    """Take a controller out of "syncing" when its run is over, to ``status``.

    "Sync now" stores "syncing" before it queues the run. One that was skipped (the
    controller busy) or refused left it there, and the status checks leave "syncing" to
    the discovery (E416). ``status`` is then the one "Sync now" found."""
    unknown = status in (None, "", ControllerStatus.SYNCING.value)
    before: Any = _not_syncing() if unknown else status
    try:
        async with AsyncSessionLocal() as session:
            await session.execute(
                update(Controller)
                .where(
                    Controller.id == controller_id,
                    Controller.alive(),
                    Controller.status == ControllerStatus.SYNCING,
                )
                .values(status=before)
                .execution_options(synchronize_session=False)
            )
            await session.commit()
    except Exception:  # noqa: BLE001 - the run's own answer stands
        logger.warning("Could not restore the status of controller %s", controller_id)


async def _discover_devices_for_controller(
    controller_id: str, *, slot_wait: float = 0.0, status_before: str | None = None
) -> dict[str, Any]:
    """Per-controller solo-locked wrapper around the discovery impl.

    A single Omada sync is slow (minutes), and a user who clicks "Sync Now"
    repeatedly — or a manual sync overlapping the scheduled one — would run two
    discoveries for the SAME controller concurrently. The device dedup uses
    ``with_for_update(skip_locked=True)``, so the second run skips the first's
    in-flight (locked) rows, fails to see them, and INSERTS duplicate device
    records (no DB unique constraint catches it). One discovery per controller
    at a time eliminates the race; an overlapping call returns early.

    ``status_before``: the controller's status before "Sync now" set it to "syncing".
    """
    from app.core.celery_app import acquire_solo_lock, release_solo_lock

    lock_key = f"discover_devices:{controller_id}"
    lock_token = acquire_solo_lock(lock_key, ttl_seconds=_RUN_LOCK_SECONDS)
    if not lock_token:
        # The status stays as it is: the run in progress ends "syncing" below. Where that
        # one was killed and only its lock is left, ``take_back_syncing`` does.
        logger.info("Discovery already running for controller %s; skipping overlap", controller_id)
        return {
            "success": True,
            "skipped": True,
            "reason": "already_running",
            "controller_id": controller_id,
        }
    leave = status_before
    try:
        await _stamp_syncing(controller_id)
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
                            error=reply_text(failure_name(exc)),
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
                    # "started" went out and the Discovery page waits for the end of the run.
                    # A login limit has a code of its own: the next run asks again, and
                    # nothing is wrong with the controller (E1884).
                    limited = login_limit_words_in(result.get("error"))
                    await _announce(
                        discovery_event(
                            "failed",
                            organization_id=state["org"],
                            controller_id=controller_id,
                            controller_name=state["name"],
                            # Our own reason code only; never adapter or vendor text.
                            error="LoginLimit" if limited else "DiscoveryFailed",
                        )
                    )
            if result.get("success") and not result.get("skipped"):
                # It stored "connected" itself, before its longer half: a second "Sync
                # now" meanwhile set "syncing" again, and its own run was skipped.
                leave = ControllerStatus.CONNECTED.value
            return result
        finally:
            _discovery_run.reset(token)
            await _leave_syncing(controller_id, leave)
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

        if controller.is_pbx_pair:
            # Whoever asks: it has no login, and a PBX may block an address that keeps
            # signing in without one (E1422).
            return {"success": False, "error": "A PBX is managed under VoIP, not discovered"}

        if controller.stands_for_phones:
            return {"success": False, "error": NOTHING_CONTACTED}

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
        stored = False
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
                listing = await adapter.discover_devices()
                listed = {_real_mac(found.mac_address) for found in listing}
                discovered_devices = [found for found in listing if not _is_recorder_channel(found)]
                not_read: Collection[str] = getattr(adapter, "sites_not_read", ())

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
            # The quota locks the organization for this run alone, so before it is held shared
            # below: two runs that both held it so would each wait for the other (E1248).
            quotas = OrganizationService(session)
            room = await quotas.check_quota(organization_id, "devices")
            in_organization = Site.organization_id == organization_id
            permitted_sites = set(
                (
                    await session.scalars(
                        select(Site.id)
                        .join(Organization, Site.organization_id == Organization.id)
                        .where(
                            in_organization,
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
            # Its devices are looked for at the organization's other sites as well. One at a
            # deleted or disabled site was not found, its MAC address refused the new row,
            # and with that one the whole discovery failed.
            own_sites = select(Site.id).where(in_organization)
            # The organization's own that are switched off or deleted: their devices are left
            # out. One such mapping ended the discovery of all the others (E1234).
            closed_sites = set(await session.scalars(own_sites)) - permitted_sites
            # Validate every requested mapping before any inventory changes.
            at_closed_sites = 0
            for discovered in discovered_devices:
                if getattr(discovered, "device_type", None) == "hypervisor":
                    continue
                mapped = _resolve_device_site_id(discovered, controller, site_mappings)
                if mapped in closed_sites:
                    at_closed_sites += 1
                elif mapped not in permitted_sites:
                    raise _DiscoveryDeviceScopeConflict
            if at_closed_sites:
                logger.warning(
                    "Discovery of controller %s left out %d device(s) at a mapped site that is "
                    "switched off or deleted",
                    controller_id,
                    at_closed_sites,
                )

            storable = []
            for discovered in discovered_devices:
                is_node = getattr(discovered, "device_type", None) == "hypervisor"
                if (
                    not is_node
                    and _resolve_device_site_id(discovered, controller, site_mappings)
                    in closed_sites
                ):
                    continue
                if not is_node and (field := _field_that_does_not_fit(discovered)) is not None:
                    # Looked for or stored, it failed the statement and with it every other.
                    logger.warning(
                        "Discovery of controller %s left out one device: its %s cannot be stored",
                        controller_id,
                        field,
                    )
                    continue
                storable.append(discovered)
            discovered_devices, listed_in = await _one_listing_each(
                session, storable, controller, own_sites, not_read
            )
            # In one order: a run of another controller that finds the same new devices waits
            # for each that this one stores first, and this one waited for it in turn (E834).
            discovered_devices.sort(key=lambda found: _real_mac(found.mac_address))

            gateway_box_host = await _gateway_box_host(session, controller)

            # Track counts
            created_count = 0
            updated_count = 0
            over_quota = 0

            # Pre-load all live devices by MAC to avoid N+1 queries.
            # Compared in one spelling: a phone the VoIP module had stored in lower case
            # was not found, and got a second device.
            all_macs = [m for m in (_real_mac(d.mac_address) for d in discovered_devices) if m]
            existing_devices_map: dict[str, Device] = {}
            # MACs a live row, of any organization, holds in this spelling already.
            spelled: set[str] = set()
            # Those of this organization's rows, in any spelling.
            known_macs: set[str] = set()
            if all_macs:
                rows = (
                    await session.execute(
                        select(
                            Device.mac_address, Device.site_id.in_(own_sites).label("own")
                        ).where(device_mac_column().in_(all_macs), Device.deleted_at.is_(None))
                    )
                ).all()
                spelled = set(all_macs).intersection(mac for mac, _ in rows)
                known_macs = {_real_mac(mac) for mac, own in rows if own}
                existing_result = await session.execute(
                    select(Device)
                    .where(
                        device_mac_column().in_(all_macs),
                        Device.site_id.in_(own_sites),
                        Device.deleted_at.is_(None),
                    )
                    .with_for_update(skip_locked=True)
                )
                # Of two rows made for one MAC, the one spelled as devices are.
                for dev in sorted(
                    existing_result.scalars().all(), key=lambda d: d.mac_address not in spelled
                ):
                    key = _real_mac(dev.mac_address)
                    if key and key not in existing_devices_map:
                        existing_devices_map[key] = dev

            # Pre-load this controller's MAC-LESS live devices, keyed by a stable
            # fallback. Adapters that model the controller itself as a single
            # device (firewall/gateway "self" device) emit it every sync with an
            # empty MAC; the MAC dedup above can't match an empty key, so without
            # this each sync INSERTed another copy (e.g. OPNsense → N× "192.168.x.1").
            macless_map: dict[str, Device] = {}
            macless = (
                Device.controller_id == controller.id,
                Device.site_id.in_(own_sites),
                Device.deleted_at.is_(None),
                or_(
                    Device.mac_address.is_(None),
                    Device.mac_address == "",
                    Device.mac_address.in_(_PLACEHOLDER_MACS),
                ),
            )
            macless_existing = await session.execute(
                select(Device).where(*macless).with_for_update(skip_locked=True)
            )
            # Of copies of one box, the one that the last run took for it comes first.
            macless_rows = sorted(
                macless_existing.scalars().all(), key=lambda dev: _is_unlisted(dev, controller)
            )
            # Those somebody else is changing, which that query passes over.
            macless_busy = (
                await session.execute(
                    select(
                        Device.serial_number,
                        Device.ip_address,
                        Device.name,
                        Device.discovery_data.has_key("source_name").label("found"),
                    ).where(*macless, Device.id.not_in([dev.id for dev in macless_rows]))
                )
            ).all()
            busy_keys = {_macless_key(row[0], row[1], row[2]) for row in macless_busy} - {""}
            for dev in macless_rows:
                fkey = _macless_key(dev.serial_number, dev.ip_address, dev.name)
                if fkey and fkey not in macless_map:
                    macless_map[fkey] = dev
            # A controller that is itself the one device it lists (a firewall, a router, a
            # TrueNAS) stays that device under another address or name: known by those alone,
            # it got a second device, and the first went offline (E1233). Of copies made that
            # way it is the one seen last. A row a person made is never taken for it.
            its_own_device: Device | None = None
            box_rows: list[Device] = []
            if (
                len(discovered_devices) == 1
                and DEVICE_ID_KIND.get(str(controller.type).lower()) == "ignored"
            ):
                box_rows = [d for d in macless_rows if "source_name" in (d.discovery_data or {})]
                its_own_device = max(
                    box_rows,
                    key=lambda dev: (
                        not _is_unlisted(dev, controller),
                        dev.last_seen or dev.created_at,
                    ),
                    default=None,
                )
                if its_own_device is None and any(row.found for row in macless_busy):
                    # Under a new address, too: it is the box itself.
                    [box] = discovered_devices
                    busy_keys.add(_macless_key(box.serial_number, box.ip_address, box.name))

            # What is announced of the devices, after the batch's commit (G05-1): a status
            # change announced before a commit that failed was stored, and a pattern rule
            # counted a change the device never made. And who asked for a new device at once
            # was told that there is none.
            announcements: list[tuple[EventType, dict[str, Any]]] = []
            # Those that had a record already: they wait to be adopted, or are in use.
            known_waiting: list[Device] = []
            known_in_use: list[Device] = []
            # In use, and this controller listed them as waiting the time before.
            adopted_there: list[Device] = []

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
                # (serial → ip → name), and then to the controller's own device, so a
                # "self" device updates in place instead of duplicating on every sync.
                macless_key = ""
                if mac_upper:
                    existing_device = existing_devices_map.get(mac_upper)
                else:
                    macless_key = _macless_key(
                        device_data.serial_number, device_data.ip_address, device_data.name
                    )
                    existing_device = macless_map.get(macless_key) if macless_key else None
                    existing_device = existing_device or its_own_device

                if (
                    existing_device is None
                    and gateway_box_host is not None
                    and device_data.ip_address == gateway_box_host
                ):
                    # The gateway's own device stands for this box. A copy made
                    # before (a tunnel may name it) is still kept up to date above.
                    continue
                # One without a MAC has no index that refuses the second row (E1234).
                if existing_device is None and (
                    mac_upper in known_macs or (not mac_upper and macless_key in busy_keys)
                ):
                    # Somebody else is changing it. Taken for a new device, it was waited for,
                    # with all the others of this run locked: who changed it could wait for one
                    # of those. The next run stores what this one leaves out.
                    logger.info(
                        "Discovery of controller %s left out one device that is being changed",
                        controller_id,
                    )
                    continue
                raw = _without_nul(device_data.raw_data or {})
                if not _names_a_place(raw.get("location")):
                    raw.pop("location", None)  # none said: the stored one stays
                if existing_device:
                    box_rows = [row for row in box_rows if row is not existing_device]
                    if await _stays_with_another(session, existing_device, controller, device_data):
                        continue
                    previous_status = existing_device.status
                    said_before = _said_of(existing_device)
                    same_controller = existing_device.controller_id == controller.id
                    waited_here = same_controller and awaits_adoption(existing_device)
                    try:
                        # In a SAVEPOINT, as a new one below: a value the table refuses
                        # leaves out this device and not the controller's others.
                        async with session.begin_nested():
                            # Reassign to current controller if it was orphaned
                            if existing_device.controller_id != controller.id:
                                existing_device.controller_id = controller.id
                            # Normalize MAC to uppercase for consistent indexing, unless
                            # another row holds it so: the index would refuse the device.
                            if mac_upper and existing_device.mac_address != mac_upper:
                                if mac_upper not in spelled:
                                    existing_device.mac_address = mac_upper
                            elif not mac_upper and not _real_mac(existing_device.mac_address):
                                existing_device.mac_address = None
                            # Update existing device. Its name only where the operator did not
                            # rename it (R5, B28's rule): the controller's name went over a local
                            # rename at every run.
                            apply_source_name(existing_device, device_data.name)
                            if _UNLISTED_BY in (known_data := existing_device.discovery_data or {}):
                                existing_device.discovery_data = {
                                    k: v for k, v in known_data.items() if k != _UNLISTED_BY
                                }
                            existing_device.ip_address = device_data.ip_address
                            existing_device.model = device_data.model
                            existing_device.firmware_version = device_data.firmware_version
                            existing_device.status = device_status_after(
                                previous_status, device_data.status
                            )
                            # Merge device_metadata so we keep PoE budget, capabilities etc.
                            if raw:
                                # A new dictionary: changed in place, the stored one was never
                                # written again. The controller's ``location`` counts too: the
                                # access point's page stores only one it has sent there.
                                kept = dict(existing_device.device_metadata or {})
                                kept.pop(_UNREAD_SINCE, None)
                                existing_device.device_metadata = {**kept, **raw}
                                # Populate runtime stats from raw Omada data
                                if raw.get("uptimeLong"):
                                    existing_device.uptime_seconds = raw["uptimeLong"]
                                if raw.get("cpuUtil") is not None:
                                    existing_device.cpu_usage_percent = raw["cpuUtil"]
                                if raw.get("memUtil") is not None:
                                    existing_device.memory_usage_percent = raw["memUtil"]

                            _follow_the_mapping(existing_device, resolved_site_id, permitted_sites)
                            if device_was_seen(device_data.status):
                                existing_device.last_seen = datetime.now(UTC)
                            await session.flush()
                    except StatementError as exc:
                        _left_out(controller_id, exc)
                        await session.refresh(existing_device)
                        continue
                    resolved_site_str = str(existing_device.site_id)
                    updated_count += 1
                    if says_waiting(raw):
                        known_waiting.append(existing_device)
                    elif existing_device.lifecycle_state != LifecycleState.ERROR:
                        # Why no rule adopts it: somebody did that on the controller (E695).
                        existing_device.lifecycle_error = None
                    if not waits_for_adoption(existing_device):
                        known_in_use.append(existing_device)
                        if waited_here:
                            adopted_there.append(existing_device)

                    about = {
                        "device_id": str(existing_device.id),
                        "device_type": existing_device.device_type,
                        "controller_id": str(controller.id),
                        "site_id": resolved_site_str,
                        "organization_id": str(controller.site.organization_id)
                        if controller.site
                        else None,
                    }
                    status = _status_text(existing_device.status)
                    # Only when its record changed. It was sent for every device in every
                    # run, so a webhook or an automation on it got them all every five minutes.
                    if _said_of(existing_device) != said_before:
                        announcements.append(
                            (
                                EventType.DEVICE_UPDATED,
                                {**about, "data": {"name": existing_device.name, "status": status}},
                            )
                        )
                    # Discovery is where a controller-managed device's status is
                    # refreshed every five minutes, and it published only
                    # device.updated. A device
                    # going offline or coming back therefore never raised
                    # device.status.changed -- the event alert automations,
                    # webhooks and the n8n trigger default to -- unless the
                    # per-device status sync or the 30-minute stale sweep
                    # happened to notice it first.
                    if _status_text(previous_status) != status:
                        note_told(existing_device)
                        changed = {
                            "name": existing_device.name,
                            "old_status": _status_text(previous_status),
                            "new_status": status,
                            "reason": "controller_report",
                        }
                        announcements.append(
                            (EventType.DEVICE_STATUS_CHANGED, {**about, "data": changed})
                        )
                else:
                    room = room and await quotas.check_quota(organization_id, "devices")
                    if not room:
                        over_quota += 1  # those that are known are still kept up to date
                        continue
                    # Create new device from DiscoveredDevice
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
                        last_seen=(
                            datetime.now(UTC) if device_was_seen(device_data.status) else None
                        ),
                        device_metadata=raw,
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
                                Device.site_id.in_(own_sites),
                                Device.deleted_at.is_(None),
                            )
                            .with_for_update(skip_locked=True)
                        )
                        winner = conflict.scalar_one_or_none()
                        if winner is None:
                            # The global unique MAC backstop may belong to a
                            # different tenant: never load/rehome it. Nor is one waited for
                            # that somebody else is changing, as above. This device is
                            # left out; the controller's others are stored.
                            logger.warning(
                                "Discovery of controller %s left out one device: its MAC "
                                "address is that of a device outside this organization, or "
                                "of one that is being changed",
                                controller_id,
                            )
                            continue
                        if await _stays_with_another(session, winner, controller, device_data):
                            continue
                        winner.controller_id = controller.id
                        apply_source_name(winner, device_data.name)
                        winner.ip_address = device_data.ip_address
                        winner.model = device_data.model
                        winner.firmware_version = device_data.firmware_version
                        winner.status = device_status_after(winner.status, device_data.status)
                        _follow_the_mapping(winner, resolved_site_id, permitted_sites)
                        if device_was_seen(device_data.status):
                            winner.last_seen = datetime.now(UTC)
                        updated_count += 1
                        # Skip the create-only DEVICE_DISCOVERED event + ZTP eval —
                        # this MAC was already created (and evaluated) by the
                        # winning controller in this wave.
                        continue
                    except StatementError as exc:
                        _left_out(controller_id, exc)
                        continue
                    created_count += 1
                    # Register a freshly-created MAC-less device so a second
                    # MAC-less entry with the same fallback key in THIS batch
                    # updates it instead of inserting another copy (no unique
                    # index guards the MAC-less path).
                    if not mac_upper and macless_key:
                        macless_map[macless_key] = new_device

                    announcements.append(
                        (
                            EventType.DEVICE_DISCOVERED,
                            {
                                "device_id": str(new_device.id),
                                "data": {
                                    "name": new_device.name,
                                    "type": new_device.device_type,
                                    "mac_address": new_device.mac_address,
                                },
                                "device_type": new_device.device_type,
                                "controller_id": str(controller.id),
                                "site_id": resolved_site_str,
                                "organization_id": str(controller.site.organization_id)
                                if controller.site
                                else None,
                            },
                        )
                    )

                    # ZTP: evaluate new device against adoption rules
                    try:
                        ztp = ZTPEngine(listed_in.get(mac_upper))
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

            if over_quota:
                logger.warning(
                    "Discovery of controller %s did not add %d new device(s): the organization "
                    "has as many as its quota allows",
                    controller_id,
                    over_quota,
                )
            await _note_unlisted(session, controller, listed, not_read, box_rows)

            if known_waiting or known_in_use:
                await session.flush()  # what fails here is the inventory itself
                try:
                    async with session.begin_nested():
                        await ZTPEngine().evaluate_known(
                            known_waiting, known_in_use, session, adopted_there=adopted_there
                        )
                        await session.flush()
                except Exception as exc:  # noqa: BLE001 - the next run asks again
                    logger.warning(
                        "The pre-registrations of controller %s were not looked at (%s)",
                        controller_id,
                        failure_name(exc),
                    )

            # Update controller status
            controller.last_sync = datetime.now(UTC)
            controller.status = ControllerStatus.CONNECTED
            controller.last_error = None

            await session.commit()
            stored = True

            for event_type, told in announcements:
                try:
                    await publish_device_event(event_type, **told)
                except Exception as exc:  # noqa: BLE001 - committed; the next one is sent
                    logger.warning("%s was not announced (%s)", event_type, type(exc).__name__)

            # --- Deep sync: import ports, VLANs, SSIDs, LAGs, topology, clients ---
            deep_sync_summary: dict[str, Any] = {}
            try:
                deep_sync_summary = await _deep_sync(session, controller, permitted_sites)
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
                controller = await _reloaded(session, controller_id)
                # Otherwise the sync read as a whole one (E1453).
                deep_sync_summary = {"error": DETAILS_NOT_READ}

            # The row as it is now, held for one short transaction: this session read it
            # before the controller was contacted, minutes ago. Writing that copy's
            # config back undid whatever an operator saved meanwhile (E396): the new
            # password was gone, and the old one went to the new address. Read again
            # also because a deep sync's rollback expires it, and an expired column
            # raises outside a query: a good discovery ended as a failed one (E417).
            sync_duration = round(time.monotonic() - sync_start, 2)
            controller = (
                await session.execute(
                    select(Controller)
                    .options(selectinload(Controller.site))
                    .where(Controller.id == controller_id)
                    # As much as the UPDATE takes itself: FOR UPDATE also waits for every
                    # insert of a device of this controller (``_raise_reach_revision``).
                    .with_for_update(of=Controller, key_share=True)
                    .execution_options(populate_existing=True)
                )
            ).scalar_one()
            controller.config = {
                **(controller.config or {}),
                "last_sync_duration_seconds": sync_duration,
            }
            if "error" in deep_sync_summary:
                controller.last_error = DETAILS_NOT_READ
            await session.commit()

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

            return {
                "success": True,
                "controller_id": str(controller.id),
                "controller_name": controller.name,
                "devices_discovered": len(discovered_devices),
                "devices_created": created_count,
                "devices_updated": updated_count,
                "devices_over_quota": over_quota,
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

        except Exception as exc:
            # Error bookkeeping must never commit a partially failed inventory
            # batch or reuse ORM ownership captured before adapter I/O.
            error = "Discovery failed; verify controller connectivity and configuration."
            if limited := login_limit_words_in(exc):
                # A fixed sentence, none of the error's own text: neither the connection
                # nor the configuration is at fault (E1535).
                error = f"{CONNECTION_FAILED}. {limited}"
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
                authority = (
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
                )
                # The controller as its UPDATE takes it, then its site and organization,
                # which are only read. FOR UPDATE waited for the devices an import was
                # adding under this controller, while their next row waited for it.
                current = await session.scalar(
                    authority.with_for_update(of=Controller, key_share=True)
                )
                if current is not None:
                    current = await session.scalar(
                        authority.with_for_update(of=(Site, Organization), read=True)
                    )
                if current is None:
                    await session.rollback()
                    return {
                        "success": False,
                        "controller_id": controller_id,
                        "error": "discovery_device_scope_conflict",
                    }
                if not limited:
                    # Logins it does not take for now are no fault of the connection: the
                    # status stays, and the next run asks again (E1880).
                    current.status = ControllerStatus.ERROR
                if not limited or _says_no_error(current.last_error):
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

            if limited:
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
            if stored:
                await _start_adoptions(controller_id)


async def _start_adoptions(controller_id: str) -> None:
    """Start the adoption jobs that wait for a run on this controller's devices: those of
    this discovery, and those that were put back because the controller was busy.

    Only once the discovery has given the controller's turn back: a job waits a few seconds
    for that, and a deep sync takes minutes (E1196). And not left to the pass every ten
    minutes: that comes in the same minute as a scheduled discovery, so its jobs can find the
    controller busy every time. What cannot be started here is left to it (E777)."""
    from app.models.ztp import AdoptionJob, AdoptionJobStatus
    from app.tasks.adoption import execute_adoption

    try:
        async with AsyncSessionLocal() as session:
            found = await session.scalars(
                select(AdoptionJob.id).where(
                    AdoptionJob.status == AdoptionJobStatus.PENDING,
                    AdoptionJob.device_id.in_(
                        select(Device.id).where(
                            Device.controller_id == controller_id, Device.deleted_at.is_(None)
                        )
                    ),
                )
            )
            job_ids = found.all()
        for job_id in job_ids:
            execute_adoption.delay(str(job_id))
    except Exception:  # noqa: BLE001 - what was discovered is stored
        logger.warning(
            "Could not start the adoption jobs of controller %s", controller_id, exc_info=True
        )
        return
    if job_ids:
        logger.info("ZTP: dispatched %d adoption jobs", len(job_ids))


@celery_app.task(bind=True, max_retries=3, soft_time_limit=600, time_limit=720)
def discover_devices_for_controller(
    self: Any, controller_id: str, status_before: str | None = None
) -> dict[str, Any]:
    """
    Celery task to discover devices from a specific controller.

    Args:
        controller_id: UUID of the controller to sync
        status_before: its status before "Sync now" set it to "syncing"

    Returns:
        Discovery result dictionary
    """
    try:
        # Asked for by an operator ("Sync now"): wait a while for a poll that
        # is talking to the controller to finish, rather than skip.
        return asyncio.run(
            _discover_devices_for_controller(
                controller_id, slot_wait=_MANUAL_SLOT_WAIT, status_before=status_before
            )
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
    from app.schemas.core import sync_interval_that_applies

    async with AsyncSessionLocal() as session:
        # Get enabled, non-deleted controllers (org/site scoped if asked)
        q = select(Controller.id, Controller.last_sync, Controller.sync_interval_seconds).where(
            Controller.is_active,
            Controller.deleted_at.is_(None),
            Controller.no_pbx_pair(),
            Controller.not_for_phones(),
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
        controller_ids = [
            str(cid)
            for cid, last_sync, interval in rows
            if organization_id
            or _interval_due(last_sync, sync_interval_that_applies(int(interval or 0)), now)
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
