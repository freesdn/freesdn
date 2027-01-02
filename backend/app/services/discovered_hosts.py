# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Service layer for ``devices.discovered_hosts`` upsert + merge.

Single chokepoint that takes a discovery report (from any source — HTTP
``POST /discovery/results``, WS ``scan_result``, or the daemon's
scheduler) and either:

- creates a new ``DiscoveredHost`` row, or
- merges new attributes into an existing one (matched by site+MAC,
  falling back to site+IP when MAC unknown).

Multi-source merge contract:

- ``discovered_via`` is a set — each scanner name (arp, mdns, lldp, …)
  is appended exactly once.
- ``open_ports`` is unioned across sources.
- ``services`` / ``mdns_services`` / ``ssdp_info`` / ``lldp_*`` /
  ``http_*`` are SET WHEN the new payload has a non-None value;
  otherwise the existing value is preserved.
- ``last_seen`` advances to now(), except that a host seen without its MAC leaves
  the time of a row that has one: there it says when that MAC was seen.
- ``first_seen`` is preserved from the original creation.
- ``vendor`` / ``device_type`` / ``hostname`` are taken from the latest
  non-empty observation (LLDP > mDNS > NetBIOS > MAC OUI lookup, but
  the service is naive and just takes whatever it last saw — the
  callers are responsible for source ordering if they care).

Adoption flow lives elsewhere (``app/api/v1/endpoints/discovery.py``
``adopt_device`` already exists); this service stops at the
"discovered" state.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import re
from collections.abc import Awaitable, Callable, Collection
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import UUID

from sqlalchemy import (
    ColumnElement,
    Select,
    String,
    and_,
    any_,
    func,
    literal,
    or_,
    select,
    update,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventType, publish_device_event
from app.core.tenancy import tenant_filter
from app.models.core import Controller, Site
from app.models.devices import Device, DeviceStatus, DiscoveredHost, normalize_device_type
from app.services.scan_sightings import UNSEEN_FOR, missed_since, note_found
from app.services.site_contents import hold_live_site, hold_live_sites

logger = logging.getLogger(__name__)

#: How long a MAC address vouches for its host at an address. A scanner that knows no MAC
#: finds the host by the address alone, and an address passes to another machine (DHCP).
#: A day covers every schedule the panel offers but the weekly one: a port scan every hour
#: finds the MAC of last night's full scan. The hour more is the time that scan takes.
MAC_SEEN_WITHIN = timedelta(hours=25)

#: Key in ``Device.discovery_data`` of a device adopted by its address alone: the MACs of
#: other machines that are at that address now. Their rows no longer say where they were
#: when the device was seen, so it is noted here until they are seen somewhere else.
_OTHER_MACS = "other_macs"

#: Key in ``Device.discovery_data``: when somebody last had its controller forget the device.
FORGOTTEN_AT = "forgotten_at"


def _norm_mac(mac: str | None) -> str:
    if not mac:
        return ""
    return mac.replace(":", "").replace("-", "").replace(".", "").upper()


def stored_mac(mac: str) -> str:
    """The MAC as a host's row has it, however it was written: uppercase + colon-separated."""
    bare = _norm_mac(mac)
    if re.fullmatch(r"[0-9A-F]{12}", bare):
        return ":".join(bare[i : i + 2] for i in range(0, 12, 2))
    return mac.upper().replace("-", ":")


def is_mac(mac: str) -> bool:
    """Twelve hex digits, however they are grouped, or six groups without their leading
    zeros, as ``arp`` of macOS writes them."""
    return bool(
        re.fullmatch(r"[0-9A-F]{12}", _norm_mac(mac))
        or re.fullmatch(r"([0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2}", mac)
    )


def is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _bare_mac_column() -> ColumnElement[str]:
    return func.upper(func.translate(Device.mac_address, ":-.", ""))


def device_has_mac(mac: str) -> ColumnElement[bool]:
    """Whether a device has this MAC, however it is written: a module keeps its phone's in
    lower case, a switch says 0011.2233.4455, and the unique index takes each for another."""
    return _bare_mac_column() == _norm_mac(mac)


async def unwanted_since(
    session: AsyncSession, organization_id: UUID, mac_address: str
) -> datetime | None:
    """:func:`unwanted_macs` of one MAC address."""
    return (await unwanted_macs(session, organization_id, [mac_address])).get(mac_address)


async def unwanted_macs(
    session: AsyncSession, organization_id: UUID, mac_addresses: Collection[str]
) -> dict[str, datetime]:
    """When somebody last forgot or deleted a device with one of these MAC addresses, at
    whatever controller; without those nobody did, or that were adopted since. From then on
    it is adopted when a user says so, and by no rule. No index serves this search.

    A record outlives its deletion, so the deleted ones are asked, too: the next discovery
    makes a new one, and a rule took that for a device nobody had seen yet. A record that
    was deleted with its controller (at the same moment) is no word on the device."""
    owner = SimpleNamespace(organization_id=organization_id, is_site_limited=False)
    records = await session.execute(
        select(
            _bare_mac_column().label("mac"),
            Device.adopted_at,
            Device.deleted_at,
            Device.discovery_data[FORGOTTEN_AT].astext.label("forgotten_at"),
            Controller.deleted_at.label("controller_deleted_at"),
        )
        .join(Site, Site.id == Device.site_id)
        .outerjoin(Controller, Controller.id == Device.controller_id)
        .where(
            tenant_filter(Site, owner),  # deleted sites, too
            _bare_mac_column().in_({_norm_mac(mac) for mac in mac_addresses}),
        )
    )
    unwanted: dict[str, datetime] = {}
    adopted: dict[str, datetime] = {}
    for record in records.all():
        said = [datetime.fromisoformat(record.forgotten_at)] if record.forgotten_at else []
        if record.deleted_at and record.deleted_at != record.controller_deleted_at:
            said.append(record.deleted_at)
        for at in said:
            unwanted[record.mac] = max(at, unwanted.get(record.mac, at))
        if at := record.adopted_at:
            adopted[record.mac] = max(at, adopted.get(record.mac, at))
    found: dict[str, datetime] = {}
    for mac in mac_addresses:
        last = unwanted.get(_norm_mac(mac))
        if last and adopted.get(_norm_mac(mac), last) <= last:
            found[mac] = last
    return found


def was_rolled_back(exc: BaseException) -> bool:
    """Whether the database ended this transaction to let another one go on (a deadlock, a
    serialization failure), and surely stored nothing of it."""
    return isinstance(exc, DBAPIError) and getattr(exc.orig, "sqlstate", None) in (
        "40P01",
        "40001",
    )


def no_host_s_fault(exc: BaseException) -> bool:
    """Whether the database is gone, or ended this transaction for another one: what a scan
    found is saved when it is sent again."""
    return was_rolled_back(exc) or (isinstance(exc, DBAPIError) and exc.connection_invalidated)


async def in_one_transaction[T](
    session: AsyncSession,
    work: Callable[[], Awaitable[T]],
    *,
    again: Callable[[BaseException], bool] = no_host_s_fault,
) -> T:
    """Do ``work`` and commit it. A transaction that ended for no fault of its own is done
    once more, all of it: agents up to 1.0.4 and the desktop app never send their hosts
    again. After a lost connection nobody knows whether the commit was made. Hosts can be
    saved twice; what cannot be done twice takes :func:`was_rolled_back` for ``again``. The
    rollback expires every object the session has loaded."""
    try:
        done = await work()
        await session.commit()
        return done
    except DBAPIError as exc:
        if not again(exc):
            raise
        logger.warning("The database ended a transaction with hosts, it is done again")
        if was_rolled_back(exc):
            # After a lost connection they stay: the first try may have been saved, and then
            # the second one finds those devices online.
            session.info.pop(_FOUND_AGAIN, None)
    await session.rollback()
    done = await work()
    await session.commit()
    return done


async def build_known_entity_index(
    session: AsyncSession,
    *,
    organization_id: UUID | None,
    site_id: UUID | None = None,
    allowed_site_ids: list[UUID] | None = None,
) -> dict[str, dict[str, dict[str, Any]]]:
    """Build an index of every IP/MAC FreeSDN already knows about.

    The whole point: an agent scanning the wire shouldn't present a
    MikroTik gateway, a UniFi UDM, or an Omada-managed AP as a brand-new
    "discovered" host when FreeSDN already manages it. This index lets
    the discovered-hosts list tag each row with what we already know.

    Sources:
    - ``core.controllers`` — the controller APPLIANCES themselves
      (MikroTik / UniFi / Omada / OPNsense / OpenWrt / Proxmox /
      Hikvision / FreePBX / Grandstream / …). These have a host IP but
      no MAC, and they are NOT in core.devices — so without this they'd
      always look "discovered".
    - ``core.devices`` — every managed + module-synced device (cameras,
      phones, NVRs, hypervisors, and controller-managed APs/switches all
      sync here). Carries ip + mac. ``controller_id`` tells us whether
      the device came from a controller (so we can say "managed via
      Omada") vs. a standalone adoption.

    Returns ``{"by_ip": {ip: entity}, "by_mac": {normalized_mac: entity}}``
    where entity = ``{kind, name, detail, ip_address, ref_type, ref_id}``.
    ``kind`` is one of ``controller`` | ``controller_device`` | ``device``.
    ``ip_address`` is the one FreeSDN has for it, or None. Where it is not
    the host's, the MAC matched.
    """
    from app.models.core import Controller
    from app.models.devices import Device

    by_ip: dict[str, dict[str, Any]] = {}
    by_mac: dict[str, dict[str, Any]] = {}

    # --- Controllers (appliance hosts) -------------------------------
    cq = (
        select(Controller)
        .join(Site, Controller.site_id == Site.id)
        .where(Controller.deleted_at.is_(None), Site.deleted_at.is_(None))
    )
    if organization_id is not None:
        cq = cq.where(Site.organization_id == organization_id)
    if site_id is not None:
        cq = cq.where(Controller.site_id == site_id)
    # confine the enrichment index to the caller's granted sites so a
    # site-limited viewer cannot learn a sibling-site controller's name/ref id
    # through an IP/MAC collision. None = unrestricted (admin) no-op; empty list
    # = site-limited with no grants -> matches nothing (fail-closed).
    if allowed_site_ids is not None:
        cq = cq.where(Controller.site_id.in_(allowed_site_ids))
    for c in (await session.execute(cq)).scalars().all():
        host = (c.host or "").strip()
        if not host:
            continue
        ctype = str(getattr(c.controller_type, "value", c.controller_type) or "")
        entity: dict[str, Any] = {
            "kind": "controller",
            "name": c.name,
            "detail": f"{ctype} controller" if ctype else "controller",
            "ip_address": host,
            "ref_type": "controller",
            "ref_id": str(c.id),
            "controller_type": ctype,
        }
        # host may be an IP or FQDN; index by IP key (FQDNs simply won't
        # match a discovered IP, which is fine).
        by_ip.setdefault(host, entity)

    # --- Devices (managed + module-synced) ---------------------------
    dq = (
        select(Device)
        .join(Site, Device.site_id == Site.id)
        .where(Device.deleted_at.is_(None), Site.deleted_at.is_(None))
    )
    if organization_id is not None:
        dq = dq.where(Site.organization_id == organization_id)
    if site_id is not None:
        dq = dq.where(Device.site_id == site_id)
    # same per-user site-grant confinement as the controller index above.
    if allowed_site_ids is not None:
        dq = dq.where(Device.site_id.in_(allowed_site_ids))
    for d in (await session.execute(dq)).scalars().all():
        kind = "controller_device" if d.controller_id else "device"
        dtype = str(getattr(d.device_type, "value", d.device_type) or "")
        detail = dtype.replace("_", " ") if dtype else "managed device"
        ip = (d.ip_address or "").strip()
        entity = {
            "kind": kind,
            "name": d.name,
            "detail": detail,
            "ip_address": ip or None,
            "ref_type": "device",
            "ref_id": str(d.id),
            "device_type": dtype,
        }
        mac = _norm_mac(d.mac_address)
        # Devices are higher-signal than controllers when both match an
        # IP, so let them overwrite a controller entry on the same IP.
        if ip:
            by_ip[ip] = entity
        if mac:
            by_mac[mac] = entity

    return {"by_ip": by_ip, "by_mac": by_mac}


def match_known_entity(
    index: dict[str, dict[str, dict[str, Any]]],
    *,
    ip_address: str | None,
    mac_address: str | None,
) -> dict[str, Any] | None:
    """Look up a discovered host against the known-entity index.

    MAC is the stronger key (survives DHCP), checked first; IP is the
    fallback. Returns the entity dict or None when FreeSDN has never
    seen this host.
    """
    mac = _norm_mac(mac_address)
    if mac and mac in index["by_mac"]:
        return index["by_mac"][mac]
    ip = (ip_address or "").strip()
    if ip and ip in index["by_ip"]:
        return index["by_ip"][ip]
    return None


async def resolve_site_for_host(
    session: AsyncSession,
    *,
    organization_id: UUID,
    ip_address: str,
) -> UUID | None:
    """Return the site_id whose `subnets` JSONB contains the host IP.

    A site row's ``subnets`` is a list of {cidr, name, vlan_id, ...}. We
    pull every site in the org (small N — typical orgs have <50 sites)
    and check IP-in-CIDR membership in Python. This avoids a
    JSONB-aware SQL query that PostgreSQL doesn't support natively for
    CIDR containment.

    Returns the first match (sites should not overlap in subnets, but
    if they do we prefer the most-specific match by smallest prefix
    size). Returns None when no site claims the IP — callers should
    fall back to a default ``site_id`` so the discovery still lands
    somewhere.

    Cheap to call per-host inside ``upsert_batch`` (~20 sites × IP-in-CIDR
    each is microseconds). For very large orgs the caller can hoist the
    list-sites query out of the loop.
    """
    try:
        target_ip = ipaddress.ip_address(ip_address)
    except ValueError:
        return None

    result = await session.execute(
        select(Site).where(
            Site.organization_id == organization_id,
            Site.deleted_at.is_(None),
        )
    )
    sites = result.scalars().all()

    best_site: UUID | None = None
    best_prefix = -1  # larger prefix = more specific match
    for site in sites:
        for sub in site.subnets or []:
            cidr = (sub or {}).get("cidr")
            if not cidr:
                continue
            try:
                network = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if target_ip in network and network.prefixlen > best_prefix:
                best_site = site.id
                best_prefix = network.prefixlen
    return best_site


#: Column widths of the text an agent reports. A longer value failed the write, and with
#: it the transaction every other host of the scan is in.
_AGENT_TEXT_WIDTHS = {
    "hostname": 255,
    "vendor": 128,
    "device_type": 64,
    "http_title": 255,
    "http_server": 255,
}


#: Control characters, and lone surrogates. PostgreSQL stores neither a NUL nor a surrogate,
#: in text or in JSONB, and a device's raw banner has them. Tabs and line breaks stay.
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff]")


def plain_from_agent(value: Any) -> Any:
    """What an agent reported, without the characters and numbers a row cannot hold: every
    text and key of it, at any depth. An agent sends what the devices answered it."""
    if isinstance(value, str):
        return _CONTROL.sub("", value)
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {plain_from_agent(str(key)): plain_from_agent(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [plain_from_agent(item) for item in value]
    return value


def _port_numbers(*sources: Any) -> list[int]:
    """The port numbers in what an agent reported: a number, a list of them, or a list of
    objects with a ``port`` (the port scanner's own shape)."""
    ports: set[int] = set()
    for source in sources:
        for entry in source if isinstance(source, list) else [source]:
            port = entry.get("port") if isinstance(entry, dict) else entry
            if isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536:
                ports.add(port)
    return sorted(ports)


def host_from_agent(host: dict[str, Any]) -> dict[str, Any]:
    """A host as the agent's ``ScanResult.to_dict()`` sends it, in the names
    :func:`upsert_batch` reads.

    An agent up to 27.01.0-beta.2 names the scanner ``discovered_by`` and keeps the ports,
    the page title and the server header under ``extra``. The rows read ``discovered_via``,
    ``open_ports``, ``http_title`` and ``http_server``, so all of it was dropped on receipt
    (E350). A name the row knows wins over the agent's own.
    """
    host = plain_from_agent(host)
    out = dict(host)
    raw_extra = host.get("extra")
    extra: dict[str, Any] = raw_extra if isinstance(raw_extra, dict) else {}

    via = host.get("discovered_via") or host.get("discovered_by")
    out["discovered_via"] = [str(v) for v in (via if isinstance(via, list) else [via]) if v]
    out["open_ports"] = _port_numbers(
        host.get("open_ports"),
        extra.get("open_ports"),
        host.get("http_port"),
        host.get("https_port"),
    )
    out["vendor"] = host.get("vendor") or host.get("manufacturer")
    out["http_title"] = host.get("http_title") or extra.get("title")
    out["http_server"] = host.get("http_server") or extra.get("server_header")
    for name, width in _AGENT_TEXT_WIDTHS.items():
        if out.get(name) is not None:
            out[name] = str(out[name])[:width]
    if not isinstance(out.get("services"), dict):
        out["services"] = {}
    if not isinstance(out.get("mdns_services"), list):
        out["mdns_services"] = []
    if not isinstance(out.get("ssdp_info"), dict):
        out["ssdp_info"] = None
    return out


# Fields on DiscoveredHost that we update when a new observation
# arrives. ``discovered_via`` / ``open_ports`` / ``services`` /
# ``mdns_services`` have custom merge semantics handled below.
_REPLACE_IF_PRESENT_FIELDS = (
    "hostname",
    "vendor",
    "device_type",
    "manufacturer_confidence",
    "ssdp_info",
    "http_title",
    "http_server",
    "lldp_chassis_id",
    "lldp_port_id",
    "lldp_system_name",
    "lldp_capabilities",
    "recommended_driver",
)


async def lock_hosts(session: AsyncSession, *which: ColumnElement[bool]) -> None:
    """Lock these hosts, always in the order of their ids: two that lock the same hosts in
    different orders wait for each other until the database ends one of them."""
    await session.execute(
        select(DiscoveredHost.id)
        .where(DiscoveredHost.deleted_at.is_(None), *which)
        .order_by(DiscoveredHost.id)
        .with_for_update()
    )


async def free_hosts_of(session: AsyncSession, *device_ids: UUID) -> None:
    """The hosts that became these devices can be adopted again: the devices are being
    deleted. The hosts of a deleted site stay as they are.

    Call it before the devices are marked: a scan locks the host first and its device after."""
    theirs = (
        DiscoveredHost.adopted_device_id.in_(device_ids),
        DiscoveredHost.site_id.in_(select(Site.id).where(Site.deleted_at.is_(None))),
    )
    await lock_hosts(session, *theirs)
    # Not one that only stands for the address the user adopted: no scan ever found it.
    never_seen = DiscoveredHost.last_seen == DiscoveredHost.adopted_at
    await session.execute(
        update(DiscoveredHost)
        .where(DiscoveredHost.deleted_at.is_(None), never_seen, *theirs)
        .values(deleted_at=datetime.now(UTC))
    )
    await session.execute(
        update(DiscoveredHost)
        .where(DiscoveredHost.deleted_at.is_(None), *theirs)
        .values(is_adopted=False, adopted_device_id=None, adopted_at=None)
    )


def hosts_to_adopt(site_id: UUID, ip_address: str, mac_address: str | None) -> Select[Any]:
    """The hosts the user may mean, the likeliest first: those with the MAC address or, if
    the user saw none, with the address. Then a row without a MAC comes first, and one whose
    MAC was not seen there lately is the row of a machine that had the address before."""
    found = select(DiscoveredHost).where(
        DiscoveredHost.site_id == site_id,
        DiscoveredHost.deleted_at.is_(None),
        DiscoveredHost.is_adopted.is_(False),
    )
    if mac_address:
        return found.where(DiscoveredHost.mac_address == stored_mac(mac_address))
    has_mac = DiscoveredHost.mac_address.is_not(None)
    lately = datetime.now(UTC) - MAC_SEEN_WITHIN
    return found.where(
        DiscoveredHost.ip_address == ip_address,
        or_(~has_mac, DiscoveredHost.last_seen >= lately),
    ).order_by(has_mac, DiscoveredHost.last_seen.desc())


async def mark_adopted(session: AsyncSession, host: DiscoveredHost | None, device: Device) -> None:
    """``host`` is this new device now, and leaves the hosts that can be adopted.

    Without a host, for none was seen at the address lately, the device gets a row that has
    its address alone. What is seen there later is judged by that row; without one no scan
    ever found the device, and it stayed offline for good."""
    now = datetime.now(UTC)
    if host is None:
        organization_id = await session.scalar(
            select(Site.organization_id).where(Site.id == device.site_id, Site.deleted_at.is_(None))
        )
        host = DiscoveredHost(
            site_id=device.site_id,
            organization_id=organization_id,
            ip_address=device.ip_address,
            first_seen=now,
            last_seen=now,
        )
        session.add(host)
    else:
        await _known_by_its_address_again(session, host, device)
    host.is_adopted, host.adopted_device_id, host.adopted_at = True, device.id, now


async def _known_by_its_address_again(
    session: AsyncSession, host: DiscoveredHost, device: Device
) -> None:
    """``host`` is ``device``, the user says. It may have been taken for another one, which
    was adopted by its address alone: that one gets a row for its address."""
    if host.adopted_device_id in (None, device.id):
        return
    other = await session.scalar(
        select(Device).where(
            Device.id == host.adopted_device_id,
            Device.deleted_at.is_(None),
            Device.ip_address.is_not(None),
        )
    )
    if other is not None:
        await mark_adopted(session, None, other)


async def _rows_at(
    session: AsyncSession, site_id: UUID, ip_address: str, mac_address: str | None
) -> tuple[list[DiscoveredHost], dict[UUID, Device]]:
    """The site's rows with this address or this MAC, the one seen last first, and by row id
    the device of those that are one the user has, wherever that was seen last. A device
    deleted since is none: its host may be found again. The rows are locked, so that an
    adoption under way ends first."""
    known = DiscoveredHost.ip_address == ip_address
    if mac_address:
        known = or_(known, DiscoveredHost.mac_address == mac_address)
    result = await session.execute(
        select(DiscoveredHost)
        .where(
            DiscoveredHost.site_id == site_id,
            DiscoveredHost.deleted_at.is_(None),
            known,
        )
        .order_by(DiscoveredHost.last_seen.desc())
        .with_for_update()
    )
    rows = list(result.scalars())
    # Asked for after the lock: one statement for both does not see the device of an
    # adoption that it had to wait for.
    links = {row.id: row.adopted_device_id for row in rows}
    linked = [link for link in links.values() if link]
    if not linked:
        return rows, {}
    found = await session.scalars(
        select(Device).where(Device.id.in_(linked), Device.deleted_at.is_(None))
    )
    devices = {device.id: device for device in found}
    return rows, {row: devices[link] for row, link in links.items() if link in devices}


def _asked(discovered_via: list[str] | None) -> bool:
    """Whether a host was only heard asking for its address over DHCP: another machine may
    have it."""
    return discovered_via == ["dhcp"]


async def _lock_device(session: AsyncSession, device: Device) -> None:
    """Read again, locked, what every scan writes to ``device``. ``discovery_data`` is written
    as a whole: what another transaction had put into it since this one read the device was
    lost."""
    await session.flush()
    seen = ["discovery_data", "last_seen", "status"]
    await session.refresh(device, seen, with_for_update={"key_share": True})


def _only_asked(row: DiscoveredHost) -> bool:
    """Whether the host only ever asked for its address: it may never have had it."""
    return _asked(row.discovered_via)


def _at_one_time(host: DiscoveredHost, row: DiscoveredHost) -> bool:
    """Whether ``host`` was seen in the time in which ``row`` was."""
    return host.last_seen >= row.first_seen and host.first_seen <= row.last_seen


def _was_elsewhere(host: DiscoveredHost, row: DiscoveredHost) -> bool:
    """Whether ``host`` was seen at another address while ``row`` was seen at its own, so
    that they are two machines. One whose address changed to this one was last seen there
    before ``row`` was first seen, and one that left this address and comes back was first
    seen there after ``row`` was last seen."""
    return host.ip_address != row.ip_address and not _only_asked(host) and _at_one_time(host, row)


def _is_another_device(
    host: DiscoveredHost, its_device: Device | None, row: DiscoveredHost, device: Device
) -> bool:
    """Whether ``host`` is a device the user has beside ``device``, the one of ``row``. Two
    rows that were seen at one address at one time are one host: the user adopted the one
    and the site's automatic adoption the other."""
    if its_device is None or its_device.id == device.id:
        return False
    return host.ip_address != row.ip_address or not _at_one_time(host, row)


def _is_this_device(
    row: DiscoveredHost,
    device: Device,
    mac_address: str | None,
    here: list[DiscoveredHost],
    holder: DiscoveredHost | None,
    *,
    its_device: Device | None,
    lately: datetime,
    answered: bool,
) -> bool:
    """Whether the host seen at the address of ``row`` may be ``device``, which the user
    adopted by that address alone.

    An address passes to another machine, and a repeater answers for many. Such a machine
    must not get the user's device, with its name and its history. That needs evidence: a
    device that was not seen for long is still the device when it comes back, and refused
    its own MAC it is lost. ``here`` are the rows at the address; ``holder`` is the row with
    the MAC that was seen or, if none was, the MAC seen there last, and ``its_device`` the
    device of that row. ``answered`` is False when the host only asked for the address."""
    mac = mac_address or (holder.mac_address if holder else None)
    if mac and device.mac_address:
        return _norm_mac(device.mac_address) == _norm_mac(mac)

    before = device.discovery_data or {}
    data = {key: value for key, value in before.items() if key != _OTHER_MACS}
    # One that is seen somewhere else by now is judged by its row again.
    noted = before.get(_OTHER_MACS) or []
    others = [other.mac_address for other in here if other.mac_address in noted]
    if holder and (
        _was_elsewhere(holder, row) or _is_another_device(holder, its_device, row, device)
    ):
        others.append(mac)
    if mac is None:
        # Another machine has the address until it is seen somewhere else, or the device's
        # own MAC is seen here. That no scan named it lately does not say that it left.
        own = not others
    elif mac in others:
        own = False
    elif not mac_address:
        own = True
    else:
        # Of two that are not known from elsewhere, nobody can tell which one is the device.
        own = answered and not any(
            other.mac_address not in (None, mac, *others)
            and other.last_seen >= lately
            and not _only_asked(other)
            for other in here
        )
        if own:
            others = []  # The device has its MAC now: every other one is another machine
    if others:
        data[_OTHER_MACS] = others
    if answered and data != before:
        device.discovery_data = data
    return own


def _take_over(row: DiscoveredHost, double: DiscoveredHost, now: datetime) -> None:
    """``double`` is the same host as ``row``: what only it knows goes to ``row``."""
    for field in _REPLACE_IF_PRESENT_FIELDS:
        if getattr(row, field) in (None, "", "unknown"):
            setattr(row, field, getattr(double, field))
    for field in ("discovered_via", "open_ports", "mdns_services", "likely_device_types"):
        both = [*(getattr(row, field) or []), *(getattr(double, field) or [])]
        setattr(row, field, list(dict.fromkeys(both)))
    row.open_ports = sorted(row.open_ports)
    row.services = {**(double.services or {}), **(row.services or {})}
    row.first_seen = min(row.first_seen, double.first_seen)
    double.deleted_at = now


async def make_host_the_device(session: AsyncSession, host: DiscoveredHost, device: Device) -> None:
    """The user says that ``host`` is ``device``, which they have already: the device gets
    the host's MAC address, and its address if it has another one now. What it was taken for
    until now is another machine, which can be adopted, or this same one when only its
    address was known."""
    now = datetime.now(UTC)
    await _known_by_its_address_again(session, host, device)
    rows = await session.scalars(
        select(DiscoveredHost).where(
            DiscoveredHost.adopted_device_id == device.id,
            DiscoveredHost.id != host.id,
            DiscoveredHost.deleted_at.is_(None),
        )
    )
    for row in rows:
        if row.mac_address:
            row.is_adopted, row.adopted_device_id, row.adopted_at = False, None, None
        else:
            _take_over(host, row, now)
    host.is_adopted, host.adopted_device_id, host.adopted_at = True, device.id, now
    if host.mac_address:
        device.mac_address = host.mac_address
    device.ip_address = host.ip_address
    await _lock_device(session, device)
    data = device.discovery_data or {}
    device.discovery_data = {key: value for key, value in data.items() if key != _OTHER_MACS}
    await session.flush()


async def hold_device(session: AsyncSession, device: Device, ip_address: str) -> bool:
    """Hold ``device`` until the save, to give it this address, and read it again: another
    correction or its deletion may have ended meanwhile. False if it is deleted. Its hosts
    and those at the address first, as every scan takes them."""
    await lock_hosts(
        session,
        DiscoveredHost.site_id == device.site_id,
        or_(DiscoveredHost.adopted_device_id == device.id, DiscoveredHost.ip_address == ip_address),
    )
    fresh = ["ip_address", "mac_address", "controller_id", "external_id", "deleted_at"]
    await session.refresh(device, fresh, with_for_update=True)
    return device.deleted_at is None


async def move_device(session: AsyncSession, device: Device, ip_address: str) -> list[str]:
    """The user says that ``device``, held by :func:`hold_device`, has this address now. A
    host that stands for its old address stands for the new one, or the next machine at the
    old one would be taken for the device. Without the MAC that was seen at the old one: it
    is learned again where it is seen now, at the new address or as another host's.

    Returns the names of the other devices of the site that have the address: if there are
    any, nothing is changed."""
    now = datetime.now(UTC)
    others = list(
        await session.scalars(
            select(Device.name)
            .where(
                Device.site_id == device.site_id,
                Device.ip_address == ip_address,
                Device.id != device.id,
                Device.deleted_at.is_(None),
            )
            .order_by(Device.name)
        )
    )
    if others:
        return others
    device.ip_address = ip_address
    rows = list(
        await session.scalars(
            select(DiscoveredHost)
            .where(
                DiscoveredHost.site_id == device.site_id,
                DiscoveredHost.deleted_at.is_(None),
                or_(
                    DiscoveredHost.adopted_device_id == device.id,
                    and_(
                        DiscoveredHost.ip_address == ip_address,
                        DiscoveredHost.mac_address.is_(None),
                        DiscoveredHost.adopted_device_id.is_(None),
                    ),
                ),
            )
            # The device's own come first, and of those the one that is there already
            .order_by(
                DiscoveredHost.adopted_device_id.is_(None),
                DiscoveredHost.ip_address != ip_address,
                DiscoveredHost.last_seen.desc(),
            )
        )
    )
    # Not the one with its other address, of IPv6 when this one is of IPv4.
    rows = [
        row
        for row in rows
        if not row.mac_address or _is_elsewhere(device, row.mac_address, row.ip_address) is not None
    ]
    if rows:
        host, *doubles = rows
        if host.ip_address != ip_address:
            host.ip_address, host.mac_address = ip_address, None
        host.is_adopted, host.adopted_device_id = True, device.id
        host.adopted_at = host.adopted_at or now
        for double in doubles:
            _take_over(host, double, now)
    else:
        await mark_adopted(session, None, device)
    await session.flush()
    return []


def _is_elsewhere(device: Device, mac_address: str, ip_address: str) -> bool | None:
    """Whether the MAC address of the device's host was seen at another address than the
    device has. None if one is of IPv4 and the other of IPv6: a device has both.

    That host can be adopted then, with the user's word that it is this device. No scan gives
    the device that address: a router has its MAC in every network, and a repeater answers
    for the machines behind it. If the device was adopted by its address alone, the MAC that
    was seen there proves nothing: the host may be another machine, and be adopted as one.
    A controller or a module says itself where its device is."""
    if device.controller_id is not None or device.external_id is not None:
        return False
    if device.mac_address and _norm_mac(device.mac_address) != _norm_mac(mac_address):
        return False
    try:
        known = ipaddress.ip_address(device.ip_address or "")
        seen = ipaddress.ip_address(ip_address)
    except ValueError:
        return False  # The user entered a name, or no address
    return known != seen if known.version == seen.version else None


async def upsert_discovered_host(
    session: AsyncSession,
    *,
    site_id: UUID,
    organization_id: UUID,
    ip_address: str,
    mac_address: str | None = None,
    hostname: str | None = None,
    vendor: str | None = None,
    device_type: str | None = None,
    manufacturer_confidence: int | None = None,
    discovered_by_agent_id: UUID | None = None,
    discovered_via: list[str] | None = None,
    open_ports: list[int] | None = None,
    services: dict[str, Any] | None = None,
    mdns_services: list[str] | None = None,
    ssdp_info: dict[str, Any] | None = None,
    http_title: str | None = None,
    http_server: str | None = None,
    lldp_chassis_id: str | None = None,
    lldp_port_id: str | None = None,
    lldp_system_name: str | None = None,
    lldp_capabilities: list[str] | None = None,
    likely_device_types: list[str] | None = None,
    recommended_driver: str | None = None,
    seen_at: datetime | None = None,
    schedule_id: UUID | None = None,
) -> DiscoveredHost:
    """Upsert a single discovered host. ``schedule_id``: the scheduled scan that found it.

    Returns the (possibly new) DiscoveredHost row. Does NOT commit —
    caller is responsible for committing the transaction so the upsert
    can be part of a batch. The hosts of one scan have one ``seen_at``:
    they were there at the same time. It is long ago when the agent held
    its report: what was seen since then stays.
    """
    now = seen_at or datetime.now(UTC)

    if mac_address:
        mac_address = stored_mac(mac_address)
    rows, adopted = await _rows_at(session, site_id, ip_address, mac_address)

    # The rows of this host: the one with its MAC, and those with only its address.
    lately = now - MAC_SEEN_WITHIN
    here = [row for row in rows if row.ip_address == ip_address]
    if mac_address:
        same = [row for row in rows if row.mac_address == mac_address]
    else:
        # Only the scanners that read the ARP table know a MAC, and a port or web scan of the
        # same host made a second row for it (E351). Of several MACs with the address, the
        # one seen last has it now. A MAC not seen there lately says nothing: this may be the
        # machine that has the address now, and its ports would go to the old one, which
        # would count as online again.
        same = [row for row in here if row.mac_address and row.last_seen >= lately][:1]
    holder = same[0] if same else None
    answered = not _asked(discovered_via)
    asked_elsewhere = bool(
        not answered and holder and holder.ip_address != ip_address and not _only_asked(holder)
    )
    if holder and asked_elsewhere:
        # A DHCP client asks for the address it had in its last network, too. It is known
        # where it was seen, and this says nothing about who has the address it asks for.
        ip_address, here = holder.ip_address, []
    its_device = adopted.get(holder.id) if holder else None
    for row in here:
        if row.mac_address:
            continue
        device = adopted.get(row.id)
        if device is not None:
            await _lock_device(session, device)
        if device is None or _is_this_device(
            row,
            device,
            mac_address,
            here,
            holder,
            its_device=its_device,
            lately=lately,
            answered=answered,
        ):
            same.append(row)

    # The row of the user's device comes first: any other one left that device without a
    # sighting, and offline after half an hour.
    kept = [row for row in same if row.id in adopted]
    existing: DiscoveredHost | None = None
    if kept:
        existing = kept[0]
    elif mac_address:
        existing = same[0] if same else None
    else:
        existing = max(same, key=lambda row: row.last_seen, default=None)

    if existing is None and not mac_address:
        # The device with this address was not seen for long, and what answers there is not
        # known to be it. A row of its own would be no use: the address is taken.
        # The host of a device that has another address says nothing about this one.
        gone = next((row for row in rows if row.id in adopted and row.is_adopted), None)
        if gone is not None:
            return gone

    if existing is not None and existing.id not in adopted:
        # Its device was deleted by a version that left the host adopted (E619).
        existing.is_adopted, existing.adopted_device_id, existing.adopted_at = False, None, None

    if existing is not None and mac_address:
        if kept:
            for double in same:
                if double.id not in adopted:
                    _take_over(existing, double, now)
            await session.flush()  # Its MAC is free before another row takes it
        existing.mac_address = mac_address  # A row with only the address has it from now on

    if existing is None:
        # Fresh discovery
        row = DiscoveredHost(
            site_id=site_id,
            organization_id=organization_id,
            ip_address=ip_address,
            mac_address=mac_address,
            hostname=hostname,
            vendor=vendor,
            device_type=device_type,
            manufacturer_confidence=manufacturer_confidence,
            discovered_by_agent_id=discovered_by_agent_id,
            discovered_via=list(dict.fromkeys(discovered_via or [])),  # dedup
            open_ports=sorted(set(open_ports or [])),
            services=dict(services or {}),
            mdns_services=list(dict.fromkeys(mdns_services or [])),
            ssdp_info=ssdp_info,
            http_title=http_title,
            http_server=http_server,
            lldp_chassis_id=lldp_chassis_id,
            lldp_port_id=lldp_port_id,
            lldp_system_name=lldp_system_name,
            lldp_capabilities=lldp_capabilities,
            likely_device_types=list(dict.fromkeys(likely_device_types or [])),
            recommended_driver=recommended_driver,
            first_seen=now,
            last_seen=now,
        )
        session.add(row)
        # Flush so the caller can read row.id without re-querying.
        await session.flush()
        return row

    # Merge into existing row
    latest = now >= existing.last_seen
    device = adopted.get(existing.id)
    if device and mac_address and answered and latest:
        elsewhere = _is_elsewhere(device, mac_address, ip_address)
        if elsewhere and existing.is_adopted and existing.last_seen == now:
            # This scan found it at the device's address as well: it has several.
            ip_address = existing.ip_address
        elif elsewhere is not None:
            # Among the hosts that can be adopted while it is elsewhere, and still linked:
            # the device is there, whatever its address is.
            existing.is_adopted = not elsewhere
    # ip_address: latest observation wins (helps when DHCP leases roll)
    if ip_address and existing.ip_address != ip_address and latest:
        existing.ip_address = ip_address

    # Simple "replace if non-None" fields
    for field in _REPLACE_IF_PRESENT_FIELDS:
        new_val = locals().get(field)
        if field == "device_type" and new_val == "unknown" and existing.device_type:
            continue  # a scanner that cannot tell takes nothing back (E351)
        if not latest and getattr(existing, field) not in (None, "", "unknown"):
            continue  # a report the agent held: what was seen since then stays
        if new_val is not None and new_val != "":
            setattr(existing, field, new_val)

    # Multi-value merges
    if discovered_via:
        merged = list(dict.fromkeys((existing.discovered_via or []) + list(discovered_via)))
        existing.discovered_via = merged
    if open_ports:
        merged_ports = sorted(set((existing.open_ports or []) + list(open_ports)))
        existing.open_ports = merged_ports
    if services:
        known = existing.services or {}
        existing.services = {**known, **services} if latest else {**services, **known}
    if mdns_services:
        merged_mdns = list(dict.fromkeys((existing.mdns_services or []) + list(mdns_services)))
        existing.mdns_services = merged_mdns
    if likely_device_types:
        merged_dts = list(
            dict.fromkeys((existing.likely_device_types or []) + list(likely_device_types))
        )
        existing.likely_device_types = merged_dts

    # Source attribution: keep the most-recent agent that saw the host.
    if discovered_by_agent_id is not None and (latest or existing.discovered_by_agent_id is None):
        existing.discovered_by_agent_id = discovered_by_agent_id

    # Without its MAC the host was only taken for this row: were the time to advance, one
    # port scan a day would keep the MAC of a machine that is long gone. Nor was it seen at
    # its address when it asked for another one.
    if not existing.mac_address or (mac_address and not asked_elsewhere):
        existing.last_seen = max(existing.last_seen, now)
    existing.updated_at = datetime.now(UTC)

    # Agent-observation heartbeat for adopted standalone devices.
    # A device adopted from agent discovery has no controller to poll
    # it, so the controller-sync task never touches it and it would
    # rot to OFFLINE after the stale window. Instead, every time the
    # agent re-observes the host we bump the linked Device's last_seen
    # and keep it ONLINE — agent observation IS the liveness signal
    # for controller-less devices. Controller-managed devices are left
    # alone (their controller_id != None) so the controller stays the
    # authority for those.
    # Automatic adoption may have made a second device of one host: both were seen.
    for row in kept:
        if not row.mac_address:
            row.last_seen = max(row.last_seen, now)
        if row.adopted_device_id is not None:
            await _touch_adopted_device_liveness(
                session,
                row.adopted_device_id,
                now,
                scan=(discovered_by_agent_id, schedule_id),
            )

    await session.flush()
    return existing


async def _touch_adopted_device_liveness(
    session: AsyncSession,
    device_id: UUID,
    now: datetime,
    *,
    scan: tuple[UUID | None, UUID | None] = (None, None),
) -> None:
    """Bump last_seen + flip ONLINE for an agent-tracked managed device that a scan found
    at ``now``. Nothing of it when a scan since then did not find the device.

    Only acts on devices WITHOUT a controller — those are the ones the
    controller-sync task can't reach. A device that has a controller
    keeps the controller as its liveness authority and is left
    untouched here. Status transitions ADOPTING/OFFLINE/UNKNOWN →
    ONLINE; we never downgrade a device that's already in some other
    deliberate state (e.g. MAINTENANCE).

    ``scan``: the agent, and the schedule whose run found the device. Kept on the device:
    that scan is known to find it, so runs of it that do not say that the device is gone
    (``app/services/scan_sightings.py``).
    """
    dev = (
        await session.execute(
            select(Device).where(
                Device.id == device_id,
                Device.deleted_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if dev is None or dev.controller_id is not None:
        return

    await _lock_device(session, dev)
    if missed_since(dev, now):
        return
    dev.last_seen = max(dev.last_seen or now, now)
    await note_found(session, dev, now, scan)
    if datetime.now(UTC) - now > UNSEEN_FOR:
        return  # That long ago it says nothing of today
    if dev.status == DeviceStatus.OFFLINE:
        session.info.setdefault(_FOUND_AGAIN, set()).add(dev.id)
    if dev.status in (
        DeviceStatus.ADOPTING,
        DeviceStatus.OFFLINE,
        DeviceStatus.UNKNOWN,
        DeviceStatus.PROVISIONING,
    ):
        dev.status = DeviceStatus.ONLINE


#: In ``session.info``: the offline devices that a scan being saved found again.
_FOUND_AGAIN = "devices_found_again"


async def announce_found_again(session: AsyncSession) -> None:
    """Announce each offline device that the saved scan found again, as the stale sweep
    announced that it went offline. Call it after the commit; a failure is only logged."""
    ids = session.info.pop(_FOUND_AGAIN, None)
    if not ids:
        return
    try:
        back = await session.execute(
            select(Device.id, Device.name, Device.device_type, Device.site_id, Site.organization_id)
            .join(Site, Device.site_id == Site.id)
            .where(
                Device.id.in_(ids),
                Device.status == DeviceStatus.ONLINE,
                Device.deleted_at.is_(None),
            )
        )
        for row in back.all():
            await publish_device_event(
                EventType.DEVICE_STATUS_CHANGED,
                device_id=str(row.id),
                data={
                    "name": row.name,
                    "old_status": DeviceStatus.OFFLINE,
                    "new_status": DeviceStatus.ONLINE,
                    "reason": "found by a scan",
                },
                device_type=row.device_type,
                controller_id=None,
                site_id=str(row.site_id),
                organization_id=str(row.organization_id),
            )
    except Exception as exc:  # noqa: BLE001 - the scan is saved all the same
        logger.warning("Devices found again were not announced (%s)", type(exc).__name__)


async def upsert_batch(
    session: AsyncSession,
    *,
    site_id: UUID,
    organization_id: UUID,
    discovered_by_agent_id: UUID | None,
    hosts: list[dict[str, Any]],
    auto_route: bool = True,
    allowed_site_ids: set[UUID] | None = None,
    schedule_id: UUID | None = None,
    seen_at: datetime | None = None,
) -> dict[str, Any]:
    """Upsert many hosts in one transaction. ``schedule_id``: the scheduled scan that
    found them. ``seen_at``: when, for a report that may come late.

    ``hosts`` is a list of dicts using the same key names as the
    ``upsert_discovered_host`` kwargs. Returns a summary dict:
    ``{"created": N, "updated": M, "skipped": K, "routed": {site_id: count}}``.

    When ``auto_route`` is True (default), every host's IP is checked
    against every site in the org's ``subnets`` field. If a site claims
    the IP, the row lands there instead of the request's ``site_id``.
    Hosts whose IP doesn't match any site's subnets fall back to the
    request ``site_id`` (treated as the default bucket).

    A row is skipped if ip_address is missing or is no IP address; a MAC address that is
    none is left out.

    Why auto-route exists: the agent's "current site" picker in the GUI
    is a user choice, but the agent is physically on one subnet. An
    operator scanning from a Site A machine with Site B selected used
    to pollute Site B's discovered_hosts. With
    routing on, each host lands in the site whose subnet contains it.
    """
    created = 0
    updated = 0
    skipped = 0
    routed: dict[str, int] = {}

    # Hoist the site list query out of the per-host loop. Build a
    # (network, site_id) list once.
    site_cidrs: list[tuple[ipaddress._BaseNetwork, UUID]] = []
    adopting: set[UUID] = set()
    if auto_route:
        _site_stmt = select(Site).where(
            Site.organization_id == organization_id,
            Site.deleted_at.is_(None),
        )
        if allowed_site_ids is not None:
            # a site-limited caller's auto-routing may only
            # land hosts in their granted sites. Non-matching IPs fall back to
            # the (already grant-checked) request ``site_id``, so a sibling-site
            # subnet can never claim a write.
            _site_stmt = _site_stmt.where(Site.id.in_(allowed_site_ids))
        site_rows = (await session.execute(_site_stmt)).scalars().all()
        for site in site_rows:
            if (site.settings or {}).get("auto_adopt_known_vendors"):
                adopting.add(site.id)
            for sub in site.subnets or []:
                cidr = (sub or {}).get("cidr")
                if not cidr:
                    continue
                try:
                    network = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    continue
                site_cidrs.append((network, site.id))
        # Sort by descending prefix so the most-specific match wins.
        site_cidrs.sort(key=lambda t: -t[0].prefixlen)

    def _resolve_target_site(ip: str) -> UUID:
        if not auto_route:
            return site_id
        try:
            target = ipaddress.ip_address(ip)
        except ValueError:
            return site_id
        for network, sid in site_cidrs:
            if target in network:
                return sid
        return site_id  # default bucket

    read: list[tuple[str, str | None, UUID, dict[str, Any]]] = []
    for raw in hosts:
        try:
            h = host_from_agent(raw)
            ip = h.get("ip_address") or h.get("ip")
            if not isinstance(ip, str) or not is_address(ip):
                skipped += 1
                continue

            # Allow either 'mac_address' or 'mac' key shape from the agent.
            mac = h.get("mac_address") or h.get("mac")
            mac = mac if isinstance(mac, str) and is_mac(mac) else None

            # Resolve the target site (subnet-claim wins, else fallback)
            read.append((ip, stored_mac(mac) if mac else None, _resolve_target_site(ip), h))
        except Exception:
            logger.exception("Failed to read a discovered host")
            skipped += 1

    # Every scan takes the hosts in one order, those it knows and those that are new. Two
    # that found the same hosts waited for each other's rows, and one lost what it found.
    # At one address the sighting with a MAC comes first: it says who has the address now.
    read.sort(key=lambda host: (host[0], host[1] is None))
    ips = list({ip for ip, _mac, _site, _host in read})
    macs = list({mac for _ip, mac, _site, _host in read if mac})
    known = (
        DiscoveredHost.site_id.in_({site for _ip, _mac, site, _host in read}),
        or_(
            DiscoveredHost.ip_address == any_(literal(ips, ARRAY(String))),
            DiscoveredHost.mac_address == any_(literal(macs, ARRAY(String))),
        ),
    )
    # An automatic adoption needs its site, which the other jobs take before the devices.
    await hold_live_sites(session, adopting & {site for _ip, _mac, site, _host in read})
    await lock_hosts(session, *known)
    # Then the devices that some of them are, in the order of their IDs like every job that
    # writes devices. One by one in the order of the addresses, a restore or a status pass
    # could hold one of them and wait for another (E1797).
    # One with a controller is written only where its host has no MAC address yet: an adoption
    # holds it for as long as its controller takes to answer.
    linked = select(DiscoveredHost.adopted_device_id).where(
        DiscoveredHost.deleted_at.is_(None), *known
    )
    unnamed = linked.where(DiscoveredHost.mac_address.is_(None))
    await session.execute(
        select(Device.id)
        .where(
            Device.id.in_(linked),
            Device.deleted_at.is_(None),
            or_(Device.controller_id.is_(None), Device.id.in_(unnamed)),
        )
        .order_by(Device.id)
        .with_for_update(key_share=True)
    )

    now = seen_at or datetime.now(UTC)
    new: set[UUID] = set()
    stored: dict[UUID, list[dict[str, Any]]] = {}
    for ip, mac, target_site, h in read:
        try:
            # Discovery-via list normalization: agent may send
            # ``discovered_via`` as a single string or list.
            via = h.get("discovered_via")
            if isinstance(via, str):
                via = [via]

            # A savepoint for each host. What the database refuses of one ended the whole
            # transaction: every host after it failed, and so did the commit.
            async with session.begin_nested():
                row = await upsert_discovered_host(
                    session,
                    site_id=target_site,
                    organization_id=organization_id,
                    ip_address=ip,
                    mac_address=mac,
                    hostname=h.get("hostname"),
                    vendor=h.get("vendor"),
                    device_type=h.get("device_type"),
                    manufacturer_confidence=h.get("vendor_confidence")
                    or h.get("manufacturer_confidence"),
                    discovered_by_agent_id=discovered_by_agent_id,
                    discovered_via=via,
                    open_ports=h.get("open_ports") or [],
                    services=h.get("services") or {},
                    mdns_services=h.get("mdns_services") or [],
                    ssdp_info=h.get("ssdp_info"),
                    http_title=h.get("http_title"),
                    http_server=h.get("http_server"),
                    lldp_chassis_id=h.get("lldp_chassis_id"),
                    lldp_port_id=h.get("lldp_port_id"),
                    lldp_system_name=h.get("lldp_system_name"),
                    lldp_capabilities=h.get("lldp_capabilities"),
                    likely_device_types=h.get("likely_device_types") or [],
                    recommended_driver=h.get("recommended_driver"),
                    seen_at=now,
                    schedule_id=schedule_id,
                )
            # A new row was first seen now. A look-up of its own disagreed with the row the
            # upsert chose: a host without a MAC counted as new each time.
            if row.first_seen == now and row.id not in new:
                new.add(row.id)
                created += 1
            else:
                updated += 1
            sid_str = str(target_site)
            routed[sid_str] = routed.get(sid_str, 0) + 1
            stored.setdefault(target_site, []).append(h)
        except Exception as exc:
            if no_host_s_fault(exc):
                raise
            logger.exception(
                "Failed to upsert discovered host (ip=%s, mac=%s)",
                ip,
                mac,
            )
            skipped += 1

    summary: dict[str, Any] = {
        "created": created,
        "updated": updated,
        "skipped": skipped,
        "routed": routed,
    }

    # Opt-in auto-adopt: when a site has ``settings.auto_adopt_known_vendors``
    # set, every freshly-upserted discovery whose recommended_driver +
    # vendor + MAC clear the confidence bar is promoted directly into
    # devices.devices; the others stay in the discovered queue for manual
    # review. No scanner sends a driver and a confidence yet, so a scan
    # promotes none (E524).
    #
    # Each host in the site its row is in. With the agent's site for all of them, a host
    # that belongs to another one got a device in the wrong site, not linked to its row.
    #
    # An agent speaks for its own site only: what it finds in the subnet of another one waits
    # there for a person. Its key alone was enough for a device in any site (E1551).
    for row_site, found in stored.items():
        if discovered_by_agent_id is not None and row_site != site_id:
            continue
        try:
            async with session.begin_nested():
                promoted = await _maybe_auto_adopt_for_site(
                    session,
                    site_id=row_site,
                    organization_id=organization_id,
                    hosts=found,
                )
            if promoted:
                summary["auto_adopted"] = summary.get("auto_adopted", 0) + promoted
        except Exception as exc:
            if no_host_s_fault(exc):
                raise
            logger.exception(
                "auto-adopt path failed for site %s: continuing without it",
                row_site,
            )

    return summary


#: The confidence a host needs to be adopted without being asked for, of 100.
_AUTO_ADOPT_CONFIDENCE = 70.0


def _auto_adopt_limit(settings: dict[str, Any]) -> float:
    """A site's ``auto_adopt_min_confidence`` on the scale a host's confidence has, 0 to
    100. The setting is stored as 0.0 to 1.0; compared as it is, any host with a
    confidence of 1 of 100 passed it (E524)."""
    try:
        limit = float(settings.get("auto_adopt_min_confidence", _AUTO_ADOPT_CONFIDENCE))
    except (TypeError, ValueError):
        return _AUTO_ADOPT_CONFIDENCE
    return limit * 100 if limit <= 1 else limit


async def _maybe_auto_adopt_for_site(
    session: AsyncSession,
    *,
    site_id: UUID,
    organization_id: UUID,
    hosts: list[dict[str, Any]],
) -> int:
    """Promote high-confidence discoveries to managed devices.

    No-op when the site's ``settings.auto_adopt_known_vendors`` is
    falsy (default). Neither the agent nor the server's scanner sends a recommended
    driver or a confidence, so a scan promotes nothing yet; only a caller of the
    discovered-hosts API that sends both does (E524). Each host is checked for:
    - MAC address present (required for device dedup)
    - ``recommended_driver`` is not None / not "generic"
    - vendor_confidence (or manufacturer_confidence), 0 to 100, at or over the site's
      ``auto_adopt_min_confidence`` (:func:`_auto_adopt_limit`)
    - No existing ``devices.devices`` row with the same MAC at this site
    - Nobody forgot or deleted a device with this MAC (:func:`unwanted_since`)
    - The organization's quota has room for one more device (E1248)

    Devices land in ``status=ADOPTING`` (the same state the bulk-adopt
    endpoint uses), which the controller-sync task will resolve to
    online/offline on the next pass. ``adopted_by`` is left NULL since
    no human triggered it — audit logs key off ``discovery_method=
    "auto_adopt"`` for these rows.
    """
    from app.models.core import Site
    from app.models.devices import Device, DeviceStatus, DiscoveredHost
    from app.services.organization import OrganizationService

    site_row = (
        await session.execute(
            select(Site).where(
                Site.id == site_id,
                Site.deleted_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if site_row is None:
        return 0

    settings = site_row.settings or {}
    if not settings.get("auto_adopt_known_vendors"):
        return 0

    min_conf = _auto_adopt_limit(settings)
    promoted = 0

    for h in hosts:
        mac = h.get("mac_address") or h.get("mac")
        if not mac:
            continue
        recommended = h.get("recommended_driver")
        if not recommended or recommended == "generic":
            continue
        conf = h.get("vendor_confidence") or h.get("manufacturer_confidence") or 0.0
        try:
            conf = float(conf)
        except (TypeError, ValueError):
            conf = 0.0
        if conf < min_conf:
            continue

        mac_norm = stored_mac(mac)
        ip = h.get("ip_address") or h.get("ip")
        if not ip:
            continue

        # Skip if already adopted within THIS org. We don't dedup
        # globally because a MAC can legitimately appear in multiple
        # tenants (different physical devices in different orgs that
        # happen to share an OUI-vendor pattern), and the test
        # fixtures rely on per-org isolation.
        #
        # The row may be a device already that has no MAC: adopted by its address, its MAC
        # seen only now. A second device took the row from it.
        from app.models.core import Site as _SiteAlias

        of_the_row = select(DiscoveredHost.adopted_device_id).where(
            DiscoveredHost.site_id == site_id,
            DiscoveredHost.mac_address == mac_norm,
            DiscoveredHost.deleted_at.is_(None),
        )

        dup = await session.execute(
            select(Device.id)
            .join(_SiteAlias, Device.site_id == _SiteAlias.id)
            .where(
                or_(device_has_mac(mac_norm), Device.id.in_(of_the_row)),
                Device.deleted_at.is_(None),
                _SiteAlias.organization_id == organization_id,
            )
            .limit(1)
        )
        if dup.scalar_one_or_none() is not None:
            continue
        if await unwanted_since(session, organization_id, mac_norm) is not None:
            continue  # a user deleted it: only a user adopts it again
        if not await OrganizationService(session).check_quota(organization_id, "devices"):
            logger.warning(
                "Auto-adopt: %s and what follows it stay in the queue, the organization has as "
                "many devices as its quota allows",
                ip,
            )
            break

        await hold_live_site(session, site_id)
        now = datetime.now(UTC)
        # Land standalone agent-adopted devices ONLINE, not ADOPTING.
        # The agent literally just observed this host, so it IS online.
        # ADOPTING implies a controller handshake in progress — there's
        # no controller here, so that state would never resolve and the
        # device would look permanently stuck. last_seen is set so the
        # stale-detection task has a baseline to age against.
        device = Device(
            name=h.get("hostname") or f"auto-{ip}",
            ip_address=ip,
            mac_address=mac_norm,
            device_type=normalize_device_type(h.get("device_type")),
            site_id=site_id,
            driver_id=recommended,
            status=DeviceStatus.ONLINE,
            last_seen=now,
            is_adopted=True,
            adopted_at=now,
            adopted_by=None,
            manufacturer=h.get("vendor"),
            discovery_method="auto_adopt",
        )
        try:
            async with session.begin_nested():
                session.add(device)
                await session.flush()
        except IntegrityError:
            # Another organization's device holds this MAC (uq_devices_mac_alive covers
            # them all): this host stays in the queue, the others go on.
            logger.warning("Auto-adopt: %s is not adopted, its MAC is already in use", ip)
            continue

        # Close the loop on the discovered_host row so the UI shows
        # "adopted" + links to the managed device.
        dh_row = (
            await session.execute(
                select(DiscoveredHost)
                .where(
                    DiscoveredHost.site_id == site_id,
                    DiscoveredHost.mac_address == mac_norm,
                    DiscoveredHost.deleted_at.is_(None),
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        if dh_row is not None:
            dh_row.is_adopted = True
            dh_row.adopted_device_id = device.id
            dh_row.adopted_at = now

        promoted += 1

    if promoted:
        logger.info(
            "Auto-adopted %d discovered host(s) for site %s",
            promoted,
            site_id,
        )
    return promoted
