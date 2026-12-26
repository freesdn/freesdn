# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Service for upserting LLDP/CDP topology edges from the agent.

Pairs with ``devices.topology_edges`` (migration 022) and the WS
``topology_update`` handler registered in
``services/remote_agent.py``. Single chokepoint for both the WS
ingestion path and any future REST push so the dedup + merge
semantics are identical.

This is SEPARATE from ``services/topology.py`` — that file builds
graphs from the existing ``topology_links`` table (controller-derived
edges). This file is for AGENT-observed L2 edges (LLDP/CDP/etc.).

Edge identity (for dedup): the partial unique index on
``(site_id, local_interface, neighbor_chassis_id, neighbor_port_id)``
treats those four as the primary key. Re-observations from the same
chassis on the same agent interface to the same neighbor port just
advance ``last_seen`` and refresh any TLV fields that have new values.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from ipaddress import IPv6Address, ip_address
from typing import Any
from uuid import UUID

from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.devices import TopologyEdge

logger = logging.getLogger(__name__)


# Fields where "latest non-empty observation wins" — chassis/port
# subtypes can change rarely (e.g., switch firmware upgrade), and the
# description/system_name/capabilities fields are often only sent in
# one direction so we update when we get one.
_REPLACE_IF_PRESENT = (
    "neighbor_chassis_subtype",
    "neighbor_port_subtype",
    "neighbor_port_description",
    "neighbor_system_name",
    "neighbor_system_description",
    "neighbor_capabilities",
    "neighbor_mgmt_address",
    "vlan_id",
)


async def upsert_topology_edge(
    session: AsyncSession,
    *,
    site_id: UUID,
    organization_id: UUID,
    discovered_by_agent_id: UUID | None,
    protocol: str = "lldp",
    local_interface: str,
    neighbor_chassis_id: str,
    neighbor_port_id: str,
    neighbor_chassis_subtype: str | None = None,
    neighbor_port_subtype: str | None = None,
    neighbor_port_description: str | None = None,
    neighbor_system_name: str | None = None,
    neighbor_system_description: str | None = None,
    neighbor_capabilities: list[str] | None = None,
    neighbor_mgmt_address: str | None = None,
    vlan_id: int | None = None,
) -> TopologyEdge:
    """Upsert one observed edge. Caller commits."""
    result = await session.execute(
        select(TopologyEdge).where(
            and_(
                TopologyEdge.site_id == site_id,
                TopologyEdge.local_interface == local_interface,
                TopologyEdge.neighbor_chassis_id == neighbor_chassis_id,
                TopologyEdge.neighbor_port_id == neighbor_port_id,
                TopologyEdge.deleted_at.is_(None),
            )
        )
    )
    existing = result.scalar_one_or_none()
    now = datetime.now(UTC)

    if existing is None:
        edge = TopologyEdge(
            site_id=site_id,
            organization_id=organization_id,
            discovered_by_agent_id=discovered_by_agent_id,
            protocol=protocol,
            local_interface=local_interface,
            neighbor_chassis_id=neighbor_chassis_id,
            neighbor_chassis_subtype=neighbor_chassis_subtype,
            neighbor_port_id=neighbor_port_id,
            neighbor_port_subtype=neighbor_port_subtype,
            neighbor_port_description=neighbor_port_description,
            neighbor_system_name=neighbor_system_name,
            neighbor_system_description=neighbor_system_description,
            neighbor_capabilities=neighbor_capabilities,
            neighbor_mgmt_address=neighbor_mgmt_address,
            vlan_id=vlan_id,
            first_seen=now,
            last_seen=now,
        )
        session.add(edge)
        await session.flush()
        return edge

    new_values = {
        "neighbor_chassis_subtype": neighbor_chassis_subtype,
        "neighbor_port_subtype": neighbor_port_subtype,
        "neighbor_port_description": neighbor_port_description,
        "neighbor_system_name": neighbor_system_name,
        "neighbor_system_description": neighbor_system_description,
        "neighbor_capabilities": neighbor_capabilities,
        "neighbor_mgmt_address": neighbor_mgmt_address,
        "vlan_id": vlan_id,
    }
    for field in _REPLACE_IF_PRESENT:
        val = new_values.get(field)
        if val is not None and val != "":
            setattr(existing, field, val)

    if discovered_by_agent_id is not None:
        existing.discovered_by_agent_id = discovered_by_agent_id

    existing.last_seen = now
    existing.updated_at = now
    await session.flush()
    return existing


async def upsert_topology_edges_batch(
    session: AsyncSession,
    *,
    site_id: UUID,
    organization_id: UUID,
    edges: list[dict[str, Any]],
    discovered_by_agent_id: UUID | None = None,
) -> tuple[int, int]:
    """Batch-upsert observed edges with a SINGLE existing-row query.

        Replaces the N+1 pattern where the REST batch endpoint did one
        "does it exist?" SELECT per edge AND ``upsert_topology_edge`` did
        another SELECT per edge — up to 2×N round trips for an N-edge batch
    . Here we load every existing edge that matches the
        batch's identity tuples in one query, then create/merge in memory
        and flush once.

        ``edges`` items use the same field names as ``upsert_topology_edge``
        kwargs. Returns ``(created, updated)``.
    """
    from sqlalchemy import tuple_ as _tuple

    now = datetime.now(UTC)

    # Identity tuples for the whole batch (dedup within the batch too).
    keys = {
        (
            e["local_interface"],
            e["neighbor_chassis_id"],
            e["neighbor_port_id"],
        )
        for e in edges
    }
    existing_map: dict[tuple[str, str, str], TopologyEdge] = {}
    if keys:
        rows = (
            (
                await session.execute(
                    select(TopologyEdge).where(
                        TopologyEdge.site_id == site_id,
                        TopologyEdge.deleted_at.is_(None),
                        _tuple(
                            TopologyEdge.local_interface,
                            TopologyEdge.neighbor_chassis_id,
                            TopologyEdge.neighbor_port_id,
                        ).in_(list(keys)),
                    )
                )
            )
            .scalars()
            .all()
        )
        for r in rows:
            existing_map[(r.local_interface, r.neighbor_chassis_id, r.neighbor_port_id)] = r

    created = 0
    updated = 0
    for e in edges:
        key = (
            e["local_interface"],
            e["neighbor_chassis_id"],
            e["neighbor_port_id"],
        )
        existing = existing_map.get(key)
        if existing is None:
            edge = TopologyEdge(
                site_id=site_id,
                organization_id=organization_id,
                discovered_by_agent_id=discovered_by_agent_id,
                protocol=e.get("protocol", "lldp"),
                local_interface=e["local_interface"],
                neighbor_chassis_id=e["neighbor_chassis_id"],
                neighbor_chassis_subtype=e.get("neighbor_chassis_subtype"),
                neighbor_port_id=e["neighbor_port_id"],
                neighbor_port_subtype=e.get("neighbor_port_subtype"),
                neighbor_port_description=e.get("neighbor_port_description"),
                neighbor_system_name=e.get("neighbor_system_name"),
                neighbor_system_description=e.get("neighbor_system_description"),
                neighbor_capabilities=e.get("neighbor_capabilities"),
                neighbor_mgmt_address=e.get("neighbor_mgmt_address"),
                vlan_id=e.get("vlan_id"),
                first_seen=now,
                last_seen=now,
            )
            session.add(edge)
            # Track within-batch so a duplicate tuple in the same payload
            # merges onto the row we just created instead of inserting twice.
            existing_map[key] = edge
            created += 1
        else:
            for field in _REPLACE_IF_PRESENT:
                val = e.get(field)
                if val is not None and val != "":
                    setattr(existing, field, val)
            # None as well: a scan in the agent's window. With the id of the agent that
            # heard the link before, it left the map as one that a running agent does not
            # hear any more, after an hour (E1107). An agent that still runs puts its id
            # back with the neighbour's next announcement.
            existing.discovered_by_agent_id = discovered_by_agent_id
            existing.last_seen = now
            existing.updated_at = now
            updated += 1

    await session.flush()
    return created, updated


#: What a neighbour is, by the bit of its LLDP system capabilities (802.1AB, table 8-4).
_LLDP_CAPABILITIES = (
    "other",
    "repeater",
    "bridge",
    "wlan-access-point",
    "router",
    "telephone",
    "docsis-cable-device",
    "station",
)

_IPV6_BYTES = re.compile(r"(?:[0-9a-f]{2}:){15}[0-9a-f]{2}", re.IGNORECASE)


def neighbor_address(value: Any) -> str | None:
    """A neighbour's management address, None when it is no IP address. An agent up to 1.0.5
    writes an IPv6 one as its 16 bytes, two digits each, which is longer than an address can
    be: the neighbour, and with the desktop agent every other one of its scan, was refused
    for it (E1134). The MAC address some switches name it sends as digits."""
    if not isinstance(value, str):
        return None
    if _IPV6_BYTES.fullmatch(value):
        return str(IPv6Address(bytes.fromhex(value.replace(":", ""))))
    try:
        return str(ip_address(value.strip()))
    except ValueError:
        return None


def _capabilities(neighbor: dict[str, Any]) -> list[str] | None:
    """What a neighbour says it is: as names, or as the LLDP and CDP listeners of an agent
    up to 1.0.5 send it, two numbers with a bit for each or a name with true or false."""
    said = neighbor.get("capabilities") or neighbor.get("system_capabilities")
    if isinstance(said, list):
        return [str(name) for name in said]
    if not isinstance(said, dict):
        return None
    enabled = said.get("enabled")
    if isinstance(enabled, int):
        return [name for bit, name in enumerate(_LLDP_CAPABILITIES) if enabled >> bit & 1]
    return [str(name) for name, has in said.items() if has is True]


def _short(value: Any, longest: int) -> str | None:
    return str(value)[:longest] if value else None


def _host(name: str | None) -> str:
    """The host in a neighbour's name: CDP may add the domain or, in brackets, a serial."""
    return (name or "").split("(")[0].split(".")[0].strip().lower()


def without_the_second_protocol(edges: Iterable[TopologyEdge]) -> list[TopologyEdge]:
    """``edges`` without a CDP link that LLDP told as well: a switch that speaks both was on
    the map twice, by its hardware address and by its host name (E1200). The same one is what
    the same agent hears on the same interface under the same name or address."""

    def _heard(edge: TopologyEdge) -> set[tuple[Any, ...]]:
        at = (edge.site_id, edge.discovered_by_agent_id, edge.local_interface)
        who = {_host(edge.neighbor_system_name), edge.neighbor_mgmt_address or ""} - {""}
        return {(*at, one) for one in who}

    edges = list(edges)
    by_lldp = {one for e in edges if e.protocol != "cdp" for one in _heard(e)}
    return [e for e in edges if e.protocol != "cdp" or not _heard(e) & by_lldp]


def normalize_lldp_payload(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Map an agent ``topology_update`` payload onto upsert kwargs.

    Returns the upsert kwargs dict, or None if the payload lacks the
    minimum required fields (chassis + port).

    CDP has no chassis: its device id, usually the host name, is what names a neighbour.
    None of them was stored, and of an LLDP neighbour neither address nor capabilities,
    because the agent's names for them were not read (E1136).
    """
    neighbor = payload.get("neighbor") or {}
    device_id = neighbor.get("device_id")
    chassis = neighbor.get("chassis_id") or device_id
    port = neighbor.get("port_id")
    if not chassis or not port:
        return None

    address = neighbor_address(
        neighbor.get("mgmt_address")
        or neighbor.get("management_address")
        or next(iter(neighbor.get("addresses") or []), None)
    )
    return {
        "protocol": (payload.get("discovered_via") or "lldp").lower(),
        "local_interface": (payload.get("local_interface") or "unknown")[:64],
        "neighbor_chassis_id": str(chassis)[:64],
        "neighbor_chassis_subtype": neighbor.get("chassis_id_subtype"),
        "neighbor_port_id": str(port)[:64],
        "neighbor_port_subtype": neighbor.get("port_id_subtype"),
        "neighbor_port_description": _short(neighbor.get("port_description"), 255),
        "neighbor_system_name": _short(neighbor.get("system_name") or device_id, 255),
        "neighbor_system_description": (
            neighbor.get("system_description") or neighbor.get("software_version") or None
        ),
        "neighbor_capabilities": _capabilities(neighbor),
        # Something else than an address is no reason to lose the neighbour.
        "neighbor_mgmt_address": address if address and len(address) <= 45 else None,
        "vlan_id": neighbor.get("vlan_id") or neighbor.get("native_vlan"),
    }
