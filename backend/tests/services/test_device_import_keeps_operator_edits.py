"""A module import keeps what the operator changed (baseline review B28).

The import wrote the source's name, active and managed flags and lifecycle state over
an existing device row: a local rename, a deactivation or a decommission came undone
at the next import, and a renamed Proxmox node's device was asked for by the
operator's name.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

from sqlalchemy import select, update
from sqlalchemy.dialects import postgresql
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.modules.hypervisor.models import ProxmoxNode
from app.modules.hypervisor.module import HypervisorModule
from app.services.adapter_factory import adapter_device_id
from app.services.device_sync import DeviceSyncService


def test_a_renamed_node_is_asked_for_by_its_own_name() -> None:
    device = SimpleNamespace(
        name="Rack A host", discovery_data={"source_name": "pve2"}, mac_address=None
    )
    assert adapter_device_id(device, "proxmox") == "pve2"


def test_a_device_without_a_source_name_is_asked_for_by_its_name() -> None:
    device = SimpleNamespace(name="pve2", discovery_data={}, mac_address=None)
    assert adapter_device_id(device, "proxmox") == "pve2"


def test_the_import_leaves_the_operators_fields_to_the_row() -> None:
    from app.services.device_sync import _conflict_set

    values = {
        "name": "pve2",
        "external_id": "pve:1",
        "is_active": True,
        "is_managed": True,
        "lifecycle_state": "managed",
        "status": "online",
        "discovery_data": {"source_name": "pve2"},
    }
    stmt = pg_insert(Device.__table__).values(**values)
    sql = str(
        stmt.on_conflict_do_update(
            index_elements=["external_id"], set_=_conflict_set(stmt, values)
        ).compile(dialect=postgresql.dialect())
    )
    for column in ("is_active", "is_managed", "lifecycle_state", "name"):
        assert re.search(rf"\b{column} = CASE WHEN", sql), column


# ---------------------------------------------------------------------------
# Database: rename, deactivate and decommission a node's device, import twice
# ---------------------------------------------------------------------------


async def _world(db_session: Any) -> Any:
    org = Organization(name="B28", slug="b28-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="B28", slug="b28-" + uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        id=uuid4(),
        site_id=site.id,
        name="pve",
        controller_type="proxmox",
        host="192.0.2.11",
        port=8006,
    )
    db_session.add(ctrl)
    await db_session.flush()
    node = ProxmoxNode(
        controller_id=ctrl.id,
        site_id=site.id,
        node_name="pve2",
        status="online",
        last_seen=datetime.now(UTC),
    )
    db_session.add(node)
    await db_session.flush()
    return SimpleNamespace(org=org, site=site, node=node, ext=f"pve:{node.id}")


async def _import(db_session: Any, world: Any) -> None:
    [source] = HypervisorModule().get_device_sources()
    await DeviceSyncService._sync_source_batch(
        db_session, source, {world.site.id}, world.site.id, {world.site.id: world.org.id}
    )
    await db_session.flush()


async def _row(db_session: Any, world: Any) -> Any:
    return (
        await db_session.execute(
            select(
                Device.name,
                Device.is_active,
                Device.is_managed,
                Device.lifecycle_state,
                Device.discovery_data,
            ).where(Device.external_id == world.ext)
        )
    ).one()


async def test_a_rename_and_a_deactivation_survive_two_imports(db_session: Any) -> None:
    world = await _world(db_session)
    await _import(db_session, world)
    await db_session.execute(
        update(Device)
        .where(Device.external_id == world.ext)
        .values(
            name="Rack A host",
            is_active=False,
            is_managed=False,
            lifecycle_state="decommissioned",
        )
    )

    for _ in range(2):
        await _import(db_session, world)
        row = await _row(db_session, world)
        assert (row.name, row.is_active, row.is_managed, row.lifecycle_state) == (
            "Rack A host",
            False,
            False,
            "decommissioned",
        )
    assert adapter_device_id(row, "proxmox") == "pve2"


async def test_a_source_rename_moves_an_unrenamed_device_and_the_lookup(db_session: Any) -> None:
    world = await _world(db_session)
    await _import(db_session, world)
    world.node.node_name = "pve2-new"
    await db_session.flush()

    await _import(db_session, world)

    row = await _row(db_session, world)
    assert row.name == "pve2-new"
    assert row.discovery_data["source_name"] == "pve2-new"
    assert adapter_device_id(row, "proxmox") == "pve2-new"


async def test_a_renamed_device_keeps_its_name_when_the_source_renames(db_session: Any) -> None:
    world = await _world(db_session)
    await _import(db_session, world)
    await db_session.execute(
        update(Device).where(Device.external_id == world.ext).values(name="Rack A host")
    )
    world.node.node_name = "pve2-new"
    await db_session.flush()

    await _import(db_session, world)

    row = await _row(db_session, world)
    assert row.name == "Rack A host"
    assert adapter_device_id(row, "proxmox") == "pve2-new"


async def _as_26_12_left_it(db_session: Any, world: Any, name: str) -> None:
    """The row as the 26.12 import left it: its shown name, and no source name."""
    await db_session.execute(
        update(Device).where(Device.external_id == world.ext).values(name=name, discovery_data={})
    )


async def test_a_rename_made_before_the_upgrade_survives_the_first_import(
    db_session: Any,
) -> None:
    """R18: a row from before 27.01 recorded no source name, so the first import after
    the upgrade wrote the source's name over the operator's, once."""
    world = await _world(db_session)
    await _import(db_session, world)
    await _as_26_12_left_it(db_session, world, "Rack A host")

    for _ in range(2):
        await _import(db_session, world)
        row = await _row(db_session, world)
        assert row.name == "Rack A host"
        assert row.discovery_data["source_name"] == "pve2"
    assert adapter_device_id(row, "proxmox") == "pve2"


async def test_an_unrenamed_device_from_before_the_upgrade_follows_the_source(
    db_session: Any,
) -> None:
    world = await _world(db_session)
    await _import(db_session, world)
    await _as_26_12_left_it(db_session, world, "pve2")

    await _import(db_session, world)
    assert (await _row(db_session, world)).discovery_data["source_name"] == "pve2"
    world.node.node_name = "pve2-new"
    await db_session.flush()
    await _import(db_session, world)

    row = await _row(db_session, world)
    assert row.name == "pve2-new"
    assert row.discovery_data["source_name"] == "pve2-new"


async def test_a_deleted_device_the_source_shows_again_starts_over(db_session: Any) -> None:
    world = await _world(db_session)
    await _import(db_session, world)
    await db_session.execute(
        update(Device)
        .where(Device.external_id == world.ext)
        .values(name="old", is_active=False, deleted_at=datetime.now(UTC) - timedelta(days=1))
    )

    await _import(db_session, world)

    row = await _row(db_session, world)
    assert (row.name, row.is_active, row.lifecycle_state) == ("pve2", True, "managed")
