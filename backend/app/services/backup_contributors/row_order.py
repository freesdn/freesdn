# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The order in which a restore locks rows that other jobs lock as well (E1791)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import ARRAY, ColumnElement, Uuid, any_, literal, select

from app.models.core import Controller, Site
from app.models.devices import Device

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

#: Locked against a change, not against a new row that refers to them: a restore changes no
#: key, and an import that adds a device in a site would otherwise wait for the restore of
#: that site, which waits for the devices of the import.
REFERRED_TO = (Controller, Site, Device)


def _ids(data: Mapping[str, Any], kind: str, field: str) -> set[UUID]:
    """The IDs in one field of the archive. A wrong one is reported where it is read."""
    found: set[UUID] = set()
    records = data.get(kind)
    for record in records if isinstance(records, list) else ():
        try:
            found.add(UUID(str(record[field])))
        except (KeyError, TypeError, ValueError):
            continue
    return found


def _one_of(column: Any, ids: Iterable[UUID]) -> ColumnElement[bool]:
    listed: ColumnElement[bool] = column == any_(literal(list(ids), ARRAY(Uuid)))
    return listed


async def lock_in_order(
    session: AsyncSession, data: Mapping[str, Any], organization_id: UUID
) -> None:
    """Lock the stored controllers, sites and devices that the archive names.

    A discovery takes them kind by kind like this, and the status pass, the import of a
    module and the stale sweep take their devices in the order of the IDs. A restore took
    each row where the archive has it, so it could hold one that a job waited for and wait
    for one that the job held; the database then ended one of them.
    """
    controllers = _ids(data, "controllers", "id") | _ids(data, "devices", "controller_id")
    devices = _ids(data, "devices", "id")
    # Deleted ones too: the restore reads them to leave their records out.
    stored = select(Controller.id, Controller.site_id)  # freesdn:include-deleted
    here = await session.execute(stored.where(_one_of(Controller.id, controllers)))
    home = dict(here.tuples().all())
    # With every device of these controllers: one may come back in another site, and then
    # the restore looks at each. And the controller that a device has here now.
    placed = select(Device.id, Device.site_id, Device.controller_id)  # freesdn:include-deleted
    of_these = _one_of(Device.id, devices) | _one_of(Device.controller_id, home)
    rows = (await session.execute(placed.where(of_these))).tuples().all()
    controllers |= {controller for _, _, controller in rows if controller}
    sites = {*home.values(), *(site for _, site, _ in rows)}
    # A discovery holds all sites of its organization, and a controller may be mapped to one
    # that the archive does not name.
    own = select(Site.id)  # freesdn:include-deleted
    of_it = own.where(_one_of(Site.organization_id, [organization_id]))
    sites |= set((await session.execute(of_it)).scalars().all())
    for kind in ("controllers", "credentials", "devices"):
        sites |= _ids(data, kind, "site_id")
    sites |= _ids(data, "sites", "id") | _ids(data, "deleted_sites", "id")

    seen = {device for device, _, _ in rows}
    for model, ids in ((Controller, controllers), (Site, sites), (Device, seen)):
        # freesdn:include-deleted
        taken = select(model.id).where(_one_of(model.id, ids)).order_by(model.id)
        await session.execute(taken.with_for_update(key_share=True))
