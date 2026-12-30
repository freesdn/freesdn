# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which device row stands for the box behind a single-box controller.

The adapters of a firewall, a router, a camera or a recorder reach one box and ignore the
device id they are given (``adapter_factory.DEVICE_ID_KIND``). So a reboot of any row under
such a controller reboots that box: a copy made while discovery could not match a box
without a MAC, the row of an address the box no longer has, a camera adopted under its
recorder's controller. A job that named two of them rebooted the box twice.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.device_slot import normalize_host
from app.core.site_access import resolve_actor_site_grants

#: In ``Device.discovery_data``: the controller that did not list the device any more. The
#: discovery writes it and takes it off again.
UNLISTED_BY = "unlisted_by"


class NotTheBoxError(HTTPException):
    """An action asked for on a row that is not the box it would reach. Nothing was sent."""

    def __init__(self, reason: str) -> None:
        super().__init__(409, detail=reason)


class RestartHeldError(HTTPException):
    """A restart refused because the box would start saved changes that cut FreeSDN off, asked
    for where that cannot be confirmed (``refuse_a_held_restart``). Nothing was sent."""

    def __init__(self, reason: str) -> None:
        super().__init__(409, detail=reason)


async def refuse_another_box(
    db: AsyncSession, device: Any, *, actor_id: UUID | None, through_gateway: bool = False
) -> None:
    """Raise :class:`NotTheBoxError` when an action for ``device`` would reach another
    row's box (:func:`why_not_the_box`)."""
    reason = await why_not_the_box(db, device, actor_id=actor_id, through_gateway=through_gateway)
    if reason is not None:
        raise NotTheBoxError(f"Nothing was sent to this device: {reason}")


async def _reaches(db: AsyncSession, actor_id: UUID | None, site_id: UUID | None) -> bool:
    """Whether ``actor_id`` may know of a device in ``site_id``."""
    try:
        granted = await resolve_actor_site_grants(db, actor_id)
    except PermissionError:
        return False
    return granted is None or site_id in granted


async def why_not_the_box(
    db: AsyncSession, device: Any, *, actor_id: UUID | None, through_gateway: bool = False
) -> str | None:
    """Why an action for ``device`` would reach another row's box; None when it is this
    row's own, and for a controller that tells its devices apart.

    A row that the controller's last discovery did not find any more comes after all others:
    it is the box that stood there before, or a copy (E1578). Then the box is the row at the
    controller's address, before one that discovery named after what the box said, before
    the newest. A row that is neither at the address nor known from discovery is never taken
    for the box.

    A firewall gateway paired with the controller (the same id) has a row of its own. It
    stands for the box where the action can go through the gateway
    (``through_gateway``: a bulk job). Elsewhere a row without a controller is refused, so
    the controller's own row is the one to choose.

    The answer names the box and its address to who can reach its site (``actor_id``)."""
    from app.models.core import Controller
    from app.models.devices import Device
    from app.services.adapter_factory import DEVICE_ID_KIND

    controller_id = getattr(device, "controller_id", None)
    if controller_id is None:
        return None
    controller = (
        await db.execute(
            select(Controller.controller_type, Controller.host, Controller.site_id).where(
                Controller.id == controller_id, Controller.deleted_at.is_(None)
            )
        )
    ).first()
    if (
        controller is None
        or DEVICE_ID_KIND.get(str(controller.controller_type).lower()) != "ignored"
    ):
        return None

    host = normalize_host(controller.host)
    box: Any = None
    if through_gateway:
        gateways = select(Device.name, Device.site_id).where(
            Device.external_id == f"gateway:{controller_id}", Device.deleted_at.is_(None)
        )
        box = (await db.execute(gateways)).first()
    if box is None:
        rows = (
            await db.execute(
                select(
                    Device.id,
                    Device.name,
                    Device.site_id,
                    Device.ip_address,
                    Device.discovery_data,
                    Device.created_at,
                ).where(Device.controller_id == controller_id, Device.deleted_at.is_(None))
            )
        ).all()
        known = [
            (listed, at_address, named, row.created_at, str(row.id), row)
            for row in rows
            for said in [row.discovery_data or {}]
            # A controller added by its host name has no address to compare, and a router
            # may report another one than it is reached at: the newer of two rows was the
            # box, also when the box of the older one was back.
            for listed in [said.get(UNLISTED_BY) != str(controller_id)]
            for at_address in [host is not None and normalize_host(row.ip_address) == host]
            for named in [bool(said.get("source_name"))]
            if at_address or named
        ]
        if not known:
            at = ""
            if await _reaches(db, actor_id, controller.site_id):
                at = f" at {controller.host}"
            return (
                f"it is not known to be the device{at}, the only one its controller "
                "reaches: sync the controller, then try again"
            )
        *_, box = max(known, key=lambda one: one[:-1])
        if box.id == device.id:
            return None
    if not await _reaches(db, actor_id, box.site_id):
        return (
            "its controller reaches one device only, and that is another one, in a site "
            "you have no access to"
        )
    return (
        f"its controller reaches one device only, the one at {controller.host}, "
        f'and that is "{box.name}" here: choose that one'
    )
