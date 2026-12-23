# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The records FreeSDN keeps for a controller: its VLANs, SSIDs, port profiles and
Proxmox nodes.

They go when the controller is deleted. A controller is soft-deleted, so no foreign key
does it: the VLANs and SSIDs stayed in the network pages, twice each once the controller
was added again (E399), and the nodes came back as devices at the next device sync (E398).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import ColumnElement, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.core import Controller
from app.models.devices import Device
from app.modules.hypervisor.models import ProxmoxNode
from app.modules.network.models import Network, PortProfile, WifiNetwork

_OWNED: tuple[Any, ...] = (Network, WifiNetwork, PortProfile, ProxmoxNode)


def of_live_controller(controller_id: Any) -> ColumnElement[bool]:
    """Rows of no controller, or of one that is not deleted: for the lists, which may
    still hold rows of a controller deleted before its records went with it."""
    deleted = select(Controller.id).where(Controller.deleted_at.is_not(None))
    return or_(controller_id.is_(None), controller_id.not_in(deleted))


async def delete_with_controller(session: AsyncSession, controller_id: UUID, now: datetime) -> None:
    """Soft-delete the records of a controller being deleted (the caller commits)."""
    for model in _OWNED:
        await session.execute(
            update(model)
            .where(model.controller_id == controller_id, model.deleted_at.is_(None))
            .values(deleted_at=now)
            .execution_options(synchronize_session=False)
        )


async def drop_nodes_of_deleted_controllers(session: AsyncSession, now: datetime) -> None:
    """Soft-delete the Proxmox nodes left by controllers deleted earlier, and the devices
    the device sync brought back from them."""
    deleted = select(Controller.id).where(Controller.deleted_at.is_not(None))
    for model, only in ((ProxmoxNode, []), (Device, [Device.external_id.like("pve:%")])):
        await session.execute(
            update(model)
            .where(model.controller_id.in_(deleted), model.deleted_at.is_(None), *only)
            .values(deleted_at=now)
            .execution_options(synchronize_session=False)
        )
