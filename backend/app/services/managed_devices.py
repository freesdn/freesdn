# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which devices FreeSDN manages: the one answer for a bulk operation, the permission
check in front of it, and the reconciliation of a site or an organization.

They asked for the lifecycle state "managed", which only a manual transition, zero-touch
adoption and a module's import set. A device found by a controller sync or adopted on the
Discovery page stays "discovered", so a bulk reboot of a site left out every switch and
access point and read "completed, 0 devices" (E544).
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.devices import Device, DeviceStatus
from app.models.enterprise import LifecycleState

_ADOPTION_STATUSES = frozenset(
    {DeviceStatus.ADOPTING, DeviceStatus.PROVISIONING, DeviceStatus.ADOPTION_FAILED}
)
#: How Omada itself marks a device it does not manage (yet): ``statusCategory`` 2 is
#: pending, ``status`` 20 to 27 is pending, adopting, adoption failed or managed by
#: another controller. A row last synced before 27.01 holds "degraded" for them (E583).
_OMADA_PENDING_CATEGORY = 2
_OMADA_NOT_ADOPTED = range(20, 28)


#: A restart of one of these takes its whole site off the network. Staged from its own
#: page it needs a site administrator (``_CATASTROPHIC_FEATURE_PREFIXES``).
_FIREWALL_CONTROLLERS = frozenset({"mikrotik", "opnsense", "pfsense"})


def restart_permission(device: Device) -> str:
    """The permission a restart of ``device`` takes, also from the device list and in a
    bulk job. ``device:reboot`` is an operator's, for a switch or an access point; a
    firewall asks what its own page asks (a gateway's page an organization administrator).
    ``device.controller`` is loaded by the caller."""
    controller = getattr(device, "controller", None)
    if controller is None and str(device.external_id or "").startswith("gateway:"):
        return "firewall.admin"
    if controller is not None and str(controller.controller_type) in _FIREWALL_CONTROLLERS:
        return "device:admin"
    return "device:reboot"


def waits_for_adoption(device: Device) -> bool:
    if str(device.status) in _ADOPTION_STATUSES:
        return True
    raw: dict[str, Any] = device.device_metadata or {}
    if raw.get("adopted") is False:  # UniFi lists a device it did not adopt as well
        return True
    return "statusCategory" in raw and (
        raw["statusCategory"] == _OMADA_PENDING_CATEGORY or raw.get("status") in _OMADA_NOT_ADOPTED
    )


def why_not_managed(device: Device) -> str | None:
    """Why FreeSDN leaves ``device`` alone, in the operator's words; None when it is one
    FreeSDN manages.

    Managed is a device on a controller, one adopted here, and one a module imported,
    unless it still waits for its adoption, is in maintenance, was taken out of
    management or was deleted. A lifecycle state other than "discovered" and "managed"
    is an operator's or an adoption's own word, and is kept."""
    if device.deleted_at is not None:
        return "it was deleted"
    if device.is_active is False:
        return "it is deactivated"
    if device.lifecycle_state not in (LifecycleState.DISCOVERED, LifecycleState.MANAGED):
        return f'its lifecycle state is "{device.lifecycle_state}"'
    if device.is_managed is False:
        return "it is marked as not managed"
    if str(device.status) == "maintenance":
        return "it is in maintenance"
    if waits_for_adoption(device):
        return "it still waits for its adoption"
    if (
        device.lifecycle_state == LifecycleState.DISCOVERED
        and device.controller_id is None
        and not device.is_adopted
    ):
        return "it is neither on a controller nor adopted"
    return None


async def managed_devices(db: AsyncSession, *where: Any) -> list[Device]:
    """The devices FreeSDN manages among those ``where`` selects."""
    rows = await db.execute(select(Device).where(Device.deleted_at.is_(None), *where))
    return [device for device in rows.scalars().all() if why_not_managed(device) is None]
