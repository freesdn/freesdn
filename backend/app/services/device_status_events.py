# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""``device.status.changed`` for the devices a module or a plugin reads itself.

A firewall, a phone, a recorder and a Proxmox node have a row of their own in their
module, and the device list takes their status over from there (``device_sync``). That
wrote the new status and told nobody: a webhook, an automation, an alert pattern or an
incident rule on ``device.status.changed`` heard of switches and access points only
(E1764).

Each device keeps the status it was last told with (``discovery_data``), and the import
that runs every 15 minutes tells the ones that differ from it. So a device that flaps is
told once per import at most, a restart tells nothing that did not change, and two
imports at once do not tell a change twice. A device without a told status (a new one,
one that came back after it was deleted, and every one at the first import after an
upgrade) gets it in silence. "unknown" is not told: nothing happened to the device, and
one that is as before afterwards has not changed.
"""

from __future__ import annotations

import logging
from typing import Any

from sqlalchemy import Text, and_, case, cast, func, select, update
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.devices import Device, DeviceStatus

logger = logging.getLogger(__name__)

#: In ``discovery_data``: the status the device was last told with.
TOLD_STATUS = "told_status"

#: An import writes the name its source gave, and the id of its row there. The controller
#: discovery keeps such a name too, and no id: its status pass tells those devices itself.
_IMPORTED = and_(Device.external_id.is_not(None), Device.discovery_data.has_key("source_name"))

#: Why the status changed, beside "stale" (not seen for long).
REASON = "module_report"


def with_told_status(status: Any) -> Any:
    """``discovery_data`` that says ``status`` was told, for an UPDATE of devices; that of
    a device no import writes stays as it is."""
    noted = Device.discovery_data.op("||", return_type=JSONB)(
        func.jsonb_build_object(cast(TOLD_STATUS, Text), cast(status, Text))
    )
    return case((_IMPORTED, noted), else_=Device.discovery_data)


def note_told(device: Device) -> None:
    """A controller's own pass tells the status ``device`` has now: a device an import
    writes too, such as a phone that was also added as a controller, is not told again."""
    data = device.discovery_data or {}
    if device.external_id and "source_name" in data:
        device.discovery_data = {**data, TOLD_STATUS: str(device.status)}


async def tell_status_changes(session: AsyncSession) -> int:
    """Send each imported device's change of status since it was last told; how many.

    Commits before it sends: a change is told once, and one that cannot be sent is lost
    rather than repeated at every import."""
    from app.core.events import EventType, org_id_for_site, publish_device_event

    told = Device.discovery_data[TOLD_STATUS].astext
    due = (
        select(Device.id, told.label("told"))
        .where(
            _IMPORTED,
            Device.deleted_at.is_(None),
            Device.status != DeviceStatus.UNKNOWN,
            told.is_distinct_from(Device.status),
        )
        .with_for_update(skip_locked=True)
        .cte("due")
    )
    rows = (
        await session.execute(
            update(Device)
            .where(Device.id == due.c.id, Device.deleted_at.is_(None))
            .values(discovery_data=with_told_status(Device.status))
            .returning(
                Device.id,
                Device.name,
                Device.device_type,
                Device.site_id,
                Device.controller_id,
                Device.status,
                due.c.told,
            )
            .execution_options(synchronize_session=False)
        )
    ).all()
    org_of_site: dict[Any, str | None] = {}
    for site_id in {row.site_id for row in rows if row.told is not None}:
        org_of_site[site_id] = await org_id_for_site(session, site_id)
    await session.commit()

    sent = 0
    for row in rows:
        if row.told is None:
            continue
        try:
            await publish_device_event(
                EventType.DEVICE_STATUS_CHANGED,
                device_id=str(row.id),
                data={
                    "name": row.name,
                    "old_status": row.told,
                    "new_status": str(getattr(row.status, "value", row.status)),
                    "reason": REASON,
                },
                device_type=row.device_type,
                controller_id=str(row.controller_id) if row.controller_id else None,
                site_id=str(row.site_id) if row.site_id else None,
                organization_id=org_of_site[row.site_id],
            )
            sent += 1
        except Exception as exc:  # noqa: BLE001 - the next device's change still goes out
            logger.error("Status change of device %s not announced: %s", row.id, type(exc).__name__)
    return sent
