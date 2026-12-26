# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - what a PoE schedule still owes its ports
===================================================

A schedule that switched ports off has to switch them on again, also when it is edited or
deleted meanwhile, or a switch leaves its device group. The evaluator (app/tasks/poe.py) only
looks at what a schedule covers now: what it covered before goes into a deleted copy of it,
which switches those ports on and is done.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import String, cast, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.devices import Device, DeviceType
from app.models.enterprise import DeviceGroupMembership
from app.models.poe import PoESchedule
from app.models.staging import AdapterPendingChange
from app.services.adapter_staging import STATUS_RECONCILIATION_REQUIRED

#: The staging ledger's name for a port a schedule switched (recorded as ``direct.<this>``).
LEDGER_FEATURE = "switch.port.poe.schedule"


def may_hold_ports_off(schedule: PoESchedule) -> bool:
    """Whether some of a schedule's ports may be without power because of it.

    With no ``last_action_at`` a switch still owes the last action (app/tasks/poe.py),
    so ports of a power-on count too. A schedule that was switched off or deleted by an
    earlier version, with its ports left as they were, does not: they are the operator's
    since.
    """
    if schedule.last_action is None:
        return False
    return schedule.last_action_at is None or (
        schedule.enabled and schedule.deleted_at is None and schedule.last_action == "power_off"
    )


async def notice_a_killed_pass(session: AsyncSession, schedules: Iterable[PoESchedule]) -> None:
    """Put right what a schedule did last, when the pass that did it was killed.

    A pass stores that at its end. One that was killed (out of memory, a restart) after it
    had switched ports off left the schedule at the power-on of the morning before: its
    window ended with nothing to do, and the ports stayed off. The ledger has each power-off,
    from before it was sent, and none is newer than the schedule itself otherwise.
    """
    others = {row.id: row for row in schedules if row.last_action != "power_off"}
    if not others:
        return
    made = AdapterPendingChange
    found = await session.execute(
        select(PoESchedule.id)
        .join(made, made.payload["schedule_id"].astext == cast(PoESchedule.id, String))
        .where(
            PoESchedule.id.in_(list(others)),  # freesdn:include-deleted -- the caller's own rows
            made.feature == f"direct.{LEDGER_FEATURE}",
            made.status.in_(("applied", STATUS_RECONCILIATION_REQUIRED, "applying")),
            made.payload["enabled"].astext == "false",
            made.created_at > PoESchedule.updated_at,
        )
        .distinct()
    )
    for schedule_id in found.scalars().all():
        schedule = others[schedule_id]
        schedule.last_action, schedule.last_action_at = "power_off", None
        await session.flush()
        await session.refresh(schedule, ["updated_at"])


def owe_the_power_on(
    session: AsyncSession,
    schedule: PoESchedule,
    ports: Sequence[int | str],
    *,
    device_id: UUID | None,
    device_group_id: UUID | None = None,
) -> None:
    """Have ``ports`` of what ``schedule`` covered switched on by a deleted copy of it, also
    when a switch can only be reached later (``last_action_at`` empty)."""
    session.add(
        PoESchedule(
            organization_id=schedule.organization_id,
            name=schedule.name,
            enabled=False,
            device_id=device_id,
            device_group_id=device_group_id,
            port_numbers=list(ports),
            power_off_time=schedule.power_off_time,
            power_on_time=schedule.power_on_time,
            days_of_week=schedule.days_of_week,
            timezone=schedule.timezone,
            last_action="power_off",
            deleted_at=datetime.now(UTC),
        )
    )


async def group_has_a_schedule(session: AsyncSession, group_id: UUID) -> bool:
    """Whether a PoE schedule names the group: who changes its members then changes which
    ports lose their power."""
    found = await session.scalar(
        select(PoESchedule.id)
        .where(PoESchedule.device_group_id == group_id, PoESchedule.deleted_at.is_(None))
        .limit(1)
    )
    return found is not None


async def release_from_group(
    session: AsyncSession, group_id: UUID, device_id: UUID | None = None
) -> None:
    """Before a switch leaves a device group, or (without ``device_id``) the group is deleted
    with its schedules: what those hold off is switched on by a copy for each switch."""
    members = (
        select(DeviceGroupMembership.device_id)
        .join(Device, Device.id == DeviceGroupMembership.device_id)
        .where(DeviceGroupMembership.group_id == group_id, Device.device_type == DeviceType.SWITCH)
    )
    if device_id is not None:
        members = members.where(DeviceGroupMembership.device_id == device_id)
    # Not only those in use: one that was deleted may still owe its ports their power. An
    # evaluation may be switching them right now: wait for what it did.
    schedules = (
        await session.scalars(
            select(PoESchedule)  # freesdn:include-deleted
            .where(PoESchedule.device_group_id == group_id)
            .with_for_update()
        )
    ).all()
    await notice_a_killed_pass(session, schedules)
    leaving = (await session.scalars(members)).all()
    for schedule in filter(may_hold_ports_off, schedules):
        for member in leaving:
            owe_the_power_on(session, schedule, schedule.port_numbers, device_id=member)
