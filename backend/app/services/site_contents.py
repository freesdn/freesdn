# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What still belongs to a site: a site in use is not deleted (E488).

A gateway, recorder, phone or hypervisor node has a row of its own, and its row under
Devices is a copy that the registry sync makes again within minutes. So the own rows are
counted, and a copy only when the row it was made from is gone.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import String, and_, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.core import Controller, Site
from app.models.devices import Device

#: Names given before the rest is only counted.
NAMED = 3

#: The kinds a module's pages delete, and that module as Settings > Modules names it.
_DELETED_IN = {
    "gateway": ("firewall", "Firewall"),
    "NVR": ("cameras", "Video surveillance"),
    "camera": ("cameras", "Video surveillance"),
    "PBX": ("voip", "VoIP and telephony"),
    "phone": ("voip", "VoIP and telephony"),
}
#: The kinds that can be moved to another site; the others have no way to.
_MOVABLE = ("gateway", "phone")


async def hold_live_site(session: AsyncSession, site_id: UUID | None) -> None:
    """Keep the site until what is being added to it is saved; 404 when it is gone.

    Called right before the insert, after the device was contacted: the site that was
    looked up before can be deleted by then, and the new row stayed in a deleted site
    (E488). Shared, so additions do not wait for each other; the delete waits."""
    if site_id is None:
        return
    held = select(Site.id).where(Site.id == site_id, Site.deleted_at.is_(None))
    if await session.scalar(held.with_for_update(read=True)) is None:
        raise HTTPException(status_code=404, detail="Site not found")


async def hold_live_sites(
    session: AsyncSession, site_ids: Iterable[UUID], *, changes: bool = False
) -> set[UUID]:
    """Keep these sites until the save, like :func:`hold_live_site`, and say which of them
    are still there. For a request that needs several: all at once and in the order of
    their ids, as a change of a user's sites takes them, so that no two requests wait for
    each other. ``changes``: the request edits the sites itself."""
    if not (wanted := list(site_ids)):
        return set()
    held = select(Site.id).where(Site.id.in_(wanted), Site.deleted_at.is_(None)).order_by(Site.id)
    # An edit takes its own lock at once: two that both held the site shared would each
    # wait for the other's.
    held = held.with_for_update(read=not changes, key_share=changes)
    return set((await session.scalars(held)).all())


def _listed(names: Sequence[str], total: int, word: str) -> str:
    more = f" and {total - NAMED} more" if total > NAMED else ""
    return f"{total} {word}{'' if total == 1 else 's'} ({', '.join(names[:NAMED])}{more})"


def paired_with_a_live_parent() -> Any:
    """A WHERE clause: the controller row is the hidden one of a gateway or a PBX that is
    still there. It has its parent's id and goes with it (``paired_controller``)."""
    from app.modules.firewall.models import GatewayConnection
    from app.modules.voip.models import PBX

    parents: tuple[Any, ...] = (GatewayConnection, PBX)
    return or_(
        *(
            select(parent.id)
            .where(parent.id == Controller.id, parent.deleted_at.is_(None))
            .exists()
            for parent in parents
        )
    )


def _copied_from(prefix: str, source: Any) -> Any:
    """The device row is the copy of a row of ``source``."""
    return Device.external_id == func.concat(f"{prefix}:", cast(source.id, String))


async def what_keeps_a_site(
    session: AsyncSession, site: Site, *, site_limited: bool = False
) -> str | None:
    """Why ``site`` cannot be deleted now, with the names to look for; None when nothing
    is left in it. ``site_limited``: the reader is limited to sites, and is not told the
    names of other sites' controllers or of a gateway without a site."""
    from app.modules.cameras.models import NVR, Camera
    from app.modules.enablement import is_module_explicitly_disabled
    from app.modules.firewall.models import GatewayConnection
    from app.modules.hypervisor.models import ProxmoxNode
    from app.modules.voip.models import PBX, Phone

    sources: tuple[tuple[str, Any], ...] = (
        ("gateway", GatewayConnection),
        ("NVR", NVR),
        ("camera", Camera),
        ("PBX", PBX),
        ("phone", Phone),
    )
    alive: dict[Any, Any] = {model: model.deleted_at.is_(None) for _, model in sources}
    # A node has no page to delete it on: it goes with its controller.
    live_controllers = select(Controller.id).where(Controller.deleted_at.is_(None))
    alive[ProxmoxNode] = and_(
        ProxmoxNode.deleted_at.is_(None), ProxmoxNode.controller_id.in_(live_controllers)
    )

    # Controllers of other sites that map one of their own sites to this one. What they
    # find here comes back with the next discovery, which fails once this site is gone
    # (E646). A mapping names sites of its own organization only, checked when it is saved.
    finders: dict[UUID, str] = {}
    for controller, home in await session.execute(
        select(Controller, Site.name)
        .join(Site, Controller.site_id == Site.id)
        .where(
            Site.deleted_at.is_(None),
            Controller.deleted_at.is_(None),
            Controller.site_id != site.id,
        )
        .order_by(Controller.name)
    ):
        mapped = (controller.site_mappings or {}).values()
        if site.id.hex in {str(target).replace("-", "").lower() for target in mapped}:
            finders[controller.id] = f"{controller.name} of site {home}"
    found: dict[UUID | None, list[str]] = {}
    if finders:
        for name, finder in await session.execute(
            select(Device.name, Device.controller_id)
            .where(
                Device.site_id == site.id,
                Device.deleted_at.is_(None),
                Device.controller_id.in_(finders),
            )
            .order_by(Device.name)
        ):
            found.setdefault(finder, []).append(name)

    copies: dict[str, Any] = {
        "gateway": GatewayConnection,
        "nvr": NVR,
        "voip_phone": Phone,
        "pve": ProxmoxNode,
    }
    a_device: list[Any] = [Device.site_id == site.id, Device.deleted_at.is_(None)]
    a_device += [
        ~select(source.id).where(_copied_from(prefix, source), alive[source]).exists()
        for prefix, source in copies.items()
    ]
    if finders:
        a_device.append(or_(Device.controller_id.is_(None), Device.controller_id.not_in(finders)))

    a_controller = [
        Controller.site_id == site.id,
        Controller.deleted_at.is_(None),
        ~paired_with_a_live_parent(),
    ]
    a_node = [ProxmoxNode.site_id == site.id, alive[ProxmoxNode]]
    kinds: list[tuple[str, Any, list[Any]]] = [
        ("controller", Controller.name, a_controller),
        *((word, m.name, [m.site_id == site.id, alive[m]]) for word, m in sources),
        ("hypervisor node", ProxmoxNode.node_name, a_node),
        ("device", Device.name, a_device),
    ]
    left: list[str] = []
    movable: list[str] = []
    switched_off: dict[str, int] = {}
    for word, column, where in kinds:
        rows = (
            await session.execute(
                select(column, func.count().over()).where(*where).order_by(column).limit(NAMED)
            )
        ).all()
        if not rows:
            continue
        total = rows[0][1]
        left.append(_listed([row[0] for row in rows], total, word))
        module, module_name = _DELETED_IN.get(word, (None, ""))
        if module and await is_module_explicitly_disabled(session, site.organization_id, module):
            switched_off[module_name] = len(left) - 1  # said once, after its last kind
        elif word in _MOVABLE:
            movable.append(f"the {word}{'' if total == 1 else 's'}")
    for module_name, last in switched_off.items():
        left[last] += f" (the {module_name} module is switched off; switch it on to delete them)"

    reasons = []
    if left:
        listed = " and ".join(filter(None, (", ".join(left[:-1]), left[-1])))
        move = f", or move {' and '.join(movable)} to another site" if movable else ""
        reasons.append(f"This site still has {listed}. Delete them first{move}.")
    for finder, which in finders.items():
        names = found.get(finder)
        devices = f"{_listed(names, len(names), 'device')} found by " if names else ""
        who, remedy = f"controller {which}", "change that controller's site mapping"
        if site_limited:
            who = "a controller of another site"
            remedy = "an administrator of the organization can remove this site from its mapping"
        reason = f"{devices}{who}" if devices else f"{who[0].upper()}{who[1:]} maps a site to it"
        reasons.append(f"{reason}: {remedy}.")
    # Its copy needs a site and stays in this one; deleted, it comes back here.
    loose = (
        await session.scalars(
            select(GatewayConnection.name)
            .where(
                GatewayConnection.site_id.is_(None),
                alive[GatewayConnection],
                select(Device.id)
                .where(_copied_from("gateway", GatewayConnection), Device.site_id == site.id)
                .exists(),
            )
            .order_by(GatewayConnection.name)
        )
    ).all()
    if loose and site_limited:
        reasons.append(
            "A gateway without a site is listed here: an administrator of the organization "
            "can remove it or give it a site."
        )
    elif loose:
        reasons.append(
            f"Listed here without a site of its own: {_listed(loose, len(loose), 'gateway')}. "
            "Give it a site."
        )
    return " ".join(reasons) or None
