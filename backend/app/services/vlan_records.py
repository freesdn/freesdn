# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which of FreeSDN's VLAN records may change the VLAN on their controller.

A VLAN page record is edited and deleted on its controller only with proof
that the VLAN there is this record's own: the controller's id for it (a sync
import, or the id a create answered), or :data:`CREATED`, set once the
controller confirmed FreeSDN's create. :data:`NOT_CREATED` (the controller
refused, was read-only, did not answer or already had the VLAN) overrides
both. OpenWrt and MikroTik find a VLAN by its tag, so a record without that
proof (no controller at the site when it was saved, a create cut short, a
record saved by an earlier version) changed or removed the router's own VLAN
of the same tag.

Both keys live in ``Network.network_metadata``; a controller sync keeps them
(:func:`kept`).
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import text

#: The controller did not take this VLAN from FreeSDN, or already had it.
NOT_CREATED = "freesdn_did_not_create"
#: The controller confirmed that FreeSDN created this VLAN there.
CREATED = "freesdn_created"
_KEYS = (NOT_CREATED, CREATED)


def _meta(net: Any) -> dict[str, Any]:
    meta = getattr(net, "network_metadata", None)
    return meta if isinstance(meta, dict) else {}


def not_created(net: Any) -> bool:
    return bool(_meta(net).get(NOT_CREATED))


def reaches_controller(net: Any) -> bool:
    """True when an edit or delete of ``net`` may be sent to its controller."""
    if not_created(net):
        return False
    return bool(getattr(net, "external_id", None)) or bool(_meta(net).get(CREATED))


def mark(net: Any, key: str) -> None:
    """Record :data:`CREATED` or :data:`NOT_CREATED` on ``net``."""
    net.network_metadata = {**_meta(net), key: True}


def manage(net: Any) -> None:
    """The step "manage this VLAN" (D4): someone confirmed the controller's VLAN that
    ``net`` names is the one it stands for, so its edits may go there again."""
    net.network_metadata = {k: v for k, v in _meta(net).items() if k != NOT_CREATED}


#: The lock a controller sync's VLAN import and the step "manage this VLAN" take, so
#: neither gives a second record a controller VLAN the other is giving one
#: (``same_box`` is 1179796803).
LOCK_SPACE = 1179796804


async def lock_controller(session: Any, controller_id: Any) -> None:
    """Until ``session``'s transaction ends: no other sync or manage step changes which
    records stand for this controller's VLANs."""
    await session.execute(
        text("SELECT pg_advisory_xact_lock(:space, hashtext(:key))"),
        {"space": LOCK_SPACE, "key": str(controller_id)},
    )


def kept(old: Any) -> dict[str, Any]:
    """FreeSDN's own keys of an earlier ``network_metadata``, for a sync to keep."""
    return {k: v for k, v in old.items() if k in _KEYS} if isinstance(old, dict) else {}
