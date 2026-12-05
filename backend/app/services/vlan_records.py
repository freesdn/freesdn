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


def kept(old: Any) -> dict[str, Any]:
    """FreeSDN's own keys of an earlier ``network_metadata``, for a sync to keep."""
    return {k: v for k, v in old.items() if k in _KEYS} if isinstance(old, dict) else {}
