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

import logging
from typing import Any

from sqlalchemy import and_, or_, select, text

from app.adapters.base import already_existed

logger = logging.getLogger(__name__)

#: The controller did not take this VLAN from FreeSDN, or already had it.
NOT_CREATED = "freesdn_did_not_create"
#: The controller confirmed that FreeSDN created this VLAN there.
CREATED = "freesdn_created"
_KEYS = (NOT_CREATED, CREATED)
#: The controller has not taken this VLAN's new name yet, so the next edit sends it again. A
#: sync writes the name that the controller has, which ends the wait: it does not keep this.
NAME_WAITS = "freesdn_name_not_sent"
#: By field: what the controller has, as far as FreeSDN knows, where an edit or a create set
#: something else that FreeSDN does not send (E1706). A sync writes what the controller has.
FIELDS_NOT_SENT = "freesdn_fields_not_sent"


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


def name_waits(net: Any) -> bool:
    return bool(_meta(net).get(NAME_WAITS))


def note_name(net: Any, *, waits: bool) -> None:
    """Record on ``net`` whether its name still has to go to the controller."""
    meta = {k: v for k, v in _meta(net).items() if k != NAME_WAITS}
    net.network_metadata = {**meta, NAME_WAITS: True} if waits else meta


def fields_not_sent(net: Any) -> dict[str, Any]:
    return dict(_meta(net).get(FIELDS_NOT_SENT) or {})


def note_fields(net: Any, on_controller: dict[str, Any], *, afresh: bool = False) -> None:
    """Record on ``net`` which of its fields its controller does not have: those changed now,
    with their values before the change, beside the ones noted earlier (``afresh``: without
    them). A field that is set back is no longer one."""
    known = on_controller if afresh else {**on_controller, **fields_not_sent(net)}
    # The form sends an empty field as "" where the row has null.
    differ = {f: v for f, v in known.items() if (getattr(net, f) or None) != (v or None)}
    meta = {k: v for k, v in _meta(net).items() if k != FIELDS_NOT_SENT}
    net.network_metadata = {**meta, FIELDS_NOT_SENT: differ} if differ else meta


def manage(net: Any) -> None:
    """The step "manage this VLAN" (D4): someone confirmed the controller's VLAN that
    ``net`` names is the one it stands for, so its edits may go there again."""
    net.network_metadata = {k: v for k, v in _meta(net).items() if k != NOT_CREATED}


#: What a vendor must have for a VLAN record to belong to its controller.
TAKEN_WITH = "create_vlan"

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


async def writer_elsewhere(session: Any, net: Any, ctrl: Any, external_id: str | None) -> bool:
    """Whether another live record's edits already go to ``ctrl``'s VLAN
    ``external_id``, as the VLAN page sends them: by that id, or by the
    tag when it has none (a record FreeSDN created whose id was not read back); with
    this controller, or with none when this is its site's one controller."""
    from app.models.core import Controller
    from app.modules.network.models import Network
    from app.services.device_writes import those_that_take

    here = await session.execute(
        select(Controller).where(
            Controller.site_id == ctrl.site_id,
            Controller.deleted_at.is_(None),
            Controller.no_pbx_pair(),
        )
    )
    owned = Network.controller_id == ctrl.id
    if [c.id for c in those_that_take(here.scalars(), TAKEN_WITH)] == [ctrl.id]:
        owned = or_(owned, and_(Network.controller_id.is_(None), Network.site_id == ctrl.site_id))
    by_tag = and_(
        or_(Network.external_id.is_(None), Network.external_id == ""),
        Network.vlan_id == net.vlan_id,
    )
    addressed = or_(Network.external_id == external_id, by_tag) if external_id else by_tag
    others = (
        await session.execute(
            select(Network).where(
                Network.id != net.id, Network.deleted_at.is_(None), owned, addressed
            )
        )
    ).scalars()
    return any(reaches_controller(other) for other in others)


async def record_on(
    session: Any, controller_id: Any, site_id: Any, tag: int, external_id: str | None
) -> Any:
    """The record that stands for a controller's VLAN ``tag`` at a site, held until the
    transaction ends, or None. Distribute added one more on each repeat (E1707): of several,
    the one of ``external_id``, else one whose edits reach the controller, else the oldest."""
    from app.modules.network.models import Network

    rows = await session.execute(
        select(Network)
        .where(
            Network.controller_id == controller_id,
            Network.site_id == site_id,
            Network.vlan_id == tag,
            Network.deleted_at.is_(None),
        )
        .order_by(Network.created_at, Network.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    return max(
        rows.scalars(),
        key=lambda net: (
            bool(external_id) and net.external_id == external_id,
            reaches_controller(net),
        ),
        default=None,
    )


def was_there_before(result: Any) -> bool:
    """The controller answered that it already had the VLAN: nothing was created.

    The gateway adapters' flag (``already_existed``); controllers (Omada) say it
    only in words."""
    if already_existed(result):
        return True
    return "already exists" in str(getattr(result, "message", "") or "")


def listed_tag(row: dict[str, Any]) -> int | None:
    """A VLAN list row's tag, read as the controller sync reads it."""
    try:
        return int(row.get("vlan_id") or row.get("vlan") or row.get("vid") or "")
    except (TypeError, ValueError):
        return None


async def listed_vlan_id(adapter: Any, tag: Any, created: Any) -> str | None:
    """The id the controller's own VLAN list gives a VLAN FreeSDN just created.

    A controller sync imports VLANs by that id (``controller_sync``: ``id``, else
    ``networkId``), but a create kept only an OPNsense ``uuid`` (the page) or a
    dict answer's ``id`` (Distribute; UniFi answers a list): an Omada or UniFi
    VLAN made in FreeSDN came back as a second record on the next sync. Read on
    the open adapter, right after the create. None when nothing was created, the
    type lists no VLANs (only Omada's and UniFi's do), the list cannot be read,
    or it holds no VLAN or more than one with ``tag`` (no proof which is ours).
    """
    if not getattr(created, "success", False) or was_there_before(created):
        return None
    from app.services.device_writes import adapter_implements

    if not adapter_implements(adapter, "get_vlans"):
        return None
    try:
        wanted = int(tag)
        listed = await adapter.get_vlans()
    except Exception as exc:  # noqa: BLE001 - the create stands; only the id is missing
        logger.warning("VLAN %s created; the controller's id for it was not read: %s", tag, exc)
        return None
    if hasattr(listed, "success") and hasattr(listed, "data"):
        listed = listed.data if listed.success else None
    rows = [r for r in (listed if isinstance(listed, list) else []) if isinstance(r, dict)]
    found = [r for r in rows if listed_tag(r) == wanted]
    if len(found) != 1:
        return None
    key = str(found[0].get("id") or found[0].get("networkId") or "")
    return key or None
