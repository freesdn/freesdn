# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Shared gateway adapter construction helpers.
=============================================

Provides reusable helpers for building adapters from
``GatewayConnection`` records.  Used by gateway services,
passthrough endpoints, and the legacy firewall gateway API.
"""

from __future__ import annotations

from contextlib import nullcontext
from typing import TYPE_CHECKING, Any
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.base import BaseAdapter
from app.adapters.registry import adapter_registry
from app.core.crypto import decrypt_dict
from app.core.site_access import assert_can_access_site, reachable_site_ids
from app.modules.firewall.models import GatewayConnection

if TYPE_CHECKING:
    from app.core.dependencies import CurrentUser


async def get_gateway(
    db: AsyncSession,
    gateway_id: UUID,
    *,
    organization_id: UUID | None = None,
    current_user: CurrentUser | None = None,
    fresh: bool = False,
) -> GatewayConnection:
    """
    Fetch a non-deleted ``GatewayConnection`` by ID, or raise *404*.

    When *organization_id* is supplied the gateway and its site must
    belong to that organisation, otherwise a 404 is returned,
    preventing cross-tenant access. A gateway need not have a site: the
    tools page said "Gateway not found" for one without (E1607).

    When *current_user* is supplied the per-user site grant is also
    enforced (no-op for super_admin / org_admin), so a site-limited
    user cannot reach a gateway in a sibling site of the same org, nor
    one without a site, as on the gateway pages.

    *fresh*: the row as it is now, read again in an action's turn, not as this session
    first loaded it.
    """
    q = select(GatewayConnection).where(
        GatewayConnection.id == gateway_id,
        GatewayConnection.deleted_at.is_(None),
    )
    if organization_id is not None:
        from app.models.core import Site

        org_sites = select(Site.id).where(Site.organization_id == organization_id).scalar_subquery()
        q = q.where(
            GatewayConnection.org_id == organization_id,
            or_(GatewayConnection.site_id.is_(None), GatewayConnection.site_id.in_(org_sites)),
        )
    if fresh:
        q = q.execution_options(populate_existing=True)
    result = await db.execute(q)
    gw = result.scalar_one_or_none()
    if gw is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Gateway not found")
    if current_user is not None:
        if gw.site_id is None and reachable_site_ids(current_user) is not None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Gateway not found")
        assert_can_access_site(current_user, gw.site_id, detail="Gateway not found")
    return gw


def build_adapter(gw: GatewayConnection) -> BaseAdapter:
    """
    Create an adapter instance from a ``GatewayConnection``.

    Decrypts credentials and resolves the vendor-specific
    username / password mapping automatically. Only the vendor's allow-listed
    options from ``gw.settings`` reach the constructor (see
    ``app.modules.firewall.adapter_settings``); the JSON used to be splatted in
    whole, so any key in it became an adapter argument.
    """
    from app.modules.firewall.adapter_settings import gateway_adapter_settings
    from app.modules.firewall.gateway_credentials import adapter_login

    if getattr(gw, "deleted_at", None) is not None:
        # A soft-deleted gateway is never contacted, for a read or a write:
        # FreeSDN no longer manages it. Every caller that loaded the row without
        # the deleted_at filter is refused here instead of reaching the device.
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Gateway not found")
    creds = decrypt_dict(gw.credentials or {})
    username, password = adapter_login(gw.vendor, creds)
    return adapter_registry.create_adapter(
        adapter_id=gw.vendor,
        host=gw.host,
        username=username,
        password=password,
        port=gw.port,
        verify_ssl=gw.verify_ssl,
        **gateway_adapter_settings(gw.vendor, gw.settings, gateway_id=gw.id),
    )


async def limb_refusal(adapter: Any, name: str, tag: int, *, connected: bool = False) -> str | None:
    """None when the limb ``name`` can take VLAN ``tag``; otherwise why not, in its
    adapter's words (``vlan_placement_problem``, which only MikroTik has: a router with
    several bridges and none named for its VLANs). It was found out at the limb's own
    step, after the brain or other limbs had the VLAN (E262, E607). An adapter without the
    check can, and is not connected for it. ``connected``: the caller has it open."""
    if not hasattr(adapter, "vlan_placement_problem"):
        return None
    async with nullcontext() if connected else adapter:
        reason = await adapter.vlan_placement_problem(tag)
    return f"{name} cannot take VLAN {tag}: {reason}" if reason else None


async def removal_refusal(
    adapter: Any, name: str, params: dict[str, Any], *, connected: bool = False
) -> str | None:
    """None when the undo of a distribution can delete its VLAN on the gateway ``name``;
    otherwise why not, in its adapter's words (``vlan_removal_problem``: MikroTik and OpenWrt,
    where somebody's own DHCP server would go off the air with it). Only the delete itself
    asked, the undo's last step, after the other gateways had lost the VLAN (review of 12-29).
    ``params``: the delete's own. ``connected``: the caller has the adapter open."""
    if not hasattr(adapter, "vlan_removal_problem"):
        return None
    async with nullcontext() if connected else adapter:
        reason = await adapter.vlan_removal_problem(**params)
    return f"VLAN {params.get('vlan_id')} stays on {name}: {reason}" if reason else None
