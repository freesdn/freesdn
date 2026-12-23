# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN — Gateway UniFi Routing service (static routes).

Features (``unifi.routing.*``): create/update/delete for static routes.
Generic reads + applier via the shared base.
"""

from __future__ import annotations

import ipaddress
from typing import Any
from uuid import UUID

from fastapi import HTTPException

from app.core.url_secrets import exception_text, reply_text
from app.services.adapter_unifi_common import GatewayUniFiServiceBase

_APPLY: dict[tuple[str, str], str] = {
    ("unifi.routing.create", "create"): "create_route",
    ("unifi.routing.update", "update"): "update_route",
    ("unifi.routing.delete", "delete"): "delete_route",
}


def _static_route(form: dict[str, Any]) -> dict[str, Any]:
    """The routing tab's ``{name, network, nexthop}`` as the controller's route object.

    The tab staged its own field names, which the controller refuses
    (api.err.RoutingTypeRequired, lab Network 11.1.61, 2026-12-15); this object is the
    one it created there.
    """
    name = str(form.get("name") or "").strip()
    network = str(form.get("network") or "").strip()
    nexthop = str(form.get("nexthop") or "").strip()
    if not (name and network and nexthop):
        raise HTTPException(
            422,
            detail=(
                "unifi.routing.create needs name, network and nexthop (or the controller's "
                "own route object with its type); nothing was staged"
            ),
        )
    try:
        net = ipaddress.ip_network(network, strict=False)
        hop = ipaddress.ip_address(nexthop)
    except ValueError as exc:
        raise HTTPException(
            422,
            detail=reply_text(f"unifi.routing.create: {exception_text(exc)}; nothing was staged"),
        ) from exc
    if net.version != hop.version:
        raise HTTPException(
            422,
            detail=(
                f"unifi.routing.create: the next hop {hop} is not an IPv{net.version} "
                "address; nothing was staged"
            ),
        )
    return {
        "name": name,
        "type": "static-route",
        "static-route_type": "nexthop-route",
        "static-route_network": str(net),
        "static-route_nexthop": str(hop),
        "static-route_distance": 1,
        "enabled": True,
    }


class GatewayUniFiRoutingService(GatewayUniFiServiceBase):
    """Live reads + staged writes for UniFi static routes."""

    FEATURE_PREFIX = "unifi.routing."
    APPLY_MAP = _APPLY
    # A change the applier has no entry for is refused when staged, not left pending
    # for an apply that can only fail (lab sweep 2026-12-10).
    STAGED_WRITES = _APPLY

    def prepare_staged_change(
        self,
        *,
        feature: str,
        operation: str,
        payload: dict[str, Any],
        target_id: str | None,
    ) -> tuple[dict[str, Any], str | None]:
        payload, target_id = super().prepare_staged_change(
            feature=feature, operation=operation, payload=payload, target_id=target_id
        )
        if feature != "unifi.routing.create" or operation != "create":
            return payload, target_id
        body = self._body(payload)
        if body.get("type"):
            return payload, target_id  # already the controller's own route object
        route = _static_route(body)
        if "site" in payload:
            route = {"site": payload["site"], **route}
        return route, target_id

    async def list_routing(
        self, controller_id: UUID, organization_id: UUID, site: str, *, is_superuser: bool = False
    ) -> dict[str, Any]:
        return await self._read_collection(
            "list_routing", controller_id, organization_id, site, is_superuser=is_superuser
        )
