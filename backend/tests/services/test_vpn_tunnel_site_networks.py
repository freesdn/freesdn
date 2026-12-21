# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""``generate-keys`` takes the networks behind each side from the site, as CIDRs.

A site holds its subnets as ``{"cidr": ..., "name": ...}`` entries, and the whole
entries were handed on as the tunnel's allowed IPs, which no gateway takes (the push
refused them as not valid networks). A site with no subnets got ``0.0.0.0/0``, and a
gateway that routes a peer's allowed IPs (OPNsense) would have taken that as a default
route into the tunnel. Found building a tunnel between the lab firewalls (fsdn-lab,
2026-12-09).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.services.vpn_key_exchange import VPNKeyExchangeService


class _Result:
    def __init__(self, value: Any) -> None:
        self._value = value

    def scalar_one_or_none(self) -> Any:
        return self._value


def _tunnel() -> Any:
    return SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        site_a_id=uuid4(),
        site_b_id=uuid4(),
        config_a={"role": "site_a"},
        config_b={"role": "site_b"},
        status="pending",
        error_message=None,
    )


def _service(*site_subnets: Any) -> tuple[VPNKeyExchangeService, Any]:
    """Side A's site, then side B's, as the database answers them."""
    tunnel = _tunnel()
    sites = [SimpleNamespace(subnets=subnets) for subnets in site_subnets]
    db = SimpleNamespace(
        flush=AsyncMock(), execute=AsyncMock(side_effect=[_Result(s) for s in sites])
    )
    svc = VPNKeyExchangeService(db)  # type: ignore[arg-type]
    svc._load_tunnel = AsyncMock(return_value=tunnel)  # type: ignore[method-assign]
    return svc, tunnel


async def test_the_sites_subnets_are_the_networks_behind_each_side() -> None:
    svc, tunnel = _service(
        [{"cidr": "10.251.1.0/24", "name": "LAN"}],
        [
            {"cidr": "10.251.4.0/24", "name": "CHR LAN"},
            "10.251.5.0/24",  # an older row holds plain strings
            {"cidr": "not a network"},
            {"cidr": "10.251.4.0/24"},  # listed twice
        ],
    )

    summary = await svc.generate_s2s_wireguard_config(tunnel.id, tunnel.organization_id)

    # Side A's peer is side B: B's networks go through the tunnel from A, and back.
    assert tunnel.config_a["allowed_ips"] == ["10.251.4.0/24", "10.251.5.0/24"]
    assert tunnel.config_b["allowed_ips"] == ["10.251.1.0/24"]
    assert summary["site_a"]["allowed_ips"] == ["10.251.4.0/24", "10.251.5.0/24"]


@pytest.mark.parametrize("bare", ["a", "b", "both"])
async def test_a_site_without_subnets_is_refused_and_nothing_changes(bare: str) -> None:
    lan = [{"cidr": "10.251.1.0/24"}]
    svc, tunnel = _service(
        [] if bare in ("a", "both") else lan, [] if bare in ("b", "both") else lan
    )
    before = (dict(tunnel.config_a), dict(tunnel.config_b), tunnel.status)

    with pytest.raises(HTTPException) as refused:
        await svc.generate_s2s_wireguard_config(tunnel.id, tunnel.organization_id)

    assert refused.value.status_code == 422
    assert "lists no subnets" in refused.value.detail
    assert "Nothing was changed" in refused.value.detail
    assert (tunnel.config_a, tunnel.config_b, tunnel.status) == before
    assert "0.0.0.0/0" not in str(tunnel.config_a) + str(tunnel.config_b)


async def test_generate_keys_for_a_tunnel_that_is_gone_is_a_404(db_session) -> None:
    """generate-keys on a deleted tunnel answered 500 (its lookup raised a ValueError the
    route never caught; fsdn-lab, 2026-12-10)."""
    from app.api.v1.endpoints import vpn as vpn_ep

    user = SimpleNamespace(organization_id=uuid4(), is_superuser=False)
    with pytest.raises(HTTPException) as gone:
        await vpn_ep.generate_tunnel_keys(
            uuid4(),
            session=db_session,
            current_user=user,
            site_a_endpoint="192.0.2.11",
            site_b_endpoint="192.0.2.14",
            site_a_port=51820,
            site_b_port=51821,
            mtu=None,
        )
    assert (gone.value.status_code, gone.value.detail) == (404, "Tunnel not found")
