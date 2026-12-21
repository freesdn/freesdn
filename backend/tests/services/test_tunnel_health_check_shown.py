# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A tunnel's reply says how its health is checked, or that it is not (SORT row 102).

A site-to-site tunnel with only a peer endpoint has no address to ping (the far
gateway's public address answering says nothing of the tunnel) and no WireGuard key to
read a handshake: the health task never checked it, and the page showed no result and
no reason. The reply now says ``not_checked`` with why, from the rule the task uses.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.api.v1.endpoints.vpn_orchestration import SiteToSiteTunnelResponse
from app.services.vpn_tunnel_handshakes import tunnel_health_check, tunnel_ping_target


def _tunnel(status: str = "active", keyed: bool = False, **config: Any) -> Any:
    return SimpleNamespace(
        status=status,
        gateway_a_device_id=uuid4(),
        gateway_b_device_id=uuid4(),
        config_a={**config, **({"peer_public_key": "far-side-public-key"} if keyed else {})},
        config_b={},
    )


@pytest.mark.parametrize(
    ("tunnel", "how", "why"),
    [
        (_tunnel(keyed=True), "handshake", None),
        (_tunnel(health_check_ip="10.8.0.1"), "ping", None),
        (_tunnel(endpoint="10.8.0.2"), "ping", None),
        (_tunnel(peer_endpoint="203.0.113.9:51820"), "not_checked", "no health check address"),
        (_tunnel(health_check_ip="far.example"), "not_checked", "a name"),
        (_tunnel(health_check_ip="169.254.169.254"), "not_checked", "link-local"),
        (_tunnel(status="disabled", keyed=True), "not_checked", "while the tunnel is disabled"),
    ],
    ids=["handshake", "health-ip", "endpoint", "peer-endpoint", "name", "blocked", "disabled"],
)
def test_the_way_a_tunnel_is_checked_is_told(tunnel: Any, how: str, why: str | None) -> None:
    got_how, got_why = tunnel_health_check(tunnel)
    assert got_how == how
    if why is None:
        assert got_why is None
    else:
        assert got_why is not None and why in got_why


def test_the_ping_target_is_the_address_the_task_pings() -> None:
    assert tunnel_ping_target(_tunnel(health_check_ip=" 10.8.0.1 ")) == ("10.8.0.1", None)
    assert tunnel_ping_target(_tunnel(peer_endpoint="203.0.113.9:51820"))[0] is None


def _reply(**config: Any) -> SiteToSiteTunnelResponse:
    return SiteToSiteTunnelResponse(
        id=uuid4(),
        organization_id=uuid4(),
        site_a_id=uuid4(),
        site_b_id=uuid4(),
        gateway_a_device_id=uuid4(),
        status="active",
        config_a=config,
    )


def test_the_reply_says_a_tunnel_with_only_a_peer_endpoint_is_not_checked() -> None:
    reply = _reply(peer_endpoint="203.0.113.9:51820")

    assert reply.health_check == "not_checked"
    assert reply.health_check_reason and "Not checked" in reply.health_check_reason
    assert reply.model_dump()["health_check"] == "not_checked"


def test_the_reply_says_a_keyed_tunnel_is_checked_by_its_handshake() -> None:
    reply = _reply(peer_public_key="far-side-public-key")

    assert (reply.health_check, reply.health_check_reason) == ("handshake", None)
