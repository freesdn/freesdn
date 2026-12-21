# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""``/vpn/status`` says what the VPN daemons see, not fixed values.

It answered ``tailscale_connected`` false, ``wireguard_tunnels`` 0 and ``total_peers`` 0
whatever ran (found in the 27.01 /vpn sweep). They now come from the live view the VPN
page reads (Tailscale, FreeSDN's WireGuard tunnels, NetBird), and a WireGuard tunnel
counts its peers. A daemon read that fails counts as nothing seen.

Real PostgreSQL through the ``db_session`` savepoint fixture; the request goes through
the real endpoint with the VPN manager replaced."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import vpn as vpn_endpoints
from app.core.security import create_access_token, get_password_hash
from app.db.session import get_session
from app.main import app
from app.models.core import Organization, User
from app.services.vpn_integration import (
    VPNConnection,
    VPNStatus,
    VPNType,
    _apply_peer_stats,
)


@pytest.fixture
async def token(db_session: AsyncSession) -> AsyncIterator[str]:
    org = Organization(id=uuid4(), name="Status probe", slug="status-" + uuid4().hex[:10])
    db_session.add(org)
    await db_session.flush()
    admin = User(
        id=uuid4(),
        email=f"status-{uuid4().hex[:8]}@example.com",
        username=f"status-{uuid4().hex[:8]}",
        hashed_password=get_password_hash("Status-Probe-Passw0rd!"),
        role="org_admin",
        is_active=True,
        is_verified=True,
        organization_id=org.id,
    )
    db_session.add(admin)
    await db_session.flush()

    async def _session() -> AsyncIterator[AsyncSession]:
        yield db_session

    app.dependency_overrides[get_session] = _session
    try:
        yield create_access_token(str(admin.id), token_version=admin.token_version)
    finally:
        app.dependency_overrides.pop(get_session, None)


class _Manager:
    def __init__(self, live: list[VPNConnection] | Exception) -> None:
        self.live = live

    async def get_all_connections(self) -> list[VPNConnection]:
        if isinstance(self.live, Exception):
            raise self.live
        return self.live


async def _status(token: str) -> dict[str, Any]:
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get(
            "/api/v1/vpn/status", headers={"Authorization": f"Bearer {token}"}
        )
    assert response.status_code == 200, response.text
    return response.json()


def _conn(cid: str, vpn_type: VPNType, peers: int | None) -> VPNConnection:
    extra = {} if peers is None else {"peer_count": peers}
    return VPNConnection(
        id=cid, name=cid, vpn_type=vpn_type, status=VPNStatus.CONNECTED, extra_data=extra
    )


async def test_the_status_counts_what_the_daemons_see(
    token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    live = [
        _conn("tailscale-self", VPNType.TAILSCALE, 3),
        _conn("wg0", VPNType.WIREGUARD, 2),
        _conn("wg1", VPNType.WIREGUARD, None),
        _conn("netbird-self", VPNType.NETBIRD, 4),
    ]
    monkeypatch.setattr(vpn_endpoints, "get_vpn_manager", lambda: _Manager(live))

    body = await _status(token)

    assert (body["tailscale_connected"], body["wireguard_tunnels"], body["total_peers"]) == (
        True,
        2,
        9,
    )


async def test_a_daemon_read_that_fails_is_nothing_seen(
    token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        vpn_endpoints, "get_vpn_manager", lambda: _Manager(RuntimeError("sidecar down"))
    )

    body = await _status(token)

    assert (body["tailscale_connected"], body["wireguard_tunnels"], body["total_peers"]) == (
        False,
        0,
        0,
    )


def test_a_wireguard_tunnel_counts_its_peers() -> None:
    conn = VPNConnection(id="wg0", name="wg0", vpn_type=VPNType.WIREGUARD)
    _apply_peer_stats(
        conn,
        [
            ["203.0.113.1:51820", "10.0.0.2/32", "1765000000", "10", "20"],
            ["(none)", "10.0.0.3/32", "0", "0", "0"],
            ["not", "a", "peer", "row"],
        ],
    )
    assert conn.extra_data["peer_count"] == 2
    assert (conn.rx_bytes, conn.tx_bytes) == (10, 20)
