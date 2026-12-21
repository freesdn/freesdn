# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The VPN connectivity check and a site's VPN test reach what Tailscale does not know.

Found on fsdn-lab (2026-12-09): FreeSDN's own WireGuard connection to the lab OpenWrt
was up, the router's address across it answered pings from FreeSDN's api container,
and ``POST /vpn/connectivity`` said unreachable: it asked only ``tailscale ping``,
which knows only tailnet devices. A site's VPN test did the same for OpenVPN, so an
OpenVPN site always tested "disconnected"; a WireGuard site tested "connected" on a
recent handshake alone, which a router that refuses the tunnel's traffic still gives.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.api.v1.endpoints import vpn as vpn_ep
from app.schemas.vpn import ConnectivityCheckRequest


class _Manager:
    def __init__(self, tailnet: dict[str, Any], healthy: bool = True) -> None:
        self.tailscale = SimpleNamespace(
            check_connectivity=AsyncMock(return_value=tailnet),
            ping=AsyncMock(return_value=None),
        )
        self.netbird = SimpleNamespace(ping=AsyncMock(return_value=None))
        self.wireguard = SimpleNamespace(
            check_tunnel_health=AsyncMock(return_value={"healthy": healthy})
        )


@pytest.fixture
def pinged(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """The plain ping: which targets it was asked about, and what each answers."""
    seen: dict[str, Any] = {"asked": [], "answers": {}}

    async def _ping(target: str, timeout: float = 5.0) -> float | None:
        seen["asked"].append(target)
        return seen["answers"].get(target)

    monkeypatch.setattr(vpn_ep, "icmp_ping", _ping)
    return seen


def _use(monkeypatch: pytest.MonkeyPatch, manager: _Manager) -> None:
    monkeypatch.setattr(vpn_ep, "get_vpn_manager", lambda: manager)


async def test_a_target_off_the_tailnet_gets_a_plain_ping(monkeypatch, pinged) -> None:
    _use(monkeypatch, _Manager({"reachable": False, "device": None, "latency_ms": None}))
    pinged["answers"]["198.18.44.1"] = 0.3

    out = await vpn_ep.check_connectivity(ConnectivityCheckRequest(target="198.18.44.1"))

    assert (out.reachable, out.latency_ms, out.connection_type) == (True, 0.3, None)
    assert pinged["asked"] == ["198.18.44.1"]


async def test_a_tailnet_device_is_answered_by_tailscale(monkeypatch, pinged) -> None:
    device = {"name": "branch", "ip": "100.64.0.7", "online": True, "direct": False}
    _use(
        monkeypatch,
        _Manager(
            {"reachable": True, "device": device, "latency_ms": 41.0, "connection_type": "relayed"}
        ),
    )

    out = await vpn_ep.check_connectivity(ConnectivityCheckRequest(target="branch"))

    assert (out.reachable, out.latency_ms, out.connection_type) == (True, 41.0, "relayed")
    assert pinged["asked"] == []


async def test_an_offline_tailnet_device_is_not_pinged_around_tailscale(
    monkeypatch, pinged
) -> None:
    device = {"name": "branch", "ip": "100.64.0.7", "online": False, "direct": False}
    _use(monkeypatch, _Manager({"reachable": False, "device": device, "latency_ms": None}))

    out = await vpn_ep.check_connectivity(ConnectivityCheckRequest(target="branch"))

    assert out.reachable is False and pinged["asked"] == []


def _site_test(monkeypatch, manager: _Manager, **config: Any) -> SimpleNamespace:
    site_config = SimpleNamespace(status="unknown", last_health_check=None, **config)
    monkeypatch.setattr(vpn_ep, "_verify_site_org", AsyncMock())
    monkeypatch.setattr(vpn_ep.svc, "get_site_config", AsyncMock(return_value=site_config))
    _use(monkeypatch, manager)
    return site_config


async def _run_site_test() -> dict[str, Any]:
    session = SimpleNamespace(flush=AsyncMock())
    return await vpn_ep.test_site_vpn(uuid4(), session=session, user=SimpleNamespace())


async def test_an_openvpn_site_is_tested_with_a_plain_ping(monkeypatch, pinged) -> None:
    config = _site_test(monkeypatch, _Manager({}), vpn_type="openvpn", health_check_ip="10.8.0.1")
    pinged["answers"]["10.8.0.1"] = 12.5

    result = await _run_site_test()

    assert (result["vpn_connected"], result["latency_ms"]) == (True, 12.5)
    assert config.status == "connected"


@pytest.mark.parametrize(
    ("healthy", "answers", "connected"),
    [(True, 0.3, True), (True, None, False), (False, 0.3, False)],
    ids=["handshake-and-answer", "handshake-but-refused", "no-handshake"],
)
async def test_a_wireguard_site_needs_a_handshake_and_its_health_ip(
    monkeypatch, pinged, healthy: bool, answers: float | None, connected: bool
) -> None:
    config = _site_test(
        monkeypatch,
        _Manager({}, healthy=healthy),
        vpn_type="wireguard",
        wireguard_interface="wged875e349a3c",
        health_check_ip="198.18.44.1",
    )
    pinged["answers"]["198.18.44.1"] = answers

    result = await _run_site_test()

    assert result["vpn_connected"] is connected
    assert config.status == ("connected" if connected else "disconnected")


async def test_a_site_health_address_no_far_side_has_is_never_pinged(monkeypatch, pinged) -> None:
    """an address no tunnel's far side has (cloud
    metadata here) is not pinged, so the test says nothing about what the server
    reaches."""
    _site_test(monkeypatch, _Manager({}), vpn_type="openvpn", health_check_ip="169.254.169.254")
    pinged["answers"]["169.254.169.254"] = 1.0

    result = await _run_site_test()

    assert pinged["asked"] == []
    assert result["vpn_connected"] is False
