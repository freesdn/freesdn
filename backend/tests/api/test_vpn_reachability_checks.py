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

import asyncio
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
    known = {"vpn_endpoint": None, "wireguard_endpoint": None, **config}
    site_config = SimpleNamespace(id=uuid4(), status="unknown", last_health_check=None, **known)
    monkeypatch.setattr(vpn_ep, "_verify_site_org", AsyncMock())
    monkeypatch.setattr(vpn_ep.svc, "get_site_config", AsyncMock(return_value=site_config))
    _use(monkeypatch, manager)
    return site_config


async def _run_site_test() -> dict[str, Any]:
    config = await vpn_ep.svc.get_site_config()  # type: ignore[call-arg]
    session = SimpleNamespace(flush=AsyncMock(), scalar=AsyncMock(return_value=config))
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
    assert (result["checked"], result["vpn_connected"]) == (False, False)
    assert result["error"].startswith("Not checked: no device can have")


# ── a tunnel nothing here can see (E306) ─────────────────────────────────────


@pytest.mark.parametrize(
    "config",
    [
        {"vpn_type": "ipsec"},
        {"vpn_type": "zerotier"},
        {"vpn_type": "wireguard", "wireguard_interface": None},
        {"vpn_type": "openvpn", "openvpn_config_path": None},
    ],
    ids=lambda c: c["vpn_type"],
)
async def test_a_site_that_was_not_probed_is_not_stored_as_disconnected(
    monkeypatch, pinged, config: dict[str, Any]
) -> None:
    """E306: with no health check address, or a type the test knew nothing about, "Test"
    stored "disconnected" for a tunnel it never looked at."""
    site = _site_test(monkeypatch, _Manager({}), health_check_ip=None, **config)

    result = await _run_site_test()

    assert (site.status, site.last_health_check) == ("unknown", None)
    assert pinged["asked"] == []
    # And says so, instead of a test that failed for no reason.
    assert result["checked"] is False
    assert result["error"].endswith("Set a health check IP to have it pinged.")


async def test_an_ipsec_site_with_a_health_address_is_pinged(monkeypatch, pinged) -> None:
    """E306: its far side answers a plain ping; the test never sent one."""
    site = _site_test(monkeypatch, _Manager({}), vpn_type="ipsec", health_check_ip="10.8.0.1")
    pinged["answers"]["10.8.0.1"] = 9.0

    result = await _run_site_test()

    assert (result["vpn_connected"], result["latency_ms"]) == (True, 9.0)
    assert (result["checked"], result["error"]) == (True, None)
    assert site.status == "connected"


def _preflight(monkeypatch, manager: Any, answers: dict[str, float], **config: Any) -> Any:
    from app.services import vpn_integration
    from app.services.vpn_preflight import VPNPreflightService

    site = SimpleNamespace(
        **{
            "enabled": True, "status": "unknown", "health_check_ip": None,
            "wireguard_interface": None, "openvpn_config_path": None,
            "vpn_endpoint": None, "wireguard_endpoint": None, **config,
        }
    )  # fmt: skip

    async def _ping(target: str, timeout: float = 3.0) -> float | None:
        return answers.get(target)

    svc = VPNPreflightService(SimpleNamespace())  # type: ignore[arg-type]
    monkeypatch.setattr(svc, "_get_site_vpn_config", AsyncMock(return_value=site))
    monkeypatch.setattr(svc, "_ping", _ping)
    monkeypatch.setattr(vpn_integration, "get_vpn_manager", lambda: manager)
    return svc


@pytest.mark.parametrize("answers", [["10.8.0.2"], []], ids=["one of three", "none"])
async def test_a_device_that_was_not_reached_in_time_is_not_left_out(
    monkeypatch, answers: list[str]
) -> None:
    """E859: when the 30 seconds were over, the answers that were there were thrown away and
    the page said that the site has no devices."""
    from app.services import vpn_preflight

    devices = [
        SimpleNamespace(id=uuid4(), name=f"d{n}", device_type="switch", ip_address=f"10.8.0.{n}")
        for n in (1, 2, 3)
    ]
    rows = SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: devices))
    session = SimpleNamespace(execute=AsyncMock(return_value=rows))
    up = vpn_preflight.PreflightResult(reachable=True)

    async def _ping(_self: Any, target: str) -> float:
        if target not in answers:
            await asyncio.sleep(5)
        return 1.5

    service = vpn_preflight.VPNPreflightService
    monkeypatch.setattr(service, "check_site_reachable", AsyncMock(return_value=up))
    monkeypatch.setattr(service, "_ping", _ping)
    monkeypatch.setattr(service, "TOTAL_TIMEOUT", 0.2)
    monkeypatch.setattr(vpn_ep, "_verify_site_org", AsyncMock())
    user = SimpleNamespace(organization_id=uuid4())

    out = await vpn_ep.site_reachability(uuid4(), session=session, current_user=user)

    shown = {d["ip"]: (d["reachable"], d["latency_ms"]) for d in out["devices"]}
    assert shown == {
        d.ip_address: (True, 1.5) if d.ip_address in answers else (None, None) for d in devices
    }
    late = [d["error"] for d in out["devices"] if d["reachable"] is None]
    assert late == ["Not checked: the time for this check ran out"] * (3 - len(answers))


async def test_a_connected_tailscale_site_passes_the_preflight(monkeypatch) -> None:
    """E306: the status is an object, read as a dict: every Tailscale site failed."""
    status = SimpleNamespace(is_connected=True, backend_state="Running")
    manager = SimpleNamespace(tailscale=SimpleNamespace(get_status=AsyncMock(return_value=status)))

    result = await _preflight(monkeypatch, manager, {}, vpn_type="tailscale").check_site_reachable(
        uuid4()
    )

    assert (result.reachable, result.skipped, result.error) == (True, False, None)


async def test_a_tunnel_that_cannot_be_seen_is_not_reported_down(monkeypatch) -> None:
    """E306: "reachable: false" for every IPsec site, whatever the tunnel did."""
    svc = _preflight(monkeypatch, SimpleNamespace(), {}, vpn_type="ipsec")

    result = await svc.check_site_reachable(uuid4())

    assert (result.reachable, result.skipped) == (True, True)
    assert result.error.startswith("Not checked")


@pytest.mark.parametrize("answers", [{"10.8.0.1": 4.0}, {}], ids=["answers", "silent"])
async def test_its_health_address_decides(monkeypatch, answers: dict[str, float]) -> None:
    """E306."""
    svc = _preflight(
        monkeypatch, SimpleNamespace(), answers, vpn_type="ipsec", health_check_ip="10.8.0.1"
    )

    result = await svc.check_site_reachable(uuid4())

    assert (result.reachable, result.skipped) == (bool(answers), False)


_OWN_ADDRESS = [
    {"vpn_endpoint": "203.0.113.5"},
    {"vpn_endpoint": "203.0.113.5:1194"},
    {"vpn_endpoint": None, "wireguard_endpoint": "203.0.113.5:51820"},
    {"health_check_ip": "2001:db8::5", "vpn_endpoint": "[2001:DB8:0::5]:51820"},
    {"health_check_ip": "vpn.example.net", "vpn_endpoint": "VPN.example.net"},
]


@pytest.mark.parametrize("config", _OWN_ADDRESS)
async def test_the_servers_own_address_is_no_health_check(
    monkeypatch, pinged, config: dict[str, Any]
) -> None:
    """E311: an import used to save it. It answers with the tunnel down, so the site tested
    "connected"; those rows are still there."""
    settings = {"vpn_type": "ipsec", "health_check_ip": "203.0.113.5", **config}
    pinged["answers"][settings["health_check_ip"]] = 9.0
    site = _site_test(monkeypatch, _Manager({}), **settings)

    result = await _run_site_test()

    assert (result["vpn_connected"], site.status, pinged["asked"]) == (False, "unknown", [])
    # An address is set, so "set one" is no help: it is the wrong one.
    assert result["checked"] is False
    assert f"{settings['health_check_ip']} is the VPN server's own" in result["error"]


@pytest.mark.parametrize("config", _OWN_ADDRESS)
async def test_the_preflight_does_not_ping_the_server_either(
    monkeypatch, config: dict[str, Any]
) -> None:
    """E311."""
    settings = {"vpn_type": "ipsec", "health_check_ip": "203.0.113.5", **config}
    svc = _preflight(monkeypatch, SimpleNamespace(), {settings["health_check_ip"]: 9.0}, **settings)

    result = await svc.check_site_reachable(uuid4())

    assert (result.skipped, result.latency_ms) == (True, None)
    assert f"{settings['health_check_ip']} is the VPN server's own" in result.error


@pytest.mark.parametrize("vpn_type", ["openvpn", "ipsec"])
@pytest.mark.parametrize("address", ["192.168.1.1", "10.20.0.1", "100.64.3.1", "fd00:20::1"])
async def test_a_servers_own_private_address_is_no_health_check_either(
    monkeypatch, pinged, vpn_type: str, address: str
) -> None:
    """E311: a gateway in the same building is reached directly. It answered with the
    tunnel down, and the site read as connected."""
    config = {"vpn_type": vpn_type, "health_check_ip": address, "vpn_endpoint": address}
    pinged["answers"][address] = 9.0
    site = _site_test(monkeypatch, _Manager({}), openvpn_config_path=None, **config)

    result = await _run_site_test()
    preflight = await _preflight(
        monkeypatch, SimpleNamespace(), {address: 9.0}, **config
    ).check_site_reachable(uuid4())

    assert (result["checked"], site.status, pinged["asked"]) == (False, "unknown", [])
    assert f"{address} is the VPN server's own address" in result["error"]
    assert (preflight.skipped, preflight.latency_ms) == (True, None)
    assert preflight.error == result["error"]


@pytest.mark.parametrize("healthy", [True, False], ids=["handshake", "no-handshake"])
async def test_a_handshake_still_says_whether_such_a_tunnel_is_up(
    monkeypatch, pinged, healthy: bool
) -> None:
    """E311: WireGuard's own state is seen from here, and needs no address."""
    from app.services import vpn_integration

    manager = _Manager({}, healthy=healthy)
    monkeypatch.setattr(vpn_integration, "get_vpn_manager", lambda: manager)
    site = _site_test(
        monkeypatch, manager, vpn_type="wireguard", wireguard_interface="wged875e349a3c",
        health_check_ip="192.168.1.1", wireguard_endpoint="192.168.1.1:51820",
    )  # fmt: skip

    result = await _run_site_test()

    assert (result["checked"], result["vpn_connected"], result["error"]) == (True, healthy, None)
    assert site.status == ("connected" if healthy else "disconnected")
    assert pinged["asked"] == []


async def test_an_address_behind_the_server_is_still_pinged(monkeypatch, pinged) -> None:
    """E311, the control."""
    _site_test(
        monkeypatch, _Manager({}), vpn_type="ipsec", health_check_ip="10.8.0.1",
        vpn_endpoint="203.0.113.5:1194",
    )  # fmt: skip
    pinged["answers"]["10.8.0.1"] = 9.0

    assert (await _run_site_test())["vpn_connected"] is True
