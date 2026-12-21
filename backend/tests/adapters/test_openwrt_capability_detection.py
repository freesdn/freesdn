# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A fresh OpenWrt adapter looks at the router's packages before it answers.

Each gateway request builds an adapter and only connects it. Until 27.01 nothing but
``test_connection`` read the package list, so on a router WITH WireGuard every
WireGuard read answered "none" and every WireGuard write "WireGuard not installed";
the device summary reported ``capabilities: {}`` (seen on the lab OpenWrt 25.12,
2026-12-07: empty after connect, filled only after a connection test).
"""

from __future__ import annotations

from typing import Any

from app.adapters.openwrt.adapter import OpenWRTAdapter
from tests.adapters.test_openwrt_section_identity import FakeUci


class Router(FakeUci):
    """A router whose rpcd answers ``rpc-sys packagelist``."""

    def __init__(self, packages: list[str], uci: dict[str, list[dict[str, Any]]]) -> None:
        super().__init__(uci)
        self.installed = packages
        self.package_reads = 0

    async def get_package_list(self) -> dict[str, Any]:
        self.package_reads += 1
        return {"packages": dict.fromkeys(self.installed, "1.0")}


def _fresh(router: Router) -> OpenWRTAdapter:
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    adapter._api = router  # type: ignore[assignment]
    return adapter


_WG0 = {".type": "interface", ".name": "wg0", "proto": "wireguard", "listen_port": "51820"}


async def test_a_fresh_adapter_reads_the_wireguard_the_router_has() -> None:
    router = Router(["luci-base", "wireguard-tools"], {"network": [dict(_WG0)]})
    adapter = _fresh(router)
    servers = await adapter.get_wireguard_servers()
    assert servers.success and servers.data["count"] == 1
    status = await adapter.get_vpn_status()
    assert [t["name"] for t in status.data["tunnels"]["wireguard"]] == ["wg0"]
    assert router.package_reads == 1  # asked once per adapter


async def test_a_fresh_adapter_edits_the_wireguard_the_router_has() -> None:
    router = Router(["wireguard-tools"], {"network": [dict(_WG0)]})
    (server,) = (await _fresh(router).get_wireguard_servers()).data["servers"]
    result = await _fresh(router).update_wireguard_server(server["id"], {"listen_port": 51821})
    assert result.success, result.error
    assert router.packages["network"][0]["listen_port"] == "51821"


async def test_without_the_package_the_answer_says_so() -> None:
    router = Router(["luci-base"], {"network": [dict(_WG0)]})
    result = await _fresh(router).update_wireguard_server("wg0", {"listen_port": 51821})
    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert router.packages["network"][0]["listen_port"] == "51820"


async def test_the_device_summary_names_what_the_router_has() -> None:
    router = Router(["luci-base", "openvpn-openssl"], {})

    async def answer(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return {}

    for read in ("get_board_info", "get_system_info", "get_network_interfaces", "get_services"):
        setattr(router, read, answer)
    summary = await _fresh(router).get_device_summary()
    assert summary.success, summary.error
    assert summary.data["capabilities"]["openvpn"] is True
    assert summary.data["capabilities"]["wireguard"] is False
    assert summary.data["capabilities"]["luci"] is True
