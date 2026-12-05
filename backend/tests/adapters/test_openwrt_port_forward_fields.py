# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An OpenWrt port forward from the gateway API keeps its source restriction.

The adapter dropped ``source_net`` and ``target_port`` and took the outside port
from ``source_port``: a forward for one remote network matched every source and
every port on the zone, and went to the wrong inside port. fw4's redirect names
are ``src_ip`` (who may connect), ``src_port`` (their port), ``src_dport`` (the
outside port) and ``dest_ip`` / ``dest_port`` (the inside host and port).
Addresses are documentation ranges.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.modules.firewall.schemas import PortForwardRequest

FORWARD = PortForwardRequest(
    interface="wan",
    protocol="tcp",
    source_net="203.0.113.0/24",
    destination_port="8443",
    target_ip="192.168.1.50",
    target_port="443",
    description="web",
).model_dump()


def _adapter() -> tuple[OpenWRTAdapter, AsyncMock]:
    adapter = OpenWRTAdapter(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


async def test_a_forward_keeps_its_source_and_ports() -> None:
    adapter, api = _adapter()
    assert (await adapter.create_port_forward(FORWARD)).success
    values = api.uci_add.await_args.kwargs["values"]
    assert values == {
        "target": "DNAT",
        "dest": "lan",
        "src": "wan",
        "proto": "tcp",
        "src_ip": "203.0.113.0/24",
        "src_dport": "8443",
        "dest_ip": "192.168.1.50",
        "dest_port": "443",
        "name": "web",
        "enabled": "1",
    }


async def test_a_forward_without_the_outside_port_is_refused() -> None:
    adapter, api = _adapter()
    result = await adapter.create_port_forward({**FORWARD, "destination_port": ""})
    assert not result.success and result.error_code == "INVALID_CONFIG"
    api.uci_add.assert_not_awaited()


async def test_an_edit_maps_the_same_names(monkeypatch) -> None:
    adapter, _api = _adapter()
    sent: dict[str, Any] = {}

    async def uci_update(_config, _type, _uuid, values, _service, **_kw) -> Any:
        sent.update(values)
        return None

    monkeypatch.setattr(adapter, "_uci_update", uci_update)
    await adapter.update_port_forward(
        "u-1", {"source_net": "198.51.100.0/24", "target_port": "8443"}
    )
    assert sent == {"src_ip": "198.51.100.0/24", "dest_port": "8443"}


async def test_uci_names_from_older_callers_still_work() -> None:
    adapter, api = _adapter()
    body = {"src": "wan", "proto": "udp", "src_dport": "5060", "dest_ip": "192.168.1.9"}
    assert (await adapter.create_port_forward(body)).success
    values = api.uci_add.await_args.kwargs["values"]
    assert (values["src_dport"], values["dest_ip"], values["proto"]) == (
        "5060",
        "192.168.1.9",
        "udp",
    )
