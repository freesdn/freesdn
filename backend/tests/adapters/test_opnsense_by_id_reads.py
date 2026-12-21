# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense reads of one item by its id, and what is built on them.

Lab OPNsense 26.7 (2026-12-07, read-only): every MVC getter answers ``[]`` for an
id the box does not hold, and FreeSDN reported that as a successful, empty item
(rule, source NAT rule, port forward, host override, WireGuard server and peer,
OpenVPN instance, static route). The OpenVPN getter nests the instance under
``instance`` with each option field as a choice list; the brain's OpenVPN import
read ``proto`` and ``port`` at the top and so took udp and 1194 whatever the
instance was, with no networks (26.x calls them ``push_route``). Discovery read
the name and version from where 26.7 keeps neither and found every box as its IP
address, "OPNsense unknown".
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest

from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.models.vpn import VPNType
from app.services.brain_vpn import BrainVPNService

ID = "45e32099-5b08-4aae-ab42-606b5c95acd2"


def _option(chosen: str, *others: str) -> dict[str, Any]:
    return {
        key: {"value": key.upper(), "selected": 1 if key == chosen else 0}
        for key in (chosen, *others)
    }


# The recorded 26.7 answer (write_openvpn_instance_lifecycle, after its edit), trimmed.
INSTANCE_26_7 = {
    "instance": {
        "vpnid": "1",
        "enabled": "1",
        "role": _option("server", "client"),
        "dev_type": _option("tun", "tap", "ovpn"),
        "proto": _option("tcp", "udp", "udp4", "udp6", "tcp4", "tcp6"),
        "port": "11942",
        "topology": _option("subnet", "net30", "p2p"),
        "server": "198.18.10.0/24",
        "push_route": "198.18.20.0/24,198.18.21.0/24",
        "remote": {"": {"value": "", "selected": 0}},
        "description": "FreeSDN cassette OpenVPN (safe to delete)",
    }
}


def _adapter(answers: dict[str, Any]) -> OPNsenseAdapter:
    adapter = OPNsenseAdapter(host="192.0.2.55", username="k", password="s", verify_ssl=True)
    client = adapter._api

    async def respond(request: httpx.Request) -> httpx.Response:
        body = answers.get(request.url.path)
        return httpx.Response(404 if body is None else 200, json=body if body is not None else {})

    client._client = httpx.AsyncClient(
        base_url=client.base_url, transport=httpx.MockTransport(respond)
    )
    return adapter


READS = [
    ("get_firewall_rule", "/api/firewall/filter/getRule", "rule", "rule"),
    ("get_source_nat_rule", "/api/firewall/source_nat/getRule", "rule", "source NAT rule"),
    ("get_port_forward_rule", "/api/firewall/d_nat/getRule", "rule", "port forward"),
    ("get_dns_override", "/api/unbound/settings/getHostOverride", "host", "host override"),
    ("get_wireguard_server", "/api/wireguard/server/getServer", "server", "WireGuard server"),
    ("get_wireguard_peer", "/api/wireguard/client/getClient", "client", "WireGuard peer"),
    ("get_openvpn_instance", "/api/openvpn/instances/get", "instance", "OpenVPN instance"),
    ("get_static_route", "/api/routes/routes/getroute", "route", "static route"),
]


@pytest.mark.parametrize(("method", "path", "key", "what"), READS, ids=[r[0] for r in READS])
async def test_an_id_the_box_does_not_hold_is_not_found(method, path, key, what) -> None:
    adapter = _adapter({f"{path}/{ID}": []})
    result = await getattr(adapter, method)(ID)
    assert not result.success
    assert result.error_code == "NOT_FOUND"
    assert result.error == f"OPNsense holds no {what} with the id {ID}."


@pytest.mark.parametrize(("method", "path", "key", "what"), READS, ids=[r[0] for r in READS])
async def test_an_id_the_box_holds_is_read(method, path, key, what) -> None:
    item = {"description": "held", "enabled": _option("1", "0")}
    adapter = _adapter({f"{path}/{ID}": {key: item}})
    result = await getattr(adapter, method)(ID)
    assert result.success, result.error
    if method == "get_openvpn_instance":
        assert result.data == {"description": "held", "enabled": "1"}
    else:
        assert result.data == {key: item}


async def test_the_openvpn_instance_is_read_flat() -> None:
    adapter = _adapter({f"/api/openvpn/instances/get/{ID}": INSTANCE_26_7})
    result = await adapter.get_openvpn_instance(ID)
    assert result.success, result.error
    assert result.data["proto"] == "tcp"
    assert result.data["port"] == "11942"
    assert result.data["role"] == "server"
    assert result.data["dev_type"] == "tun"
    assert result.data["remote"] == ""
    assert result.data["push_route"] == "198.18.20.0/24,198.18.21.0/24"


async def _import(answer: Any) -> dict[str, Any]:
    adapter = _adapter({f"/api/openvpn/instances/get/{ID}": answer})
    ctrl = SimpleNamespace(host="198.51.100.10", controller_type="opnsense", id=uuid4())
    service = BrainVPNService.__new__(BrainVPNService)
    return await service._fetch_vpn_server_config(adapter, VPNType.OPENVPN, ID, ctrl)


async def test_the_brain_import_takes_the_instances_protocol_port_and_networks() -> None:
    config = await _import(INSTANCE_26_7)
    assert config["openvpn_protocol"] == "tcp"
    assert config["vpn_port"] == 11942
    assert config["remote_subnets"] == ["198.18.20.0/24", "198.18.21.0/24"]
    assert config["vpn_endpoint"] == "198.51.100.10"


async def test_the_brain_import_of_a_client_instance_is_refused() -> None:
    client = {"instance": {**INSTANCE_26_7["instance"], "role": _option("client", "server")}}
    with pytest.raises(ValueError, match="client on the brain, not a server"):
        await _import(client)


async def test_the_brain_import_of_a_gone_instance_says_so() -> None:
    with pytest.raises(ValueError, match="holds no OpenVPN instance"):
        await _import([])


async def test_discovery_names_the_box_and_its_version() -> None:
    adapter = _adapter(
        {
            "/api/core/system/status": {"metadata": {"system": {}, "subsystems": []}},
            "/api/core/firmware/status": {
                "product": {"product_version": "26.7", "product_name": "OPNsense"},
                "status": "none",
            },
            "/api/diagnostics/system/system_information": {
                "name": "fw1.example.test",
                "versions": ["OPNsense 26.7-amd64"],
            },
        }
    )
    [device] = await adapter.discover_devices()
    assert device.name == "fw1.example.test"
    assert device.firmware_version == "26.7"
    assert device.model == "OPNsense 26.7"
    assert device.ip_address == "192.0.2.55"
