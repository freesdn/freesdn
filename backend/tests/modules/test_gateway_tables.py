# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Gateway tables show the rows every vendor's adapter hands over.

pfSense (REST API v2) and MikroTik return the device's own list for aliases, port
forwards, DHCP static mappings, DNS overrides, static routes, VLANs, services and
the ARP table; the gateway service read only ``{"aliases": [...]}``-style
envelopes, so those tables were always empty. The rows below have the pfSense v2
field names (values synthetic).
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.adapters.pfsense import refs
from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.gateway_tables import table_count, table_rows

PFSENSE_ALIAS = {
    "name": "fsdn_hosts",
    "type": "host",
    "descr": "Lab hosts",
    "address": ["192.0.2.10", "192.0.2.11"],
    "detail": ["a", "b"],
}
PFSENSE_VLAN = {"if": "vtnet1", "tag": 3999, "pcp": 0, "descr": "Lab", "vlanif": "vtnet1.3999"}


class _Adapter:
    def __init__(self, data: Any) -> None:
        self.data = data

    def __getattr__(self, name: str):
        async def read(*_args: Any, **_kwargs: Any) -> AdapterResult:
            return AdapterResult.ok(data=self.data)

        return read


def _service(monkeypatch, data: Any) -> GatewayService:
    service = GatewayService(db=None)  # type: ignore[arg-type]
    gateway = SimpleNamespace(id=uuid4(), vendor="pfsense")

    async def adapter_for(_gw_id, _org_id):
        @asynccontextmanager
        async def ctx():
            yield gateway, _Adapter(data)

        return ctx()

    monkeypatch.setattr(service, "_adapter_for", adapter_for)
    return service


@pytest.mark.parametrize(
    ("reader", "key", "row"),
    [
        ("get_live_aliases", "aliases", PFSENSE_ALIAS),
        (
            "get_live_port_forwards",
            "port_forwards",
            {
                "interface": "wan",
                "protocol": "tcp",
                "destination_port": "443",
                "target": "192.0.2.20",
                "local_port": "443",
                "descr": "web",
            },
        ),
        (
            "get_live_dhcp_static_mappings",
            "static_mappings",
            {"mac": "02:00:00:00:00:01", "ipaddr": "192.0.2.30", "hostname": "nas", "descr": "NAS"},
        ),
        (
            "get_live_dns_overrides",
            "overrides",
            {"host": "nas", "domain": "lab.invalid", "ip": ["192.0.2.30"], "descr": "NAS"},
        ),
        (
            "get_live_static_routes",
            "routes",
            {"network": "198.51.100.0/24", "gateway": "LAN_GW", "descr": "lab"},
        ),
        ("get_live_vlan_devices", "vlans", PFSENSE_VLAN),
        (
            "get_live_services",
            "services",
            {"name": "unbound", "description": "DNS Resolver", "enabled": True, "status": True},
        ),
    ],
)
async def test_a_vendor_list_fills_the_table(monkeypatch, reader: str, key: str, row) -> None:
    service = _service(monkeypatch, [row, "not a row"])
    out = await getattr(service, reader)(uuid4(), uuid4())
    assert len(out[key]) == 1, out
    assert out.get("count", out.get("total")) == 1
    assert out[key][0]["description"] == row.get("descr", row.get("description"))


async def test_an_envelope_and_its_count_are_kept(monkeypatch) -> None:
    rows = [{"name": "a", "description": "kept"}]
    service = _service(monkeypatch, {"aliases": rows, "count": 7})
    out = await service.get_live_aliases(uuid4(), uuid4())
    (row,) = out["aliases"]
    # pfSense rows also carry their stable reference (test_pfsense_gateway_rows.py).
    assert refs.decode(row.pop("uuid"), "aliases") == {"name": "a"}
    assert [row] == rows and out["count"] == 7


async def test_an_empty_reply_is_an_empty_table(monkeypatch) -> None:
    service = _service(monkeypatch, None)
    out = await service.get_live_static_routes(uuid4(), uuid4())
    assert out["routes"] == [] and out["count"] == 0


def test_pfsense_names_fill_the_page_fields() -> None:
    (alias,) = table_rows([PFSENSE_ALIAS], "aliases")
    assert alias["content"] == ["192.0.2.10", "192.0.2.11"]
    assert alias["description"] == "Lab hosts" and alias["detail"] == ["a", "b"]
    (vlan,) = table_rows([PFSENSE_VLAN], "vlans")
    assert (vlan["device"], vlan["parent"], vlan["priority"], vlan["tag"]) == (
        "vtnet1.3999",
        "vtnet1",
        0,
        3999,
    )


def test_page_fields_the_vendor_set_win() -> None:
    row = {"description": "mine", "descr": "theirs", "content": "x", "address": ["y"]}
    (out,) = table_rows([row], "aliases")
    assert (out["description"], out["content"]) == ("mine", "x")


def test_an_opnsense_search_reply_is_a_table() -> None:
    reply = {"rows": [{"uuid": "u1", "description": "d"}], "rowCount": 1, "total": 1}
    assert table_rows(reply, "handshakes") == reply["rows"]
    assert table_count(reply, "handshakes") == 1


@pytest.mark.parametrize("data", [None, "x", 3, {"aliases": "x"}, {"aliases": None}, []])
def test_odd_replies_are_empty(data) -> None:
    assert table_rows(data, "aliases") == []
    assert table_count(data, "aliases") == 0


def test_opnsense_nat_rows_show_their_addresses() -> None:
    # As the lab's OPNsense 26.7 lists them (source NAT search row, normalized
    # port forward): the NAT tab reads ``source`` / ``destination``.
    snat = {"uuid": "u-1", "source_net": "10.251.1.250/32", "destination_net": "any"}
    [row] = table_rows({"rows": [snat]}, "nat_rules", vendor="opnsense")
    assert (row["source"], row["destination"]) == ("10.251.1.250/32", "any")
    forward = {"uuid": "u-2", "source_net": "192.0.2.20", "destination_port": "8443"}
    [row] = table_rows({"port_forwards": [forward]}, "port_forwards", vendor="opnsense")
    assert row["source"] == "192.0.2.20" and row["source_net"] == "192.0.2.20"
    # pfSense's own ``source`` wins.
    [row] = table_rows([{"source": "lan", "source_net": "x"}], "port_forwards", vendor="pfsense")
    assert row["source"] == "lan"
