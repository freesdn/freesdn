# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Gateway writes reach pfSense and OPNsense in the vendor's own field names.

Only firewall rules were translated per vendor. An alias, port forward, host or
domain override, DHCP static mapping or static route went to the adapter in the
gateway API's names (``alias_type``, ``content``, ``hostname``, ``server``,
``mac_address`` ...), which pfSense's REST API v2 and OPNsense do not use.
Addresses are documentation ranges.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.modules.firewall.gateway_bodies import KINDS, vendor_body
from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.models import GatewayVendor

# Writable properties of the pfREST v2.11.1 OpenAPI schemas.
PFREST_FIELDS = {
    "alias": {"name", "type", "descr", "address", "detail"},
    "port_forward": {
        "interface",
        "ipprotocol",
        "protocol",
        "source",
        "source_port",
        "destination",
        "destination_port",
        "target",
        "local_port",
        "disabled",
        "nordr",
        "nosync",
        "descr",
        "natreflection",
        "associated_rule_id",
    },
    "dns_override": {"host", "domain", "ip", "descr", "aliases"},
    "dns_domain_override": {"domain", "ip", "descr", "forward_tls_upstream", "tls_hostname"},
    # ``parent_id`` is the DHCP server (interface) in the request path.
    "dhcp_static_mapping": {
        "parent_id",
        "mac",
        "ipaddr",
        "cid",
        "hostname",
        "domain",
        "domainsearchlist",
        "defaultleasetime",
        "maxleasetime",
        "gateway",
        "dnsserver",
        "winsserver",
        "ntpserver",
        "arp_table_static_entry",
        "descr",
    },
    "static_route": {"network", "gateway", "descr", "disabled"},
}

# Bodies as the gateway API validates them (model_dump of the request models).
API = {
    "alias": {
        "name": "fsdn_hosts",
        "alias_type": "host",
        "content": ["192.0.2.10", "192.0.2.11"],
        "description": "Lab hosts",
        "enabled": True,
        "proto": None,
    },
    "port_forward": {
        "interface": "wan",
        "protocol": "tcp",
        "source_net": "",
        "source_port": "",
        "destination_port": "8443",
        "target_ip": "192.0.2.50",
        "target_port": "443",
        "description": "web",
        "enabled": True,
        "log": False,
    },
    "dns_override": {
        "hostname": "nas",
        "domain": "lab.invalid",
        "server": "192.0.2.30",
        "description": "NAS",
        "enabled": True,
    },
    "dns_domain_override": {
        "domain": "corp.invalid",
        "server": "192.0.2.53@5353",
        "description": None,
        "enabled": True,
    },
    "dhcp_static_mapping": {
        "mac_address": "02:00:00:00:00:01",
        "ip_address": "192.0.2.40",
        "hostname": "printer",
        "description": None,
        "interface": "opt1",
    },
    "static_route": {
        "network": "198.51.100.0/24",
        "gateway": "LAN_GW",
        "description": "lab",
        "enabled": False,
    },
    # Translated for OPNsense only (test_gateway_wireguard_writes.py).
    "wireguard_server": {
        "name": "wg1",
        "listen_port": 51821,
        "tunnel_address": "10.9.0.1/24",
        "dns_servers": None,
        "enabled": True,
    },
    "wireguard_peer": {
        "name": "laptop",
        "public_key": "k",
        "tunnel_address": "10.9.0.2/32",
        "endpoint_address": None,
        "endpoint_port": None,
        "keepalive": 25,
        "preshared_key": None,
        "enabled": True,
        "server": None,
    },
    "source_nat": {
        "interface": "wan",
        "protocol": "any",
        "source_net": "192.168.1.0/24",
        "source_port": None,
        "destination_net": None,
        "destination_port": None,
        "target": "",
        "description": "office",
        "enabled": True,
    },
    # Shaper bodies: test_gateway_partial_edits_and_shaper.py.
    "shaper_pipe": {
        "bandwidth": 100,
        "bandwidth_metric": "Mbit",
        "description": "wan down",
        "mask": "none",
        "delay_ms": None,
        "enabled": True,
        "interface": None,
    },
    "shaper_queue": {
        "description": "voip",
        "pipe": "p-1",
        "weight": 100,
        "mask": "",
        "enabled": True,
    },
    "shaper_rule": {
        "description": "voip out",
        "sequence": 1,
        "interface": "wan",
        "protocol": "udp",
        "source": "any",
        "destination": "any",
        "target_pipe": "",
        "target_queue": "q-1",
        "direction": "",
        "enabled": True,
    },
    # test_gateway_ids_and_onetoone.py.
    "openvpn_instance": {
        "description": "road warriors",
        "role": "server",
        "protocol": "udp",
        "port": 1194,
        "dev_type": "tun",
        "enabled": True,
        "tunnel_network": "10.8.0.0/24",
        "certificate": "6b14cd08df4bd",
        "remote": None,
    },
    "ids_settings": {
        "enabled": True,
        "ips_mode": False,
        "interfaces": ["wan"],
        "settings": {"pattern_matcher": "aho-corasick"},
    },
}


@pytest.mark.parametrize("kind", sorted(PFREST_FIELDS))
def test_pfsense_bodies_use_only_pfrest_v2_fields(kind: str) -> None:
    body = vendor_body("pfsense", kind, API[kind])
    assert set(body) <= PFREST_FIELDS[kind], set(body) - PFREST_FIELDS[kind]


def test_pfsense_values() -> None:
    assert vendor_body("pfsense", "alias", API["alias"]) == {
        "name": "fsdn_hosts",
        "type": "host",
        "address": ["192.0.2.10", "192.0.2.11"],
        "descr": "Lab hosts",
    }
    forward = vendor_body("pfsense", "port_forward", API["port_forward"])
    assert forward == {
        "interface": "wan",
        "ipprotocol": "inet",
        "protocol": "tcp",
        "source": "any",
        "source_port": None,
        "destination": "wan:ip",
        "destination_port": "8443",
        "target": "192.0.2.50",
        "local_port": "443",
        "descr": "web",
        "disabled": False,
        "associated_rule_id": "new",
    }
    assert vendor_body("pfsense", "dns_override", API["dns_override"]) == {
        "host": "nas",
        "domain": "lab.invalid",
        "ip": ["192.0.2.30"],
        "descr": "NAS",
    }
    assert vendor_body("pfsense", "dns_domain_override", API["dns_domain_override"]) == {
        "domain": "corp.invalid",
        "ip": "192.0.2.53@5353",
        "descr": "",
    }
    assert vendor_body("pfsense", "dhcp_static_mapping", API["dhcp_static_mapping"]) == {
        "parent_id": "opt1",
        "mac": "02:00:00:00:00:01",
        "ipaddr": "192.0.2.40",
        "hostname": "printer",
        "descr": "",
    }
    assert vendor_body("pfsense", "static_route", API["static_route"]) == {
        "network": "198.51.100.0/24",
        "gateway": "LAN_GW",
        "descr": "lab",
        "disabled": True,
    }


def test_pfsense_port_forward_to_an_ipv6_host_with_a_source() -> None:
    body = vendor_body(
        "pfsense",
        "port_forward",
        {**API["port_forward"], "target_ip": "2001:db8::50", "source_net": "203.0.113.0/24"},
    )
    assert (body["ipprotocol"], body["source"]) == ("inet6", "203.0.113.0/24")


def test_opnsense_values() -> None:
    assert vendor_body("opnsense", "alias", API["alias"]) == {
        "enabled": "1",
        "name": "fsdn_hosts",
        "type": "host",
        "proto": "",
        "content": "192.0.2.10\n192.0.2.11",
        "description": "Lab hosts",
    }
    host = vendor_body("opnsense", "dns_override", API["dns_override"])
    assert host == {
        "enabled": "1",
        "hostname": "nas",
        "domain": "lab.invalid",
        "rr": "A",
        "server": "192.0.2.30",
        "description": "NAS",
    }
    v6 = vendor_body("opnsense", "dns_override", {**API["dns_override"], "server": "2001:db8::30"})
    assert v6["rr"] == "AAAA"
    # Query Forwarding keeps the port in its own field.
    assert vendor_body("opnsense", "dns_domain_override", API["dns_domain_override"]) == {
        "enabled": "1",
        "domain": "corp.invalid",
        "server": "192.0.2.53",
        "port": "5353",
        "description": "",
    }
    plain = {**API["dns_domain_override"], "server": "192.0.2.53"}
    assert vendor_body("opnsense", "dns_domain_override", plain)["port"] == ""


def test_opnsense_openvpn_instance_in_the_instance_models_names() -> None:
    """OPNsense refused every body FreeSDN sent (lab 26.7): ``proto``, the tunnel
    network in ``server``, the certificate refid in ``cert``, flags as "1"/"0"."""
    api = {
        "description": "road warriors",
        "role": "server",
        "protocol": "udp",
        "port": 1194,
        "dev_type": "tun",
        "enabled": True,
        "tunnel_network": "10.8.0.0/24",
        "certificate": "6b14cd08df4bd",
        "remote": None,
    }
    assert vendor_body("opnsense", "openvpn_instance", api) == {
        "enabled": "1",
        "description": "road warriors",
        "role": "server",
        "proto": "udp",
        "port": "1194",
        "dev_type": "tun",
        "server": "10.8.0.0/24",
        "cert": "6b14cd08df4bd",
    }
    # An edit carries only what the caller set; switching off is "0", not left out.
    edit = {"protocol": "tcp", "enabled": False, "remote": ""}
    assert vendor_body("opnsense", "openvpn_instance", edit, partial=True) == {
        "proto": "tcp",
        "enabled": "0",
        "remote": "",
    }
    assert vendor_body("opnsense", "static_route", API["static_route"]) == {
        "disabled": "1",
        "enabled": "0",
        "network": "198.51.100.0/24",
        "gateway": "LAN_GW",
        "descr": "lab",
    }
    off = vendor_body("opnsense", "alias", {**API["alias"], "enabled": False})
    assert off["enabled"] == "0"


def test_opnsense_port_forward_in_the_dnat_models_names() -> None:
    # OPNsense 26.7's DNat model mounts config.xml's <nat><rule> with its legacy
    # names; the lab box saved this body as
    # rdr on vtnet1 proto tcp to (vtnet1) port 8443 -> 192.0.2.50 port 443.
    assert vendor_body("opnsense", "port_forward", API["port_forward"]) == {
        "interface": "wan",
        "ipprotocol": "inet",
        "protocol": "tcp",
        "source": {"network": "any", "port": ""},
        "destination": {"network": "wanip", "port": "8443"},
        "target": "192.0.2.50",
        "local-port": "443",
        "descr": "web",
        "disabled": "0",
        "log": "0",
        "pass": "pass",
    }


def test_opnsense_port_forward_from_a_source_to_an_ipv6_host_switched_off() -> None:
    body = vendor_body(
        "opnsense",
        "port_forward",
        {
            **API["port_forward"],
            "interface": "opt1",
            "protocol": "UDP",
            "target_ip": "2001:db8::50",
            "source_net": "203.0.113.0/24",
            "source_port": 5000,
            "enabled": False,
            "log": True,
        },
    )
    assert body["ipprotocol"] == "inet6"
    assert body["protocol"] == "udp"
    assert body["source"] == {"network": "203.0.113.0/24", "port": "5000"}
    assert body["destination"]["network"] == "opt1ip"
    assert (body["disabled"], body["log"]) == ("1", "1")
    # None of the gateway API's own names reach the device.
    assert not {"target_ip", "target_port", "description", "enabled", "source_net"} & set(body)


@pytest.mark.parametrize(
    ("vendor", "kind"),
    [
        ("mikrotik", "alias"),
        ("openwrt", "dhcp_static_mapping"),
        (None, "static_route"),
        # Not yet confirmed on OPNsense 26.7: sent as the API's body.
        ("opnsense", "dhcp_static_mapping"),
    ],
)
def test_other_writes_pass_through_as_a_copy(vendor: str | None, kind: str) -> None:
    out = vendor_body(vendor, kind, API[kind])
    assert out == API[kind] and out is not API[kind]


def test_an_unknown_kind_is_a_programming_error() -> None:
    with pytest.raises(ValueError):
        vendor_body("pfsense", "firewall_rule", {})
    assert set(API) == KINDS


class _Adapter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    def __getattr__(self, name: str):
        async def write(*args: Any) -> dict[str, Any]:
            self.calls.append((name, args))
            return {"success": True}

        return write


async def test_the_service_sends_opnsense_its_openvpn_instance_body(monkeypatch) -> None:
    service = GatewayService(db=None)  # type: ignore[arg-type]
    adapter = _Adapter()
    gateway = SimpleNamespace(id=uuid4(), vendor=GatewayVendor.OPNSENSE)

    async def gateway_write(*_a: Any, payload: dict[str, Any], perform, **_kw: Any) -> Any:
        return await perform(gateway, adapter)

    monkeypatch.setattr(service, "_gateway_write", gateway_write)
    monkeypatch.setattr(service, "_write_result", lambda result: result)
    await service.create_live_openvpn_instance(uuid4(), uuid4(), API["openvpn_instance"])
    await service.update_live_openvpn_instance(uuid4(), uuid4(), "u1", {"port": 1195})
    assert adapter.calls == [
        (
            "create_openvpn_instance",
            (vendor_body("opnsense", "openvpn_instance", API["openvpn_instance"]),),
        ),
        ("update_openvpn_instance", ("u1", {"port": "1195"})),
    ]


@pytest.mark.parametrize(
    ("method", "args", "adapter_call", "kind"),
    [
        ("create_live_alias", (), "create_alias", "alias"),
        ("update_live_alias", ("fsdn_hosts",), "update_alias", "alias"),
        (
            "update_live_dns_domain_override",
            ("u1",),
            "update_dns_domain_override",
            "dns_domain_override",
        ),
        ("create_live_port_forward", (), "create_port_forward", "port_forward"),
        ("create_live_dns_override", (), "create_dns_override", "dns_override"),
        (
            "create_live_dns_domain_override",
            (),
            "create_dns_domain_override",
            "dns_domain_override",
        ),
        (
            "create_live_dhcp_static_mapping",
            (),
            "create_dhcp_static_mapping",
            "dhcp_static_mapping",
        ),
        ("create_live_static_route", (), "create_static_route", "static_route"),
    ],
)
async def test_the_service_sends_the_vendor_body(
    monkeypatch, method: str, args: tuple[Any, ...], adapter_call: str, kind: str
) -> None:
    service = GatewayService(db=None)  # type: ignore[arg-type]
    adapter = _Adapter()
    gateway = SimpleNamespace(id=uuid4(), vendor=GatewayVendor.PFSENSE)

    async def gateway_write(*_a: Any, payload: dict[str, Any], perform, **_kw: Any) -> Any:
        assert payload == API[kind]  # staged and audited in the API's shape
        return await perform(gateway, adapter)

    monkeypatch.setattr(service, "_gateway_write", gateway_write)
    monkeypatch.setattr(service, "_write_result", lambda result: result)
    await getattr(service, method)(uuid4(), uuid4(), *args, API[kind])
    ((name, call_args),) = adapter.calls
    assert name == adapter_call
    assert call_args[-1] == vendor_body("pfsense", kind, API[kind])
    assert set(call_args[-1]) <= PFREST_FIELDS[kind]
