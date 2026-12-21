# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""pfSense reads for the gateway page's tables (pfREST v2 -> the page's fields).

Until 27.01 these reads had no pfSense method: the page showed an empty table
(26.12 and older), then a 501. The lab box (pfSense CE 2.8.1, pfREST 2.11.1)
answers every path here; field names are pfREST's OpenAPI schema, checked
against the box on 2026-12-05 (12 cron jobs; the other lists empty there).
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.pfsense import gateway_reads, refs
from tests.adapters.test_pfsense_v2_contract import FakePfSense, make_adapter

VIP = {
    "mode": "carp",
    "interface": "lan",
    "subnet": "192.0.2.1",
    "subnet_bits": 24,
    "vhid": 7,
    "descr": "LAN CARP",
    "type": "single",
    "password": "carp-secret",
    "advskew": 0,
    "carp_status": "MASTER",
    "uniqid": "6750e1a2",
}
CRON = {
    "minute": "*/60",
    "hour": "*",
    "mday": "*",
    "month": "*",
    "wday": "*",
    "who": "root",
    "command": "/usr/bin/nice -n20 newsyslog",
}


def test_a_virtual_ip_row_never_carries_the_carp_password() -> None:
    table = gateway_reads.virtual_ips([VIP])
    assert table["count"] == 1
    (row,) = table["virtual_ips"]
    assert "carp-secret" not in repr(table)
    assert row == {
        "interface": "lan",
        "address": "192.0.2.1",
        "subnet_bits": 24,
        "mode": "carp",
        "type": "single",
        "vhid": 7,
        "description": "LAN CARP",
        "carp_status": "MASTER",
    }


def test_cron_jobs_use_the_page_schedule_fields() -> None:
    (row,) = gateway_reads.cron_jobs([CRON])["cron_jobs"]
    assert (row["minutes"], row["hours"], row["days"], row["months"], row["weekdays"]) == (
        "*/60",
        "*",
        "*",
        "*",
        "*",
    )
    assert row["command"] == CRON["command"] and row["user"] == "root"
    assert row["enabled"] is True  # pfSense runs every listed job


def test_lagg_and_bridge_members_read_as_names() -> None:
    (lagg,) = gateway_reads.laggs(
        [{"laggif": "lagg0", "members": ["vtnet2", "vtnet3"], "proto": "lacp", "descr": "uplink"}]
    )["laggs"]
    assert lagg == {
        "device": "lagg0",
        "protocol": "lacp",
        "members": "vtnet2,vtnet3",
        "members_label": "vtnet2, vtnet3",
        "description": "uplink",
    }
    (bridge,) = gateway_reads.bridges(
        [{"bridgeif": "bridge0", "members": ["lan", "opt1"], "descr": "br"}]
    )["bridges"]
    assert bridge == {
        "device": "bridge0",
        "bridgeid": "bridge0",
        "descr": "br",
        "members": "lan, opt1",
    }


def test_packages_show_the_installed_version() -> None:
    (row,) = gateway_reads.packages(
        [
            {
                "name": "pfSense-pkg-Status_Monitoring",
                "shortname": "Status_Monitoring",
                "descr": "Graphs",
                "installed_version": "1.8_7",
                "latest_version": "1.8_8",
                "update_available": True,
            }
        ]
    )["packages"]
    assert row["name"] == "Status_Monitoring" and row["version"] == "1.8_7"
    assert row["update_available"] is True and row["latest_version"] == "1.8_8"


def test_dhcp_relay_lists_each_server_with_its_interfaces() -> None:
    relay = gateway_reads.dhcp_relay(
        {
            "enable": True,
            "interface": ["lan", "opt1"],
            "server": ["192.0.2.53"],
            "agentoption": False,
        }
    )["dhcp_relay"]
    assert relay["enabled"] is True
    assert relay["destinations"] == [{"server": "192.0.2.53", "interface": "lan, opt1"}]
    off = gateway_reads.dhcp_relay({"enable": False, "interface": [], "server": []})["dhcp_relay"]
    assert off == {"enabled": False, "destinations": [], "agent_option": False}


@pytest.mark.parametrize(
    ("server", "host", "port"),
    [
        ("192.0.2.5", "192.0.2.5", "514"),
        ("192.0.2.5:5140", "192.0.2.5", "5140"),
        ("logs.example.test", "logs.example.test", "514"),
        ("[2001:db8::5]:6514", "[2001:db8::5]", "6514"),
        ("[2001:db8::5]", "[2001:db8::5]", "514"),
    ],
)
def test_remote_syslog_servers_split_host_and_port(server: str, host: str, port: str) -> None:
    (row,) = gateway_reads.syslog_destinations(
        {"enableremotelogging": True, "remoteserver": server, "system": True, "filter": True}
    )["syslog_destinations"]
    assert (row["hostname"], row["port"], row["transport"]) == (host, port, "udp")
    assert row["level"] == "system, filter" and row["enabled"] is True


def test_remote_syslog_off_or_unset() -> None:
    assert gateway_reads.syslog_destinations({"enableremotelogging": False})["count"] == 0
    table = gateway_reads.syslog_destinations(
        {"enableremotelogging": False, "remoteserver2": "192.0.2.9", "logall": True}
    )
    (row,) = table["syslog_destinations"]
    assert row["enabled"] is False and row["level"] == "everything"
    assert row["description"] == "Remote syslog server 2"


def test_odd_answers_give_empty_tables() -> None:
    for shape in (None, {}, "x", [1, "a"]):
        assert gateway_reads.cron_jobs(shape) == {"cron_jobs": [], "count": 0}
        assert gateway_reads.virtual_ips(shape)["count"] == 0
    assert gateway_reads.dhcp_relay(None)["dhcp_relay"]["destinations"] == []


# ---- through the adapter, against the fake pfREST ---------------------------


READS: list[tuple[str, str, Any, str]] = [
    ("get_installed_packages", "/system/packages", [], "packages"),
    ("get_cron_jobs", "/services/cron/jobs", [CRON], "cron_jobs"),
    ("get_lagg_devices", "/interface/laggs", [], "laggs"),
    ("get_virtual_ips", "/firewall/virtual_ips", [VIP], "virtual_ips"),
    ("get_bridges", "/interface/bridges", [], "bridges"),
    (
        "get_syslog_destinations",
        "/status/logs/settings",
        {"enableremotelogging": True, "remoteserver": "192.0.2.5", "logall": True},
        "syslog_destinations",
    ),
]


@pytest.mark.parametrize(("method", "path", "answer", "key"), READS, ids=[r[0] for r in READS])
async def test_each_read_asks_its_path_and_answers_rows(
    method: str, path: str, answer: Any, key: str
) -> None:
    box = FakePfSense(reads={path: answer})
    adapter = make_adapter(box)
    result = await getattr(adapter, method)()
    assert result.success, result.error
    assert [(c.method, c.path) for c in box.calls] == [("GET", path)]
    expected = len(answer) if isinstance(answer, list) else 1
    assert result.data["count"] == expected and len(result.data[key]) == expected
    assert "carp-secret" not in repr(result.data)


async def test_dhcp_relay_through_the_adapter() -> None:
    box = FakePfSense(
        reads={"/services/dhcp_relay": {"enable": False, "server": [], "interface": []}}
    )
    adapter = make_adapter(box)
    result = await adapter.get_dhcp_relay_status()
    assert result.success and result.data["dhcp_relay"]["enabled"] is False


async def test_a_device_error_is_a_failed_read_not_an_empty_table() -> None:
    box = FakePfSense(errors={("GET", "/services/cron/jobs"): (500, "boom")})
    adapter = make_adapter(box)
    result = await adapter.get_cron_jobs()
    assert not result.success


def test_these_reads_are_real_methods_now() -> None:
    """The base stub (a 501 on the gateway page) no longer answers them."""
    from app.adapters.pfsense.adapter import PfSenseAdapter

    later = [
        "get_certificates",
        "get_certificate_authorities",
        "get_trust_overview",
        "get_temperature",
        "get_disk_usage",
        "get_pf_info",
        "get_connections",
        "get_openvpn_status",
        "get_openvpn_sessions",
        "get_ipsec_tunnels",
        "get_ipsec_status",
        "get_onetoone_nat_rules",
        "get_wireguard_servers",
        "get_wireguard_peers",
        "get_wireguard_handshakes",
    ]
    for method, *_ in READS + [("get_dhcp_relay_status", "", None, "")] + [(m,) for m in later]:
        assert method in PfSenseAdapter.__dict__, method


# ---- trust store ---------------------------------------------------------------

# The lab box's GUI certificate, as pfREST lists it (2026-12-05), with a stand-in
# certificate body and the key a box with ``expose_sensitive_fields`` would add.
CERT = {
    "id": 0,
    "refid": "6b13571cc8717",
    "descr": "GUI default (6b13571cc8717)",
    "type": "server",
    "caref": None,
    "crt": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t",
    "csr": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURSBSRVFVRVNULS0tLS0=",
    "prv": "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t",
    "valid_from": "2026-12-05 00:13:16",
    "valid_until": "2028-01-07 00:13:16",
    "valid_days_left": 397,
}
TRUST_READS = {
    "/system/certificates": [CERT],
    "/system/certificate_authorities": [
        {"refid": "ca1", "descr": "Lab CA", "trust": True, "crt": "LS0t", "prv": "LS0t"}
    ],
    "/system/crls": [{"refid": "crl1", "caref": "ca1", "descr": "Lab CRL", "cert": [{}, {}]}],
}


def test_a_certificate_row_carries_no_certificate_body_or_key() -> None:
    table = gateway_reads.certificates([CERT])
    (row,) = table["certificates"]
    assert row == {
        "uuid": "6b13571cc8717",
        "refid": "6b13571cc8717",
        "descr": "GUI default (6b13571cc8717)",
        "type": "server",
        "caref": "",
        "valid_from": "2026-12-05 00:13:16",
        "valid_to": "2028-01-07 00:13:16",
        "days_remaining": 397,
    }
    assert "LS0t" not in repr(table)


def test_pfsense_validity_parses_as_utc() -> None:
    from datetime import UTC, datetime

    from app.modules.firewall.gateway_service import _certificate_expiry

    (row,) = gateway_reads.certificates([CERT])["certificates"]
    assert _certificate_expiry(row["valid_to"]) == datetime(2028, 1, 7, 0, 13, 16, tzinfo=UTC)


def _ca_pem(key: Any, name: str) -> str:
    from datetime import UTC, datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(datetime(2026, 12, 5, tzinfo=UTC))
        .not_valid_after(datetime(2027, 12, 5, tzinfo=UTC))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


@pytest.mark.parametrize(("kind", "size"), [("RSA", 2048), ("ECDSA", 256)])
def test_a_ca_row_reads_subject_key_and_validity_from_its_certificate(kind: str, size: int) -> None:
    # pfREST sends a CA's certificate but no validity, subject or key size (lab
    # 2.8.1, pfREST 2.11.1): the page showed a CA's name and dashes.
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    key = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if kind == "RSA"
        else ec.generate_private_key(ec.SECP256R1())
    )
    ca = {"refid": "ca1", "descr": "Lab CA", "trust": False, "crt": _ca_pem(key, "fsdn lab CA")}
    (row,) = gateway_reads.certificate_authorities([{**ca, "prv": "LS0t"}])[
        "certificate_authorities"
    ]
    assert row["dn_commonname"] == "fsdn lab CA"
    assert (row["valid_from"], row["valid_to"]) == ("2026-12-05 00:00:00", "2027-12-05 00:00:00")
    assert (row["key_type"], row["key_size"]) == (kind, size)
    assert not {"crt", "prv"} & set(row)


@pytest.mark.parametrize(
    "crt",
    [
        None,
        "LS0t",  # base64, not PEM
        "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n",
    ],
)
def test_a_ca_whose_certificate_cannot_be_read_keeps_what_pfsense_said(crt: Any) -> None:
    ca = {"refid": "ca1", "descr": "Lab CA", "trust": True, "crt": crt}
    (row,) = gateway_reads.certificate_authorities([ca])["certificate_authorities"]
    assert (row["descr"], row["trust"]) == ("Lab CA", True)
    assert (row["valid_to"], row["dn_commonname"], row["key_size"]) == ("", "", None)
    with_dates = {**ca, "valid_from": "2026-12-05 00:13:16", "valid_until": "2036-12-03 00:13:16"}
    (row,) = gateway_reads.certificate_authorities([with_dates])["certificate_authorities"]
    assert row["valid_to"] == "2036-12-03 00:13:16"  # pfREST's own, when it sends one


async def test_the_trust_overview_reads_all_three_lists() -> None:
    box = FakePfSense(reads=TRUST_READS)
    adapter = make_adapter(box)
    result = await adapter.get_trust_overview()
    assert result.success, result.error
    trust = result.data["trust"]
    assert (trust["ca_count"], trust["cert_count"], trust["crl_count"]) == (1, 1, 1)
    assert trust["crls"][0]["revoked_count"] == 2
    assert trust["certificate_authorities"][0]["trust"] is True
    assert "LS0t" not in repr(result.data)
    assert sorted(c.path for c in box.calls) == sorted(TRUST_READS)


async def test_a_trust_read_that_fails_says_nothing_of_the_device() -> None:
    box = FakePfSense(
        reads=TRUST_READS,
        errors={("GET", "/system/certificates"): (500, "-----BEGIN PRIVATE KEY----- leaked")},
    )
    adapter = make_adapter(box)
    for result in (await adapter.get_certificates(), await adapter.get_trust_overview()):
        assert not result.success
        assert "PRIVATE" not in (result.error or "")


async def test_the_gateway_service_shapes_pfsense_trust_rows() -> None:
    """The service's own checks (counts, scalar fields only) accept the rows."""
    from app.adapters.base import AdapterResult
    from app.adapters.trust_inventory import inventory_rows

    adapter = make_adapter(FakePfSense(reads=TRUST_READS))
    certs = await adapter.get_certificates()
    cas = await adapter.get_certificate_authorities()
    assert len(inventory_rows(certs, "certificates")) == 1
    assert len(inventory_rows(cas, "certificate_authorities")) == 1
    crls = await adapter.get_certificate_revocation_lists()
    assert inventory_rows(AdapterResult.ok(crls.data), "crls")[0]["descr"] == "Lab CRL"


# ---- system status and the PF state table ----------------------------------------
# As the lab box answers (2026-12-05): a QEMU guest, so no temperature sensor;
# addresses are documentation ranges.

STATUS = {"temp_c": None, "temp_f": None, "disk_usage": 5, "mem_usage": 17, "cpu_usage": 17}
SIZE = {"maximumstates": 203000, "defaultmaximumstates": 203000, "currentstates": 27}
STATE = {
    "id": 1,
    "interface": "vtnet0",
    "protocol": "tcp",
    "direction": "in",
    "source": "192.0.2.20:41722",
    "destination": "192.0.2.12:443",
    "state": "TIME_WAIT:TIME_WAIT",
    "age": "00:01:01",
    "expires_in": "00:00:29",
    "packets_in": 8,
    "packets_out": 11,
    "packets_total": 19,
    "bytes_in": 1260,
    "bytes_out": 2792,
    "bytes_total": 4052,
}


async def test_disk_usage_and_the_state_count_come_from_the_box() -> None:
    box = FakePfSense(reads={"/status/system": STATUS, "/firewall/states/size": SIZE})
    adapter = make_adapter(box)
    disk = await adapter.get_disk_usage()
    info = await adapter.get_pf_info()
    assert disk.success and disk.data == {"used_percent": 5}
    assert info.success and info.data["states"] == 27 and info.data["limit"] == 203000


async def test_a_box_with_a_sensor_reports_its_temperature() -> None:
    box = FakePfSense(reads={"/status/system": {**STATUS, "temp_c": "47.5"}})
    result = await make_adapter(box).get_temperature()
    assert result.success and result.data == {"current": 47.5, "unit": "C"}


async def test_a_box_without_a_sensor_answers_not_supported() -> None:
    """A VM reports no temperature: the page answers 501, not "0 °C"."""
    from app.adapters.base import unsupported_reads

    seen: list[str] = []
    token = unsupported_reads.set(seen)
    try:
        adapter = make_adapter(FakePfSense(reads={"/status/system": STATUS}))
        result = await adapter.get_temperature()
    finally:
        unsupported_reads.reset(token)
    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert seen == ["get_temperature"]


async def test_connections_are_the_state_table_rows() -> None:
    box = FakePfSense(reads={"/firewall/states": [STATE], "/firewall/states/size": SIZE})
    result = await make_adapter(box).get_connections()
    assert result.success, result.error
    (row,) = result.data["connections"]
    assert row["protocol"] == "tcp" and row["source"] == "192.0.2.20:41722"
    assert row["bytes"] == 4052 and row["state"] == "TIME_WAIT:TIME_WAIT"
    assert result.data["count"] == 1 and result.data["truncated"] is False
    (states_call,) = [c for c in box.calls if c.path == "/firewall/states"]
    assert states_call.params == {"limit": str(gateway_reads.STATE_ROWS)}


def test_a_full_page_of_states_reports_the_boxs_total() -> None:
    data = gateway_reads.connections([STATE] * 3, SIZE, limit=3)
    assert data["truncated"] is True and data["count"] == 27


async def test_the_gateway_service_reads_the_connection_rows() -> None:
    from app.modules.firewall.gateway_tables import table_count, table_rows

    box = FakePfSense(reads={"/firewall/states": [STATE], "/firewall/states/size": SIZE})
    result = await make_adapter(box).get_connections()
    assert table_count(result.data, "connections") == 1
    rows = table_rows(result.data, "connections", vendor="pfsense")
    assert rows[0]["destination"] == "192.0.2.12:443"


async def test_a_state_table_read_that_fails_is_a_failed_read() -> None:
    box = FakePfSense(
        reads={"/firewall/states/size": SIZE},
        errors={("GET", "/firewall/states"): (500, "boom")},
    )
    result = await make_adapter(box).get_connections()
    assert not result.success


async def test_the_page_is_told_when_the_state_table_was_cut() -> None:
    """The service built its answer without ``truncated``, so the page could not
    say it shows only the first rows of a bigger table."""
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from uuid import uuid4

    from app.adapters.base import AdapterResult
    from app.modules.firewall.gateway_service import GatewayService
    from app.modules.firewall.schemas import GatewayConnectionsResponse

    cut = gateway_reads.connections([STATE] * 3, SIZE, limit=3)
    adapter = SimpleNamespace(get_connections=AsyncMock(return_value=AdapterResult.ok(cut)))

    class _Opened:
        async def __aenter__(self) -> Any:
            return SimpleNamespace(id=uuid4(), vendor="pfsense"), adapter

        async def __aexit__(self, *_exc: object) -> bool:
            return False

    svc = GatewayService.__new__(GatewayService)
    svc._adapter_for = AsyncMock(return_value=_Opened())  # type: ignore[method-assign]
    body = await GatewayService.get_live_connections.__wrapped__(svc, uuid4(), uuid4())

    assert body["truncated"] is True and body["count"] == SIZE["currentstates"]
    assert GatewayConnectionsResponse(**body).truncated is True


# ---- VPN (OpenVPN, IPsec) and 1:1 NAT -----------------------------------------
#
# Field names from the lab box's pfREST 2.11.1 OpenAPI schema (2026-12-05); the
# box has no tunnels or mappings yet, so it answers empty lists for all of them.

OVPN_SERVER = {
    "id": 0,
    "vpnid": 1,
    "description": "Road warriors",
    "disable": False,
    "mode": "server_tls_user",
    "dev_mode": "tun",
    "protocol": "UDP4",
    "interface": "wan",
    "local_port": "1194",
    "tls": "-----BEGIN OpenVPN Static key V1-----tls-secret",
    "tunnel_network": "10.8.0.0/24",
}
OVPN_CLIENT = {
    "id": 0,
    "vpnid": 2,
    "description": "To HQ",
    "disable": True,
    "mode": "p2p_tls",
    "dev_mode": "tun",
    "protocol": "UDP4",
    "interface": "wan",
    "server_addr": "198.51.100.7",
    "server_port": "1194",
    "auth_pass": "client-secret",
    "proxy_passwd": "proxy-secret",
    "tunnel_network": "",
}
OVPN_STATUS = {
    "name": "Road warriors UDP4:1194",
    "vpnid": 1,
    "mgmt": "server1",
    "conns": [
        {
            "common_name": "laptop",
            "remote_host": "203.0.113.9:50112",
            "virtual_addr": "10.8.0.2",
            "virtual_addr6": "",
            "bytes_recv": 2097152,
            "bytes_sent": 1048576,
            "connect_time": "Sat Dec  5 10:00:00 2026",
            "connect_time_unix": 1796378400,
            "user_name": "UNDEF",
            "client_id": 4,
            "peer_id": 0,
            "cipher": "AES-256-GCM",
        }
    ],
    "routes": [],
}
PHASE1 = {
    "id": 0,
    "ikeid": 3,
    "descr": "Branch",
    "disabled": False,
    "iketype": "ikev2",
    "mode": "main",
    "protocol": "inet",
    "interface": "wan",
    "remote_gateway": "198.51.100.20",
    "authentication_method": "pre_shared_key",
    "pre_shared_key": "psk-secret",
}
PHASE2 = {
    "id": 0,
    "uniqid": "6750e1a2b",
    "reqid": 5,
    "ikeid": 3,
    "descr": "Branch LAN",
    "disabled": False,
    "mode": "tunnel",
    "localid_type": "lan",
    "localid_address": "",
    "remoteid_type": "network",
    "remoteid_address": "10.20.0.0",
    "remoteid_netbits": 24,
    "protocol": "esp",
}
SA = {
    "con_id": "con3",
    "state": "ESTABLISHED",
    "version": 2,
    "local_host": "10.250.0.12",
    "local_id": "10.250.0.12",
    "remote_host": "198.51.100.20",
    "remote_id": "198.51.100.20",
    "initiator_spi": "c0ffee",
    "encr_alg": "AES_GCM_16",
    "integ_alg": "",
    "dh_group": "MODP_2048",
    "established": 120,
    "child_sas": [{"name": "con3_5", "reqid": 5, "state": "INSTALLED"}],
}
BINAT = {
    "id": 0,
    "interface": "wan",
    "disabled": False,
    "nobinat": False,
    "natreflection": "disable",
    "ipprotocol": "inet",
    "external": "198.51.100.30",
    "source": "10.251.2.30",
    "destination": "any",
    "descr": "Web server",
}
# WireGuard as the lab box's pfSense-pkg-WireGuard answers it (2026-12-06, with the
# global switch on); keys are stand-ins. ``preshared_key`` is what a box with
# "hide secrets" off adds to the status list.
WG_TUNNEL = {
    "id": 0,
    "name": "tun_wg0",
    "enabled": True,
    "descr": "Road warriors",
    "listenport": "51820",
    "publickey": "tunnel-public-key=",
    "mtu": 1420,
    "addresses": [{"parent_id": 0, "id": 0, "address": "10.66.0.1", "mask": 24, "descr": ""}],
}
WG_PEER = {
    "id": 0,
    "enabled": True,
    "tun": "tun_wg0",
    "endpoint": "198.51.100.40",
    "port": "51820",
    "descr": "Laptop",
    "persistentkeepalive": 25,
    "publickey": "peer-public-key=",
    "allowedips": [{"parent_id": 0, "id": 0, "address": "10.66.0.2", "mask": 32, "descr": ""}],
}
WG_HANDSHAKE = 1_765_000_000
WG_PEER_STATUS = {
    "id": 0,
    "tunnel_device": "tun_wg0",
    "public_key": "peer-public-key=",
    "endpoint": "198.51.100.40:51820",
    "allowed_ips": ["10.66.0.2/32"],
    "latest_handshake": WG_HANDSHAKE,
    "transfer_rx": 1024,
    "transfer_tx": 2048,
    "persistent_keepalive": "25",
    "descr": "Laptop",
    "preshared_key": "wg-psk-secret",
}
WG_TUNNEL_STATUS = {
    "id": 0,
    "name": "tun_wg0",
    "status": "up",
    "public_key": "tunnel-public-key=",
    "listen_port": "51820",
    "mtu": 1420,
    "transfer_rx": 4096,
    "transfer_tx": 8192,
    "inpkts": 4,
    "outpkts": 8,
    "descr": "Road warriors",
    "peers": [WG_PEER_STATUS],
}
_IDS = ("id", "uuid", "ikeid", "vpnid", "reqid", "uniqid")
_SECRETS = ("tls-secret", "client-secret", "proxy-secret", "psk-secret", "wg-psk-secret")


def _no_ids(rows: list[dict[str, Any]]) -> None:
    # The page offers delete, connect and kill buttons for a row with one of
    # these; pfSense implements none of those writes.
    for row in rows:
        assert not set(row) & set(_IDS), row


def test_openvpn_instances_show_role_protocol_and_port_without_keys() -> None:
    rows = gateway_reads.openvpn_instances([OVPN_SERVER], [OVPN_CLIENT])
    server, client = rows
    assert server["role"] == "server" and server["enabled"] is True
    assert server["proto"] == "UDP4" and server["port"] == "1194"
    assert server["tunnel_network"] == "10.8.0.0/24"
    assert client["role"] == "client" and client["enabled"] is False
    assert client["remote"] == "198.51.100.7" and client["port"] == "1194"
    assert not any(s in repr(rows) for s in _SECRETS)
    # Edit and delete address an instance by pfSense's interface name (27.01).
    assert [(r["id"], r["vpnid"]) for r in rows] == [("ovpns1", 1), ("ovpnc2", 2)]


def test_openvpn_sessions_are_each_servers_connections() -> None:
    table = gateway_reads.openvpn_sessions([OVPN_STATUS, {"name": "idle", "conns": []}])
    assert table["count"] == 1
    (row,) = table["sessions"]
    assert row["common_name"] == "laptop" and row["real_address"] == "203.0.113.9:50112"
    assert row["virtual_address"] == "10.8.0.2" and row["bytes_received"] == 2097152
    assert row["data_channel_cipher"] == "AES-256-GCM" and row["server"].startswith("Road")
    # The page's kill sends it back (test_pfsense_openvpn_kill.py).
    assert row["id"] == "1:4:203.0.113.9:50112"


@pytest.mark.parametrize(
    ("sas", "phase1_up", "phase2_up"),
    [
        ([SA], True, True),
        ([{**SA, "state": "CONNECTING", "child_sas": []}], False, False),
        ([{**SA, "child_sas": [{"reqid": 5, "state": "REKEYING"}]}], True, False),
        ([{**SA, "con_id": "con30"}], False, True),
        ([], False, False),
    ],
)
def test_ipsec_tunnels_are_up_only_with_their_own_sa(
    sas: list[dict[str, Any]], phase1_up: bool, phase2_up: bool
) -> None:
    data = gateway_reads.ipsec_tunnels([PHASE1], [PHASE2], sas)
    (p1,) = data["phase1"]
    (p2,) = data["phase2"]
    assert p1["connected"] is phase1_up and p2["connected"] is phase2_up
    assert p1["remote_gateway"] == "198.51.100.20" and p1["ike_version"] == "ikev2"
    assert p2["local"] == "lan" and p2["remote"] == "10.20.0.0/24"
    assert "psk-secret" not in repr(data)
    _no_ids(data["phase1"] + data["phase2"])


def _p2(**fields: Any) -> dict[str, Any]:
    return {"descr": "p2", "mode": "tunnel", "protocol": "esp", "pfsgroup": 0, **fields}


def _enc(*options: tuple[str, Any]) -> list[dict[str, Any]]:
    return [{"parent_id": 0, "id": i, "name": n, "keylen": k} for i, (n, k) in enumerate(options)]


# Each expected string is what pfSense 2.8.1 wrote into /var/etc/ipsec/swanctl.conf for
# that pfREST row on the lab box (2026-12-07, ~/lab-proof/pf_p2_proposal.py).
@pytest.mark.parametrize(
    ("row", "proposal"),
    [
        (
            _p2(
                encryption_algorithm_option=_enc(("aes", 256), ("aes", 128), ("aes128gcm", 128)),
                hash_algorithm_option=["hmac_sha256", "hmac_sha1"],
                pfsgroup=14,
            ),
            "aes128gcm128-modp2048,aes256-sha256-modp2048,aes256-sha1-modp2048,"
            "aes128-sha256-modp2048,aes128-sha1-modp2048",
        ),
        (
            _p2(
                encryption_algorithm_option=_enc(
                    ("aes", 256), ("chacha20poly1305", None), ("aes256gcm", 96), ("aes192gcm", 64)
                ),
                hash_algorithm_option=["hmac_sha512"],
                pfsgroup=0,
            ),
            "aes192gcm64,aes256gcm96,aes256-sha512,chacha20poly1305",
        ),
        (
            _p2(
                protocol="ah",
                encryption_algorithm_option=[],
                hash_algorithm_option=["aesxcbc", "hmac_sha1", "hmac_sha256"],
                pfsgroup=19,
            ),
            "sha256-ecp256,sha1-ecp256,aesxcbc-ecp256",
        ),
    ],
)
def test_a_phase_2_shows_the_proposals_pfsense_gives_strongswan(
    row: dict[str, Any], proposal: str
) -> None:
    (p2,) = gateway_reads.ipsec_tunnels([], [row], [])["phase2"]
    assert p2["proposal"] == proposal


def test_a_phase_2_proposal_follows_pfsense_for_rows_pfrest_cannot_write() -> None:
    # pfREST refuses a key length of "auto" (integers only), but pfSense's own page
    # stores it; ipsec.inc then offers every size from the highest down.
    auto = _p2(
        encryption_algorithm_option=_enc(("aes", "auto"), ("aes256gcm", "auto")),
        hash_algorithm_option=["hmac_sha256"],
        pfsgroup=31,
    )
    assert gateway_reads._phase2_proposal(auto) == (
        "aes256gcm128-curve25519,aes256gcm96-curve25519,aes256gcm64-curve25519,"
        "aes256-sha256-curve25519,aes192-sha256-curve25519,aes128-sha256-curve25519"
    )
    # No hash: each cipher alone; a repeated cipher once; an unknown group left out.
    bare = _p2(encryption_algorithm_option=_enc(("aes", 256), ("aes", 256)), pfsgroup=99)
    assert gateway_reads._phase2_proposal(bare) == "aes256"
    # Junk from the box gives an empty proposal, never an error.
    assert gateway_reads._phase2_proposal(_p2(encryption_algorithm_option="x")) == ""
    assert gateway_reads._phase2_proposal(_p2(hash_algorithm_option=[None, 3])) == ""


def test_ipsec_status_lists_the_security_associations() -> None:
    data = gateway_reads.ipsec_status([SA])
    (row,) = data["sad"]
    assert data["spd"] == []
    assert row["connection"] == "con3" and row["state"] == "ESTABLISHED"
    assert row["child_sas"] == 1 and "c0ffee" not in repr(data)


def test_onetoone_nat_uses_the_page_columns() -> None:
    table = gateway_reads.onetoone_nat([BINAT, {**BINAT, "disabled": True, "nobinat": True}])
    on, off = table["onetoone_nat_rules"]
    assert on == {
        "enabled": "1",
        "interface": "wan",
        "type": "binat",
        "external": "198.51.100.30",
        "internal": "10.251.2.30",
        "destination": "any",
        "description": "Web server",
        "ip_protocol": "inet",
        "nat_reflection": "disable",
    }
    assert off["enabled"] == "0" and off["type"] == "exclude"


def test_odd_vpn_answers_give_empty_tables() -> None:
    for shape in (None, {}, "x", [1, "a"]):
        assert gateway_reads.openvpn_instances(shape, shape) == []
        assert gateway_reads.openvpn_sessions(shape) == {"sessions": [], "count": 0}
        assert gateway_reads.ipsec_tunnels(shape, shape, shape) == {"phase1": [], "phase2": []}
        assert gateway_reads.onetoone_nat(shape)["count"] == 0
    assert gateway_reads.openvpn_sessions([{"name": "x", "conns": "none"}])["count"] == 0
    assert gateway_reads.wireguard_servers(None, None, None) == {"servers": [], "count": 0}
    assert gateway_reads.wireguard_peers("x", {}, 0) == {"peers": [], "count": 0}
    assert gateway_reads.wireguard_handshakes([1], 0) == {"handshakes": [], "count": 0}


def test_a_wireguard_tunnel_reads_like_an_opnsense_server() -> None:
    [row] = gateway_reads.wireguard_servers([WG_TUNNEL], [WG_PEER], [WG_TUNNEL_STATUS])["servers"]
    assert row == {
        "id": "tun_wg0",  # the page edits and deletes a tunnel by its device
        "name": "Road warriors",
        "device": "tun_wg0",
        "description": "Road warriors",
        "enabled": True,
        "public_key": "tunnel-public-key=",
        "listen_port": 51820,
        "tunnel_address": "10.66.0.1/24",
        "mtu": 1420,
        "peers": ["peer-public-key="],
        "status": "up",
        "transfer_rx": 4096,
        "transfer_tx": 8192,
    }


def test_with_wireguard_turned_off_a_tunnel_has_no_live_state() -> None:
    """The lab box with the global switch off: the status lists are empty."""
    [row] = gateway_reads.wireguard_servers([WG_TUNNEL], [], [])["servers"]
    assert (row["status"], row["transfer_rx"], row["peers"]) == ("", 0, [])
    [peer] = gateway_reads.wireguard_peers([WG_PEER], [], WG_HANDSHAKE)["peers"]
    assert (peer["last_handshake"], peer["connected"], peer["transfer_rx"]) == (None, False, 0)


@pytest.mark.parametrize(
    ("age", "connected"), [(5, True), (179, True), (180, False), (3600, False)]
)
def test_a_wireguard_peer_is_connected_only_within_a_session(age: int, connected: bool) -> None:
    [row] = gateway_reads.wireguard_peers([WG_PEER], [WG_PEER_STATUS], WG_HANDSHAKE + age)["peers"]
    assert row == {
        "id": refs.row_ref("wireguard_peers", {"tun": "tun_wg0", "publickey": "peer-public-key="}),
        "name": "Laptop",
        "enabled": True,
        "tunnel": "tun_wg0",
        "public_key": "peer-public-key=",
        "endpoint_address": "198.51.100.40",
        "endpoint_port": 51820,
        "tunnel_address": "10.66.0.2/32",
        "keepalive": 25,
        "last_handshake": "2025-12-06T05:46:40+00:00",
        "transfer_rx": 1024,
        "transfer_tx": 2048,
        "connected": connected,
    }


def test_a_peer_that_never_shook_hands_and_a_dynamic_peer() -> None:
    never = {**WG_PEER_STATUS, "latest_handshake": 0}
    dynamic = {**WG_PEER, "endpoint": "", "port": "", "persistentkeepalive": None}
    [row] = gateway_reads.wireguard_peers([dynamic], [never], WG_HANDSHAKE)["peers"]
    assert (row["last_handshake"], row["connected"]) == (None, False)
    assert (row["endpoint_address"], row["endpoint_port"], row["keepalive"]) == ("", None, None)


def test_a_status_row_of_another_tunnel_is_not_this_peers() -> None:
    other = {**WG_PEER_STATUS, "tunnel_device": "tun_wg1"}
    [row] = gateway_reads.wireguard_peers([WG_PEER], [other], WG_HANDSHAKE)["peers"]
    assert row["last_handshake"] is None


def test_wireguard_handshakes_are_the_live_peers_without_the_key() -> None:
    table = gateway_reads.wireguard_handshakes([WG_PEER_STATUS], WG_HANDSHAKE + 30)
    assert table == {
        "handshakes": [
            {
                "peer": "Laptop",
                "public_key": "peer-public-key=",
                "interface": "tun_wg0",
                "endpoint": "198.51.100.40:51820",
                "latest_handshake": WG_HANDSHAKE,
                "transfer_rx": 1024,
                "transfer_tx": 2048,
                "status": "online",
            }
        ],
        "count": 1,
    }


@pytest.mark.parametrize(
    ("handshake", "age", "status"),
    [(WG_HANDSHAKE, 179, "online"), (WG_HANDSHAKE, 180, "offline"), (0, 0, "offline")],
)
def test_a_handshake_row_is_online_for_one_wireguard_session(
    handshake: int, age: int, status: str
) -> None:
    """OPNsense's words (``online``/``offline``), so both firewalls read the same on the
    page; a peer that never shook hands is offline."""
    row = {**WG_PEER_STATUS, "latest_handshake": handshake}
    [shake] = gateway_reads.wireguard_handshakes([row], WG_HANDSHAKE + age)["handshakes"]
    assert shake["status"] == status


VPN_READS = {
    "/vpn/openvpn/servers": [OVPN_SERVER],
    "/vpn/openvpn/clients": [OVPN_CLIENT],
    "/status/openvpn/servers": [OVPN_STATUS],
    "/vpn/ipsec/phase1s": [PHASE1],
    "/vpn/ipsec/phase2s": [PHASE2],
    "/status/ipsec/sas": [SA],
    "/firewall/nat/one_to_one/mappings": [BINAT],
    "/vpn/wireguard/tunnels": [WG_TUNNEL],
    "/vpn/wireguard/peers": [WG_PEER],
    "/status/wireguard/tunnels": [WG_TUNNEL_STATUS],
    "/status/wireguard/peers": [WG_PEER_STATUS],
}


@pytest.mark.parametrize(
    ("method", "paths"),
    [
        (
            "get_openvpn_status",
            {"/vpn/openvpn/servers", "/vpn/openvpn/clients", "/status/openvpn/servers"},
        ),
        ("get_openvpn_sessions", {"/status/openvpn/servers"}),
        ("get_ipsec_tunnels", {"/vpn/ipsec/phase1s", "/vpn/ipsec/phase2s", "/status/ipsec/sas"}),
        ("get_ipsec_status", {"/status/ipsec/sas"}),
        ("get_onetoone_nat_rules", {"/firewall/nat/one_to_one/mappings"}),
        (
            "get_wireguard_servers",
            {"/vpn/wireguard/tunnels", "/vpn/wireguard/peers", "/status/wireguard/tunnels"},
        ),
        ("get_wireguard_peers", {"/vpn/wireguard/peers", "/status/wireguard/peers"}),
        ("get_wireguard_handshakes", {"/status/wireguard/peers"}),
    ],
)
async def test_each_vpn_read_asks_only_its_paths(method: str, paths: set[str]) -> None:
    box = FakePfSense(reads=VPN_READS)
    result = await getattr(make_adapter(box), method)()
    assert result.success, result.error
    assert {(c.method, c.path) for c in box.calls} == {("GET", p) for p in paths}
    assert not any(s in repr(result.data) for s in _SECRETS)


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("get_openvpn_status", "/status/openvpn/servers"),
        ("get_openvpn_sessions", "/status/openvpn/servers"),
        ("get_ipsec_tunnels", "/vpn/ipsec/phase2s"),
        ("get_ipsec_status", "/status/ipsec/sas"),
        ("get_onetoone_nat_rules", "/firewall/nat/one_to_one/mappings"),
        ("get_wireguard_servers", "/status/wireguard/tunnels"),
        ("get_wireguard_peers", "/status/wireguard/peers"),
        ("get_wireguard_handshakes", "/status/wireguard/peers"),
    ],
)
async def test_a_vpn_read_the_box_fails_is_a_failed_read(method: str, path: str) -> None:
    box = FakePfSense(reads=VPN_READS, errors={("GET", path): (500, "boom")})
    result = await getattr(make_adapter(box), method)()
    assert not result.success and result.error_code != "NOT_SUPPORTED"


async def test_the_gateway_service_shows_pfsense_vpn_rows_without_ids() -> None:
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from uuid import uuid4

    from app.modules.firewall.gateway_service import GatewayService

    adapter = make_adapter(FakePfSense(reads=VPN_READS))

    class _Opened:
        async def __aenter__(self) -> Any:
            return SimpleNamespace(id=uuid4(), vendor="pfsense"), adapter

        async def __aexit__(self, *_exc: object) -> bool:
            return False

    svc = GatewayService.__new__(GatewayService)
    svc._adapter_for = AsyncMock(return_value=_Opened())  # type: ignore[method-assign]
    gw, org = uuid4(), uuid4()
    ovpn = await GatewayService.get_live_openvpn.__wrapped__(svc, gw, org)
    ipsec = await GatewayService.get_live_ipsec.__wrapped__(svc, gw, org)
    binat = await GatewayService.get_live_onetoone_nat_rules.__wrapped__(svc, gw, org)
    sessions = await GatewayService.get_live_openvpn_sessions.__wrapped__(svc, gw, org)
    assert [r["role"] for r in ovpn["instances"]] == ["server", "client"]
    assert [r["id"] for r in ovpn["instances"]] == ["ovpns1", "ovpnc2"]
    assert ovpn["sessions"][0]["common_name"] == "laptop"
    assert ipsec["phase1"][0]["connected"] is True and ipsec["sad"][0]["connection"] == "con3"
    assert binat["count"] == 1 and binat["onetoone_nat_rules"][0]["internal"] == "10.251.2.30"
    assert sessions["count"] == 1
    # A session carries the id the page's kill sends back (test_pfsense_openvpn_kill.py).
    assert [s["id"] for s in ovpn["sessions"] + sessions["sessions"]] == [
        "1:4:203.0.113.9:50112"
    ] * 2
    _no_ids(ipsec["phase1"] + ipsec["phase2"] + binat["onetoone_nat_rules"])
    assert not any(s in repr([ovpn, ipsec, binat]) for s in _SECRETS)


@pytest.mark.parametrize("missing", [404, 424])
async def test_without_the_wireguard_package_the_view_is_empty_not_failed(missing: int) -> None:
    """pfREST answers 424 while ``pfSense-pkg-WireGuard`` is not installed."""
    paths = ("tunnels", "peers")
    box = FakePfSense(
        errors={
            ("GET", f"/{kind}/wireguard/{p}"): (missing, "not installed")
            for kind in ("vpn", "status")
            for p in paths
        }
    )
    adapter = make_adapter(box)
    for method, key in (
        ("get_wireguard_servers", "servers"),
        ("get_wireguard_peers", "peers"),
        ("get_wireguard_handshakes", "handshakes"),
    ):
        result = await getattr(adapter, method)()
        assert result.success and result.data == {key: [], "count": 0}, method


async def test_the_gateway_service_shows_pfsense_wireguard_without_keys() -> None:
    """Before 27.01 the WireGuard view answered 501 on pfSense: the adapter had
    none of these reads."""
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from uuid import uuid4

    from app.modules.firewall.gateway_service import GatewayService

    adapter = make_adapter(FakePfSense(reads=VPN_READS))

    class _Opened:
        async def __aenter__(self) -> Any:
            return SimpleNamespace(id=uuid4(), vendor="pfsense"), adapter

        async def __aexit__(self, *_exc: object) -> bool:
            return False

    svc = GatewayService.__new__(GatewayService)
    svc._adapter_for = AsyncMock(return_value=_Opened())  # type: ignore[method-assign]
    gw, org = uuid4(), uuid4()
    view = await GatewayService.get_live_wireguard.__wrapped__(svc, gw, org)
    shakes = await GatewayService.get_live_wireguard_handshakes.__wrapped__(svc, gw, org)
    assert [s["device"] for s in view["servers"]] == ["tun_wg0"]
    assert [p["name"] for p in view["peers"]] == ["Laptop"] and view["count"] == 2
    assert view["handshakes"]["handshakes"][0]["latest_handshake"] == WG_HANDSHAKE
    assert shakes["handshakes"][0]["peer"] == "Laptop"
    # Tunnels and peers carry the id the page edits and deletes them by (27.01: the
    # device, and the peer's tunnel and key), never pfREST's list position.
    assert [s["id"] for s in view["servers"]] == ["tun_wg0"]
    [peer] = view["peers"]
    assert refs.decode(peer["id"], "wireguard_peers") == {
        "tun": "tun_wg0",
        "publickey": peer["public_key"],
    }
    _no_ids(shakes["handshakes"])
    assert not any(s in repr([view, shakes]) for s in _SECRETS)


# The lab pfSense 2.8.1 (pfREST 2.11.1), 2026-12-05: a client on its LAN, and the box's
# interfaces (an opt port taking its address by DHCP has no subnet to match).
LAB_LEASE = {
    "id": 0,
    "ip": "10.251.2.100",
    "mac": "bc:24:11:00:00:01",
    "hostname": "lab-client-pfs",
    "if": None,
    "starts": "2026/12/06 01:05:42",
    "ends": "2026/12/06 03:05:42",
    "active_status": "active",
    "online_status": "active/online",
    "descr": None,
}
LAB_INTERFACES = [
    {"id": "wan", "if": "vtnet0", "ipaddr": "10.250.0.12", "subnet": "24", "descr": "WAN"},
    {"id": "lan", "if": "vtnet1", "ipaddr": "10.251.2.1", "subnet": "24", "descr": "LAN"},
    {"id": "opt1", "if": "vtnet2", "ipaddr": "dhcp", "subnet": None, "descr": "OPT1"},
]


def test_a_lease_reads_with_the_page_names_and_its_interface_from_the_subnet() -> None:
    data = gateway_reads.dhcp_leases([LAB_LEASE], LAB_INTERFACES)
    assert data == {
        "leases": [
            {
                "ip_address": "10.251.2.100",
                "mac_address": "bc:24:11:00:00:01",
                "hostname": "lab-client-pfs",
                "description": "",
                "interface": "lan",
                "interface_name": "LAN",
                "status": "active",
                "online_status": "active/online",
                "starts": "2026/12/06 01:05:42",
                "ends": "2026/12/06 03:05:42",
            }
        ],
        "count": 1,
    }


def test_a_lease_that_names_its_interface_keeps_it() -> None:
    lease = {**LAB_LEASE, "if": "opt2"}
    (row,) = gateway_reads.dhcp_leases([lease], LAB_INTERFACES)["leases"]
    assert (row["interface"], row["interface_name"]) == ("opt2", "")


@pytest.mark.parametrize("ip", ["192.0.2.7", "not-an-address", None])
def test_a_lease_outside_every_subnet_has_no_interface(ip: Any) -> None:
    (row,) = gateway_reads.dhcp_leases([{**LAB_LEASE, "ip": ip}], LAB_INTERFACES)["leases"]
    assert (row["interface"], row["interface_name"]) == ("", "")


@pytest.mark.parametrize("answer", [None, {}, "x", [None, 3]])
def test_odd_lease_answers_give_no_leases(answer: Any) -> None:
    assert gateway_reads.dhcp_leases(answer, answer) == {"leases": [], "count": 0}


async def test_the_adapter_reads_leases_and_interfaces() -> None:
    box = FakePfSense(
        reads={"/status/dhcp_server/leases": [LAB_LEASE], "/interfaces": LAB_INTERFACES}
    )
    result = await make_adapter(box).get_dhcp_leases()
    assert result.success, result.error
    assert sorted(c.path for c in box.calls) == ["/interfaces", "/status/dhcp_server/leases"]
    (row,) = result.data["leases"]
    assert (row["ip_address"], row["interface"], row["status"]) == ("10.251.2.100", "lan", "active")
