# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The gateway page's OpenVPN instance writes on pfSense.

Before 27.01 a pfSense gateway had no OpenVPN writes: create, edit and delete from
the page answered "not supported", and the rows had no id to edit or delete by.
pfREST v2 numbers servers and clients by list position; FreeSDN addresses an
instance by pfSense's own interface name (``ovpns1``, ``ovpnc2``: ``vpnif``), which
pfSense makes from the ``vpnid`` it never renumbers. A server gets a new TLS key for
its control channel at apply time, as pfSense's own page does; the key goes to
pfSense only.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import pytest

import app.adapters.pfsense.client as client_mod
from app.adapters.pfsense import gateway_reads
from app.modules.firewall.gateway_bodies import vendor_body
from app.modules.firewall.schemas import OpenVPNInstanceRequest
from tests.adapters.test_pfsense_v2_contract import FakePfSense, make_adapter

CERTS = [
    {"refid": "webgui1", "descr": "webConfigurator default", "caref": ""},
    {"refid": "srv1", "descr": "OpenVPN server", "caref": "ca1"},
]


@pytest.fixture
def writes_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: False)


@pytest.fixture
def read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: True)


@dataclass
class _Box(FakePfSense):
    """pfREST's OpenVPN servers and clients: one ``vpnid`` sequence, list ids."""

    servers: list[dict[str, Any]] = field(default_factory=list)
    clients: list[dict[str, Any]] = field(default_factory=list)
    next_vpnid: int = 1

    def __post_init__(self) -> None:
        self.reads["/system/certificates"] = [dict(c) | {"id": i} for i, c in enumerate(CERTS)]

    def _route(self, method: str, path: str, params: dict[str, str], body: Any):
        for role, items in (("server", self.servers), ("client", self.clients)):
            listed = [
                {k: v for k, v in o.items() if k != "tls"} | {"id": i} for i, o in enumerate(items)
            ]
            if (method, path) == ("GET", f"/vpn/openvpn/{role}s"):
                return 200, listed
            if (method, path) == ("POST", f"/vpn/openvpn/{role}"):
                if body.get("protocol") in ("UDP", "TCP"):  # multihome: no interface
                    body.pop("interface", None)
                made = dict(body) | {
                    "vpnid": self.next_vpnid,
                    "vpnif": f"ovpn{role[0]}{self.next_vpnid}",
                }
                self.next_vpnid += 1
                items.append(made)
                return 200, {k: v for k, v in made.items() if k != "tls"} | {"id": len(items) - 1}
            if (method, path) == ("PATCH", f"/vpn/openvpn/{role}"):
                item = items[int(body.pop("id"))]
                item.update(body)
                return 200, {k: v for k, v in item.items() if k != "tls"}
            if (method, path) == ("DELETE", f"/vpn/openvpn/{role}"):
                return 200, items.pop(int(params["id"]))
        return super()._route(method, path, params, body)

    def writes(self) -> list[Any]:
        return [c for c in self.calls if c.method != "GET"]


def _body(partial: bool = False, **fields: Any) -> dict[str, Any]:
    if partial:
        return vendor_body("pfsense", "openvpn_instance", fields, partial=True)
    request = OpenVPNInstanceRequest(**fields)
    return vendor_body("pfsense", "openvpn_instance", request.model_dump())


SERVER = {
    "description": "Road warriors",
    "port": 11941,
    "tunnel_network": "10.8.0.0/24",
    "certificate": "srv1",
}
CLIENT = {
    "description": "To HQ",
    "role": "client",
    "protocol": "tcp4",
    "port": 443,
    "certificate": "srv1",
    "remote": "vpn.example.com",
}


# ─── Bodies ──────────────────────────────────────────────────────────────────


def test_the_pages_body_in_pfrests_names() -> None:
    assert _body(**SERVER) == {
        "role": "server",
        "description": "Road warriors",
        "disable": False,
        "protocol": "UDP",
        "port": "11941",
        "dev_mode": "tun",
        "tunnel_network": "10.8.0.0/24",
        "certref": "srv1",
    }
    assert _body(partial=True, enabled=False, protocol="tcp6") == {
        "disable": True,
        "protocol": "TCP6",
    }


# ─── Create ──────────────────────────────────────────────────────────────────


async def test_a_server_is_made_with_pfsenses_defaults_and_its_own_tls_key(
    writes_on: None,
) -> None:
    box = _Box()
    result = await make_adapter(box).create_openvpn_instance(_body(**SERVER))
    assert result.success, result.error
    assert result.data == {"id": "ovpns1", "vpnid": 1}
    [server] = box.servers
    key = server.pop("tls")
    assert key.count("\n") == 21 and "-----BEGIN OpenVPN Static key V1-----" in key
    assert server == {
        "description": "Road warriors",
        "disable": False,
        "mode": "server_tls",
        "dev_mode": "tun",
        "protocol": "UDP",
        "local_port": "11941",
        "dh_length": "2048",
        "ecdh_curve": "none",
        "data_ciphers": ["AES-256-GCM"],
        "data_ciphers_fallback": "AES-256-CBC",
        "digest": "SHA256",
        "tunnel_network": "10.8.0.0/24",
        "certref": "srv1",
        "caref": "ca1",
        "use_tls": True,
        "tls_type": "auth",
        "vpnid": 1,
        "vpnif": "ovpns1",
    }
    assert key not in repr(result.data) + str(result.message)


async def test_multihome_sends_no_interface_and_one_family_listens_on_wan(
    writes_on: None,
) -> None:
    """pfREST takes an interface only with UDP4, UDP6, TCP4 or TCP6: UDP and TCP listen
    on every interface (lab 2.8.1 stores none)."""
    box = _Box()
    adapter = make_adapter(box)
    await adapter.create_openvpn_instance(_body(**SERVER))
    await adapter.create_openvpn_instance(_body(**{**SERVER, "protocol": "udp4"}))
    posted = [c.body for c in box.writes()]
    assert "interface" not in posted[0]
    assert (posted[1]["protocol"], posted[1]["interface"]) == ("UDP4", "wan")


async def test_an_edit_to_one_family_gives_a_multihome_instance_wan(writes_on: None) -> None:
    box = _Box()
    adapter = await _two(box)
    box.servers[1]["interface"] = "opt1"  # the admin picked another one on pfSense
    for vendor_id in ("ovpns1", "ovpns2"):
        result = await adapter.update_openvpn_instance(
            vendor_id, _body(partial=True, protocol="tcp4")
        )
        assert result.success, result.error
    patches = [c.body for c in box.writes() if c.method == "PATCH"]
    assert patches[0] == {"protocol": "TCP4", "interface": "wan", "id": 0}
    assert patches[1] == {"protocol": "TCP4", "id": 1}
    assert box.servers[1]["interface"] == "opt1"
    multihome = await adapter.update_openvpn_instance("ovpns1", _body(partial=True, protocol="udp"))
    assert multihome.success
    assert box.writes()[-1].body == {"protocol": "UDP", "id": 0}


async def test_every_server_gets_a_new_key(writes_on: None) -> None:
    box = _Box()
    adapter = make_adapter(box)
    await adapter.create_openvpn_instance(_body(**SERVER))
    await adapter.create_openvpn_instance(_body(**SERVER))
    assert box.servers[0]["tls"] != box.servers[1]["tls"]


async def test_a_client_connects_to_the_server_address_without_a_key(writes_on: None) -> None:
    box = _Box(next_vpnid=2)
    result = await make_adapter(box).create_openvpn_instance(_body(**CLIENT))
    assert result.success, result.error
    assert result.data == {"id": "ovpnc2", "vpnid": 2}
    assert "without a TLS key" in result.message
    [client] = box.clients
    assert (client["mode"], client["server_addr"], client["server_port"]) == (
        "p2p_tls",
        "vpn.example.com",
        "443",
    )
    assert (client["protocol"], client["caref"]) == ("TCP4", "ca1")
    assert "tls" not in client and "use_tls" not in client and "local_port" not in client


@pytest.mark.parametrize(
    "fields,missing",
    [
        ({**SERVER, "certificate": None}, "certificate"),
        ({**SERVER, "tunnel_network": None}, "tunnel network"),
        ({**CLIENT, "remote": None}, "server address"),
    ],
)
async def test_a_missing_field_is_refused_before_the_call(
    writes_on: None, fields: dict[str, Any], missing: str
) -> None:
    box = _Box()
    result = await make_adapter(box).create_openvpn_instance(_body(**fields))
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert missing in result.error
    assert box.writes() == []


@pytest.mark.parametrize(
    "certificate,reason", [("webgui1", "not signed by a CA"), ("gone", "not on this pfSense")]
)
async def test_the_certificate_needs_its_ca_on_the_box(
    writes_on: None, certificate: str, reason: str
) -> None:
    box = _Box()
    result = await make_adapter(box).create_openvpn_instance(
        _body(**{**SERVER, "certificate": certificate})
    )
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert reason in result.error
    assert box.writes() == []


async def test_a_role_other_than_server_or_client_is_refused(writes_on: None) -> None:
    box = _Box()
    result = await make_adapter(box).create_openvpn_instance({**_body(**SERVER), "role": "hub"})
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert box.writes() == []


async def test_a_refusal_never_quotes_the_key(writes_on: None) -> None:
    box = _Box()
    adapter = make_adapter(box)

    async def echoing(role: str, body: dict[str, Any], *, force: bool = False) -> Any:
        raise client_mod.PfSenseAPIError(f"bad tls {body['tls']}", status_code=400)

    adapter._api.add_openvpn_instance = echoing  # type: ignore[method-assign]
    result = await adapter.create_openvpn_instance(_body(**SERVER))
    assert not result.success
    assert "Static key" not in result.error and "PfSenseAPIError" in result.error


async def test_read_only_mode_refuses_the_write(read_only: None) -> None:
    box = _Box()
    result = await make_adapter(box).create_openvpn_instance(_body(**SERVER))
    assert not result.success and result.error_code == "READ_ONLY"
    assert box.writes() == []


# ─── Edit and delete ─────────────────────────────────────────────────────────


async def _two(box: _Box) -> Any:
    adapter = make_adapter(box)
    assert (await adapter.create_openvpn_instance(_body(**SERVER))).success
    assert (await adapter.create_openvpn_instance(_body(**SERVER))).success
    return adapter


async def test_an_edit_reaches_the_instance_it_names_after_the_list_shifted(
    writes_on: None,
) -> None:
    box = _Box()
    adapter = await _two(box)
    box.servers.pop(0)  # another admin deletes ovpns1: ovpns2 is now at position 0
    result = await adapter.update_openvpn_instance(
        "ovpns2", _body(partial=True, port=11950, enabled=False)
    )
    assert result.success, result.error
    [server] = box.servers
    assert (server["vpnif"], server["local_port"], server["disable"]) == ("ovpns2", "11950", True)
    assert "port" not in server


async def test_a_new_certificate_brings_its_ca(writes_on: None) -> None:
    box = _Box()
    box_certs = [*CERTS, {"refid": "srv2", "descr": "other", "caref": "ca2"}]
    box.reads["/system/certificates"] = [dict(c) | {"id": i} for i, c in enumerate(box_certs)]
    adapter = await _two(box)
    result = await adapter.update_openvpn_instance(
        "ovpns1", _body(partial=True, certificate="srv2")
    )
    assert result.success, result.error
    assert (box.servers[0]["certref"], box.servers[0]["caref"]) == ("srv2", "ca2")


@pytest.mark.parametrize(
    "fields,reason",
    [
        ({"role": "client"}, "cannot become a client"),
        ({"certificate": None}, "certificate"),
        ({"tunnel_network": None}, "tunnel network"),
    ],
)
async def test_an_edit_that_breaks_the_server_is_refused(
    writes_on: None, fields: dict[str, Any], reason: str
) -> None:
    box = _Box()
    adapter = await _two(box)
    writes = len(box.writes())
    result = await adapter.update_openvpn_instance("ovpns1", _body(partial=True, **fields))
    assert not result.success and result.error_code == "INVALID_CONFIG"
    assert reason in result.error
    assert len(box.writes()) == writes


async def test_a_client_edit_moves_its_server(writes_on: None) -> None:
    box = _Box()
    adapter = make_adapter(box)
    await adapter.create_openvpn_instance(_body(**CLIENT))
    result = await adapter.update_openvpn_instance(
        "ovpnc1", _body(partial=True, remote="198.51.100.7", port=1195)
    )
    assert result.success, result.error
    assert (box.clients[0]["server_addr"], box.clients[0]["server_port"]) == (
        "198.51.100.7",
        "1195",
    )


async def test_delete_removes_the_named_instance(writes_on: None) -> None:
    box = _Box()
    adapter = await _two(box)
    result = await adapter.delete_openvpn_instance("ovpns2")
    assert result.success, result.error
    assert [s["vpnif"] for s in box.servers] == ["ovpns1"]
    gone = await adapter.delete_openvpn_instance("ovpns2")
    assert not gone.success and gone.error_code == "NOT_FOUND"


@pytest.mark.parametrize("vendor_id", ["0", "1", "ovpns0", "ovpnx1", "tun_wg0", "pfref.e30"])
async def test_an_instance_is_addressed_only_by_its_interface(
    writes_on: None, vendor_id: str
) -> None:
    box = _Box()
    adapter = await _two(box)
    writes = len(box.writes())
    for result in (
        await adapter.update_openvpn_instance(vendor_id, _body(partial=True, description="x")),
        await adapter.delete_openvpn_instance(vendor_id),
    ):
        assert not result.success and result.error_code == "INVALID_IDENTIFIER"
    assert len(box.writes()) == writes


# ─── Reads ───────────────────────────────────────────────────────────────────


def test_the_rows_carry_the_interface_as_their_id() -> None:
    rows = gateway_reads.openvpn_instances(
        [{"vpnid": 1, "vpnif": "ovpns1", "description": "a", "local_port": "1194", "id": 0}],
        [{"vpnid": 3, "description": "b", "server_addr": "x", "id": 0}],
    )
    assert [(r["id"], r["vpnid"], r["role"]) for r in rows] == [
        ("ovpns1", 1, "server"),
        ("ovpnc3", 3, "client"),
    ]


# ── recorded on the lab pfSense ─────────────────────────────────────────────

LAB_TAG = "fsdn-ovpn"
LAB_PORT = 11944


async def test_the_page_writes_on_the_lab_pfsense_replay() -> None:
    """The gateway page's OpenVPN writes on the lab pfSense 2.8.1 (pfREST 2.11.1): a CA
    and server certificate made locally and imported (pfREST cannot generate a CA on
    2.8.1); a server created with that certificate, read back through the page's view
    and seen running, edited (port, protocol); a client to a TEST-NET-2 server created
    and moved; both deleted, a second delete refused; certificate and CA removed,
    nothing left. No rule lets anything reach the WAN port. The server's TLS key and
    the certificate keys are stored redacted (the throwaway certificates are public)."""
    from app.adapters.apply_context import apply_window
    from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
    from tests.adapters.test_pfsense_populated_reads_cassette import _pki
    from tests.fixtures_harness import use_cassette

    require_lab_write_target()
    # The certificates and the TLS key are new on every run.
    with use_cassette(
        "pfsense/write_openvpn_page", verify_ssl=False, ignore_body_keys=("crt", "tls")
    ):
        async with await cassette_adapter(
            "pfsense",
            host="pfsense.invalid",
            username="replay",
            password="replay",
            port=443,
            use_ssl=True,
            verify_ssl=False,
        ) as adapter:
            api = adapter._api

            async def mine() -> list[dict[str, Any]]:
                rows = (await adapter.get_openvpn_status()).data["instances"]
                return [r for r in rows if r["description"].startswith(LAB_TAG)]

            async def pki() -> list[dict[str, Any]]:
                return [
                    r
                    for path in ("/system/certificates", "/system/certificate_authorities")
                    for r in await api._list(path)
                    if str(r.get("descr") or "").startswith(LAB_TAG)
                ]

            async def clean() -> None:
                for row in await mine():
                    await adapter.delete_openvpn_instance(row["id"])
                for path, item in (
                    ("/system/certificates", "/system/certificate"),
                    ("/system/certificate_authorities", "/system/certificate_authority"),
                ):
                    for row in await api._list(path):
                        if str(row.get("descr") or "").startswith(LAB_TAG):
                            await api.delete(item, params={"id": row["id"]}, force=True)

            with apply_window():
                await clean()  # an interrupted run's
                ca_pem, ca_key, cert_pem, cert_key = _pki()
                ca = await api.post(
                    "/system/certificate_authority",
                    data={
                        "descr": f"{LAB_TAG} CA",
                        "trust": False,
                        "randomserial": True,
                        "crt": ca_pem,
                        "prv": ca_key,
                    },
                    force=True,
                )
                cert = await api.post(
                    "/system/certificate",
                    data={
                        "descr": f"{LAB_TAG} server",
                        "caref": ca["refid"],
                        "type": "server",
                        "crt": cert_pem,
                        "prv": cert_key,
                    },
                    force=True,
                )
                try:
                    server = await adapter.create_openvpn_instance(
                        _body(
                            description=f"{LAB_TAG} server",
                            port=LAB_PORT,
                            tunnel_network="198.18.4.0/24",
                            certificate=cert["refid"],
                        )
                    )
                    assert server.success, server.error
                    [made_row] = await mine()
                    status = (await adapter.get_vpn_status()).data["openvpn"]
                    edited = await adapter.update_openvpn_instance(
                        server.data["id"], _body(partial=True, port=LAB_PORT + 1, protocol="tcp4")
                    )
                    client = await adapter.create_openvpn_instance(
                        _body(
                            description=f"{LAB_TAG} client",
                            role="client",
                            port=1194,
                            certificate=cert["refid"],
                            remote="198.51.100.30",
                        )
                    )
                    assert client.success, client.error
                    moved = await adapter.update_openvpn_instance(
                        client.data["id"], _body(partial=True, remote="198.51.100.31")
                    )
                    both = await mine()
                    client_gone = await adapter.delete_openvpn_instance(client.data["id"])
                    server_gone = await adapter.delete_openvpn_instance(server.data["id"])
                    again = await adapter.delete_openvpn_instance(server.data["id"])
                finally:
                    await clean()
                left = (await mine(), await pki())

    assert made_row == {
        "id": server.data["id"],
        "vpnid": server.data["vpnid"],
        "role": "server",
        "description": f"{LAB_TAG} server",
        "enabled": True,
        "mode": "server_tls",
        "dev_type": "tun",
        "proto": "UDP",
        "interface": "",
        "tunnel_network": "198.18.4.0/24",
        "port": str(LAB_PORT),
    }
    [running] = [s for s in status if s.get("vpnid") == server.data["vpnid"]]
    assert running["role"] == "server" and running["port"] == str(LAB_PORT)
    assert edited.success, edited.error
    assert moved.success, moved.error
    by_id = {r["id"]: r for r in both}
    assert (
        by_id[server.data["id"]]["port"],
        by_id[server.data["id"]]["proto"],
        by_id[server.data["id"]]["interface"],
    ) == (str(LAB_PORT + 1), "TCP4", "wan")
    assert (by_id[client.data["id"]]["remote"], by_id[client.data["id"]]["port"]) == (
        "198.51.100.31",
        "1194",
    )
    assert client_gone.success and server_gone.success
    assert not again.success and again.error_code == "NOT_FOUND"
    assert left == ([], [])
