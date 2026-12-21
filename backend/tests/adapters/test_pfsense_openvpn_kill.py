# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Ending an OpenVPN session on pfSense from the gateway page.

The page shows Kill on every OpenVPN session; on pfSense it answered "not supported".
pfREST 2.11.1 ends a connection with ``DELETE /status/openvpn/server/connection``,
addressed by two list positions (``parent_id``: the server in ``/status/openvpn/servers``,
``id``: the connection in its ``conns``), which shift as clients come and go. A session
row therefore names the connection itself (server ``vpnid``, OpenVPN ``client_id``,
client address); FreeSDN reads the status right before the kill to find both positions
and checks the connection pfSense reports ending. Lab 2.8.1: pfREST tells the client to
halt (``server-pushed-halt`` in the log) and the session leaves the list about 5 s later.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

import pytest

import app.adapters.pfsense.client as client_mod
from app.adapters.pfsense import gateway_reads
from tests.adapters.test_pfsense_v2_contract import FakePfSense, make_adapter

KILL = "/status/openvpn/server/connection"


def _conn(client_id: int, remote: str, name: str) -> dict[str, Any]:
    return {
        "common_name": name,
        "remote_host": remote,
        "virtual_addr": f"10.8.0.{client_id + 2}",
        "virtual_addr6": "",
        "bytes_recv": 1,
        "bytes_sent": 2,
        "connect_time": "2026-12-06 14:44:29",
        "connect_time_unix": 1796568269,
        "user_name": "UNDEF",
        "client_id": client_id,
        "peer_id": client_id,
        "cipher": "AES-256-GCM\r\n",
    }


@pytest.fixture
def writes_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: False)


@pytest.fixture
def read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: True)


@dataclass
class _Box(FakePfSense):
    """pfREST's OpenVPN status: servers and their connections by list position."""

    servers: list[dict[str, Any]] = field(default_factory=list)
    #: The connection the kill ends instead (another client left in between).
    shifted: bool = False

    def _route(self, method: str, path: str, params: dict[str, str], body: Any):
        if (method, path) == ("GET", "/status/openvpn/servers"):
            return 200, [
                {
                    **{k: v for k, v in s.items() if k != "conns"},
                    "id": i,
                    "conns": [c | {"id": j, "parent_id": i} for j, c in enumerate(s["conns"])],
                }
                for i, s in enumerate(self.servers)
            ]
        if (method, path) == ("DELETE", KILL):
            conns = self.servers[int(params["parent_id"])]["conns"]
            j = int(params["id"]) + (1 if self.shifted else 0)
            ended = copy.deepcopy(conns[j])  # IndexError is a LookupError: 404
            return 200, ended | {"id": j, "parent_id": int(params["parent_id"])}
        return super()._route(method, path, params, body)


def _box(**kw: Any) -> _Box:
    return _Box(
        servers=[
            {"name": "Site link UDP4:1195", "vpnid": 3, "mgmt": "server3", "conns": []},
            {
                "name": "Road warriors UDP4:1194",
                "vpnid": 1,
                "mgmt": "server1",
                "conns": [
                    _conn(4, "203.0.113.9:50112", "laptop"),
                    _conn(7, "198.51.100.20:40000", "phone"),
                ],
            },
        ],
        **kw,
    )


# ── the session rows ─────────────────────────────────────────────────────────


def test_a_session_row_names_its_connection() -> None:
    status = [{"name": "Road warriors", "vpnid": 1, "conns": [_conn(4, "203.0.113.9:50112", "a")]}]
    (row,) = gateway_reads.openvpn_sessions(status)["sessions"]
    assert row["id"] == "1:4:203.0.113.9:50112"
    assert row["data_channel_cipher"] == "AES-256-GCM"  # pfREST's trailing line break


@pytest.mark.parametrize(
    "server,conn",
    [
        ({"name": "x"}, {"client_id": 4, "remote_host": "203.0.113.9:1"}),
        ({"vpnid": 1}, {"remote_host": "203.0.113.9:1"}),
        ({"vpnid": 1}, {"client_id": 4, "remote_host": ""}),
    ],
)
def test_a_session_without_its_keys_has_no_id(server: dict, conn: dict) -> None:
    assert gateway_reads.openvpn_session_id(server, conn) == ""


# ── ending one ───────────────────────────────────────────────────────────────


async def test_the_kill_finds_both_positions_right_before_it(writes_on: None) -> None:
    box = _box()
    adapter = make_adapter(box)
    result = await adapter.kill_openvpn_session("1:7:198.51.100.20:40000")
    assert result.success, result.error
    (kill,) = [c for c in box.calls if c.method == "DELETE"]
    assert (kill.path, kill.params) == (KILL, {"parent_id": "1", "id": "1"})
    assert "phone (198.51.100.20:40000)" in (result.message or "")
    assert "revoke its certificate" in (result.message or "")
    assert result.data == {
        "id": "1:7:198.51.100.20:40000",
        "vpnid": 1,
        "client_id": 7,
        "address": "198.51.100.20:40000",
    }


async def test_an_ipv6_client_is_named_by_its_address(writes_on: None) -> None:
    box = _box()
    box.servers[1]["conns"].append(_conn(9, "2001:db8::5:51000", "tablet"))
    result = await make_adapter(box).kill_openvpn_session("1:9:2001:db8::5:51000")
    assert result.success, result.error
    (kill,) = [c for c in box.calls if c.method == "DELETE"]
    assert kill.params == {"parent_id": "1", "id": "2"}


@pytest.mark.parametrize(
    "sid",
    [
        "1:4:203.0.113.9:9",  # the client reconnected from another port
        "1:5:203.0.113.9:50112",  # another client id
        "3:4:203.0.113.9:50112",  # another server
    ],
)
async def test_a_session_that_is_gone_is_not_found(writes_on: None, sid: str) -> None:
    box = _box()
    result = await make_adapter(box).kill_openvpn_session(sid)
    assert not result.success and result.error_code == "NOT_FOUND"
    assert "nothing was ended" in (result.error or "")
    assert not [c for c in box.calls if c.method == "DELETE"]


async def test_an_unknown_server_is_not_found(writes_on: None) -> None:
    result = await make_adapter(_box()).kill_openvpn_session("9:4:203.0.113.9:50112")
    assert not result.success and result.error_code == "NOT_FOUND"


@pytest.mark.parametrize(
    "sid",
    ["", "laptop", "1:4", "0:4:203.0.113.9:1", "1:4:203.0.113.9:1/../x", "1:x:203.0.113.9:1"],
)
async def test_anything_but_a_session_id_is_refused(writes_on: None, sid: str) -> None:
    box = _box()
    result = await make_adapter(box).kill_openvpn_session(sid)
    assert not result.success and result.error_code == "INVALID_IDENTIFIER"
    assert not box.calls


async def test_a_kill_that_ends_another_connection_is_a_failure(writes_on: None) -> None:
    box = _box(shifted=True)  # pfSense's positions moved between the read and the kill
    box.servers[1]["conns"].insert(0, _conn(2, "192.0.2.1:1", "gone-soon"))
    result = await make_adapter(box).kill_openvpn_session("1:4:203.0.113.9:50112")
    assert not result.success and result.error_code == "CONFLICT"
    assert "different object" in (result.error or "")


async def test_pfsenses_own_404_is_not_found(writes_on: None) -> None:
    box = _box()
    box.errors[("DELETE", KILL)] = (404, "Object with ID `1` does not exist.")
    result = await make_adapter(box).kill_openvpn_session("1:7:198.51.100.20:40000")
    assert not result.success and result.error_code == "NOT_FOUND"


async def test_read_only_refuses_before_the_status_is_read(read_only: None) -> None:
    box = _box()
    result = await make_adapter(box).kill_openvpn_session("1:7:198.51.100.20:40000")
    assert not result.success and result.error_code == "READ_ONLY"
    assert not box.calls


# ── recorded on the lab pfSense ──────────────────────────────────────────────

LAB_TAG = "fsdn-ovpnk"
LAB_PORT = 11945


def _lab_pki() -> tuple[tuple[str, str], tuple[str, str], tuple[str, str]]:
    """A throwaway CA, a server and a client certificate it signed (PEM, key)."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.UTC)

    def usage(*, ca: bool) -> x509.KeyUsage:
        return x509.KeyUsage(
            digital_signature=not ca,
            content_commitment=False,
            key_encipherment=not ca,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=ca,
            crl_sign=ca,
            encipher_only=False,
            decipher_only=False,
        )

    def issue(subject: str, issuer: Any, signer: Any, eku: Any = None) -> tuple[str, str, Any]:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(issuer or name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=eku is None, path_length=None), True)
            .add_extension(usage(ca=eku is None), critical=True)
        )
        if eku is not None:
            builder = builder.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        cert = builder.sign(signer or key, hashes.SHA256())
        pem = cert.public_bytes(serialization.Encoding.PEM).decode()
        private = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        return pem, private, (cert.subject, key)

    ca_pem, ca_key, (ca_name, ca_signer) = issue(f"{LAB_TAG}-ca", None, None)
    srv_pem, srv_key, _ = issue(
        f"{LAB_TAG}-server", ca_name, ca_signer, ExtendedKeyUsageOID.SERVER_AUTH
    )
    cli_pem, cli_key, _ = issue(
        f"{LAB_TAG}-client", ca_name, ca_signer, ExtendedKeyUsageOID.CLIENT_AUTH
    )
    return (ca_pem, ca_key), (srv_pem, srv_key), (cli_pem, cli_key)


async def test_a_session_is_ended_on_the_lab_pfsense_replay() -> None:
    """The lab pfSense (2.8.1, pfREST 2.11.1): a throwaway CA, server and client
    certificates, an OpenVPN server on WAN UDP 11945 (no rule lets anything reach it
    from outside) and a client instance on the same box connecting to the WAN address.
    The page's session row is read, FreeSDN ends it, the session leaves the list (the
    client halts and does not come back), a second kill is NOT_FOUND, and everything
    is removed. Setup and cleanup use pfREST directly; the reads and the kill are the
    adapter's."""
    import asyncio
    from collections.abc import Awaitable, Callable

    from app.adapters.apply_context import apply_window
    from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
    from tests.fixtures_harness import recording_enabled, use_cassette

    require_lab_write_target()

    async def until(check: Callable[[], Awaitable[Any]], what: str) -> Any:
        for _ in range(30):
            found = await check()
            if found:
                return found
            if recording_enabled():
                await asyncio.sleep(2)
        raise AssertionError(f"{what} never happened")

    with use_cassette("pfsense/openvpn_session_kill", verify_ssl=False, ignore_body_keys=("crt",)):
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

            async def clean() -> None:
                for plural, single, label in (
                    ("/vpn/openvpn/clients", "/vpn/openvpn/client", "description"),
                    ("/vpn/openvpn/servers", "/vpn/openvpn/server", "description"),
                    ("/system/certificates", "/system/certificate", "descr"),
                    ("/system/certificate_authorities", "/system/certificate_authority", "descr"),
                ):
                    while rows := [
                        r
                        for r in await api._list(plural)
                        if str(r.get(label) or "").startswith(LAB_TAG)
                    ]:
                        await api.delete(single, params={"id": rows[0]["id"]}, force=True)

            async def left() -> list[str]:
                return [
                    str(r.get("description") or r.get("descr"))
                    for path in (
                        "/vpn/openvpn/servers",
                        "/vpn/openvpn/clients",
                        "/system/certificates",
                        "/system/certificate_authorities",
                    )
                    for r in await api._list(path)
                    if str(r.get("description") or r.get("descr") or "").startswith(LAB_TAG)
                ]

            async def ours() -> list[dict[str, Any]]:
                sessions = await adapter.get_openvpn_sessions()
                assert sessions.success, sessions.error
                return [
                    s for s in sessions.data["sessions"] if s["common_name"] == f"{LAB_TAG}-client"
                ]

            async def ended() -> bool | None:
                return (await ours()) == [] or None

            with apply_window():
                await clean()  # an interrupted run's
                try:
                    wan = next(
                        r for r in await api._list("/status/interfaces") if r.get("name") == "wan"
                    )
                    (ca_pem, ca_key), (srv_pem, srv_key), (cli_pem, cli_key) = _lab_pki()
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
                    certs = {}
                    for role, kind, pem, key in (
                        ("server", "server", srv_pem, srv_key),
                        ("client", "user", cli_pem, cli_key),
                    ):
                        certs[role] = await api.post(
                            "/system/certificate",
                            data={
                                "descr": f"{LAB_TAG} {role}",
                                "caref": ca["refid"],
                                "type": kind,
                                "crt": pem,
                                "prv": key,
                            },
                            force=True,
                        )
                    common = {
                        "dev_mode": "tun",
                        "protocol": "UDP4",
                        "interface": "wan",
                        "caref": ca["refid"],
                        "data_ciphers": ["AES-256-GCM"],
                        "data_ciphers_fallback": "AES-256-CBC",
                        "digest": "SHA256",
                    }
                    server = await api.post(
                        "/vpn/openvpn/server",
                        data={
                            **common,
                            "description": f"{LAB_TAG} server",
                            "mode": "server_tls",
                            "certref": certs["server"]["refid"],
                            "local_port": str(LAB_PORT),
                            "dh_length": "2048",
                            "ecdh_curve": "none",
                            "tunnel_network": "10.250.99.0/24",
                            "use_tls": False,
                        },
                        force=True,
                    )
                    await api.post(
                        "/vpn/openvpn/client",
                        data={
                            **common,
                            "description": f"{LAB_TAG} client",
                            "mode": "p2p_tls",
                            "certref": certs["client"]["refid"],
                            "server_addr": wan["ipaddr"],
                            "server_port": str(LAB_PORT),
                        },
                        force=True,
                    )
                    (session,) = await until(ours, "the client connecting")
                    killed = await adapter.kill_openvpn_session(session["id"])
                    gone = await until(ended, "the session ending")
                    again = await adapter.kill_openvpn_session(session["id"])
                finally:
                    await clean()
                remaining = await left()

    vpnid = server["vpnid"]
    assert session["id"].startswith(f"{vpnid}:") and session["id"].endswith(session["real_address"])
    assert session["real_address"].startswith(f"{wan['ipaddr']}:")
    assert session["virtual_address"].startswith("10.250.99.")
    assert session["data_channel_cipher"] == "AES-256-GCM"
    assert killed.success, killed.error
    assert f"{LAB_TAG}-client" in (killed.message or "")
    assert gone is True
    assert (again.success, again.error_code) == (False, "NOT_FOUND")
    assert remaining == []
