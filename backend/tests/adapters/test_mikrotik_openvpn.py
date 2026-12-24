# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik OpenVPN on the gateway page: servers, clients and sessions, and ending a
session.

Before 27.01 the page's OpenVPN view answered "not supported" on MikroTik. RouterOS 7
keeps servers as a list (``/interface/ovpn-server/server``, one object before 7.17),
clients as ``/interface/ovpn-client`` interfaces and connected clients as PPP sessions
(``/ppp/active``, service ``ovpn``). Row shapes below are the lab CHR's (7.25.2).
A session ends when its ``/ppp/active`` row is removed.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from app.adapters.exceptions import AdapterReadOnlyError
from app.adapters.mikrotik import openvpn
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.mikrotik.client import MikroTikAPIError, MikroTikClient, PPPServiceMismatch

SERVER = {
    ".id": "*1",
    "auth": "sha1,md5,sha256,sha512",
    "certificate": "vpn-server",
    "cipher": "blowfish128,aes128-cbc",
    "default-profile": "default",
    "disabled": "false",
    "inactive": "false",
    "mode": "ip",
    "name": "ovpn-hq",
    "netmask": "24",
    "port": "1194",
    "protocol": "udp",
    "require-client-certificate": "false",
    "user-auth-method": "pap",
}
CLIENT = {
    ".id": "*A",
    "auth": "sha1",
    "certificate": "none",
    "cipher": "blowfish128",
    "comment": "To the branch",
    "connect-to": "198.51.100.40",
    "disabled": "true",
    "mode": "ethernet",
    "name": "ovpn-out1",
    "password": "client-secret-1",
    "port": "1194",
    "protocol": "tcp",
    "running": "false",
    "user": "branch",
}
ACTIVE = [
    {
        ".id": "*8",
        "name": "alice",
        "service": "ovpn",
        "caller-id": "203.0.113.9",
        "address": "10.8.0.2",
        "uptime": "1h2m3s",
        "encoding": "AES-256-GCM",
        "session-id": "0x81",
    },
    {".id": "*9", "name": "bob", "service": "pppoe", "address": "10.9.0.2", "uptime": "5s"},
]
NOW = 1_765_000_000.0


def test_servers_and_clients_are_the_pages_instances() -> None:
    server, client = openvpn.instances([SERVER], [CLIENT])
    assert server == {
        "role": "server",
        "name": "ovpn-hq",
        "description": "ovpn-hq",
        "enabled": True,
        "mode": "ip",
        "dev_type": "tun",
        "proto": "UDP",
        "port": "1194",
        "cipher": "blowfish128,aes128-cbc",
        "auth": "sha1,md5,sha256,sha512",
        "require_client_certificate": False,
    }
    assert client == {
        "role": "client",
        "name": "ovpn-out1",
        "description": "To the branch",
        "enabled": False,
        "mode": "ethernet",
        "dev_type": "tap",
        "proto": "TCP",
        "port": "1194",
        "cipher": "blowfish128",
        "auth": "sha1",
        "remote": "198.51.100.40",
        "username": "branch",
        "running": False,
    }


def test_a_row_never_holds_the_password_or_an_id() -> None:
    rows = openvpn.instances([SERVER], [CLIENT])
    assert "client-secret-1" not in repr(rows)
    # The page offers delete for a row with an id; RouterOS OpenVPN has no writes.
    assert not any({"id", ".id", "uuid"} & set(r) for r in rows)


def test_the_single_server_before_routeros_7_17() -> None:
    [server] = openvpn.instances({"enabled": "true", "port": "1194", "mode": "ip"}, [])
    assert (server["name"], server["enabled"], server["port"]) == ("ovpn-server", True, "1194")
    [off] = openvpn.instances({"enabled": "false", "port": "1194"}, [])
    assert off["enabled"] is False


def test_sessions_are_the_ovpn_ppp_sessions() -> None:
    table = openvpn.sessions(ACTIVE, NOW)
    assert table == {
        "count": 1,
        "sessions": [
            {
                "id": "*8",
                "username": "alice",
                "real_address": "203.0.113.9",
                "virtual_address": "10.8.0.2",
                "connected_since": "2025-12-06T04:44:37Z",
                "uptime": "1h2m3s",
                "data_channel_cipher": "AES-256-GCM",
            }
        ],
    }
    assert (
        openvpn.sessions([{"service": "ovpn", "name": "x", "uptime": ""}], NOW)["sessions"][0][
            "connected_since"
        ]
        == ""
    )


def _adapter(**reads: Any) -> MikroTikAdapter:
    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p", port=80)
    adapter._api = SimpleNamespace(  # type: ignore[assignment]
        **{name: AsyncMock(**spec) for name, spec in reads.items()}
    )
    return adapter


async def test_the_adapter_answers_the_pages_view() -> None:
    adapter = _adapter(
        get_ovpn_servers={"return_value": [SERVER]},
        get_ovpn_clients={"return_value": [CLIENT]},
        get_ppp_active={"return_value": ACTIVE},
    )
    result = await adapter.get_openvpn_status()
    assert result.success, result.error
    assert [r["role"] for r in result.data["instances"]] == ["server", "client"]
    assert [s["username"] for s in result.data["sessions"]] == ["alice"]
    sessions = await adapter.get_openvpn_sessions()
    assert sessions.success and sessions.data["count"] == 1


async def test_a_router_error_is_a_failed_read_not_an_empty_view() -> None:
    adapter = _adapter(
        get_ovpn_servers={"side_effect": MikroTikAPIError("Internal Server Error", 500)},
        get_ovpn_clients={"return_value": []},
        get_ppp_active={"side_effect": MikroTikAPIError("Forbidden", 403)},
    )
    result = await adapter.get_openvpn_status()
    assert not result.success and "Internal Server Error" in (result.error or "")
    sessions = await adapter.get_openvpn_sessions()
    assert not sessions.success and "Forbidden" in (sessions.error or "")


async def test_the_gateway_service_shows_the_rows() -> None:
    from app.modules.firewall.gateway_service import GatewayService

    adapter = _adapter(
        get_ovpn_servers={"return_value": [SERVER]},
        get_ovpn_clients={"return_value": [CLIENT]},
        get_ppp_active={"return_value": ACTIVE},
    )

    class _Opened:
        async def __aenter__(self) -> Any:
            return SimpleNamespace(id=uuid4(), vendor="mikrotik"), adapter

        async def __aexit__(self, *_exc: object) -> bool:
            return False

    svc = GatewayService.__new__(GatewayService)
    svc._adapter_for = AsyncMock(return_value=_Opened())  # type: ignore[method-assign]
    view = await GatewayService.get_live_openvpn.__wrapped__(svc, uuid4(), uuid4())
    assert [(r["role"], r["port"], r["proto"]) for r in view["instances"]] == [
        ("server", "1194", "UDP"),
        ("client", "1194", "TCP"),
    ]
    assert view["instances"][1]["remote"] == "198.51.100.40"
    assert view["sessions"][0]["real_address"] == "203.0.113.9"
    assert "client-secret-1" not in repr(view)


# ── ending a session ────────────────────────────────────────────────────────


def _client(*bodies: Any, status: int = 200) -> tuple[MikroTikClient, AsyncMock]:
    c = MikroTikClient(
        host="10.0.0.1",
        username="admin",
        password="x",
        port=80,
        use_ssl=False,
        verify_ssl=False,
        timeout=5,
    )
    responses = []
    for body in bodies or ({},):
        resp = MagicMock(status_code=status, text="ok")
        resp.json.return_value = body
        responses.append(resp)
    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(side_effect=responses)
    c._client = http
    return c, http


@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
async def test_ending_a_session_reads_it_then_removes_its_ppp_row() -> None:
    c, http = _client(ACTIVE[0], [])  # RouterOS acknowledges a removal with an empty list
    ended = await c.end_ovpn_session("*8", force=True)
    read, write = http.request.await_args_list
    assert (read.args[0], read.args[1].rsplit("/rest", 1)[1]) == ("GET", "/ppp/active/*8")
    assert (write.args[0], write.args[1].rsplit("/rest", 1)[1]) == ("POST", "/ppp/active/remove")
    assert write.kwargs["json"] == {".id": "*8"}
    assert ended == {"name": "alice", "address": "203.0.113.9"}


@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)
async def test_a_pppoe_session_is_never_ended_from_the_openvpn_page() -> None:
    c, http = _client(ACTIVE[1])
    with pytest.raises(PPPServiceMismatch, match="not an OpenVPN session.*pppoe"):
        await c.end_ovpn_session("*9", force=True)
    assert http.request.await_count == 1  # the read only


@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: True)
async def test_read_only_refuses_before_reading_the_session() -> None:
    c, http = _client(ACTIVE[0], {})
    with pytest.raises(AdapterReadOnlyError, match="ADAPTER_READ_ONLY"):
        await c.end_ovpn_session("*8", force=True)
    assert http.request.await_count == 0


async def test_the_adapter_ends_a_session_and_says_who() -> None:
    adapter = _adapter(
        end_ovpn_session={"return_value": {"name": "alice", "address": "203.0.113.9"}}
    )
    result = await adapter.kill_openvpn_session("*8")
    assert result.success, result.error
    assert result.data == {"id": "*8", "name": "alice", "address": "203.0.113.9"}
    assert "alice (203.0.113.9)" in (result.message or "")
    adapter._api.end_ovpn_session.assert_awaited_once_with("*8", force=False)


@pytest.mark.parametrize("bad", ["", "alice", "*", "*8/../x", "*123456789", "8"])
async def test_a_session_id_that_is_not_a_routeros_id_is_refused(bad: str) -> None:
    adapter = _adapter(end_ovpn_session={"return_value": {}})
    result = await adapter.kill_openvpn_session(bad)
    assert not result.success and result.error_code == "INVALID_IDENTIFIER"
    adapter._api.end_ovpn_session.assert_not_awaited()


@pytest.mark.parametrize(
    "raised,code,says",
    [
        (MikroTikAPIError("Not Found", 404), "NOT_FOUND", "nothing was ended"),
        (
            PPPServiceMismatch("PPP session *9 is not an OpenVPN session (pppoe)"),
            "CONFLICT",
            "pppoe",
        ),
        (AdapterReadOnlyError("ADAPTER_READ_ONLY is set", "mikrotik"), "READ_ONLY", "read_only"),
        (MikroTikAPIError("Internal Server Error", 500), None, "internal server error"),
    ],
)
async def test_a_refused_end_says_why(raised: Exception, code: str | None, says: str) -> None:
    adapter = _adapter(end_ovpn_session={"side_effect": raised})
    result = await adapter.kill_openvpn_session("*9")
    assert not result.success and result.error_code == code
    assert says in (result.error or "").lower()


# ── recorded on the lab CHR ─────────────────────────────────────────────────

LAB_TAG = "fsdn-ovpn"


async def test_the_page_reads_a_server_and_client_on_the_lab_chr_replay() -> None:
    """The page's OpenVPN view on the lab CHR (RouterOS 7.25.2): a throwaway CA and
    server certificate made and signed on the router, an OpenVPN server on UDP 11961
    (no rule lets anything reach it) and a disabled client to a TEST-NET-2 server,
    read through the adapter, then everything removed. Ending a session that is not
    there answers the router's 404 and changes nothing. The live session and its end
    are the next test's."""
    import asyncio

    from app.adapters.apply_context import apply_window
    from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
    from tests.fixtures_harness import recording_enabled, use_cassette

    require_lab_write_target()
    with use_cassette("mikrotik/openvpn_reads_populated", verify_ssl=False):
        async with await cassette_adapter(
            "mikrotik",
            host="mikrotik.invalid",
            username="replay",
            password="replay",
            port=443,
            use_ssl=True,
            verify_ssl=False,
        ) as adapter:
            api = adapter._api

            async def clean() -> None:
                for path in (
                    "/interface/ovpn-client",
                    "/interface/ovpn-server/server",
                    "/certificate",
                    "/certificate",  # a CA's removal takes the certificate it issued
                ):
                    for row in await api.get(path):
                        if str(row.get("name", "")).startswith(LAB_TAG):
                            try:
                                await api.delete(path, row[".id"], force=True)
                            except MikroTikAPIError as exc:
                                if exc.status_code != 404:
                                    raise

            async def left() -> list[str]:
                return [
                    str(row.get("name"))
                    for path in (
                        "/interface/ovpn-client",
                        "/interface/ovpn-server/server",
                        "/certificate",
                    )
                    for row in await api.get(path)
                    if str(row.get("name", "")).startswith(LAB_TAG)
                ]

            with apply_window():
                await clean()  # an interrupted run's
                try:
                    await api.put(
                        "/certificate",
                        {
                            "name": f"{LAB_TAG}-ca",
                            "common-name": f"{LAB_TAG}-ca",
                            "key-usage": "key-cert-sign,crl-sign",
                            "days-valid": "30",
                        },
                        force=True,
                    )
                    await api.post("/certificate/sign", {"number": f"{LAB_TAG}-ca"}, force=True)
                    await api.put(
                        "/certificate",
                        {
                            "name": f"{LAB_TAG}-srv",
                            "common-name": f"{LAB_TAG}-srv",
                            "key-usage": "digital-signature,key-encipherment,tls-server",
                            "days-valid": "30",
                        },
                        force=True,
                    )
                    await api.post(
                        "/certificate/sign",
                        {"number": f"{LAB_TAG}-srv", "ca": f"{LAB_TAG}-ca"},
                        force=True,
                    )
                    await api.put(
                        "/interface/ovpn-server/server",
                        {
                            "name": f"{LAB_TAG}-s",
                            "certificate": f"{LAB_TAG}-srv",
                            "port": "11961",
                            "protocol": "udp",
                            "mode": "ip",
                            "disabled": "no",
                        },
                        force=True,
                    )
                    await api.put(
                        "/interface/ovpn-client",
                        {
                            "name": f"{LAB_TAG}-c",
                            "comment": f"{LAB_TAG} client",
                            "connect-to": "198.51.100.41",
                            "port": "1194",
                            "protocol": "tcp",
                            "mode": "ethernet",
                            "user": "fsdn-probe",
                            "disabled": "yes",
                        },
                        force=True,
                    )
                    if recording_enabled():
                        await asyncio.sleep(2)
                    view = await adapter.get_openvpn_status()
                    sessions = await adapter.get_openvpn_sessions()
                    missing = await adapter.kill_openvpn_session("*FFFFFF")
                finally:
                    await clean()
                remaining = await left()

    assert view.success, view.error
    mine = {r["name"]: r for r in view.data["instances"] if r["name"].startswith(LAB_TAG)}
    server, client = mine[f"{LAB_TAG}-s"], mine[f"{LAB_TAG}-c"]
    assert (server["role"], server["enabled"], server["proto"], server["port"]) == (
        "server",
        True,
        "UDP",
        "11961",
    )
    assert (server["mode"], server["dev_type"]) == ("ip", "tun")
    assert (client["role"], client["enabled"], client["running"]) == ("client", False, False)
    assert (client["remote"], client["proto"], client["dev_type"]) == (
        "198.51.100.41",
        "TCP",
        "tap",
    )
    assert (client["description"], client["username"]) == (f"{LAB_TAG} client", "fsdn-probe")
    assert sessions.success and sessions.data == {"sessions": [], "count": 0}
    assert (missing.success, missing.error_code) == (False, "NOT_FOUND")
    assert remaining == []


LIVE_USER = "fsdn-ovpn-user"


async def test_a_live_session_on_the_lab_chr_is_listed_and_ended_replay() -> None:
    """A live OpenVPN session on the lab CHR (RouterOS 7.25.2): FreeSDN's own OpenVPN
    client on the lab, connected with the PPP secret ``fsdn-ovpn-user`` (owner-approved,
    2026-12-06; ``~/lab-proof/chr_ovpn_live.py up`` on the build host sets it up, ``down``
    removes it all). Listed and ended through the adapter as the gateway page does:
    RouterOS answers the delete at once and drops the session within a second or two
    (the client then reconnects as a new session id)."""
    import asyncio

    from app.adapters.apply_context import apply_window
    from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
    from tests.fixtures_harness import recording_enabled, use_cassette

    require_lab_write_target()
    with use_cassette("mikrotik/openvpn_live_session_end", verify_ssl=False):
        async with await cassette_adapter(
            "mikrotik",
            host="mikrotik.invalid",
            username="replay",
            password="replay",
            port=443,
            use_ssl=True,
            verify_ssl=False,
        ) as adapter:
            listed = await adapter.get_openvpn_sessions()
            assert listed.success, listed.error
            [session] = [s for s in listed.data["sessions"] if s["username"] == LIVE_USER]
            with apply_window():
                ended = await adapter.kill_openvpn_session(session["id"])
            for _ in range(10):
                after = await adapter.get_openvpn_sessions()
                if session["id"] not in [s["id"] for s in after.data.get("sessions", [])]:
                    break
                if recording_enabled():
                    await asyncio.sleep(1)

    assert session["virtual_address"] == "198.18.14.2", session
    assert session["real_address"] and session["connected_since"], session
    assert ended.success, ended.error
    who = f"{LIVE_USER} ({session['real_address']})"  # where it connects from
    assert ended.message.startswith(f"Ended the OpenVPN session of {who}"), ended.message
    assert after.success, after.error
    assert session["id"] not in [s["id"] for s in after.data["sessions"]]
