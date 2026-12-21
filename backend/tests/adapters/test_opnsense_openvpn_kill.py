# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Ending an OpenVPN session on OPNsense ends it, or says why not.

``killSession`` reads ``server_id`` and ``session_id`` from the POST body. FreeSDN
put the session in the path with no body; on the lab's 26.7 OPNsense answered
``{"status": "invalid"}``, ended nothing, and FreeSDN said "OpenVPN session killed".
The page sends the session row's ``id`` (``<server>_<address:port>``) or the
client's common name, so the adapter looks the row up and sends both parts.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import NotAppliedError, OPNsenseClient, OPNsenseNotFoundError

SERVER = "5d1a6e0c-0d0e-4b5e-9a35-0b6f2b9c1a11"
ADDRESS = "198.51.100.5:51234"
CLIENT_ROW = {
    "id": f"{SERVER}_{ADDRESS}",
    "type": "server",
    "is_client": True,
    "common_name": "laptop-ana",
    "real_address": ADDRESS,
}
SERVER_ROW = {"id": SERVER, "type": "server", "description": "office", "is_client": None}


def _client(answer: Any) -> tuple[OPNsenseClient, list]:
    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    sent: list[tuple[str, Any]] = []

    async def _post(path: str, body: Any = None, *_a: Any, **_k: Any) -> Any:
        sent.append((path, body))
        return answer

    client.post = _post  # type: ignore[method-assign]
    return client, sent


async def test_the_session_goes_in_the_body() -> None:
    client, sent = _client({"status": "killed", "clients": 0})
    assert await client.kill_openvpn_session(SERVER, ADDRESS, force=True) == {
        "status": "killed",
        "clients": 0,
    }
    assert sent == [
        ("/api/openvpn/service/killSession", {"server_id": SERVER, "session_id": ADDRESS})
    ]


@pytest.mark.parametrize("status", ["not_found", "server_not_found"])
async def test_a_session_opnsense_does_not_have_is_not_found(status: str) -> None:
    client, _ = _client({"status": status})
    with pytest.raises(OPNsenseNotFoundError, match="nothing was ended"):
        await client.kill_openvpn_session(SERVER, ADDRESS, force=True)


@pytest.mark.parametrize("answer", [{"status": "invalid"}, {"result": "failed"}, []])
async def test_any_other_answer_is_not_a_kill(answer: Any) -> None:
    client, _ = _client(answer)
    with pytest.raises(NotAppliedError, match="did not end the OpenVPN session"):
        await client.kill_openvpn_session(SERVER, ADDRESS, force=True)


def _adapter(*rows: dict[str, Any]) -> tuple[OPNsenseAdapter, AsyncMock]:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s")
    api = AsyncMock()
    api.get_openvpn_sessions.return_value = {"rows": list(rows), "total": len(rows)}
    api.kill_openvpn_session.return_value = {"status": "killed", "clients": 0}
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


@pytest.mark.parametrize("given", [CLIENT_ROW["id"], "laptop-ana", ADDRESS])
async def test_the_page_names_the_session_by_row_id_or_common_name(given: str) -> None:
    adapter, api = _adapter(SERVER_ROW, CLIENT_ROW)
    result = await adapter.kill_openvpn_session(given)
    assert result.success, result.error
    api.kill_openvpn_session.assert_awaited_once_with(SERVER, ADDRESS, force=False)
    assert result.data["server_id"] == SERVER and result.data["address"] == ADDRESS
    assert result.message.startswith(f"Ended the OpenVPN session of laptop-ana ({ADDRESS})")


async def test_no_connected_client_is_not_found_and_nothing_is_sent() -> None:
    adapter, api = _adapter(SERVER_ROW)
    result = await adapter.kill_openvpn_session(SERVER)  # a server row is not a session
    assert not result.success and result.error_code == "NOT_FOUND"
    api.kill_openvpn_session.assert_not_awaited()


async def test_a_name_on_two_sessions_is_refused() -> None:
    other = {
        **CLIENT_ROW,
        "id": f"{SERVER}_198.51.100.6:40000",
        "real_address": "198.51.100.6:40000",
    }
    adapter, api = _adapter(CLIENT_ROW, other)
    result = await adapter.kill_openvpn_session("laptop-ana")
    assert not result.success and result.error_code == "CONFLICT"
    api.kill_openvpn_session.assert_not_awaited()


async def test_an_address_openvpn_does_not_match_is_ended_by_common_name() -> None:
    # OPNsense's sessions page does the same (lab 26.7: ``udp6:127.0.0.1:6475``).
    adapter, api = _adapter(CLIENT_ROW)
    api.kill_openvpn_session.side_effect = [
        OPNsenseNotFoundError("no such address"),
        {"status": "killed", "clients": 0},
    ]
    result = await adapter.kill_openvpn_session(CLIENT_ROW["id"])
    assert result.success and result.data["by"] == "common_name", result
    assert [c.args for c in api.kill_openvpn_session.await_args_list] == [
        (SERVER, ADDRESS),
        (SERVER, "laptop-ana"),
    ]


async def test_a_kill_opnsense_did_not_do_fails() -> None:
    adapter, api = _adapter(CLIENT_ROW)
    api.kill_openvpn_session.side_effect = OPNsenseNotFoundError("gone")
    result = await adapter.kill_openvpn_session(CLIENT_ROW["id"])
    assert not result.success and result.error_code == "NOT_FOUND"


# ── recorded on the lab OPNsense ─────────────────────────────────────────────

LAB_TAG = "FreeSDN kill"
LAB_PORT = 11943


async def test_a_page_made_client_connects_and_is_ended_on_the_lab_opnsense_replay() -> None:
    """The lab OPNsense (26.7): a throwaway CA, server and client certificates made on
    the box, a server instance on UDP 11943 and a client instance on the same box
    connecting to it over loopback, both from the gateway page's body. OPNsense keeps a
    client's port as the server port it connects to (it picks its own local port, so
    no clash with the server on the same port) and takes the CA from the certificate.
    The page's session row is read, FreeSDN ends it
    (OpenVPN does not match the loopback address OPNsense lists, so it is ended by the
    common name, as OPNsense's own page does), the session leaves the server's list and
    a second kill is NOT_FOUND. Then everything is removed. (Over UDP the client only
    notices at its keepalive timeout and then reconnects: still "connected" 90 s later
    in a watch run; the answer warns that a client set to reconnect comes back.) The
    client is deleted through the adapter; the certificates are made and removed with
    the API directly."""
    import asyncio
    from collections.abc import Awaitable, Callable

    from app.adapters.apply_context import apply_window
    from app.modules.firewall.gateway_bodies import vendor_body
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

    with use_cassette("opnsense/openvpn_session_kill", verify_ssl=False):
        async with await cassette_adapter(
            "opnsense",
            host="opnsense.invalid",
            username="replay",
            password="replay",
            port=443,
            use_ssl=True,
            verify_ssl=False,
        ) as adapter:
            api = adapter._api

            async def trust() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
                # FreeSDN's own trust reads keep no key (the recorder redacts the box's).
                certs = await adapter.get_certificates()
                cas = await adapter.get_certificate_authorities()
                assert certs.success and cas.success, (certs.error, cas.error)
                return (
                    [c for c in certs.data["certificates"] if c["descr"].startswith(LAB_TAG)],
                    [
                        c
                        for c in cas.data["certificate_authorities"]
                        if c["descr"] == f"{LAB_TAG} CA"
                    ],
                )

            async def instances() -> list[dict[str, Any]]:
                status = await adapter.get_openvpn_status()
                assert status.success, status.error
                return [
                    r
                    for r in status.data["instances"]
                    if str(r.get("description") or "").startswith(LAB_TAG)
                ]

            async def clean() -> None:
                mine = await instances()
                for row in mine:
                    await api.post(f"/api/openvpn/instances/del/{row['uuid']}", force=True)
                if mine:
                    await api.post("/api/openvpn/service/reconfigure", force=True)
                certs, cas = await trust()
                for cert in certs:
                    await api.post(f"/api/trust/cert/del/{cert['uuid']}", force=True)
                for ca in cas:
                    await api.post(f"/api/trust/ca/del/{ca['uuid']}", force=True)

            async def sessions() -> list[dict[str, Any]]:
                found = await adapter.get_openvpn_sessions()
                assert found.success, found.error
                return [
                    r
                    for r in found.data.get("rows", [])
                    if r.get("is_client") and r.get("common_name") == "fsdn-kill-client"
                ]

            with apply_window():
                await clean()  # an interrupted run's
                try:
                    base = {
                        "action": "internal",
                        "key_type": "2048",
                        "digest": "sha256",
                        "lifetime": "30",
                        "country": "NL",
                    }
                    await api.post(
                        "/api/trust/ca/add",
                        {"ca": {**base, "descr": f"{LAB_TAG} CA", "commonname": "fsdn-kill-ca"}},
                        force=True,
                    )
                    _, (ca,) = await trust()
                    for role, kind in (("server", "server_cert"), ("client", "usr_cert")):
                        await api.post(
                            "/api/trust/cert/add",
                            {
                                "cert": {
                                    **base,
                                    "descr": f"{LAB_TAG} {role}",
                                    "caref": ca["refid"],
                                    "cert_type": kind,
                                    "commonname": f"fsdn-kill-{role}",
                                }
                            },
                            force=True,
                        )
                    certs = {c["descr"]: c["refid"] for c in (await trust())[0]}
                    server = await adapter.create_openvpn_instance(
                        vendor_body(
                            "opnsense",
                            "openvpn_instance",
                            {
                                "description": f"{LAB_TAG} server",
                                "role": "server",
                                "protocol": "udp",
                                "port": LAB_PORT,
                                "dev_type": "tun",
                                "enabled": True,
                                "tunnel_network": "198.18.10.0/24",
                                "certificate": certs[f"{LAB_TAG} server"],
                            },
                        )
                    )
                    assert server.success, server.error
                    client = await adapter.create_openvpn_instance(
                        vendor_body(
                            "opnsense",
                            "openvpn_instance",
                            {
                                "description": f"{LAB_TAG} client",
                                "role": "client",
                                "protocol": "udp",
                                "port": LAB_PORT,
                                "dev_type": "tun",
                                "enabled": True,
                                "remote": "127.0.0.1",
                                "certificate": certs[f"{LAB_TAG} client"],
                            },
                        )
                    )
                    assert client.success, client.error
                    (made,) = [r for r in await instances() if r.get("role") == "client"]
                    (session,) = await until(sessions, "the client connecting")
                    killed = await adapter.kill_openvpn_session(session["id"])
                    again = await adapter.kill_openvpn_session(session["id"])

                    async def gone() -> bool | None:
                        return (await sessions()) == [] or None

                    ended = await until(gone, "the session ending")
                    deleted = await adapter.delete_openvpn_instance(client.data["uuid"])
                    after = [r.get("role") for r in await instances()]
                finally:
                    await clean()
                left = (await instances(), await trust())

    assert (made["uuid"], made["remote"], made["port"]) == (
        client.data["uuid"],
        "127.0.0.1",
        str(LAB_PORT),
    )
    assert session["real_address"].startswith("udp6:127.0.0.1:")
    assert not session["real_address"].endswith(f":{LAB_PORT}")  # its own local port
    assert killed.success, killed.error
    assert killed.data["by"] == "common_name"
    assert "fsdn-kill-client" in (killed.message or "")
    assert "reconnect" in (killed.message or "")
    assert (again.success, again.error_code) == (False, "NOT_FOUND")
    assert ended is True
    assert deleted.success, deleted.error
    assert after == ["server"]
    assert left == ([], ([], []))
