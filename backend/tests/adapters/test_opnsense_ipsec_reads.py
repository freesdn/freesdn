# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense IPsec status reads, with the SAD rows the lab box really sends.

Seen on the lab OPNsense 26.7 (2026-12-05) with a live IKEv2 tunnel to the lab
pfSense: ``GET /api/ipsec/sad/search`` lists each installed ESP SA with its
encryption and authentication keys as hex words (``m_enc``, ``m_auth``), and the
page received them. With no SA installed, it answers one row parsed from
``setkey -D``'s "No SAD entries." (src "No", dst "SAD"), which the page counted
as an active SA. Key words below are replaced; the rest is as recorded.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.adapter import OPNsenseAdapter

ENC = ["0e0e0e01", "0e0e0e02", "0e0e0e03", "0e0e0e04"]
AUTH = ["0a0a0a01", "0a0a0a02", "0a0a0a03", "0a0a0a04"]


def _sa(src: str, dst: str, spi: str) -> dict[str, Any]:
    return {
        "src": src,
        "dst": dst,
        "satype": "esp",
        "spi": spi,
        "mode": "tunnel",
        "reqid": 1,
        "alg_enc": "aes-cbc",
        "m_enc": list(ENC),
        "alg_auth": "hmac-sha2-256",
        "m_auth": list(AUTH),
        "seq": "0x00000000",
        "replay": 4,
        "state": "mature",
        "addtime_created": "Dec  6 00:06:26 2026",
        "bytes_current": 0,
        "id": f"id-{spi}",
        "ikeid": None,
        "phase1desc": None,
        "phase2desc": None,
    }


NO_ENTRIES = {
    "src": "No",
    "dst": "SAD",
    "satype": None,
    "spi": None,
    "nat": "ntries",
    "id": "910a25ff497965ab5bed6120daa20baa",
    "ikeid": None,
    "phase1desc": None,
    "phase2desc": None,
}
SPD = {
    "src": "10.251.1.0/24",
    "dst": "10.251.2.0/24",
    "dir": "out",
    "type": "ipsec",
    "proto": "esp",
    "mode": "tunnel",
    "src-dst": ["10.250.0.11", "10.250.0.12"],
    "reqid": "1",
    "id": "spd-out",
}


def _search(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {"total": len(rows), "rowCount": len(rows), "current": 1, "rows": rows}


def _empty_search() -> dict[str, Any]:
    return _search([])


def _wire(sad: list[dict[str, Any]], spd: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "/api/ipsec/sad/search": _search(sad),
        "/api/ipsec/spd/search": _search(spd),
        "/api/wireguard/general/get": {"general": {"enabled": "0"}},
        "/api/wireguard/client/searchClient": _empty_search(),
        "/api/wireguard/server/searchServer": _empty_search(),
        "/api/openvpn/export/providers": [],
        "/api/openvpn/instances/search": _empty_search(),
    }


async def _read(method: str, wire: dict[str, Any]) -> Any:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="owned", password="owned", verify_ssl=True)
    adapter._api.max_retries = 1

    async def respond(request: httpx.Request) -> httpx.Response:
        assert request.method == "GET" or "/search" in request.url.path, request
        body = wire.get(request.url.path)
        if body is None:
            return httpx.Response(404, json={"errorMessage": "Endpoint not found"})
        return httpx.Response(200, json=body)

    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(respond)
    )
    try:
        result = await getattr(adapter, method)()
    finally:
        await adapter.disconnect()
    assert result.success, (result.error_code, result.error)
    return result.data


def _no_keys(data: Any) -> None:
    text = json.dumps(data)
    assert not any(word in text for word in ENC + AUTH), "an SA key reached the page"


async def test_ipsec_status_never_carries_the_sa_keys() -> None:
    sas = [
        _sa("10.250.0.11", "10.250.0.12", "cc72651c"),
        _sa("10.250.0.12", "10.250.0.11", "c5b7961b"),
    ]
    data = await _read("get_ipsec_status", _wire(sas, [SPD]))
    _no_keys(data)
    assert [(sa["spi"], sa["m_enc"], sa["m_auth"]) for sa in data["sad"]] == [
        ("cc72651c", "***", "***"),
        ("c5b7961b", "***", "***"),
    ]
    assert data["sad"][0]["alg_enc"] == "aes-cbc" and data["spd"] == [SPD]


async def test_vpn_status_never_carries_the_sa_keys() -> None:
    sas = [_sa("10.250.0.11", "10.250.0.12", "cc72651c")]
    data = await _read("get_vpn_status", _wire(sas, []))
    _no_keys(data)
    ipsec = data["ipsec"]
    assert (ipsec["total"], ipsec["rowCount"]) == (1, 1)
    assert ipsec["rows"][0]["spi"] == "cc72651c" and ipsec["rows"][0]["m_auth"] == "***"


async def test_no_sad_entries_is_not_an_sa() -> None:
    status = await _read("get_ipsec_status", _wire([NO_ENTRIES], []))
    assert status == {"sad": [], "spd": []}  # the page showed "1 active SA"
    vpn = await _read("get_vpn_status", _wire([NO_ENTRIES], []))
    assert vpn["ipsec"] == {"total": 0, "rowCount": 0, "current": 1, "rows": []}


# ── Tunnels set up under IPsec Connections (swanctl) ─────────────────────────
# As the lab OPNsense 26.7 listed its tunnel to the lab pfSense (2026-12-05).
CONN = "50c3b385-b56d-4968-97cb-6b9c63fc7a5c"
CHILD = "65c7129c-63d4-4d38-9842-4f2c0822e424"
CONNECTION = {
    "uuid": CONN,
    "enabled": "1",
    "proposals": "aes256-sha256-modp2048",
    "%proposals": "aes256-sha256-modp2048 [DH14]",
    "version": "2",
    "%version": "IKEv2",
    "local_addrs": "10.250.0.11",
    "remote_addrs": "10.250.0.12",
    "description": "fsdn-ipsec to lab pfSense",
    "local_ts": "10.251.1.0/24",
    "remote_ts": "10.251.2.0/24",
}
CHILD_ROW = {
    "uuid": CHILD,
    "enabled": "1",
    "connection": CONN,
    "%connection": "fsdn-ipsec to lab pfSense",
    "esp_proposals": "aes256-sha256-modp2048",
    "start_action": "start",
    "mode": "tunnel",
    "local_ts": "10.251.1.0/24",
    "remote_ts": "10.251.2.0/24",
    "description": "fsdn-ipsec child",
}


def _session(connected: bool) -> dict[str, Any]:
    return {
        "local-addrs": "10.250.0.11",
        "remote-addrs": "10.250.0.12",
        "version": "IKEv2",
        "local-class": "pre-shared key",
        "ikeid": CONN,
        "phase1desc": "fsdn-ipsec to lab pfSense",
        "name": CONN,
        "connected": connected,
    }


CHILD_SA = {
    "name": CHILD,
    "reqid": "1",
    "state": "INSTALLED",
    "mode": "TUNNEL",
    "protocol": "ESP",
    "spi-in": "c3260f7a",
    "spi-out": "c7360a3f",
    "encr-alg": "AES_CBC",
    "local-ts": "10.251.1.0/24",
    "remote-ts": "10.251.2.0/24",
    "ikeid": CONN,
    "phase2desc": "fsdn-ipsec child",
}


class _Box:
    """The lab box's IPsec reads, plus what connect and disconnect were sent."""

    def __init__(self, *, connected: bool) -> None:
        self.connected = connected
        self.calls: list[tuple[str, str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content) if request.content else None
        self.calls.append((request.method, path, body))
        answers: dict[str, Any] = {
            "/api/ipsec/tunnel/searchPhase1": _search([]),
            "/api/ipsec/tunnel/searchPhase2": _search([]),
            "/api/ipsec/connections/searchConnection": _search([CONNECTION]),
            "/api/ipsec/connections/searchChild": _search([CHILD_ROW]),
            "/api/ipsec/sessions/searchPhase1": _search([_session(self.connected)]),
        }
        if path == "/api/ipsec/sessions/searchPhase2":
            assert body == {"id": CONN}
            return httpx.Response(200, json=_search([CHILD_SA] if self.connected else []))
        if path.startswith(("/api/ipsec/sessions/connect/", "/api/ipsec/sessions/disconnect/")):
            return httpx.Response(200, json={"result": "ok"})  # whatever the name
        return httpx.Response(200, json=answers[path])


def _adapter(box: _Box) -> OPNsenseAdapter:
    adapter = OPNsenseAdapter(
        host="192.0.2.1",
        username="owned",
        password="owned",
        verify_ssl=True,
        direct_write_force=True,
    )
    adapter._api.max_retries = 1
    adapter._api._client = httpx.AsyncClient(
        base_url=adapter._api.base_url, transport=httpx.MockTransport(box)
    )
    return adapter


async def test_a_connections_tunnel_is_listed_and_up() -> None:
    box = _Box(connected=True)
    result = await _adapter(box).get_ipsec_tunnels()
    assert result.success, result.error
    assert result.data["phase1"] == [
        {
            "uuid": CONN,
            "kind": "connection",
            "description": "fsdn-ipsec to lab pfSense",
            "local_gateway": "10.250.0.11",
            "remote_gateway": "10.250.0.12",
            "ike_version": "IKEv2",
            "proposals": "aes256-sha256-modp2048",
            "enabled": True,
            "connected": True,
        }
    ]
    assert result.data["phase2"] == [
        {
            "uuid": CHILD,
            "kind": "child",
            "connection": CONN,
            "description": "fsdn-ipsec child",
            "mode": "tunnel",
            "esp_proposals": "aes256-sha256-modp2048",
            "local": "10.251.1.0/24",
            "remote": "10.251.2.0/24",
            "enabled": True,
            "connected": True,
        }
    ]


async def test_a_connections_tunnel_that_is_down_says_so() -> None:
    box = _Box(connected=False)
    result = await _adapter(box).get_ipsec_tunnels()
    assert result.success, result.error
    assert [r["connected"] for r in result.data["phase1"] + result.data["phase2"]] == [False, False]
    assert not any(path == "/api/ipsec/sessions/searchPhase2" for _, path, _ in box.calls)


async def test_connect_and_disconnect_act_on_a_loaded_tunnel(monkeypatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)
    box = _Box(connected=False)
    adapter = _adapter(box)
    assert (await adapter.connect_ipsec_tunnel(CONN)).success
    assert (await adapter.disconnect_ipsec_tunnel(CONN)).success
    sent = [path for method, path, _ in box.calls if method == "POST"]
    assert sent == [f"/api/ipsec/sessions/connect/{CONN}", f"/api/ipsec/sessions/disconnect/{CONN}"]


async def test_a_tunnel_the_box_has_not_loaded_is_not_reported_connecting(monkeypatch) -> None:
    # OPNsense answered {"result": "ok"} to a connect of an all-zero uuid.
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)
    box = _Box(connected=True)
    adapter = _adapter(box)
    for action in (adapter.connect_ipsec_tunnel, adapter.disconnect_ipsec_tunnel):
        result = await action("00000000-0000-0000-0000-000000000000")
        assert not result.success and result.error_code == "NOT_FOUND"
        assert "nothing was done" in (result.error or "")
    # A child is not a tunnel to connect on its own.
    assert (await adapter.connect_ipsec_tunnel(CHILD)).error_code == "NOT_FOUND"
    assert not any(method == "POST" for method, _, _ in box.calls)


async def test_read_only_mode_refuses_a_connect_before_the_box_is_contacted(monkeypatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: True)
    box = _Box(connected=True)
    result = await _adapter(box).connect_ipsec_tunnel(CONN)
    assert not result.success and result.error == "AdapterReadOnlyError"
    assert box.calls == []
