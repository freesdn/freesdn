"""Omada 6.3's VPN reads (lab 6.3.0.111, 2026-12-16).

6.3 serves none of the ``setting/vpn/*`` paths FreeSDN read (-1600). Its WireGuard
interfaces are a paged list at ``setting/wireguard`` of {id, name, status, mtu,
listenPort, localIp, privateKey, publicKey} (the private key in clear), its peers a
paged list at ``setting/wireguard/peer`` of {id, name, status, interfaceId,
interfaceName, publicKey, endPoint, endPointPort, allowAddress, presharedKey,
keepAlive, comment}; the SSL VPN server is ``setting/sslvpn/server`` ({status,
supportRadius, ...}) and its users a paged list at ``setting/sslvpn/users``."""

from __future__ import annotations

import copy
from typing import Any
from uuid import uuid4

import httpx
import pytest

from app.services.adapter_omada_vpn import GatewayVPNService
from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok, _page
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

SETTING = f"/sites/{SITE}/setting"
INTERFACE = {
    "id": "wg-1",
    "name": "wg-office",
    "status": True,
    "mtu": 1420,
    "listenPort": 51820,
    "privateKey": "fake-private-key-1",
    "publicKey": "fake-public-key-1",
    "localIp": "10.99.0.1",
}
PEER = {
    "id": "peer-1",
    "name": "branch",
    "status": False,
    "interfaceId": "wg-1",
    "interfaceName": "wg-office",
    "publicKey": "fake-public-key-2",
    "endPoint": "192.0.2.50",
    "existDomain": False,
    "endPointPort": 51820,
    "allowAddress": ["10.99.0.2/32", "10.98.0.0/24"],
    "presharedKey": "fake-preshared-key-1",
    "keepAlive": 25,
    "comment": "",
}
SERVER = {"status": False, "supportRadius": True, "existRadius": False, "supportLdap": False}
USER = {"id": "u-1", "name": "alice", "status": True}
OLDER_HOMES = {
    "/vpn/wireguard": {"listenPort": 51820},
    "/vpn/wireguard/peers": {"data": [{"id": "old-peer", "name": "older"}]},
    "/vpn/sslVpn": {"enable": True},
    "/vpn/sslVpn/users": [{"id": "old-user", "name": "older"}],
}


class FakeVpnController(FakeLanController):
    """A 6.3 controller's VPN reads, as the lab answered; ``older`` serves the
    ``setting/vpn/*`` paths instead."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__()
        self.older = older
        self.interfaces = [dict(INTERFACE)]
        self.peers = [dict(PEER)]
        self.users = [dict(USER)]
        self.reads: list[str] = []

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if not path.startswith(SETTING + "/"):
            return super().route(path, params)
        tail = path[len(SETTING) :]
        self.reads.append(tail)
        if self.older:
            if tail in OLDER_HOMES:
                return _ok(copy.deepcopy(OLDER_HOMES[tail]))
            return _err(*UNSUPPORTED)
        if tail == "/wireguard":
            return _ok(_page(copy.deepcopy(self.interfaces), params))
        if tail == "/wireguard/peer":
            return _ok(_page(copy.deepcopy(self.peers), params) | {"supportDomain": False})
        if tail == "/sslvpn/server":
            return _ok(dict(SERVER))
        if tail == "/sslvpn/users":
            page = _page(copy.deepcopy(self.users), params)
            return _ok(page | {"total": len(self.users), "maxConcurrentUser": 100})
        return _err(*UNSUPPORTED)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeVpnController:
    ctrl = FakeVpnController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeVpnController:
    ctrl = FakeVpnController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def test_wireguard_interfaces_are_the_settings_on_6_3(fake: FakeVpnController) -> None:
    client = (await _adapter())._client

    config = await client.get_wireguard_config(SITE)

    assert config == {"interfaces": [INTERFACE | {"enabled": True}]}
    assert fake.reads == ["/wireguard"]


async def test_every_page_of_wireguard_interfaces_is_read(fake: FakeVpnController) -> None:
    fake.interfaces = [INTERFACE | {"id": f"wg-{n}", "name": f"wg{n}"} for n in range(150)]
    client = (await _adapter())._client

    config = await client.get_wireguard_config(SITE)

    assert [row["id"] for row in config["interfaces"]] == [f"wg-{n}" for n in range(150)]


async def test_wireguard_peers_carry_what_the_vpn_page_reads(fake: FakeVpnController) -> None:
    fake.peers.append(PEER | {"id": "peer-2", "endPoint": "2001:db8::5", "status": True})
    fake.peers.append(PEER | {"id": "peer-3", "endPoint": "", "endPointPort": None})
    client = (await _adapter())._client

    peers = await client.list_wireguard_peers(SITE)

    assert peers[0] == PEER | {
        "enabled": False,
        "allowedIps": ["10.99.0.2/32", "10.98.0.0/24"],
        "endpoint": "192.0.2.50:51820",
    }
    assert peers[1]["endpoint"] == "[2001:db8::5]:51820"
    assert peers[1]["enabled"] is True
    assert "endpoint" not in peers[2]
    assert fake.reads == ["/wireguard/peer"]


async def test_the_ssl_vpn_server_and_users_on_6_3(fake: FakeVpnController) -> None:
    client = (await _adapter())._client

    assert await client.get_sslvpn_config(SITE) == SERVER | {"enabled": False}
    assert await client.list_sslvpn_users(SITE) == [USER | {"enabled": True}]
    assert fake.reads == ["/sslvpn/server", "/sslvpn/users"]


async def test_older_firmware_keeps_the_older_paths(older: FakeVpnController) -> None:
    client = (await _adapter())._client

    assert await client.get_wireguard_config(SITE) == {"listenPort": 51820}
    assert await client.list_wireguard_peers(SITE) == [{"id": "old-peer", "name": "older"}]
    assert await client.get_sslvpn_config(SITE) == {"enable": True}
    assert await client.list_sslvpn_users(SITE) == [{"id": "old-user", "name": "older"}]
    assert older.reads == [
        "/wireguard",
        "/vpn/wireguard",
        "/wireguard/peer",
        "/vpn/wireguard/peers",
        "/sslvpn/server",
        "/vpn/sslVpn",
        "/sslvpn/users",
        "/vpn/sslVpn/users",
    ]


def _service(client: Any) -> GatewayVPNService:
    svc = GatewayVPNService(None)  # type: ignore[arg-type]

    async def _context(*_: Any, **__: Any) -> tuple[Any, Any, str]:
        return object(), client, SITE

    svc._resolve_site_context = _context  # type: ignore[method-assign]
    return svc


async def test_the_vpn_page_never_gets_a_wireguard_key(fake: FakeVpnController) -> None:
    svc = _service((await _adapter())._client)
    ids = (uuid4(), uuid4(), uuid4())

    config = await svc.get_protocol_config("wireguard", *ids)
    peers = await svc.list_wireguard_peers(*ids)

    interface = config["item"]["interfaces"][0]
    assert interface["privateKey"] != INTERFACE["privateKey"]
    assert interface["publicKey"] == INTERFACE["publicKey"]
    assert peers["items"][0]["presharedKey"] != PEER["presharedKey"]
    assert peers["items"][0]["allowedIps"] == PEER["allowAddress"]
    assert "fake-private-key" not in repr(config)
    assert "fake-preshared-key" not in repr(peers)
