"""Omada 6.3's WireGuard writes (lab 6.3.0.111, 2026-12-16).

An interface is ``POST setting/wireguard`` of {name, mtu, listenPort, privateKey,
status, localIp} (every key needed; the key is 44 characters of base64 ending in
``=``, the controller's ``setting/wireguard/key`` makes a pair; ``localIp`` has no
prefix) and answers its id. It is changed only whole, by PUT at ``wireguard/{id}``
(a partial body answers -1001, PATCH -1600), and its DELETE takes its peers with it.
A peer is ``POST setting/wireguard/peer`` of {name, interfaceId, publicKey, endPoint,
endPointPort, allowAddress, presharedKey, keepAlive, comment, status, existDomain}
(``status`` needed), changed only whole by PUT at ``wireguard/peer/{id}``; with no
endpoint its row has no ``endPointPort``. A name the site has answers -33006, a port
in use -43204, a public key the interface has -43205, an endpoint without its port
-43207, allowed addresses that overlap another peer's -43209; a gateway without
WireGuard answers -43208 (DEVICE_NOT_SUPPORT_WG in the controller's own error table).
Deleting an id the controller does not hold answers success."""

from __future__ import annotations

import copy
import ipaddress
from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import (
    OmadaApiError,
    OmadaNotFoundError,
    OmadaUnsettledWriteError,
    OmadaUnsupportedEndpointError,
)
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install
from tests.adapters.omada.test_vpn_reads_on_6_3 import SETTING, FakeVpnController

WG = f"{SETTING}/wireguard"
PEERS = f"{SETTING}/wireguard/peer"
INVALID = (-1001, "Invalid request parameters.")
INTERFACE_KEYS = {"name", "mtu", "listenPort", "privateKey", "status", "localIp"}
PEER_KEYS = {
    "name",
    "interfaceId",
    "publicKey",
    "endPoint",
    "endPointPort",
    "allowAddress",
    "presharedKey",
    "keepAlive",
    "comment",
    "status",
    "existDomain",
}


def _key(ch: str) -> str:
    return ch * 43 + "="


class FakeWireGuardController(FakeVpnController):
    """A 6.3 controller's WireGuard writes, as the lab answered."""

    def __init__(self, *, older: bool = False) -> None:
        super().__init__(older=older)
        self.interfaces = []
        self.peers = []
        self.pairs = 0
        self.drop: str | None = None  # a key the controller does not keep
        self.no_wireguard = False  # the site's gateway has no WireGuard

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == f"{WG}/key" and not self.older:
            self.pairs += 1
            return _ok({"privateKey": _key("k"), "publicKey": _key("K")})
        return super().route(path, params)

    def _new(self) -> str:
        self.made += 1
        return f"6b2255{self.made:018d}"

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if self.older or not path.startswith(WG):
            return super().write(method, path, body)
        if method == "PATCH":
            return _err(*UNSUPPORTED)
        if path.startswith(PEERS):
            return self._peer_write(method, path[len(PEERS) :], body)
        return self._interface_write(method, path[len(WG) :], body)

    def _interface_write(self, method: str, tail: str, body: Any) -> httpx.Response:
        if method == "DELETE":
            iid = tail.lstrip("/")
            self.interfaces = [row for row in self.interfaces if row["id"] != iid]
            self.peers = [row for row in self.peers if row["interfaceId"] != iid]
            return _ok(None)
        missing = INTERFACE_KEYS - {k for k, v in body.items() if v is not None}
        if missing:
            return _err(-1001, "must not be null\n" * len(missing))
        if not (isinstance(body["privateKey"], str) and len(body["privateKey"]) == 44):
            return _err(-1001, "private key must have 44 character of base64 and end with '='")
        if "/" in body["localIp"]:
            return _err(-1001, "invalid local ip address\n")
        if self.no_wireguard:
            return _err(-43208, "The device does not support WireGuard VPN.")
        iid = tail.lstrip("/") if method == "PUT" else self._new()
        others = [row for row in self.interfaces if row["id"] != iid]
        if any(row["name"] == body["name"] for row in others + self.peers):
            return _err(-33006, "This name already exists in this site.")
        if any(row["listenPort"] == body["listenPort"] for row in others):
            return _err(-43204, "The port has been used.")
        row = {"id": iid, **{k: body[k] for k in INTERFACE_KEYS}}
        row["publicKey"] = "P" + body["privateKey"][1:]
        row.pop(self.drop or "", None)
        if method == "PUT":
            if not any(r["id"] == iid for r in self.interfaces):
                return _err(*INVALID)
            self.interfaces = [row if r["id"] == iid else r for r in self.interfaces]
            return _ok(None)
        self.interfaces.append(row)
        return _ok(iid)

    def _peer_write(self, method: str, tail: str, body: Any) -> httpx.Response:
        if method == "DELETE":
            pid = tail.lstrip("/")
            self.peers = [row for row in self.peers if row["id"] != pid]
            return _ok(None)
        if body.get("status") is None:
            return _err(-1001, "must not be null\n")
        if method == "PUT" and set(PEER_KEYS) - set(body):
            return _err(-1001, "must not be null\n")
        if not body.get("allowAddress"):
            return _err(*INVALID)
        names = {row["id"]: row["name"] for row in self.interfaces}
        if body.get("interfaceId") not in names:
            return _err(*INVALID)
        if (body.get("endPoint") or "") == "" and body.get("endPointPort") is not None:
            return _err(-43207, "Endpoint and Endpoint Port need to be filled in at the same time")
        pid = tail.lstrip("/") if method == "PUT" else self._new()
        others = [row for row in self.peers if row["id"] != pid]
        if any(row["name"] == body["name"] for row in others + self.interfaces):
            return _err(-33006, "This name already exists in this site.")
        if any(
            row["publicKey"] == body["publicKey"] and row["interfaceId"] == body["interfaceId"]
            for row in others
        ):
            return _err(-43205, "The public key of the WireGuard peer ... already exists.")
        mine = [ipaddress.ip_network(a, strict=False) for a in body["allowAddress"]]
        for row in others:
            for held in row["allowAddress"]:
                if any(n.overlaps(ipaddress.ip_network(held, strict=False)) for n in mine):
                    return _err(-43209, "The allowed addresses in peers cannot overlap.")
        row = {"id": pid, **{k: copy.deepcopy(body[k]) for k in PEER_KEYS if k in body}}
        row["interfaceName"] = names[body["interfaceId"]]
        if row.get("endPointPort") is None:
            row.pop("endPointPort", None)
        row.pop(self.drop or "", None)
        if method == "PUT":
            if not any(r["id"] == pid for r in self.peers):
                return _err(*INVALID)
            self.peers = [row if r["id"] == pid else r for r in self.peers]
            return _ok(None)
        self.peers.append(row)
        return _ok(pid)

    def sent(self, method: str) -> list[httpx.Request]:
        return [r for r in self.writes() if r.method == method]

    def writes(self) -> list[httpx.Request]:
        """What was sent to a site (not the login), other than reads."""
        return [r for r in self.requests if r.method != "GET" and "/sites/" in r.url.path]


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeWireGuardController:
    ctrl = FakeWireGuardController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeWireGuardController:
    ctrl = FakeWireGuardController(older=True)
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


def _body(request: httpx.Request) -> Any:
    import json

    return json.loads(request.content)


async def _interface(client: Any, name: str = "wg-office", port: int = 51820) -> str:
    made = await client.create_wireguard_interface(
        SITE, {"name": name, "listenPort": port, "localIp": "10.99.0.1"}
    )
    return str(made["id"])


async def test_an_interface_is_made_with_the_controllers_own_key(
    fake: FakeWireGuardController,
) -> None:
    client = (await _adapter())._client

    made = await client.create_wireguard_interface(
        SITE, {"name": "wg-office", "listenPort": 51820, "localIp": "10.99.0.1"}
    )

    assert fake.pairs == 1
    [post] = fake.sent("POST")
    assert _body(post) == {
        "mtu": 1420,
        "status": True,
        "name": "wg-office",
        "listenPort": 51820,
        "localIp": "10.99.0.1",
        "privateKey": _key("k"),
    }
    assert made == {"id": fake.interfaces[0]["id"], "publicKey": "P" + _key("k")[1:]}
    assert _key("k") not in repr(made)


async def test_an_interface_change_is_sent_whole_by_put(fake: FakeWireGuardController) -> None:
    client = (await _adapter())._client
    iid = await _interface(client)

    assert await client.update_wireguard_interface(SITE, iid, {"mtu": 1400, "enabled": False})

    [put] = fake.sent("PUT")
    assert put.url.path.endswith(f"/setting/wireguard/{iid}")
    assert _body(put) == {
        "name": "wg-office",
        "status": False,
        "mtu": 1400,
        "listenPort": 51820,
        "privateKey": _key("k"),
        "localIp": "10.99.0.1",
    }
    assert fake.interfaces[0]["mtu"] == 1400


async def test_an_interface_with_peers_is_not_deleted(fake: FakeWireGuardController) -> None:
    client = (await _adapter())._client
    iid = await _interface(client)
    await client.create_wireguard_peer(
        SITE,
        {
            "name": "branch",
            "interfaceId": iid,
            "publicKey": _key("a"),
            "allowedIps": ["10.99.0.2/32"],
        },
    )

    with pytest.raises(OmadaApiError, match="1 peer"):
        await client.delete_wireguard_interface(SITE, iid)

    assert fake.sent("DELETE") == []
    assert len(fake.peers) == 1


async def test_an_interface_without_peers_is_deleted(fake: FakeWireGuardController) -> None:
    client = (await _adapter())._client
    iid = await _interface(client)

    await client.delete_wireguard_interface(SITE, iid)

    assert fake.interfaces == []
    assert [r.url.path.rsplit("/", 1)[1] for r in fake.sent("DELETE")] == [iid]


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.update_wireguard_interface(SITE, "missing", {"mtu": 1400}),
        lambda c: c.delete_wireguard_interface(SITE, "missing"),
        lambda c: c.update_wireguard_peer(SITE, "missing", {"keepAlive": 30}),
        lambda c: c.delete_wireguard_peer(SITE, "missing"),
        lambda c: c.create_wireguard_peer(
            SITE,
            {
                "name": "p",
                "interfaceId": "missing",
                "publicKey": _key("a"),
                "allowedIps": ["10.99.0.2/32"],
            },
        ),
    ],
)
async def test_an_id_the_controller_does_not_hold_is_not_found(
    fake: FakeWireGuardController, call: Any
) -> None:
    """6.3 answers success for a delete of an unknown id: FreeSDN looks first."""
    client = (await _adapter())._client
    await _interface(client)
    fake.requests.clear()

    with pytest.raises(OmadaNotFoundError):
        await call(client)

    assert fake.writes() == []


async def test_a_peer_takes_freesdns_names(fake: FakeWireGuardController) -> None:
    client = (await _adapter())._client
    iid = await _interface(client)

    made = await client.create_wireguard_peer(
        SITE,
        {
            "name": "branch",
            "interfaceId": iid,
            "publicKey": _key("a"),
            "allowedIps": ["10.99.0.2/32", "10.98.0.0/24"],
            "persistentKeepalive": 30,
            "endpoint": "192.0.2.50:51820",
        },
    )

    post = fake.sent("POST")[-1]
    assert _body(post) == {
        "name": "branch",
        "interfaceId": iid,
        "publicKey": _key("a"),
        "allowAddress": ["10.99.0.2/32", "10.98.0.0/24"],
        "keepAlive": 30,
        "endPoint": "192.0.2.50",
        "endPointPort": 51820,
        "presharedKey": "",
        "comment": "",
        "status": True,
        "existDomain": False,
    }
    assert made == {"id": fake.peers[0]["id"]}


async def test_an_ipv6_endpoint_is_split_at_its_brackets(fake: FakeWireGuardController) -> None:
    client = (await _adapter())._client
    iid = await _interface(client)

    await client.create_wireguard_peer(
        SITE,
        {
            "name": "v6",
            "interfaceId": iid,
            "publicKey": _key("a"),
            "allowedIps": ["10.99.0.2/32"],
            "endpoint": "[2001:db8::5]:51820",
        },
    )

    assert (fake.peers[0]["endPoint"], fake.peers[0]["endPointPort"]) == ("2001:db8::5", 51820)


async def test_a_peer_names_its_interface_even_when_the_site_has_one(
    fake: FakeWireGuardController,
) -> None:
    """A peer staged while the site had one interface is never put on whichever replaced
    it at apply time."""
    client = (await _adapter())._client
    await _interface(client)
    fake.requests.clear()
    peer = {"name": "branch", "publicKey": _key("a"), "allowedIps": ["10.99.0.2/32"]}

    with pytest.raises(OmadaApiError, match="names its interfaceId. Nothing was sent"):
        await client.create_wireguard_peer(SITE, peer)
    assert fake.writes() == []

    second = await _interface(client, "wg-lab", 51821)
    await client.create_wireguard_peer(SITE, peer | {"interfaceId": second})
    assert fake.peers[0]["interfaceName"] == "wg-lab"


async def test_a_peer_change_is_sent_whole_and_can_drop_its_endpoint(
    fake: FakeWireGuardController,
) -> None:
    client = (await _adapter())._client
    iid = await _interface(client)
    made = await client.create_wireguard_peer(
        SITE,
        {
            "name": "branch",
            "interfaceId": iid,
            "publicKey": _key("a"),
            "allowedIps": ["10.99.0.2/32"],
            "endpoint": "192.0.2.50:51820",
        },
    )

    await client.update_wireguard_peer(SITE, made["id"], {"endpoint": "", "comment": "moved"})

    [put] = fake.sent("PUT")
    assert _body(put) == {
        "name": "branch",
        "status": True,
        "interfaceId": iid,
        "publicKey": _key("a"),
        "endPoint": "",
        "endPointPort": None,
        "allowAddress": ["10.99.0.2/32"],
        "presharedKey": "",
        "keepAlive": 25,
        "comment": "moved",
        "existDomain": False,
    }
    assert "endPointPort" not in fake.peers[0]
    assert fake.peers[0]["comment"] == "moved"


async def test_a_peer_without_an_endpoint_is_changed_whole(fake: FakeWireGuardController) -> None:
    """6.3 reads no ``endPointPort`` back for a peer with no endpoint; the change still
    sends it, empty."""
    client = (await _adapter())._client
    iid = await _interface(client)
    made = await client.create_wireguard_peer(
        SITE,
        {
            "name": "branch",
            "interfaceId": iid,
            "publicKey": _key("a"),
            "allowedIps": ["10.99.0.2/32"],
        },
    )

    await client.update_wireguard_peer(SITE, made["id"], {"keepAlive": 0})

    [put] = fake.sent("PUT")
    assert set(_body(put)) == PEER_KEYS
    assert fake.peers[0]["keepAlive"] == 0


async def test_a_peer_moves_to_another_interface(fake: FakeWireGuardController) -> None:
    client = (await _adapter())._client
    first = await _interface(client)
    second = await _interface(client, "wg-lab", 51821)
    made = await client.create_wireguard_peer(
        SITE,
        {
            "name": "branch",
            "interfaceId": first,
            "publicKey": _key("a"),
            "allowedIps": ["10.99.0.2/32"],
        },
    )

    await client.update_wireguard_peer(SITE, made["id"], {"interfaceId": second})

    assert fake.peers[0]["interfaceName"] == "wg-lab"


REFUSED = [
    ("interface", {"listenPort": 51820, "localIp": "10.99.0.1"}, "name is needed"),
    ("interface", {"name": "w", "localIp": "10.99.0.1"}, "listenPort is needed"),
    ("interface", {"name": "w", "listenPort": 0, "localIp": "10.99.0.1"}, "listenPort is 1"),
    ("interface", {"name": "w", "listenPort": 51820, "localIp": "10.99.0.1/24"}, "no prefix"),
    ("interface", {"name": "w", "listenPort": 51820, "localIp": "x", "mtu": 9000}, "mtu"),
    ("interface", {"name": " ", "listenPort": 51820, "localIp": "10.99.0.1"}, "name is 1"),
    ("interface", {"name": "w", "listenPort": 1, "localIp": "10.99.0.1", "enabled": 1}, "status"),
    ("interface", {"name": "w", "listenPort": 1, "localIp": "10.0.0.1", "publicKey": "x"}, "takes"),
    ("peer", {"name": "p", "allowedIps": ["10.99.0.2/32"]}, "publicKey is needed"),
    ("peer", {"name": "p", "publicKey": _key("a")}, "allowAddress is needed"),
    ("peer", {"name": "p", "publicKey": _key("a"), "allowedIps": []}, "one or more"),
    ("peer", {"name": "p", "publicKey": _key("a"), "allowedIps": ["nope"]}, "networks"),
    ("peer", {"name": "p", "publicKey": _key("a"), "allowedIps": "10.0.0.0/8"}, "one or more"),
    (
        "peer",
        {"name": "p", "publicKey": _key("a"), "allowedIps": ["10.9.0.2/32"], "endpoint": "h"},
        "host:port",
    ),
    (
        "peer",
        {"name": "p", "publicKey": _key("a"), "allowedIps": ["10.9.0.2/32"], "endPoint": "h"},
        "both set or both empty",
    ),
    (
        "peer",
        {"name": "p", "publicKey": _key("a"), "allowedIps": ["10.9.0.2/32"], "keepAlive": -1},
        "keepAlive",
    ),
    (
        "peer",
        {
            "name": "p",
            "publicKey": _key("a"),
            "allowedIps": ["10.9.0.2/32"],
            "allowAddress": ["10.9.0.3/32"],
        },
        "twice",
    ),
    ("peer", {"name": "p", "publicKey": _key("a"), "allowedIps": ["10.9.0.2/32"], "x": 1}, "x"),
]


@pytest.mark.parametrize(("kind", "config", "why"), REFUSED)
async def test_what_6_3_would_refuse_is_not_sent(
    fake: FakeWireGuardController, kind: str, config: dict[str, Any], why: str
) -> None:
    client = (await _adapter())._client
    iid = await _interface(client, "wg-base", 51900)
    fake.requests.clear()
    create = getattr(client, f"create_wireguard_{kind}")
    if kind == "peer":
        config = {"interfaceId": iid} | config

    with pytest.raises(OmadaApiError, match=why) as caught:
        await create(SITE, config)

    assert "Nothing was sent" in str(caught.value)
    assert fake.writes() == []


@pytest.mark.parametrize("key", ["publicKey", "presharedKey"])
async def test_a_refused_key_is_not_echoed(fake: FakeWireGuardController, key: str) -> None:
    client = (await _adapter())._client
    iid = await _interface(client)
    secret = "s3cr3t-" + "q" * 30
    config = {
        "name": "p",
        "interfaceId": iid,
        "publicKey": _key("a"),
        "allowedIps": ["10.99.0.2/32"],
        key: secret,
    }

    with pytest.raises(OmadaApiError) as caught:
        await client.create_wireguard_peer(SITE, config)

    assert secret not in str(caught.value)


async def test_the_controllers_refusal_comes_back(fake: FakeWireGuardController) -> None:
    """Each is a refusal (nothing made), not a write whose outcome is unknown."""
    client = (await _adapter())._client
    iid = await _interface(client)
    peer = {"interfaceId": iid, "allowedIps": ["10.99.0.0/24"]}
    refused = []

    with pytest.raises(OmadaApiError, match="already exists") as caught:
        await _interface(client, port=51821)
    refused.append(caught.value)
    with pytest.raises(OmadaApiError, match="port has been used") as caught:
        await _interface(client, "wg-two")
    refused.append(caught.value)
    await client.create_wireguard_peer(SITE, peer | {"name": "a", "publicKey": _key("a")})
    with pytest.raises(OmadaApiError, match="cannot overlap") as caught:
        await client.create_wireguard_peer(
            SITE, peer | {"name": "b", "publicKey": _key("b"), "allowedIps": ["10.99.0.7/32"]}
        )
    refused.append(caught.value)
    with pytest.raises(OmadaApiError) as caught:
        await client.create_wireguard_peer(
            SITE, peer | {"name": "c", "publicKey": _key("a"), "allowedIps": ["10.97.0.7/32"]}
        )
    refused.append(caught.value)

    assert [error.omada_error_code for error in refused] == [-33006, -43204, -43209, -43205]
    assert not any(isinstance(error, OmadaUnsettledWriteError) for error in refused)


@pytest.mark.parametrize("method", ["POST", "PUT"])
async def test_a_gateway_without_wireguard_is_a_refusal(
    fake: FakeWireGuardController, method: str
) -> None:
    """-43208 says the gateway has no WireGuard: nothing was made, so the write is
    refused once, never reported as one whose outcome is unknown."""
    client = (await _adapter())._client
    iid = await _interface(client) if method == "PUT" else None
    fake.no_wireguard = True
    before = len(fake.sent(method))

    with pytest.raises(OmadaApiError, match="does not support WireGuard") as caught:
        if iid is None:
            await _interface(client)
        else:
            await client.update_wireguard_interface(SITE, iid, {"mtu": 1400})

    assert caught.value.omada_error_code == -43208
    assert not isinstance(caught.value, OmadaUnsettledWriteError)
    assert len(fake.sent(method)) == before + 1


@pytest.mark.parametrize(("kind", "key"), [("interface", "mtu"), ("peer", "keepAlive")])
async def test_what_the_controller_did_not_keep_is_named(
    fake: FakeWireGuardController, kind: str, key: str
) -> None:
    client = (await _adapter())._client
    config: dict[str, Any] = {"name": "x", "listenPort": 51830, "localIp": "10.99.0.1"}
    secret = _key("k")
    if kind == "peer":
        config = {
            "name": "x",
            "interfaceId": await _interface(client),
            "publicKey": _key("a"),
            "presharedKey": _key("s"),
            "allowedIps": ["10.99.0.2/32"],
        }
        secret = _key("s")
    fake.drop = key

    with pytest.raises(OmadaApiError, match=f"did not keep: {key}$") as caught:
        await getattr(client, f"create_wireguard_{kind}")(SITE, config)

    assert secret not in str(caught.value)


async def test_a_write_is_read_fresh(fake: FakeWireGuardController) -> None:
    """The VPN lists are cached for reads; a write clears them."""
    client = (await _adapter())._client
    iid = await _interface(client)
    assert await client.list_wireguard_peers(SITE) == []

    await client.create_wireguard_peer(
        SITE,
        {
            "name": "branch",
            "interfaceId": iid,
            "publicKey": _key("a"),
            "allowedIps": ["10.99.0.2/32"],
        },
    )

    assert [peer["name"] for peer in await client.list_wireguard_peers(SITE)] == ["branch"]


async def test_the_one_wireguard_setting_is_refused_on_6_3(fake: FakeWireGuardController) -> None:
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="interfaces, not one setting"):
        await client.update_wireguard_config(SITE, {"listenPort": 51820})

    assert fake.writes() == []


async def test_older_firmware_keeps_its_paths(older: FakeWireGuardController) -> None:
    client = (await _adapter())._client
    sent: list[tuple[str, str]] = []

    def _write(method: str, path: str, body: Any) -> httpx.Response:
        sent.append((method, path.removeprefix(SETTING)))
        return _ok({"id": "old-1"})

    older.write = _write  # type: ignore[method-assign]

    await client.update_wireguard_config(SITE, {"listenPort": 51820})
    await client.create_wireguard_peer(SITE, {"name": "p", "allowedIps": ["10.0.0.2/32"]})
    await client.update_wireguard_peer(SITE, "old-1", {"name": "q"})
    await client.delete_wireguard_peer(SITE, "old-1")
    with pytest.raises(OmadaUnsupportedEndpointError):
        await client.create_wireguard_interface(SITE, {"name": "w"})

    assert sent == [
        ("PATCH", "/vpn/wireguard"),
        ("POST", "/vpn/wireguard/peers"),
        ("PATCH", "/vpn/wireguard/peers/old-1"),
        ("DELETE", "/vpn/wireguard/peers/old-1"),
    ]


def _peer_row(n: int, interface: str | None = "other") -> dict[str, Any]:
    row: dict[str, Any] = {"id": f"p{n:04d}", "name": f"p{n}", "publicKey": _key("a")}
    if interface is not None:
        row["interfaceId"] = interface
    return row


async def test_a_peer_listed_without_its_interface_stops_the_delete(
    fake: FakeWireGuardController,
) -> None:
    """6.3 deletes an interface's peers with it: a peer FreeSDN cannot place keeps the
    interface."""
    client = (await _adapter())._client
    iid = await _interface(client)
    fake.peers = [_peer_row(1, None)]
    fake.requests.clear()

    with pytest.raises(OmadaApiError, match="without its interface"):
        await client.delete_wireguard_interface(SITE, iid)

    assert fake.writes() == []


@pytest.mark.parametrize(
    ("answer", "why"),
    [
        ("page one again", "answered page 1 .* when asked for page 2"),
        ("page one again, unnumbered", "gave row .* twice"),
        ("rows without ids, again", "gave a row twice"),
        ("no row count", "without its row count"),
        ("page two without its count", "without its row count"),
        ("a count that changes", "changed its row count from 150 to 160"),
        # 12-18 review (Medium): the OpenAPI spells the page number ``page``.
        ("page two, spelled page", "answered page '2' .* when asked for page 1"),
    ],
)
async def test_part_of_the_peer_list_does_not_clear_a_delete(
    fake: FakeWireGuardController, monkeypatch: pytest.MonkeyPatch, answer: str, why: str
) -> None:
    """150 peers, the last on the interface: a controller answering page one for page
    two (numbered or not, with or without row ids), a page without its row count, or a
    count that changes between pages would hide it."""
    client = (await _adapter())._client
    iid = await _interface(client)
    fake.peers = [_peer_row(n) for n in range(149)] + [_peer_row(149, iid)]
    route = fake.route

    def partly(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path != PEERS:
            return route(path, params)
        second = params.get("currentPage") == "2"
        if answer.startswith(("page one again", "rows without ids")):
            page = route(path, httpx.QueryParams({**dict(params), "currentPage": "1"})).json()
            if answer != "page one again":
                page["result"].pop("currentPage")
            if answer.startswith("rows without ids"):
                for row in page["result"]["data"]:
                    row.pop("id")
            return httpx.Response(200, json=page)
        page = route(path, params).json()
        if answer == "no row count" or (answer == "page two without its count" and second):
            page["result"].pop("totalRows")
        if answer == "a count that changes" and second:
            page["result"]["totalRows"] = 160
        if answer == "page two, spelled page" and not second:
            page["result"].pop("currentPage", None)
            page["result"]["page"] = "2"
        return httpx.Response(200, json=page)

    monkeypatch.setattr(fake, "route", partly)
    fake.requests.clear()

    with pytest.raises(OmadaApiError, match=why):
        await client.delete_wireguard_interface(SITE, iid)

    assert fake.writes() == []


async def test_an_older_write_answered_404_does_not_stop_the_next(
    older: FakeWireGuardController,
) -> None:
    """An HTTP 404 can name a stale object; only -1600 says the path is not served."""
    client = (await _adapter())._client
    sent: list[str] = []

    def _write(method: str, path: str, body: Any) -> httpx.Response:
        sent.append(method)
        if method == "PATCH":
            return httpx.Response(404, json={"errorCode": 0})
        return _ok({"id": "old-2"})

    older.write = _write  # type: ignore[method-assign]

    with pytest.raises(OmadaUnsupportedEndpointError):
        await client.update_wireguard_peer(SITE, "gone", {"name": "q"})
    await client.create_wireguard_peer(SITE, {"name": "p", "allowedIps": ["10.0.0.2/32"]})
    with pytest.raises(OmadaUnsupportedEndpointError):
        await client.update_wireguard_peer(SITE, "gone", {"name": "q"})

    assert sent == ["PATCH", "POST", "PATCH"]
